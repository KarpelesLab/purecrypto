// Many methods/fields on the internal `ClientConfig` / `StoredSession` /
// `ClientCertConfig` builders are reachable only through the unified
// `tls::Config` façade now; silence the dead-code lint here.
#![allow(dead_code, unreachable_pub)]

//! The TLS 1.3 client handshake state machine.
//!
//! [`ClientConnection`] drives a full 1-RTT client handshake over the sans-I/O
//! [`ConnectionCore`]: it emits a `ClientHello`, processes the server flight
//! (`ServerHello`, then the encrypted `EncryptedExtensions`, `Certificate`,
//! `CertificateVerify`, `Finished`), authenticates the server, and sends its
//! own `Finished`, after which application data flows under the application
//! traffic keys.

use super::common::{ConnectionCore, Incoming};
use crate::dh::DhPrivateKey;
use crate::ec::x25519::X25519PrivateKey;
use crate::ec::{
    BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, CurveId, Ed448PrivateKey, Ed25519PrivateKey,
};
use crate::hash::{Hmac, Sha256, Sha384};
use crate::mlkem::{CIPHERTEXT_BYTES, MlKem768Ciphertext, MlKem768DecapsKey, MlKem1024DecapsKey};
use crate::rng::RngCore;
use crate::rsa::BoxedRsaPrivateKey;
use crate::signature_registry::SignaturePolicy;
use crate::tls::codec::extension as ext;
use crate::tls::codec::{
    CipherSuite, ClientHello, ExtensionType, KeyUpdate, NamedGroup, NewSessionTicket as NstWire,
    Random, ReadCursor, ServerHello, SignatureScheme, hs_type, read_handshake, with_len_u16,
    with_len_u24,
};
use crate::tls::crypto::{
    HashAlg, KeySchedule, Secret, SuiteParams, binder_finished_key, certificate_verify_content,
    finished_verify_data, kex, lookup_suite, next_traffic_secret, psk_from_resumption,
    tls_exporter, verify_signature,
};
use crate::tls::keylog::KeyLog;
use crate::tls::pki::{CrlStore, RootCertStore, verify_chain_with_crls, verify_hostname};
use crate::tls::psk::{ExternalPsk, PskKeyExchangeMode, modes_wire};
use crate::tls::{AlertDescription, Error};
use crate::x509::{AnyPublicKey, Certificate, Time};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::ct::ConstantTimeEq;
use crate::zeroize::Zeroizing;

/// Flood guard on post-handshake `KeyUpdate` messages (RFC 8446 §4.6.3),
/// shared by both TLS 1.3 engines.
///
/// Each inbound `KeyUpdate` costs two HKDF-Expand-Label pairs plus an AEAD
/// key schedule, and each `update_requested` makes us emit our own reply —
/// a five-byte handshake message in a ~27-byte record — with no natural
/// backpressure if the peer never reads. A peer streaming them back to back
/// would otherwise grow our queued output without any ceiling.
///
/// The rule is a bound on the *run* of back-to-back updates, not a lifetime
/// count: a `KeyUpdate` that was the only record deprotected under the read
/// key it retires (the read sequence number is at most 1 when it is
/// processed — this also covers several `KeyUpdate`s coalesced into one
/// record) extends the run; any other record under that key — application
/// data, a ticket, an alert — resets it to zero. Once a run exceeds this
/// constant the connection is failed as `PeerMisbehaved`. A peer that
/// rekeys on a timer over live traffic is therefore never limited, however
/// long the connection lives; only a peer sending nothing but `KeyUpdate`s,
/// sixty-five in a row, is cut off. (The per-key record cap is 2²³, so a
/// legitimate peer that rekeys *because* the key is exhausted always has
/// traffic under it.)
pub(crate) const MAX_CONSECUTIVE_KEY_UPDATES: u32 = 64;

/// Upper bound on a HelloRetryRequest `cookie` we are willing to echo in the
/// retry ClientHello (RFC 8446 §4.2.2). The wire vector allows up to 2^16-1
/// bytes, but the cookie has to fit *inside* CH2 alongside the key shares,
/// the session ticket and — under ECH — a second, sealed copy of the whole
/// hello. A pre-auth peer that sent a 64 KiB cookie would otherwise push the
/// encoder past the `u16` extensions-block length. Real stateless-HRR cookies
/// are a transcript hash plus a little state (tens to a few hundred bytes);
/// 8 KiB is ample and keeps CH2 well inside the wire limits.
const MAX_HRR_COOKIE_LEN: usize = 8 * 1024;

/// Upper bound on a `NewSessionTicket.ticket` we will keep for resumption.
/// The ticket is re-presented verbatim in a later ClientHello's
/// `pre_shared_key` identity, so an oversized one is a hello we could never
/// encode. RFC 8446 puts no cap on the field; real tickets run from a few
/// hundred bytes to a couple of KiB. Larger ones are simply not stored (the
/// handshake that carried them is unaffected).
pub(super) const MAX_SESSION_TICKET_LEN: usize = 16 * 1024;

/// Ceiling on `CertificateEntry` structures in a server `Certificate`
/// message. A real chain is a leaf plus a handful of intermediates; RFC 8446
/// sets no limit, but the message body is bounded only by the 128 KiB
/// handshake-reassembly cap, which leaves room for ~26,000 zero-length
/// entries to be collected and handed to path validation. Shared with the
/// server, which applies the same ceiling to a client's `Certificate`.
pub(super) const MAX_CERTIFICATE_ENTRIES: usize = 16;
#[cfg(feature = "ech")]
use crate::hpke::SenderContext;
#[cfg(feature = "ech")]
use crate::tls::ech::HpkeSymCipherSuite;

/// A client certificate + signing key, set on [`ClientConfig`] to satisfy a
/// server's `CertificateRequest` (mTLS, RFC 8446 §4.3.2).
pub struct ClientCertConfig {
    /// Certificate chain (leaf first), DER-encoded.
    pub(crate) chain: Vec<Vec<u8>>,
    /// Signing key paired with the leaf certificate.
    pub(crate) key: ClientKey,
}

/// The client's signing key, mirrors the server-side variants.
///
/// See [`ServerKey`](super::server::ServerKey) for the rationale on
/// suppressing `clippy::large_enum_variant` — same one-instance-per-config
/// shape, so boxing would add indirection without savings.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ClientKey {
    /// An RSA key certified as `rsaEncryption`; signs `rsa_pss_rsae_sha256`
    /// with a salt derived from the key and the signed content (the client
    /// engine threads no RNG through the handshake — see
    /// `tls::crypto::sign::sign_rsa_pss_deterministic`).
    Rsa(BoxedRsaPrivateKey),
    /// An RSA key certified as `id-RSASSA-PSS` (RFC 4055); signs the
    /// `rsa_pss_pss_*` scheme for the digest (RFC 8446 §4.2.3). Produced
    /// from [`Rsa`](Self::Rsa) by [`bound_to_leaf`](Self::bound_to_leaf).
    RsaPss(BoxedRsaPrivateKey, crate::x509::PssHash),
    Ecdsa(BoxedEcdsaPrivateKey),
    Ed25519(Ed25519PrivateKey),
    /// An Ed448 client key (TLS 1.3 only).
    Ed448(Ed448PrivateKey),
    /// An ML-DSA-44 client key (FIPS 204, draft-ietf-tls-mldsa).
    /// Client-side ML-DSA `CertificateVerify` signing is deterministic —
    /// the client doesn't thread an RNG through the handshake state machine.
    #[cfg(feature = "mldsa")]
    MlDsa44(crate::mldsa::MlDsa44PrivateKey),
    /// An ML-DSA-65 client key.
    #[cfg(feature = "mldsa")]
    MlDsa65(crate::mldsa::MlDsa65PrivateKey),
    /// An ML-DSA-87 client key.
    #[cfg(feature = "mldsa")]
    MlDsa87(crate::mldsa::MlDsa87PrivateKey),
    /// An external client key: `CertificateVerify` is signed out-of-band by
    /// the caller via the suspend/resume API. `schemes` are the IANA
    /// `SignatureScheme` code points it can produce, most-preferred first.
    External {
        /// Acceptable signature schemes, preferred first.
        schemes: Vec<SignatureScheme>,
    },
}

impl ClientKey {
    /// Binds an RSA key to the SPKI form of `chain[0]` (RFC 8446 §4.2.3),
    /// exactly as [`ServerKey::bound_to_leaf`](super::ServerKey::bound_to_leaf):
    /// an in-process [`Rsa`](Self::Rsa) key certified as `id-RSASSA-PSS`
    /// becomes [`RsaPss`](Self::RsaPss), an [`External`](Self::External)
    /// key's schemes are narrowed to those the leaf permits, everything
    /// else is unchanged.
    pub(crate) fn bound_to_leaf(self, chain: &[Vec<u8>]) -> Self {
        use crate::tls::crypto::sign::{LeafRsaForm, leaf_permits_scheme, leaf_rsa_form};
        let form = leaf_rsa_form(chain);
        match (self, form) {
            (ClientKey::Rsa(k), LeafRsaForm::RsaPss(hash)) => {
                ClientKey::RsaPss(k, hash.unwrap_or(crate::x509::PssHash::Sha256))
            }
            (ClientKey::External { schemes }, form) => ClientKey::External {
                schemes: schemes
                    .into_iter()
                    .filter(|s| leaf_permits_scheme(form, *s))
                    .collect(),
            },
            (key, _) => key,
        }
    }
}

impl ClientCertConfig {
    /// A client cert + RSA-PSS signing key (`rsa_pss_rsae_sha256` when the
    /// leaf certifies the key as `rsaEncryption`, `rsa_pss_pss_*` when as
    /// `id-RSASSA-PSS`).
    pub fn with_rsa(chain: Vec<Vec<u8>>, key: BoxedRsaPrivateKey) -> Self {
        let key = ClientKey::Rsa(key).bound_to_leaf(&chain);
        ClientCertConfig { chain, key }
    }

    /// A client cert + ECDSA signing key.
    pub fn with_ecdsa(chain: Vec<Vec<u8>>, key: BoxedEcdsaPrivateKey) -> Self {
        ClientCertConfig {
            chain,
            key: ClientKey::Ecdsa(key),
        }
    }

    /// A client cert + Ed25519 signing key.
    pub fn with_ed25519(chain: Vec<Vec<u8>>, key: Ed25519PrivateKey) -> Self {
        ClientCertConfig {
            chain,
            key: ClientKey::Ed25519(key),
        }
    }

    /// A client cert + Ed448 signing key.
    pub fn with_ed448(chain: Vec<Vec<u8>>, key: Ed448PrivateKey) -> Self {
        ClientCertConfig {
            chain,
            key: ClientKey::Ed448(key),
        }
    }

    /// A client cert + ML-DSA-44 signing key (NIST FIPS 204).
    #[cfg(feature = "mldsa")]
    pub fn with_mldsa44(chain: Vec<Vec<u8>>, key: crate::mldsa::MlDsa44PrivateKey) -> Self {
        ClientCertConfig {
            chain,
            key: ClientKey::MlDsa44(key),
        }
    }

    /// A client cert + ML-DSA-65 signing key.
    #[cfg(feature = "mldsa")]
    pub fn with_mldsa65(chain: Vec<Vec<u8>>, key: crate::mldsa::MlDsa65PrivateKey) -> Self {
        ClientCertConfig {
            chain,
            key: ClientKey::MlDsa65(key),
        }
    }

    /// A client cert + ML-DSA-87 signing key.
    #[cfg(feature = "mldsa")]
    pub fn with_mldsa87(chain: Vec<Vec<u8>>, key: crate::mldsa::MlDsa87PrivateKey) -> Self {
        ClientCertConfig {
            chain,
            key: ClientKey::MlDsa87(key),
        }
    }

    /// A client cert whose `CertificateVerify` is signed out-of-band by the
    /// caller. `schemes` are the IANA `SignatureScheme` code points the
    /// external key can produce, most-preferred first. See [`ClientKey::External`].
    pub fn with_external(chain: Vec<Vec<u8>>, schemes: Vec<u16>) -> Self {
        let key = ClientKey::External {
            schemes: schemes.into_iter().map(SignatureScheme).collect(),
        }
        .bound_to_leaf(&chain);
        ClientCertConfig { chain, key }
    }

    /// The scheme this client cert may sign a TLS 1.3 `CertificateVerify`
    /// with, or `None` when the key cannot produce one.
    ///
    /// Narrows [`Self::signature_scheme_for`]: RFC 8446 §4.4.3 forbids
    /// `rsa_pkcs1_*` in a 1.3 `CertificateVerify` (an external signer must
    /// not be asked for one), and a key with no IANA scheme at all (ECDSA on
    /// secp256k1 / SM2) has nothing to sign under.
    fn tls13_signature_scheme(&self) -> Option<SignatureScheme> {
        match &self.key {
            ClientKey::External { schemes } => schemes.iter().copied().find(|s| !s.is_rsa_pkcs1()),
            key => {
                let s = Self::signature_scheme_for(key)?;
                (!s.is_rsa_pkcs1()).then_some(s)
            }
        }
    }

    /// The scheme a (D)TLS 1.3 `CertificateVerify` answering a
    /// `CertificateRequest` will use: this identity's scheme (for an
    /// external key, its first acceptable one) restricted to the request's
    /// `signature_algorithms`, `offered` (RFC 8446 §4.4.3: "the signature
    /// algorithm MUST be one offered in the [...] CertificateRequest").
    /// `None` when the key can sign under none of them — the client then has
    /// no appropriate certificate and sends an empty `Certificate`.
    pub(crate) fn scheme_for_request(
        &self,
        offered: &[SignatureScheme],
    ) -> Option<SignatureScheme> {
        match &self.key {
            ClientKey::External { schemes } => schemes
                .iter()
                .copied()
                .find(|s| !s.is_rsa_pkcs1() && offered.contains(s)),
            _ => self
                .tls13_signature_scheme()
                .filter(|s| offered.contains(s)),
        }
    }

    /// [`Self::scheme_for_request`] for a DTLS 1.2 `CertificateVerify`
    /// (RFC 5246 §7.4.8: the algorithm "MUST be one of those present in the
    /// supported_signature_algorithms field of the CertificateRequest"). Only
    /// schemes TLS 1.2 defines are selected (not the RFC 8734 Brainpool code
    /// points, not ML-DSA), and an `rsaEncryption` key takes RSA-PSS when
    /// listed, else PKCS#1 v1.5 (`tls12_rsa_scheme`).
    #[cfg(feature = "dtls")]
    pub(crate) fn scheme_for_request_12(
        &self,
        offered: &[SignatureScheme],
    ) -> Option<SignatureScheme> {
        use crate::tls::crypto::sign::{is_tls12_signature_scheme, tls12_rsa_scheme_for};
        match &self.key {
            ClientKey::External { schemes } => schemes
                .iter()
                .copied()
                .find(|s| is_tls12_signature_scheme(*s) && offered.contains(s)),
            // RSA-PSS if the server lists it, else PKCS#1 v1.5 (RFC 5246
            // §7.4.1.4.1; RFC 8446 forbids it only in TLS 1.3), as the TLS
            // 1.2 client does.
            ClientKey::Rsa(k) => tls12_rsa_scheme_for(k, offered),
            key => Self::signature_scheme_for(key)
                .filter(|s| is_tls12_signature_scheme(*s) && offered.contains(s)),
        }
    }

    /// Internal helper shared with the TLS 1.2 client: the IANA-blessed
    /// signature scheme for a given [`ClientKey`], or `None` for a key that
    /// has none (ECDSA on secp256k1 / SM2). Same code points as the server
    /// side (the registry is shared); the RFC 8734 Brainpool code points are
    /// TLS 1.3 only, which the 1.2 client checks with
    /// `SignatureScheme::is_brainpool_tls13`.
    pub(super) fn signature_scheme_for(key: &ClientKey) -> Option<SignatureScheme> {
        Some(match key {
            ClientKey::Rsa(_) => SignatureScheme::RSA_PSS_RSAE_SHA256,
            ClientKey::RsaPss(_, hash) => crate::tls::crypto::sign::rsa_pss_pss_scheme(*hash),
            ClientKey::Ecdsa(k) => {
                return crate::tls::crypto::sign::tls_signature_scheme_for_curve(k.curve());
            }
            ClientKey::Ed25519(_) => SignatureScheme::ED25519,
            ClientKey::Ed448(_) => SignatureScheme::ED448,
            #[cfg(feature = "mldsa")]
            ClientKey::MlDsa44(_) => SignatureScheme::MLDSA44,
            #[cfg(feature = "mldsa")]
            ClientKey::MlDsa65(_) => SignatureScheme::MLDSA65,
            #[cfg(feature = "mldsa")]
            ClientKey::MlDsa87(_) => SignatureScheme::MLDSA87,
            // Representative only; the concrete scheme is negotiated against the
            // server's CertificateRequest.
            ClientKey::External { schemes } => schemes
                .first()
                .copied()
                .unwrap_or(SignatureScheme::RSA_PSS_RSAE_SHA256),
        })
    }

    /// Access for the TLS 1.2 client (uses the same struct for mTLS).
    pub(super) fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// Access for the TLS 1.2 client.
    pub(super) fn key(&self) -> &ClientKey {
        &self.key
    }
}

/// Configuration for a TLS client.
///
/// `pub(crate)`: external users build a [`crate::tls::Config`] and call
/// [`crate::tls::Connection::client`], which derives this internal config.
pub(crate) struct ClientConfig {
    /// Trust anchors used to authenticate the server certificate chain.
    pub roots: RootCertStore,
    /// Caller check of the server's chain. See
    /// [`crate::tls::Config::certificate_verifier`].
    pub(crate) certificate_verifier: Option<Arc<dyn crate::tls::CertificateVerifier>>,
    /// When `false`, the certificate chain, validity period, and host name are
    /// not checked (the `CertificateVerify` signature is still verified against
    /// the presented leaf key, and the leaf is still rejected if malformed).
    /// Intended for tests and pinned-key scenarios.
    pub verify_certificates: bool,
    /// The time used for validity-period checks. Defaults (`None`) to the
    /// system clock under the `std` feature; set it explicitly for `no_std`
    /// targets or for reproducible verification. A `no_std` build has no
    /// clock: with [`Self::verify_certificates`] on and this left `None`,
    /// server certificate verification fails with `BadCertificate` rather
    /// than skipping the validity checks.
    pub verification_time: Option<Time>,
    /// ALPN protocols to offer (RFC 7301), in preference order. Empty
    /// suppresses the extension. Example: `[b"h2".to_vec(), b"http/1.1".to_vec()]`.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Optional restriction on the offered TLS 1.3 cipher suites (IANA wire
    /// IDs, in preference order). `None` offers the full supported set. See
    /// [`crate::tls::Config::cipher_suites`].
    pub cipher_suites: Option<Vec<u16>>,
    /// `record_size_limit` (RFC 8449) we advertise — the largest plaintext
    /// fragment the server may send us. `None` suppresses the extension; the
    /// peer is then free to use the TLS 1.3 default of 2¹⁴ bytes.
    pub record_size_limit: Option<u16>,
    /// A previously stored session for PSK resumption (RFC 8446 §2.2 / §4.2.11).
    /// When set, the ClientHello carries `pre_shared_key` and
    /// `psk_key_exchange_modes`; on acceptance the handshake uses the resumed
    /// PSK combined with ECDHE (`psk_dhe_ke`).
    pub session: Option<StoredSession>,
    /// Client certificate + signing key, used to satisfy a server-issued
    /// `CertificateRequest` (mTLS). `None` means we won't present a cert; if
    /// the server requires one we'll abort with `certificate_required`.
    pub client_cert: Option<ClientCertConfig>,
    /// Whitelist of signature algorithms the client accepts in chain
    /// signatures and in the server's `CertificateVerify`. Defaults to
    /// [`SignaturePolicy::modern`]: the modern IANA-blessed set with
    /// RSA ≥ 2048 bits.
    pub signature_policy: SignaturePolicy,
    /// CRLs consulted during chain validation. Empty by default: callers
    /// opt in via [`ClientConfig::with_crls`]. Coverage is advisory — a
    /// missing CRL never causes a chain to be rejected.
    pub crls: CrlStore,
    /// RFC 7250 §3 `server_certificate_type` preference list offered in the
    /// ClientHello. `vec![0]` (X.509 only) is the default and suppresses the
    /// extension altogether. Set to e.g. `vec![2, 0]` to prefer raw public
    /// keys with X.509 fallback.
    pub server_cert_type_preference: Vec<u8>,
    /// Same as `server_cert_type_preference` but for the mTLS path: which
    /// certificate types the client is willing to SEND.
    pub client_cert_type_preference: Vec<u8>,
    /// Allowlist of bare `SubjectPublicKeyInfo` DER bytes accepted as the
    /// server's identity when RawPublicKey is the negotiated server-cert
    /// type. Empty disables the path even if the extension list advertises
    /// it (so the server's RawPublicKey would be rejected at receive time).
    pub expected_raw_public_keys: Vec<Vec<u8>>,
    /// Bare `SubjectPublicKeyInfo` DER for THIS client to present when
    /// `RawPublicKey` is the negotiated `client_certificate_type` (mTLS,
    /// RFC 7250 §4.4). Must correspond to the `client_cert` signing key, or
    /// the server's `CertificateVerify` check fails. `None` falls back to the
    /// X.509 `client_cert` chain.
    pub raw_public_key_spki: Option<Vec<u8>>,
    /// Optional [`KeyLog`] sink (NSS `SSLKEYLOGFILE` format). When `Some`,
    /// the engine logs every derived traffic / master secret as it
    /// progresses through the handshake.
    pub key_log: Option<Arc<dyn KeyLog>>,
    /// When `true`, the ClientHello additionally offers TLS 1.2 (the 1.2
    /// ECDHE-AEAD suites, `supported_versions = [1.3, 1.2]`, plus
    /// `ec_point_formats` / `extended_master_secret`) so a 1.2-only server can
    /// negotiate; on a 1.2 ServerHello the engine signals a downgrade rather
    /// than erroring (unless 0-RTT was offered, RFC 8446 §4.2.10). Set by the
    /// version-spanning client front-end; `false` keeps a pure-1.3
    /// ClientHello (pinned 1.3). A TLS 1.3 PSK offer rides alongside.
    pub offer_tls12: bool,
    /// A stored TLS 1.2 session. When [`Self::offer_tls12`] is set, the
    /// ClientHello presents its RFC 5077 ticket in `session_ticket` together
    /// with a fresh random `legacy_session_id`, so a 1.2 server can resume it
    /// (§3.4) and the downgraded engine recognises the echo. A 1.3 server
    /// ignores both. Dropped when [`super::StoredSession12`]'s scoping rules
    /// refuse it (other server name, weaker verification, expired), when the
    /// ticket cannot fit a ClientHello, or when real ECH seals the hello.
    pub tls12_session: Option<super::StoredSession12>,
    /// With [`Self::offer_tls12`], also offer the deprecated TLS 1.0/1.1 CBC
    /// suites so a server capped below TLS 1.2 can pick one; the downgraded
    /// 1.2 engine then runs the legacy handshake. Set by the version-spanning
    /// front-end when `Config::min_version` is below TLS 1.2.
    #[cfg(feature = "tls-legacy")]
    pub(crate) offer_legacy: bool,
    /// Groups the first ClientHello carries a `key_share` for (a subset of
    /// the offered groups). Empty (the default) means every offered group
    /// when [`Self::groups`] is set, and [`DEFAULT_SHARE_GROUPS`] when it
    /// is not. See [`crate::tls::Config::key_shares`].
    pub key_share_groups: Vec<NamedGroup>,
    /// The key-exchange groups offered in `supported_groups`, in preference
    /// order. Empty (the default) offers every group the engine implements
    /// ([`DEFAULT_GROUPS`]). Groups the
    /// engine does not implement are dropped; a list that leaves nothing is
    /// rejected at construction with [`Error::HandshakeFailure`]. See
    /// [`crate::tls::Config::key_exchange_groups`].
    pub groups: Vec<NamedGroup>,
    /// ECH client configuration (RFC 9849). `None` (the default) emits no
    /// `encrypted_client_hello` extension. `Some` — either GREASE or a real
    /// `ECHConfigList` — emits a bit-shape-identical outer-form extension;
    /// a real list seals the inner ClientHello into it.
    #[cfg(feature = "ech")]
    pub ech: Option<crate::tls::ech::EchClient>,
    /// RFC 8879 `CertificateCompressionAlgorithm` IDs the client can
    /// DECOMPRESS (covering the server's `Certificate`) and is willing
    /// to USE when sending its own mTLS `Certificate`. Default: every
    /// algorithm the build implements, zstd, zlib, brotli in that order
    /// ([`cert_compression::default_algorithms`]). Empty disables the
    /// path entirely (no extension on the wire; any
    /// `CompressedCertificate` received is rejected).
    ///
    /// [`cert_compression::default_algorithms`]: crate::tls::cert_compression::default_algorithms
    #[cfg(feature = "cert-compression")]
    pub cert_compression_algorithms: Vec<u16>,
    /// The PSK key-exchange modes advertised in `psk_key_exchange_modes`
    /// (RFC 8446 §4.2.9) and accepted from the ServerHello; `psk_dhe_ke`
    /// alone by default. Empty offers no PSK at all. See
    /// [`crate::tls::Config::psk_modes`].
    pub psk_modes: Vec<PskKeyExchangeMode>,
    /// Externally provisioned PSKs to offer after the resumption ticket, if
    /// any (RFC 8446 §4.2.11). See [`crate::tls::Config::external_psks`].
    pub external_psks: Vec<ExternalPsk>,
    /// RFC 8879: the algorithms the client is willing to compress its own
    /// mTLS `Certificate` with, in preference order, when the server's
    /// `CertificateRequest` advertises `compress_certificate`; `None`
    /// means the same list as `cert_compression_algorithms`. Empty never
    /// compresses.
    #[cfg(feature = "cert-compression")]
    pub own_cert_compression_algorithms: Option<Vec<u16>>,
    /// The compressed mTLS `Certificate` messages already built, shared
    /// across the connections of one [`Config`](crate::tls::Config) (see
    /// [`CompressedCertificateCache`](crate::tls::cert_compression::CompressedCertificateCache)).
    #[cfg(feature = "cert-compression")]
    pub(crate) cert_compression_cache:
        Arc<crate::tls::cert_compression::CompressedCertificateCache>,
}

impl ClientConfig {
    /// A configuration trusting the given roots, with certificate verification
    /// enabled.
    pub fn new(roots: RootCertStore) -> Self {
        ClientConfig {
            roots,
            certificate_verifier: None,
            verify_certificates: true,
            verification_time: None,
            alpn_protocols: Vec::new(),
            cipher_suites: None,
            record_size_limit: None,
            session: None,
            client_cert: None,
            signature_policy: SignaturePolicy::modern(),
            crls: CrlStore::new(),
            server_cert_type_preference: alloc::vec![0u8],
            client_cert_type_preference: alloc::vec![0u8],
            expected_raw_public_keys: Vec::new(),
            raw_public_key_spki: None,
            key_log: None,
            offer_tls12: false,
            tls12_session: None,
            #[cfg(feature = "tls-legacy")]
            offer_legacy: false,
            key_share_groups: Vec::new(),
            groups: Vec::new(),
            #[cfg(feature = "ech")]
            ech: None,
            #[cfg(feature = "cert-compression")]
            cert_compression_algorithms: crate::tls::cert_compression::default_algorithms(),
            psk_modes: alloc::vec![PskKeyExchangeMode::PskDheKe],
            external_psks: Vec::new(),
            #[cfg(feature = "cert-compression")]
            own_cert_compression_algorithms: None,
            #[cfg(feature = "cert-compression")]
            cert_compression_cache: Arc::default(),
        }
    }

    /// Sets the RFC 7250 `server_certificate_type` preference list offered
    /// in the ClientHello. `[0]` (the default) means X.509 only; the
    /// extension is suppressed entirely on the wire so non-7250-aware peers
    /// don't trip over it. To opt into raw public keys use `[2]`
    /// (RawPublicKey only) or `[2, 0]` (prefer RawPublicKey, accept X.509).
    pub fn with_server_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.server_cert_type_preference = if prefs.is_empty() {
            alloc::vec![0u8]
        } else {
            prefs
        };
        self
    }

    /// Sets the RFC 7250 `client_certificate_type` preference list (mTLS).
    /// Same semantics as
    /// [`with_server_cert_type_preference`](Self::with_server_cert_type_preference).
    ///
    /// Offering `RawPublicKey` (`[2]` or `[2, 0]`) also requires
    /// [`with_client_raw_public_key_spki`](Self::with_client_raw_public_key_spki)
    /// so the client has an SPKI to present; otherwise an X.509
    /// [`with_client_cert`](Self::with_client_cert) chain is used.
    pub fn with_client_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.client_cert_type_preference = if prefs.is_empty() {
            alloc::vec![0u8]
        } else {
            prefs
        };
        self
    }

    /// Sets the bare `SubjectPublicKeyInfo` DER this client presents when
    /// `RawPublicKey` is the negotiated `client_certificate_type` (mTLS,
    /// RFC 7250 §4.4). Must match the [`with_client_cert`](Self::with_client_cert)
    /// signing key. Combine with `with_client_cert_type_preference([2])`
    /// (or `[2, 0]`).
    pub fn with_client_raw_public_key_spki(mut self, spki_der: Vec<u8>) -> Self {
        self.raw_public_key_spki = Some(spki_der);
        self
    }

    /// Appends a bare `SubjectPublicKeyInfo` DER to the allowlist of
    /// raw-public-key SPKIs accepted from the server (RFC 7250 §4.2). Only
    /// consulted when `RawPublicKey` is the negotiated server-cert type.
    pub fn add_expected_raw_public_key(mut self, spki_der: Vec<u8>) -> Self {
        self.expected_raw_public_keys.push(spki_der);
        self
    }

    /// Installs a [`CrlStore`] consulted during chain validation. The
    /// store is advisory: a covering CRL signed by an issuer in the chain
    /// rejects the cert; anything else is silently ignored.
    pub fn with_crls(mut self, crls: CrlStore) -> Self {
        self.crls = crls;
        self
    }

    /// Replaces the signature-algorithm whitelist. Defaults to
    /// [`SignaturePolicy::modern`]; tighten or widen it for legacy interop,
    /// PQC-only deployments, etc.
    pub fn with_signature_policy(mut self, policy: SignaturePolicy) -> Self {
        self.signature_policy = policy;
        self
    }

    /// Offers the given ALPN protocols. The first match in the server's
    /// preference order is selected; if there's no overlap, the server
    /// sends `no_application_protocol`.
    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }

    /// Advertises `record_size_limit = limit` (RFC 8449). Must be in
    /// `64..=2^14 + 1`.
    pub fn with_record_size_limit(mut self, limit: u16) -> Self {
        self.record_size_limit = Some(limit);
        self
    }

    /// Primes the next handshake to attempt PSK session resumption against
    /// `session`. The session's cipher-suite hash fixes which suites can be
    /// offered (only suites matching that hash will be sent).
    pub fn with_session(mut self, session: StoredSession) -> Self {
        self.session = Some(session);
        self
    }

    /// Sets the client certificate + signing key for mTLS. The client
    /// presents this chain whenever the server emits `CertificateRequest`.
    pub fn with_client_cert(mut self, cert: ClientCertConfig) -> Self {
        self.client_cert = Some(cert);
        self
    }

    /// Sets the RFC 8879 `compress_certificate` algorithm list — IDs the
    /// client can DECOMPRESS (covering the server's `Certificate`) and is
    /// itself willing to USE when sending its own mTLS `Certificate`.
    /// Default `[1]` (zlib). Empty disables the path entirely on the wire.
    #[cfg(feature = "cert-compression")]
    pub fn with_cert_compression_algorithms(mut self, algorithms: Vec<u16>) -> Self {
        self.cert_compression_algorithms = algorithms;
        self
    }

    /// Sets the algorithms the client compresses its own mTLS
    /// `Certificate` with (RFC 8879), in preference order; empty never
    /// compresses. Unset, `cert_compression_algorithms` applies.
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
}

/// A resumable session, returned by [`ClientConnection::take_session`] after a
/// completed handshake. Pass it back via [`ClientConfig::with_session`] to
/// attempt PSK resumption on the next connection to the same server.
///
/// The `Debug` output redacts the PSK and the ticket bytes: the PSK is a
/// long-lived secret (anyone holding it can resume the session and decrypt
/// its 0-RTT data) and the ticket identifies it on the wire.
#[derive(Clone)]
pub struct StoredSession {
    /// The server we connected to (used to scope sessions in the caller's
    /// cache; the wire identity is the ticket bytes alone).
    pub server_name: String,
    /// The ticket bytes (`identity` in the wire format), to be re-presented in
    /// the next ClientHello.
    pub ticket: Vec<u8>,
    /// The PSK derived from `resumption_master_secret` and the ticket's
    /// nonce. Held in a [`Zeroizing`] buffer: a stored session outlives the
    /// connection that minted it (it sits in a cache waiting for a resume),
    /// and anyone holding this value can resume the session and read its
    /// 0-RTT data.
    pub psk: Zeroizing<Vec<u8>>,
    /// Randomizer the server added; XORed into the reported ticket age to
    /// avoid linkability across resumptions.
    pub age_add: u32,
    /// Lifetime hint, in seconds; the ticket should not be used past this
    /// many seconds after `received_at`.
    pub lifetime_seconds: u32,
    /// Wall-clock time the NewSessionTicket arrived (for age computation).
    pub received_at: Time,
    /// `max_early_data_size` from the ticket, when the server advertised
    /// 0-RTT capability.
    pub max_early_data_size: Option<u32>,
    /// ALPN protocol negotiated on the originating connection, if any.
    pub negotiated_alpn: Option<Vec<u8>>,
    /// Hash function of the original cipher suite (PSK binders and key
    /// schedule are tied to it).
    pub cipher_suite_hash: HashAlg,
    /// Whether the connection that issued this ticket actually verified the
    /// server's certificate chain. A resumed handshake presents no
    /// certificate at all, so a session minted with verification off carries
    /// no authenticated identity: it is never offered by a connection that
    /// does verify.
    pub verify_certificates: bool,
    /// IANA id of the cipher suite negotiated on the originating connection.
    /// RFC 8446 §4.6.1: 0-RTT is keyed under this suite, so early data is
    /// only offered — and only accepted — when the resumed handshake lands
    /// on it again. `0` means "unknown" and simply disables 0-RTT.
    pub cipher_suite: u16,
}

impl core::fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StoredSession")
            .field("server_name", &self.server_name)
            .field(
                "ticket",
                &format_args!("<{} bytes, redacted>", self.ticket.len()),
            )
            .field("psk", &format_args!("<{} bytes, redacted>", self.psk.len()))
            .field("lifetime_seconds", &self.lifetime_seconds)
            .field("received_at", &self.received_at)
            .field("max_early_data_size", &self.max_early_data_size)
            .field("negotiated_alpn", &self.negotiated_alpn)
            .field("verify_certificates", &self.verify_certificates)
            .field("cipher_suite_hash", &self.cipher_suite_hash)
            .field("cipher_suite", &format_args!("{:#06x}", self.cipher_suite))
            .finish_non_exhaustive()
    }
}

/// The current time from the system clock, when available.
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

/// The client handshake progress.
#[derive(PartialEq, Eq)]
enum State {
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    /// mTLS external-signing pause: our Certificate has been emitted and we are
    /// waiting for the caller to supply the client `CertificateVerify`
    /// signature, after which the rest of our flight (CertificateVerify +
    /// Finished + key install) runs.
    AwaitingCertVerifySignature,
    Connected,
    Closed,
}

/// State stashed while the client mTLS flight is suspended awaiting an external
/// `CertificateVerify` signature (see [`ClientKey::External`]). Holds the bytes
/// to sign plus what `finish_client_flight` needs to complete the flight.
struct PendingClientFlight {
    /// Negotiated signature scheme for the client `CertificateVerify`.
    scheme: SignatureScheme,
    /// The signature input the caller signs.
    content: Vec<u8>,
    /// Negotiated cipher suite.
    suite: SuiteParams,
    /// Client / server 1-RTT application secrets, installed once the flight
    /// finishes.
    cats: Secret,
    sats: Secret,
}

/// Every key-exchange group the TLS 1.3 client implements, in the order it
/// offers them when [`ClientConfig::groups`] is empty (the same order as
/// [`crate::tls::NamedGroup::ALL`]).
///
/// The first three are the groups the first ClientHello carries a share for
/// ([`DEFAULT_SHARE_GROUPS`]), so a server that follows the client's
/// preference finds a share for whatever it picks among them. The groups
/// after them are there for servers that accept nothing else — a policy
/// that mandates P-384 or P-521, or NIST curves in the hybrid
/// (SecP256r1MLKEM768, SecP384r1MLKEM1024; RFC 10024 marks both
/// "Recommended: N") — and cost such a server one HelloRetryRequest. They
/// are listed last so that adding them changes no negotiation that worked
/// without them; the hybrids come before secp521r1 because they are
/// post-quantum and cheaper than a P-521 scalar multiplication.
pub(crate) const DEFAULT_GROUPS: [NamedGroup; 7] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
    NamedGroup::SECP256R1MLKEM768,
    NamedGroup::SECP384R1MLKEM1024,
    NamedGroup::SECP521R1,
];

/// The groups the first ClientHello carries a `key_share` for when neither
/// the offer ([`ClientConfig::groups`]) nor the shares
/// ([`ClientConfig::key_share_groups`]) are configured.
///
/// This is the set the browsers ship (X25519MLKEM768, X25519 and P-256):
/// the ML-KEM hybrid for post-quantum servers, X25519 for the rest, P-256
/// for a NIST-only policy. A share for each of the other [`DEFAULT_GROUPS`]
/// would add some 3.1 kB (97, 1249, 1665 and 133 bytes, plus framing) to
/// every ClientHello — three more TCP segments' worth, and a third and
/// fourth QUIC Initial datagram — for groups few servers select; and a
/// P-384 share costs a 1.7 ms scalar multiplication per connection on an
/// Apple M-series core, three times the rest of the client's handshake
/// put together (resumption included), for a group a server picks over
/// X25519 or P-256 only under a Suite-B-style policy. A server that wants
/// one of them asks with a HelloRetryRequest (RFC 8446 §4.1.4).
pub(crate) const DEFAULT_SHARE_GROUPS: [NamedGroup; 3] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
];

/// Every group the TLS 1.3 / DTLS 1.3 engines implement: the
/// [`DEFAULT_GROUPS`], then the RFC 7919 FFDHE groups, which are only used
/// when a [`ClientConfig::groups`] (server: `groups`) list names them —
/// see [`crate::tls::NamedGroup::FFDHE`].
pub(crate) const SUPPORTED_GROUPS: [NamedGroup; 12] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
    NamedGroup::SECP256R1MLKEM768,
    NamedGroup::SECP384R1MLKEM1024,
    NamedGroup::SECP521R1,
    NamedGroup::FFDHE2048,
    NamedGroup::FFDHE3072,
    NamedGroup::FFDHE4096,
    NamedGroup::FFDHE6144,
    NamedGroup::FFDHE8192,
];

/// Resolves [`ClientConfig::groups`] against [`DEFAULT_GROUPS`]: an empty
/// restriction offers the defaults; otherwise the restriction's order is
/// kept and groups outside [`SUPPORTED_GROUPS`] are dropped. Fails closed
/// when nothing is left, so a typo cannot silently widen the offer back to
/// the defaults.
pub(crate) fn select_offered_groups(restriction: &[NamedGroup]) -> Result<Vec<NamedGroup>, Error> {
    if restriction.is_empty() {
        return Ok(DEFAULT_GROUPS.to_vec());
    }
    let mut out = Vec::with_capacity(restriction.len());
    for g in restriction {
        if SUPPORTED_GROUPS.contains(g) && !out.contains(g) {
            out.push(*g);
        }
    }
    if out.is_empty() {
        return Err(Error::HandshakeFailure);
    }
    Ok(out)
}

/// The client's ephemeral (EC)DHE private keys, one per curve, drawn up
/// front so a HelloRetryRequest needs no RNG. X25519 and P-256 / P-384 are
/// shared with the hybrid groups that embed them.
struct EcEphemerals {
    x25519: X25519PrivateKey,
    p256: BoxedEcdhPrivateKey,
    p384: BoxedEcdhPrivateKey,
    p521: BoxedEcdhPrivateKey,
}

/// A TLS 1.3 client connection.
pub struct ClientConnection {
    core: ConnectionCore,
    config: ClientConfig,
    server_name: String,
    state: State,
    /// External mTLS signing continuation; `Some` while suspended awaiting the
    /// client `CertificateVerify` signature.
    pending_flight: Option<PendingClientFlight>,
    /// True once the peer's close_notify alert has been processed. Lets
    /// callers distinguish a graceful TLS shutdown from an abrupt
    /// transport close (truncation attack) — `state` alone can't, since
    /// `fail()` also parks the connection in [`State::Closed`].
    received_close_notify: bool,
    /// True once the handshake actually completed (the engine reached
    /// [`State::Connected`]). Sticky across a later close, and — unlike
    /// `!is_handshaking()` — never set by a pre-completion failure or alert.
    handshake_completed: bool,

    /// Ephemeral (EC)DHE private keys for the hello's key shares. Dropped
    /// (and zeroized) once the ServerHello's key agreement is done; `None`
    /// from then on.
    ec_eph: Option<EcEphemerals>,
    /// Ephemeral ML-KEM-768 key, shared by the X25519MLKEM768 and
    /// SecP256r1MLKEM768 shares (as `x25519` and `p256` are shared with
    /// the plain groups): RFC 9954 §3.2 lets the same `key_exchange` value
    /// appear under several groups of one ClientHello, and the server
    /// answers only one of them. Derived from `mlkem_seeds` by
    /// [`Self::mlkem768`] when a share first needs it (`None` until then):
    /// a client that offers no hybrid, or whose server never asks for one,
    /// never pays the key generation.
    mlkem: Option<MlKem768DecapsKey>,
    /// Ephemeral ML-KEM-1024 key, for SecP384r1MLKEM1024 (boxed: the
    /// decapsulation key is 3168 bytes); derived lazily like `mlkem`.
    mlkem1024: Option<alloc::boxed::Box<MlKem1024DecapsKey>>,
    /// FIPS 203 seeds `d ‖ z` for the ML-KEM-768 key and `d ‖ z` for the
    /// ML-KEM-1024 key, drawn at construction so that a HelloRetryRequest
    /// asking for a hybrid share (a path with no RNG) can still derive the
    /// key. Each half is wiped as soon as its key is derived; the rest on
    /// drop.
    mlkem_seeds: Zeroizing<[u8; 128]>,
    /// Seed of the RFC 7919 FFDHE exponents (one per group, derived by
    /// `kex::ffdhe_key`), drawn at construction for the same reason as
    /// `mlkem_seeds`; all-zero (and unused) when no FFDHE group is offered.
    ffdhe_seed: Zeroizing<[u8; 32]>,
    /// The FFDHE keys derived so far, one per group a share was built for.
    ffdhe: Vec<(NamedGroup, DhPrivateKey)>,
    /// The `key_exchange` value of every group a hello has carried a share
    /// for, computed once by [`Self::prepare_key_shares`] and reused by
    /// every build of the hello: CH2 after a HelloRetryRequest repeats
    /// CH1's shares (RFC 8446 §4.1.2), and an ECH inner and outer hello
    /// must carry identical `key_share` bytes (draft-ietf-tls-esni-22
    /// §6.1) — so the public keys (28 µs for X25519, 46 µs for P-256) are
    /// never computed twice.
    key_shares: Vec<(NamedGroup, Vec<u8>)>,

    /// CH1 state retained for HelloRetryRequest replay (RFC 8446 §4.1.2):
    /// CH2 must reuse the same client_random and offered_groups, narrowed to
    /// the HRR-selected group.
    client_random: Random,
    offered_suites: Vec<CipherSuite>,
    offered_groups: Vec<NamedGroup>,
    /// The groups CH1 actually carried a `key_share` for (a subset of
    /// `offered_groups`). RFC 8446 §4.1.4: a HelloRetryRequest that selects
    /// one of these is a protocol violation — the server already had a
    /// usable share — and the client MUST abort with `illegal_parameter`.
    ch1_share_groups: Vec<NamedGroup>,
    /// Set to `true` after a single HelloRetryRequest has been processed; a
    /// second one is rejected (RFC 8446 §4.1.4).
    hrr_processed: bool,
    /// The group of the server's `key_share`, once the ServerHello fixed it.
    negotiated_group: Option<NamedGroup>,
    /// Post-handshake `KeyUpdate`s received from / sent to the server.
    peer_key_updates: u32,
    sent_key_updates: u32,
    /// RFC 8879 §3: the algorithms the server's `CertificateRequest`
    /// advertised in `compress_certificate` — what it can decompress our
    /// mTLS `Certificate` under. Empty when it sent no such extension.
    #[cfg(feature = "cert-compression")]
    cr_cert_compression_algorithms: Vec<u16>,
    /// RFC 8879: the algorithm we compressed our own mTLS `Certificate`
    /// with, when we sent a `CompressedCertificate`.
    #[cfg(feature = "cert-compression")]
    own_cert_compression: Option<u16>,
    /// RFC 8879: the algorithm of the `CompressedCertificate` the server
    /// sent, when it compressed its chain.
    #[cfg(feature = "cert-compression")]
    peer_cert_compression: Option<u16>,
    /// The `key_share` group the server selected in a HelloRetryRequest, if the
    /// HRR carried one. RFC 8446 §4.1.4: the real ServerHello that follows the
    /// HRR MUST select this same group; any other group is a protocol
    /// violation. `None` when no HRR (or an HRR without key_share) was seen.
    hrr_selected_group: Option<NamedGroup>,
    /// The cipher suite the server selected in a HelloRetryRequest. RFC 8446
    /// §4.1.4: the ServerHello that follows MUST carry the same
    /// `cipher_suite`; re-checking only "was it offered" would let the
    /// server pick one suite's hash for the HRR transcript and then switch
    /// suites in SH. `None` when no HRR was seen.
    hrr_selected_suite: Option<CipherSuite>,

    suite: Option<SuiteParams>,
    ks: Option<KeySchedule>,
    client_hs_secret: Option<Secret>,
    server_hs_secret: Option<Secret>,

    /// Current write-side (`client_application_traffic_secret_N`) — stepped by
    /// each outgoing `KeyUpdate`.
    client_app_secret: Option<Secret>,
    /// Current read-side (`server_application_traffic_secret_N`) — stepped by
    /// each incoming `KeyUpdate`.
    server_app_secret: Option<Secret>,
    /// `exporter_master_secret` for [`Self::tls_exporter`] (RFC 8446 §7.5).
    exporter_secret: Option<Secret>,

    cert_chain: Vec<Vec<u8>>,
    /// Per-connection CRL store populated from the leaf's stapled
    /// `CRL_RESPONSE` extension. Empty when the server doesn't staple.
    stapled_crls: crate::tls::pki::CrlStore,
    /// RFC 6066 §8 + RFC 8446 §4.4.2.1: the OCSP response stapled on the
    /// leaf's per-cert `status_request` extension. Validated against the
    /// chain in `on_certificate_verify`; `None` when the server didn't
    /// staple.
    peer_ocsp_response: Option<Vec<u8>>,
    /// RFC 7250 §4.2: the server's selected cert type (echoed in EE).
    /// Defaults to `X509 = 0`; flipped to `RAW_PUBLIC_KEY = 2` only when
    /// the server's EncryptedExtensions actually carries
    /// `server_certificate_type` with that value.
    negotiated_server_cert_type: u8,
    /// RFC 7250 §4.2: the server's selected mTLS cert type (the type the
    /// CLIENT must send if `CertificateRequest` arrives). Defaults to
    /// `X509 = 0`.
    negotiated_client_cert_type: u8,
    leaf_key: Option<AnyPublicKey>,
    /// The `SignatureScheme` the peer's handshake signature carried and
    /// verified under, for the negotiated-parameter report. `None` until
    /// then.
    peer_signature_scheme: Option<SignatureScheme>,

    /// Most recent `NewSessionTicket` from the peer (RFC 8446 §4.6.1). Real
    /// servers (Cloudflare, Google, …) commonly send one immediately after
    /// `Finished`; we accept and stash it. Used by future PSK resumption.
    last_ticket: Option<ReceivedSessionTicket>,

    /// The ALPN protocol the server picked from our advertised list, if any.
    /// Populated from the server's `EncryptedExtensions`.
    alpn_negotiated: Option<Vec<u8>>,
    /// RFC 8449: the server answered our `record_size_limit` in
    /// EncryptedExtensions, so the value we advertised is enforced on the
    /// records the server sends under the application-traffic keys.
    record_size_limit_negotiated: bool,

    /// The PSKs offered in the ClientHello, in identity order: the
    /// resumption ticket of `config.session` first (when one is offered),
    /// then the external PSKs. The server's `selected_identity` indexes
    /// this list; the key schedule is seeded from the selected entry.
    psk_offered: Vec<OfferedPsk>,
    /// The key-exchange mode of the accepted PSK (RFC 8446 §4.2.9): with a
    /// `key_share` in the ServerHello `psk_dhe_ke`, without one `psk_ke`.
    psk_mode: Option<PskKeyExchangeMode>,
    /// The identity of the accepted external PSK; `None` when the accepted
    /// PSK was the resumption ticket, or none was accepted.
    external_psk_identity: Option<Vec<u8>>,
    /// Set to `true` if the server accepted our PSK offer. Drives the
    /// resumption-specific code paths after SH.
    psk_accepted: bool,
    /// Wall-clock time at which the handshake started (used as the wall clock
    /// for the resulting [`StoredSession::received_at`]).
    handshake_start: Option<Time>,
    /// The most recent session built from a NewSessionTicket — ready to be
    /// moved out via [`Self::take_session`].
    stored_session: Option<StoredSession>,
    /// `resumption_master_secret`, computed at our Finished. Future
    /// NewSessionTicket messages derive their PSK from this.
    rms: Option<Secret>,

    /// True if we offered 0-RTT (`early_data` extension in CH); set when the
    /// session ticket carried a non-zero `max_early_data_size`. Cleared by
    /// a HelloRetryRequest, which ends the offer (§4.2.10).
    early_data_offered: bool,
    /// Sticky record of `early_data_offered` for reporting: the offer was
    /// made on CH1 even when an HRR later withdrew it.
    early_data_was_offered: bool,
    /// True if the server's EncryptedExtensions confirmed 0-RTT acceptance.
    early_data_accepted: bool,
    /// `client_early_traffic_secret`, computed at CH emission. The write
    /// side is keyed from this for the early-data records and the trailing
    /// `EndOfEarlyData` message.
    cets: Option<Secret>,
    /// The cipher suite the early-data keys were derived under (the stored
    /// session's suite). RFC 8446 §4.6.1: a server that accepts early data
    /// must be running that same suite, or our 0-RTT records are keyed
    /// wrong. `None` when no 0-RTT was offered.
    early_data_suite: Option<CipherSuite>,
    /// Cached client-handshake-traffic-secret to install after we send EOED
    /// (or right at EE time if 0-RTT was rejected). Otherwise we install it
    /// at SH time.
    deferred_client_hs_secret: Option<Secret>,
    /// mTLS: set when the server sent a `CertificateRequest` between EE and
    /// its `Certificate`. Drives client-cert emission after server Finished.
    cert_request_received: bool,
    /// The `signature_algorithms` the server's `CertificateRequest` offered
    /// (RFC 8446 §4.3.2). Our `CertificateVerify` MUST use one of them
    /// (§4.4.3); a configured client key that cannot is not presented.
    cr_signature_algorithms: Vec<SignatureScheme>,

    /// When `true`, our ClientHello offered TLS 1.2 alongside 1.3, so a 1.2
    /// ServerHello triggers a downgrade (see `downgrade_to_tls12`) rather than
    /// `UnsupportedVersion`.
    offer_tls12: bool,
    /// The `legacy_session_id` our ClientHello carries: empty, except when a
    /// TLS 1.2 ticket is offered (RFC 5077 §3.4) — then 32 random bytes the
    /// ServerHello / HRR must echo (RFC 8446 §4.1.3) and the same in CH2.
    legacy_session_id: Vec<u8>,
    /// Set in `on_server_hello` when the server selected TLS 1.2 and we had
    /// offered it: the version-spanning client front-end then hands the
    /// already-sent ClientHello to a TLS 1.2 engine. No alert is emitted and no
    /// state advances.
    downgrade_to_tls12: bool,
    /// Length of the current run of back-to-back `KeyUpdate`s from the
    /// server (see [`MAX_CONSECUTIVE_KEY_UPDATES`]); reset by any other
    /// record under the key an update retires.
    consecutive_key_updates: u32,
    /// The exact ClientHello handshake-message bytes we emitted (header
    /// included), retained so a 1.2 downgrade can seed the TLS 1.2 engine's
    /// transcript with them without re-encoding.
    sent_client_hello: Vec<u8>,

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
    /// Whether we have already seen the server's `quic_transport_parameters`
    /// extension and dispatched it via [`QuicHooks::on_peer_transport_params`].
    /// Used to enforce the RFC 9001 §8.2 "at most once" rule on top of the
    /// existing TLS extension-uniqueness check.
    peer_quic_params_seen: bool,
    /// QUIC mode: the encryption level the handshake bytes being processed
    /// arrived at (RFC 9001 §4.1.3), checked against the level each
    /// message is allowed at. `None` before the first QUIC feed.
    quic_rx_level: Option<super::super::quic_hooks::Level>,

    /// Per-handshake ECH state retained across CH emission (so SH
    /// processing can verify the accept signal over `Hash(inner_CH ||
    /// zero-tail SH)`) and EE processing (so a rejection can be
    /// surfaced with the server's `retry_configs`). `None` outside of
    /// the real-ECH attempt path. See [`ClientEchState`].
    #[cfg(feature = "ech")]
    ech_state: Option<ClientEchState>,

    /// Per-connection private seed mixed into the ECH GREASE expansion
    /// so the resulting payload is uncorrelated with anything a passive
    /// observer can see. Drawn from the RNG once at construction; never
    /// emitted on the wire. Without this seed the GREASE bytes would be
    /// recomputable by an observer who saw the public ClientHello
    /// random — defeating GREASE's only job.
    #[cfg(feature = "ech")]
    ech_grease_seed: [u8; 32],
}

/// Client-side per-handshake ECH state, populated when emitting a CH
/// under [`crate::tls::ech::EchClientMode::Real`] and consumed when
/// processing the server's ServerHello (to verify the accept signal
/// and swap the transcript from outer to inner) and
/// EncryptedExtensions (to surface a rejection with `retry_configs`).
#[cfg(feature = "ech")]
pub(crate) struct ClientEchState {
    /// The encoded **inner** CH handshake message bytes (header
    /// included), the bytes the server processes after HPKE-decap.
    /// Retained so we can recompute the accept signal and so we can
    /// swap them into the transcript when the server confirms accept.
    pub(crate) inner_ch_bytes: Vec<u8>,
    /// Set once the ServerHello has been processed and we know
    /// whether the server accepted ECH (the accept-confirmation
    /// signal in `random[24..32]` matched our recomputed signal) or
    /// rejected it. `None` between CH emission and SH receipt.
    pub(crate) outcome: Option<EchOutcome>,
    /// HPKE sender context retained for the HRR retry path. CH1's
    /// `seal` advanced `seq` to 1; CH2-outer's seal consumes it at
    /// `seq = 1` per draft §7.2.2. `None` on GREASE-only ECH.
    pub(crate) sender: Option<SenderContext>,
    /// Symmetric suite advertised in CH1-outer's
    /// `encrypted_client_hello`. CH2-outer MUST echo the same. `None`
    /// on GREASE-only ECH.
    pub(crate) sym: Option<HpkeSymCipherSuite>,
    /// `config_id` selected for CH1's HPKE setup. CH2-outer echoes it.
    pub(crate) config_id: Option<u8>,
    /// CH1-inner's `random`, used both as the IKM for verifying the
    /// HRR ECH confirmation signal (draft §7.2.1) and for the SH
    /// signal (§7.2). `None` on GREASE-only ECH.
    pub(crate) inner_ch1_random: Option<[u8; 32]>,
    /// `maximum_name_length` from the selected `ECHConfig.contents`,
    /// needed to re-pad CH2-inner identically on the HRR retry path.
    /// `None` on GREASE-only ECH.
    pub(crate) maximum_name_length: Option<u8>,
    /// CH1-outer's `random`. draft-ietf-tls-esni-22 §6.1: the client MUST
    /// generate a fresh `ClientHelloOuter.random`, independent of
    /// `ClientHelloInner.random` (`client_random`); RFC 8446 §4.1.2 then
    /// requires CH2-outer to reuse it on the HRR retry path.
    pub(crate) outer_random: [u8; 32],
    /// `true` once the live transcript has been swapped from CH1-outer
    /// to the inner sequence. Set by the HRR retry path when the HRR's
    /// `encrypted_client_hello` confirmation signal validates; the SH
    /// processing then knows to hash the SH-with-zero-tail against the
    /// live transcript via `hash_with_appended` instead of recomputing
    /// from `inner_ch_bytes` (which alone wouldn't include the HRR or
    /// CH2-inner messages the SH binds to).
    pub(crate) inner_transcript_swapped: bool,
    /// The `ECHConfig.public_name` the outer CH used as its SNI. On ECH
    /// rejection the handshake continues under the *outer* identity, so
    /// the server certificate is verified against this name — not the
    /// inner (real) `server_name` — per draft-ietf-tls-esni-22 §6.1.6.
    pub(crate) outer_public_name: String,
    /// `retry_configs` bytes lifted from the server's
    /// `EncryptedExtensions` on rejection (draft §6.1.6 / §7.1). They are
    /// NOT surfaced to the caller at EE time: EncryptedExtensions is only
    /// handshake-traffic protected, so an active attacker could plant
    /// configs of its own. The bytes are held here until the server's
    /// CertificateVerify + Finished authenticate the `public_name`
    /// identity, and only then surfaced via [`Error::EchRejected`].
    pub(crate) retry_configs: Option<Vec<u8>>,
}

/// What the client learnt about ECH from the server's ServerHello.
/// `Accepted` means the SH accept-confirmation signal matched (the
/// real-ECH transcript is in use); `Rejected` means it didn't (the
/// handshake continues under the outer transcript and the EE may
/// carry `retry_configs`).
#[cfg(feature = "ech")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EchOutcome {
    Accepted,
    Rejected,
}

/// One PSK offered in the ClientHello, retained so the client can verify
/// the server's selection and seed the key schedule when it is accepted.
struct OfferedPsk {
    /// The identity on the wire: the session ticket, or the external PSK's
    /// identity.
    identity: Vec<u8>,
    /// The PSK bytes (derived from a prior session's
    /// `resumption_master_secret`, or provisioned out of band), wiped when
    /// the connection drops.
    psk: Zeroizing<Vec<u8>>,
    /// The hash function the PSK goes with: the original session's cipher
    /// suite's, or the one the external PSK was provisioned for.
    hash: HashAlg,
    /// `true` for an external PSK (RFC 8446 §4.2.11): its
    /// `obfuscated_ticket_age` is 0 and its binder is keyed under
    /// `binder_label`.
    external: bool,
    /// The binder key's label: `"res binder"` for the ticket, the
    /// [`ExternalPsk::binder_label`] otherwise.
    binder_label: &'static [u8],
}

/// Cap on the external PSKs one ClientHello offers. Each identity rides in
/// the hello with a binder, and a server tries them in order.
const MAX_OFFERED_EXTERNAL_PSKS: usize = 8;

/// A `NewSessionTicket` received from the server, exposed for inspection and
/// (eventually) PSK-based resumption.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ReceivedSessionTicket {
    /// Lifetime hint in seconds (RFC 8446 §4.6.1 caps at 7 days = 604800).
    pub lifetime_seconds: u32,
    /// Randomizer added to the obfuscated ticket age.
    pub age_add: u32,
    /// Per-ticket nonce used by `HKDF-Expand-Label(rms, "resumption", nonce)`
    /// to derive the PSK.
    pub nonce: Vec<u8>,
    /// Opaque ticket bytes — re-presented unchanged on resume.
    pub ticket: Vec<u8>,
    /// `max_early_data_size` from the `early_data` extension, when present.
    /// Cap on bytes the client may send under the 0-RTT key on a resumed
    /// connection.
    pub max_early_data_size: Option<u32>,
}

impl ReceivedSessionTicket {
    fn from_wire(nst: NstWire) -> Result<Self, Error> {
        // RFC 8446 §4.6.1 caps the lifetime at 7 days.
        const MAX_LIFETIME: u32 = 7 * 24 * 60 * 60;
        if nst.ticket_lifetime > MAX_LIFETIME {
            return Err(Error::Decode);
        }
        // Look up an optional early_data extension (type 0x002a).
        let mut max_early_data_size = None;
        for (ty, body) in &nst.extensions {
            if ty.0 == 0x002a {
                if body.len() != 4 {
                    return Err(Error::Decode);
                }
                let v = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                max_early_data_size = Some(v);
            }
        }
        Ok(ReceivedSessionTicket {
            lifetime_seconds: nst.ticket_lifetime,
            age_add: nst.ticket_age_add,
            nonce: nst.ticket_nonce,
            ticket: nst.ticket,
            max_early_data_size,
        })
    }
}

impl ClientConnection {
    /// The negotiated cipher suite's wire identifier (e.g. `0x1301` for
    /// `TLS_AES_128_GCM_SHA256`), available once the `ServerHello` has been
    /// processed.
    pub fn negotiated_cipher_suite(&self) -> Option<u16> {
        self.suite.map(|s| s.suite.0)
    }

    /// The IANA name of the negotiated cipher suite, if known.
    pub fn negotiated_cipher_suite_name(&self) -> Option<&'static str> {
        self.negotiated_cipher_suite().map(|id| match id {
            0x1301 => "TLS_AES_128_GCM_SHA256",
            0x1302 => "TLS_AES_256_GCM_SHA384",
            _ => "UNKNOWN",
        })
    }

    /// The negotiated protocol version string (always `"TLSv1.3"` here),
    /// available once the `ServerHello` has been processed.
    pub fn protocol_version(&self) -> Option<&'static str> {
        self.suite.map(|_| "TLSv1.3")
    }

    /// The server's certificate chain in wire order (DER), leaf first — or
    /// its bare `SubjectPublicKeyInfo` when raw public keys were negotiated
    /// (RFC 7250). Empty until the server has proven, with the signature of
    /// its `CertificateVerify`, that it holds the leaf's key: a chain that
    /// merely validates is public data. Also empty on a resumed handshake,
    /// which carries no certificate, and after a handshake that failed.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        // `peer_signature_scheme` is set by the signature that verified.
        let proven = self.peer_signature_scheme.is_some() && self.state != State::Closed;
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

    /// DER bytes of the OCSP response stapled by the peer on the leaf
    /// `CertificateEntry`'s per-cert `status_request` extension (RFC 6066
    /// §8 + RFC 8446 §4.4.2.1). Already validated against the chain when
    /// `verify_certificates` was enabled. `None` when the server did not
    /// staple.
    pub fn peer_ocsp_response(&self) -> Option<&[u8]> {
        self.peer_ocsp_response.as_deref()
    }

    /// The most recent `NewSessionTicket` received from the server, if any.
    /// Real-world servers (Cloudflare, Google, …) commonly send one or more
    /// post-handshake; the most recent is retained.
    pub fn last_session_ticket(&self) -> Option<&ReceivedSessionTicket> {
        self.last_ticket.as_ref()
    }

    /// Moves out the latest [`StoredSession`] suitable for PSK resumption on
    /// the next connection to the same server. Returns `None` if no ticket
    /// was received from the peer (or has already been taken).
    ///
    /// Combine with [`ClientConfig::with_session`] to drive resumption:
    /// store the value in your session cache, then pass it back at the start
    /// of the next handshake.
    pub fn take_session(&mut self) -> Option<StoredSession> {
        self.stored_session.take()
    }

    /// Whether the server accepted our resumption offer in the
    /// just-completed handshake. Always `false` for a fresh connection;
    /// `true` only when `ClientConfig::with_session` was used and the server
    /// selected that PSK — an external PSK resumes nothing (see
    /// [`external_psk_identity`](Self::external_psk_identity)).
    pub fn psk_accepted(&self) -> bool {
        self.psk_accepted && self.external_psk_identity.is_none()
    }

    /// The key-exchange mode of the PSK the server selected (RFC 8446
    /// §4.2.9); `None` when it selected none.
    pub fn psk_key_exchange_mode(&self) -> Option<PskKeyExchangeMode> {
        self.psk_mode
    }

    /// The identity of the external PSK the server selected, if any.
    pub fn external_psk_identity(&self) -> Option<&[u8]> {
        self.external_psk_identity.as_deref()
    }

    /// Whether the server accepted our 0-RTT offer (`early_data` extension
    /// in EncryptedExtensions). Always `false` before the handshake.
    pub fn early_data_accepted(&self) -> bool {
        self.early_data_accepted
    }

    /// The key-exchange group of the server's `key_share`, once the
    /// ServerHello has been processed.
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        self.negotiated_group
    }

    /// Whether this client offered 0-RTT data in its first ClientHello
    /// (RFC 8446 §4.2.10), accepted or not.
    // Deliberately not the `early_data_offered` field: that one is live
    // state a HelloRetryRequest clears; the sticky record is what a caller
    // asking after the handshake wants.
    #[allow(clippy::misnamed_getters)]
    pub fn early_data_offered(&self) -> bool {
        self.early_data_was_offered
    }

    /// `true` once a HelloRetryRequest has been processed (RFC 8446 §4.1.4).
    pub fn hello_retry_request_seen(&self) -> bool {
        self.hrr_processed
    }

    /// Number of post-handshake `KeyUpdate` messages received from the server.
    pub fn peer_key_updates(&self) -> u32 {
        self.peer_key_updates
    }

    /// Number of `KeyUpdate` messages this client has sent (explicit
    /// [`request_key_update`](Self::request_key_update) calls and the
    /// automatic pre-limit rekeys alike).
    pub fn sent_key_updates(&self) -> u32 {
        self.sent_key_updates
    }

    /// RFC 8879: the `CertificateCompressionAlgorithm` the server's
    /// `CompressedCertificate` used, or `None` when it sent a plain
    /// `Certificate` (or no certificate at all).
    #[cfg(feature = "cert-compression")]
    pub fn peer_cert_compression(&self) -> Option<u16> {
        self.peer_cert_compression
    }

    /// RFC 8879: the `CertificateCompressionAlgorithm` this client
    /// compressed its own mTLS `Certificate` with, or `None` when it went
    /// out uncompressed (or was never requested).
    #[cfg(feature = "cert-compression")]
    pub fn own_cert_compression(&self) -> Option<u16> {
        self.own_cert_compression
    }

    /// Test hook: the algorithm IDs the server's `CertificateRequest`
    /// advertised in `compress_certificate` (RFC 8879).
    #[cfg(all(test, feature = "cert-compression"))]
    pub(crate) fn cr_cert_compression_algorithms(&self) -> &[u16] {
        &self.cr_cert_compression_algorithms
    }

    /// RFC 7250: the negotiated `server_certificate_type` (`0` = X.509, the
    /// default; `2` = RawPublicKey).
    pub fn negotiated_server_cert_type(&self) -> u8 {
        self.negotiated_server_cert_type
    }

    /// RFC 7250: the negotiated `client_certificate_type` for the client's
    /// own mTLS identity (`0` = X.509, the default; `2` = RawPublicKey).
    pub fn negotiated_client_cert_type(&self) -> u8 {
        self.negotiated_client_cert_type
    }

    /// RFC 8449: `true` when the server echoed `record_size_limit`, so both
    /// sides are bound to the negotiated limits.
    pub fn record_size_limit_negotiated(&self) -> bool {
        self.record_size_limit_negotiated
    }

    /// The ALPN protocol the server selected, if any (e.g. `b"h2"`).
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_negotiated.as_deref()
    }

    /// The client random sent in the ClientHello. Exposed for keylogfile
    /// output (NSS SSLKEYLOGFILE format keys each line by client random).
    pub fn client_random(&self) -> [u8; 32] {
        self.client_random
    }

    /// Test hook: whether any handshake-phase secret is still held. `false`
    /// once the handshake has completed (see `drop_handshake_secrets`).
    #[cfg(test)]
    pub(crate) fn holds_handshake_secrets(&self) -> bool {
        self.ks.is_some()
            || self.client_hs_secret.is_some()
            || self.server_hs_secret.is_some()
            || self.cets.is_some()
            || self.deferred_client_hs_secret.is_some()
    }

    /// `client_application_traffic_secret_0`, available after the handshake
    /// completes.
    pub fn client_application_traffic_secret_0(&self) -> Option<Vec<u8>> {
        self.client_app_secret
            .as_ref()
            .map(|s| s.as_slice().to_vec())
    }

    /// `server_application_traffic_secret_0`, available after the handshake
    /// completes.
    pub fn server_application_traffic_secret_0(&self) -> Option<Vec<u8>> {
        self.server_app_secret
            .as_ref()
            .map(|s| s.as_slice().to_vec())
    }

    /// `exporter_master_secret`, available after the handshake completes.
    pub fn exporter_master_secret(&self) -> Option<Vec<u8>> {
        self.exporter_secret.as_ref().map(|s| s.as_slice().to_vec())
    }

    /// TLS 1.3 application-layer Exporter (RFC 8446 §7.5 / RFC 5705).
    /// Derives `out.len()` bytes from the `exporter_master_secret` under
    /// `(label, context)`. Returns `Err(InappropriateState)` before the
    /// handshake completes.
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
}

impl ClientConnection {
    /// Emits a handshake message at the right encryption level for the
    /// current [`EngineMode`].
    ///
    /// In TLS / DTLS mode this is the legacy
    /// `self.core.emit_handshake(msg)` — the transcript is updated and the
    /// bytes are framed into a record.
    ///
    /// In QUIC mode the bytes are surfaced to the QUIC layer via
    /// [`QuicHooks::on_handshake_data`] tagged with `level`, and the
    /// transcript is fed with the same bytes — but no record is produced
    /// (RFC 9001 §4.1.1). The transcript update MUST happen on both paths
    /// or the `Finished` MAC will not agree between peers.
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
            // QUIC carries the bytes in CRYPTO frames; we only need to feed
            // the transcript here.
            self.core.transcript_only(&msg);
        } else {
            self.core.emit_handshake(msg);
        }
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
    /// state machine. Mirrors `read_tls` + `process_new_packets` on the
    /// TLS side.
    ///
    /// Every message is checked against the encryption level its state
    /// expects (RFC 9001 §4.1.3: ServerHello at Initial, EncryptedExtensions
    /// through Finished at Handshake, post-handshake messages at 1-RTT); a
    /// message at the wrong level, or a level change in the middle of a
    /// message, is `unexpected_message`.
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
            self.fail(&e);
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
            State::WaitServerHello => Level::Initial,
            State::WaitEncryptedExtensions
            | State::WaitCertificate
            | State::WaitCertificateVerify
            | State::WaitFinished
            | State::AwaitingCertVerifySignature => Level::Handshake,
            State::Connected | State::Closed => Level::OneRtt,
        }
    }

    /// Starts a client handshake to `server_name`, emitting the `ClientHello`.
    /// `rng` supplies the ephemeral key shares and the client random. Offers all
    /// supported cipher suites and both key-exchange groups.
    ///
    /// Errors with [`Error::NoUsableCipherSuites`] when a non-empty
    /// [`ClientConfig::cipher_suites`] restriction excludes every TLS 1.3
    /// suite — failing closed at construction instead of silently widening
    /// the offer back to the defaults — and with [`Error::IllegalParameter`]
    /// when `server_name` or an ALPN protocol cannot be encoded (see
    /// `check_client_names`).
    pub fn new<R: RngCore>(
        config: ClientConfig,
        server_name: &str,
        rng: &mut R,
    ) -> Result<Self, Error> {
        const DEFAULT_SUITES: [CipherSuite; 3] = [
            CipherSuite::AES_128_GCM_SHA256,
            CipherSuite::AES_256_GCM_SHA384,
            CipherSuite::CHACHA20_POLY1305_SHA256,
        ];
        // A version-spanning client (`offer_tls12`) advertises the TLS 1.2
        // ECDHE-AEAD suites after the 1.3 trio, so a 1.2-only server can pick
        // one. A 1.3 server ignores them. Both pass through the same
        // `cipher_suites` restriction filter. Real ECH never offers 1.2 (see
        // `new_with_offer_inner`), so it keeps the 1.3-only suite list.
        let suites = if config.offer_tls12 && !config_wants_real_ech(&config) {
            let mut available: Vec<CipherSuite> = DEFAULT_SUITES.to_vec();
            available.extend(super::SUITES_12.iter().map(|p| p.suite));
            #[cfg(feature = "tls-legacy")]
            if config.offer_legacy {
                available.extend(
                    crate::tls::crypto::cbc_rec::LEGACY_CBC_SUITES
                        .iter()
                        .map(|p| p.suite),
                );
            }
            super::select_offered_suites(&config.cipher_suites, &available)?
        } else {
            super::select_offered_suites(&config.cipher_suites, &DEFAULT_SUITES)?
        };
        let groups = select_offered_groups(&config.groups)?;
        Self::new_with_offer_inner(
            config,
            server_name,
            rng,
            &suites,
            &groups,
            &[],
            super::super::quic_hooks::EngineMode::Tls,
            None,
        )
    }

    /// Like [`new`](Self::new) but with an explicit cipher-suite and
    /// key-exchange-group offer, letting callers (and tests) drive a specific
    /// negotiation outcome.
    ///
    /// Test / fuzz driver only: it panics where [`new`](Self::new) errors —
    /// a real-ECH config the client cannot seal against
    /// ([`Error::EchConfigUnusable`]). Production paths construct through
    /// `new` / [`new_for_quic`](Self::new_for_quic), which surface it.
    pub(crate) fn new_with_offer<R: RngCore>(
        config: ClientConfig,
        server_name: &str,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
    ) -> Self {
        Self::new_with_offer_inner(
            config,
            server_name,
            rng,
            suites,
            groups,
            &[],
            super::super::quic_hooks::EngineMode::Tls,
            None,
        )
        .expect("ClientConnection::new_with_offer: real ECH configured but unusable")
    }

    /// Like [`new_with_offer`] but only includes `key_share` entries for the
    /// groups listed in `share_groups` (a subset of `groups`). Lets a test
    /// drive a deployment where the client advertises more groups in
    /// `supported_groups` than it ships shares for — the configuration HRR
    /// exists to fix. Empty `share_groups` is equivalent to
    /// [`new_with_offer`] (share for every offered group, or the default
    /// shares for the default offer).
    #[cfg(test)]
    pub(crate) fn new_with_offer_partial_shares<R: RngCore>(
        config: ClientConfig,
        server_name: &str,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        share_groups: &[NamedGroup],
    ) -> Self {
        Self::new_with_offer_inner(
            config,
            server_name,
            rng,
            suites,
            groups,
            share_groups,
            super::super::quic_hooks::EngineMode::Tls,
            None,
        )
        .expect("ClientConnection::new_with_offer_partial_shares: real ECH configured but unusable")
    }

    /// QUIC-mode constructor (RFC 9001). The engine runs the same TLS 1.3
    /// state machine but:
    ///
    /// * surfaces every handshake message to `hooks` tagged by encryption
    ///   level (`Initial` for `ClientHello`, `Handshake` for `Finished` /
    ///   mTLS `Certificate` / `CertificateVerify`);
    /// * surfaces every traffic-secret derivation to `hooks`;
    /// * never emits a `ChangeCipherSpec` record (RFC 9001 §8.4);
    /// * never installs a record-layer crypter — the QUIC layer holds the
    ///   AEAD state per encryption level instead;
    /// * emits a `quic_transport_parameters` (0x0039, RFC 9001 §8.2)
    ///   extension in the outgoing ClientHello carrying
    ///   `hooks.our_transport_params()`.
    ///
    /// Phase 4+ wires this into [`crate::quic::QuicConnection`]; the engine
    /// itself never holds onto network state.
    ///
    /// Errors like [`new`](Self::new) does: a real-ECH config the client
    /// cannot seal against is [`Error::EchConfigUnusable`], raised before
    /// any Initial-level bytes exist.
    // Used by the QUIC engine path (lands in Phase 4); silent otherwise.
    #[allow(dead_code)]
    pub(crate) fn new_for_quic<R: RngCore>(
        config: ClientConfig,
        server_name: &str,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        hooks: super::super::quic_hooks::BoxedHooks,
    ) -> Result<Self, Error> {
        Self::new_with_offer_inner(
            config,
            server_name,
            rng,
            suites,
            groups,
            &[],
            super::super::quic_hooks::EngineMode::Quic,
            Some(hooks),
        )
    }

    /// Inner constructor shared by [`new_with_offer`] (TLS / DTLS mode) and
    /// [`new_for_quic`] (QUIC mode). The only differences observable from
    /// the body below are:
    ///
    /// * the seeded `engine_mode` and `hooks` fields, and
    /// * a `quic_transport_parameters` extension is appended to the
    ///   outgoing ClientHello whenever `engine_mode == Quic`.
    ///
    /// Fails closed (nothing is emitted) when the config asks for real ECH
    /// that cannot be sealed — see [`seal_real_ech_on_ch1`].
    #[allow(clippy::too_many_arguments)] // 8 small args, splitting the seam adds no clarity
    fn new_with_offer_inner<R: RngCore>(
        config: ClientConfig,
        server_name: &str,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        share_groups: &[NamedGroup],
        engine_mode: super::super::quic_hooks::EngineMode,
        hooks: Option<super::super::quic_hooks::BoxedHooks>,
    ) -> Result<Self, Error> {
        super::common::check_client_names(server_name, &config.alpn_protocols)?;
        // An explicit `share_groups` (test drivers) wins; otherwise the
        // configured `key_share_groups`, then the default shares.
        let configured_shares = config.key_share_groups.clone();
        let share_groups = if !share_groups.is_empty() {
            share_groups
        } else if !configured_shares.is_empty() {
            configured_shares.as_slice()
        } else if config.groups.is_empty() && groups == DEFAULT_GROUPS {
            // The default offer: shares for the usual groups only (see
            // `DEFAULT_SHARE_GROUPS`). An explicit offer gets a share for
            // every group in it — the caller chose them.
            &DEFAULT_SHARE_GROUPS[..]
        } else {
            &[][..]
        };
        let x25519 = X25519PrivateKey::generate(rng);
        let p256 = BoxedEcdhPrivateKey::generate(CurveId::P256, rng);
        let p384 = BoxedEcdhPrivateKey::generate(CurveId::P384, rng);
        // Drawing a scalar is cheap (the public point is only computed when
        // a share is built), so the keys of every group exist up front and
        // a HelloRetryRequest needs no RNG.
        let p521 = BoxedEcdhPrivateKey::generate(CurveId::P521, rng);
        // The ML-KEM keys are derived from these seeds when a share first
        // needs them (`mlkem768` / `mlkem1024`): FIPS 203 keygen costs 20
        // and 32 µs, which a hello that only shares X25519 never pays.
        let mut mlkem_seeds = Zeroizing::new([0u8; 128]);
        rng.fill_bytes(&mut mlkem_seeds[..]);
        // Seed for the RFC 7919 FFDHE exponents (`kex::ffdhe_key`), drawn
        // only when an FFDHE group is offered so that the default offer's
        // RNG consumption is unchanged; the keys themselves are derived when
        // a share first needs one.
        let mut ffdhe_seed = Zeroizing::new([0u8; 32]);
        if groups.iter().any(|g| kex::is_ffdhe(*g)) {
            rng.fill_bytes(&mut ffdhe_seed[..]);
        }
        // Whether this ClientHello also offers TLS 1.2 (set by the
        // version-spanning client front-end via `ClientConfig::offer_tls12`).
        // Captured before `config` is moved into the struct below.
        let offer_tls12 = config.offer_tls12;
        let mut random: Random = [0u8; 32];
        rng.fill_bytes(&mut random);
        // Private seed for the ECH GREASE HKDF expansion (see the
        // `ech_grease_seed` field). Drawn alongside the CH random so
        // both share the same RNG provenance but the seed is never
        // exposed on the wire.
        #[cfg(feature = "ech")]
        let mut ech_grease_seed = [0u8; 32];
        #[cfg(feature = "ech")]
        rng.fill_bytes(&mut ech_grease_seed);

        // RFC 8446 §4.6.1 / §2.2: a stored session is scoped to the server
        // it was issued by and to its advertised lifetime. Offering a PSK
        // also means the resumed handshake carries no certificate at all, so
        // a session must never be presented to a different name than the one
        // whose certificate authenticated it, nor after it has expired. Drop
        // the offer (the handshake then proceeds as a full one) when:
        //
        //  * the requested `server_name` differs from the stored one
        //    (ASCII-case-insensitive, as host names are),
        //  * a clock is available and `received_at + lifetime_seconds` has
        //    passed, or
        //  * the ticket is too large to fit a ClientHello at all
        //    (see `MAX_SESSION_TICKET_LEN`).
        let mut config = config;
        if let Some(session) = config.session.as_ref() {
            let now = config
                .verification_time
                .clone()
                .or_else(system_now)
                .map(|t| t.to_unix());
            let expired = now.is_some_and(|now| {
                now.saturating_sub(session.received_at.to_unix())
                    > u64::from(session.lifetime_seconds)
            });
            // A session minted without certificate verification proves
            // nothing about who the peer is; resuming it under a config that
            // *does* verify would silently inherit that weaker context (the
            // resumed handshake sends no certificate to check).
            let weaker_verification = config.verify_certificates && !session.verify_certificates;
            if !session.server_name.eq_ignore_ascii_case(server_name)
                || expired
                || weaker_verification
                || session.ticket.len() > MAX_SESSION_TICKET_LEN
            {
                config.session = None;
            }
        }

        // Real ECH and PSKs are not wired together yet
        // (`seal_real_ech_on_ch1` refuses to seal when a PSK is offered).
        // ECH must win that conflict: it exists to keep `server_name` off the
        // wire, whereas the ticket only saves a certificate round trip — so
        // drop the session (and the external PSKs) and run a full, sealed
        // handshake instead.
        if config_wants_real_ech(&config) {
            config.session = None;
            config.external_psks.clear();
        }
        // RFC 8446 §4.2.9: a PSK is only usable in an advertised mode. With
        // none allowed there is nothing to offer.
        if config.psk_modes.is_empty() {
            config.session = None;
            config.external_psks.clear();
        }

        // draft-ietf-tls-esni-22 §6.1 / §6.1.7: a real-ECH client never
        // offers TLS 1.2, not even in the outer hello. The inner hello cannot
        // offer it (§6.1), so a 1.2 ServerHello can only answer the outer
        // one — and the downgraded `ClientConnection12` knows nothing about
        // ECH: it would authenticate the server as the *inner* name and hand
        // back a usable connection with ECH silently dropped, where the draft
        // requires authenticating as `public_name` and aborting with
        // `ech_required`. With 1.2 off the table a conformant server answers
        // in 1.3, and `on_server_hello` refuses a 1.2 selection outright.
        let real_ech = config_wants_real_ech(&config);
        let offer_tls12 = offer_tls12 && !real_ech;

        // RFC 5077 §3.4: a TLS 1.2 ticket rides only on a hello that offers
        // 1.2, and goes with a fresh random `session_id` whose echo tells the
        // downgraded engine the server resumed. Real ECH keeps the offer off
        // (above) for the same reason as the 1.3 session: the sealed hello
        // must not be traded for a ticket.
        let now = config.verification_time.clone().or_else(system_now);
        if !offer_tls12
            || config.tls12_session.as_ref().is_some_and(|s| {
                s.ticket.len() > MAX_SESSION_TICKET_LEN
                    || !s.usable_for(server_name, config.verify_certificates, now)
            })
        {
            config.tls12_session = None;
        }
        let legacy_session_id = if config.tls12_session.is_some() {
            let mut sid = alloc::vec![0u8; 32];
            rng.fill_bytes(&mut sid);
            sid
        } else {
            Vec::new()
        };

        // If resuming, restrict the TLS 1.3 cipher-suite offer to suites whose
        // hash matches the session's. The PSK binder and handshake key
        // schedule are tied to that hash. TLS 1.2 suites (no 1.3 hash) stay:
        // a version-spanning hello still lets a 1.2-only server negotiate.
        let session_hash = config.session.as_ref().map(|s| s.cipher_suite_hash);
        let effective_suites: Vec<CipherSuite> = match session_hash {
            Some(h) => suites
                .iter()
                .copied()
                .filter(|s| suite_hash(*s).is_none_or(|sh| sh == h))
                .collect(),
            None => suites.to_vec(),
        };

        let mut conn = ClientConnection {
            core: ConnectionCore::new(),
            config,
            server_name: String::from(server_name),
            state: State::WaitServerHello,
            pending_flight: None,
            received_close_notify: false,
            handshake_completed: false,
            ec_eph: Some(EcEphemerals {
                x25519,
                p256,
                p384,
                p521,
            }),
            mlkem: None,
            mlkem1024: None,
            mlkem_seeds,
            ffdhe_seed,
            ffdhe: Vec::new(),
            key_shares: Vec::new(),
            client_random: random,
            offered_suites: effective_suites.clone(),
            offered_groups: groups.to_vec(),
            ch1_share_groups: groups
                .iter()
                .copied()
                .filter(|g| share_groups.is_empty() || share_groups.contains(g))
                .filter(|g| SUPPORTED_GROUPS.contains(g))
                .collect(),
            hrr_processed: false,
            negotiated_group: None,
            peer_key_updates: 0,
            sent_key_updates: 0,
            #[cfg(feature = "cert-compression")]
            cr_cert_compression_algorithms: Vec::new(),
            #[cfg(feature = "cert-compression")]
            own_cert_compression: None,
            #[cfg(feature = "cert-compression")]
            peer_cert_compression: None,
            hrr_selected_group: None,
            hrr_selected_suite: None,
            suite: None,
            ks: None,
            client_hs_secret: None,
            server_hs_secret: None,
            client_app_secret: None,
            server_app_secret: None,
            exporter_secret: None,
            cert_chain: Vec::new(),
            stapled_crls: crate::tls::pki::CrlStore::new(),
            peer_ocsp_response: None,
            negotiated_server_cert_type: 0, // X.509 default per RFC 7250.
            negotiated_client_cert_type: 0,
            leaf_key: None,
            peer_signature_scheme: None,
            last_ticket: None,
            alpn_negotiated: None,
            record_size_limit_negotiated: false,
            psk_offered: Vec::new(),
            psk_mode: None,
            external_psk_identity: None,
            psk_accepted: false,
            handshake_start: system_now(),
            stored_session: None,
            rms: None,
            early_data_offered: false,
            early_data_was_offered: false,
            early_data_accepted: false,
            cets: None,
            early_data_suite: None,
            deferred_client_hs_secret: None,
            cert_request_received: false,
            cr_signature_algorithms: Vec::new(),
            offer_tls12,
            legacy_session_id,
            downgrade_to_tls12: false,
            consecutive_key_updates: 0,
            sent_client_hello: Vec::new(),
            engine_mode,
            hooks,
            peer_quic_params_seen: false,
            quic_rx_level: None,
            #[cfg(feature = "ech")]
            ech_state: None,
            #[cfg(feature = "ech")]
            ech_grease_seed,
        };
        // Remember the offered PSKs so we can seed the schedule when the
        // server selects one in SH: the session first (identity 0, the one
        // any early data is keyed under), then the external PSKs whose hash
        // goes with a suite of this offer (RFC 8446 §4.2.11: the server can
        // only select a PSK together with a suite of its hash).
        if let Some(session) = conn.config.session.as_ref() {
            conn.psk_offered.push(OfferedPsk {
                identity: session.ticket.clone(),
                psk: session.psk.clone(),
                hash: session.cipher_suite_hash,
                external: false,
                binder_label: b"res binder",
            });
        }
        for psk in conn
            .config
            .external_psks
            .iter()
            .filter(|p| {
                effective_suites
                    .iter()
                    .any(|s| suite_hash(*s) == Some(p.hash()))
            })
            .take(MAX_OFFERED_EXTERNAL_PSKS)
        {
            conn.psk_offered.push(OfferedPsk {
                identity: psk.identity().to_vec(),
                psk: psk.secret().clone(),
                hash: psk.hash(),
                external: true,
                binder_label: psk.binder_label(),
            });
        }
        if let Some(session) = conn.config.session.as_ref() {
            // 0-RTT is keyed under the suite that issued the ticket, so it
            // can only be offered when that suite is still in our offer.
            if matches!(session.max_early_data_size, Some(n) if n > 0)
                && effective_suites.contains(&CipherSuite(session.cipher_suite))
            {
                conn.early_data_offered = true;
                conn.early_data_was_offered = true;
            }
        }
        // The shares CH1 carries, computed once for every build below (the
        // ECH inner, outer and GREASE hellos all carry the same bytes).
        conn.prepare_key_shares(groups, share_groups);
        // draft-ietf-tls-esni-22 §6: if the client is configured for
        // Real ECH (Some(EchClient { mode: Real(list) })), seal an inner
        // CH under HPKE and emit the outer CH as the wire ClientHello —
        // or fail the construction if that is impossible (an unusable
        // config list, a seal failure): the real `server_name` never
        // goes out in the clear from a client configured to hide it.
        // Otherwise build the plain (possibly GREASE) ClientHello via
        // build_client_hello with `ech_override = None`.
        #[cfg(feature = "ech")]
        let ech_sealed: Option<EchSealOutput> = seal_real_ech_on_ch1(
            &conn,
            random,
            &effective_suites,
            groups,
            share_groups,
            server_name,
            rng,
        )?;

        #[cfg(feature = "ech")]
        let hello = match ech_sealed {
            Some(EchSealOutput {
                outer_ch,
                inner_ch_bytes,
                sender,
                sym,
                config_id,
                inner_ch1_random,
                maximum_name_length,
                public_name,
                outer_random,
            }) => {
                conn.ech_state = Some(ClientEchState {
                    inner_ch_bytes,
                    outcome: None,
                    sender: Some(sender),
                    sym: Some(sym),
                    config_id: Some(config_id),
                    inner_ch1_random: Some(inner_ch1_random),
                    maximum_name_length: Some(maximum_name_length),
                    inner_transcript_swapped: false,
                    outer_public_name: public_name,
                    retry_configs: None,
                    outer_random,
                });
                outer_ch
            }
            // Fields that fit on their own (a long ALPN list, a ticket, the
            // key shares) can still add up to an extension block past the
            // wire limit: an error, like every other unusable configuration.
            None => conn.build_client_hello(
                random,
                String::from(server_name),
                &effective_suites,
                groups,
                share_groups,
                &[],
                None,
                None,
            )?,
        };
        #[cfg(not(feature = "ech"))]
        let hello = conn.build_client_hello(
            random,
            String::from(server_name),
            &effective_suites,
            groups,
            share_groups,
            &[],
            None,
            None,
        )?;

        // Pre-set the transcript alg so the CH update settles the
        // ClientEarlyTrafficSecret derivation below at the right hash.
        if conn.early_data_offered
            && let Some(session) = conn.config.session.as_ref()
        {
            conn.core.transcript.set_alg(session.cipher_suite_hash);
        }
        // Retain the exact emitted ClientHello bytes so a TLS 1.2 downgrade can
        // seed the 1.2 engine's transcript with them (the 1.2 server hashed
        // these same bytes).
        conn.sent_client_hello = hello.clone();
        // RFC 9001 §4.1.4: ClientHello rides at the Initial encryption level
        // in QUIC; in TLS / DTLS mode this just goes into the record stream.
        conn.emit_handshake_at(super::super::quic_hooks::Level::Initial, hello);

        // 0-RTT: install the client-early-traffic write key so the caller
        // can stream early data right after this constructor returns. The
        // secret is derived from `EarlySecret = HKDF-Extract(0, PSK)` and
        // `Hash(ClientHello)`. The cipher suite is the one we offered (a
        // single hash-matched suite is in effective_suites when the session
        // is set).
        if conn.early_data_offered
            && let (Some(psk_state), Some(session_suite)) = (
                conn.psk_offered.first().filter(|p| !p.external),
                conn.config.session.as_ref().map(|s| s.cipher_suite),
            )
            // RFC 8446 §4.6.1: the early-data keys come from the *stored
            // session's* suite. Deriving them from whatever suite happens to
            // lead our offer would key the 0-RTT records under a suite the
            // server may never select.
            && let Some(suite) = lookup_suite(CipherSuite(session_suite))
        {
            let ks = KeySchedule::with_psk(psk_state.hash, &psk_state.psk);
            let th = conn.core.transcript.current_hash();
            let cets = ks.client_early_traffic_secret(th.as_slice());
            if let Some(kl) = conn.config.key_log.as_ref() {
                kl.log(
                    "CLIENT_EARLY_TRAFFIC_SECRET",
                    &conn.client_random,
                    cets.as_slice(),
                );
            }
            // RFC 9001 §4.1.1: the client-early-traffic secret keys 0-RTT
            // packets in QUIC's Application PN space at the EarlyData level.
            conn.notify_traffic_secret(
                super::super::quic_hooks::Level::EarlyData,
                super::super::quic_hooks::Direction::Tx,
                cets.as_slice(),
            );
            if !conn.skip_record_keys() {
                conn.core.set_write(suite.crypter(&cets));
            }
            conn.cets = Some(cets);
            conn.early_data_suite = Some(suite.suite);
        }
        Ok(conn)
    }

    /// Builds a ClientHello. If `share_only` is non-empty, only those groups
    /// get a `key_share` entry (used for HRR retry, where the server picked a
    /// specific group); if empty, all `groups` get one. `extra_extensions`
    /// (typically the HRR-supplied `cookie`) are appended verbatim.
    ///
    /// When `self.psk_offered` is non-empty (a resumption ticket and/or
    /// external PSKs), also adds a `pre_shared_key` extension whose binders
    /// are computed over the truncated ClientHello and patched in place. The
    /// returned bytes are ready to emit to the wire and to feed to the
    /// transcript.
    ///
    /// `hrr_transcript` is `None` for the first ClientHello and `Some(bytes)`
    /// when building the retry ClientHello after a HelloRetryRequest, where
    /// `bytes` is the running transcript at that point —
    /// `message_hash(Hash(CH1)) ‖ HRR` (RFC 8446 §4.4.1). It changes two
    /// things (§4.1.4): the `early_data` extension is omitted (0-RTT is not
    /// permitted after an HRR, §4.2.10), and the PSK binder is computed
    /// over `Transcript-Hash(bytes ‖ truncated CH2)` instead of
    /// `Transcript-Hash(truncated CH1)` (§4.2.11.2).
    #[allow(clippy::too_many_arguments)]
    fn build_client_hello(
        &self,
        random: Random,
        server_name: String,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        share_only: &[NamedGroup],
        extra_extensions: &[crate::tls::codec::RawExtension],
        ech_override: Option<&[u8]>,
        hrr_transcript: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        // Without the `ech` feature there's no place where we'd consult
        // `ech_override`; mark it as deliberately unused so the rest of
        // this function is identical across feature combinations.
        #[cfg(not(feature = "ech"))]
        let _ = ech_override;
        // draft-ietf-tls-esni-22 §6.1: ClientHelloInner "MUST NOT offer to
        // negotiate TLS 1.2 or below" — only the outer hello may carry the
        // version-spanning offer (the backend must never downgrade a sealed
        // hello). The inner form of `encrypted_client_hello` identifies the
        // inner build.
        #[cfg(feature = "ech")]
        let ech_inner = ech_override
            .is_some_and(|b| b == crate::tls::ech::inner::inner_extension_body().as_slice());
        #[cfg(not(feature = "ech"))]
        let ech_inner = false;
        let offer_tls12 = self.offer_tls12 && !ech_inner;
        // The shares themselves were computed by `prepare_key_shares` (the
        // caller's job, before every build — a hello is built several
        // times under ECH and on the HRR retry, and all builds must carry
        // the same bytes); a group the caller did not prepare is a
        // programming error, not a share to leave out silently.
        let mut key_shares = Vec::new();
        for &g in groups {
            if !share_only.is_empty() && !share_only.contains(&g) {
                continue;
            }
            match self.key_shares.iter().find(|(k, _)| *k == g) {
                Some((_, share)) => key_shares.push((g, share.clone())),
                None => {
                    debug_assert!(false, "key share for {g:?} not prepared");
                    return Err(Error::InappropriateState);
                }
            }
        }
        let mut extensions = alloc::vec![
            ext::supported_groups_list(groups),
            ext::signature_algorithms(),
            if offer_tls12 {
                // Offer both 1.3 and 1.2 so a 1.2-only server can negotiate.
                ext::client_supported_versions_with_tls12()
            } else {
                ext::client_supported_versions()
            },
            ext::client_key_shares(&key_shares),
        ];
        // TLS 1.2 ECDHE peers expect `ec_point_formats` (uncompressed),
        // negotiate Extended Master Secret (RFC 7627), and require secure
        // renegotiation signalling (RFC 5746 — a 1.2 server echoes
        // `renegotiation_info` only if we offered it, and our 1.2 engine
        // rejects a ServerHello missing the echo). The pure-1.3 CH omits all
        // three; a 1.3 server ignores them.
        if offer_tls12 {
            extensions.push(ext::ec_point_formats());
            extensions.push(ext::extended_master_secret_empty());
            extensions.push(ext::renegotiation_info_empty());
            // RFC 5077 §3.1: present a stored 1.2 ticket, or an empty
            // `session_ticket` asking a 1.2 server to issue one, so a 1.2
            // fallback can resume through `ClientConnection12`. A 1.3 server
            // ignores the extension.
            extensions.push(ext::session_ticket(
                self.config
                    .tls12_session
                    .as_ref()
                    .map_or(&[][..], |s| s.ticket.as_slice()),
            ));
        }
        // RFC 6066 §3: SNI carries a host name only. Omit it when there is no
        // server name or the name is an IP literal (still verified against
        // the certificate's iPAddress SAN entries). This covers the ECH inner
        // hello too, whose padding then accounts for the missing extension.
        if let Some(host) = super::common::sni_host_name(&server_name) {
            extensions.insert(0, ext::server_name(host));
        }
        if !self.config.alpn_protocols.is_empty() {
            let protos: alloc::vec::Vec<&[u8]> = self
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
        // RFC 6066 §8: opt into OCSP stapling. We advertise unconditionally;
        // the server stapes only if it has a response provisioned, and on
        // TLS 1.3 the staple rides in the leaf `CertificateEntry`'s per-cert
        // `status_request` extension (RFC 8446 §4.4.2.1).
        extensions.push(ext::status_request_ocsp());
        // RFC 7250 §3 server_certificate_type / client_certificate_type.
        // Default-X.509 clients omit both extensions: emit them only when
        // the preference list contains anything other than just X.509 (a
        // non-7250-aware server otherwise has to ignore the extension, but
        // we'd rather minimize wire-format surface for the default flow).
        if self
            .config
            .server_cert_type_preference
            .iter()
            .any(|t| *t != 0)
        {
            extensions.push(ext::cert_type_list(
                crate::tls::codec::ExtensionType::SERVER_CERTIFICATE_TYPE,
                &self.config.server_cert_type_preference,
            ));
        }
        if self
            .config
            .client_cert_type_preference
            .iter()
            .any(|t| *t != 0)
        {
            extensions.push(ext::cert_type_list(
                crate::tls::codec::ExtensionType::CLIENT_CERTIFICATE_TYPE,
                &self.config.client_cert_type_preference,
            ));
        }
        // RFC 8879 §3: `compress_certificate`. Advertise the algorithms we
        // can decompress (the configured list, less anything this build
        // does not implement). Suppressed when nothing is left (caller
        // opted out).
        #[cfg(feature = "cert-compression")]
        {
            let algs =
                crate::tls::cert_compression::advertised(&self.config.cert_compression_algorithms);
            if !algs.is_empty() {
                extensions.push((
                    crate::tls::codec::ExtensionType::COMPRESS_CERTIFICATE,
                    crate::tls::cert_compression::encode_extension(&algs),
                ));
            }
        }

        extensions.extend_from_slice(extra_extensions);

        // draft-ietf-tls-esni-22 §6: `encrypted_client_hello`. When the
        // caller supplied an explicit body (`ech_override`) — the real-
        // ECH inner-marker for the inner CH, or the outer-form body
        // for the outer CH skeleton during the seal — emit that
        // verbatim. Otherwise fall through to the GREASE path if the
        // config asks for one (a Real-ECH config without a usable
        // seal — e.g. no supported config in the list — also gets a
        // GREASE-shape extension so it doesn't downgrade to no ECH).
        #[cfg(feature = "ech")]
        if let Some(body) = ech_override {
            extensions.push((
                crate::tls::codec::ExtensionType::ENCRYPTED_CLIENT_HELLO,
                body.to_vec(),
            ));
        } else if let Some(ech) = self.config.ech.as_ref() {
            let params = match &ech.mode {
                crate::tls::ech::EchClientMode::Grease(p) => p,
                crate::tls::ech::EchClientMode::Real(_) => {
                    &crate::tls::ech::GreaseParams::default()
                }
            };
            // Mix the per-connection private seed in — the public CH
            // random alone would let a passive observer recompute the
            // "encrypted" GREASE payload (TLS-1 audit finding).
            let body = params.build_extension_from_seed(&self.ech_grease_seed, &random);
            extensions.push((
                crate::tls::codec::ExtensionType::ENCRYPTED_CLIENT_HELLO,
                body,
            ));
        }

        // RFC 9001 §8.2: in QUIC mode the ClientHello carries
        // `quic_transport_parameters` (0x0039) holding the QUIC layer's
        // opaque transport-parameter blob. We add it before the PSK
        // extension (PSK must remain last per RFC 8446 §4.2.11). An empty
        // blob suppresses the extension; the QUIC layer enforces that
        // QUIC handshakes actually carry one.
        if self.engine_mode == super::super::quic_hooks::EngineMode::Quic
            && let Some(h) = self.hooks.as_ref()
        {
            let body = h.our_transport_params();
            if !body.is_empty() {
                extensions.push(ext::quic_transport_parameters(&body));
            }
        }

        // RFC 8446 §4.2.9: `psk_key_exchange_modes` names the modes this
        // client can use PSKs in — for the tickets it is about to be issued,
        // not only for a PSK it is offering now. It goes out on every
        // ClientHello: a server "SHOULD NOT send NewSessionTicket with
        // tickets that are not compatible with the advertised modes", and
        // BoringSSL reads no advertisement as no compatible mode and issues
        // no ticket at all, so a fresh handshake that left it out could
        // never be resumed against such a server. `psk_dhe_ke` alone by
        // default; `psk_ke` only when the configuration opted into giving
        // up forward secrecy. No modes at all means no PSK use whatsoever
        // (the constructor then offers none either).
        let modes = modes_wire(&self.config.psk_modes);
        if !modes.is_empty() {
            extensions.push(ext::psk_key_exchange_modes(&modes));
        }

        // PSKs: optional early_data, then pre_shared_key (which must be
        // LAST per RFC 8446 §4.2.11). The binders are patched after we know
        // the truncated CH bytes.
        let mut binders_len = 0;
        if !self.psk_offered.is_empty() {
            // RFC 8446 §4.1.4 / §4.2.10: `early_data` MUST NOT appear in
            // the retry ClientHello — 0-RTT is over once an HRR arrives.
            // And only when 0-RTT is actually offered (`early_data_offered`:
            // the ticket allows early data AND its suite is in this offer).
            // Announcing `early_data` without it made an accepting server
            // return `early_data` in EncryptedExtensions, which this client
            // then rejected as illegal_parameter — aborting a resumption the
            // server had done nothing wrong in.
            if hrr_transcript.is_none() && self.early_data_offered {
                extensions.push(ext::early_data_empty());
            }
            // §4.2.11: `obfuscated_ticket_age` is the ticket's age for a
            // resumption PSK and "SHOULD" be 0 for an external one.
            let identities: Vec<(Vec<u8>, u32, usize)> = self
                .psk_offered
                .iter()
                .map(|p| {
                    let age = match (p.external, self.config.session.as_ref()) {
                        (false, Some(session)) => self.compute_obfuscated_age(session),
                        _ => 0,
                    };
                    (p.identity.clone(), age, p.hash.output_len())
                })
                .collect();
            let (ext_with_zeros, len) = ext::client_pre_shared_key_placeholder(&identities)?;
            extensions.push(ext_with_zeros);
            binders_len = len;
        }

        // `try_encode` rather than `encode`: the extension list can carry
        // peer-influenced bytes — an HRR `cookie` echoed verbatim and a
        // server-issued session ticket — so an overlong hello must surface as
        // an error instead of tripping the encoder's length assertion.
        let mut bytes = ClientHello {
            // RFC 8446 §4.1.2: TLS 1.3 keeps `legacy_version = 0x0303` and
            // signals the real version via `supported_versions`.
            legacy_version: 0x0303,
            random,
            session_id: self.legacy_session_id.clone(),
            cipher_suites: suites.to_vec(),
            extensions,
        }
        .try_encode()?;

        // Patch the binders: HMAC(binder_finished_key, Transcript-Hash(
        // [message_hash(CH1) ‖ HRR ‖] truncated_CH)) — the bracketed prefix
        // only on the post-HRR retry (RFC 8446 §4.2.11.2).
        if binders_len > 0 {
            let truncated_len = bytes.len().saturating_sub(binders_len);
            patch_psk_binders(
                &mut bytes,
                truncated_len,
                &self.psk_offered,
                hrr_transcript.unwrap_or(&[]),
            );
        }
        Ok(bytes)
    }

    /// Computes the obfuscated ticket age (RFC 8446 §4.2.11.1): elapsed
    /// milliseconds since the ticket was issued, plus `ticket_age_add`,
    /// modulo 2^32.
    fn compute_obfuscated_age(&self, session: &StoredSession) -> u32 {
        let elapsed_ms = self
            .handshake_start
            .as_ref()
            .map(|now| {
                let now_s = now.to_unix();
                let then_s = session.received_at.to_unix();
                now_s.saturating_sub(then_s).saturating_mul(1000)
            })
            .unwrap_or(0);
        let elapsed_ms_u32 = elapsed_ms as u32;
        elapsed_ms_u32.wrapping_add(session.age_add)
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

    /// True once a ServerHello selecting TLS 1.2 has flagged a downgrade (only
    /// possible when this client offered 1.2). The version-spanning front-end
    /// then hands [`sent_client_hello`](Self::sent_client_hello) to a TLS 1.2
    /// engine. No alert is emitted and no state advances when this is set.
    pub(crate) fn downgrade_requested(&self) -> bool {
        self.downgrade_to_tls12
    }

    /// The exact ClientHello handshake-message bytes this engine emitted —
    /// used to seed a TLS 1.2 engine's transcript on downgrade.
    pub(crate) fn sent_client_hello(&self) -> &[u8] {
        &self.sent_client_hello
    }

    /// True once the peer's close_notify alert has been processed.
    ///
    /// After transport EOF, a `false` here means the TLS stream was cut
    /// without a graceful shutdown — for EOF-delimited application
    /// protocols that is a truncation attack indicator (RFC 8446 §6.1).
    pub fn received_close_notify(&self) -> bool {
        self.received_close_notify
    }

    /// What the client learnt about ECH from the server's ServerHello,
    /// or `None` if real-ECH was not attempted (no `ech` configured, or
    /// only GREASE), or the SH has not yet been processed. Useful after
    /// `process_new_packets` has driven the handshake past the SH —
    /// `Some(EchOutcome::Accepted)` confirms the inner CH won, the
    /// transcript was swapped, and the live handshake is on the inner
    /// path; `Some(EchOutcome::Rejected)` means the SH carried no valid
    /// accept signal and the handshake is continuing on the outer
    /// transcript (the EE may still carry `retry_configs`).
    #[cfg(feature = "ech")]
    pub(crate) fn ech_outcome(&self) -> Option<EchOutcome> {
        self.ech_state.as_ref().and_then(|s| s.outcome)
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
    /// Test hook: feed one complete handshake message straight into the
    /// state machine, bypassing the record layer. Used to exercise
    /// post-handshake rules a well-behaved peer's record stream cannot reach.
    #[cfg(test)]
    pub(crate) fn handle_handshake_for_test(&mut self, msg: Vec<u8>) -> Result<(), Error> {
        self.handle_handshake(msg)
    }

    #[cfg(test)]
    pub(crate) fn transcript_len_for_test(&self) -> usize {
        self.core.transcript.buffered_len()
    }

    /// RFC 8446 §5.5: initiate a `KeyUpdate` once the write side approaches
    /// the per-key record-sequence cap, so `emit_record` never has to drop a
    /// record. Silent no-op in QUIC mode (RFC 9001 §6 forbids TLS
    /// `KeyUpdate`) and before the application keys are installed.
    fn maybe_auto_key_update(&mut self) -> Result<(), Error> {
        if self.engine_mode == super::super::quic_hooks::EngineMode::Quic
            || self.client_app_secret.is_none()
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

    /// Sends `data` as 0-RTT (early) application data under
    /// `client_early_traffic_secret`. Valid only between
    /// `ClientConnection::new`/`new_with_offer` and the arrival of
    /// `ServerHello`, and only when the active session enabled early data
    /// (`StoredSession::max_early_data_size > 0`).
    ///
    /// **Replay risk**: the server-side anti-replay window is best-effort.
    /// Application protocols that send 0-RTT data should treat it as
    /// idempotent (e.g. GET requests without side effects).
    pub fn write_early_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if !self.early_data_offered {
            return Err(Error::InappropriateState);
        }
        if self.state != State::WaitServerHello || self.cets.is_none() {
            return Err(Error::InappropriateState);
        }
        self.core.send_application_data(data);
        Ok(())
    }

    /// Removes and returns any received application plaintext.
    pub fn take_received_plaintext(&mut self) -> Vec<u8> {
        self.core.take_received()
    }

    /// Borrow the application input and wire output without taking their allocations.
    pub(crate) fn stream_buffers(&mut self) -> (&mut Vec<u8>, &mut Vec<u8>) {
        self.core.stream_buffers()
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

    /// Processes all buffered records, advancing the handshake. On a protocol
    /// error it queues a fatal alert and returns the error.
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
                        self.fail(&e);
                        return Err(e);
                    }
                    if self.downgrade_to_tls12 {
                        // The ServerHello selected TLS 1.2: stop processing as
                        // 1.3 (the rest of the server's flight must not be
                        // parsed by this engine). The version-spanning
                        // front-end re-feeds the buffered flight to a TLS 1.2
                        // engine seeded with our sent ClientHello.
                        return Ok(());
                    }
                }
                Ok(Some(Incoming::ApplicationData(_))) => {
                    if self.state != State::Connected {
                        let e = Error::UnexpectedMessage;
                        self.fail(&e);
                        // `ConnectionCore` never buffered the plaintext (the
                        // handshake is incomplete, so the peer is not
                        // authenticated), but drop anything already queued so
                        // an application draining on the error path cannot
                        // read it.
                        let _ = self.core.take_received();
                        return Err(e);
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
                        self.fail(&e);
                        return Err(e);
                    }
                    return self.core.check_write_error();
                }
                Err(e) => {
                    self.fail(&e);
                    return Err(e);
                }
            }
        }
    }

    fn fail(&mut self, error: &Error) {
        self.core.send_alert(alert_for(error));
        self.close();
    }

    /// Parks the engine in [`State::Closed`] for good. A suspended mTLS
    /// flight (`pending_flight`, holding the 1-RTT application secrets) is
    /// dropped with it: left in place, a later
    /// [`provide_signature`](Self::provide_signature) would emit
    /// CertificateVerify + Finished, install the application keys and mark
    /// the handshake complete on a connection that had already failed.
    fn close(&mut self) {
        self.state = State::Closed;
        self.pending_flight = None;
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
            State::WaitServerHello => self.on_server_hello(msg_type, body, &msg),
            State::WaitEncryptedExtensions => self.on_encrypted_extensions(msg_type, &msg),
            State::WaitCertificate => self.on_certificate(msg_type, body, &msg),
            State::WaitCertificateVerify => self.on_certificate_verify(msg_type, body, &msg),
            State::WaitFinished => self.on_finished(msg_type, body, &msg),
            // Suspended mid-flight awaiting our own external signature; the peer
            // must not be sending anything yet.
            State::AwaitingCertVerifySignature => Err(Error::UnexpectedMessage),
            State::Connected => self.on_post_handshake(msg_type, body),
            State::Closed => Err(Error::UnexpectedMessage),
        }
    }

    /// Handles post-handshake messages (RFC 8446 §4.6).
    ///
    /// * `NewSessionTicket` (type 4) is parsed and the most recent one is
    ///   stashed in [`Self::last_ticket`] for later inspection / resumption.
    /// * `KeyUpdate` (type 24) rolls the read key forward and, if requested,
    ///   the write key plus an outgoing reply (`update_not_requested`).
    /// * Anything else fails with `unexpected_message`.
    fn on_post_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        match msg_type {
            hs_type::NEW_SESSION_TICKET => {
                let nst = NstWire::decode(body)?;
                let received = ReceivedSessionTicket::from_wire(nst.clone())?;
                self.last_ticket = Some(received.clone());
                // RFC 8446 §4.6.1: a `ticket_lifetime` of zero means the
                // ticket must be discarded immediately — never offer it.
                if received.lifetime_seconds == 0 {
                    return Ok(());
                }

                // A ticket too large to fit a later ClientHello is useless
                // for resumption (and would otherwise be carried all the way
                // to the encoder): keep it visible via `last_session_ticket`
                // but never build a resumable session from it.
                if received.ticket.len() > MAX_SESSION_TICKET_LEN {
                    return Ok(());
                }

                // Derive the PSK and build a StoredSession ready for the next
                // connection. Requires `resumption_master_secret` (set when our
                // Finished completed) and the negotiated suite hash.
                if let (Some(rms), Some(suite)) = (self.rms.as_ref(), self.suite) {
                    let hash_len = suite.hash.output_len();
                    let mut psk = Zeroizing::new(alloc::vec![0u8; hash_len]);
                    psk_from_resumption(suite.hash, rms, &nst.ticket_nonce, &mut psk);
                    let received_at = system_now()
                        .or_else(|| self.handshake_start.clone())
                        .unwrap_or_else(|| Time::from_unix(0));
                    self.stored_session = Some(StoredSession {
                        server_name: self.server_name.clone(),
                        ticket: received.ticket.clone(),
                        psk,
                        age_add: received.age_add,
                        lifetime_seconds: received.lifetime_seconds,
                        received_at,
                        max_early_data_size: received.max_early_data_size,
                        negotiated_alpn: self.alpn_negotiated.clone(),
                        verify_certificates: self.config.verify_certificates,
                        cipher_suite_hash: suite.hash,
                        cipher_suite: suite.suite.0,
                    });
                }
                Ok(())
            }
            hs_type::KEY_UPDATE => self.handle_key_update(body),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// Processes an incoming `KeyUpdate`. Re-keys the read side from the
    /// previous `server_application_traffic_secret_N`. If the peer asked us
    /// to update too (`update_requested == 1`), emit our own `KeyUpdate`
    /// (`update_not_requested`) and step the write side as well.
    pub(crate) fn handle_key_update(&mut self, body: &[u8]) -> Result<(), Error> {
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
        // Flood guard (see `MAX_CONSECUTIVE_KEY_UPDATES`): a KeyUpdate that
        // was the only record under the key it retires extends the
        // back-to-back run; any other traffic under that key resets it.
        if self.core.read_records_under_current_key() > 1 {
            self.consecutive_key_updates = 0;
        }
        self.consecutive_key_updates = self.consecutive_key_updates.saturating_add(1);
        if self.consecutive_key_updates > MAX_CONSECUTIVE_KEY_UPDATES {
            return Err(Error::PeerMisbehaved);
        }
        self.peer_key_updates = self.peer_key_updates.saturating_add(1);
        let suite = self.suite.ok_or(Error::IllegalParameter)?;

        // Read side: derive next server_app_secret and re-key.
        let prev = self
            .server_app_secret
            .as_ref()
            .ok_or(Error::IllegalParameter)?;
        let next = next_traffic_secret(suite.hash, prev);
        self.core.set_read(suite.crypter(&next))?;
        self.server_app_secret = Some(next);

        if ku.request_update {
            // Owe the peer our own KeyUpdate (not_requested — RFC 8446
            // §4.6.3 permits only one round of request). It goes out once
            // per drain / before our next application record, so a burst
            // of requests costs one reply (see `ConnectionCore`'s
            // `key_update_reply_pending`).
            self.core.defer_key_update_reply();
        }
        Ok(())
    }

    /// Emits a `KeyUpdate` and steps the write side. If `request_peer_update`
    /// is set, the peer will respond with its own `KeyUpdate(not_requested)`.
    fn send_key_update(&mut self, request_peer_update: bool) -> Result<(), Error> {
        // RFC 9001 §6: TLS 1.3 `KeyUpdate` is not used in QUIC — QUIC has
        // its own key-update mechanism via the Key Phase bit in the
        // 1-RTT short-header. Refuse to emit one in QUIC mode rather than
        // produce a malformed flight.
        if self.engine_mode == super::super::quic_hooks::EngineMode::Quic {
            return Err(Error::InappropriateState);
        }
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let ku = KeyUpdate {
            request_update: request_peer_update,
        };
        // Emit the message under the *current* write key (RFC 8446 §4.6.3:
        // "after sending a KeyUpdate, the sender SHALL send all its traffic
        // using the next generation of keys").
        self.core.emit_handshake(ku.encode());

        let prev = self
            .client_app_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let next = next_traffic_secret(suite.hash, prev);
        self.core.set_write(suite.crypter(&next));
        self.client_app_secret = Some(next);
        self.sent_key_updates = self.sent_key_updates.saturating_add(1);
        Ok(())
    }

    /// Requests a key update from the peer. The write side rolls forward
    /// immediately; the read side rolls forward when the peer replies with
    /// its own `KeyUpdate(not_requested)`.
    ///
    /// Returns `Err(InappropriateState)` if called before the handshake
    /// completes.
    pub fn request_key_update(&mut self) -> Result<(), Error> {
        if self.state != State::Connected {
            return Err(Error::InappropriateState);
        }
        self.send_key_update(true)
    }

    fn on_server_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::SERVER_HELLO {
            return Err(Error::UnexpectedMessage);
        }
        // A hello that also offered the TLS 1.0/1.1 CBC suites (`offer_legacy`)
        // accepts a pre-1.2 `server_version`, which only ever leads to the
        // downgrade below; every other hello keeps the strict 0x0303 check.
        #[cfg(feature = "tls-legacy")]
        let (sh, legacy_selected) = if self.offer_tls12 && self.config.offer_legacy {
            let (sh, v) = ServerHello::decode_relaxed(body)?;
            (sh, v < 0x0303)
        } else {
            (ServerHello::decode(body)?, false)
        };
        #[cfg(not(feature = "tls-legacy"))]
        let (sh, legacy_selected) = (ServerHello::decode(body)?, false);
        if is_hello_retry_request(&sh.random) {
            // RFC 8446 §4.1.4: a HelloRetryRequest carries 0x0303.
            if legacy_selected {
                return Err(Error::Decode);
            }
            return self.on_hello_retry_request(sh, raw);
        }

        // RFC 8446 §4.1.3: a ServerHello carrying the downgrade sentinel
        // "DOWNGRD\x01" (TLS 1.2) or "...\x00" (TLS 1.1/below) in the last 8
        // bytes of `server_random` is a TLS-1.3-capable server signalling it
        // negotiated a lower version. We offered TLS 1.3 (and, when
        // `offer_tls12`, 1.2 as well); a 1.3-capable server that reached our
        // unmodified offer would have selected 1.3, so the sentinel means our
        // 1.3 offer was stripped on the wire — a downgrade attack. Abort with
        // `illegal_parameter`. (This precedes the version branch below so the
        // attack is caught whether or not we were willing to speak 1.2.)
        let tail: &[u8] = &sh.random[24..];
        if tail == super::client12::DOWNGRADE_SENTINEL_TLS12
            || tail == super::client12::DOWNGRADE_SENTINEL_TLS11_OR_BELOW
        {
            return Err(Error::IllegalParameter);
        }

        // Version branch (RFC 8446 §4.2.1): a TLS 1.3 ServerHello carries
        // `supported_versions = 1.3`; its absence (or a 1.2 value) means the
        // server selected TLS 1.2. If we offered 1.2 (`offer_tls12`) and the
        // sentinel was absent (checked above), this is a genuine 1.2-only
        // server — flag a downgrade and return WITHOUT touching the transcript
        // or emitting anything, so the version-spanning front-end can hand our
        // already-sent ClientHello to a TLS 1.2 engine. Without `offer_tls12`
        // (pinned 1.3 / resumption) a non-1.3 selection is unacceptable.
        let selected_tls13 = match ext::find(
            &sh.extensions,
            crate::tls::codec::ExtensionType::SUPPORTED_VERSIONS,
        ) {
            Some(sv) => ext::parse_selected_version(sv)? == crate::tls::ProtocolVersion::TLSv1_3,
            None => false,
        };
        // A pre-1.2 `server_version` next to `supported_versions = 1.3` is
        // contradictory (RFC 8446 §4.1.3 fixes 0x0303 for TLS 1.3).
        if legacy_selected && selected_tls13 {
            return Err(Error::IllegalParameter);
        }
        if !selected_tls13 {
            // RFC 8446 §4.1.4: the server "MUST NOT change" its selected
            // version between the HelloRetryRequest and the ServerHello —
            // the HRR's `supported_versions` already committed it to TLS
            // 1.3, so a TLS 1.2 ServerHello after it is a downgrade, not a
            // legitimate 1.2 selection. Refuse it here rather than letting
            // the version-spanning front-end hand the connection to the
            // 1.2 engine.
            if self.hrr_processed {
                return Err(Error::IllegalParameter);
            }
            // draft-ietf-tls-esni-22 §6.1.7: a real-ECH hello never offers
            // TLS 1.2 (see the constructor), and the 1.2 engine could not
            // honour ECH's rules anyway — it would verify the certificate
            // against the inner name and never raise `ech_required`. Refuse
            // the downgrade even if `offer_tls12` somehow survived.
            #[cfg(feature = "ech")]
            if self.ech_state.is_some() {
                return Err(Error::UnsupportedVersion);
            }
            // RFC 8446 §4.2.10: "A client that attempts to send 0-RTT data
            // MUST fail a connection if it receives a ServerHello with TLS
            // 1.2 or older."
            if self.offer_tls12 && !self.early_data_offered {
                self.downgrade_to_tls12 = true;
                return Ok(());
            }
            return Err(Error::UnsupportedVersion);
        }

        // RFC 8446 §4.1.3 / §4.2: a TLS 1.3 ServerHello carries only
        // `key_share`, `pre_shared_key` and `supported_versions` — every one
        // of which we offered. Anything else is an extension we never asked
        // for, and the client MUST abort with `unsupported_extension`.
        if sh.extensions.iter().any(|(ty, _)| {
            !matches!(
                *ty,
                ExtensionType::KEY_SHARE
                    | ExtensionType::PRE_SHARED_KEY
                    | ExtensionType::SUPPORTED_VERSIONS
            )
        }) {
            return Err(Error::UnsupportedExtension);
        }

        // RFC 8446 §4.1.3: the ServerHello MUST echo `legacy_session_id` from
        // the ClientHello verbatim. This client offers an empty one unless it
        // presents a TLS 1.2 ticket (RFC 5077 §3.4); any other echo means the
        // server did not faithfully reflect what we offered — abort with
        // illegal_parameter (also applied on the HRR path below).
        if sh.session_id != self.legacy_session_id {
            return Err(Error::IllegalParameter);
        }

        // RFC 8446 §4.1.3: the server MUST select a cipher_suite the client
        // offered in this ClientHello. Reject any other suite with
        // illegal_parameter (mirrors the HRR path's offered-suite check).
        if !self.offered_suites.contains(&sh.cipher_suite) {
            return Err(Error::IllegalParameter);
        }
        // RFC 8446 §4.1.4: a ServerHello following a HelloRetryRequest MUST
        // carry the same cipher_suite the HRR selected — the HRR pinned the
        // transcript hash to that suite, so a switch here is a protocol
        // violation even if the new suite was offered.
        if let Some(hrr_suite) = self.hrr_selected_suite
            && sh.cipher_suite != hrr_suite
        {
            return Err(Error::IllegalParameter);
        }
        let suite = lookup_suite(sh.cipher_suite).ok_or(Error::HandshakeFailure)?;
        // Confirm TLS 1.3 was selected.
        let sv = ext::find(
            &sh.extensions,
            crate::tls::codec::ExtensionType::SUPPORTED_VERSIONS,
        )
        .ok_or(Error::UnsupportedVersion)?;
        if ext::parse_selected_version(sv)? != crate::tls::ProtocolVersion::TLSv1_3 {
            return Err(Error::UnsupportedVersion);
        }

        // The transcript hash now needs the negotiated hash. We
        // *defer* feeding `raw` into the transcript past the ECH
        // accept-signal verification below, because on a real-ECH
        // accept the live transcript still tracks the OUTER CH bytes
        // and we need to swap them for the INNER CH bytes before the
        // SH lands. On reject (or no ECH at all), this is purely a
        // reordering — the transcript update happens a few lines down.
        self.core.transcript.set_alg(suite.hash);

        // PSK acceptance (RFC 8446 §4.2.11): `pre_shared_key` in the SH
        // names one of the identities we offered; "clients MUST verify that
        // the server's selected_identity is within the range supplied by
        // the client, that the server selected a cipher suite indicating a
        // Hash associated with the PSK". The key schedule is then seeded
        // from that PSK instead of all-zeros.
        let selected_psk: Option<&OfferedPsk> =
            match ext::find(&sh.extensions, ExtensionType::PRE_SHARED_KEY) {
                Some(psk_body) => {
                    let idx = usize::from(ext::parse_server_pre_shared_key(psk_body)?);
                    let offered = self.psk_offered.get(idx).ok_or(Error::IllegalParameter)?;
                    if suite.hash != offered.hash {
                        return Err(Error::IllegalParameter);
                    }
                    Some(offered)
                }
                None => None,
            };
        // The key-exchange mode (§4.2.9) follows from the `key_share`: with
        // one, the (EC)DHE secret is mixed in (`psk_dhe_ke`, or a full
        // handshake when no PSK was selected); without one, the PSK is the
        // only secret (`psk_ke`). "Servers MUST NOT select a key exchange
        // mode that is not listed by the client": a ServerHello without a
        // key_share is accepted only when the PSK it selects was offered
        // for `psk_ke`, and one with a key_share only when the selected PSK
        // was offered for `psk_dhe_ke` (`illegal_parameter` otherwise). A
        // ServerHello with neither a PSK nor a key_share has done no key
        // exchange at all (§9.2: `missing_extension`).
        let ks_ext = ext::find(&sh.extensions, crate::tls::codec::ExtensionType::KEY_SHARE);
        let mode = match (selected_psk.is_some(), ks_ext.is_some()) {
            (true, false) => Some(PskKeyExchangeMode::PskKe),
            (true, true) => Some(PskKeyExchangeMode::PskDheKe),
            (false, true) => None,
            (false, false) => return Err(Error::MissingExtension),
        };
        if let Some(m) = mode
            && !self.config.psk_modes.contains(&m)
        {
            return Err(Error::IllegalParameter);
        }
        // RFC 8446 §4.1.4: when this ServerHello follows a HelloRetryRequest
        // that selected a group, the server MUST send a key_share for that
        // exact group. Pin it — a mismatch is a protocol violation (the
        // server forcing us to a different group than the one it just
        // demanded), and so is doing without one after asking for it.
        if self.hrr_selected_group.is_some() && ks_ext.is_none() {
            return Err(Error::IllegalParameter);
        }

        // ECDHE from the server's key share (`psk_dhe_ke` / full handshake).
        let shared: Option<kex::KexSecret> = match ks_ext {
            Some(ks_ext) => {
                let (group, server_pub) = ext::parse_server_key_share(ks_ext)?;
                // RFC 8446 §4.1.3: the server's key_share group MUST be one
                // the client offered (and for which we therefore hold a
                // private key). Reject any other group with
                // illegal_parameter (mirrors the HRR path's check).
                if !self.offered_groups.contains(&group) {
                    return Err(Error::IllegalParameter);
                }
                match self.hrr_selected_group {
                    Some(hrr_group) => {
                        if group != hrr_group {
                            return Err(Error::IllegalParameter);
                        }
                    }
                    // RFC 8446 §4.2.8: without a HelloRetryRequest "the
                    // server selects one of the KeyShareEntry values the
                    // client offered" — a group merely listed in
                    // `supported_groups` without a share is not one of
                    // them. A server wanting such a group must ask for it
                    // through an HRR; answering with it directly is
                    // `illegal_parameter`. The same holds after a
                    // cookie-only HRR, since CH2 repeats CH1's shares
                    // unchanged (§4.1.2).
                    None => {
                        if !self.ch1_share_groups.contains(&group) {
                            return Err(Error::IllegalParameter);
                        }
                    }
                }
                let shared = self.key_agreement(group, &server_pub)?;
                self.negotiated_group = Some(group);
                Some(shared)
            }
            None => None,
        };
        // The key exchange is complete (or, under `psk_ke`, not used): drop
        // every ephemeral key-exchange secret — the (EC)DHE and ML-KEM
        // private keys (zeroized on drop), the FFDHE keys, and the seeds
        // they were derived from. No later message needs them, and keeping
        // them for the connection's lifetime only widens the window in
        // which a memory disclosure could recover the handshake secret.
        // (Field by field: `selected_psk` still borrows `psk_offered`.)
        self.ec_eph = None;
        self.mlkem = None;
        self.mlkem1024 = None;
        super::wipe(&mut self.mlkem_seeds[..]);
        super::wipe(&mut self.ffdhe_seed[..]);
        self.ffdhe.clear();

        let mut ks = match selected_psk {
            Some(offered) => {
                self.psk_accepted = true;
                self.psk_mode = mode;
                if offered.external {
                    self.external_psk_identity = Some(offered.identity.clone());
                }
                KeySchedule::with_psk(suite.hash, &offered.psk)
            }
            None => KeySchedule::new(suite.hash),
        };
        // RFC 8446 §7.1: without an (EC)DHE secret the handshake secret is
        // extracted from a string of Hash.length zeros.
        match shared.as_ref() {
            Some(shared) => ks.enter_handshake(shared.as_slice()),
            None => ks.enter_handshake_psk_only(),
        }

        // draft-ietf-tls-esni-22 §7: if real-ECH was attempted, the
        // server tells us whether it accepted by writing 8 bytes into
        // `sh.random[24..32]`. We recompute the expected signal over
        // `Hash(inner_CH || sh_with_zero_tail)` keyed from the inner
        // CH's `random` (§7.2: `HKDF-Extract(0, ClientHelloInner.random)`
        // — independent of the key schedule; CH2-inner reuses CH1-inner's
        // random on the HRR retry path per RFC 8446 §4.1.2). On match,
        // swap the in-transcript outer CH for the inner CH bytes so
        // every subsequent message ends up on the inner transcript.
        // On mismatch, leave the transcript alone (outer prevails)
        // and let EE processing surface a rejection via retry_configs
        // in wave 3b.4.
        //
        // When an HRR already rejected ECH (no valid confirmation in
        // the HRR — draft §6.1.4), the decision is final: the SH signal
        // is not consulted, the handshake stays on the outer path, and
        // a server cannot flip to "accepted" after the fact.
        #[cfg(feature = "ech")]
        if let Some(state) = self
            .ech_state
            .as_mut()
            .filter(|s| !matches!(s.outcome, Some(EchOutcome::Rejected)))
        {
            let mut sh_zero_tail: Vec<u8> = raw.to_vec();
            // Handshake wire: 1 (type) + 3 (length) + 2 (version) + 32
            // (random) → random[24..32] is at bytes 30..38.
            if sh_zero_tail.len() >= 38 {
                for b in &mut sh_zero_tail[30..38] {
                    *b = 0;
                }
                // On the HRR retry path the live transcript already
                // holds `message_hash(Hash(inner_CH1)) || HRR || inner_CH2`
                // (HRR processing swapped it in), so the SH signal hash
                // is `Hash(live_transcript || sh_zero_tail)`. On the
                // non-HRR path the live transcript still holds the
                // outer CH and we recompute `Hash(inner_CH || sh_zero_tail)`
                // from scratch.
                let th_sig = if state.inner_transcript_swapped {
                    self.core.transcript.hash_with_appended(&sh_zero_tail)
                } else {
                    let mut tbuf: Vec<u8> =
                        Vec::with_capacity(state.inner_ch_bytes.len() + sh_zero_tail.len());
                    tbuf.extend_from_slice(&state.inner_ch_bytes);
                    tbuf.extend_from_slice(&sh_zero_tail);
                    suite.hash.hash(&tbuf)
                };
                let inner_ch_random = state.inner_ch1_random.ok_or(Error::IllegalParameter)?;
                let expected = crate::tls::ech::accept_signal::server_hello_signal(
                    suite.hash,
                    &inner_ch_random,
                    th_sig.as_slice(),
                );
                let sh_tail = crate::tls::ech::accept_signal::random_tail(&sh.random);
                if crate::tls::ech::accept_signal::signals_eq_ct(&expected, &sh_tail) {
                    // ECH accepted. On the non-HRR path swap the live
                    // transcript from outer to inner now; on the HRR
                    // retry path the swap already happened during HRR
                    // processing, so leave the transcript alone.
                    if !state.inner_transcript_swapped {
                        self.core
                            .transcript
                            .replace_buf(state.inner_ch_bytes.clone());
                    }
                    state.outcome = Some(EchOutcome::Accepted);
                } else if state.inner_transcript_swapped {
                    // RFC 9849 §6.1.5: the HelloRetryRequest confirmed
                    // acceptance, so the ServerHello must too; a change of
                    // mind is an `illegal_parameter` abort, not a rejection.
                    return Err(Error::IllegalParameter);
                } else {
                    state.outcome = Some(EchOutcome::Rejected);
                }
            } else if state.inner_transcript_swapped {
                return Err(Error::IllegalParameter);
            } else {
                state.outcome = Some(EchOutcome::Rejected);
            }
        }
        self.core.transcript.update(raw);
        let th = self.core.transcript.current_hash();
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

        // QUIC layer hooks (RFC 9001 §5.1): once for each direction at
        // Handshake level. Client writes with `chts`, reads with `shts`.
        self.notify_traffic_secret(
            super::super::quic_hooks::Level::Handshake,
            super::super::quic_hooks::Direction::Tx,
            chts.as_slice(),
        );
        self.notify_traffic_secret(
            super::super::quic_hooks::Level::Handshake,
            super::super::quic_hooks::Direction::Rx,
            shts.as_slice(),
        );

        // Server -> client uses the server handshake key. If we offered
        // 0-RTT, keep the current write key (early-traffic) until we send
        // EndOfEarlyData; otherwise install the client-handshake write key
        // now. The handshake secret is always stashed so it can be installed
        // later. In QUIC mode the record crypter is never installed (the
        // QUIC layer holds the AEAD state per encryption level).
        if !self.skip_record_keys() {
            self.core.set_read(suite.crypter(&shts))?;
            if self.early_data_offered {
                self.deferred_client_hs_secret = Some(chts.clone());
            } else {
                self.core.set_write(suite.crypter(&chts));
            }
            // RFC 9001 §8.4: ChangeCipherSpec MUST NOT appear in QUIC.
            self.core.emit_ccs(); // middlebox compatibility
        } else if self.early_data_offered {
            self.deferred_client_hs_secret = Some(chts.clone());
        }

        self.suite = Some(suite);
        self.ks = Some(ks);
        self.client_hs_secret = Some(chts);
        self.server_hs_secret = Some(shts);
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    /// Handles a HelloRetryRequest (RFC 8446 §4.1.4): rewrites the transcript
    /// with the synthetic `message_hash`, validates the selected group is one
    /// we offered, and re-emits ClientHello2 narrowed to that group (echoing
    /// any cookie). Stays in `WaitServerHello` for the real ServerHello.
    fn on_hello_retry_request(&mut self, hrr: ServerHello, raw: &[u8]) -> Result<(), Error> {
        // Only one HRR per handshake (RFC §4.1.4: the client MUST abort with
        // unexpected_message if a second one arrives).
        if self.hrr_processed {
            return Err(Error::UnexpectedMessage);
        }

        // RFC 8446 §4.1.4 / §4.2: a HelloRetryRequest may carry only
        // `key_share`, `cookie`, `supported_versions` and (draft-ietf-tls-
        // esni-22 §7.2.1) the ECH confirmation. Anything else is an
        // unsolicited extension: abort with `unsupported_extension`.
        if hrr.extensions.iter().any(|(ty, _)| {
            let allowed = matches!(
                *ty,
                ExtensionType::KEY_SHARE
                    | ExtensionType::SUPPORTED_VERSIONS
                    | ExtensionType(0x002c)
            );
            #[cfg(feature = "ech")]
            let allowed = allowed || *ty == ExtensionType::ENCRYPTED_CLIENT_HELLO;
            !allowed
        }) {
            return Err(Error::UnsupportedExtension);
        }

        // RFC 8446 §4.1.4: like the real ServerHello, the HRR MUST echo
        // `legacy_session_id` from the ClientHello verbatim; anything else
        // means the server did not faithfully reflect what we offered —
        // abort with illegal_parameter (mirrors the §4.1.3 check on the
        // real-ServerHello path).
        if hrr.session_id != self.legacy_session_id {
            return Err(Error::IllegalParameter);
        }

        // The HRR's cipher_suite must be one we offered.
        if !self.offered_suites.contains(&hrr.cipher_suite) {
            return Err(Error::IllegalParameter);
        }
        let suite = lookup_suite(hrr.cipher_suite).ok_or(Error::HandshakeFailure)?;

        // Validate selected version is TLS 1.3.
        let sv = ext::find(
            &hrr.extensions,
            crate::tls::codec::ExtensionType::SUPPORTED_VERSIONS,
        )
        .ok_or(Error::UnsupportedVersion)?;
        if ext::parse_selected_version(sv)? != crate::tls::ProtocolVersion::TLSv1_3 {
            return Err(Error::UnsupportedVersion);
        }

        // The HRR carries either a `key_share(selected_group)` or a `cookie`
        // (or both). The selected group, if present, must be in our offer.
        let selected_group =
            match ext::find(&hrr.extensions, crate::tls::codec::ExtensionType::KEY_SHARE) {
                Some(body) => {
                    let g = ext::parse_hrr_key_share(body)?;
                    if !self.offered_groups.contains(&g) {
                        return Err(Error::IllegalParameter);
                    }
                    // RFC 8446 §4.1.4: the selected group MUST NOT be one
                    // CH1 already supplied a key_share for.
                    if self.ch1_share_groups.contains(&g) {
                        return Err(Error::IllegalParameter);
                    }
                    Some(g)
                }
                None => None,
            };
        // If neither a new group nor a cookie is present, the HRR makes no
        // change and per RFC §4.1.4 the client MUST abort with
        // illegal_parameter (otherwise we'd loop).
        let cookie_ext = hrr
            .extensions
            .iter()
            .find(|(t, _)| t.0 == 0x002c) // cookie
            .cloned();
        // RFC 8446 §4.2.2: the cookie is echoed verbatim in CH2. Bound it
        // (see `MAX_HRR_COOKIE_LEN`) so a pre-auth peer cannot hand us a
        // cookie no ClientHello could carry.
        if let Some((_, body)) = cookie_ext.as_ref()
            && body.len() > MAX_HRR_COOKIE_LEN
        {
            return Err(Error::IllegalParameter);
        }
        if selected_group.is_none() && cookie_ext.is_none() {
            return Err(Error::IllegalParameter);
        }

        // Pin the negotiated hash so the transcript helpers below can
        // run (HRR is the first message after CH1 where we know it).
        self.core.transcript.set_alg(suite.hash);
        // RFC 8446 §4.1.4 lets the retry ClientHello drop "any PSKs which
        // are incompatible with the server's indicated cipher suite"; do
        // so, since the server could not select them anyway (§4.2.11) and
        // the identity indices it echoes then refer to this shorter list.
        self.psk_offered.retain(|p| p.hash == suite.hash);

        // draft-ietf-tls-esni-22 §7.2.1: if the HRR carries an
        // `encrypted_client_hello` extension, it MUST be exactly 8
        // bytes (the `hrr_accept_confirmation` signal). The server
        // emits it only when it accepted CH1's real ECH; receiving one
        // when we didn't actually do real ECH is a protocol violation.
        // Verification happens *before* the §4.4.1 transcript rewrite
        // so the live transcript still holds the raw CH1-outer bytes
        // and we can build the inner-transcript signal input on a
        // throwaway buffer.
        #[cfg(feature = "ech")]
        let mut ech_signal_accepted = false;
        #[cfg(feature = "ech")]
        if let Some(ech_body) = ext::find(
            &hrr.extensions,
            crate::tls::codec::ExtensionType::ENCRYPTED_CLIENT_HELLO,
        ) {
            // draft-ietf-tls-esni-22 §6.1.4: the HRR extension payload is
            // exactly `opaque confirmation[8]`; any other length is a
            // malformed message and "MUST abort the handshake with a
            // `decode_error` alert" (not `illegal_parameter`).
            if ech_body.len() != 8 {
                return Err(Error::Decode);
            }
            let mut received = [0u8; 8];
            received.copy_from_slice(ech_body);
            // Real-ECH state must be in play; sender retention from
            // CH1 is the marker.
            let state = self
                .ech_state
                .as_ref()
                .filter(|s| s.sender.is_some())
                .ok_or(Error::IllegalParameter)?;
            let inner_ch1_random = state.inner_ch1_random.ok_or(Error::IllegalParameter)?;
            let inner_ch_bytes = state.inner_ch_bytes.clone();
            // Zero the 8 signal bytes in a copy of the HRR wire image
            // to recover the "placeholder" form the spec hashes.
            let mut hrr_zero = raw.to_vec();
            let off = crate::tls::ech::accept_signal::locate_hrr_ech_signal_payload(&hrr_zero)
                .ok_or(Error::IllegalParameter)?;
            for b in &mut hrr_zero[off..off + 8] {
                *b = 0;
            }
            // Build the inner-transcript input:
            //   message_hash(Hash(inner_CH1)) || HRR_with_zero_payload
            let inner_hash = suite.hash.hash(&inner_ch_bytes);
            let hash_len = suite.hash.output_len();
            let mut tbuf = Vec::with_capacity(4 + hash_len + hrr_zero.len());
            tbuf.push(254); // synthetic message_hash type
            tbuf.extend_from_slice(&[0, 0]);
            tbuf.push(hash_len as u8);
            tbuf.extend_from_slice(inner_hash.as_slice());
            tbuf.extend_from_slice(&hrr_zero);
            let th = suite.hash.hash(&tbuf);
            let expected = crate::tls::ech::accept_signal::hello_retry_request_signal(
                suite.hash,
                &inner_ch1_random,
                th.as_slice(),
            );
            // RFC 9849 §6.1.4: a confirmation that does not match means
            // the server "has rejected ECH" — the same outcome as an HRR
            // without the extension, so `ech_signal_accepted` stays
            // `false` and the handshake continues under the outer
            // identity (§6.1.6) below. It must NOT abort here with
            // `Error::EchRejected`: a HelloRetryRequest is plaintext and
            // unauthenticated, so anyone who saw CH1 can forge one, while
            // `EchRejected` tells the application that a server
            // authenticated for `public_name` turned ECH down (which
            // invites a retry without ECH). That error is raised only
            // from `on_finished`, after CertificateVerify + Finished.
            ech_signal_accepted =
                crate::tls::ech::accept_signal::signals_eq_ct(&expected, &received);
        }

        // RFC 8446 §4.4.1 transcript rewrite. On real-ECH accept, the
        // transcript first swaps from CH1-outer to CH1-inner so the
        // rewrite produces `message_hash(Hash(inner_CH1))` rather than
        // `message_hash(Hash(outer_CH1))` — every subsequent message
        // (HRR included) is then bound to the inner transcript.
        #[cfg(feature = "ech")]
        if ech_signal_accepted && let Some(state) = self.ech_state.as_mut() {
            self.core
                .transcript
                .replace_buf(state.inner_ch_bytes.clone());
            state.inner_transcript_swapped = true;
            state.outcome = Some(EchOutcome::Accepted);
        }
        self.core.transcript.replace_with_message_hash();
        self.core.transcript.update(raw);

        // RFC 8446 §4.2.10: "A client MUST NOT include the early_data
        // extension in its followup ClientHello" and early data is not
        // permitted after an HRR. Tear the 0-RTT offer down before CH2 is
        // built: the early-traffic write key installed at CH1 time would
        // otherwise protect CH2 (which must be a plaintext handshake
        // record), `write_early_data` must start refusing, and the
        // handshake keys must install at ServerHello like a non-0-RTT
        // handshake (no EndOfEarlyData is ever sent, §4.5). Any early-data
        // records already on the wire are skipped by the server.
        if self.early_data_offered {
            self.early_data_offered = false;
            self.cets = None;
            if !self.skip_record_keys() {
                self.core.clear_write();
            }
        }

        // Build CH2: same client_random, same offered_suites/groups, narrow
        // the key_share list to the selected group, echo the cookie verbatim.
        // The PSK binder (if any) is bound to the HRR-inclusive transcript
        // (§4.2.11.2) — `build_client_hello` reads the running transcript
        // `message_hash(Hash(CH1)) ‖ HRR` through `hrr_transcript`.
        // RFC 8446 §4.1.2: the only `key_share` change CH2 may make is
        // replacing the list with a single share for the HRR-selected group.
        // A cookie-only HRR (no `key_share`) therefore repeats CH1's shares
        // exactly — an empty `share_only` would make `build_client_hello`
        // emit a share for every offered group instead, which the server's
        // CH1/CH2 comparison must refuse.
        let share_only: alloc::vec::Vec<NamedGroup> = match selected_group {
            Some(g) => alloc::vec![g],
            None => self.ch1_share_groups.clone(),
        };
        // A share for the HRR-selected group, when CH1 carried none (the
        // key material was drawn at construction, so no RNG is needed).
        let offered_groups = self.offered_groups.clone();
        self.prepare_key_shares(&offered_groups, &share_only);
        let extras: alloc::vec::Vec<crate::tls::codec::RawExtension> =
            cookie_ext.into_iter().collect();

        #[cfg(feature = "ech")]
        let (ch2_wire, ch2_transcript) = if ech_signal_accepted {
            // Real-ECH retry: build CH2-inner, then build CH2-outer
            // skeleton with the same `(sym, config_id)` as CH1 and an
            // empty `enc` field (draft §6.1.5), and seal CH2-inner
            // under the retained `SenderContext` (its `seq` is 1, the
            // schedule position the server's receiver is at after
            // CH1's `open` call). The transcript is bound to CH2-inner
            // (the server unwraps CH2-outer to CH2-inner before
            // appending to its own transcript), so wire ≠ transcript
            // bytes here.
            let (outer, inner) = self.seal_real_ech_on_ch2(&share_only, &extras)?;
            (outer, Some(inner))
        } else if self.ech_state.is_some() {
            // Real ECH was attempted on CH1 but the HRR carried no
            // (valid) confirmation: per draft-ietf-tls-esni-22 §6.1.4
            // the server has rejected ECH and the handshake continues
            // under the OUTER identity (§6.1.6). CH2 MUST therefore be
            // built exactly like CH1 — public_name as the cleartext SNI
            // and the inner CH re-sealed under the retained HPKE
            // context (§7.1.1: the server ignores the second payload on
            // the rejection path) — never with the real `server_name`,
            // which is the very thing ECH exists to hide (§10.10.4).
            // Unlike the accept arm above, the transcript stays on the
            // OUTER wire bytes: the server negotiated against
            // CH1-outer. Record the rejection now so the SH processing
            // skips the accept-signal check (the decision is final at
            // HRR time) and the certificate is verified against
            // `outer_public_name`. If re-sealing fails, fail closed —
            // aborting is always preferable to leaking the inner SNI.
            if let Some(state) = self.ech_state.as_mut() {
                state.outcome = Some(EchOutcome::Rejected);
            }
            let (outer, _inner) = self.seal_real_ech_on_ch2(&share_only, &extras)?;
            (outer, None)
        } else {
            let ch = self.build_client_hello(
                self.client_random,
                self.server_name.clone(),
                &self.offered_suites.clone(),
                &self.offered_groups.clone(),
                &share_only,
                &extras,
                None,
                Some(self.core.transcript.buffered_bytes()),
            )?;
            (ch, None)
        };

        #[cfg(not(feature = "ech"))]
        let (ch2_wire, ch2_transcript): (Vec<u8>, Option<Vec<u8>>) = (
            self.build_client_hello(
                self.client_random,
                self.server_name.clone(),
                &self.offered_suites.clone(),
                &self.offered_groups.clone(),
                &share_only,
                &extras,
                None,
                Some(self.core.transcript.buffered_bytes()),
            )?,
            None,
        );

        // RFC 9001 §4.1.4: like CH1, CH2 rides at Initial in QUIC mode.
        // ECH-real retry: send the outer to the wire and feed the inner
        // to the transcript separately. Non-ECH retry: wire and
        // transcript are the same bytes.
        match ch2_transcript {
            #[cfg(feature = "ech")]
            Some(inner) => {
                self.core
                    .emit_record(crate::tls::ContentType::Handshake, &ch2_wire);
                if let Some(h) = self.hooks.as_mut() {
                    h.on_handshake_data(super::super::quic_hooks::Level::Initial, &ch2_wire);
                }
                self.core.transcript_only(&inner);
            }
            _ => {
                self.emit_handshake_at(super::super::quic_hooks::Level::Initial, ch2_wire);
            }
        }
        self.hrr_processed = true;
        // Remember the HRR-selected group so the real ServerHello's key_share
        // can be pinned to it (RFC 8446 §4.1.4). `None` when the HRR carried
        // only a cookie and no key_share.
        self.hrr_selected_group = selected_group;
        // Pin the HRR-selected cipher suite too: §4.1.4 requires the
        // subsequent ServerHello to carry the same suite.
        self.hrr_selected_suite = Some(hrr.cipher_suite);
        // Stay in WaitServerHello for the real ServerHello.
        Ok(())
    }

    /// Re-seals CH2-inner into a CH2-outer skeleton under the
    /// `SenderContext` retained from CH1's seal (draft-ietf-tls-esni-22
    /// §6.1.5 / §7.2.2). CH2-outer's `encrypted_client_hello` extension
    /// MUST echo CH1's `(sym, config_id)` and carry an empty `enc`
    /// field; the AEAD seq increments to 1 by virtue of reusing the
    /// same HPKE schedule rather than spinning up a fresh sender.
    ///
    /// On GREASE / non-ECH paths the caller builds CH2 directly via
    /// `build_client_hello`; this function is reached whenever CH1
    /// attempted real ECH — both when the HRR carried a validated ECH
    /// confirmation (accept path: inner bytes go into the transcript)
    /// and when it did not (reject path, draft §6.1.4/§6.1.6: the
    /// handshake continues under the outer identity, the transcript
    /// stays on the outer bytes, and the sealed payload merely keeps
    /// CH2 shaped like CH1 so the real `server_name` never appears in
    /// cleartext).
    ///
    /// Returns `(outer_ch2, inner_ch2)`: the outer goes on the wire (so
    /// the server can HPKE-decap CH2-outer under the retained sender),
    /// the inner goes into the transcript (the handshake hash is bound
    /// to the inner CH on both ends per draft §6.1).
    #[cfg(feature = "ech")]
    fn seal_real_ech_on_ch2(
        &mut self,
        share_only: &[NamedGroup],
        extras: &[crate::tls::codec::RawExtension],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        if !matches!(
            self.config.ech.as_ref().map(|c| &c.mode),
            Some(crate::tls::ech::EchClientMode::Real(_))
        ) {
            return Err(Error::EchDecryptionFailed);
        }
        // Everything CH2 needs from the ECHConfig CH1 sealed under —
        // the symmetric suite, `config_id`, `maximum_name_length` and the
        // outer `public_name` — was pinned into `ech_state` at CH1 time,
        // so CH2 cannot drift onto a different list entry. Snapshot it
        // without holding a borrow of `self` across
        // `build_client_hello`/`seal_into_skeleton`.
        let (sym, config_id, maximum_name_length, outer_random, public_name_str) = {
            let state = self.ech_state.as_ref().ok_or(Error::EchDecryptionFailed)?;
            (
                state.sym.ok_or(Error::EchDecryptionFailed)?,
                state.config_id.ok_or(Error::EchDecryptionFailed)?,
                state
                    .maximum_name_length
                    .ok_or(Error::EchDecryptionFailed)?,
                state.outer_random,
                state.outer_public_name.clone(),
            )
        };

        let inner_marker = crate::tls::ech::inner::inner_extension_body();
        let server_name = self.server_name.clone();
        let suites = self.offered_suites.clone();
        let groups = self.offered_groups.clone();
        let random = self.client_random;
        let built_inner_ch2 = self.build_client_hello(
            random,
            server_name.clone(),
            &suites,
            &groups,
            share_only,
            extras,
            Some(&inner_marker),
            Some(self.core.transcript.buffered_bytes()),
        )?;
        // As on CH1: the transcript takes the canonical `ClientHelloInner`
        // handshake message (the exact bytes the server reconstructs), the
        // HPKE seal the `EncodedClientHelloInner` (RFC 9849 §5.1).
        let inner_ch2_struct = ClientHello::decode(built_inner_ch2.get(4..).ok_or(Error::Decode)?)?;
        let inner_ch2 = inner_ch2_struct.try_encode()?;
        let encoded_inner_ch2 =
            crate::tls::ech::outer::encode_client_hello_inner(&inner_ch2_struct)?;
        let inner_sni_len = super::common::sni_host_name(&server_name).map(str::len);
        let padded = crate::tls::ech::outer::pad_inner(
            &encoded_inner_ch2,
            inner_sni_len,
            maximum_name_length,
        );
        // CH2-outer's encrypted_client_hello extension carries an empty
        // `enc` field per draft §6.1.5; the receiver pulls `enc` from
        // its own retained CH1 setup, not the wire.
        let outer_body =
            crate::tls::ech::outer::build_outer_ext_body(sym, config_id, &[][..], padded.len());
        // The sealed inner CH rides inside the outer hello's
        // `encrypted_client_hello` payload, which is a `u16` vector: refuse
        // (rather than assert) when the padded inner CH — whose size an
        // oversized HRR cookie inflates — cannot be framed.
        if padded.len() + crate::tls::ech::outer::HPKE_TAG_LEN > 0xFFFF {
            return Err(Error::IllegalParameter);
        }
        // RFC 8446 §4.1.2: CH2 keeps CH1's `random` — for the outer hello
        // that is CH1-outer's own (fresh, §6.1) random, not the inner one.
        let skeleton = self.build_client_hello(
            outer_random,
            public_name_str,
            &suites,
            &groups,
            share_only,
            extras,
            Some(&outer_body),
            Some(self.core.transcript.buffered_bytes()),
        )?;

        // Take the retained sender (it never goes back into state —
        // after CH2 no more CH-level HPKE seals happen) and seal.
        let state = self.ech_state.as_mut().ok_or(Error::EchDecryptionFailed)?;
        let mut sender = state.sender.take().ok_or(Error::EchDecryptionFailed)?;
        let outer_ch = crate::tls::ech::outer::seal_into_skeleton(&mut sender, skeleton, &padded)?;
        // Update `inner_ch_bytes` to CH2-inner; the SH signal
        // verification path reads the live transcript via
        // `hash_with_appended` after we feed CH2-INNER into it below,
        // but a few diagnostics and the `peer_inner_sni`-equivalent
        // surfaces still read this field.
        state.inner_ch_bytes = inner_ch2.clone();
        Ok((outer_ch, inner_ch2))
    }

    fn key_agreement(&self, group: NamedGroup, server_pub: &[u8]) -> Result<kex::KexSecret, Error> {
        if kex::is_ffdhe(group) {
            // A group the hello never shared has no key: the ServerHello
            // check already refused that as `illegal_parameter`.
            let (_, sk) = self
                .ffdhe
                .iter()
                .find(|(g, _)| *g == group)
                .ok_or(Error::IllegalParameter)?;
            return kex::ffdhe_client(sk, server_pub);
        }
        self.ec_key_agreement(group, server_pub).map(Into::into)
    }

    /// [`Self::key_agreement`] for the (EC)DHE and hybrid groups.
    fn ec_key_agreement(&self, group: NamedGroup, server_pub: &[u8]) -> Result<Secret, Error> {
        let eph = self.ec_eph.as_ref().ok_or(Error::InappropriateState)?;
        match group {
            NamedGroup::X25519 => {
                let peer: [u8; 32] = server_pub.try_into().map_err(|_| Error::Decode)?;
                // RFC 8446 §7.4.2: reject the all-zero (small-order) DH output.
                let mut shared = eph
                    .x25519
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;
                let secret = Secret::new(&shared);
                // The raw ECDHE output is copied into `Secret` (zeroizing);
                // scrub the transient stack copy.
                super::wipe(&mut shared);
                Ok(secret)
            }
            NamedGroup::SECP256R1 => {
                // Uncompressed form only (RFC 8446 §4.2.8.2).
                let peer = kex::peer_point(CurveId::P256, server_pub)?;
                let mut shared = eph
                    .p256
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                let secret = Secret::new(&shared);
                super::wipe(&mut shared);
                Ok(secret)
            }
            NamedGroup::SECP384R1 => {
                // Uncompressed form only (RFC 8446 §4.2.8.2).
                let peer = kex::peer_point(CurveId::P384, server_pub)?;
                let mut shared = eph
                    .p384
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                let secret = Secret::new(&shared);
                super::wipe(&mut shared);
                Ok(secret)
            }
            NamedGroup::X25519MLKEM768 => {
                // Server share: ML-KEM ciphertext (1088) ‖ X25519 key (32).
                if server_pub.len() != CIPHERTEXT_BYTES + 32 {
                    return Err(Error::Decode);
                }
                let mut ct = [0u8; CIPHERTEXT_BYTES];
                ct.copy_from_slice(&server_pub[..CIPHERTEXT_BYTES]);
                let peer: [u8; 32] = server_pub[CIPHERTEXT_BYTES..]
                    .try_into()
                    .map_err(|_| Error::Decode)?;
                let dk = self.mlkem.as_ref().ok_or(Error::IllegalParameter)?;
                let mut ml_ss = dk.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
                // RFC 8446 §7.4.2: reject the all-zero X25519 contribution.
                // The ML-KEM contribution remains pristine even if X25519 is
                // small-order, but TLS 1.3 mandates aborting either way.
                let mut x_ss = eph
                    .x25519
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;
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
                Ok(secret)
            }
            NamedGroup::SECP521R1 => kex::ecdhe_client(&eph.p521, server_pub),
            // A hybrid the hello never shared (so whose key was never
            // derived) is a server picking a group without a share, which
            // the ServerHello check already refused as `illegal_parameter`.
            NamedGroup::SECP256R1MLKEM768 => {
                let dk = self.mlkem.as_ref().ok_or(Error::IllegalParameter)?;
                kex::p256_mlkem768_client(&eph.p256, dk, server_pub)
            }
            NamedGroup::SECP384R1MLKEM1024 => {
                let dk = self.mlkem1024.as_ref().ok_or(Error::IllegalParameter)?;
                kex::p384_mlkem1024_client(&eph.p384, dk, server_pub)
            }
            _ => Err(Error::HandshakeFailure),
        }
    }

    /// Whether any ephemeral key-exchange secret is still held (tests).
    #[cfg(test)]
    pub(crate) fn holds_ephemeral_keys(&self) -> bool {
        self.ec_eph.is_some()
            || self.mlkem.is_some()
            || self.mlkem1024.is_some()
            || !self.ffdhe.is_empty()
            || self.mlkem_seeds.iter().any(|&b| b != 0)
            || self.ffdhe_seed.iter().any(|&b| b != 0)
    }

    /// The ephemeral (EC)DHE keys; only called while building a hello,
    /// before the ServerHello drops them (checked by the caller).
    fn eph(&self) -> &EcEphemerals {
        self.ec_eph
            .as_ref()
            .expect("ephemeral keys live until the ServerHello")
    }

    /// The ML-KEM-768 key, derived from its seeds on first use (and the
    /// seeds wiped: the key keeps its own zeroizing copy).
    fn mlkem768(&mut self) -> &MlKem768DecapsKey {
        let seeds = &mut self.mlkem_seeds;
        self.mlkem.get_or_insert_with(|| {
            let (d, z) = seeds[..64].split_at(32);
            let (dk, _) = MlKem768DecapsKey::from_seeds(
                d.try_into().expect("32-byte seed"),
                z.try_into().expect("32-byte seed"),
            );
            super::wipe(&mut seeds[..64]);
            dk
        })
    }

    /// The ML-KEM-1024 key, derived like [`Self::mlkem768`].
    fn mlkem1024(&mut self) -> &MlKem1024DecapsKey {
        let seeds = &mut self.mlkem_seeds;
        self.mlkem1024.get_or_insert_with(|| {
            let (d, z) = seeds[64..].split_at(32);
            let (dk, _) = MlKem1024DecapsKey::from_seeds(
                d.try_into().expect("32-byte seed"),
                z.try_into().expect("32-byte seed"),
            );
            super::wipe(&mut seeds[64..]);
            alloc::boxed::Box::new(dk)
        })
    }

    /// Computes the `key_exchange` value of every group among `groups`
    /// (narrowed to `share_only` when that is non-empty) that
    /// [`Self::build_client_hello`] will carry a share for and that no
    /// earlier hello carried, into `key_shares`; the ML-KEM keys are
    /// derived here. The X25519 public key is computed once for the two
    /// default groups that carry it (X25519 and X25519MLKEM768); the NIST
    /// hybrids (share-less by default) go through the `kex` helpers that
    /// own the RFC 10024 layout.
    fn prepare_key_shares(&mut self, groups: &[NamedGroup], share_only: &[NamedGroup]) {
        // Hellos are only built before the ServerHello, while the keys
        // still exist.
        if self.ec_eph.is_none() {
            return;
        }
        let mut x25519_pub: Option<[u8; 32]> = None;
        for &g in groups {
            if (!share_only.is_empty() && !share_only.contains(&g))
                || self.key_shares.iter().any(|(k, _)| *k == g)
            {
                continue;
            }
            let share = match g {
                NamedGroup::X25519 => x25519_pub
                    .get_or_insert_with(|| self.eph().x25519.public_key())
                    .to_vec(),
                NamedGroup::SECP256R1 => self.eph().p256.public_key().to_sec1(),
                NamedGroup::SECP384R1 => self.eph().p384.public_key().to_sec1(),
                NamedGroup::SECP521R1 => self.eph().p521.public_key().to_sec1(),
                NamedGroup::X25519MLKEM768 => {
                    // RFC 9954 §3.1: ML-KEM-768 encapsulation key ‖ X25519
                    // key.
                    let x = *x25519_pub.get_or_insert_with(|| self.eph().x25519.public_key());
                    let mut share = self.mlkem768().encapsulation_key().to_bytes().to_vec();
                    share.extend_from_slice(&x);
                    share
                }
                NamedGroup::SECP256R1MLKEM768 => {
                    self.mlkem768();
                    let dk = self.mlkem.as_ref().expect("derived above");
                    kex::p256_mlkem768_client_share(&self.eph().p256, dk)
                }
                NamedGroup::SECP384R1MLKEM1024 => {
                    self.mlkem1024();
                    let dk = self.mlkem1024.as_ref().expect("derived above");
                    kex::p384_mlkem1024_client_share(&self.eph().p384, dk)
                }
                g if kex::is_ffdhe(g) => {
                    let Some(sk) = kex::ffdhe_key(g, &self.ffdhe_seed) else {
                        continue;
                    };
                    let share = kex::ffdhe_share(&sk);
                    self.ffdhe.push((g, sk));
                    share
                }
                _ => continue,
            };
            self.key_shares.push((g, share));
        }
    }

    pub(crate) fn on_encrypted_extensions(
        &mut self,
        msg_type: u8,
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::ENCRYPTED_EXTENSIONS {
            return Err(Error::UnexpectedMessage);
        }
        // Parse the EE body to extract ALPN and early_data, ignoring others.
        // The handshake body lives in raw[4..] (4-byte header).
        let mut early_data_in_ee = false;
        // ECH (draft §7): on reject, the server may ship `retry_configs`
        // here. Capture the body and surface it as `Error::EchRejected`
        // *after* the EE walk has run its uniqueness/format checks (a
        // malformed neighbour extension still aborts the handshake — we
        // don't want the rejection to mask a protocol violation).
        #[cfg(feature = "ech")]
        let mut ech_retry_configs: Option<alloc::vec::Vec<u8>> = None;
        // RFC 8446 §4.2: "Implementations MUST NOT send extension responses
        // if the remote endpoint did not send the corresponding extension
        // requests ... Upon receiving such an extension, an endpoint MUST
        // abort the handshake with an unsupported_extension alert." Which
        // EE-legal extensions this ClientHello offered (the §4.2 table
        // limits what may appear in EncryptedExtensions at all):
        #[cfg(feature = "ech")]
        let ech_offered = self.config.ech.is_some();
        #[cfg(not(feature = "ech"))]
        let ech_offered = false;
        let sni_offered = super::common::sni_host_name(&self.server_name).is_some() || ech_offered;
        let alpn_offered = !self.config.alpn_protocols.is_empty();
        let rsl_offered = self.config.record_size_limit.is_some();
        let sct_offered = self
            .config
            .server_cert_type_preference
            .iter()
            .any(|t| *t != 0);
        let cct_offered = self
            .config
            .client_cert_type_preference
            .iter()
            .any(|t| *t != 0);
        let quic = self.engine_mode == super::super::quic_hooks::EngineMode::Quic;
        // An extension type we never handle is reported only once the walk
        // is done: the extension-count cap below has to trip first on an
        // over-long list, whatever it is padded with.
        let mut unknown_extension = false;
        if raw.len() >= 4 {
            let body = &raw[4..];
            let mut c = ReadCursor::new(body);
            let exts_bytes = c.vec_u16()?;
            // RFC 8446 §4.3.1: the body is exactly the extensions vector;
            // trailing bytes are a malformed message, not padding.
            c.expect_empty()?;
            let mut ec = ReadCursor::new(exts_bytes);
            // RFC 8446 §4.2: every extension type may appear at most once
            // in a single handshake message. Track types we've seen and
            // reject duplicates with `illegal_parameter`.
            let mut seen: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
            while !ec.is_empty() {
                let ty = ec.u16()?;
                let ext_body = ec.vec_u16()?;
                // RFC 8446 §4.2: cap the extension count so the linear
                // `seen.contains` duplicate scan below stays linear overall
                // rather than going quadratic on attacker-controlled input
                // (the EE body is bounded only by the 128 KiB reassembly cap,
                // which permits ~32k minimal extensions → ~5e8 comparisons).
                // Mirrors the shared `parse_extensions` ceiling.
                if seen.len() >= crate::tls::codec::MAX_EXTENSIONS {
                    return Err(Error::Decode);
                }
                if seen.contains(&ty) {
                    return Err(Error::IllegalParameter);
                }
                seen.push(ty);
                let solicited = match ExtensionType(ty) {
                    ExtensionType::SERVER_NAME => sni_offered,
                    ExtensionType::SUPPORTED_GROUPS => true,
                    ExtensionType::ALPN => alpn_offered,
                    ExtensionType::RECORD_SIZE_LIMIT => rsl_offered,
                    // Offered-or-not is decided by the 0-RTT state checked in
                    // the `early_data` branch below.
                    ExtensionType::EARLY_DATA => true,
                    ExtensionType::SERVER_CERTIFICATE_TYPE => sct_offered,
                    ExtensionType::CLIENT_CERTIFICATE_TYPE => cct_offered,
                    ExtensionType::QUIC_TRANSPORT_PARAMETERS => quic,
                    ExtensionType::ENCRYPTED_CLIENT_HELLO => ech_offered,
                    _ => {
                        unknown_extension = true;
                        continue;
                    }
                };
                if !solicited {
                    return Err(Error::UnsupportedExtension);
                }
                if ty == crate::tls::codec::ExtensionType::ALPN.0 {
                    let names = ext::parse_alpn(ext_body)?;
                    if names.len() != 1 {
                        // RFC 7301: server MUST select exactly one protocol.
                        return Err(Error::IllegalParameter);
                    }
                    // The picked protocol must have been in our offer.
                    if !self.config.alpn_protocols.iter().any(|p| p == &names[0]) {
                        return Err(Error::IllegalParameter);
                    }
                    self.alpn_negotiated = Some(names.into_iter().next().unwrap());
                } else if ty == crate::tls::codec::ExtensionType::RECORD_SIZE_LIMIT.0 {
                    let limit = ext::parse_record_size_limit(ext_body)?;
                    self.core.set_peer_record_size_limit(limit);
                    self.record_size_limit_negotiated = true;
                } else if ty == crate::tls::codec::ExtensionType::EARLY_DATA.0 {
                    // In EE, early_data is empty and signals acceptance of
                    // the client's 0-RTT offer.
                    if !ext_body.is_empty() {
                        return Err(Error::IllegalParameter);
                    }
                    if !self.early_data_offered {
                        // Server cannot accept what we didn't offer.
                        return Err(Error::IllegalParameter);
                    }
                    // RFC 8446 §4.2.10: early data is only meaningful under
                    // the PSK it was offered with. A server that did not
                    // select our `pre_shared_key` in ServerHello but still
                    // claims to accept early data is misbehaving — the
                    // client MUST abort with `illegal_parameter`. Accepting
                    // would mark 0-RTT as "accepted" on a full handshake and
                    // emit EndOfEarlyData under keys the server never had.
                    // Early data is keyed under the FIRST offered identity,
                    // the resumption ticket; a server that selected an
                    // external PSK instead cannot have read it either.
                    if !self.psk_accepted || self.external_psk_identity.is_some() {
                        return Err(Error::IllegalParameter);
                    }
                    // RFC 8446 §4.6.1: our 0-RTT records were protected
                    // under the stored session's cipher suite. A server
                    // that accepts them while negotiating a different
                    // (even hash-compatible) suite cannot have read them.
                    if self.suite.map(|s| s.suite) != self.early_data_suite {
                        return Err(Error::IllegalParameter);
                    }
                    early_data_in_ee = true;
                } else if ty == crate::tls::codec::ExtensionType::SERVER_CERTIFICATE_TYPE.0 {
                    // RFC 7250 §4.2 server reply: a single byte picking the
                    // cert type for the server's leaf. Must be in our offer.
                    let selected = ext::parse_cert_type_selection(ext_body)?;
                    if !self.config.server_cert_type_preference.contains(&selected) {
                        return Err(Error::IllegalParameter);
                    }
                    self.negotiated_server_cert_type = selected;
                } else if ty == crate::tls::codec::ExtensionType::CLIENT_CERTIFICATE_TYPE.0 {
                    // RFC 7250 §4.2 server reply for the mTLS leaf. Must be
                    // in our offer.
                    let selected = ext::parse_cert_type_selection(ext_body)?;
                    if !self.config.client_cert_type_preference.contains(&selected) {
                        return Err(Error::IllegalParameter);
                    }
                    self.negotiated_client_cert_type = selected;
                } else if ty == crate::tls::codec::ExtensionType::ENCRYPTED_CLIENT_HELLO.0 {
                    // ECH (draft §7): the body is an `ECHConfigList` the
                    // client should retry against. Validate it now so a
                    // malformed list still trips `IllegalParameter`
                    // rather than being silently surfaced through
                    // `EchRejected`. Capture the raw bytes; the
                    // decision to surface as a rejection happens after
                    // the EE walk, predicated on our own ECH attempt
                    // having flagged the SH as rejected.
                    #[cfg(feature = "ech")]
                    {
                        let _ = crate::tls::ech::retry::decode_retry_configs(ext_body)
                            .map_err(|_| Error::IllegalParameter)?;
                        ech_retry_configs = Some(ext_body.to_vec());
                    }
                } else if ty == crate::tls::codec::ExtensionType::QUIC_TRANSPORT_PARAMETERS.0
                    && self.engine_mode == super::super::quic_hooks::EngineMode::Quic
                {
                    // RFC 9001 §8.2: the server's transport parameters are
                    // delivered to the QUIC layer verbatim. The extension
                    // appears at most once per handshake; reject duplicates
                    // here rather than rely on the QUIC layer to notice.
                    if self.peer_quic_params_seen {
                        return Err(Error::IllegalParameter);
                    }
                    self.peer_quic_params_seen = true;
                    if let Some(h) = self.hooks.as_mut() {
                        h.on_peer_transport_params(ext_body);
                    }
                }
            }
        }
        if unknown_extension {
            return Err(Error::UnsupportedExtension);
        }
        // RFC 7250 §4.2: a server that omits `server_certificate_type` from
        // EncryptedExtensions has selected X.509 (the absence *is* the
        // X.509 selection; `negotiated_server_cert_type` still holds its
        // X.509 default). If we offered only RawPublicKey the server is
        // about to authenticate with a certificate type we never offered
        // — fail closed rather than try to read its leaf as X.509. Mirrors
        // the TLS 1.2 client. (An explicit selection outside our offer was
        // already `illegal_parameter` in the walk above.)
        if self.negotiated_server_cert_type == crate::tls::codec::cert_type::X509
            && !self
                .config
                .server_cert_type_preference
                .contains(&crate::tls::codec::cert_type::X509)
        {
            return Err(Error::HandshakeFailure);
        }

        // ECH rejection (draft §7.1 / §6.1.6): the client attempted real
        // ECH (we have `ech_state`), the SH did not signal accept
        // (`outcome == Some(Rejected)`), and the EE may carry an
        // `encrypted_client_hello` extension whose body is a usable
        // `ECHConfigList` of retry_configs. Do NOT surface anything yet:
        // EncryptedExtensions is only handshake-traffic protected — it is
        // not bound to any server certificate — so trusting these bytes
        // now would let an active MITM (with no certificate at all) hand
        // us attacker-controlled retry configs and capture the real SNI
        // on the retry. Stash them and continue the handshake under the
        // outer/`public_name` identity; `Error::EchRejected` is surfaced
        // by `on_finished` only after CertificateVerify + Finished have
        // authenticated the server against `public_name`.
        #[cfg(feature = "ech")]
        if let Some(state) = self.ech_state.as_mut()
            && matches!(state.outcome, Some(EchOutcome::Rejected))
        {
            state.retry_configs = ech_retry_configs.take();
        }

        self.core.transcript.update(raw);

        // 0-RTT key transition (RFC 8446 §4.6.1) is split between here and
        // on_finished:
        //   - If REJECTED: install the client-handshake write key now and
        //     discard the queued early data (the server will skip it).
        //   - If ACCEPTED: keep the early write key until AFTER we verify
        //     the server's Finished (because the server's Finished MAC is
        //     over CH..SH..EE, which does NOT include EOED yet). Then emit
        //     EOED under the early key and install the handshake write key.
        if self.early_data_offered {
            let suite = self.suite.expect("suite set");
            if early_data_in_ee {
                self.early_data_accepted = true;
                // Defer EOED + handshake-key install until on_finished.
            } else if !self.skip_record_keys() {
                // QUIC mode doesn't install record crypters; the QUIC
                // layer keeps the per-level AEAD state itself.
                let chts = self
                    .deferred_client_hs_secret
                    .take()
                    .ok_or(Error::InappropriateState)?;
                self.core.set_write(suite.crypter(&chts));
            }
        }

        // Under PSK resumption (RFC 8446 §4.6.1) the server skips
        // Certificate / CertificateVerify and the client jumps straight to
        // expecting Finished.
        self.state = if self.psk_accepted {
            State::WaitFinished
        } else {
            State::WaitCertificate
        };
        Ok(())
    }

    pub(crate) fn on_certificate(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        // mTLS: the server's `CertificateRequest` may precede `Certificate`.
        if msg_type == hs_type::CERTIFICATE_REQUEST {
            // RFC 8446 §4.3.2: certificate_request_context is empty in
            // handshake auth; we ignore the extensions list contents (just
            // parse for structure) and remember that the server asked.
            // RFC 8446 §4.3.2: at most one CertificateRequest precedes the
            // server `Certificate` in the handshake flow. A second one here
            // is a protocol violation — reject it like any other unexpected
            // message rather than letting it grow the transcript.
            if self.cert_request_received {
                return Err(Error::UnexpectedMessage);
            }
            let cr = super::common::parse_certificate_request_13(body)?;
            self.cr_signature_algorithms = cr.signature_algorithms;
            // RFC 8879 §3: the algorithms the server can decompress our
            // Certificate under.
            #[cfg(feature = "cert-compression")]
            {
                self.cr_cert_compression_algorithms = cr.cert_compression_algorithms;
            }
            self.cert_request_received = true;
            self.core.transcript.update(raw);
            // Stay in WaitCertificate — Certificate is the next message.
            return Ok(());
        }
        // RFC 8879: a peer may compress its `Certificate` and send it as
        // `CompressedCertificate` (type 25) instead. Decompress in place;
        // the rest of this handler then runs on the recovered Certificate
        // body. The wire bytes that go into the transcript are the
        // compressed message (`raw`) — matching the BoringSSL / rustls
        // convention since both peers can reproduce that consistently.
        #[cfg(feature = "cert-compression")]
        let _decompressed: Vec<u8>;
        #[cfg(feature = "cert-compression")]
        let body: &[u8] = if msg_type == hs_type::COMPRESSED_CERTIFICATE {
            // Refused unless we advertised, and only under an algorithm we
            // advertised (RFC 8879 §4) — the shared helper checks both
            // before the decoder sees the payload.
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
        let entries = parse_certificate_list(body)?;
        if entries.is_empty() {
            return Err(Error::BadCertificate);
        }
        // RFC 7250 §4.2: when RawPublicKey is the negotiated server-cert
        // type, the CertificateEntry list MUST have exactly one entry and
        // its body is the bare `SubjectPublicKeyInfo` DER (no X.509
        // wrapping, no chain, and stapled OCSP/CRL extensions don't apply
        // — we ignore any that might be present rather than treat them
        // as authoritative).
        if self.negotiated_server_cert_type == crate::tls::codec::cert_type::RAW_PUBLIC_KEY {
            if entries.len() != 1 {
                return Err(Error::BadCertificate);
            }
            self.stapled_crls = crate::tls::pki::CrlStore::new();
            self.peer_ocsp_response = None;
            self.cert_chain = entries.into_iter().map(|(c, _)| c).collect();
            self.core.transcript.update(raw);
            self.state = State::WaitCertificateVerify;
            return Ok(());
        }
        // The TLS 1.3 `Certificate` message carries per-cert extensions
        // (RFC 8446 §4.4.2). We recognise two on the leaf entry: the
        // RFC 6066 §8 `status_request` (stapled OCSP response) and the
        // purecrypto-private `CRL_RESPONSE` staple.
        let mut stapled = crate::tls::pki::CrlStore::new();
        let mut stapled_ocsp: Option<Vec<u8>> = None;
        if let Some((_leaf, exts)) = entries.first() {
            for (ty, data) in exts.iter() {
                if *ty == crate::tls::codec::ExtensionType::CRL_RESPONSE {
                    // Best-effort: `add_der` enforces wire-format
                    // well-formedness; a malformed staple is dropped silently
                    // since stapling is purely advisory.
                    let _ = stapled.add_der(data.clone());
                } else if *ty == crate::tls::codec::ExtensionType::STATUS_REQUEST {
                    // RFC 8446 §4.4.2.1: the leaf's `status_request`
                    // extension body is the RFC 6066 `CertificateStatus`
                    // shape (u8 status_type ‖ u24-len response). Decode lazily;
                    // a malformed body fails the handshake.
                    let ocsp = ext::parse_certificate_status(data)
                        .map_err(|_| Error::OcspResponseInvalid)?;
                    stapled_ocsp = Some(ocsp);
                }
            }
        }
        self.stapled_crls = stapled;
        self.peer_ocsp_response = stapled_ocsp;
        self.cert_chain = entries.into_iter().map(|(c, _)| c).collect();
        self.core.transcript.update(raw);
        self.state = State::WaitCertificateVerify;
        Ok(())
    }

    /// The name the server certificate is verified against.
    /// draft-ietf-tls-esni-22 §6.1.6: when the server rejected ECH the
    /// handshake continues under the *outer* identity — the outer CH carried
    /// `ECHConfig.public_name` as its SNI — so the certificate is checked
    /// against the public_name. Any other path (no ECH, GREASE, or ECH
    /// accepted) verifies against the real `server_name`.
    fn reference_name(&self) -> &str {
        #[cfg(feature = "ech")]
        if let Some(state) = self.ech_state.as_ref()
            && matches!(state.outcome, Some(EchOutcome::Rejected))
        {
            return &state.outer_public_name;
        }
        &self.server_name
    }

    pub(crate) fn on_certificate_verify(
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

        // RFC 8446 §4.4.3: the rsa_pkcs1_* schemes MUST NOT appear in
        // `CertificateVerify` (they are reserved for legacy chain signatures
        // in `signature_algorithms_cert` only). Reject before any
        // verification work.
        if scheme.is_rsa_pkcs1() {
            return Err(Error::IllegalParameter);
        }
        // RFC 8446 §4.4.3: "The receiver of a CertificateVerify message MUST
        // verify that the signature algorithm was one offered in
        // `signature_algorithms`." A scheme we never advertised is a
        // protocol violation — reject it before any verification work.
        if !ext::offered_signature_schemes().contains(&scheme) {
            return Err(Error::IllegalParameter);
        }

        // RFC 7250 §4.2: when RawPublicKey is the negotiated server-cert
        // type, the leaf "Certificate" body is a bare `SubjectPublicKeyInfo`
        // DER. There is no X.509 chain to validate; trust is established by
        // matching the SPKI against the operator-configured allowlist
        // (constant-time compare). Hostname and OCSP/CRL checks don't
        // apply.
        if self.negotiated_server_cert_type == crate::tls::codec::cert_type::RAW_PUBLIC_KEY {
            let spki = self.cert_chain.first().ok_or(Error::BadCertificate)?;
            let leaf_key = crate::tls::pki::spki_key(spki, &self.config.signature_policy)
                .map_err(|_| Error::BadCertificate)?;
            // The allowlist decision is shared with the TLS 1.2 engine
            // (`check_raw_public_key`): a configured pin is always
            // enforced, and verification-on with no pin is refused.
            super::common::check_raw_public_key(
                self.config.verify_certificates,
                &self.config.expected_raw_public_keys,
                spki,
            )?;
            let th = self.core.transcript.current_hash();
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
            self.core.transcript.update(raw);
            self.state = State::WaitFinished;
            return Ok(());
        }

        // Always reject a malformed leaf certificate, regardless of policy.
        let leaf = self.cert_chain.first().ok_or(Error::BadCertificate)?;
        let leaf = Certificate::from_der(leaf.clone()).map_err(|_| Error::BadCertificate)?;
        leaf.check_well_formed()
            .map_err(|_| Error::BadCertificate)?;

        // Recover the leaf key, verifying the chain, validity, and host name
        // unless the configuration disables certificate verification. The
        // signature policy applies to every chain signature.
        let leaf_key = if self.config.verify_certificates {
            // Without a reference time the chain validation would silently
            // skip every notBefore / notAfter, CRL window and OCSP freshness
            // check, so fail closed when there is none: no configured
            // `verification_time`, and no clock (`no_std`) or one that reads
            // before the Unix epoch.
            let now = self
                .config
                .verification_time
                .clone()
                .or_else(system_now)
                .ok_or(Error::BadCertificate)?;
            let crls = self.config.crls.merged_with(&self.stapled_crls);
            let key = verify_chain_with_crls(
                &self.config.roots,
                &crls,
                &self.cert_chain,
                Some(&now),
                &self.config.signature_policy,
            )?;
            // draft-ietf-tls-esni-22 §6.1.6: when the server rejected ECH
            // the handshake continues under the *outer* identity — the
            // outer CH carried `ECHConfig.public_name` as its SNI — so the
            // certificate is checked against the public_name. Any other
            // path (no ECH, GREASE, or ECH accepted) verifies against the
            // real `server_name`.
            verify_hostname(&leaf, self.reference_name())?;
            // RFC 6066 §8 / RFC 6960: a stapled OCSP response is only
            // meaningful once the chain is trusted. Validate now against the
            // leaf's ACTUAL issuer within the validated path — the matched
            // trust anchor when the leaf anchors directly, else the in-chain
            // signer — never `cert_chain[1]`, which is peer-chosen and
            // unvalidated when the path closed at the leaf. Rejects
            // `revoked` or `unknown` outright.
            if let Some(ocsp) = self.peer_ocsp_response.as_deref() {
                crate::tls::pki::check_stapled_ocsp(
                    &self.config.roots,
                    &self.cert_chain,
                    &leaf,
                    ocsp,
                    &self.config.signature_policy,
                    Some(&now),
                )?;
            }
            key
        } else {
            crate::tls::pki::cert_key(&leaf, &self.config.signature_policy)
                .map_err(|_| Error::BadCertificate)?
        };
        super::common::run_certificate_verifier(
            &self.config.certificate_verifier,
            &self.cert_chain,
            Some(self.reference_name()),
            self.config.verify_certificates,
            true,
        )?;

        let th = self.core.transcript.current_hash();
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
        self.core.transcript.update(raw);
        self.state = State::WaitFinished;
        Ok(())
    }

    fn on_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Error::UnexpectedMessage);
        }
        let suite = self.suite.expect("suite set");
        let shts = self.server_hs_secret.as_ref().expect("server hs secret");

        // Verify the server Finished over Hash(CH..CertificateVerify) — or,
        // under PSK, Hash(CH..EE).
        // RFC 8446 §4.4.4: an incorrect Finished MUST terminate the
        // connection with `decrypt_error`.
        let th = self.core.transcript.current_hash();
        let expected = finished_verify_data(suite.hash, shts, th.as_slice());
        if !bool::from(expected.as_slice().ct_eq(body)) {
            return Err(Error::DecryptError);
        }
        self.core.transcript.update(raw);

        // draft-ietf-tls-esni-22 §6.1.6: the server rejected our real-ECH
        // offer. The handshake authenticated the server against the outer
        // `public_name` identity (chain + hostname in CertificateVerify,
        // MAC binding just above) — and ONLY now do we hand any
        // `retry_configs` lifted from EncryptedExtensions to the caller.
        // The connection itself must not become usable for application
        // data: we abort here (before deriving application traffic keys
        // or emitting our own Finished) and `process_new_packets` tears
        // the engine down with an `ech_required` alert. If server
        // authentication had failed, the error above surfaced WITHOUT the
        // configs. An empty Vec means the server published no
        // retry_configs (rejection without a refresh offer).
        #[cfg(feature = "ech")]
        if let Some(state) = self.ech_state.as_mut()
            && matches!(state.outcome, Some(EchOutcome::Rejected))
        {
            return Err(Error::EchRejected(
                state.retry_configs.take().unwrap_or_default(),
            ));
        }

        // Derive the application traffic secrets over Hash(CH..server
        // Finished). This must happen BEFORE we emit EOED (which would
        // otherwise enter the transcript) so the secret matches the server's
        // computation. Borrow ks just long enough to compute, then drop so
        // we can call other &mut self methods below.
        let (cats, sats, ems) = {
            let ks = self.ks.as_mut().expect("key schedule");
            ks.enter_master();
            let th_app = self.core.transcript.current_hash();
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
        // QUIC layer hooks: 1-RTT (application) traffic secrets. Client
        // writes with `cats`, reads with `sats`.
        self.notify_traffic_secret(
            super::super::quic_hooks::Level::OneRtt,
            super::super::quic_hooks::Direction::Tx,
            cats.as_slice(),
        );
        self.notify_traffic_secret(
            super::super::quic_hooks::Level::OneRtt,
            super::super::quic_hooks::Direction::Rx,
            sats.as_slice(),
        );
        self.exporter_secret = Some(ems);

        // 0-RTT acceptance: emit EndOfEarlyData under the early write key
        // (still installed), then switch to the client-handshake write key
        // before sending our Finished. RFC 9001 §8.3 forbids
        // EndOfEarlyData in QUIC — 0-RTT termination is signalled by the
        // packet-number space rather than by a handshake message.
        if self.early_data_accepted {
            if self.engine_mode == super::super::quic_hooks::EngineMode::Quic {
                // RFC 9001 §8.3: QUIC signals the end of 0-RTT by moving to
                // the 1-RTT packet-number space, so no EndOfEarlyData message
                // is sent and there is no record-layer write key to swap —
                // the QUIC layer holds the per-level AEAD state. Drop the
                // deferred handshake secret and carry on to Finished.
                self.deferred_client_hs_secret = None;
            } else {
                let mut eoed = alloc::vec![hs_type::END_OF_EARLY_DATA];
                eoed.extend_from_slice(&[0u8, 0, 0]); // u24 length = 0
                self.core.emit_handshake(eoed);
                let chts = self
                    .deferred_client_hs_secret
                    .take()
                    .ok_or(Error::InappropriateState)?;
                self.core.set_write(suite.crypter(&chts));
            }
        }

        // mTLS: if the server sent CertificateRequest, emit Certificate +
        // CertificateVerify before our Finished. An empty Certificate is
        // wire-legal when we have no cert configured; the server may then
        // close with `certificate_required` if it demanded one.
        if self.cert_request_received {
            // RFC 8446 §4.4.3: the scheme MUST be one the CertificateRequest
            // offered. A configured key that can sign under none of them is
            // "no appropriate certificate": send an empty Certificate (and
            // no CertificateVerify) and let the server's policy decide.
            let scheme = self.client_cert_scheme();
            self.send_client_certificate(scheme.is_some());
            if let Some(scheme) = scheme {
                let external = self
                    .config
                    .client_cert
                    .as_ref()
                    .is_some_and(|cc| matches!(cc.key, ClientKey::External { .. }));
                if external {
                    // External mTLS key: stash the flight continuation and
                    // yield; the caller signs and resumes via
                    // `provide_signature`.
                    let th = self.core.transcript.current_hash();
                    let content = certificate_verify_content(false, th.as_slice());
                    self.pending_flight = Some(PendingClientFlight {
                        scheme,
                        content,
                        suite,
                        cats,
                        sats,
                    });
                    self.state = State::AwaitingCertVerifySignature;
                    return Ok(());
                }
                self.send_client_certificate_verify(scheme)?;
            }
        }
        self.finish_client_flight(suite, cats, sats)
    }

    /// The client flight tail shared by the inline and external-signing paths:
    /// emits the client `Finished`, derives the resumption master secret, and
    /// installs the 1-RTT application keys.
    fn finish_client_flight(
        &mut self,
        suite: SuiteParams,
        cats: Secret,
        sats: Secret,
    ) -> Result<(), Error> {
        // Our Finished, over the handshake context up to (and including, for
        // 0-RTT) EndOfEarlyData — i.e. the current transcript hash here.
        let chts = self.client_hs_secret.as_ref().expect("client hs secret");
        let th_for_cfin = self.core.transcript.current_hash();
        let verify_data = finished_verify_data(suite.hash, chts, th_for_cfin.as_slice());
        let finished = build_finished(verify_data.as_slice());
        // RFC 9001 §4.1.4: client Finished rides at Handshake level.
        self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, finished);

        // Derive resumption_master_secret over Hash(CH..client Finished). The
        // PSK for a future ticket is `HKDF-Expand-Label(rms, "resumption",
        // nonce)`; we stash RMS now so that any NewSessionTicket that arrives
        // post-handshake can derive its PSK from this final transcript.
        let th_rms = self.core.transcript.current_hash();
        let rms = {
            let ks = self.ks.as_mut().expect("key schedule");
            ks.resumption_master_secret(th_rms.as_slice())
        };
        self.rms = Some(rms);
        self.drop_handshake_secrets();

        // Switch to application traffic keys (TLS / DTLS only; the QUIC
        // layer holds 1-RTT AEAD state in its own crypto module).
        if !self.skip_record_keys() {
            self.core.set_write(suite.crypter(&cats));
            self.core.set_read(suite.crypter(&sats))?;
            // RFC 8449 §4: our advertised limit binds the server's records
            // from the application-traffic keys onward.
            if self.record_size_limit_negotiated
                && let Some(limit) = self.config.record_size_limit
            {
                self.core.set_inbound_record_size_limit(limit);
            }
        }
        // Retain both directions' app secrets so we can step them on KeyUpdate.
        self.client_app_secret = Some(cats);
        self.server_app_secret = Some(sats);
        // RFC 8446 §5: ChangeCipherSpec is no longer expected after the
        // handshake completes.
        self.core.close_ccs_window();
        // The server is authenticated: received application plaintext may now
        // be buffered for the application (see `ConnectionCore`).
        self.core.set_app_data_allowed(true);
        // No further transcript hash is needed (RMS was just derived), so
        // stop buffering handshake bytes: post-handshake `KeyUpdate` /
        // `NewSessionTicket` traffic must not grow the heap for the life of
        // the connection.
        self.core.transcript.seal();
        self.state = State::Connected;
        self.handshake_completed = true;
        Ok(())
    }

    /// Wipes the secrets only the handshake needed. RFC 8446 §7.1: "Once all
    /// the values which are to be derived from a given secret have been
    /// computed, that secret SHOULD be erased."
    ///
    /// Kept for the life of the connection they would undo the `KeyUpdate`
    /// ratchet: with the handshake traffic secrets and the Master Secret,
    /// whoever reads this process's memory can decrypt a recorded handshake,
    /// rebuild its transcript hash and re-derive the first application
    /// traffic secrets — and from those every later generation.
    fn drop_handshake_secrets(&mut self) {
        self.ks = None;
        self.client_hs_secret = None;
        self.server_hs_secret = None;
        self.cets = None;
        self.deferred_client_hs_secret = None;
    }

    /// mTLS external signing: emits the client `CertificateVerify` with the
    /// caller-supplied `signature`, then finishes the flight.
    ///
    /// Only valid while the flight is actually suspended
    /// ([`State::AwaitingCertVerifySignature`]); in any other state —
    /// notably after a fatal error or alert closed the connection — it is
    /// [`Error::InappropriateState`] and emits nothing.
    pub(crate) fn provide_signature(&mut self, signature: Vec<u8>) -> Result<(), Error> {
        if self.state != State::AwaitingCertVerifySignature {
            return Err(Error::InappropriateState);
        }
        let pf = self
            .pending_flight
            .take()
            .ok_or(Error::InappropriateState)?;
        self.emit_client_certificate_verify(pf.scheme, &signature);
        self.finish_client_flight(pf.suite, pf.cats, pf.sats)
    }

    /// If the client flight is suspended awaiting an external signature, returns
    /// the IANA scheme code point and the bytes to sign.
    pub(crate) fn pending_signature(&self) -> Option<(u16, Vec<u8>)> {
        self.pending_flight
            .as_ref()
            .map(|pf| (pf.scheme.0, pf.content.clone()))
    }
}

impl ClientConnection {
    /// The scheme our `CertificateVerify` will use: the configured client
    /// key's TLS 1.3 scheme (or, for an external key, its first acceptable
    /// scheme) restricted to the server's `CertificateRequest`
    /// `signature_algorithms` (RFC 8446 §4.4.3). `None` when no client cert
    /// is configured or the key can sign under none of the offered schemes.
    fn client_cert_scheme(&self) -> Option<SignatureScheme> {
        self.config
            .client_cert
            .as_ref()?
            .scheme_for_request(&self.cr_signature_algorithms)
    }

    /// mTLS: emit a `Certificate` carrying our configured chain, or an empty
    /// chain when `present` is false (no client cert configured, or none
    /// signable under a scheme the server offered).
    fn send_client_certificate(&mut self, present: bool) {
        // RFC 7250 §4.4: when RawPublicKey was negotiated for the client
        // direction, the CertificateEntry list collapses to a single entry
        // whose body is the SPKI DER (no X.509 cert, no per-entry extensions).
        let rpk = self.negotiated_client_cert_type == crate::tls::codec::cert_type::RAW_PUBLIC_KEY;
        let mut msg = alloc::vec![hs_type::CERTIFICATE];
        with_len_u24(&mut msg, |b| {
            b.push(0); // certificate_request_context: empty
            with_len_u24(b, |list| {
                if !present {
                    // Empty CertificateEntry list: "no certificate".
                } else if rpk {
                    // Emit the configured SPKI; if RPK was negotiated without
                    // one configured, send an empty list (= "no certificate").
                    if let Some(spki) = self.config.raw_public_key_spki.as_ref() {
                        with_len_u24(list, |c| c.extend_from_slice(spki));
                        with_len_u16(list, |_| {});
                    }
                } else if let Some(cc) = self.config.client_cert.as_ref() {
                    for cert in &cc.chain {
                        with_len_u24(list, |c| c.extend_from_slice(cert));
                        with_len_u16(list, |_| {});
                    }
                }
            });
        });
        // RFC 8879 §4: when the server's CertificateRequest advertised
        // `compress_certificate` and one of our preferred algorithms is
        // in its list, send a CompressedCertificate instead — the wire
        // bytes of which are what the transcript hashes, as for the
        // server's certificate. An empty chain ("no certificate": the
        // body is the context byte and a zero u24 list length) stays
        // plain: there is nothing to shrink, and a compressed empty list
        // is longer than the plain one. RFC 7250 §4.4 raw public keys are
        // compressed like any other Certificate body (RFC 8879 §4: "the
        // resulting altered message is compressed instead").
        #[cfg(feature = "cert-compression")]
        if msg.len() > 4 + 4
            && !self.cr_cert_compression_algorithms.is_empty()
            && let Some(alg) = crate::tls::cert_compression::pick_from_lists(
                &self.cr_cert_compression_algorithms,
                self.config.own_cert_compression_list(),
            )
            && let Ok(compressed) = self.config.cert_compression_cache.encode(alg, &msg[4..])
        {
            self.own_cert_compression = Some(alg);
            self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, compressed);
            return;
        }
        // RFC 9001 §4.1.4: mTLS client Certificate rides at Handshake level.
        self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, msg);
    }

    /// mTLS: sign the running transcript with the configured client key and
    /// emit a `CertificateVerify` under `scheme` (already checked against
    /// the server's CertificateRequest by [`Self::client_cert_scheme`]).
    fn send_client_certificate_verify(&mut self, scheme: SignatureScheme) -> Result<(), Error> {
        let cc = self
            .config
            .client_cert
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let th = self.core.transcript.current_hash();
        let content = certificate_verify_content(false, th.as_slice());
        // No RNG is threaded through the client state machine: the shared
        // signer derives the PSS salt and signs ML-DSA deterministically.
        let signature =
            crate::tls::crypto::sign::sign_client_certificate_verify(&cc.key, scheme, &content)?;
        self.emit_client_certificate_verify(scheme, &signature);
        Ok(())
    }

    /// Builds and emits the client mTLS `CertificateVerify` from a negotiated
    /// `scheme` and the produced `signature` bytes.
    fn emit_client_certificate_verify(&mut self, scheme: SignatureScheme, signature: &[u8]) {
        let mut msg = alloc::vec![hs_type::CERTIFICATE_VERIFY];
        with_len_u24(&mut msg, |b| {
            b.extend_from_slice(&scheme.0.to_be_bytes());
            with_len_u16(b, |s| s.extend_from_slice(signature));
        });
        // RFC 9001 §4.1.4: mTLS client CertificateVerify rides at Handshake.
        self.emit_handshake_at(super::super::quic_hooks::Level::Handshake, msg);
    }
}

/// Attempts the real-ECH seal pipeline for an initial ClientHello, per
/// Bundle returned by [`seal_real_ech_on_ch1`] — the outer + inner CH
/// wire bytes plus the HPKE state the connection needs to retain
/// across an HRR retry (draft-ietf-tls-esni-22 §6.1.5 / §7.2.2).
#[cfg(feature = "ech")]
pub(crate) struct EchSealOutput {
    pub outer_ch: Vec<u8>,
    pub inner_ch_bytes: Vec<u8>,
    pub sender: SenderContext,
    pub sym: HpkeSymCipherSuite,
    pub config_id: u8,
    pub inner_ch1_random: [u8; 32],
    pub maximum_name_length: u8,
    /// `ECHConfig.public_name` used as the outer CH's SNI; on rejection
    /// the server certificate is verified against this name.
    pub public_name: String,
    /// The fresh `random` the outer CH was built with (draft §6.1).
    pub outer_random: [u8; 32],
}

/// Whether `config` asks for real (not GREASE) ECH.
fn config_wants_real_ech(config: &ClientConfig) -> bool {
    #[cfg(feature = "ech")]
    {
        matches!(
            config.ech,
            Some(crate::tls::ech::EchClient {
                mode: crate::tls::ech::EchClientMode::Real(_)
            })
        )
    }
    #[cfg(not(feature = "ech"))]
    {
        let _ = config;
        false
    }
}

/// draft-ietf-tls-esni-22 §6. Returns `Ok(Some(EchSealOutput))` when a
/// sealed pair was produced, `Ok(None)` when the client is not
/// configured for real ECH (`config.ech` is `None` or `Grease`, so the
/// caller builds the plain / GREASE-shaped CH without `ech_override`),
/// and `Err` when real ECH is configured but cannot be offered:
///
/// - the `ECHConfigList` has no usable entry — none with a supported
///   version, an implemented HPKE KEM and symmetric suite, and a UTF-8
///   `public_name` (`EchConfigList::first_usable`, draft §6.1: the client
///   selects "a compatible ECHConfig", not merely the first one);
/// - PSK resumption is offered (the constructor drops a stored session
///   when real ECH is configured, so this is an internal invariant);
/// - encoding the inner / outer hello, HPKE `SetupBaseS` or the AEAD
///   seal failed.
///
/// Every failure is fatal for the connection: a client configured to
/// hide `server_name` used to fall back to a cleartext-SNI hello with a
/// GREASE ECH extension, silently defeating the one property it was
/// configured for. The caller (the constructor) surfaces the error
/// before any byte is emitted; whether to reconnect without ECH is the
/// application's decision, never this engine's.
///
/// On success the caller pins the `EchSealOutput` into
/// [`ClientConnection::ech_state`] so the SH processing can verify the
/// accept signal over `Hash(inner_CH || zero-tail SH)`, swap the
/// transcript on accept, and re-seal CH2-inner under the retained
/// `SenderContext` on the HRR retry path.
#[cfg(feature = "ech")]
fn seal_real_ech_on_ch1<R: RngCore>(
    conn: &ClientConnection,
    random: Random,
    effective_suites: &[CipherSuite],
    groups: &[NamedGroup],
    share_groups: &[NamedGroup],
    server_name: &str,
    rng: &mut R,
) -> Result<Option<EchSealOutput>, Error> {
    let Some(ech_client) = conn.config.ech.as_ref() else {
        return Ok(None);
    };
    let list = match &ech_client.mode {
        crate::tls::ech::EchClientMode::Real(l) => l,
        crate::tls::ech::EchClientMode::Grease(_) => return Ok(None),
    };
    // Real ECH + PSK is not wired together; the constructor already
    // dropped any stored session, so a PSK here is a bug — refuse rather
    // than send the plain hello.
    if !conn.psk_offered.is_empty() {
        return Err(Error::EchConfigUnusable);
    }
    // Clone the selected ECHConfig so we don't hold a long borrow of
    // `conn.config` across the seal closure (which itself calls back
    // into `conn.build_client_hello`). `first_usable` also picks the
    // symmetric suite: the first (KDF, AEAD) pair of that entry this
    // crate implements, not blindly the entry's first pair.
    let (echcfg, sym) = list
        .first_usable()
        .map(|(c, sym)| (c.clone(), sym))
        .ok_or(Error::EchConfigUnusable)?;
    let contents = echcfg.contents.as_ref().ok_or(Error::EchConfigUnusable)?;
    let config_id = contents.key_config.config_id;
    let maximum_name_length = contents.maximum_name_length;
    let public_name_str = String::from(
        core::str::from_utf8(&contents.public_name).map_err(|_| Error::EchConfigUnusable)?,
    );
    let inner_marker = crate::tls::ech::inner::inner_extension_body();
    // draft-ietf-tls-esni-22 §6.1: "It MUST generate a fresh
    // ClientHelloOuter.random using a secure random number generator." The
    // inner hello keeps `random` (the connection's `client_random`, which
    // also seeds the accept-confirmation signals); the outer hello gets its
    // own, so a passive observer cannot link the two.
    let mut outer_random: Random = [0u8; 32];
    rng.fill_bytes(&mut outer_random);
    // draft-ietf-tls-esni-22 §6.1: `key_share` is one of the
    // outer-extensions that gets compressed across the seam, so the
    // inner and outer CHs MUST present the same `key_share` bytes —
    // route `share_groups` into both build calls.
    let inner_ch = conn.build_client_hello(
        random,
        String::from(server_name),
        effective_suites,
        groups,
        share_groups,
        &[],
        Some(&inner_marker),
        None,
    )?;
    let inner_sni_len = super::common::sni_host_name(server_name).map(str::len);
    let suites_owned = effective_suites.to_vec();
    let groups_owned = groups.to_vec();
    let share_groups_owned = share_groups.to_vec();
    let public_name_closure = public_name_str.clone();

    // draft-ietf-tls-esni §5: compress the inner CH by replacing the run of
    // extensions it duplicates verbatim from the outer CH with a single
    // `ech_outer_extensions` reference, shrinking the encrypted payload. Both
    // peers reconstruct the *canonical* (decompressed) inner CH via
    // `ClientHello::encode`, so the transcript and accept-signal match exactly.
    //
    // A reference outer CH reveals the shared extensions; its non-ECH
    // extensions are byte-identical to the real outer (same suites/groups —
    // only SNI and the ECH extension itself differ). If compression is not
    // possible the inner CH is sealed uncompressed (correct, just larger).
    let reference_outer = conn.build_client_hello(
        outer_random,
        public_name_str.clone(),
        effective_suites,
        groups,
        share_groups,
        &[],
        Some(&crate::tls::ech::outer::build_outer_ext_body(
            sym, config_id, &[0u8; 32], 100,
        )),
        None,
    )?;
    //
    // What gets sealed is the `EncodedClientHelloInner` (RFC 9849 §5.1): the
    // `ClientHello` structure without its handshake header, with
    // `legacy_session_id` emptied — see `encode_client_hello_inner`. The
    // transcript keeps the full `ClientHelloInner` handshake message.
    let inner_struct = ClientHello::decode(inner_ch.get(4..).ok_or(Error::Decode)?)?;
    let outer_struct = ClientHello::decode(reference_outer.get(4..).ok_or(Error::Decode)?)?;
    let canonical_inner = inner_struct.try_encode()?;
    let share = crate::tls::ech::inner::longest_shared_block(
        &inner_struct.extensions,
        &outer_struct.extensions,
    );
    let to_encode = match crate::tls::ech::inner::compress_extensions(
        &inner_struct.extensions,
        &outer_struct.extensions,
        &share,
    ) {
        Ok(compressed_exts) if !share.is_empty() => ClientHello {
            extensions: compressed_exts,
            ..inner_struct
        },
        _ => inner_struct,
    };
    let inner_to_seal = crate::tls::ech::outer::encode_client_hello_inner(&to_encode)?;

    let conn_for_closure = conn;
    let sealed = crate::tls::ech::outer::seal_with(
        &echcfg,
        sym,
        &inner_to_seal,
        inner_sni_len,
        rng,
        |enc, padded_len| {
            let outer_body =
                crate::tls::ech::outer::build_outer_ext_body(sym, config_id, enc, padded_len);
            // An un-encodable skeleton yields empty bytes, which
            // `seal_into_skeleton` rejects — the error then fails the
            // connection closed rather than panicking.
            conn_for_closure
                .build_client_hello(
                    outer_random,
                    public_name_closure.clone(),
                    &suites_owned,
                    &groups_owned,
                    &share_groups_owned,
                    &[],
                    Some(&outer_body),
                    None,
                )
                .unwrap_or_default()
        },
    )?;
    // Extract CH1-inner's `random` from the canonical inner CH. The
    // ClientHello body opens with version(2) + random(32); the
    // handshake header (type=1 + 24-bit length) precedes it, so the
    // random sits at offset 4 + 2 = 6.
    if canonical_inner.len() < 38 {
        return Err(Error::Decode);
    }
    let mut inner_ch1_random = [0u8; 32];
    inner_ch1_random.copy_from_slice(&canonical_inner[6..38]);
    Ok(Some(EchSealOutput {
        outer_ch: sealed.outer_ch,
        inner_ch_bytes: canonical_inner,
        sender: sealed.sender,
        sym,
        config_id,
        inner_ch1_random,
        maximum_name_length,
        public_name: public_name_str,
        outer_random,
    }))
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
        Error::UnsupportedExtension => AlertDescription::UnsupportedExtension,
        Error::MissingExtension => AlertDescription::MissingExtension,
        Error::DecryptError => AlertDescription::DecryptError,
        Error::CertificateRequired => AlertDescription::CertificateRequired,
        Error::OcspResponseInvalid => AlertDescription::BadCertificate,
        #[cfg(feature = "ech")]
        Error::EchDecryptionFailed => AlertDescription::DecryptError,
        #[cfg(feature = "ech")]
        Error::EchDecodeError | Error::EchInnerMalformed => AlertDescription::IllegalParameter,
        // draft-ietf-tls-esni-22 §11.2: `ech_required` (121). The named
        // variant is deliberately not added to the (exhaustive, public)
        // `AlertDescription` enum; the raw code is wire-identical.
        #[cfg(feature = "ech")]
        Error::EchRejected(_) => AlertDescription::Unknown(121),
        #[cfg(feature = "cert-compression")]
        Error::CertDecompressionFailed => AlertDescription::BadCertificate,
        _ => AlertDescription::HandshakeFailure,
    }
}

/// Returns the hash function fixed by a cipher suite, if we recognize the
/// suite identifier.
fn suite_hash(s: CipherSuite) -> Option<HashAlg> {
    lookup_suite(s).map(|p| p.hash)
}

/// Patches the PSK binders into the ClientHello bytes built by
/// [`ClientConnection::build_client_hello`].
///
/// `ch[..truncated_len]` is the truncated CH (everything before the
/// `pre_shared_key` binders field). The remaining `ch[truncated_len..]` is
/// the binders field laid out as `u16 outer_len ‖ (u8 inner_len ‖
/// binder_bytes)*`, one entry per offered PSK in order, where each
/// `binder_bytes` is currently `hash_len` zeros. The function computes
/// `binder = HMAC(binder_finished_key(binder_key(label)),
/// Transcript-Hash(transcript_prefix ‖ truncated_CH))` for each PSK — the
/// label is `"res binder"` for a resumption PSK and `"ext binder"` or
/// `"imp binder"` for an external one (RFC 8446 §4.2.11.2, RFC 9258
/// §5.2), so no kind of binder can stand in for another — and overwrites
/// the zeros in place. Every binder is computed over the same truncated
/// hello, only the key differs.
///
/// `transcript_prefix` is empty for the first ClientHello. For the retry
/// ClientHello after a HelloRetryRequest it is the running transcript
/// `message_hash(Hash(CH1)) ‖ HRR` (RFC 8446 §4.4.1), because §4.2.11.2
/// defines the CH2 binder over `Transcript-Hash(ClientHello1,
/// HelloRetryRequest, Truncate(ClientHello2))`.
fn patch_psk_binders(
    ch: &mut [u8],
    truncated_len: usize,
    psks: &[OfferedPsk],
    transcript_prefix: &[u8],
) {
    // Past the `u16 outer_len` of the binders field.
    let mut pos = truncated_len + 2;
    for p in psks {
        let hash = p.hash;
        let hash_len = hash.output_len();
        let ks = KeySchedule::with_psk(hash, &p.psk);
        let bk = ks.binder_key(p.binder_label);
        let fk = binder_finished_key(hash, &bk);
        let th = if transcript_prefix.is_empty() {
            hash.hash(&ch[..truncated_len])
        } else {
            let mut tbuf = Vec::with_capacity(transcript_prefix.len() + truncated_len);
            tbuf.extend_from_slice(transcript_prefix);
            tbuf.extend_from_slice(&ch[..truncated_len]);
            hash.hash(&tbuf)
        };
        let binder: Vec<u8> = match hash {
            HashAlg::Sha256 => Hmac::<Sha256>::mac(fk.as_slice(), th.as_slice())
                .as_ref()
                .to_vec(),
            HashAlg::Sha384 => Hmac::<Sha384>::mac(fk.as_slice(), th.as_slice())
                .as_ref()
                .to_vec(),
        };
        // Past this binder's `u8 inner_len`.
        pos += 1;
        ch[pos..pos + hash_len].copy_from_slice(&binder);
        pos += hash_len;
    }
    debug_assert_eq!(pos, ch.len());
}

fn is_hello_retry_request(random: &Random) -> bool {
    random == &crate::tls::codec::HRR_RANDOM
}

/// One entry in the TLS 1.3 `Certificate` message: the cert DER and the
/// parsed per-cert extension list (RFC 8446 §4.4.2).
type CertificateEntry = (Vec<u8>, Vec<crate::tls::codec::RawExtension>);

/// Parses a TLS 1.3 `Certificate` message body into the per-entry
/// `(cert_der, extensions)` tuples (end-entity first).
pub(crate) fn parse_certificate_list(body: &[u8]) -> Result<Vec<CertificateEntry>, Error> {
    let mut c = ReadCursor::new(body);
    // RFC 8446 §4.4.2: `certificate_request_context` SHALL be zero length
    // when the Certificate authenticates the server.
    if !c.vec_u8()?.is_empty() {
        return Err(Error::IllegalParameter);
    }
    let list = c.vec_u24()?;
    c.expect_empty()?;

    let mut entries = ReadCursor::new(list);
    let mut out: Vec<CertificateEntry> = Vec::new();
    while !entries.is_empty() {
        // Bound the chain length. The body is only capped by
        // `MAX_HANDSHAKE_REASSEMBLY` (128 KiB), so without this a peer can
        // hand `verify_chain_with_crls` tens of thousands of zero-length
        // entries. No legitimate chain is anywhere near this long.
        if out.len() >= MAX_CERTIFICATE_ENTRIES {
            return Err(Error::Decode);
        }
        let cert = entries.vec_u24()?.to_vec();
        let exts_bytes = entries.vec_u16()?;
        // Parse the per-cert extensions into RawExtension tuples. The
        // RFC 8446 §4.2 rule that an extension type appears at most once
        // applies here too. The duplicate scan is quadratic, so cap the
        // count exactly as `codec::handshake::parse_extensions` does —
        // otherwise ~32,700 four-byte extensions inside the reassembly cap
        // buy ~5·10⁸ comparisons for 128 KiB of input.
        let mut ext_c = ReadCursor::new(exts_bytes);
        let mut exts: Vec<crate::tls::codec::RawExtension> = Vec::new();
        while !ext_c.is_empty() {
            if exts.len() >= crate::tls::codec::MAX_EXTENSIONS {
                return Err(Error::Decode);
            }
            let ty = crate::tls::codec::ExtensionType(ext_c.u16()?);
            let data = ext_c.vec_u16()?.to_vec();
            if exts.iter().any(|(t, _)| *t == ty) {
                return Err(Error::IllegalParameter);
            }
            exts.push((ty, data));
        }
        out.push((cert, exts));
    }
    Ok(out)
}

/// Builds a `Finished` handshake message from its `verify_data`.
fn build_finished(verify_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + verify_data.len());
    out.push(hs_type::FINISHED);
    let len = verify_data.len();
    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    out.extend_from_slice(verify_data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::tls::ContentType;
    use crate::tls::codec::{ClientHello, ExtensionType, read_record};

    #[test]
    fn client_hello_is_well_formed() {
        let mut rng = HmacDrbg::<Sha256>::new(b"p8-client", b"nonce", &[]);
        let config = ClientConfig::new(RootCertStore::new());
        let mut client = ClientConnection::new(config, "example.com", &mut rng).unwrap();
        assert!(client.is_handshaking());

        let out = client.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Handshake);
        assert_eq!(rec.len, out.len());

        let mut c = ReadCursor::new(rec.fragment);
        assert_eq!(c.u8().unwrap(), hs_type::CLIENT_HELLO);
        let body = c.vec_u24().unwrap();
        let ch = ClientHello::decode(body).unwrap();

        assert_eq!(ch.cipher_suites.len(), 3);
        assert!(ch.session_id.is_empty());
        for ty in [
            ExtensionType::SERVER_NAME,
            ExtensionType::SUPPORTED_GROUPS,
            ExtensionType::SIGNATURE_ALGORITHMS,
            ExtensionType::SUPPORTED_VERSIONS,
            ExtensionType::KEY_SHARE,
        ] {
            assert!(ext::find(&ch.extensions, ty).is_some());
        }
        // Every implemented group is offered; the key_share carries the
        // `DEFAULT_SHARE_GROUPS` (x25519mlkem768, x25519, secp256r1) and
        // leaves the rest to a HelloRetryRequest.
        let sg = ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS).unwrap();
        assert_eq!(ext::parse_supported_groups(sg).unwrap(), DEFAULT_GROUPS);
        let ks = ext::find(&ch.extensions, ExtensionType::KEY_SHARE).unwrap();
        let shares = ext::parse_client_key_shares(ks).unwrap();
        let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
        assert_eq!(share_groups, DEFAULT_SHARE_GROUPS);
    }

    /// RFC 8446 §4.2.9: `psk_key_exchange_modes` is advertised on a fresh
    /// ClientHello too (no session offered), naming `psk_dhe_ke`. Without it
    /// BoringSSL issues no NewSessionTicket, so nothing could ever be
    /// resumed against it — found by the interop matrix.
    #[test]
    fn fresh_client_hello_advertises_psk_key_exchange_modes() {
        let mut rng = HmacDrbg::<Sha256>::new(b"p8-client-modes", b"nonce", &[]);
        let config = ClientConfig::new(RootCertStore::new());
        assert!(config.session.is_none());
        let mut client = ClientConnection::new(config, "example.com", &mut rng).unwrap();
        let out = client.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        let mut c = ReadCursor::new(rec.fragment);
        assert_eq!(c.u8().unwrap(), hs_type::CLIENT_HELLO);
        let ch = ClientHello::decode(c.vec_u24().unwrap()).unwrap();
        let modes = ext::find(&ch.extensions, ExtensionType::PSK_KEY_EXCHANGE_MODES)
            .expect("psk_key_exchange_modes on a fresh ClientHello");
        assert_eq!(ext::parse_psk_key_exchange_modes(modes).unwrap(), [1]);
        // No PSK is offered, so no `pre_shared_key` (§4.2.11 pairs the two
        // only in that direction).
        assert!(ext::find(&ch.extensions, ExtensionType::PRE_SHARED_KEY).is_none());
    }

    #[test]
    fn rejects_garbage_server_hello() {
        let mut rng = HmacDrbg::<Sha256>::new(b"p8-client-2", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), "h", &mut rng).unwrap();
        let _ = client.write_tls();
        // A handshake record claiming to be a (truncated) ServerHello.
        client.read_tls(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]);
        assert!(client.process_new_packets().is_err());
    }

    // RFC 8446 §4.1.3: the ServerHello MUST echo the ClientHello's
    // `legacy_session_id`. This client always offers an empty session id, so a
    // ServerHello that echoes a non-empty one is a protocol violation and must
    // abort with illegal_parameter (fail-closed hardening).
    #[test]
    fn rejects_server_hello_with_nonempty_session_id_echo() {
        let mut rng = HmacDrbg::<Sha256>::new(b"sh-sid-echo", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), "h", &mut rng).unwrap();
        let _ = client.write_tls();

        // A ServerHello with a non-HRR random, a non-empty session_id, and an
        // otherwise plausible suite. The session_id echo check fires before any
        // suite/version/key_share processing, so this minimal SH reaches it.
        let sh = ServerHello {
            random: [0x11; 32],
            session_id: alloc::vec![0xab; 4], // non-empty: we offered empty
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04],)],
        };
        let raw = sh.encode();
        // `on_server_hello` takes the message body (after the u24 length).
        let mut c = ReadCursor::new(&raw);
        assert_eq!(c.u8().unwrap(), hs_type::SERVER_HELLO);
        let body = c.vec_u24().unwrap();

        let err = client
            .on_server_hello(hs_type::SERVER_HELLO, body, &raw)
            .unwrap_err();
        assert!(matches!(err, Error::IllegalParameter));
    }

    // RFC 8446 §4.2: a TLS 1.3 handshake message must not contain two
    // extensions with the same type. The EE walker rejects duplicates
    // with `illegal_parameter`.
    #[test]
    fn client_rejects_duplicate_ee_extension() {
        let mut rng = HmacDrbg::<Sha256>::new(b"h1-ee-dup", b"nonce", &[]);
        let mut config = ClientConfig::new(RootCertStore::new());
        // Offer "h2" so the ALPN extension survives the offer-match gate
        // and we actually exercise the duplicate-detection path. (Without
        // this, the second `alpn` is fine on its own but the test would
        // be checking the wrong code path.)
        config.alpn_protocols.push(b"h2".to_vec());
        let mut client = ClientConnection::new(config, "h", &mut rng).unwrap();
        // One ALPN extension carrying a single protocol "h2".
        // ProtocolNameList: u16 length, then one entry (u8 length || bytes).
        let alpn_body: alloc::vec::Vec<u8> = alloc::vec![
            0x00, 0x03, // protocol_name_list length = 3
            0x02, // entry length 2
            b'h', b'2',
        ];
        // Wire bytes for one extension: type(2) || length(2) || body.
        let mut ext = alloc::vec::Vec::new();
        ext.extend_from_slice(&(ExtensionType::ALPN.0).to_be_bytes());
        ext.extend_from_slice(&(alpn_body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&alpn_body);
        // Duplicate it.
        let mut all_exts = ext.clone();
        all_exts.extend_from_slice(&ext);
        // EE body = extensions_block_len(2) || all_exts.
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&(all_exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&all_exts);
        // Handshake header: msg_type(1=EE)=8 || length_u24 || body.
        let mut raw = alloc::vec::Vec::new();
        raw.push(hs_type::ENCRYPTED_EXTENSIONS);
        raw.push(0x00);
        raw.extend_from_slice(&(body.len() as u16).to_be_bytes());
        raw.extend_from_slice(&body);

        let err = client
            .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &raw)
            .unwrap_err();
        assert!(matches!(err, Error::IllegalParameter));
    }

    /// TLS-CORE-7(b) — RFC 8446 §4.3.1: EncryptedExtensions is exactly one
    /// extensions vector; bytes after it are a malformed message.
    #[test]
    fn client_rejects_trailing_bytes_after_ee_extensions() {
        let mut rng = HmacDrbg::<Sha256>::new(b"ee-trailing", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), "h", &mut rng).unwrap();
        // EE body = extensions_len(2)=0 ‖ one stray byte.
        let body = [0u8, 0, 0xFF];
        let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0x00, 0x00, body.len() as u8];
        raw.extend_from_slice(&body);
        assert!(
            client
                .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &raw)
                .is_err()
        );
        // Control: the same message without the stray byte parses.
        let raw_ok = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0x00, 0x00, 0x02, 0x00, 0x00];
        client
            .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &raw_ok)
            .unwrap();
    }

    /// RFC 7250 §4.2: an EncryptedExtensions without
    /// `server_certificate_type` selects X.509. A client that offered only
    /// RawPublicKey must fail closed (`handshake_failure`); one that also
    /// offered X.509 falls back to it; an explicit RawPublicKey selection
    /// is accepted either way.
    #[test]
    fn client_offering_only_raw_public_key_rejects_ee_without_selection() {
        use crate::tls::codec::cert_type;
        // Empty EE: extensions_len = 0.
        let empty_ee = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0x00, 0x00, 0x02, 0x00, 0x00];
        // EE selecting RawPublicKey: server_certificate_type(0x0014), len 1, 2.
        let rpk_ee = alloc::vec![
            hs_type::ENCRYPTED_EXTENSIONS,
            0x00,
            0x00,
            0x07,
            0x00,
            0x05,
            0x00,
            0x14,
            0x00,
            0x01,
            cert_type::RAW_PUBLIC_KEY,
        ];

        let mut rng = HmacDrbg::<Sha256>::new(b"ee-rpk-only", b"nonce", &[]);
        let cfg = ClientConfig::new(RootCertStore::new())
            .with_server_cert_type_preference(alloc::vec![cert_type::RAW_PUBLIC_KEY]);
        let mut client = ClientConnection::new(cfg, "h", &mut rng).unwrap();
        assert!(matches!(
            client.on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &empty_ee),
            Err(Error::HandshakeFailure)
        ));

        let cfg = ClientConfig::new(RootCertStore::new())
            .with_server_cert_type_preference(alloc::vec![cert_type::RAW_PUBLIC_KEY]);
        let mut client = ClientConnection::new(cfg, "h", &mut rng).unwrap();
        client
            .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &rpk_ee)
            .unwrap();
        assert_eq!(
            client.negotiated_server_cert_type,
            cert_type::RAW_PUBLIC_KEY
        );

        // Offered [RawPublicKey, X509]: silence means X.509, which we offered.
        let cfg =
            ClientConfig::new(RootCertStore::new()).with_server_cert_type_preference(alloc::vec![
                cert_type::RAW_PUBLIC_KEY,
                cert_type::X509
            ]);
        let mut client = ClientConnection::new(cfg, "h", &mut rng).unwrap();
        client
            .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &empty_ee)
            .unwrap();
        assert_eq!(client.negotiated_server_cert_type, cert_type::X509);
    }

    /// TLS-CORE-6 — RFC 8446 §4.2.10: a server MUST NOT accept early data
    /// unless it also selected the PSK the client offered it under. The
    /// client used to take `early_data` in EncryptedExtensions at face
    /// value after a ServerHello with no `pre_shared_key`, flipping
    /// `early_data_accepted` on a full handshake.
    #[test]
    fn client_rejects_early_data_in_ee_without_psk_acceptance() {
        let mut rng = HmacDrbg::<Sha256>::new(b"ee-ed-nopsk", b"nonce", &[]);
        let session = StoredSession {
            server_name: "h".into(),
            ticket: alloc::vec![0x41; 16],
            psk: crate::zeroize::Zeroizing::new(alloc::vec![0x5a; 32]),
            age_add: 0,
            lifetime_seconds: 7200,
            // Must be "now": a session past `received_at + lifetime_seconds`
            // is dropped from the offer (RFC 8446 §4.6.1).
            received_at: system_now().unwrap_or_else(|| Time::from_unix(0)),
            max_early_data_size: Some(1024),
            negotiated_alpn: None,
            verify_certificates: true,
            cipher_suite_hash: HashAlg::Sha256,
            cipher_suite: CipherSuite::AES_128_GCM_SHA256.0,
        };
        let config = ClientConfig::new(RootCertStore::new()).with_session(session);
        let mut client = ClientConnection::new(config, "h", &mut rng).unwrap();
        assert!(
            client.early_data_offered,
            "the session must trigger a 0-RTT offer"
        );
        // No ServerHello was processed: the PSK was not selected.
        assert!(!client.psk_accepted);

        // EE = extensions_len(2) || early_data(type 0x002a, empty body).
        let mut exts = alloc::vec::Vec::new();
        exts.extend_from_slice(&ExtensionType::EARLY_DATA.0.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0x00];
        raw.extend_from_slice(&(body.len() as u16).to_be_bytes());
        raw.extend_from_slice(&body);

        let err = client
            .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &raw)
            .unwrap_err();
        assert!(matches!(err, Error::IllegalParameter));
        assert!(!client.early_data_accepted());
    }

    /// RFC 8446 §4.2.10: the `early_data` extension is a promise of 0-RTT.
    /// It used to be emitted whenever the ticket allowed early data, even
    /// when the client had decided not to offer it (`early_data_offered`
    /// false: the session's suite is unknown or not in this offer) — an
    /// accepting server then echoed `early_data` in EE and the client
    /// aborted its own resumption with illegal_parameter.
    #[test]
    fn early_data_extension_only_when_early_data_is_offered() {
        let hello = |suite: u16, restrict: Option<alloc::vec::Vec<u16>>| {
            let session = StoredSession {
                server_name: "h".into(),
                ticket: alloc::vec![0x41; 16],
                psk: crate::zeroize::Zeroizing::new(alloc::vec![0x5a; 32]),
                age_add: 0,
                lifetime_seconds: 7200,
                received_at: system_now().unwrap_or_else(|| Time::from_unix(0)),
                max_early_data_size: Some(1024),
                negotiated_alpn: None,
                verify_certificates: true,
                cipher_suite_hash: HashAlg::Sha256,
                cipher_suite: suite,
            };
            let mut config = ClientConfig::new(RootCertStore::new()).with_session(session);
            config.cipher_suites = restrict;
            let mut rng = HmacDrbg::<Sha256>::new(b"ed-ext-offer", b"nonce", &[]);
            let mut client = ClientConnection::new(config, "h", &mut rng).unwrap();
            let out = client.write_tls();
            let msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
            let ch = ClientHello::decode(&msg[4..]).unwrap();
            (client.early_data_offered, ch)
        };
        let has = |ch: &ClientHello, ty: ExtensionType| ext::find(&ch.extensions, ty).is_some();

        // Control: a ticket for an offered suite offers 0-RTT.
        let (offered, ch) = hello(CipherSuite::AES_128_GCM_SHA256.0, None);
        assert!(offered);
        assert!(has(&ch, ExtensionType::EARLY_DATA));
        assert!(has(&ch, ExtensionType::PRE_SHARED_KEY));

        // Unknown session suite, or one this offer excludes: PSK only.
        for (suite, restrict) in [
            (0, None),
            (
                CipherSuite::CHACHA20_POLY1305_SHA256.0,
                Some(alloc::vec![CipherSuite::AES_128_GCM_SHA256.0]),
            ),
        ] {
            let (offered, ch) = hello(suite, restrict);
            assert!(!offered, "suite {suite:#06x}");
            assert!(
                has(&ch, ExtensionType::PRE_SHARED_KEY),
                "suite {suite:#06x}"
            );
            assert!(
                !has(&ch, ExtensionType::EARLY_DATA),
                "suite {suite:#06x}: early_data without a 0-RTT offer"
            );
        }
    }

    /// Without `std` there is no clock, and a client with no configured
    /// `verification_time` used to validate the server chain with no
    /// reference time at all — every notBefore / notAfter check skipped.
    /// Under no_std that must now be `bad_certificate`; with a configured
    /// time (or a std clock) the chain passes and the handshake fails only
    /// later, on the mismatched CertificateVerify scheme.
    #[test]
    fn chain_verification_without_a_clock_fails_closed() {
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
            let mut config = ClientConfig::new(roots());
            config.verification_time = time;
            let mut rng = HmacDrbg::<Sha256>::new(b"no-clock-13", b"nonce", &[]);
            let mut client = ClientConnection::new(config, "loopback.example", &mut rng).unwrap();
            client.core.transcript.set_alg(HashAlg::Sha256);
            client.cert_chain = alloc::vec![der.clone()];
            client.state = State::WaitCertificateVerify;
            // CertificateVerify { ecdsa_secp256r1_sha256, 256 zero bytes }:
            // a scheme that cannot match the RSA leaf, so a chain that
            // passes surfaces as `PeerMisbehaved` (a merely wrong RSA
            // signature would itself be `BadCertificate`).
            let mut body = 0x0403u16.to_be_bytes().to_vec();
            body.extend_from_slice(&256u16.to_be_bytes());
            body.extend_from_slice(&[0u8; 256]);
            let mut raw = alloc::vec![hs_type::CERTIFICATE_VERIFY, 0];
            raw.extend_from_slice(&(body.len() as u16).to_be_bytes());
            raw.extend_from_slice(&body);
            client.on_certificate_verify(hs_type::CERTIFICATE_VERIFY, &body, &raw)
        };
        let with_time = verify(Some(crate::x509::Time::utc(2025, 6, 1, 0, 0, 0)));
        assert!(matches!(with_time, Err(Error::PeerMisbehaved)));

        let no_time = verify(None);
        #[cfg(not(feature = "std"))]
        assert!(matches!(no_time, Err(Error::BadCertificate)));
        #[cfg(feature = "std")]
        assert!(matches!(no_time, Err(Error::PeerMisbehaved)));
    }

    /// The manual EncryptedExtensions walk caps the extension count at
    /// `MAX_EXTENSIONS` so its linear duplicate scan cannot be driven
    /// quadratic by an attacker stuffing tens of thousands of (distinct,
    /// otherwise-ignored) extensions into the EE body. The over-limit case
    /// is rejected with `Decode`; exactly `MAX_EXTENSIONS` is fine.
    #[test]
    fn client_caps_ee_extension_count() {
        use crate::tls::codec::MAX_EXTENSIONS;

        // Build an EE body with `n` distinct empty extensions of unknown
        // (GREASE-ish) types, which the EE walk counts but otherwise ignores.
        fn ee_with_n_exts(n: usize) -> alloc::vec::Vec<u8> {
            let mut all_exts = alloc::vec::Vec::new();
            for i in 0..n {
                // Distinct unknown extension type; empty body.
                let ty = 0x1a1a_u16.wrapping_add(i as u16);
                all_exts.extend_from_slice(&ty.to_be_bytes());
                all_exts.extend_from_slice(&0u16.to_be_bytes());
            }
            let mut body = alloc::vec::Vec::new();
            body.extend_from_slice(&(all_exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&all_exts);
            let mut raw = alloc::vec::Vec::new();
            raw.push(hs_type::ENCRYPTED_EXTENSIONS);
            raw.push(0x00);
            raw.extend_from_slice(&(body.len() as u16).to_be_bytes());
            raw.extend_from_slice(&body);
            raw
        }

        // Exactly MAX_EXTENSIONS distinct extensions get through the cap;
        // being unsolicited they are then refused (RFC 8446 §4.2) — but by
        // the post-walk `unsupported_extension`, not the cap's `Decode`.
        let mut rng = HmacDrbg::<Sha256>::new(b"h1-ee-cap-ok", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), "h", &mut rng).unwrap();
        let err = client
            .on_encrypted_extensions(
                hs_type::ENCRYPTED_EXTENSIONS,
                &ee_with_n_exts(MAX_EXTENSIONS),
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::UnsupportedExtension),
            "exactly MAX_EXTENSIONS must pass the cap, got {err:?}"
        );

        // One more crosses the ceiling and is rejected with `Decode`.
        let mut rng2 = HmacDrbg::<Sha256>::new(b"h1-ee-cap-bad", b"nonce", &[]);
        let mut client2 =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), "h", &mut rng2).unwrap();
        let err = client2
            .on_encrypted_extensions(
                hs_type::ENCRYPTED_EXTENSIONS,
                &ee_with_n_exts(MAX_EXTENSIONS + 1),
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::Decode),
            "over-limit EE extension count must be rejected with Decode, got {err:?}"
        );
    }

    /// RFC 8446 §4.3.2 / §4.4.3: `CertificateRequest.signature_algorithms`
    /// is mandatory and the client's CertificateVerify MUST use one of the
    /// schemes it lists. The client used to ignore the list and sign with
    /// its key's own scheme; a key that cannot sign under an offered scheme
    /// must instead yield an empty Certificate.
    #[test]
    fn client_honours_certificate_request_signature_algorithms() {
        use crate::tls::ClientCertConfig;

        let cr = |sig_algs: Option<&[u16]>| -> Vec<u8> {
            let mut exts = Vec::new();
            if let Some(algs) = sig_algs {
                exts.extend_from_slice(&ExtensionType::SIGNATURE_ALGORITHMS.0.to_be_bytes());
                let mut list = Vec::new();
                for a in algs {
                    list.extend_from_slice(&a.to_be_bytes());
                }
                exts.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
                exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
                exts.extend_from_slice(&list);
            }
            let mut body = alloc::vec![0u8]; // empty certificate_request_context
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
            let mut raw = alloc::vec![hs_type::CERTIFICATE_REQUEST, 0, 0, body.len() as u8];
            raw.extend_from_slice(&body);
            raw
        };
        let client_with_ed25519 = |tag: &[u8]| {
            let mut rng = HmacDrbg::<Sha256>::new(tag, b"nonce", &[]);
            let key = crate::ec::Ed25519PrivateKey::generate(&mut rng);
            let cc = ClientCertConfig::with_ed25519(alloc::vec![alloc::vec![0x30, 0x00]], key);
            let config = ClientConfig::new(RootCertStore::new()).with_client_cert(cc);
            let mut c = ClientConnection::new(config, "h", &mut rng).unwrap();
            c.state = State::WaitCertificate;
            c
        };

        // The key's scheme is offered: it is what we will sign with.
        let mut client = client_with_ed25519(b"cr-offered");
        let raw = cr(Some(&[
            SignatureScheme::ECDSA_SECP256R1_SHA256.0,
            SignatureScheme::ED25519.0,
        ]));
        client
            .on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw)
            .unwrap();
        assert_eq!(client.client_cert_scheme(), Some(SignatureScheme::ED25519));

        // Not offered: no usable scheme, so the Certificate will be empty.
        let mut client = client_with_ed25519(b"cr-unoffered");
        let raw = cr(Some(&[SignatureScheme::ECDSA_SECP256R1_SHA256.0]));
        client
            .on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw)
            .unwrap();
        assert_eq!(client.client_cert_scheme(), None);

        // An external key picks its first scheme the server also offered.
        let mut rng = HmacDrbg::<Sha256>::new(b"cr-external", b"nonce", &[]);
        let cc = ClientCertConfig::with_external(
            alloc::vec![alloc::vec![0x30, 0x00]],
            alloc::vec![
                SignatureScheme::ED448.0,
                SignatureScheme::ECDSA_SECP384R1_SHA384.0
            ],
        );
        let mut client = ClientConnection::new(
            ClientConfig::new(RootCertStore::new()).with_client_cert(cc),
            "h",
            &mut rng,
        )
        .unwrap();
        client.state = State::WaitCertificate;
        let raw = cr(Some(&[SignatureScheme::ECDSA_SECP384R1_SHA384.0]));
        client
            .on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw)
            .unwrap();
        assert_eq!(
            client.client_cert_scheme(),
            Some(SignatureScheme::ECDSA_SECP384R1_SHA384)
        );

        // No signature_algorithms at all: missing_extension.
        let mut client = client_with_ed25519(b"cr-missing");
        let raw = cr(None);
        assert!(matches!(
            client.on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw),
            Err(Error::MissingExtension)
        ));
    }

    /// RFC 8446 §4.2: a server MUST NOT answer with an extension the client
    /// did not offer, and the client MUST abort with `unsupported_extension`
    /// when it does. ServerHello and HelloRetryRequest have a fixed allowed
    /// set; EncryptedExtensions is checked against what this ClientHello
    /// actually offered.
    #[test]
    fn client_rejects_unsolicited_extensions() {
        use crate::tls::codec::{CipherSuite, HRR_RANDOM, ServerHello};

        let ee = |exts: &[(u16, Vec<u8>)]| -> Vec<u8> {
            let mut all = Vec::new();
            for (ty, body) in exts {
                all.extend_from_slice(&ty.to_be_bytes());
                all.extend_from_slice(&(body.len() as u16).to_be_bytes());
                all.extend_from_slice(body);
            }
            let mut b = Vec::new();
            b.extend_from_slice(&(all.len() as u16).to_be_bytes());
            b.extend_from_slice(&all);
            let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0];
            raw.extend_from_slice(&(b.len() as u16).to_be_bytes());
            raw.extend_from_slice(&b);
            raw
        };
        let fresh = |tag: &[u8]| {
            let mut rng = HmacDrbg::<Sha256>::new(tag, b"nonce", &[]);
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), "h", &mut rng).unwrap()
        };

        // ServerHello carrying ALPN (only legal in EncryptedExtensions).
        let sh = ServerHello {
            random: [0x11; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                ext::alpn_protocols(&[b"h2"]),
            ],
        };
        let raw = sh.encode();
        let mut client = fresh(b"unsol-sh");
        let _ = client.write_tls();
        assert!(matches!(
            client.on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw),
            Err(Error::UnsupportedExtension)
        ));

        // HelloRetryRequest carrying `pre_shared_key` (ServerHello-only).
        let hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                ext::hrr_key_share(NamedGroup::SECP384R1),
                ext::server_pre_shared_key(0),
            ],
        };
        let raw = hrr.encode();
        let mut client = fresh(b"unsol-hrr");
        let _ = client.write_tls();
        assert!(matches!(
            client.on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw),
            Err(Error::UnsupportedExtension)
        ));

        // EncryptedExtensions: `quic_transport_parameters` on a TLS
        // connection, an extension type we never offer at all, and ALPN
        // when the client offered none.
        for exts in [
            alloc::vec![(
                ExtensionType::QUIC_TRANSPORT_PARAMETERS.0,
                alloc::vec![0u8; 4]
            )],
            alloc::vec![(0x0001u16, alloc::vec![0x01u8])], // max_fragment_length
            alloc::vec![(ExtensionType::ALPN.0, ext::alpn_protocols(&[b"h2"]).1)],
        ] {
            let mut client = fresh(b"unsol-ee");
            let _ = client.write_tls();
            let err = client
                .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &ee(&exts))
                .unwrap_err();
            assert!(
                matches!(err, Error::UnsupportedExtension),
                "{exts:?} must be unsupported_extension, got {err:?}"
            );
        }
        // Control: an offered extension (`supported_groups`) is accepted.
        let mut client = fresh(b"unsol-ee-ok");
        let _ = client.write_tls();
        client
            .on_encrypted_extensions(
                hs_type::ENCRYPTED_EXTENSIONS,
                &ee(&[(
                    ExtensionType::SUPPORTED_GROUPS.0,
                    ext::supported_groups_list(&[NamedGroup::X25519]).1,
                )]),
            )
            .unwrap();
    }

    /// A `server_name` or ALPN list the ClientHello cannot carry is refused
    /// at construction. Each used to trip an encoder assertion (or an
    /// `expect`) and panic, although host names commonly come from request
    /// data.
    #[test]
    fn unencodable_names_are_an_error_not_a_panic() {
        fn build(name: &str, alpn: Vec<Vec<u8>>) -> Result<(), Error> {
            let mut config = ClientConfig::new(RootCertStore::new());
            config.alpn_protocols = alpn;
            let mut rng = HmacDrbg::<Sha256>::new(b"long-names", b"nonce", &[]);
            ClientConnection::new(config, name, &mut rng).map(drop)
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
        // A list that fits its own extension, but not next to the others.
        assert_eq!(
            build("h", alloc::vec![alloc::vec![b'x'; 255]; 255]),
            Err(Error::HandshakeFailure)
        );
    }

    /// RFC 6066 §3: an IP-literal reference identity never goes out as SNI,
    /// so a server acknowledging `server_name` in EncryptedExtensions is
    /// answering an extension the client did not send.
    #[test]
    fn client_rejects_sni_ack_when_connecting_by_ip() {
        let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0, 0, 6, 0, 4];
        raw.extend_from_slice(&ExtensionType::SERVER_NAME.0.to_be_bytes());
        raw.extend_from_slice(&[0, 0]);
        for (name, expect_ok) in [
            ("example.com", true),
            ("192.0.2.1", false),
            ("2001:db8::1", false),
        ] {
            let mut rng = HmacDrbg::<Sha256>::new(b"sni-ack-ip", b"nonce", &[]);
            let mut client =
                ClientConnection::new(ClientConfig::new(RootCertStore::new()), name, &mut rng)
                    .unwrap();
            let _ = client.write_tls();
            let res = client.on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &raw);
            if expect_ok {
                res.unwrap();
            } else {
                assert!(matches!(res, Err(Error::UnsupportedExtension)), "{name}");
            }
        }
    }

    /// RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted in
    /// HostName." Connecting by IP omits `server_name`, on the pure-1.3 and
    /// the version-spanning hello alike; a DNS name still sends it.
    #[test]
    fn client_hello_omits_sni_for_ip_literals() {
        for offer_tls12 in [false, true] {
            for (name, sni) in [
                ("example.com", true),
                ("192.0.2.1", false),
                ("2001:db8::1", false),
                ("::ffff:192.0.2.1", false),
            ] {
                let mut cfg = ClientConfig::new(RootCertStore::new());
                cfg.offer_tls12 = offer_tls12;
                let mut rng = HmacDrbg::<Sha256>::new(b"ch-sni-ip", b"nonce", &[]);
                let mut client = ClientConnection::new(cfg, name, &mut rng).unwrap();
                let out = client.write_tls();
                let msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
                let ch = ClientHello::decode(&msg[4..]).unwrap();
                assert_eq!(
                    ext::find(&ch.extensions, ExtensionType::SERVER_NAME).is_some(),
                    sni,
                    "{name} (offer_tls12 = {offer_tls12})"
                );
            }
        }
    }

    /// RFC 5077 §3.1: a hello that offers TLS 1.2 carries an empty
    /// `session_ticket` so a 1.2 server issues a ticket; a pure-1.3 hello
    /// has no use for the extension and omits it.
    #[test]
    fn version_spanning_hello_requests_a_session_ticket() {
        for offer_tls12 in [false, true] {
            let mut cfg = ClientConfig::new(RootCertStore::new());
            cfg.offer_tls12 = offer_tls12;
            let mut rng = HmacDrbg::<Sha256>::new(b"ch-ticket", b"nonce", &[]);
            let mut client = ClientConnection::new(cfg, "example.com", &mut rng).unwrap();
            let out = client.write_tls();
            let msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
            let ch = ClientHello::decode(&msg[4..]).unwrap();
            let ticket = ext::find(&ch.extensions, ExtensionType::SESSION_TICKET);
            if offer_tls12 {
                assert_eq!(ticket, Some(&[][..]));
            } else {
                assert!(ticket.is_none());
            }
        }
    }

    /// A stored TLS 1.2 session for `name`, minted with verification on.
    fn session12(ticket: Vec<u8>, name: &str) -> super::super::StoredSession12 {
        super::super::StoredSession12 {
            ticket,
            master_secret: [0x42; 48],
            cipher_suite: 0xC02F,
            alpn: None,
            received_at: None,
            ems_used: true,
            server_name: String::from(name),
            verify_certificates: true,
            lifetime_seconds: 0,
            server_leaf_sha256: None,
        }
    }

    /// RFC 5077 §3.4: a stored 1.2 ticket rides in `session_ticket` with a
    /// fresh 32-byte `legacy_session_id` — only on a hello that offers 1.2,
    /// and only when it fits. The ServerHello must echo that id exactly
    /// (RFC 8446 §4.1.3).
    #[test]
    fn tls12_ticket_offer_and_session_id_echo() {
        use crate::tls::codec::{CipherSuite, ServerHello};

        let hello = |offer_tls12: bool, ticket: Vec<u8>| {
            let mut cfg = ClientConfig::new(RootCertStore::new());
            cfg.offer_tls12 = offer_tls12;
            cfg.tls12_session = Some(session12(ticket, "example.com"));
            let mut rng = HmacDrbg::<Sha256>::new(b"ch-ticket12", b"nonce", &[]);
            let mut client = ClientConnection::new(cfg, "example.com", &mut rng).unwrap();
            let out = client.write_tls();
            let msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
            (client, ClientHello::decode(&msg[4..]).unwrap())
        };
        let (mut client, ch) = hello(true, alloc::vec![0xAB; 100]);
        assert_eq!(
            ext::find(&ch.extensions, ExtensionType::SESSION_TICKET),
            Some(&[0xAB; 100][..])
        );
        assert_eq!(ch.session_id.len(), 32);

        // Pure-1.3 hello, or a ticket too large to carry: no offer, empty id.
        for (offer_tls12, len) in [(false, 100), (true, MAX_SESSION_TICKET_LEN + 1)] {
            let (_, ch) = hello(offer_tls12, alloc::vec![0xAB; len]);
            assert!(
                ext::find(&ch.extensions, ExtensionType::SESSION_TICKET)
                    .is_none_or(|t| t.is_empty())
            );
            assert!(ch.session_id.is_empty());
        }

        // A session scoped to another server name is not offered either.
        let mut cfg = ClientConfig::new(RootCertStore::new());
        cfg.offer_tls12 = true;
        cfg.tls12_session = Some(session12(alloc::vec![0xAB; 100], "other.example"));
        let mut rng = HmacDrbg::<Sha256>::new(b"ch-ticket12-name", b"nonce", &[]);
        let mut other = ClientConnection::new(cfg, "example.com", &mut rng).unwrap();
        let out = other.write_tls();
        let ch = ClientHello::decode(&read_record(&out).unwrap().unwrap().fragment[4..]).unwrap();
        assert!(ch.session_id.is_empty());
        assert_eq!(
            ext::find(&ch.extensions, ExtensionType::SESSION_TICKET),
            Some(&[][..])
        );

        // A 1.3 ServerHello that does not echo our id is refused.
        let sh = ServerHello {
            random: [0x11; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04])],
        };
        let raw = sh.encode();
        assert!(matches!(
            client.on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw),
            Err(Error::IllegalParameter)
        ));
    }

    /// RFC 8879 §3: a `CompressedCertificate` may only use an algorithm the
    /// client advertised. A client advertising zstd alone used to accept a
    /// zlib-compressed Certificate because the decoder only asked whether
    /// zlib was *supported*; it must be refused as `illegal_parameter`. A
    /// client that advertised nothing refuses the message outright.
    #[cfg(feature = "cert-compression")]
    #[test]
    fn client_rejects_compressed_certificate_with_unadvertised_algorithm() {
        use crate::tls::cert_compression::{algorithm, encode_compressed_certificate};

        // An empty (but well-framed) Certificate body: context = [], list = [].
        let cert_body = [0u8, 0, 0, 0];
        let msg = encode_compressed_certificate(algorithm::ZLIB, &cert_body).unwrap();

        let mut rng = HmacDrbg::<Sha256>::new(b"cc-unadvertised", b"nonce", &[]);
        let config = ClientConfig::new(RootCertStore::new())
            .with_cert_compression_algorithms(alloc::vec![algorithm::ZSTD]);
        let mut client = ClientConnection::new(config, "h", &mut rng).unwrap();
        client.state = State::WaitCertificate;
        assert!(matches!(
            client.handle_handshake_for_test(msg.clone()),
            Err(Error::IllegalParameter)
        ));

        let mut rng = HmacDrbg::<Sha256>::new(b"cc-uninvited", b"nonce", &[]);
        let config =
            ClientConfig::new(RootCertStore::new()).with_cert_compression_algorithms(Vec::new());
        let mut client = ClientConnection::new(config, "h", &mut rng).unwrap();
        client.state = State::WaitCertificate;
        assert!(matches!(
            client.handle_handshake_for_test(msg.clone()),
            Err(Error::UnexpectedMessage)
        ));

        // Control: with zlib advertised the message is decompressed and
        // fails only later, on the empty certificate list.
        let mut rng = HmacDrbg::<Sha256>::new(b"cc-advertised", b"nonce", &[]);
        let config = ClientConfig::new(RootCertStore::new())
            .with_cert_compression_algorithms(alloc::vec![algorithm::ZLIB]);
        let mut client = ClientConnection::new(config, "h", &mut rng).unwrap();
        client.state = State::WaitCertificate;
        assert!(matches!(
            client.handle_handshake_for_test(msg),
            Err(Error::BadCertificate)
        ));
    }

    /// A client parked in `AwaitingCertVerifySignature` (external mTLS
    /// signer) keeps the 1-RTT secrets in `pending_flight`. A fatal error or
    /// alert used to close the connection but leave that flight in place, so
    /// a later `provide_signature` emitted CertificateVerify + Finished,
    /// installed application keys and reported the handshake complete on a
    /// dead connection. It must now refuse and emit nothing.
    #[test]
    fn provide_signature_after_failure_does_not_resurrect_connection() {
        let suspended = |seed: &[u8]| {
            let mut rng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
            let mut client =
                ClientConnection::new(ClientConfig::new(RootCertStore::new()), "h", &mut rng)
                    .unwrap();
            let _ = client.write_tls();
            // Just enough handshake state for `finish_client_flight` to run.
            client.core.transcript.set_alg(HashAlg::Sha256);
            client.ks = Some(KeySchedule::new(HashAlg::Sha256));
            client.client_hs_secret = Some(Secret::new(&[0x44; 32]));
            client.state = State::AwaitingCertVerifySignature;
            client.pending_flight = Some(PendingClientFlight {
                scheme: SignatureScheme(0x0403),
                content: alloc::vec![0x20; 64],
                suite: lookup_suite(CipherSuite::AES_128_GCM_SHA256).unwrap(),
                cats: Secret::new(&[0x11; 32]),
                sats: Secret::new(&[0x22; 32]),
            });
            assert!(client.pending_signature().is_some());
            client
        };
        let check_dead = |client: &mut ClientConnection| {
            assert!(client.pending_signature().is_none());
            assert!(matches!(
                client.provide_signature(alloc::vec![0x33; 64]),
                Err(Error::InappropriateState)
            ));
            assert!(!client.is_handshake_complete());
            assert!(client.state == State::Closed);
            assert!(client.send_application_data(b"x").is_err());
        };

        // Fatal alert from the peer (handshake_failure).
        let mut client = suspended(b"sig-after-alert");
        client.read_tls(&[21, 3, 3, 0, 2, 2, 40]);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
        ));
        let _ = client.write_tls();
        check_dead(&mut client);
        assert!(client.write_tls().is_empty(), "nothing may be emitted");

        // Pre-completion close_notify.
        let mut client = suspended(b"sig-after-close");
        client.read_tls(&[21, 3, 3, 0, 2, 1, 0]);
        assert!(client.process_new_packets().is_err());
        let _ = client.write_tls();
        check_dead(&mut client);

        // A local protocol error (`fail()`): the peer sends a handshake
        // message while our flight is suspended.
        let mut client = suspended(b"sig-after-fail");
        client.read_tls(&[22, 3, 3, 0, 4, 20, 0, 0, 0]);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));
        let _ = client.write_tls(); // the fatal alert
        check_dead(&mut client);
        assert!(client.write_tls().is_empty(), "nothing may be emitted");

        // Control: while genuinely suspended, the signature is accepted.
        let mut client = suspended(b"sig-live");
        assert!(client.provide_signature(alloc::vec![0x33; 64]).is_ok());
        assert!(client.is_handshake_complete());
    }

    /// Wave 3b.2: when [`ClientConfig::ech`] is set to a Real
    /// `ECHConfigList`, the client's first `ClientHello` on the wire is
    /// the **outer** CH — its SNI carries the `public_name` from the
    /// `ECHConfig` rather than the application-level `server_name`.
    /// Round-tripping the outer CH through `try_decap_inner` with the
    /// matching server key ring recovers the **inner** CH, whose SNI
    /// is the original `server_name`.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_client_seals_outer_with_public_name() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::outer::try_decap_inner;

        // Fresh server-side ECH key with public_name = "public.example".
        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-3b2-keygen", b"nonce", &[]);
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x42,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let config = pair.config().clone();
        let list = crate::tls::ech::EchConfigList::new(alloc::vec![config.clone()]);
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);

        // Build a client config that wants real ECH against `list`.
        let mut cfg = ClientConfig::new(RootCertStore::new());
        cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list));

        // Drive the client. The inner SNI is "secret.example"; the
        // outer SNI must be "public.example".
        let inner_sni = "secret.example";
        let mut rng = HmacDrbg::<Sha256>::new(b"ech-3b2-client", b"nonce", &[]);
        let mut client = ClientConnection::new(cfg, inner_sni, &mut rng).unwrap();

        // First emitted record is the outer CH as a plaintext handshake
        // record. Extract the handshake message bytes (header + body).
        let out = client.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Handshake);
        let outer_msg = rec.fragment.to_vec();

        // Outer CH SNI must be the public_name.
        let mut c = ReadCursor::new(&outer_msg);
        assert_eq!(c.u8().unwrap(), hs_type::CLIENT_HELLO);
        let body = c.vec_u24().unwrap();
        let outer_ch = ClientHello::decode(body).unwrap();
        let outer_sni_body = ext::find(&outer_ch.extensions, ExtensionType::SERVER_NAME)
            .expect("outer CH has SNI extension");
        let outer_sni = crate::tls::codec::extension::parse_server_name(outer_sni_body)
            .unwrap()
            .expect("outer SNI present");
        assert_eq!(outer_sni, "public.example");

        // The outer CH must carry an encrypted_client_hello extension.
        assert!(
            ext::find(&outer_ch.extensions, ExtensionType::ENCRYPTED_CLIENT_HELLO).is_some(),
            "outer CH missing encrypted_client_hello"
        );

        // HPKE-decap → recover the inner CH bytes; its SNI must be the
        // application-level inner SNI.
        let inner_msg = try_decap_inner(&outer_msg, &ring)
            .expect("server-side decap")
            .inner_ch_bytes;
        let mut ic = ReadCursor::new(&inner_msg);
        assert_eq!(ic.u8().unwrap(), hs_type::CLIENT_HELLO);
        let inner_body = ic.vec_u24().unwrap();
        let inner_ch = ClientHello::decode(inner_body).unwrap();
        let inner_sni_body = ext::find(&inner_ch.extensions, ExtensionType::SERVER_NAME)
            .expect("inner CH has SNI extension");
        let inner_sni_parsed = crate::tls::codec::extension::parse_server_name(inner_sni_body)
            .unwrap()
            .expect("inner SNI present");
        assert_eq!(inner_sni_parsed, inner_sni);

        // draft-ietf-tls-esni-22 §6.1: the outer hello carries a fresh
        // random of its own; the inner one is the connection's.
        assert_ne!(
            outer_ch.random, inner_ch.random,
            "ClientHelloOuter.random must be independent of ClientHelloInner.random"
        );
        assert_eq!(inner_ch.random, client.client_random());
    }

    /// RFC 6066 §3 applies inside ECH too: an IP-literal reference identity
    /// leaves the inner hello without `server_name` (padded by the whole
    /// missing extension, draft-ietf-tls-esni-22 §6.1.3), while the outer
    /// hello still names the `public_name`.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_inner_hello_omits_sni_for_ip_literal() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::outer::try_decap_inner;

        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-inner-ip-keygen", b"nonce", &[]);
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x22,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let list = crate::tls::ech::EchConfigList::new(alloc::vec![pair.config().clone()]);
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);

        let mut cfg = ClientConfig::new(RootCertStore::new());
        cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list));
        let mut rng = HmacDrbg::<Sha256>::new(b"ech-inner-ip-client", b"nonce", &[]);
        let mut client = ClientConnection::new(cfg, "192.0.2.1", &mut rng).unwrap();
        let out = client.write_tls();
        let outer_msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
        let outer_ch = ClientHello::decode(&outer_msg[4..]).unwrap();
        let outer_sni = crate::tls::codec::extension::parse_server_name(
            ext::find(&outer_ch.extensions, ExtensionType::SERVER_NAME).expect("outer SNI"),
        )
        .unwrap()
        .expect("outer SNI present");
        assert_eq!(outer_sni, "public.example");
        let inner_msg = try_decap_inner(&outer_msg, &ring)
            .expect("server-side decap")
            .inner_ch_bytes;
        let inner_ch = ClientHello::decode(&inner_msg[4..]).unwrap();
        assert!(ext::find(&inner_ch.extensions, ExtensionType::SERVER_NAME).is_none());
    }

    /// draft-ietf-tls-esni-22 §6.1: ClientHelloInner "MUST NOT offer to
    /// negotiate TLS 1.2 or below". A version-spanning client (the default
    /// `min 1.2 / max 1.3` range) used to put its hybrid `supported_versions`
    /// in the inner hello as well. The outer hello no longer offers 1.2
    /// either (§6.1.7, see `ech_real_config_refuses_tls12_server_hello`):
    /// neither hello carries the 1.2 version, suites or ticket extension.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_inner_hello_offers_tls13_only() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::{EchKeyPair, EchKeyRing};
        use crate::tls::ech::outer::try_decap_inner;

        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-inner-ver-keygen", b"nonce", &[]);
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x21,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let list = crate::tls::ech::EchConfigList::new(alloc::vec![pair.config().clone()]);
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);

        let mut cfg = ClientConfig::new(RootCertStore::new());
        cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list));
        cfg.offer_tls12 = true;
        // A stored 1.2 ticket yields to real ECH, like a 1.3 session does.
        cfg.tls12_session = Some(session12(alloc::vec![0xAB; 16], "secret.example"));
        let mut rng = HmacDrbg::<Sha256>::new(b"ech-inner-ver-client", b"nonce", &[]);
        let mut client = ClientConnection::new(cfg, "secret.example", &mut rng).unwrap();
        let out = client.write_tls();
        let outer_msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
        let outer_ch = ClientHello::decode(&outer_msg[4..]).unwrap();
        let inner_msg = try_decap_inner(&outer_msg, &ring)
            .expect("server-side decap")
            .inner_ch_bytes;
        let inner_ch = ClientHello::decode(&inner_msg[4..]).unwrap();

        for (name, ch) in [("outer", &outer_ch), ("inner", &inner_ch)] {
            assert_eq!(
                ext::find(&ch.extensions, ExtensionType::SUPPORTED_VERSIONS),
                Some(&[0x02, 0x03, 0x04][..]),
                "{name} hello must offer TLS 1.3 only"
            );
            assert!(
                ch.cipher_suites.iter().all(|s| suite_hash(*s).is_some()),
                "{name} hello must not list TLS 1.2 suites"
            );
            assert!(ext::find(&ch.extensions, ExtensionType::SESSION_TICKET).is_none());
            assert!(ch.session_id.is_empty());
        }
    }

    /// draft-ietf-tls-esni-22 §6.1.6 / §6.1.7: a TLS 1.2 answer to a real-ECH
    /// hello used to flip the engine into a downgrade to `ClientConnection12`,
    /// which verified the certificate against the *inner* name, never raised
    /// `ech_required`, and produced a usable connection with ECH silently
    /// dropped. The hello no longer offers 1.2, and a 1.2 ServerHello is
    /// refused even if the offer were somehow still set.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_real_config_refuses_tls12_server_hello() {
        use crate::hpke::{HpkeAead, HpkeKdf};
        use crate::tls::codec::{CipherSuite, ServerHello};
        use crate::tls::ech::HpkeSymCipherSuite;

        let pair = ech_pair(
            b"ech-tls12-keygen",
            0x31,
            alloc::vec![HpkeSymCipherSuite {
                kdf_id: HpkeKdf::HkdfSha256.id(),
                aead_id: HpkeAead::Aes128Gcm.id(),
            }],
        );
        let list = crate::tls::ech::EchConfigList::new(alloc::vec![pair.config().clone()]);
        // A genuine TLS 1.2 ServerHello: no `supported_versions`, no
        // downgrade sentinel, ECDHE-RSA-AES128-GCM-SHA256.
        let sh = ServerHello {
            random: [0x11; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite(0xc02f),
            extensions: alloc::vec![],
        };
        let raw = sh.encode();

        for force_offer in [false, true] {
            let mut cfg = ClientConfig::new(RootCertStore::new());
            cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list.clone()));
            cfg.offer_tls12 = true;
            let mut rng = HmacDrbg::<Sha256>::new(b"ech-tls12-client", b"nonce", &[]);
            let mut client = ClientConnection::new(cfg, "secret.example", &mut rng).unwrap();
            let _ = client.write_tls();
            assert!(client.ech_state.is_some());
            assert!(!client.offer_tls12, "real ECH must not offer TLS 1.2");
            // Belt and braces: the ServerHello guard holds on its own.
            client.offer_tls12 = force_offer;
            assert!(matches!(
                client.on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw),
                Err(Error::UnsupportedVersion)
            ));
            assert!(!client.downgrade_requested());
        }
    }

    /// Real ECH and PSK resumption are not combined yet; when both are
    /// configured the client used to give up on sealing and send a plain
    /// hello with the real `server_name` in cleartext — exactly what ECH
    /// exists to prevent. The session must yield to ECH instead.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_real_config_wins_over_a_stored_session() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::EchKeyPair;

        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-psk-keygen", b"nonce", &[]);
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
        let list = crate::tls::ech::EchConfigList::new(alloc::vec![pair.config().clone()]);

        let inner_sni = "secret.example";
        let session = StoredSession {
            server_name: inner_sni.into(),
            ticket: alloc::vec![0x41; 16],
            psk: crate::zeroize::Zeroizing::new(alloc::vec![0x5a; 32]),
            age_add: 0,
            lifetime_seconds: 7200,
            received_at: system_now().unwrap_or_else(|| Time::from_unix(0)),
            max_early_data_size: None,
            negotiated_alpn: None,
            verify_certificates: true,
            cipher_suite_hash: HashAlg::Sha256,
            cipher_suite: CipherSuite::AES_128_GCM_SHA256.0,
        };
        let mut cfg = ClientConfig::new(RootCertStore::new()).with_session(session);
        cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list));
        let mut rng = HmacDrbg::<Sha256>::new(b"ech-psk-client", b"nonce", &[]);
        let mut client = ClientConnection::new(cfg, inner_sni, &mut rng).unwrap();

        assert!(client.psk_offered.is_empty(), "the session must be dropped");
        assert!(client.ech_state.is_some(), "the hello must be sealed");
        let out = client.write_tls();
        assert!(
            !out.windows(inner_sni.len())
                .any(|w| w == inner_sni.as_bytes()),
            "the real server_name must not appear in cleartext"
        );
        let outer_msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
        let outer_ch = ClientHello::decode(&outer_msg[4..]).unwrap();
        assert!(ext::find(&outer_ch.extensions, ExtensionType::PRE_SHARED_KEY).is_none());
        let sni = crate::tls::codec::extension::parse_server_name(
            ext::find(&outer_ch.extensions, ExtensionType::SERVER_NAME).unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(sni, "public.example");
    }

    /// draft-ietf-tls-esni-22 §6.1.4/§6.1.6: when the client attempted
    /// real ECH and the server's HelloRetryRequest does NOT confirm ECH
    /// acceptance, the handshake continues under the OUTER identity.
    /// CH2 must keep `public_name` as its cleartext SNI (and still carry
    /// an `encrypted_client_hello` extension) — it must never fall back
    /// to emitting the real inner `server_name` in cleartext, which is
    /// exactly the name ECH exists to hide.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_hrr_without_confirmation_does_not_leak_inner_sni() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::codec::{CipherSuite, HRR_RANDOM, ServerHello};
        use crate::tls::ech::HpkeSymCipherSuite;
        use crate::tls::ech::keys::EchKeyPair;

        // Fresh server-side ECH key with public_name = "public.example".
        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"ech-hrr-keygen", b"nonce", &[]);
        let suites = alloc::vec![HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        }];
        let pair = EchKeyPair::generate(
            &mut keygen_rng,
            HpkeKem::DhkemX25519HkdfSha256,
            0x42,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen");
        let list = crate::tls::ech::EchConfigList::new(alloc::vec![pair.config().clone()]);

        let mut cfg = ClientConfig::new(RootCertStore::new());
        cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list));

        let inner_sni = "secret.example";
        let mut rng = HmacDrbg::<Sha256>::new(b"ech-hrr-client", b"nonce", &[]);
        let mut client = ClientConnection::new(cfg, inner_sni, &mut rng).unwrap();
        // Drain CH1.
        let _ = client.write_tls();

        // HelloRetryRequest with a cookie and NO encrypted_client_hello
        // confirmation extension: an ECH-unaware (or rejecting) server.
        let cookie_body: alloc::vec::Vec<u8> = alloc::vec![0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
        let hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: alloc::vec![],
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (ExtensionType(0x002c), cookie_body),
            ],
        };
        let raw = hrr.encode();
        let mut c = ReadCursor::new(&raw);
        assert_eq!(c.u8().unwrap(), hs_type::SERVER_HELLO);
        let body = c.vec_u24().unwrap();
        client
            .on_server_hello(hs_type::SERVER_HELLO, body, &raw)
            .expect("HRR without ECH confirmation must be processable");

        // CH2 goes out next. It must NOT contain the inner SNI in
        // cleartext anywhere in the record stream.
        let out = client.write_tls();
        assert!(
            !out.windows(inner_sni.len())
                .any(|w| w == inner_sni.as_bytes()),
            "CH2 leaks the real (inner) server_name in cleartext"
        );

        // And structurally: CH2's SNI is the ECHConfig public_name and
        // the encrypted_client_hello extension is still present.
        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Handshake);
        let mut hc = ReadCursor::new(rec.fragment);
        assert_eq!(hc.u8().unwrap(), hs_type::CLIENT_HELLO);
        let ch2_body = hc.vec_u24().unwrap();
        let ch2 = ClientHello::decode(ch2_body).unwrap();
        let sni_body =
            ext::find(&ch2.extensions, ExtensionType::SERVER_NAME).expect("CH2 has SNI extension");
        let sni = crate::tls::codec::extension::parse_server_name(sni_body)
            .unwrap()
            .expect("CH2 SNI present");
        assert_eq!(sni, "public.example");
        assert!(
            ext::find(&ch2.extensions, ExtensionType::ENCRYPTED_CLIENT_HELLO).is_some(),
            "CH2 must keep the encrypted_client_hello extension on the rejection path"
        );
        // The cookie must be echoed verbatim (RFC 8446 §4.1.4).
        let echoed = ch2
            .extensions
            .iter()
            .find(|(t, _)| t.0 == 0x002c)
            .expect("CH2 echoes the cookie");
        assert_eq!(echoed.1, alloc::vec![0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
        // RFC 8446 §4.1.2: CH2-outer reuses CH1-outer's (fresh, draft §6.1)
        // random — not the inner one.
        let outer_random = client.ech_state.as_ref().unwrap().outer_random;
        assert_eq!(ch2.random, outer_random);
        assert_ne!(ch2.random, client.client_random());
    }

    /// RFC 9849 §6.1.4: a HelloRetryRequest whose 8-byte
    /// `encrypted_client_hello` confirmation does not match is an ECH
    /// *rejection*, handled like an HRR without the extension — the client
    /// carries on with the outer handshake. It used to abort on the spot
    /// with `Error::EchRejected(vec![])`, the error that tells the
    /// application "a server authenticated for `public_name` disabled ECH"
    /// (and so invites a retry without ECH), although a HelloRetryRequest
    /// is a plaintext message anyone who saw the ClientHello can forge.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_hrr_with_forged_confirmation_continues_outer_handshake() {
        use crate::hpke::{HpkeAead, HpkeKdf};
        use crate::tls::codec::{CipherSuite, HRR_RANDOM, ServerHello};
        use crate::tls::ech::HpkeSymCipherSuite;

        let pair = ech_pair(
            b"ech-hrr-forged-keygen",
            0x42,
            alloc::vec![HpkeSymCipherSuite {
                kdf_id: HpkeKdf::HkdfSha256.id(),
                aead_id: HpkeAead::Aes128Gcm.id(),
            }],
        );
        let list = crate::tls::ech::EchConfigList::new(alloc::vec![pair.config().clone()]);
        let mut cfg = ClientConfig::new(RootCertStore::new());
        cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list));

        let inner_sni = "secret.example";
        let mut rng = HmacDrbg::<Sha256>::new(b"ech-hrr-forged-client", b"nonce", &[]);
        let mut client = ClientConnection::new(cfg, inner_sni, &mut rng).unwrap();
        // Drain CH1.
        let _ = client.write_tls();

        // What an attacker without any key can build from the observed
        // ClientHelloOuter: TLS 1.3, an offered suite, the echoed (empty)
        // session id, a cookie, and 8 arbitrary confirmation bytes.
        let hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: alloc::vec![],
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (
                    ExtensionType(0x002c),
                    alloc::vec![0x00, 0x04, 0xde, 0xad, 0xbe, 0xef],
                ),
                (
                    ExtensionType::ENCRYPTED_CLIENT_HELLO,
                    alloc::vec![0x5a, 0xa5, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
                ),
            ],
        };
        let raw = hrr.encode();
        client
            .on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw)
            .expect("a mismatching HRR confirmation is a rejection, not an abort");
        assert_eq!(client.ech_outcome(), Some(EchOutcome::Rejected));
        assert!(client.is_handshaking());

        // The retry ClientHello is the OUTER one: `public_name` in the
        // clear, the extension kept, the real name nowhere in cleartext.
        let out = client.write_tls();
        assert!(
            !out.windows(inner_sni.len())
                .any(|w| w == inner_sni.as_bytes()),
            "CH2 leaks the real (inner) server_name in cleartext"
        );
        let (ch2, _) = outer_ech_ext(&out);
        let sni = crate::tls::codec::extension::parse_server_name(
            ext::find(&ch2.extensions, ExtensionType::SERVER_NAME).expect("CH2 has SNI"),
        )
        .unwrap()
        .expect("CH2 SNI present");
        assert_eq!(sni, "public.example");
        assert_eq!(
            ch2.random,
            client.ech_state.as_ref().unwrap().outer_random,
            "CH2 must be the outer hello"
        );
        // From here the certificate is checked against `public_name`, and
        // `EchRejected` can only come out of `on_finished`.
        assert_eq!(client.reference_name(), "public.example");

        // The forger cannot finish the handshake. Whatever it sends next,
        // the failure is never the "authenticated rejection" error.
        let sh = ServerHello {
            random: [0x11; 32],
            session_id: alloc::vec![],
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04])],
        };
        let raw = sh.encode();
        let err = client
            .on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw)
            .expect_err("a ServerHello without key_share cannot be accepted");
        assert!(
            !matches!(err, Error::EchRejected(_)),
            "EchRejected before the server authenticated: {err:?}"
        );
    }

    /// Builds a real-ECH client config from `list` and a server key ring
    /// holding `pairs`, for the config-selection tests below.
    #[cfg(feature = "ech")]
    fn ech_pair(
        seed: &[u8],
        config_id: u8,
        suites: alloc::vec::Vec<crate::tls::ech::HpkeSymCipherSuite>,
    ) -> crate::tls::ech::keys::EchKeyPair {
        let mut keygen_rng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        crate::tls::ech::keys::EchKeyPair::generate(
            &mut keygen_rng,
            crate::hpke::HpkeKem::DhkemX25519HkdfSha256,
            config_id,
            b"public.example",
            64,
            suites,
        )
        .expect("ech keygen")
    }

    /// The `encrypted_client_hello` extension of the ClientHello in `out`
    /// (the first record), decoded to its outer form.
    #[cfg(feature = "ech")]
    fn outer_ech_ext(out: &[u8]) -> (ClientHello, crate::tls::ech::extension::EchExtension) {
        let msg = read_record(out).unwrap().unwrap().fragment.to_vec();
        let ch = ClientHello::decode(&msg[4..]).unwrap();
        let body = ext::find(&ch.extensions, ExtensionType::ENCRYPTED_CLIENT_HELLO)
            .expect("encrypted_client_hello")
            .to_vec();
        let parsed = crate::tls::ech::extension::EchExtension::decode(&body).unwrap();
        (ch, parsed)
    }

    /// draft-ietf-tls-esni-22 §6.1: the client seals under "a compatible
    /// ECHConfig". A list whose first draft-22 entry names a KEM this
    /// crate does not implement (0x0021), and whose second entry leads
    /// with an unknown (KDF, AEAD) pair before a supported one, used to
    /// make the client give up on ECH altogether and send the real
    /// `server_name` in cleartext under a GREASE extension. It must skip
    /// to the usable entry and pick the usable suite within it.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_client_selects_first_usable_config_and_suite() {
        use crate::hpke::{HpkeAead, HpkeKdf};
        use crate::tls::ech::extension::EchExtension;
        use crate::tls::ech::keys::EchKeyRing;
        use crate::tls::ech::outer::try_decap_inner;
        use crate::tls::ech::{EchConfig, EchConfigContents, HpkeKeyConfig, HpkeSymCipherSuite};

        let good = HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        };
        let exotic = HpkeSymCipherSuite {
            kdf_id: 0x7f01,
            aead_id: 0x7f02,
        };
        // Entry 0: draft-22 version, unknown KEM 0x0021 — parses, cannot be
        // sealed against.
        let unknown_kem = EchConfig::new(EchConfigContents {
            key_config: HpkeKeyConfig {
                config_id: 0x10,
                kem_id: 0x0021,
                public_key: alloc::vec![0xAA; 32],
                cipher_suites: alloc::vec![good],
            },
            maximum_name_length: 64,
            public_name: b"public.example".to_vec(),
            extensions: alloc::vec![],
        });
        // Entry 1: usable KEM, exotic suite listed first, usable one second.
        let pair = ech_pair(b"ech-select-keygen", 0x11, alloc::vec![exotic, good]);
        let list =
            crate::tls::ech::EchConfigList::new(alloc::vec![unknown_kem, pair.config().clone()]);
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);

        let mut cfg = ClientConfig::new(RootCertStore::new());
        cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list));
        let mut rng = HmacDrbg::<Sha256>::new(b"ech-select-client", b"nonce", &[]);
        let mut client = ClientConnection::new(cfg, "secret.example", &mut rng).unwrap();
        let out = client.write_tls();

        let (outer_ch, parsed) = outer_ech_ext(&out);
        let EchExtension::Outer {
            cipher_suite,
            config_id,
            ..
        } = parsed
        else {
            panic!("outer hello must carry an outer-form ECH extension");
        };
        assert_eq!(config_id, 0x11, "must skip the unknown-KEM entry");
        assert_eq!(cipher_suite, good, "must skip the exotic suite");
        let sni = crate::tls::codec::extension::parse_server_name(
            ext::find(&outer_ch.extensions, ExtensionType::SERVER_NAME).unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(sni, "public.example");
        assert!(!out.windows(14).any(|w| w == b"secret.example"));
        // And it is real ECH, not GREASE: the server key decrypts it.
        let inner = try_decap_inner(read_record(&out).unwrap().unwrap().fragment, &ring)
            .expect("server-side decap")
            .inner_ch_bytes;
        let inner_ch = ClientHello::decode(&inner[4..]).unwrap();
        let inner_sni = crate::tls::codec::extension::parse_server_name(
            ext::find(&inner_ch.extensions, ExtensionType::SERVER_NAME).unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(inner_sni, "secret.example");
    }

    /// A real-ECH client whose `ECHConfigList` has no entry it can seal
    /// against must fail closed at construction — never emit a hello with
    /// the real `server_name` in the clear (that is what it used to do,
    /// with a GREASE extension and no signal to the caller).
    #[cfg(feature = "ech")]
    #[test]
    fn ech_client_refuses_cleartext_fallback_when_no_config_is_usable() {
        use crate::hpke::{HpkeAead, HpkeKdf};
        use crate::tls::ech::{EchConfig, EchConfigContents, HpkeKeyConfig, HpkeSymCipherSuite};

        let good = HpkeSymCipherSuite {
            kdf_id: HpkeKdf::HkdfSha256.id(),
            aead_id: HpkeAead::Aes128Gcm.id(),
        };
        let entry = |config_id: u8, kem_id: u16, suites: alloc::vec::Vec<HpkeSymCipherSuite>| {
            EchConfig::new(EchConfigContents {
                key_config: HpkeKeyConfig {
                    config_id,
                    kem_id,
                    public_key: alloc::vec![0xAA; 32],
                    cipher_suites: suites,
                },
                maximum_name_length: 64,
                public_name: b"public.example".to_vec(),
                extensions: alloc::vec![],
            })
        };
        let unknown_version = EchConfig {
            version: 0xfe0c,
            contents: None,
            raw_contents: alloc::vec![0u8; 8],
        };
        let lists = [
            // Unknown KEM only.
            alloc::vec![entry(0x20, 0x0021, alloc::vec![good])],
            // Known KEM, no implemented symmetric suite.
            alloc::vec![entry(
                0x21,
                0x0020,
                alloc::vec![HpkeSymCipherSuite {
                    kdf_id: 0x7f01,
                    aead_id: 0x7f02,
                }]
            )],
            // Unknown version only.
            alloc::vec![unknown_version],
            // Empty list.
            alloc::vec![],
        ];
        for (i, configs) in lists.into_iter().enumerate() {
            let list = crate::tls::ech::EchConfigList::new(configs);
            let mut cfg = ClientConfig::new(RootCertStore::new());
            cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list));
            let mut rng = HmacDrbg::<Sha256>::new(b"ech-unusable-client", b"nonce", &[]);
            match ClientConnection::new(cfg, "secret.example", &mut rng) {
                Err(Error::EchConfigUnusable) => {}
                Ok(_) => panic!("list {i}: constructed a client without usable ECH"),
                Err(e) => panic!("list {i}: unexpected error {e:?}"),
            }
        }

        // A well-formed but garbage public key passes the selection filter
        // and fails at HPKE setup; that must also fail closed.
        let list =
            crate::tls::ech::EchConfigList::new(alloc::vec![EchConfig::new(EchConfigContents {
                key_config: HpkeKeyConfig {
                    config_id: 0x22,
                    kem_id: 0x0010,
                    public_key: alloc::vec![0x00; 3],
                    cipher_suites: alloc::vec![good],
                },
                maximum_name_length: 64,
                public_name: b"public.example".to_vec(),
                extensions: alloc::vec![],
            })]);
        let mut cfg = ClientConfig::new(RootCertStore::new());
        cfg.ech = Some(crate::tls::ech::EchClient::from_config_list(list));
        let mut rng = HmacDrbg::<Sha256>::new(b"ech-badkey-client", b"nonce", &[]);
        assert!(
            ClientConnection::new(cfg, "secret.example", &mut rng).is_err(),
            "a config whose key HPKE rejects must not yield a cleartext hello"
        );
    }

    /// A HelloRetryRequest cookie is echoed verbatim in CH2, so an
    /// oversized one used to make the ClientHello encoder overflow its
    /// `u16` extensions-block length and panic — a pre-auth remote crash.
    /// It must be rejected with `illegal_parameter` instead.
    #[test]
    fn client_rejects_oversized_hrr_cookie() {
        use crate::tls::codec::{CipherSuite, HRR_RANDOM, ServerHello};

        let mut rng = HmacDrbg::<Sha256>::new(b"hrr-big-cookie", b"nonce", &[]);
        let mut client = ClientConnection::new(
            ClientConfig::new(RootCertStore::new()),
            "example.com",
            &mut rng,
        )
        .unwrap();
        let _ = client.write_tls();

        let mut cookie_body = alloc::vec![0xFDu8, 0xE8]; // opaque cookie<...>: 65000
        cookie_body.extend(core::iter::repeat_n(0x41u8, 65_000));
        let hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: alloc::vec![],
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (ExtensionType(0x002c), cookie_body),
            ],
        };
        let raw = hrr.encode();
        let mut c = ReadCursor::new(&raw);
        assert_eq!(c.u8().unwrap(), hs_type::SERVER_HELLO);
        let body = c.vec_u24().unwrap();
        assert!(matches!(
            client.on_server_hello(hs_type::SERVER_HELLO, body, &raw),
            Err(Error::IllegalParameter)
        ));

        // Control: a small cookie is still accepted and echoed.
        let mut rng2 = HmacDrbg::<Sha256>::new(b"hrr-ok-cookie", b"nonce", &[]);
        let mut client2 = ClientConnection::new(
            ClientConfig::new(RootCertStore::new()),
            "example.com",
            &mut rng2,
        )
        .unwrap();
        let _ = client2.write_tls();
        let hrr_ok = ServerHello {
            random: HRR_RANDOM,
            session_id: alloc::vec![],
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (
                    ExtensionType(0x002c),
                    alloc::vec![0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]
                ),
            ],
        };
        let raw_ok = hrr_ok.encode();
        let mut c2 = ReadCursor::new(&raw_ok);
        assert_eq!(c2.u8().unwrap(), hs_type::SERVER_HELLO);
        let body_ok = c2.vec_u24().unwrap();
        client2
            .on_server_hello(hs_type::SERVER_HELLO, body_ok, &raw_ok)
            .expect("a normal-sized cookie is processable");
    }

    /// A `NewSessionTicket` carrying a ticket too large to fit any
    /// ClientHello must not be turned into a resumable session: offering
    /// it back would overflow the `pre_shared_key` encoder.
    #[test]
    fn client_does_not_store_oversized_session_ticket() {
        fn nst(ticket_len: usize) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&3600u32.to_be_bytes()); // ticket_lifetime
            body.extend_from_slice(&0u32.to_be_bytes()); // ticket_age_add
            body.push(8); // nonce<0..255>
            body.extend_from_slice(&[0u8; 8]);
            body.extend_from_slice(&(ticket_len as u16).to_be_bytes());
            body.extend(core::iter::repeat_n(0x5Au8, ticket_len));
            body.extend_from_slice(&[0, 0]); // no extensions
            let mut msg = alloc::vec![hs_type::NEW_SESSION_TICKET];
            let l = body.len();
            msg.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
            msg.extend_from_slice(&body);
            msg
        }

        let mut rng = HmacDrbg::<Sha256>::new(b"nst-big-ticket", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), "h", &mut rng).unwrap();
        let _ = client.write_tls();
        // Park the engine where post-handshake messages are processed and
        // give it what a completed handshake would have left behind.
        client.state = State::Connected;
        client.suite = lookup_suite(CipherSuite::AES_128_GCM_SHA256);
        client.rms = Some(Secret::new(&[0x11u8; 32]));

        client
            .handle_handshake_for_test(nst(MAX_SESSION_TICKET_LEN + 1))
            .unwrap();
        assert!(
            client.take_session().is_none(),
            "an unofferable ticket must not become a resumable session"
        );
        // Control: a normal-sized ticket still resumes.
        client.handle_handshake_for_test(nst(64)).unwrap();
        assert!(client.take_session().is_some());
    }

    /// RFC 8446 §4.6.1 / §2.2: a stored session is scoped to the server
    /// that issued it and to its lifetime. Since a resumed handshake
    /// carries no certificate, offering the PSK to another name — or long
    /// after it expired — must not happen.
    // Session tickets / PSK resumption need a wall clock: without `std`,
    // `now()` is 0, no ticket is issued and the age check never runs.
    #[cfg(feature = "std")]
    #[test]
    fn client_only_offers_a_session_to_its_own_server_within_its_lifetime() {
        fn session(name: &str, age_secs: u64) -> StoredSession {
            let now = system_now().map(|t| t.to_unix()).unwrap_or(1_700_000_000);
            StoredSession {
                server_name: name.into(),
                ticket: alloc::vec![0x41; 16],
                psk: crate::zeroize::Zeroizing::new(alloc::vec![0x5a; 32]),
                age_add: 0,
                lifetime_seconds: 3600,
                received_at: Time::from_unix(now.saturating_sub(age_secs)),
                max_early_data_size: None,
                negotiated_alpn: None,
                verify_certificates: true,
                cipher_suite_hash: HashAlg::Sha256,
                cipher_suite: CipherSuite::AES_128_GCM_SHA256.0,
            }
        }
        fn offers_psk(session: StoredSession, connect_to: &str) -> bool {
            let mut rng = HmacDrbg::<Sha256>::new(b"psk-scope", connect_to.as_bytes(), &[]);
            let config = ClientConfig::new(RootCertStore::new()).with_session(session);
            let client = ClientConnection::new(config, connect_to, &mut rng).unwrap();
            !client.psk_offered.is_empty()
        }

        // Control: same name, fresh ticket.
        assert!(offers_psk(session("h.example", 10), "h.example"));
        // Host names are ASCII-case-insensitive.
        assert!(offers_psk(session("H.Example", 10), "h.example"));
        // Different server: never offer it.
        assert!(!offers_psk(session("other.example", 10), "h.example"));
        // Past `received_at + lifetime_seconds`.
        assert!(!offers_psk(session("h.example", 7200), "h.example"));
        // Too large to ever fit a ClientHello.
        let mut huge = session("h.example", 10);
        huge.ticket = alloc::vec![0x41; MAX_SESSION_TICKET_LEN + 1];
        assert!(!offers_psk(huge, "h.example"));
        // Minted without certificate verification: a verifying connection
        // must not inherit that weaker context (a resumed handshake presents
        // no certificate at all).
        let mut unverified = session("h.example", 10);
        unverified.verify_certificates = false;
        assert!(!offers_psk(unverified, "h.example"));
    }
}
