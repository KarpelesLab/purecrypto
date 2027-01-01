//! Unified configuration shared between TLS 1.2, TLS 1.3, DTLS 1.2, and
//! DTLS 1.3, in both client and server roles.
//!
//! The library currently has eight per-(version, role) config types ;
//! [`Config`] collapses them into one. Role is chosen at
//! [`super::Connection`] construction time; version is bounded by
//! [`Config::min_version`] / [`Config::max_version`].

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::ec::{BoxedEcdsaPrivateKey, Ed448PrivateKey, Ed25519PrivateKey};
use crate::rsa::BoxedRsaPrivateKey;
use crate::signature_registry::SignaturePolicy;

use super::groups::NamedGroup;
use super::keylog::KeyLog;
use super::pki::{CrlStore, RootCertStore};
use super::psk::{ExternalPsk, PskKeyExchangeMode};
use super::reneg::{RenegotiationLimit, RenegotiationLimitAction, RenegotiationPolicy};
use super::secret::Secret32;
use super::version::ProtocolVersion;
use crate::x509::Time;

#[cfg(feature = "std")]
use super::conn::ReplayWindow;

/// A signing key for the local endpoint (server certificate signing, or
/// client mTLS signing).
///
/// Renamed from `ServerKey` (which used to be misleadingly named for what is
/// also the client mTLS key). The old name remains as a
/// `pub type ServerKey = SigningKey;` alias for one
/// release.
///
/// The PQ variants (`MlDsa*`) carry their full key material inline. Since
/// this enum is held once per [`Config`] (effectively per endpoint), the
/// variant-size disparity flagged by `clippy::large_enum_variant` is a
/// non-issue.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
#[non_exhaustive]
pub enum SigningKey {
    /// RSA key; signs RSASSA-PSS under the scheme family the leaf
    /// certificate's SPKI calls for (RFC 8446 §4.2.3): `rsa_pss_rsae_sha256`
    /// when the leaf carries the key as `rsaEncryption`, `rsa_pss_pss_*`
    /// when as `id-RSASSA-PSS` (RFC 4055) — over the digest the SPKI's
    /// restriction names, SHA-256 when unrestricted.
    Rsa(BoxedRsaPrivateKey),
    /// ECDSA key; the scheme is chosen from the curve at sign time.
    Ecdsa(BoxedEcdsaPrivateKey),
    /// Ed25519 key; signs `ed25519`. In (D)TLS 1.2 it authenticates the
    /// `ECDHE_ECDSA` suites (RFC 8422 §2.2, §5.1.3).
    Ed25519(Ed25519PrivateKey),
    /// Ed448 key; signs `ed448` (the same versions as Ed25519).
    Ed448(Ed448PrivateKey),
    /// ML-DSA-44 (FIPS 204, draft-ietf-tls-mldsa).
    #[cfg(feature = "mldsa")]
    MlDsa44(crate::mldsa::MlDsa44PrivateKey),
    /// ML-DSA-65.
    #[cfg(feature = "mldsa")]
    MlDsa65(crate::mldsa::MlDsa65PrivateKey),
    /// ML-DSA-87.
    #[cfg(feature = "mldsa")]
    MlDsa87(crate::mldsa::MlDsa87PrivateKey),
    /// An **external** signing key: no key material is held in-process. When the
    /// handshake needs the `CertificateVerify` (or DTLS 1.2 `ServerKeyExchange`)
    /// signature it suspends; the caller fetches the bytes via
    /// [`Connection::signature_request`](crate::tls::Connection::signature_request),
    /// signs them out-of-band (e.g. on a TPM/HSM, synchronously or `.await`ed),
    /// and resumes with
    /// [`Connection::provide_signature`](crate::tls::Connection::provide_signature).
    ///
    /// This is the low-level seam. For a transparent, key-agnostic experience —
    /// where the caller installs a [`HandshakeSigner`](crate::tls::HandshakeSigner) and
    /// drives the handshake with [`Connection::drive`](crate::tls::Connection::drive),
    /// never hand-managing the signature — use
    /// [`ConfigBuilder::private_key`](crate::tls::ConfigBuilder::private_key)
    /// instead (`std` only).
    ///
    /// `schemes` lists the IANA `SignatureScheme` code points the external key
    /// can produce (RFC 8446 §4.2.3 — e.g. `0x0804` rsa_pss_rsae_sha256,
    /// `0x0809` rsa_pss_pss_sha256, `0x0403` ecdsa_secp256r1_sha256, `0x0807`
    /// ed25519), most-preferred first. The endpoint signs with the first one
    /// the peer also offered; the handshake fails if none overlap. The RSA-PSS
    /// entries are narrowed to the family the leaf's SPKI form permits
    /// (`rsa_pss_rsae_*` for `rsaEncryption`, `rsa_pss_pss_*` of the
    /// restricted digest for `id-RSASSA-PSS`), so an RSA signer may list
    /// both. Supported for TLS 1.3 and DTLS 1.2/1.3 (classic TLS 1.2 server
    /// auth is not).
    External {
        /// IANA `SignatureScheme` code points the key can produce, preferred
        /// first.
        schemes: Vec<u16>,
    },
}

/// A certificate chain (leaf first) paired with its signing key.
#[derive(Clone)]
#[non_exhaustive]
pub struct Identity {
    /// DER-encoded certificate chain, leaf first.
    pub cert_chain: Vec<Vec<u8>>,
    /// Signing key matching the leaf certificate.
    pub key: SigningKey,
}

impl SigningKey {
    /// The public half of this key as an algorithm-agnostic
    /// [`AnyPublicKey`](crate::x509::AnyPublicKey), or `None` for
    /// [`SigningKey::External`], which holds no key material in-process.
    pub fn public_key(&self) -> Option<crate::x509::AnyPublicKey> {
        use crate::x509::AnyPublicKey;
        Some(match self {
            SigningKey::Rsa(k) => AnyPublicKey::Rsa(k.public_key()),
            SigningKey::Ecdsa(k) => AnyPublicKey::Ecdsa(k.public_key()),
            SigningKey::Ed25519(k) => AnyPublicKey::Ed25519(k.public_key()),
            SigningKey::Ed448(k) => AnyPublicKey::Ed448(k.public_key()),
            #[cfg(feature = "mldsa")]
            SigningKey::MlDsa44(k) => AnyPublicKey::MlDsa44(k.public_key()),
            #[cfg(feature = "mldsa")]
            SigningKey::MlDsa65(k) => AnyPublicKey::MlDsa65(k.public_key()),
            #[cfg(feature = "mldsa")]
            SigningKey::MlDsa87(k) => AnyPublicKey::MlDsa87(k.public_key()),
            SigningKey::External { .. } => return None,
        })
    }
}

impl Identity {
    /// Construct an [`Identity`] from a cert chain (leaf first) and its
    /// signing key. Cross-crate-friendly alternative to literal construction,
    /// which is forbidden by `#[non_exhaustive]`.
    ///
    /// Performs no consistency check; call
    /// [`check_key_matches_leaf`](Self::check_key_matches_leaf) (or build via
    /// [`ConfigBuilder::try_identity`]) to verify the key belongs to the leaf.
    pub fn new(cert_chain: Vec<Vec<u8>>, key: SigningKey) -> Self {
        Self { cert_chain, key }
    }

    /// Verify that the signing key is the key the leaf certificate certifies.
    ///
    /// Compares the key's public half with the leaf's `SubjectPublicKeyInfo`
    /// as canonical SPKI re-encodings (see
    /// [`Certificate::subject_public_key_matches`](crate::x509::Certificate::subject_public_key_matches)),
    /// so encoding differences such as `id-RSASSA-PSS` vs `rsaEncryption`
    /// do not matter. Errors:
    ///
    /// * [`Error::IdentityKeyMismatch`](super::Error::IdentityKeyMismatch) —
    ///   the key does not belong to the leaf;
    /// * [`Error::BadCertificate`](super::Error::BadCertificate) — the chain
    ///   is empty or the leaf (or its SPKI) does not parse.
    ///
    /// A [`SigningKey::External`] carries no key material and passes
    /// unconditionally — the [`HandshakeSigner`](super::HandshakeSigner) path
    /// checks the signer's declared public key instead (see
    /// [`ConfigBuilder::try_private_key`]).
    pub fn check_key_matches_leaf(&self) -> Result<(), super::Error> {
        match self.key.public_key() {
            Some(pk) => leaf_certifies(&self.cert_chain, &pk),
            None => Ok(()),
        }
    }
}

/// Shared body of [`Identity::check_key_matches_leaf`] and
/// [`ConfigBuilder::try_private_key`]: does `chain[0]` certify `key`?
fn leaf_certifies(chain: &[Vec<u8>], key: &crate::x509::AnyPublicKey) -> Result<(), super::Error> {
    let leaf_der = chain.first().ok_or(super::Error::BadCertificate)?;
    let leaf = crate::x509::Certificate::from_der(leaf_der.clone())
        .map_err(|_| super::Error::BadCertificate)?;
    match leaf.subject_public_key_matches(key) {
        Ok(true) => Ok(()),
        Ok(false) => Err(super::Error::IdentityKeyMismatch),
        Err(_) => Err(super::Error::BadCertificate),
    }
}

/// The DTLS connection ID (RFC 9146) an endpoint wants to receive, set
/// with [`ConfigBuilder::connection_id`] / [`ConfigBuilder::connection_id_len`].
///
/// Each side of a DTLS connection names the CID it wants the *peer* to put
/// in every protected record it sends (RFC 9146 §3), so that a server can
/// route a datagram to its connection by
/// `dtls::peek_connection_id` when the
/// 4-tuple changed (NAT rebinding, a mobile client), and an endpoint can
/// follow the peer to a new address under the RFC 9146 §6 rules
/// ([`Connection::datagram_allows_peer_address_update`](super::Connection::datagram_allows_peer_address_update)).
/// CIDs are visible on the wire and link every record of a connection
/// (RFC 9146 §8); on DTLS 1.3 fresh ones can be issued and switched to
/// mid-session (RFC 9147 §9), on DTLS 1.2 the one negotiated lasts.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionId {
    /// This exact CID (at most
    /// `dtls::MAX_LOCAL_CID_LEN` bytes).
    /// Empty means "send me no CID, I will still send yours": the peer's
    /// records stay in the RFC 6347 / plain unified-header form. A server
    /// that routes by CID gives every connection a distinct value of one
    /// length; a fixed value is otherwise for tests and interop.
    Fixed(Vec<u8>),
    /// A CID of this many bytes (1 to
    /// `dtls::MAX_LOCAL_CID_LEN`) drawn
    /// from [`ConfigBuilder::rng`] when the connection is created — the
    /// recommended form: unguessable by an off-path attacker, and one
    /// length for every connection so a server can parse any datagram's
    /// CID. The DTLS 1.3 engines draw spare CIDs of the same length for
    /// `NewConnectionId` from the same source.
    Random(usize),
}

/// Client-authentication policy for a server (mTLS).
#[derive(Clone)]
#[non_exhaustive]
pub struct ClientAuth {
    /// Trust anchors for verifying the peer's chain.
    pub roots: RootCertStore,
    /// When `true`, no-cert clients are rejected with `certificate_required`
    /// (RFC 8446 §4.3.2). When `false`, anonymous clients are allowed.
    pub required: bool,
}

impl ClientAuth {
    /// Construct a [`ClientAuth`] policy from a trust store and a
    /// `required` flag (see the field for semantics). Cross-crate-friendly
    /// alternative to literal construction, which is forbidden by
    /// `#[non_exhaustive]`.
    pub fn new(roots: RootCertStore, required: bool) -> Self {
        Self { roots, required }
    }
}

/// Unified configuration for a TLS or DTLS endpoint, client or server.
///
/// Fields are arranged in five blocks: protocol versions, identity / trust
/// anchors / signing-algorithm policy, client-side knobs, server-side
/// knobs, and DTLS-specific knobs (inert when the negotiated version is
/// TLS).
///
/// `#[non_exhaustive]` because TLS evolves continuously (PQ-hybrid groups,
/// ECH, RFC 8879 cert compression, future RFCs) — every new knob would
/// otherwise be a source-breaking change. Construct via [`Config::default`]
/// or [`Config::builder`].
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    // ---- Protocol versions ----
    /// Lowest version this endpoint is willing to negotiate.
    pub min_version: ProtocolVersion,
    /// Highest version. The (TLS vs DTLS) discriminator is encoded here;
    /// `min_version` and `max_version` must agree on this dimension.
    pub max_version: ProtocolVersion,

    // ---- Identity ----
    /// Cert chain + signing key. Required for server role; optional for
    /// client (mTLS).
    pub identity: Option<Identity>,

    // ---- Trust ----
    /// Trust anchors for verifying the peer's chain.
    pub roots: RootCertStore,
    /// CRLs consulted during chain validation. Empty by default.
    pub crls: CrlStore,
    /// Signature-algorithm policy (chain + CertificateVerify / SKE sig),
    /// applied to the peer's certificates and handshake signature. The
    /// default ([`SignaturePolicy::modern`]) refuses RSA keys under 2048 bits;
    /// [`ConfigBuilder::min_rsa_key_bits`] lowers that floor for legacy
    /// peers on this `Config` only. It governs keys that *sign*; the leaf
    /// key of a TLS 1.2 static-RSA key exchange (`tls-legacy`) signs
    /// nothing and is held to `min(floor, 1024)` bits instead — see
    /// [`ConfigBuilder::min_rsa_key_bits`].
    pub signature_policy: SignaturePolicy,

    // ---- Client-side ----
    /// SNI hostname offered AND verified in the peer leaf certificate.
    /// Required for client role.
    pub server_name: Option<String>,
    /// Validate the peer's chain. Set `false` for pinned-key flows.
    ///
    /// # Warning: disables ALL peer authentication
    ///
    /// Setting this to `false` does not merely relax chain building — it
    /// turns off *every* X.509 check the client performs: chain-to-anchor
    /// validation, `notBefore`/`notAfter` expiry, CRL/OCSP revocation, AND
    /// hostname / SAN matching against [`server_name`](Self::server_name).
    /// The connection then trusts whatever leaf the peer presents, so any
    /// active on-path attacker can substitute their own certificate and the
    /// handshake will still complete — i.e. it is fully MITM-open. Only set
    /// `false` when you authenticate the peer out-of-band (e.g. a pinned raw
    /// public key via [`expected_raw_public_keys`](Self::expected_raw_public_keys),
    /// or your own application-level key pin). Never disable it as a
    /// convenience to silence a validation error.
    pub verify_certificates: bool,
    /// Clock used for cert validity (`notBefore`/`notAfter`). Applies to the
    /// server certificate the client verifies AND to the client certificate a
    /// server verifies under mTLS. `None` = system clock under `std`.
    ///
    /// On a server this is also the session-ticket clock, and a pinned time
    /// never advances: see [`ConfigBuilder::verification_time`] for what
    /// that freezes (ticket expiry) and disables (0-RTT).
    pub verification_time: Option<Time>,

    // ---- Server-side ----
    /// Client-authentication policy. `None` = no client auth.
    pub client_auth: Option<ClientAuth>,
    /// DER bytes of a CRL to staple in the TLS 1.3 `Certificate` message
    /// (TLS 1.2 has no per-cert extension slot).
    pub stapled_crl: Option<Vec<u8>>,
    /// DER bytes of an OCSP `OCSPResponse` to staple (RFC 6066 §8 + RFC
    /// 6960). On TLS 1.2 the server emits it as the body of a
    /// `CertificateStatus` handshake message; on TLS 1.3 it is carried in
    /// the leaf `CertificateEntry`'s per-cert `status_request` extension.
    /// Honoured only when the client advertised `status_request` in its
    /// `ClientHello`.
    pub stapled_ocsp_response: Option<Vec<u8>>,
    /// (D)TLS 1.2 / (D)TLS 1.3 session-ticket key. `None` = no tickets
    /// issued.
    /// Wiped when the `Config` is dropped (see [`Secret32`]).
    pub ticket_key: Option<Secret32>,
    /// Cap on bytes the server accepts as 0-RTT early data. `0` = no 0-RTT.
    pub max_early_data_size: u32,
    /// Replay protection for 0-RTT (TLS 1.3 / DTLS 1.3 server) and for DTLS
    /// 1.3 resumptions answered without a cookie exchange, with or without
    /// early data (see [`ConfigBuilder::replay_window`]). `None` = skip the
    /// check.
    #[cfg(feature = "std")]
    pub replay_window: Option<ReplayWindow>,

    // ---- Both ----
    /// ALPN protocols. Client: preferences offered. Server: accepted set in
    /// preference order.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Client cipher-suite restriction (IANA wire IDs, in preference order).
    /// `None` (the default) offers the library's full curated set. When set,
    /// only suites that appear in BOTH this list and the engine's supported set
    /// are offered, ordered by this list — the seam for curl-style `--ciphers`
    /// / `--tls13-ciphers`. Fail-closed: a list that excludes every suite the
    /// configured protocol version(s) support makes
    /// [`Connection::client`](crate::tls::Connection::client) error with
    /// [`Error::NoUsableCipherSuites`](crate::tls::Error::NoUsableCipherSuites)
    /// instead of silently falling back to the full set (which would let a
    /// typo'd suite ID re-enable everything). A list matching only some of
    /// the enabled versions is fine — versions with no matching suite simply
    /// cannot be negotiated. TLS 1.3 and 1.2 are both covered (mix 0x13xx
    /// and classic codepoints in one list).
    ///
    /// On a server (TLS 1.3, TLS 1.2 including the `tls-legacy` CBC suites,
    /// DTLS 1.2 / 1.3, QUIC) it is the accept-set, in *server* preference
    /// order: the first listed suite the client offered wins (or the
    /// client's first that is listed, under
    /// [`prefer_server_cipher_order`](Self::prefer_server_cipher_order)
    /// `= false`), and a client offering none of them is refused
    /// (`handshake_failure`). The default is the engine's full set in its
    /// built-in order. The server fails closed like the client: a list
    /// naming no suite of any configured version makes
    /// [`Connection::server`](crate::tls::Connection::server) error with
    /// [`Error::NoUsableCipherSuites`](crate::tls::Error::NoUsableCipherSuites).
    /// A version-spanning TLS server whose list names suites of only one of
    /// TLS 1.2 / TLS 1.3 negotiates that version only — like OpenSSL, which
    /// disables TLS 1.3 when no 1.3 cipher suite is configured — rather than
    /// failing every handshake of the other.
    pub cipher_suites: Option<Vec<u16>>,
    /// Server: `true` (the default) picks the negotiated cipher suite in the
    /// server's preference order — the order of
    /// [`cipher_suites`](Self::cipher_suites), or the engine's built-in
    /// order — from those the client offered. `false` follows the client's
    /// order instead: the first suite of the ClientHello the server accepts
    /// wins.
    ///
    /// Applies to TLS 1.3, TLS 1.2 (and the `tls-legacy` versions), DTLS and
    /// QUIC servers; inert on a client. OpenSSL follows the client unless
    /// `SSL_OP_CIPHER_SERVER_PREFERENCE` is set, so PHP's
    /// `honor_cipher_order` stream option (default `false`) maps directly to
    /// this field. Either way only suites both sides accept can be chosen;
    /// a resumption still prefers the suite its ticket was issued under, so
    /// that 0-RTT stays possible.
    pub prefer_server_cipher_order: bool,
    /// Client (TLS 1.3 / QUIC): the groups the first ClientHello carries a
    /// `key_share` entry for (RFC 8446 §4.2.8). Every supported group is
    /// still advertised in `supported_groups`; a server preferring one
    /// without a share answers with a HelloRetryRequest and the client
    /// retries with it (§4.1.4). `None` (the default) sends a share for
    /// every group of a [`key_exchange_groups`](Self::key_exchange_groups)
    /// restriction — no round trip, at the cost of a larger hello — and,
    /// without one, for the first three of the default offer
    /// (`X25519MLKEM768`, `x25519`, `secp256r1` — the browsers' set): a
    /// share for each of the other four (`secp384r1`, `SecP256r1MLKEM768`,
    /// `SecP384r1MLKEM1024`, `secp521r1`) would add some 3 kB and a 1.7 ms
    /// P-384 scalar multiplication to every ClientHello for groups few
    /// servers select, so those cost one HelloRetryRequest when a server
    /// insists on them. Groups the client does not offer are
    /// ignored; a list that names none of them sends no shares at all,
    /// which is legal and makes any TLS 1.3 server ask for one. Honoured
    /// by the DTLS 1.3 client the same way; inert on the server and on
    /// (D)TLS 1.2 (no key shares).
    pub key_shares: Option<Vec<NamedGroup>>,
    /// The (EC)DHE / hybrid key-exchange groups this endpoint uses, in
    /// preference order. `None` (the default) is the groups of
    /// [`NamedGroup::ALL`], in that order. The RFC 7919 finite-field groups
    /// ([`NamedGroup::FFDHE`]) are implemented by TLS 1.3, DTLS 1.3 and
    /// QUIC in both roles but never used unless listed here.
    ///
    /// Client (TLS 1.3 / QUIC): the `supported_groups` offer, in this
    /// order, with a `key_share` for each (narrowed further by
    /// [`key_shares`](Self::key_shares)).
    /// Server (TLS 1.3 / QUIC): the accept-set, selected in THIS order
    /// rather than the client's (the default included) — the first listed
    /// group the client shared wins; when
    /// the client shared none of them but advertised one, the server asks
    /// for it with a HelloRetryRequest (RFC 8446 §4.1.4). Fail-closed: an
    /// empty list, or one naming no implemented group, makes
    /// [`Connection::client`](crate::tls::Connection::client) /
    /// [`Connection::server`](crate::tls::Connection::server) error instead
    /// of widening back to the defaults. DTLS 1.3 behaves as TLS 1.3; the
    /// DTLS 1.2 client offers the listed groups it implements (X25519,
    /// P-256, P-384, P-521 — no ML-KEM hybrid) and the DTLS 1.2 server
    /// selects among them in this order. Inert on TLS 1.2, whose engines
    /// negotiate from their own fixed list (the same four curves).
    pub key_exchange_groups: Option<Vec<NamedGroup>>,
    /// `record_size_limit` extension (RFC 8449). `None` = library default.
    pub record_size_limit: Option<u16>,
    /// RFC 7627 §5.3 — when `true` (the default), a TLS 1.2 handshake
    /// MUST negotiate Extended Master Secret; if the peer doesn't echo
    /// the extension the connection aborts with `handshake_failure`.
    /// This blocks the triple-handshake family of cross-protocol attacks
    /// the EMS extension exists to prevent. Set to `false` only to
    /// interoperate with very old peers that predate RFC 7627. Honoured by
    /// TLS 1.2 and DTLS 1.2 (client and server); inert on TLS 1.3 / DTLS
    /// 1.3 / QUIC, which derive every secret transcript-bound. With the
    /// `tls-legacy` feature it is enforced on TLS 1.0/1.1 as well (RFC 7627
    /// covers every version from 1.0 up); SSL 3.0 has no extended master
    /// secret, so an SSL 3.0 handshake is refused unless this is `false`.
    pub require_extended_master_secret: bool,
    /// TLS 1.2 secure renegotiation (RFC 5746). Off by default: a peer's
    /// renegotiation request is declined with a warning `no_renegotiation`
    /// alert and the connection carries on. When enabled, a renegotiation
    /// must also run Extended Master Secret on both handshakes and keep the
    /// peer's certificate (see [`RenegotiationPolicy`]); the server
    /// additionally rate-limits client-initiated renegotiations
    /// ([`RenegotiationPolicy::client_limit`], PHP's `reneg_limit` /
    /// `reneg_window`). Start one with
    /// [`Connection::renegotiate`](super::Connection::renegotiate).
    /// Honoured by the TLS 1.2 engines (client and server, the modern AEAD
    /// suites); inert on TLS 1.3, QUIC and DTLS, and on the `tls-legacy`
    /// versions, where requests are always declined.
    pub renegotiation: RenegotiationPolicy,

    // ---- RFC 7250 raw public keys (TLS 1.3 and TLS 1.2) ----
    /// Server-cert-type preference list offered in the `server_certificate_type`
    /// extension (RFC 7250 §3). Default `[0]` (X.509 only) leaves the extension
    /// off the wire. Set to e.g. `[2]` (RawPublicKey only) or `[2, 0]`
    /// (prefer RawPublicKey, accept X.509) to negotiate raw public keys.
    ///
    /// On the client side: the order is the client's preference. On the
    /// server side: this is the server's accept-set; selection picks the
    /// highest-priority client offer that the server also accepts. Empty
    /// is rejected at `build()` time.
    pub server_cert_type_preference: Vec<u8>,
    /// Client-cert-type preference list for `client_certificate_type` (mTLS).
    /// Wire encoding and defaults mirror `server_cert_type_preference`.
    pub client_cert_type_preference: Vec<u8>,
    /// Bare `SubjectPublicKeyInfo` DER for THIS endpoint to send as the single
    /// `CertificateEntry` body (TLS 1.3) or as the whole `Certificate` body
    /// (TLS 1.2, RFC 7250 §3) when `RawPublicKey` is the negotiated cert type
    /// — the server's identity for the `server_certificate_type` path
    /// (§4.2), or the client's identity for the mTLS
    /// `client_certificate_type` path (§4.4). MUST correspond to the signing
    /// key (the server identity / the client `identity`). When `RawPublicKey`
    /// is advertised but this is unset, the endpoint falls back to its X.509
    /// chain.
    pub raw_public_key_spki: Option<Vec<u8>>,
    /// Client: allowlist of bare `SubjectPublicKeyInfo` DER bytes accepted
    /// as the server's raw public key. When `RawPublicKey` is negotiated,
    /// the server's CertificateEntry body must constant-time match one of
    /// these entries — there is no X.509 PKI to fall back on, so trust must
    /// be established out-of-band. Hostname verification is skipped under
    /// RawPublicKey. A non-empty allowlist is enforced whether or not
    /// [`verify_certificates`](Self::verify_certificates) is on (it is the
    /// out-of-band authentication that setting invites); with verification
    /// on and no allowlist a raw key is refused. On TLS 1.2 (and a
    /// version-spanning connection that negotiates 1.2) the same allowlist
    /// authenticates the server exactly as on TLS 1.3, and a
    /// `server_cert_type_preference` without `X509` fails closed against a
    /// server that does not negotiate raw public keys.
    pub expected_raw_public_keys: Vec<Vec<u8>>,
    /// Server: allowlist of bare `SubjectPublicKeyInfo` DER bytes accepted
    /// as a *client's* identity when `RawPublicKey` is the negotiated
    /// `client_certificate_type` (mTLS, RFC 7250 §4.4). A raw key has no
    /// chain to validate, so this list is the entire trust root for that
    /// path; while it is empty the server never negotiates `RawPublicKey`
    /// for the client direction.
    pub expected_client_raw_public_keys: Vec<Vec<u8>>,

    // ---- TLS 1.3 key exchange (RFC 8446 §4.1.4) ----
    /// Server preference for the (EC)DHE group used in key exchange.
    /// When `Some(g)` and the client's `ClientHello` advertised `g` in
    /// `supported_groups` but did NOT include a `key_share` entry for
    /// it, the server emits a HelloRetryRequest (RFC 8446 §4.1.4)
    /// asking the client to retry with a share for `g`. When `None`
    /// (the default), the server takes the first group it accepts from
    /// the client's `key_share` and never emits HRR.
    ///
    /// Typical use is to bias clients toward a PQ-hybrid group
    /// (e.g. [`NamedGroup::X25519MlKem768`]) without giving up the
    /// freedom to negotiate non-PQ groups when the client truly cannot
    /// offer one.
    ///
    /// Inert on the client side and outside TLS 1.3.
    pub preferred_key_exchange_group: Option<NamedGroup>,

    // ---- Encrypted Client Hello (draft-ietf-tls-esni-22) ----
    /// Client-side ECH configuration. `None` (default) = no ECH and no
    /// GREASE — the CH carries no `encrypted_client_hello` extension at
    /// all. `Some(EchClient::default_grease())` emits a bit-shape
    /// identical GREASE extension so the wire image is constant across
    /// users. `Some(EchClient::from_config_list(list))` performs real ECH:
    /// it seals the inner CH against the published `ECHConfigList`.
    #[cfg(feature = "ech")]
    pub ech: Option<super::ech::EchClient>,
    /// Server-side ECH configuration. `None` (default) = no ECH. When
    /// set, the server attempts HPKE-decap on the outer-CH
    /// `encrypted_client_hello` extension and, on success, continues the
    /// handshake against the decrypted inner CH; on failure it completes
    /// the outer handshake and emits `retry_configs` in
    /// `EncryptedExtensions`.
    #[cfg(feature = "ech")]
    pub ech_server: Option<super::ech::EchServer>,

    // ---- RFC 8879 certificate compression (TLS 1.3 only) ----
    /// The PEER's certificate: IANA `CertificateCompressionAlgorithm`
    /// codepoints this endpoint advertises in its `compress_certificate`
    /// extension and accepts a `CompressedCertificate` under — a client
    /// in its `ClientHello` (covering the server's `Certificate`), a
    /// server in its `CertificateRequest` (covering the client's mTLS
    /// `Certificate`). `1` = zlib, `2` = brotli, `3` = zstd; an entry this
    /// build does not implement is neither advertised nor accepted (see
    /// [`cert_compression::default_algorithms`]). Empty disables the
    /// extension on the wire: nothing advertised, a `CompressedCertificate`
    /// refused. The default is every algorithm the build implements.
    ///
    /// [`cert_compression::default_algorithms`]: super::cert_compression::default_algorithms
    #[cfg(feature = "cert-compression")]
    pub cert_compression_algorithms: Vec<u16>,
    /// This endpoint's OWN certificate: the algorithms it is willing to
    /// compress its `Certificate` with, in preference order — the first
    /// one the peer advertised is used; none in common (or an empty list)
    /// sends the plain `Certificate`. `None` (the default) means the same
    /// list as `cert_compression_algorithms`, so a single empty list turns
    /// certificate compression off in both directions. A server
    /// compresses for a client that advertised, a client compresses for a
    /// server that advertised in its `CertificateRequest`.
    #[cfg(feature = "cert-compression")]
    pub own_cert_compression_algorithms: Option<Vec<u16>>,
    /// The compressed `Certificate` messages this endpoint has sent,
    /// shared by every connection built from this configuration (clones
    /// included) so each certificate is compressed once, not per
    /// handshake. Keyed by algorithm and plaintext, so a changed identity
    /// never hits a stale entry.
    #[cfg(feature = "cert-compression")]
    pub(crate) cert_compression_cache: Arc<super::cert_compression::CompressedCertificateCache>,

    // ---- DTLS-only (inert when version is TLS) ----
    /// 32-byte secret for stateless cookie issuance / validation. `None` on
    /// the DTLS server = cookie exchange is skipped (test-only). Wiped when
    /// the `Config` is dropped (see [`Secret32`]).
    pub cookie_secret: Option<Secret32>,
    /// The cookie secret in use before the last rotation. Cookies are
    /// minted only under [`Self::cookie_secret`] but accepted under either,
    /// so rotating does not strand clients whose cookie is in flight; one
    /// generation only — a cookie from two rotations ago is refused.
    pub previous_cookie_secret: Option<Secret32>,
    /// When `true`, the DTLS server mandates a cookie round-trip before
    /// allocating per-connection state. Default `true` on server, ignored
    /// on client. **Setting this to `false` turns the server into a >3x
    /// traffic amplifier toward spoofed source addresses** — see
    /// [`ConfigBuilder::no_cookie`] for the full warning; tests only.
    pub require_cookie: bool,
    /// Ceiling on the size of an emitted DTLS handshake record, header
    /// included (default 1200; RFC 9147 §4.4). The DTLS 1.3 engines
    /// fragment every outbound handshake message so that each fragment,
    /// framed as its own record and datagram, fits within it, and size
    /// their ACK records to it as well. Application payloads are not
    /// fragmented: one record per `send` call, capped at 2^14 bytes, so
    /// callers keep payloads under the path MTU themselves. DTLS 1.2 uses
    /// a fixed 1100-byte fragment (one record each) irrespective of this.
    pub max_record_size: usize,
    /// DTLS server: canonical binary encoding of the peer's transport
    /// address, bound into every HelloVerifyRequest / HelloRetryRequest
    /// cookie so that the cookie proves the source address is actually
    /// reachable (RFC 6347 §4.2.1, RFC 9147 §5.1).
    ///
    /// Empty (the default) means "unknown". A DTLS server built with
    /// [`Self::require_cookie`] set and an empty `peer_address` **fails
    /// closed**: it rejects the ClientHello with
    /// [`Error::InappropriateState`](crate::tls::Error::InappropriateState) rather than minting an
    /// address-independent cookie, because such a cookie is replayable from
    /// any spoofed source and turns the server into a ~15-30x UDP
    /// reflection amplifier.
    ///
    /// The value must be a *canonical* encoding — the recommended shape is
    /// a 16-byte IPv6 address (IPv4 written as its v4-mapped form
    /// `::ffff:a.b.c.d`) followed by the 2-byte big-endian port, as
    /// produced by [`ConfigBuilder::peer_address`]. Never pass a textual
    /// form: an attacker who can vary the spelling (`1.2.3.4:80` vs
    /// `001.002.003.004:80`) can mint distinct cookies for one address.
    pub peer_address: Vec<u8>,
    /// DTLS: negotiate RFC 9146 connection IDs, receiving under this one.
    /// `None` (the default) neither offers nor answers the `connection_id`
    /// extension. A client offers it in the ClientHello; a server answers
    /// a client that offered it (a client that did not gets none). Whether
    /// CIDs were negotiated, and which, is read back from
    /// [`Connection::local_connection_id`](super::Connection::local_connection_id)
    /// / [`peer_connection_id`](super::Connection::peer_connection_id).
    /// Inert on TLS and QUIC. See [`ConnectionId`].
    pub connection_id: Option<ConnectionId>,

    // ---- Observability ----
    /// Optional sink receiving every traffic / master secret as it is
    /// derived (NSS `SSLKEYLOGFILE` format). When `None`, secrets stay
    /// internal to the engine. Used to feed Wireshark / NSS-format key
    /// logs.
    pub key_log: Option<Arc<dyn KeyLog>>,

    /// Optional entropy source for all randomness this endpoint draws (server
    /// random, ephemeral (EC)DHE / ML-KEM key shares, RSA-PSS salts, ML-DSA
    /// hedging, session-ticket nonces). Shared (`Arc`) across every
    /// connection built from this `Config`.
    ///
    /// There is no implicit default: `None` makes
    /// [`Connection::client`](super::Connection::client) /
    /// [`server`](super::Connection::server) fail with
    /// [`Error::MissingEntropySource`](super::Error::MissingEntropySource),
    /// because the sans-I/O engine takes entropy as an input. Under `std`,
    /// [`ConfigBuilder::os_rng`][os_rng] installs the platform
    /// [`OsRng`][crate::rng::OsRng] in one call; supply your own
    /// [`EntropySource`] through [`ConfigBuilder::rng`] to route entropy
    /// through a hardware device (TPM/HSM).
    #[cfg_attr(feature = "std", doc = "", doc = "[os_rng]: ConfigBuilder::os_rng")]
    #[cfg_attr(
        not(feature = "std"),
        doc = "",
        doc = "[crate::rng::OsRng]: crate#no_std",
        doc = "[os_rng]: crate#no_std"
    )]
    pub rng: Option<Arc<dyn EntropySource>>,

    /// Transparent pluggable private key (TPM/HSM or in-process), installed via
    /// [`ConfigBuilder::private_key`]. When set, the identity signature is
    /// brokered through this key during [`super::Connection::drive`] and the
    /// caller never hand-manages the signature. See [`super::HandshakeSigner`].
    pub signer: Option<Arc<dyn super::signer::HandshakeSigner>>,

    /// Client: a session captured from a previous handshake
    /// ([`super::Connection::take_session`]) to attempt resumption on the next
    /// connection. Installed via [`ConfigBuilder::resumption_session`]; a
    /// session whose TLS version doesn't match the negotiated engine is
    /// ignored. `None` (default) starts a full handshake.
    pub resumption: Option<super::connection::ResumptionSession>,

    // ---- TLS 1.3 pre-shared keys (RFC 8446 §4.2.9, §4.2.11) ----
    /// The key-exchange modes a TLS 1.3 PSK — a resumption ticket or an
    /// [`external PSK`](Self::external_psks) — may be used with (RFC 8446
    /// §4.2.9). The default is [`PskDheKe`](PskKeyExchangeMode::PskDheKe)
    /// alone.
    ///
    /// Client: the modes advertised in `psk_key_exchange_modes`. A
    /// ServerHello that selects a PSK in a mode not listed here aborts the
    /// handshake with `illegal_parameter` — in particular, unless
    /// [`PskKe`](PskKeyExchangeMode::PskKe) is listed, a ServerHello
    /// without a `key_share` is never accepted.
    ///
    /// Server: the modes it is willing to select, in ITS preference order;
    /// the first one the client also advertised is used. A PSK is never
    /// accepted in a mode the client did not advertise, and no
    /// NewSessionTicket is sent to a client that advertised none of the
    /// modes listed here (§4.2.9: it could not use the ticket).
    ///
    /// **[`PskKe`](PskKeyExchangeMode::PskKe) gives up forward secrecy**:
    /// the PSK is then the only secret in the key schedule, so its later
    /// disclosure — or that of the server's [`ticket_key`](Self::ticket_key)
    /// — opens every recorded connection made with it. See
    /// [`PskKeyExchangeMode`]. An empty list turns PSKs off altogether: the
    /// client offers none and advertises no mode, the server accepts none
    /// and issues no tickets.
    ///
    /// Honoured by TLS 1.3 and QUIC, and by DTLS 1.3 for its one mode,
    /// `psk_dhe_ke` (without it the DTLS 1.3 client offers no session and
    /// the server issues and accepts no ticket); inert on (D)TLS 1.2, whose
    /// tickets have no such modes.
    pub psk_modes: Vec<PskKeyExchangeMode>,
    /// Pre-shared keys provisioned out of band (RFC 8446 §4.2.11, RFC
    /// 9257), installed with [`ConfigBuilder::external_psk`]. Empty by
    /// default.
    ///
    /// Client: every key whose hash goes with an offered cipher suite is
    /// offered in `pre_shared_key` (after the resumption ticket, if any; at
    /// most 8 of them). When the server selects one, the handshake is
    /// authenticated by that key and no certificate is exchanged; when it
    /// selects none, the handshake is an ordinary certificate handshake,
    /// verified against [`roots`](Self::roots) as usual — a client that
    /// must not fall back to certificates leaves `roots` empty.
    ///
    /// Server: a ClientHello offering one of these identities with a valid
    /// binder is served a PSK handshake, in one of the
    /// [`psk_modes`](Self::psk_modes). A known identity with a wrong binder
    /// aborts with `decrypt_error` (§4.2.11). A server may be configured
    /// with external PSKs and no [`identity`](Self::identity) at all,
    /// provided it is pinned to TLS 1.3: it then refuses
    /// (`handshake_failure`) every client that offers no acceptable PSK. A
    /// PSK handshake carries no client certificate, so a server whose
    /// [`client_auth`](Self::client_auth) *requires* one accepts no
    /// external PSK.
    ///
    /// No 0-RTT data is sent or accepted under an external PSK, and the RFC
    /// 9258 importer interface is not implemented: a key is used with the
    /// one hash it was provisioned with.
    ///
    /// Honoured by TLS 1.3 and QUIC; inert when TLS 1.2 is negotiated
    /// (certificate handshake); **refused** on DTLS.
    pub external_psks: Vec<ExternalPsk>,

    /// A caller-supplied check of the peer's X.509 certificate chain, run
    /// during the handshake after the built-in checks, which can reject the
    /// peer with a fatal alert of its choosing (`unknown_ca`,
    /// `access_denied`, …). See [`CertificateVerifier`]. `None` (the
    /// default) runs only the built-in verification.
    ///
    /// Client role: called with the server's chain on every full handshake,
    /// also when [`verify_certificates`](Self::verify_certificates) is off —
    /// which is how a caller substitutes its own verification for the
    /// built-in one. Server role: called with a client's chain under
    /// [`client_auth`](Self::client_auth) once it validated against the
    /// client-auth roots. Not called for an RFC 7250 raw public key, for a
    /// resumed session (no certificate is exchanged), or when the peer sent
    /// no certificate.
    ///
    /// Honoured by TLS 1.3, TLS 1.2 (and the `tls-legacy` versions) and
    /// QUIC; **refused** on DTLS, whose engines cannot report the alert.
    pub certificate_verifier: Option<Arc<dyn CertificateVerifier>>,
}

/// A caller-supplied peer-certificate check, installed via
/// [`ConfigBuilder::certificate_verifier`] (see
/// [`Config::certificate_verifier`] for when it runs).
///
/// Returning `Err(alert)` aborts the handshake: the engine queues a fatal
/// alert with that description — so a peer that flushes its output before
/// closing delivers e.g. `unknown_ca`, reported by OpenSSL as `tlsv1 alert
/// unknown ca` — and the handshake fails locally with
/// [`Error::CertificateRejected(alert)`](super::Error::CertificateRejected).
///
/// The verifier can only reject: a chain the built-in verification refused
/// fails before it is called (with that failure's own alert), so it cannot
/// override a rejection. Turn [`Config::verify_certificates`] off on a
/// client to take over the decision entirely.
pub trait CertificateVerifier: Send + Sync {
    /// Checks `peer`; `Err(alert)` refuses it with that alert.
    fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), super::AlertDescription>;
}

/// What a [`CertificateVerifier`] is shown.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct PeerCertificates<'a> {
    /// The peer's chain as received, DER, leaf first.
    pub chain: &'a [Vec<u8>],
    /// Client role: the name the server certificate is checked against
    /// ([`Config::server_name`], or the ECH public name when the server
    /// rejected ECH). `None` on the server role.
    pub server_name: Option<&'a str>,
    /// `true` when the built-in verification ran and accepted the chain
    /// (trust anchor, validity, revocation, host name); `false` when it was
    /// switched off with [`Config::verify_certificates`].
    pub verified: bool,
    /// `true` when this is a server's chain (we are the client), `false`
    /// for a client certificate a server checks (mTLS).
    pub peer_is_server: bool,
}

/// A caller-supplied entropy source (e.g. a TPM/HSM RNG), installed via
/// [`Config::rng`].
///
/// Implementations MUST be cryptographically secure — the bytes seed keys,
/// nonces, and signature salts. `fill` takes `&self` (not `&mut self`) so one
/// source can be shared across connections behind an `Arc`; the implementation
/// owns any interior synchronization. It must fill the whole buffer or abort:
/// there is no short-read or error return, matching [`OsRng`][crate::rng::OsRng].
#[cfg_attr(
    not(feature = "std"),
    doc = "",
    doc = "[crate::rng::OsRng]: crate#no_std"
)]
pub trait EntropySource: Send + Sync {
    /// Fills `dest` entirely with cryptographically secure random bytes.
    fn fill(&self, dest: &mut [u8]);
}

/// The platform [`OsRng`](crate::rng::OsRng) as an [`EntropySource`], so a
/// `std` caller can opt into OS entropy explicitly with
/// `.rng(alloc::sync::Arc::new(OsRng))`. There is no implicit default: a
/// sans-I/O engine takes entropy as an input, so the source is always chosen
/// by the caller.
#[cfg(all(
    feature = "std",
    any(
        unix,
        windows,
        target_os = "fullrust",
        // wasm: matches the targets for which `rng::OsRng` is defined.
        all(target_arch = "wasm32", target_os = "unknown"),
        all(target_arch = "wasm32", target_os = "wasi", feature = "wasi-getrandom"),
    )
))]
impl EntropySource for crate::rng::OsRng {
    fn fill(&self, dest: &mut [u8]) {
        use crate::rng::RngCore;
        // `OsRng` is a stateless ZST; a fresh value is equivalent.
        let mut r = crate::rng::OsRng;
        r.fill_bytes(dest);
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            min_version: ProtocolVersion::TLSv1_2,
            max_version: ProtocolVersion::TLSv1_3,
            identity: None,
            roots: RootCertStore::new(),
            crls: CrlStore::new(),
            signature_policy: SignaturePolicy::modern(),
            server_name: None,
            verify_certificates: true,
            verification_time: None,
            client_auth: None,
            stapled_crl: None,
            stapled_ocsp_response: None,
            ticket_key: None,
            max_early_data_size: 0,
            #[cfg(feature = "std")]
            replay_window: None,
            alpn_protocols: Vec::new(),
            cipher_suites: None,
            prefer_server_cipher_order: true,
            key_shares: None,
            key_exchange_groups: None,
            record_size_limit: None,
            require_extended_master_secret: true,
            renegotiation: RenegotiationPolicy::default(),
            server_cert_type_preference: alloc::vec![0u8], // X.509 only.
            client_cert_type_preference: alloc::vec![0u8],
            raw_public_key_spki: None,
            expected_raw_public_keys: Vec::new(),
            expected_client_raw_public_keys: Vec::new(),
            preferred_key_exchange_group: None,
            #[cfg(feature = "ech")]
            ech: None,
            #[cfg(feature = "ech")]
            ech_server: None,
            #[cfg(feature = "cert-compression")]
            cert_compression_algorithms: super::cert_compression::default_algorithms(),
            #[cfg(feature = "cert-compression")]
            own_cert_compression_algorithms: None,
            #[cfg(feature = "cert-compression")]
            cert_compression_cache: Arc::default(),
            cookie_secret: None,
            previous_cookie_secret: None,
            require_cookie: true,
            max_record_size: 1200,
            peer_address: Vec::new(),
            connection_id: None,
            key_log: None,
            rng: None,
            signer: None,
            resumption: None,
            psk_modes: alloc::vec![PskKeyExchangeMode::PskDheKe],
            external_psks: Vec::new(),
            certificate_verifier: None,
        }
    }
}

impl Config {
    /// A fresh builder for [`Config`].
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder {
            inner: Config::default(),
        }
    }

    /// True if this configuration's version range is DTLS.
    pub fn is_dtls(&self) -> bool {
        matches!(
            self.max_version,
            ProtocolVersion::DTLSv1_0 | ProtocolVersion::DTLSv1_2 | ProtocolVersion::DTLSv1_3
        )
    }

    /// Validate that the version range is internally consistent (min ≤ max,
    /// same TLS/DTLS family).
    pub(crate) fn check_versions(&self) -> Result<(), super::Error> {
        let min_dtls = is_dtls(self.min_version);
        let max_dtls = is_dtls(self.max_version);
        if min_dtls != max_dtls {
            return Err(super::Error::InappropriateState);
        }
        if version_rank(self.min_version) > version_rank(self.max_version) {
            return Err(super::Error::InappropriateState);
        }
        Ok(())
    }
}

fn is_dtls(v: ProtocolVersion) -> bool {
    matches!(
        v,
        ProtocolVersion::DTLSv1_0 | ProtocolVersion::DTLSv1_2 | ProtocolVersion::DTLSv1_3
    )
}

/// Rank of a [`ProtocolVersion`] for the min/max ordering. Higher is more
/// recent.
fn version_rank(v: ProtocolVersion) -> u8 {
    match v {
        ProtocolVersion::SSLv3 => 1,
        ProtocolVersion::TLSv1_0 => 2,
        ProtocolVersion::TLSv1_1 => 3,
        ProtocolVersion::TLSv1_2 => 4,
        ProtocolVersion::TLSv1_3 => 5,
        ProtocolVersion::DTLSv1_0 => 2,
        ProtocolVersion::DTLSv1_2 => 4,
        ProtocolVersion::DTLSv1_3 => 5,
        ProtocolVersion::Unknown(_) => 0,
    }
}

/// Fluent builder for [`Config`].
///
/// # Which protocols honour which option
///
/// One `Config` serves every engine, but not every option has a meaning on
/// every protocol. The table below is the contract; an option marked
/// **refused** makes [`Connection::client`](super::Connection::client) /
/// [`Connection::server`](super::Connection::server) fail (with
/// [`Error::InappropriateState`](super::Error::InappropriateState) unless
/// noted) rather than silently drop the setting, because dropping it would
/// weaken what the caller asked for. **inert** means the option has no
/// effect on that protocol by design (the field docs say why).
///
/// | Option | TLS 1.3 | TLS 1.2 | DTLS 1.3 | DTLS 1.2 | QUIC |
/// |---|---|---|---|---|---|
/// | `versions` / `min_version` / `max_version` | yes | yes | yes | yes | inert (TLS 1.3 only) |
/// | `rng`, `roots`, `crls`, `verification_time`, `signature_policy` / `min_rsa_key_bits`, `key_log` | yes | yes | yes | yes | yes |
/// | `server_name`, `verify_certificates` | yes | yes | yes | yes | yes |
/// | `identity` / `try_identity` (server) | yes | RSA, ECDSA, Ed25519, Ed448 | yes | RSA, ECDSA, Ed25519, Ed448, External | yes, not External |
/// | `identity` (client, mTLS) | yes | yes | yes | yes, not External | yes |
/// | `private_key` / `try_private_key` ([`HandshakeSigner`](super::HandshakeSigner)) | yes | no ([`UnsupportedVersion`](super::Error::UnsupportedVersion)) | yes | server only (a client's is **refused**) | **refused** |
/// | `client_auth` | yes | yes | yes | yes | yes |
/// | `alpn` | yes | yes | yes | yes | yes (required) |
/// | `cipher_suites` (client) | yes | yes | yes | yes | yes (GCM / ChaCha20 only: RFC 9001 §5.3) |
/// | `cipher_suites` (server) | yes | yes | yes | yes | yes |
/// | `prefer_server_cipher_order` (server) | yes | yes | yes | yes | yes |
/// | `key_shares` (client) | yes | inert | yes | inert | yes |
/// | `key_exchange_groups` | yes | inert | yes | yes (X25519, P-256, P-384) | yes |
/// | `record_size_limit` | yes | yes | **refused** | **refused** | inert (no records) |
/// | `require_extended_master_secret` | inert | yes | inert | yes | inert |
/// | `renegotiation` / `allow_renegotiation` / `renegotiation_limit` | inert | yes (not the `tls-legacy` versions) | inert | inert (not supported) | inert |
/// | `stapled_ocsp_response` | yes | yes | inert | inert | yes |
/// | `stapled_crl` | yes | inert | inert | inert | yes |
/// | `ticket_key` | yes | yes | yes | yes (RFC 5077 tickets) | yes |
/// | `max_early_data`, `replay_window` | yes (not under a pinned `verification_time`) | inert | yes, with a `ticket_key` (not under a pinned `verification_time`) | inert (no 0-RTT) | via `QuicConfig::enable_early_data` |
/// | `resumption_session` | yes | yes | yes | yes | via `QuicConfig::resumption` |
/// | `psk_modes` | yes | inert | yes (`psk_dhe_ke` only) | inert | yes |
/// | `external_psk` | yes | inert (certificate handshake) | **refused** | **refused** | yes |
/// | `preferred_key_exchange_group` | yes | inert | inert | inert | yes |
/// | RFC 7250 raw public keys / cert-type preferences | yes | yes | **refused** | **refused** | yes |
/// | `ech` / `ech_server` | yes | inert | **refused** | **refused** | yes |
/// | `cert_compression_algorithms`, `own_cert_compression_algorithms` | yes | inert | inert | inert | yes |
/// | `cookie_secret`, `previous_cookie_secret`, `no_cookie`, `peer_address` | inert | inert | yes | yes | inert |
/// | `max_record_size` | inert | inert | yes | inert (fixed 1100) | inert |
/// | `connection_id` / `connection_id_len` | inert | inert | yes | yes | inert |
/// | `certificate_verifier` | yes | yes | **refused** | **refused** | yes |
///
/// Internally every engine builder consumes the same exhaustive split of
/// `Config`, so a new option cannot be added without deciding, for each
/// protocol, whether it is forwarded, refused, or inert.
pub struct ConfigBuilder {
    inner: Config,
}

impl ConfigBuilder {
    /// Lowest version this endpoint will negotiate.
    pub fn min_version(mut self, v: ProtocolVersion) -> Self {
        self.inner.min_version = v;
        self
    }
    /// Highest version this endpoint will negotiate.
    pub fn max_version(mut self, v: ProtocolVersion) -> Self {
        self.inner.max_version = v;
        self
    }
    /// Lowest + highest in one call.
    pub fn versions(mut self, min: ProtocolVersion, max: ProtocolVersion) -> Self {
        self.inner.min_version = min;
        self.inner.max_version = max;
        self
    }
    /// Shorthand: bind both ends to a DTLS range (1.2..=1.3).
    pub fn dtls(mut self) -> Self {
        self.inner.min_version = ProtocolVersion::DTLSv1_2;
        self.inner.max_version = ProtocolVersion::DTLSv1_3;
        self
    }
    /// Shorthand: bind both ends to a TLS range (1.2..=1.3).
    pub fn tls_only(mut self) -> Self {
        self.inner.min_version = ProtocolVersion::TLSv1_2;
        self.inner.max_version = ProtocolVersion::TLSv1_3;
        self
    }
    /// Routes all of this endpoint's randomness through `source` (e.g. a
    /// TPM/HSM RNG) instead of the platform [`OsRng`][crate::rng::OsRng]. See
    /// [`Config::rng`] / [`EntropySource`].
    #[cfg_attr(
        not(feature = "std"),
        doc = "",
        doc = "[crate::rng::OsRng]: crate#no_std"
    )]
    pub fn rng(mut self, source: Arc<dyn EntropySource>) -> Self {
        self.inner.rng = Some(source);
        self
    }
    /// Uses the platform [`OsRng`](crate::rng::OsRng) as this endpoint's
    /// entropy source: shorthand for `.rng(Arc::new(OsRng))`.
    ///
    /// The engine never picks an RNG on its own (see [`Config::rng`]); this
    /// is the explicit opt-in for the common case. Only available where
    /// `OsRng` is (`std` on a platform with an OS entropy source), so a
    /// `no_std` build keeps requiring [`rng`](Self::rng).
    #[cfg(all(
        feature = "std",
        any(
            unix,
            windows,
            target_os = "fullrust",
            all(target_arch = "wasm32", target_os = "unknown"),
            all(target_arch = "wasm32", target_os = "wasi", feature = "wasi-getrandom"),
        )
    ))]
    pub fn os_rng(self) -> Self {
        self.rng(Arc::new(crate::rng::OsRng))
    }
    /// Install a cert chain + signing key **without** checking that the key
    /// belongs to the leaf certificate.
    ///
    /// Prefer [`try_identity`](Self::try_identity): a key/cert mismatch
    /// installed here is only detected by the *peer*, as a signature failure
    /// after a full round trip. This unchecked form exists for callers that
    /// already validated the pair (or hold a
    /// [`SigningKey::External`], which cannot be checked here).
    pub fn identity(mut self, chain: Vec<Vec<u8>>, key: SigningKey) -> Self {
        self.inner.identity = Some(Identity {
            cert_chain: chain,
            key,
        });
        self
    }
    /// Install a cert chain + signing key, first verifying that `key` is the
    /// key `chain[0]` certifies.
    ///
    /// Fails with [`Error::IdentityKeyMismatch`](super::Error::IdentityKeyMismatch)
    /// when the key's public half differs from the leaf's
    /// `SubjectPublicKeyInfo` (compared as canonical SPKI, so `id-RSASSA-PSS`
    /// vs `rsaEncryption` and other encoding differences are immaterial), or
    /// with [`Error::BadCertificate`](super::Error::BadCertificate) when the
    /// chain is empty or the leaf does not parse. A [`SigningKey::External`]
    /// holds no key material and is installed unchecked. See
    /// [`Identity::check_key_matches_leaf`].
    ///
    /// Also fails with [`Error::UnsupportedKeyType`](super::Error::UnsupportedKeyType)
    /// for an ECDSA key on secp256k1 or SM2: neither curve has an IANA TLS
    /// `SignatureScheme`, so the identity could never sign a handshake any
    /// conformant peer verifies. Brainpool keys are accepted — RFC 8734
    /// assigns them TLS 1.3 code points — and refused only by a TLS 1.2 /
    /// DTLS 1.2 handshake, with the same error.
    pub fn try_identity(self, chain: Vec<Vec<u8>>, key: SigningKey) -> Result<Self, super::Error> {
        if let SigningKey::Ecdsa(k) = &key
            && super::crypto::sign::tls_signature_scheme_for_curve(k.curve()).is_none()
        {
            return Err(super::Error::UnsupportedKeyType);
        }
        let identity = Identity::new(chain, key);
        identity.check_key_matches_leaf()?;
        Ok(self.identity(identity.cert_chain, identity.key))
    }
    /// Install a cert chain + a transparent pluggable [`HandshakeSigner`](super::HandshakeSigner)
    /// (TPM/HSM or in-process via [`LocalSigner`][super::LocalSigner]).
    ///
    /// The engine advertises `key.schemes()` and parks at the identity
    /// signature; [`super::Connection::drive`] then brokers the signature
    /// through `key` so the caller never hand-manages it.
    ///
    /// Performs no key/certificate consistency check; see
    /// [`try_private_key`](Self::try_private_key).
    #[cfg_attr(
        not(feature = "std"),
        doc = "",
        doc = "[super::LocalSigner]: crate#no_std"
    )]
    pub fn private_key(
        mut self,
        chain: Vec<Vec<u8>>,
        key: Arc<dyn super::signer::HandshakeSigner>,
    ) -> Self {
        self.inner.identity = Some(Identity {
            cert_chain: chain,
            key: SigningKey::External {
                schemes: key.schemes(),
            },
        });
        self.inner.signer = Some(key);
        self
    }
    /// [`private_key`](Self::private_key) plus an up-front check that the
    /// signer's key is the one `chain[0]` certifies.
    ///
    /// The signer declares its public half through
    /// [`HandshakeSigner::public_key_spki`](super::HandshakeSigner::public_key_spki);
    /// when it does, the SPKI must parse (else
    /// [`Error::Decode`](super::Error::Decode)) and match the leaf's
    /// (else [`Error::IdentityKeyMismatch`](super::Error::IdentityKeyMismatch);
    /// an unparseable leaf is [`Error::BadCertificate`](super::Error::BadCertificate)).
    /// A signer that returns `None` (the trait default — a device that cannot
    /// read its public key back) is installed unchecked, exactly as
    /// `private_key` would; the mismatch then surfaces on the peer.
    pub fn try_private_key(
        self,
        chain: Vec<Vec<u8>>,
        key: Arc<dyn super::signer::HandshakeSigner>,
    ) -> Result<Self, super::Error> {
        if let Some(spki) = key.public_key_spki() {
            // The endpoint's own key: parsed without the small-RSA floor
            // (it is never verified against, only compared with the leaf).
            let declared = crate::x509::AnyPublicKey::from_spki_der_insecure(&spki)
                .map_err(|_| super::Error::Decode)?;
            leaf_certifies(&chain, &declared)?;
        }
        Ok(self.private_key(chain, key))
    }
    /// Replace the trust anchors.
    pub fn roots(mut self, store: RootCertStore) -> Self {
        self.inner.roots = store;
        self
    }
    /// Set the SNI hostname offered by a client and verified in the peer
    /// leaf certificate.
    pub fn server_name(mut self, sni: impl Into<String>) -> Self {
        self.inner.server_name = Some(sni.into());
        self
    }
    /// ALPN protocols. Client: preferences. Server: accepted set in
    /// preference order.
    pub fn alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.inner.alpn_protocols = protocols;
        self
    }
    /// Restrict (and order) the client's offered cipher suites to the given
    /// IANA wire IDs — the seam for curl `--ciphers` / `--tls13-ciphers`. Only
    /// suites the engine also supports are offered, in this order; an empty
    /// intersection fails closed at construction with
    /// [`Error::NoUsableCipherSuites`](crate::tls::Error::NoUsableCipherSuites).
    /// See [`Config::cipher_suites`].
    pub fn cipher_suites(mut self, suites: &[u16]) -> Self {
        self.inner.cipher_suites = Some(suites.to_vec());
        self
    }
    /// Server: choose the cipher suite in the server's preference order
    /// (`true`, the default) or the client's (`false`). PHP's
    /// `honor_cipher_order` maps to this. See
    /// [`Config::prefer_server_cipher_order`].
    pub fn prefer_server_cipher_order(mut self, server_order: bool) -> Self {
        self.inner.prefer_server_cipher_order = server_order;
        self
    }
    /// Client: send `key_share` entries only for these groups in the first
    /// ClientHello, leaving the rest of the offer to a HelloRetryRequest.
    /// See [`Config::key_shares`].
    pub fn key_shares(mut self, groups: &[NamedGroup]) -> Self {
        self.inner.key_shares = Some(groups.to_vec());
        self
    }
    /// Restrict the key-exchange groups (client offer / server accept-set),
    /// in preference order. See [`Config::key_exchange_groups`].
    pub fn key_exchange_groups(mut self, groups: &[NamedGroup]) -> Self {
        self.inner.key_exchange_groups = Some(groups.to_vec());
        self
    }
    /// Enable or disable peer-certificate chain validation.
    ///
    /// # Warning: disables ALL peer authentication
    ///
    /// Passing `false` turns off *every* X.509 check the client performs —
    /// chain-to-anchor validation, expiry, CRL/OCSP revocation, AND hostname
    /// / SAN matching — leaving the connection fully MITM-open. Use it only
    /// with out-of-band key pinning. See
    /// [`Config::verify_certificates`](Config#structfield.verify_certificates)
    /// for the full caveat.
    pub fn verify_certificates(mut self, v: bool) -> Self {
        self.inner.verify_certificates = v;
        self
    }
    /// Replace the signature-algorithm policy.
    pub fn signature_policy(mut self, p: SignaturePolicy) -> Self {
        self.inner.signature_policy = p;
        self
    }
    /// **Insecure, legacy interop only.** Lowers (or raises) the minimum RSA
    /// modulus size, in bits, that this endpoint's
    /// [`signature_policy`](Config#structfield.signature_policy) accepts for
    /// the peer's keys — certificate-chain signatures *and* the handshake
    /// signature (`CertificateVerify` / `ServerKeyExchange`) — on this
    /// `Config` only. Shorthand for
    /// `signature_policy(policy.with_min_rsa_bits(bits))` on the policy
    /// already installed, so call it *after* any
    /// [`signature_policy`](Self::signature_policy), which would replace it.
    ///
    /// The default floor is 2048 bits. RSA-1024 is within reach of
    /// well-funded attackers and anything smaller is broken outright; a
    /// value below 2048 exists only to talk to old devices and test
    /// fixtures (PHP/OpenSSL test suites still ship 1024-bit certificates).
    /// A value below 1024 also makes the peer-certificate parser accept RSA
    /// keys that small (down to 256 bits, `rsa::MIN_RSA_INSECURE_BITS`),
    /// which it otherwise refuses outright; the floor given here is then
    /// what decides. Raising the floor (e.g. to 3072) is always safe.
    ///
    /// One key is outside this floor: the server's leaf key in a TLS 1.2
    /// **static-RSA** key exchange (the `TLS_RSA_WITH_*` suites of the
    /// `tls-legacy` feature). There the client encrypts the premaster secret
    /// to the leaf key and the server signs nothing, so no signature — and
    /// hence no signature-policy check — ever involves that key. The client
    /// holds it to `min(bits, 1024)` instead: 1024 bits under the default
    /// (not 2048), lower only when a value below 1024 is given here, and
    /// never higher — raising the floor does not raise it for this key. The
    /// certificates *above* that leaf are signed, and their issuers' keys
    /// obey the floor as usual. A client that must not accept a sub-2048-bit
    /// static-RSA server key should not offer those suites.
    pub fn min_rsa_key_bits(mut self, bits: u32) -> Self {
        self.inner.signature_policy = self.inner.signature_policy.with_min_rsa_bits(bits);
        self
    }
    /// Install a CRL store consulted during chain validation.
    pub fn crls(mut self, store: CrlStore) -> Self {
        self.inner.crls = store;
        self
    }
    /// Set the client-authentication policy (server side).
    pub fn client_auth(mut self, auth: ClientAuth) -> Self {
        self.inner.client_auth = Some(auth);
        self
    }
    /// DTLS server: long-lived 32-byte cookie secret (a `[u8; 32]` or a
    /// [`Secret32`]).
    pub fn cookie_secret(mut self, secret: impl Into<Secret32>) -> Self {
        self.inner.cookie_secret = Some(secret.into());
        self.inner.require_cookie = true;
        self
    }
    /// DTLS server: the cookie secret that [`Self::cookie_secret`] just
    /// replaced. Cookies minted under it stay valid for their max-age, so
    /// a rotation does not abort handshakes in flight
    /// ([`Config::previous_cookie_secret`]).
    pub fn previous_cookie_secret(mut self, secret: impl Into<Secret32>) -> Self {
        self.inner.previous_cookie_secret = Some(secret.into());
        self
    }
    /// DTLS server: disable the cookie exchange (tests only).
    ///
    /// # Warning: amplification / DoS vector
    ///
    /// With the cookie exchange off, a single ClientHello from a spoofed
    /// source address makes the server allocate per-connection state,
    /// perform an asymmetric signature, and emit its full multi-KB
    /// certificate flight to an unverified address — well over 3x
    /// amplification toward a victim of the attacker's choosing
    /// (RFC 6347 §4.2.1 / RFC 9147 §5.1). Never disable cookies on a
    /// server reachable from untrusted networks; production servers
    /// should call [`Self::cookie_secret`] instead.
    pub fn no_cookie(mut self) -> Self {
        self.inner.require_cookie = false;
        self
    }
    /// DTLS server: bind cookies to this peer transport address.
    ///
    /// `addr` must be the *canonical binary* encoding of the datagram
    /// source the [`Connection`](crate::tls::Connection) will be fed from:
    /// 16 bytes of IPv6 address (an IPv4 peer written as its v4-mapped
    /// form `::ffff:a.b.c.d`) followed by the 2-byte big-endian port. Use
    /// [`Self::peer_socket_addr`] to build it from a
    /// [`std::net::SocketAddr`]. Passing a textual rendering instead would
    /// let an attacker mint several distinct cookies for one address by
    /// varying the spelling.
    ///
    /// Without this, the cookie proves only that *someone* completed a
    /// round trip with these ClientHello bytes — not that the source
    /// address is reachable — so a harvested cookie can be replayed from
    /// arbitrary spoofed addresses for the cookie lifetime. A cookie-
    /// requiring server with no peer address therefore refuses to handshake
    /// at all; see [`Config::peer_address`].
    #[cfg_attr(
        not(feature = "std"),
        doc = "",
        doc = "[`Self::peer_socket_addr`]: crate#no_std",
        doc = "[`std::net::SocketAddr`]: crate#no_std"
    )]
    pub fn peer_address(mut self, addr: Vec<u8>) -> Self {
        self.inner.peer_address = addr;
        self
    }
    /// DTLS server: bind cookies to `addr`, encoded canonically.
    ///
    /// Convenience wrapper over [`Self::peer_address`] that produces the
    /// required 18-byte `v6-or-v4-mapped ‖ port_be` encoding.
    #[cfg(feature = "std")]
    pub fn peer_socket_addr(self, addr: std::net::SocketAddr) -> Self {
        let ip = match addr.ip() {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            std::net::IpAddr::V6(v6) => v6.octets(),
        };
        let mut out = Vec::with_capacity(18);
        out.extend_from_slice(&ip);
        out.extend_from_slice(&addr.port().to_be_bytes());
        self.peer_address(out)
    }
    /// DTLS: target MTU for emitted records.
    pub fn max_record_size(mut self, n: usize) -> Self {
        self.inner.max_record_size = n;
        self
    }
    /// DTLS: negotiate RFC 9146 connection IDs and receive under exactly
    /// `cid` ([`ConnectionId::Fixed`]; see [`Config::connection_id`]).
    /// Longer than `dtls::MAX_LOCAL_CID_LEN`
    /// is refused when the connection is built
    /// ([`Error::InappropriateState`](super::Error::InappropriateState)).
    pub fn connection_id(mut self, cid: Vec<u8>) -> Self {
        self.inner.connection_id = Some(ConnectionId::Fixed(cid));
        self
    }
    /// DTLS: negotiate RFC 9146 connection IDs and receive under a random
    /// `len`-byte one ([`ConnectionId::Random`]; see
    /// [`Config::connection_id`]) drawn from [`Self::rng`] per connection.
    /// `len` outside `1..=``dtls::MAX_LOCAL_CID_LEN`
    /// is refused when the connection is built
    /// ([`Error::InappropriateState`](super::Error::InappropriateState)).
    pub fn connection_id_len(mut self, len: usize) -> Self {
        self.inner.connection_id = Some(ConnectionId::Random(len));
        self
    }
    /// TLS 1.3 server: DER bytes of a CRL to staple to the leaf cert.
    pub fn stapled_crl(mut self, der: Vec<u8>) -> Self {
        self.inner.stapled_crl = Some(der);
        self
    }
    /// TLS 1.2 / 1.3 server: DER bytes of an OCSP response to staple to
    /// the leaf cert (RFC 6066 §8). The server only emits it when the
    /// client opted in by sending `status_request` in its ClientHello.
    pub fn stapled_ocsp_response(mut self, der: Vec<u8>) -> Self {
        self.inner.stapled_ocsp_response = Some(der);
        self
    }
    /// (D)TLS 1.2 / 1.3 server: session-ticket / NewSessionTicket key (a
    /// `[u8; 32]` or a [`Secret32`]).
    pub fn ticket_key(mut self, key: impl Into<Secret32>) -> Self {
        self.inner.ticket_key = Some(key.into());
        self
    }
    /// TLS 1.3 / DTLS 1.3 server: 0-RTT max early data size (the DTLS 1.3
    /// server accepts early data only on a resumption, so it also needs a
    /// [`Self::ticket_key`]).
    ///
    /// 0-RTT data is replayable. The server enforces the RFC 8446 §8.2
    /// ticket-age freshness window (~10 s), which bounds the replay
    /// exposure in time but does not detect replays inside that window —
    /// pair this knob with [`Self::replay_window`] (shared across all
    /// instances accepting the same ticket key) when early data triggers
    /// non-idempotent actions.
    ///
    /// The freshness window needs a clock that advances, i.e. the system
    /// clock (`std`). With a pinned [`Self::verification_time`] — the only
    /// clock a `no_std` server has — the TLS 1.3 and DTLS 1.3 servers
    /// neither advertise nor accept early data, replay window or not: every
    /// 0-RTT flight falls back to the 1-RTT handshake.
    #[cfg_attr(
        not(feature = "std"),
        doc = "",
        doc = "[`Self::replay_window`]: crate#no_std"
    )]
    pub fn max_early_data(mut self, max: u32) -> Self {
        self.inner.max_early_data_size = max;
        self
    }
    /// TLS 1.3 / DTLS 1.3 server: shared anti-replay set for 0-RTT.
    ///
    /// A DTLS 1.3 server that requires cookies also records resumptions
    /// without early data. A resumption from the address its ticket was
    /// issued to, with a fresh ticket age, skips the cookie exchange
    /// (RFC 9147 §5.1), and the window keeps a copy of its ClientHello from
    /// doing so again: sent with a spoofed source address, the copy would
    /// make the server send a flight there. A resumption the window has seen
    /// before, or has no room for, is not refused; it takes the cookie
    /// exchange. Size the window for the rate of all such resumptions, not
    /// only of those with early data.
    #[cfg(feature = "std")]
    pub fn replay_window(mut self, window: ReplayWindow) -> Self {
        self.inner.replay_window = Some(window);
        self
    }
    /// `record_size_limit` (RFC 8449) advertised on the wire.
    pub fn record_size_limit(mut self, n: u16) -> Self {
        self.inner.record_size_limit = Some(n);
        self
    }
    /// RFC 7627 §5.3 — require the TLS 1.2 peer to negotiate Extended
    /// Master Secret. Default is `true`; flip to `false` only to
    /// interoperate with peers that predate RFC 7627 (most modern
    /// stacks already mandate EMS).
    pub fn require_extended_master_secret(mut self, required: bool) -> Self {
        self.inner.require_extended_master_secret = required;
        self
    }
    /// Replaces the TLS 1.2 renegotiation policy. See
    /// [`Config::renegotiation`].
    pub fn renegotiation(mut self, policy: RenegotiationPolicy) -> Self {
        self.inner.renegotiation = policy;
        self
    }
    /// Enables (or disables) TLS 1.2 secure renegotiation (RFC 5746),
    /// keeping the rest of the policy. See [`Config::renegotiation`].
    pub fn allow_renegotiation(mut self, enabled: bool) -> Self {
        self.inner.renegotiation.enabled = enabled;
        self
    }
    /// Server: limits client-initiated renegotiations to `max` per
    /// `window_secs` seconds (PHP's `reneg_limit` / `reneg_window`; `None`
    /// lifts the limit) and sets what exceeding it does. See
    /// [`RenegotiationLimit`].
    pub fn renegotiation_limit(
        mut self,
        limit: Option<RenegotiationLimit>,
        on_exceeded: RenegotiationLimitAction,
    ) -> Self {
        self.inner.renegotiation.client_limit = limit;
        self.inner.renegotiation.on_limit_exceeded = on_exceeded;
        self
    }
    /// Sets the `server_certificate_type` preference list (RFC 7250). On the
    /// client side this is the ordered list offered; on the server it is the
    /// accept-set. Values: `0 = X509` (the default), `2 = RawPublicKey`.
    /// Empty lists are silently coerced to `[0]`. To switch a server to
    /// raw public keys, combine with [`raw_public_key_spki`](Self::raw_public_key_spki).
    pub fn server_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.inner.server_cert_type_preference = if prefs.is_empty() {
            alloc::vec![0u8]
        } else {
            prefs
        };
        self
    }
    /// Sets the `client_certificate_type` preference list (RFC 7250) for
    /// mTLS scenarios. Same semantics as
    /// [`server_cert_type_preference`](Self::server_cert_type_preference).
    pub fn client_cert_type_preference(mut self, prefs: Vec<u8>) -> Self {
        self.inner.client_cert_type_preference = if prefs.is_empty() {
            alloc::vec![0u8]
        } else {
            prefs
        };
        self
    }
    /// Server: sets the bare `SubjectPublicKeyInfo` DER to send as the
    /// `CertificateEntry` body when `RawPublicKey` is the negotiated
    /// server-cert type (RFC 7250 §4.2). Combine with
    /// `server_cert_type_preference([2])` (or `[2, 0]` for a hybrid) and an
    /// [`identity`](Self::identity) whose signing key matches this SPKI.
    pub fn raw_public_key_spki(mut self, spki_der: Vec<u8>) -> Self {
        self.inner.raw_public_key_spki = Some(spki_der);
        self
    }
    /// Client: appends an accepted bare `SubjectPublicKeyInfo` DER to the
    /// allowlist (RFC 7250 §4.2). When `RawPublicKey` is negotiated, the
    /// server's CertificateEntry body must constant-time match one of these
    /// entries. There is no PKI fallback under RawPublicKey, so this list
    /// is the entire trust root.
    pub fn add_expected_raw_public_key(mut self, spki_der: Vec<u8>) -> Self {
        self.inner.expected_raw_public_keys.push(spki_der);
        self
    }
    /// Server: appends an accepted bare `SubjectPublicKeyInfo` DER to the
    /// allowlist of *client* raw public keys (mTLS, RFC 7250 §4.4). A client
    /// `Certificate` carrying a raw key is accepted only if it constant-time
    /// matches one of these entries. While the list is empty the server
    /// refuses to negotiate `RawPublicKey` for the client direction, since
    /// there would be nothing to authenticate the key against.
    pub fn add_expected_client_raw_public_key(mut self, spki_der: Vec<u8>) -> Self {
        self.inner.expected_client_raw_public_keys.push(spki_der);
        self
    }
    /// Verification clock (use this on `no_std` targets or for reproducible
    /// verification).
    ///
    /// The time is a constant for as long as the `Config` is in use — it
    /// does not advance — and a server uses it as its session-ticket clock
    /// too. Two consequences for a server with a pinned time:
    ///
    /// - **Ticket expiry and ticket age are frozen.** A ticket is checked
    ///   against this one instant, so a ticket that is within its lifetime
    ///   then is accepted for as long as the config (and the
    ///   [`ticket_key`](Self::ticket_key)) lives. Rebuild the `Config` with
    ///   a current time, or rotate the ticket key, to age tickets out. (Not
    ///   on the TLS 1.2 and DTLS 1.2 servers under `std`, which expire their
    ///   tickets by the system clock whatever is pinned here.)
    /// - **0-RTT is disabled on the TLS 1.3 and DTLS 1.3 servers.** The
    ///   RFC 8446 §8.2 ticket-age freshness check cannot bound replay
    ///   against a clock that never moves (a captured early-data flight
    ///   would stay "fresh" forever), so the server does not advertise
    ///   early data and refuses every 0-RTT flight, falling back to 1-RTT,
    ///   whatever
    ///   [`max_early_data`](Self::max_early_data) says. Resumption without
    ///   early data is unaffected.
    pub fn verification_time(mut self, t: Time) -> Self {
        self.inner.verification_time = Some(t);
        self
    }

    /// Server: prefer this (EC)DHE group when the client advertises it
    /// in `supported_groups` but did not pre-share a key for it. The
    /// server emits a HelloRetryRequest (RFC 8446 §4.1.4) asking the
    /// client to retry with a share for `group`. When the preferred
    /// group is not in the client's `supported_groups`, the server
    /// falls back silently to its normal first-match selection.
    ///
    /// Example: prefer the PQ-hybrid `X25519MLKEM768` but accept
    /// classic groups when the client is unable to offer it.
    ///
    /// Inert on the client side and outside TLS 1.3.
    pub fn preferred_key_exchange_group(mut self, group: NamedGroup) -> Self {
        self.inner.preferred_key_exchange_group = Some(group);
        self
    }

    /// Client: install an Encrypted Client Hello configuration
    /// (draft-ietf-tls-esni-22). Pass [`super::ech::EchClient::default_grease`]
    /// for GREASE — a wire-shape-identical `encrypted_client_hello`
    /// that hides whether the client speaks ECH from passive
    /// observers. Pass
    /// [`super::ech::EchClient::from_config_list`] for real ECH, which
    /// seals the inner CH against a published `ECHConfigList`. GREASE mode
    /// emits a wire-shape-identical decoy instead.
    #[cfg(feature = "ech")]
    pub fn ech(mut self, ech: super::ech::EchClient) -> Self {
        self.inner.ech = Some(ech);
        self
    }
    /// Client: prime the next handshake to attempt session resumption using a
    /// [`ResumptionSession`](super::ResumptionSession) captured from a previous
    /// connection via [`super::Connection::take_session`]. TLS 1.3 resumes via
    /// PSK (RFC 8446 §2.2); TLS 1.2 via an RFC 5077 ticket. A session whose
    /// version does not match the negotiated engine is ignored, so this is safe
    /// to set even when the version is not pinned.
    pub fn resumption_session(mut self, session: super::connection::ResumptionSession) -> Self {
        self.inner.resumption = Some(session);
        self
    }

    /// TLS 1.3: the PSK key-exchange modes allowed, replacing the default
    /// (`psk_dhe_ke` only). See [`Config::psk_modes`] — and
    /// [`PskKeyExchangeMode`] for what listing `psk_ke` costs: **no forward
    /// secrecy** for the connections that use it.
    pub fn psk_modes(mut self, modes: &[PskKeyExchangeMode]) -> Self {
        self.inner.psk_modes = modes.to_vec();
        self
    }
    /// TLS 1.3: adds a pre-shared key provisioned out of band (RFC 8446
    /// §4.2.11). See [`Config::external_psks`] for how each role uses it and
    /// [`ExternalPsk`] for what the key must be (high-entropy, one per pair
    /// of peers).
    pub fn external_psk(mut self, psk: ExternalPsk) -> Self {
        self.inner.external_psks.push(psk);
        self
    }

    /// Server: install Encrypted Client Hello key material
    /// (draft-ietf-tls-esni-22) — the active key ring and the
    /// `retry_configs` list to ship on rejection. The server performs
    /// outer-CH HPKE decap, inner-CH dispatch, and `retry_configs`
    /// emission on decap failure.
    #[cfg(feature = "ech")]
    pub fn ech_server(mut self, ech: super::ech::EchServer) -> Self {
        self.inner.ech_server = Some(ech);
        self
    }

    /// Sets the `compress_certificate` (RFC 8879) advertisement —
    /// `CertificateCompressionAlgorithm` IDs the endpoint accepts the
    /// PEER's certificate compressed with (`1` = zlib, `2` = brotli, `3` =
    /// zstd). The default is every algorithm the build implements. Pass an
    /// empty `Vec` to turn the extension off entirely (no advertisement;
    /// a `CompressedCertificate` is refused) — and, unless
    /// [`own_cert_compression_algorithms`](Self::own_cert_compression_algorithms)
    /// is set, to stop compressing this endpoint's own certificate too.
    /// See [`Config::cert_compression_algorithms`].
    #[cfg(feature = "cert-compression")]
    pub fn cert_compression_algorithms(mut self, algorithms: Vec<u16>) -> Self {
        self.inner.cert_compression_algorithms = algorithms;
        self
    }

    /// Sets the algorithms this endpoint compresses its OWN certificate
    /// with (RFC 8879), in preference order; an empty `Vec` never
    /// compresses it. Unset, the list set by
    /// [`cert_compression_algorithms`](Self::cert_compression_algorithms)
    /// applies to both directions. See
    /// [`Config::own_cert_compression_algorithms`].
    #[cfg(feature = "cert-compression")]
    pub fn own_cert_compression_algorithms(mut self, algorithms: Vec<u16>) -> Self {
        self.inner.own_cert_compression_algorithms = Some(algorithms);
        self
    }

    /// Registers a [`KeyLog`] sink that receives every traffic / master
    /// secret as the engine derives it. The format is NSS
    /// `SSLKEYLOGFILE`. Use [`super::WriterKeyLog`] for a ready-made
    /// implementation over any `std::io::Write`.
    #[cfg_attr(
        not(feature = "std"),
        doc = "",
        doc = "[`super::WriterKeyLog`]: crate#no_std"
    )]
    pub fn key_log(mut self, sink: Arc<dyn KeyLog>) -> Self {
        self.inner.key_log = Some(sink);
        self
    }

    /// Installs a [`CertificateVerifier`] that can refuse the peer's
    /// certificate with an alert of its choosing. See
    /// [`Config::certificate_verifier`].
    pub fn certificate_verifier(mut self, verifier: Arc<dyn CertificateVerifier>) -> Self {
        self.inner.certificate_verifier = Some(verifier);
        self
    }

    /// Finalise the configuration.
    pub fn build(self) -> Config {
        self.inner
    }
}

// ---- Internal conversions ----------------------------------------------------

impl SigningKey {
    /// Construct a per-(version, role) [`super::conn::ServerKey`] from this
    /// signing key (TLS 1.3 server).
    ///
    /// Only the `std`-gated `LocalSigner` and the DTLS 1.3 server builder
    /// call this, so it is compiled with them.
    #[cfg(any(feature = "std", feature = "dtls"))]
    pub(crate) fn to_server_key_13(&self) -> super::conn::ServerKey {
        match self {
            SigningKey::Rsa(k) => super::conn::ServerKey::Rsa(k.clone()),
            SigningKey::Ecdsa(k) => super::conn::ServerKey::Ecdsa(k.clone()),
            SigningKey::Ed25519(k) => super::conn::ServerKey::Ed25519(k.clone()),
            SigningKey::Ed448(k) => super::conn::ServerKey::Ed448(k.clone()),
            #[cfg(feature = "mldsa")]
            SigningKey::MlDsa44(k) => super::conn::ServerKey::MlDsa44(k.clone()),
            #[cfg(feature = "mldsa")]
            SigningKey::MlDsa65(k) => super::conn::ServerKey::MlDsa65(k.clone()),
            #[cfg(feature = "mldsa")]
            SigningKey::MlDsa87(k) => super::conn::ServerKey::MlDsa87(k.clone()),
            SigningKey::External { schemes } => super::conn::ServerKey::External {
                schemes: schemes
                    .iter()
                    .map(|&s| super::codec::SignatureScheme(s))
                    .collect(),
            },
        }
    }

    /// Construct a TLS 1.2 server config from this key + chain.
    /// Returns `None` for keys TLS 1.2 doesn't support: ML-DSA (no
    /// specification defines it for that version) and external signers
    /// (the TLS 1.2 engine has no suspend/resume path). Ed25519 / Ed448
    /// go with the `ECDHE_ECDSA` suites (RFC 8422 §2.2).
    pub(crate) fn try_into_server_config_12(
        &self,
        chain: Vec<Vec<u8>>,
    ) -> Option<super::conn::ServerConfig12> {
        match self {
            SigningKey::Rsa(k) => Some(super::conn::ServerConfig12::with_rsa(chain, k.clone())),
            SigningKey::Ecdsa(k) => Some(super::conn::ServerConfig12::with_ecdsa(chain, k.clone())),
            SigningKey::Ed25519(k) => {
                Some(super::conn::ServerConfig12::with_ed25519(chain, k.clone()))
            }
            SigningKey::Ed448(k) => Some(super::conn::ServerConfig12::with_ed448(chain, k.clone())),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::Ed25519PrivateKey;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use alloc::vec;

    /// A self-signed Ed25519 leaf for `key`, as a one-element DER chain.
    fn chain_for(key: &Ed25519PrivateKey) -> Vec<Vec<u8>> {
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(key),
            &DistinguishedName::common_name("id.example"),
            &validity,
            1,
            false,
            &["id.example"],
        )
        .unwrap();
        vec![cert.to_der().to_vec()]
    }

    /// `try_identity` accepts the key the leaf certifies and rejects any
    /// other key with a distinct, config-time error (the mismatch used to be
    /// visible only as a signature failure on the peer).
    #[test]
    fn try_identity_rejects_key_that_does_not_match_leaf() {
        let right = Ed25519PrivateKey::from_bytes([0x11; 32]);
        let wrong = Ed25519PrivateKey::from_bytes([0x22; 32]);
        let chain = chain_for(&right);

        assert!(
            Config::builder()
                .try_identity(chain.clone(), SigningKey::Ed25519(right.clone()))
                .is_ok()
        );
        let err = Config::builder()
            .try_identity(chain.clone(), SigningKey::Ed25519(wrong.clone()))
            .err()
            .expect("mismatched key must be rejected");
        assert!(
            matches!(err, super::super::Error::IdentityKeyMismatch),
            "{err:?}"
        );

        // Same for the `Identity`-level check and for an empty / garbage chain.
        assert!(
            Identity::new(chain.clone(), SigningKey::Ed25519(right))
                .check_key_matches_leaf()
                .is_ok()
        );
        assert!(matches!(
            Identity::new(chain, SigningKey::Ed25519(wrong.clone())).check_key_matches_leaf(),
            Err(super::super::Error::IdentityKeyMismatch)
        ));
        assert!(matches!(
            Identity::new(Vec::new(), SigningKey::Ed25519(wrong.clone())).check_key_matches_leaf(),
            Err(super::super::Error::BadCertificate)
        ));
        assert!(matches!(
            Identity::new(vec![vec![0x30, 0x00]], SigningKey::Ed25519(wrong))
                .check_key_matches_leaf(),
            Err(super::super::Error::BadCertificate)
        ));
        // An external key has nothing to compare and passes.
        assert!(
            Identity::new(
                vec![vec![0x30, 0x00]],
                SigningKey::External {
                    schemes: vec![0x0807]
                }
            )
            .check_key_matches_leaf()
            .is_ok()
        );
    }

    /// `try_identity` refuses an ECDSA key on a curve with no IANA TLS
    /// signature scheme (secp256k1, SM2) at configuration time — signing
    /// under a NIST code point would only fail on the peer — and accepts
    /// the NIST and Brainpool curves (RFC 8446 / RFC 8734 code points).
    #[test]
    fn try_identity_refuses_curves_without_a_tls_signature_scheme() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"try-identity-curves", b"n", &[]);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let identity_for = |curve: CurveId, rng: &mut HmacDrbg<crate::hash::Sha256>| {
            let key = BoxedEcdsaPrivateKey::generate(curve, rng);
            let cert = Certificate::self_signed_general(
                &CertSigner::Ecdsa(&key),
                &DistinguishedName::common_name("id.example"),
                &validity,
                1,
                false,
                &["id.example"],
            )
            .unwrap();
            (vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key))
        };
        for curve in [CurveId::Secp256k1, CurveId::Sm2p256v1] {
            let (chain, key) = identity_for(curve, &mut rng);
            assert!(
                matches!(
                    Config::builder().try_identity(chain, key),
                    Err(super::super::Error::UnsupportedKeyType)
                ),
                "{curve:?} must be refused"
            );
        }
        for curve in [
            CurveId::P256,
            CurveId::P384,
            CurveId::P521,
            CurveId::BrainpoolP256r1,
            CurveId::BrainpoolP384r1,
            CurveId::BrainpoolP512r1,
        ] {
            let (chain, key) = identity_for(curve, &mut rng);
            assert!(
                Config::builder().try_identity(chain, key).is_ok(),
                "{curve:?} must be accepted"
            );
        }
    }

    /// `try_private_key` checks the SPKI a `HandshakeSigner` declares
    /// (`LocalSigner` always does) and skips the check for a signer that
    /// declares none.
    #[cfg(feature = "std")]
    #[test]
    fn try_private_key_checks_declared_spki() {
        use super::super::signer::{HandshakeSigner, LocalSigner, SignOp};
        let right = Ed25519PrivateKey::from_bytes([0x33; 32]);
        let wrong = Ed25519PrivateKey::from_bytes([0x44; 32]);
        let chain = chain_for(&right);

        let ok: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(SigningKey::Ed25519(right)));
        assert!(Config::builder().try_private_key(chain.clone(), ok).is_ok());

        let bad: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(SigningKey::Ed25519(wrong)));
        assert!(matches!(
            Config::builder().try_private_key(chain.clone(), bad).err(),
            Some(super::super::Error::IdentityKeyMismatch)
        ));

        /// A device-style signer that cannot read its public key back.
        struct Opaque;
        impl HandshakeSigner for Opaque {
            fn schemes(&self) -> Vec<u16> {
                vec![0x0807]
            }
            fn start_sign(
                &self,
                _scheme: u16,
                _message: &[u8],
            ) -> Result<alloc::boxed::Box<dyn SignOp>, super::super::Error> {
                Err(super::super::Error::InappropriateState)
            }
        }
        let cfg = Config::builder()
            .try_private_key(chain, Arc::new(Opaque))
            .expect("a signer with no declared SPKI is installed unchecked")
            .build();
        assert!(cfg.signer.is_some());
    }
}
