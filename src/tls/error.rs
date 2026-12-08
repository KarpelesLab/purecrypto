//! TLS errors and alerts.

/// A TLS alert: a severity-less description code plus a `fatal` flag.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Alert {
    /// Whether the alert is fatal (level 2) rather than a warning (level 1).
    pub fatal: bool,
    /// The alert description.
    pub description: AlertDescription,
}

/// TLS alert description codes (RFC 8446 §6).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum AlertDescription {
    /// `close_notify` (0).
    CloseNotify,
    /// `unexpected_message` (10).
    UnexpectedMessage,
    /// `bad_record_mac` (20).
    BadRecordMac,
    /// `record_overflow` (22) — RFC 8446 §6: ciphertext > `2^14 + 256` or
    /// post-decrypt plaintext > `2^14` bytes.
    RecordOverflow,
    /// `handshake_failure` (40).
    HandshakeFailure,
    /// `bad_certificate` (42).
    BadCertificate,
    /// `unsupported_certificate` (43).
    UnsupportedCertificate,
    /// `certificate_expired` (45).
    CertificateExpired,
    /// `certificate_unknown` (46).
    CertificateUnknown,
    /// `illegal_parameter` (47).
    IllegalParameter,
    /// `decode_error` (50).
    DecodeError,
    /// `decrypt_error` (51).
    DecryptError,
    /// `protocol_version` (70).
    ProtocolVersion,
    /// `internal_error` (80).
    InternalError,
    /// `missing_extension` (109).
    MissingExtension,
    /// `unsupported_extension` (110).
    UnsupportedExtension,
    /// `unrecognized_name` (112).
    UnrecognizedName,
    /// `no_application_protocol` (120).
    NoApplicationProtocol,
    /// `certificate_required` (116) — RFC 8446 §6: server demanded a client
    /// certificate but the client offered none.
    CertificateRequired,
    /// `user_canceled` (90) — RFC 5246 §7.2.1: a warning-level peer notice
    /// indicating no protocol failure, just user-initiated close. In TLS
    /// 1.2 this is non-fatal; TLS 1.3 §6 elides the warning/fatal split.
    UserCanceled,
    /// `no_renegotiation` (100) — RFC 5246 §7.2.1: a warning-level peer
    /// notice that a renegotiation request was refused. Non-fatal.
    NoRenegotiation,
    /// An unrecognized alert code.
    Unknown(u8),
}

impl AlertDescription {
    /// `inappropriate_fallback` (86) — RFC 7507 §3: the client offered
    /// `TLS_FALLBACK_SCSV` while the server can negotiate a higher protocol
    /// version than the ClientHello asked for, so the downgrade was not the
    /// client's real ceiling.
    ///
    /// Spelled as an associated constant over the [`Unknown`](Self::Unknown)
    /// catch-all rather than a variant of its own: this enum is not
    /// `#[non_exhaustive]`, so a new variant would break every downstream
    /// exhaustive `match`. [`as_u8`](Self::as_u8) and
    /// [`from_u8`](Self::from_u8) round-trip it correctly either way.
    pub const INAPPROPRIATE_FALLBACK: AlertDescription = AlertDescription::Unknown(86);

    /// `too_many_cids_requested` (52) — RFC 9147 §9: a DTLS 1.3 peer asked
    /// for more connection IDs than this endpoint will issue. Spelled as an
    /// associated constant for the same reason as
    /// [`INAPPROPRIATE_FALLBACK`](Self::INAPPROPRIATE_FALLBACK).
    pub const TOO_MANY_CIDS_REQUESTED: AlertDescription = AlertDescription::Unknown(52);

    /// `certificate_revoked` (44) — RFC 8446 §6.2: the peer's certificate
    /// was revoked by its signer. Spelled as an associated constant for the
    /// same reason as [`INAPPROPRIATE_FALLBACK`](Self::INAPPROPRIATE_FALLBACK).
    pub const CERTIFICATE_REVOKED: AlertDescription = AlertDescription::Unknown(44);

    /// `unknown_ca` (48) — RFC 8446 §6.2: a valid chain was received but no
    /// trusted CA issued it (OpenSSL reports it as `tlsv1 alert unknown ca`).
    /// Spelled as an associated constant for the same reason as
    /// [`INAPPROPRIATE_FALLBACK`](Self::INAPPROPRIATE_FALLBACK).
    pub const UNKNOWN_CA: AlertDescription = AlertDescription::Unknown(48);

    /// `access_denied` (49) — RFC 8446 §6.2: a valid certificate was
    /// received, but access control refused the peer. Spelled as an
    /// associated constant for the same reason as
    /// [`INAPPROPRIATE_FALLBACK`](Self::INAPPROPRIATE_FALLBACK).
    pub const ACCESS_DENIED: AlertDescription = AlertDescription::Unknown(49);

    /// The 8-bit wire encoding.
    pub fn as_u8(self) -> u8 {
        match self {
            AlertDescription::CloseNotify => 0,
            AlertDescription::UnexpectedMessage => 10,
            AlertDescription::BadRecordMac => 20,
            AlertDescription::RecordOverflow => 22,
            AlertDescription::HandshakeFailure => 40,
            AlertDescription::BadCertificate => 42,
            AlertDescription::UnsupportedCertificate => 43,
            AlertDescription::CertificateExpired => 45,
            AlertDescription::CertificateUnknown => 46,
            AlertDescription::IllegalParameter => 47,
            AlertDescription::DecodeError => 50,
            AlertDescription::DecryptError => 51,
            AlertDescription::ProtocolVersion => 70,
            AlertDescription::InternalError => 80,
            AlertDescription::MissingExtension => 109,
            AlertDescription::UnsupportedExtension => 110,
            AlertDescription::UnrecognizedName => 112,
            AlertDescription::NoApplicationProtocol => 120,
            AlertDescription::CertificateRequired => 116,
            AlertDescription::UserCanceled => 90,
            AlertDescription::NoRenegotiation => 100,
            AlertDescription::Unknown(v) => v,
        }
    }

    /// Decodes an 8-bit alert code.
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => AlertDescription::CloseNotify,
            10 => AlertDescription::UnexpectedMessage,
            20 => AlertDescription::BadRecordMac,
            22 => AlertDescription::RecordOverflow,
            40 => AlertDescription::HandshakeFailure,
            42 => AlertDescription::BadCertificate,
            43 => AlertDescription::UnsupportedCertificate,
            45 => AlertDescription::CertificateExpired,
            46 => AlertDescription::CertificateUnknown,
            47 => AlertDescription::IllegalParameter,
            50 => AlertDescription::DecodeError,
            51 => AlertDescription::DecryptError,
            70 => AlertDescription::ProtocolVersion,
            80 => AlertDescription::InternalError,
            109 => AlertDescription::MissingExtension,
            110 => AlertDescription::UnsupportedExtension,
            112 => AlertDescription::UnrecognizedName,
            120 => AlertDescription::NoApplicationProtocol,
            116 => AlertDescription::CertificateRequired,
            90 => AlertDescription::UserCanceled,
            100 => AlertDescription::NoRenegotiation,
            other => AlertDescription::Unknown(other),
        }
    }
}

/// Errors produced by the TLS state machine.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Error {
    /// A message could not be decoded (maps to `decode_error`).
    Decode,
    /// A message arrived out of sequence (maps to `unexpected_message`).
    UnexpectedMessage,
    /// Record decryption / AEAD authentication failed (`bad_record_mac`).
    BadRecordMac,
    /// The peer offered no acceptable parameters (`handshake_failure`).
    HandshakeFailure,
    /// The negotiated/offered version is unsupported.
    UnsupportedVersion,
    /// The peer's certificate could not be validated (maps to
    /// `bad_certificate`): it is malformed, a chain signature does not verify
    /// or uses an algorithm / key size the signature policy refuses, the
    /// leaf does not match the expected host name, a constraint is violated,
    /// or the key is distrusted. The more specific chain failures have
    /// variants of their own: [`UnknownIssuer`](Self::UnknownIssuer),
    /// [`CertificateExpired`](Self::CertificateExpired),
    /// [`CertificateRevoked`](Self::CertificateRevoked) and, for a
    /// [`CertificateVerifier`](crate::tls::CertificateVerifier) rejection,
    /// [`CertificateRejected`](Self::CertificateRejected).
    BadCertificate,
    /// A signature (CertificateVerify or chain) failed to verify.
    PeerMisbehaved,
    /// A fatal alert was received from the peer.
    AlertReceived(AlertDescription),
    /// Misuse of the API (e.g. writing before the handshake completes).
    InappropriateState,
    /// The peer supplied a syntactically valid value that is forbidden by the
    /// spec (e.g. an unknown `KeyUpdate` request byte). Maps to
    /// `illegal_parameter`.
    IllegalParameter,
    /// A record's plaintext exceeded `2^14` bytes (RFC 8446 §5.1) or its
    /// ciphertext exceeded `2^14 + 256` bytes (RFC 8446 §5.2). Maps to
    /// `record_overflow`.
    RecordOverflow,
    /// The per-key record-sequence cap has been reached without a `KeyUpdate`.
    /// Maps to `internal_error`; the connection should rekey before continuing.
    TooManyRecords,
    /// The client offered `TLS_FALLBACK_SCSV` (0x5600) in a ClientHello that
    /// asks for a lower version than this server can actually negotiate —
    /// the signature of a downgrade attack driven by an in-path attacker
    /// forcing retries. Maps to `inappropriate_fallback` (RFC 7507 §3).
    InappropriateFallback,
    /// The peer's ALPN list contains nothing acceptable. Maps to
    /// `no_application_protocol` (RFC 7301).
    NoApplicationProtocol,
    /// The server answered with an extension this client never offered, or
    /// one that may not appear in that message at all (RFC 8446 §4.2:
    /// "Upon receiving such an extension, an endpoint MUST abort the
    /// handshake with an unsupported_extension alert"). Maps to
    /// `unsupported_extension`.
    UnsupportedExtension,
    /// A handshake message lacks an extension the specification makes
    /// mandatory for it (RFC 8446 §9.2 — e.g. a `CertificateRequest`
    /// without `signature_algorithms`, §4.3.2). Maps to `missing_extension`.
    MissingExtension,
    /// A PSK binder failed to verify, or another signed handshake-context
    /// authenticator was invalid. Maps to `decrypt_error` (RFC 8446 §6).
    DecryptError,
    /// Server required a client certificate but the client did not present
    /// one. Maps to `certificate_required`.
    CertificateRequired,
    /// The peer's chain does not lead to a trust anchor: the issuer of its
    /// topmost certificate is neither in the trust store nor in the chain
    /// (a self-signed certificate that is not trusted included). Maps to
    /// `unknown_ca` (48), as in OpenSSL and rustls.
    UnknownIssuer,
    /// A certificate in the peer's chain is outside its validity period at
    /// the verification time: expired, or not yet valid. Maps to
    /// `certificate_expired` (45), as in OpenSSL and rustls.
    CertificateExpired,
    /// The handshake was refused with this alert: a
    /// [`CertificateVerifier`](crate::tls::CertificateVerifier) rejected the
    /// peer's certificate. The alert is sent to the peer as is.
    CertificateRejected(AlertDescription),
    /// The peer's certificate (or one in its chain) is revoked: a stapled
    /// OCSP response (RFC 6066 + RFC 6960) reports it `revoked`, or a CRL in
    /// [`Config::crls`](crate::tls::Config::crls) (or a stapled one) lists
    /// it. Maps to `certificate_revoked` (44).
    CertificateRevoked,
    /// A stapled OCSP response is malformed, signed by an unrecognised
    /// authority, outside its validity window, or reports `unknown` for the
    /// leaf certificate. Maps to `bad_certificate` — the staple cannot be
    /// trusted, so the chain cannot be admitted under stapling.
    OcspResponseInvalid,
    /// The server rejected Encrypted Client Hello: the inner CH was not
    /// accepted and the outer-CH handshake completed with the
    /// public-name certificate. Any `retry_configs` `ECHConfigList` the
    /// server shipped in `EncryptedExtensions` is returned here for the
    /// caller to retry with — but only after the server's
    /// CertificateVerify and Finished authenticated it against
    /// `ECHConfig.public_name` (draft-ietf-tls-esni-22 §6.1.6); EE alone
    /// is not certificate-bound, so configs from an unauthenticated
    /// server are never surfaced. An empty payload means the server
    /// rejected ECH without publishing retry configs. The connection is
    /// torn down either way and never becomes usable for application
    /// data. Maps to `ech_required` (draft §11.2).
    #[cfg(feature = "ech")]
    EchRejected(alloc::vec::Vec<u8>),
    /// An ECH wire structure (extension body, ECHConfig list, retry
    /// configs, inner CH) is malformed or violates a draft constraint
    /// (unknown version, payload longer than HpkeSymmetricCipherSuite
    /// limits, etc.). Maps to `illegal_parameter`.
    #[cfg(feature = "ech")]
    EchDecodeError,
    /// HPKE seal/open in the ECH envelope failed, or the inner CH that
    /// emerged from decryption did not parse as a ClientHello, or its
    /// HRR confirmation signal was wrong. Maps to `decrypt_error`.
    #[cfg(feature = "ech")]
    EchDecryptionFailed,
    /// The ECH envelope authenticated (HPKE `open` succeeded) but what came
    /// out of it is malformed: the inner ClientHello does not decode, its
    /// `ech_outer_extensions` reconstruction is invalid, or an outer
    /// ClientHello carried an inner-form `encrypted_client_hello`.
    ///
    /// This is deliberately distinct from
    /// [`EchDecryptionFailed`](Self::EchDecryptionFailed): a pre-
    /// authentication failure means the client used a stale or unknown
    /// ECHConfig and the handshake continues on the outer CH so the
    /// EncryptedExtensions can ship `retry_configs`, whereas a
    /// post-authentication failure comes from a peer that holds the correct
    /// config and is a hard protocol error (draft-ietf-tls-esni-22 §7.1).
    /// Falling back for it would leave a client with a stale config unable
    /// to refresh. Maps to `illegal_parameter`.
    #[cfg(feature = "ech")]
    EchInnerMalformed,
    /// The client is configured for real ECH but cannot offer it: no entry
    /// of its `ECHConfigList` has a supported version, an HPKE KEM and a
    /// symmetric cipher suite this crate implements, and a well-formed
    /// `public_name` (draft-ietf-tls-esni-22 §6.1, "a compatible
    /// ECHConfig") — or sealing the inner ClientHello under the chosen entry
    /// failed. Raised at construction, before any byte reaches the wire: a
    /// client asked to hide `server_name` must not quietly send it in the
    /// clear because the published configs were unusable. The caller decides
    /// whether to reconnect without ECH.
    #[cfg(feature = "ech")]
    EchConfigUnusable,
    /// A `CompressedCertificate` handshake message (RFC 8879 §4) could not
    /// be expanded: the declared `algorithm` is one the receiver does not
    /// support, the compressed body is malformed, decompression aborted
    /// mid-stream, or the produced byte count does not match the declared
    /// `uncompressed_length`. Maps to `bad_certificate` per §4 ("If the
    /// received CompressedCertificate message cannot be decompressed, the
    /// connection MUST be terminated with the bad_certificate alert").
    #[cfg(feature = "cert-compression")]
    CertDecompressionFailed,
    /// A client `Config` was passed to [`crate::tls::Connection::client`]
    /// without a `server_name`. The reference identifier is required both
    /// for the outbound SNI extension (RFC 6066 §3) and as the verification
    /// reference for the peer certificate's SANs (RFC 6125 §6.4), so we
    /// fail-closed at construction rather than silently substituting a
    /// default like `"localhost"` (which would misdirect hostname
    /// verification and surface as an opaque `BadCertificate` later).
    MissingServerName,
    /// The caller's [`crate::tls::Config::cipher_suites`] restriction
    /// excludes every cipher suite the configured protocol version(s)
    /// support, leaving the engine nothing to offer. We fail closed at
    /// construction rather than silently widening the offer back to the
    /// full default set — a typo'd suite ID must not re-enable suites the
    /// caller deliberately disabled.
    NoUsableCipherSuites,
    /// A [`crate::tls::Config`] was passed to
    /// [`crate::tls::Connection::client`] / [`server`](crate::tls::Connection::server)
    /// without an entropy source. The sans-I/O engine takes randomness as an
    /// input and never falls back to a default RNG, so the caller MUST install
    /// one via [`crate::tls::ConfigBuilder::rng`] (e.g.
    /// `.rng(alloc::sync::Arc::new(crate::rng::OsRng))` under `std`, or a
    /// hardware [`crate::tls::EntropySource`]). Fail-closed at construction.
    MissingEntropySource,
    /// A DTLS 1.3 peer sent more `RequestConnectionId` messages than this
    /// engine will answer (RFC 9147 §9: "endpoints MAY handle an excessive
    /// number of RequestConnectionId messages by terminating the connection
    /// using a `too_many_cids_requested` alert"). Maps to
    /// `too_many_cids_requested` (52).
    TooManyConnectionIdsRequested,
    /// The signing key handed to
    /// [`ConfigBuilder::try_identity`](crate::tls::ConfigBuilder::try_identity)
    /// (or the public key a [`HandshakeSigner`](crate::tls::HandshakeSigner)
    /// declares to
    /// [`try_private_key`](crate::tls::ConfigBuilder::try_private_key)) is
    /// not the key the leaf certificate certifies. Without this check the
    /// mismatch only surfaces as an opaque signature failure on the *peer*
    /// after the handshake has been running for a round trip.
    IdentityKeyMismatch,
    /// The configured signing key has no IANA `SignatureScheme` it could
    /// sign a handshake signature under for the negotiated protocol version:
    /// an ECDSA key on secp256k1 or SM2 (no code point exists at all —
    /// refused by [`ConfigBuilder::try_identity`](crate::tls::ConfigBuilder::try_identity)),
    /// or a Brainpool key in a TLS 1.2 / DTLS 1.2 handshake (RFC 8734's code
    /// points are TLS 1.3 only). Signing under a NIST code point instead
    /// would produce a `CertificateVerify` / `ServerKeyExchange` every
    /// conformant peer rejects.
    UnsupportedKeyType,
    /// A client renegotiated more often than
    /// [`RenegotiationPolicy::client_limit`](crate::tls::RenegotiationPolicy::client_limit)
    /// allows, under
    /// [`RenegotiationLimitAction::Close`](crate::tls::RenegotiationLimitAction::Close).
    /// The connection is closed with a fatal `handshake_failure` alert.
    RenegotiationLimitExceeded,
    /// A TLS 1.2 renegotiation presented a different peer leaf certificate
    /// than the handshake it replaces (or none, where the peer had
    /// authenticated before) and
    /// [`RenegotiationPolicy::allow_peer_certificate_change`](crate::tls::RenegotiationPolicy::allow_peer_certificate_change)
    /// is off. Maps to `handshake_failure`.
    PeerCertificateChanged,
    /// `send_application_data` was called on a TLS 1.2 connection while a
    /// renegotiation is in flight and the data queued for after it would
    /// exceed the 1 MiB bound. Nothing was queued and the connection is
    /// unaffected: this is backpressure, not a failure. Keep processing
    /// the peer's records until the renegotiation completes, then retry.
    /// A peer that starts a renegotiation and never finishes it can no
    /// longer make the sender buffer without limit.
    RenegotiationBufferFull,
    /// [`Connection::import_established`](crate::tls::Connection::import_established)
    /// was handed a state blob whose format version this build does not
    /// understand (an exporter newer than the importer, or not an exported
    /// state at all). Nothing was imported; close the connection.
    UnsupportedExportFormat,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Decode => f.write_str("TLS decode error"),
            Error::UnexpectedMessage => f.write_str("unexpected TLS message"),
            Error::BadRecordMac => f.write_str("TLS record authentication failed"),
            Error::HandshakeFailure => f.write_str("TLS handshake failure"),
            Error::UnsupportedVersion => f.write_str("unsupported TLS version"),
            Error::BadCertificate => f.write_str("invalid certificate"),
            Error::PeerMisbehaved => f.write_str("peer misbehaved (bad signature)"),
            Error::AlertReceived(a) => write!(f, "received fatal alert: {a:?}"),
            Error::InappropriateState => f.write_str("operation not valid in this state"),
            Error::IllegalParameter => f.write_str("TLS illegal parameter"),
            Error::RecordOverflow => f.write_str("TLS record-size limit exceeded"),
            Error::TooManyRecords => f.write_str("per-key record-sequence cap reached"),
            Error::NoApplicationProtocol => f.write_str("no ALPN overlap with peer"),
            Error::UnsupportedExtension => f.write_str("peer sent an extension we did not offer"),
            Error::MissingExtension => f.write_str("peer omitted a mandatory extension"),
            Error::DecryptError => f.write_str("TLS handshake decrypt error (binder/MAC)"),
            Error::InappropriateFallback => {
                f.write_str("TLS_FALLBACK_SCSV offered below our maximum version")
            }
            Error::CertificateRequired => f.write_str("server required a client certificate"),
            Error::CertificateRevoked => f.write_str("peer certificate revoked"),
            Error::UnknownIssuer => f.write_str("peer certificate issued by an unknown CA"),
            Error::CertificateExpired => f.write_str("peer certificate expired or not yet valid"),
            Error::CertificateRejected(a) => {
                write!(f, "peer certificate rejected by the verifier ({a:?})")
            }
            Error::OcspResponseInvalid => f.write_str("stapled OCSP response invalid"),
            #[cfg(feature = "ech")]
            Error::EchRejected(_) => f.write_str("ECH rejected; retry_configs available"),
            #[cfg(feature = "ech")]
            Error::EchDecodeError => f.write_str("ECH wire structure malformed"),
            #[cfg(feature = "ech")]
            Error::EchDecryptionFailed => f.write_str("ECH HPKE seal/open failed"),
            #[cfg(feature = "ech")]
            Error::EchInnerMalformed => f.write_str("ECH inner ClientHello malformed"),
            #[cfg(feature = "ech")]
            Error::EchConfigUnusable => {
                f.write_str("ECH configured but no usable ECHConfig (refusing cleartext SNI)")
            }
            #[cfg(feature = "cert-compression")]
            Error::CertDecompressionFailed => {
                f.write_str("RFC 8879 CompressedCertificate could not be decompressed")
            }
            Error::MissingServerName => {
                f.write_str("client Config has no server_name (SNI / verify reference)")
            }
            Error::NoUsableCipherSuites => {
                f.write_str("cipher_suites restriction matches no supported cipher suite")
            }
            Error::MissingEntropySource => {
                f.write_str("Config has no entropy source (set ConfigBuilder::rng)")
            }
            Error::TooManyConnectionIdsRequested => {
                f.write_str("peer requested too many DTLS connection IDs")
            }
            Error::IdentityKeyMismatch => {
                f.write_str("signing key does not match the leaf certificate's public key")
            }
            Error::UnsupportedKeyType => f.write_str(
                "signing key has no TLS signature scheme for this protocol version \
                 (secp256k1 / SM2 have none; Brainpool is TLS 1.3 only)",
            ),
            Error::RenegotiationLimitExceeded => {
                f.write_str("peer exceeded the TLS renegotiation rate limit")
            }
            Error::PeerCertificateChanged => {
                f.write_str("peer certificate changed during TLS renegotiation")
            }
            Error::UnsupportedExportFormat => {
                f.write_str("unsupported exported connection-state format version")
            }
            Error::RenegotiationBufferFull => f.write_str(
                "send queue full while a TLS renegotiation is in flight (retry once it completes)",
            ),
        }
    }
}

impl core::error::Error for Error {}

impl Error {
    /// `true` for every error that says the peer's certificate was not
    /// accepted: [`BadCertificate`](Self::BadCertificate),
    /// [`UnknownIssuer`](Self::UnknownIssuer),
    /// [`CertificateExpired`](Self::CertificateExpired),
    /// [`CertificateRevoked`](Self::CertificateRevoked),
    /// [`OcspResponseInvalid`](Self::OcspResponseInvalid) and
    /// [`CertificateRejected`](Self::CertificateRejected). Handy for code
    /// that matched `BadCertificate` alone before the specific chain
    /// failures got variants of their own.
    pub fn is_certificate_error(&self) -> bool {
        matches!(
            self,
            Error::BadCertificate
                | Error::UnknownIssuer
                | Error::CertificateExpired
                | Error::CertificateRevoked
                | Error::OcspResponseInvalid
                | Error::CertificateRejected(_)
        )
    }

    /// The alert a certificate-verification failure is answered with, for
    /// the errors whose alert is the same in every engine; `None` leaves the
    /// choice to the engine's own table.
    pub(crate) fn certificate_alert(&self) -> Option<AlertDescription> {
        match self {
            Error::UnknownIssuer => Some(AlertDescription::UNKNOWN_CA),
            Error::CertificateExpired => Some(AlertDescription::CertificateExpired),
            Error::CertificateRevoked => Some(AlertDescription::CERTIFICATE_REVOKED),
            Error::CertificateRejected(a) => Some(*a),
            _ => None,
        }
    }
}
