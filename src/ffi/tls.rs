//! Memory-BIO C ABI for the TLS 1.2/1.3 and DTLS 1.2/1.3 stacks. The
//! underlying engine is sans-I/O — the caller pumps wire bytes through
//! `pc_tls_feed` / `pc_tls_pop` and application bytes through `pc_tls_send`
//! / `pc_tls_recv`. The pattern mirrors OpenSSL's `BIO_s_mem` plus `SSL_*`.
//!
//! Status-code additions live in [`super::common::PcStatus`]:
//!  - `WantRead`  — engine needs more wire bytes before it can make progress
//!  - `WantWrite` — engine has wire bytes to be sent before progress
//!  - `WantHandshake` — application I/O attempted pre-handshake
//!  - `Closed`     — peer's close_notify has been processed and no plaintext
//!    is pending (`pc_tls_recv`), or a feed/handshake hit the closed state
//!  - `TlsAlert`   — a fatal TLS alert was received
//!  - `BadConfig`  — `pc_tls_cfg_validate` found the configuration
//!    incomplete (today: cookie-requiring DTLS server with no peer address)
//!  - `KeyMismatch` — `pc_tls_cfg_set_certificate` was handed a private key
//!    that is not the leaf certificate's key

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::common::{
    PcStatus, guard, out_write, settle_out_len, slice, wipe_array, wipe_vec, zero_out,
};
use crate::ec::{BoxedEcdsaPrivateKey, Ed448PrivateKey, Ed25519PrivateKey};
use crate::rsa::BoxedRsaPrivateKey;
use crate::tls::{
    AlertDescription, ClientAuth, Config, ConfigBuilder, Connection, CrlStore, Error,
    HandshakeStatus, ProtocolVersion, RootCertStore, Secret32, SigningKey,
};

/// TLS / DTLS role.
#[repr(i32)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Role {
    Client = 0,
    Server = 1,
}

impl Role {
    fn from_i32(v: i32) -> Option<Self> {
        Some(match v {
            0 => Role::Client,
            1 => Role::Server,
            _ => return None,
        })
    }
}

/// Version selector. Values match the wire ProtocolVersion encoding so
/// callers using OpenSSL-style constants can pass them straight through.
#[repr(i32)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Version {
    Tls12 = 0x0303,
    Tls13 = 0x0304,
    Dtls12 = 0xFEFD_u16 as i32,
    Dtls13 = 0xFEFC_u16 as i32,
}

impl Version {
    fn from_i32(v: i32) -> Option<Self> {
        // Reject anything outside the 16-bit wire range outright: an `as
        // u16` truncation would silently accept e.g. 0x1_0304 as TLS 1.3.
        let Ok(v) = u16::try_from(v) else {
            return None;
        };
        Some(match v {
            0x0303 => Version::Tls12,
            0x0304 => Version::Tls13,
            0xFEFD => Version::Dtls12,
            0xFEFC => Version::Dtls13,
            _ => return None,
        })
    }

    fn to_protocol_version(self) -> ProtocolVersion {
        match self {
            Version::Tls12 => ProtocolVersion::TLSv1_2,
            Version::Tls13 => ProtocolVersion::TLSv1_3,
            Version::Dtls12 => ProtocolVersion::DTLSv1_2,
            Version::Dtls13 => ProtocolVersion::DTLSv1_3,
        }
    }

    fn is_dtls(self) -> bool {
        matches!(self, Version::Dtls12 | Version::Dtls13)
    }
}

/// Builder accumulating settings for a TLS/DTLS endpoint. Stores PEM blobs
/// internally so that `pc_tls_new` can be called multiple times (the same
/// cfg can spawn many connections).
pub struct PcTlsCfg {
    role: Role,
    version: Version,
    roots_pem: Vec<String>,
    crls_pem: Vec<String>,
    client_auth_roots_pem: Vec<String>,
    client_auth_required: bool,
    server_name: Option<String>,
    cert: Option<CertAndKey>,
    alpn: Vec<Vec<u8>>,
    /// Key-exchange groups, in preference order (see
    /// [`pc_tls_cfg_set_groups`]); empty means the engine's defaults.
    groups: Vec<crate::tls::NamedGroup>,
    verify_certs: bool,
    /// DTLS server cookie secret; a [`Secret32`] so it is wiped when the
    /// config's storage is handed back to the allocator on `pc_tls_cfg_free`.
    cookie_secret: Option<Secret32>,
    no_cookie: bool,
    /// DTLS server: canonical `v6-or-v4-mapped ‖ port_be` encoding of the
    /// peer this connection will be fed from (see
    /// [`pc_dtls_cfg_set_peer_addr`]).
    peer_addr: Option<[u8; 18]>,
    /// DTLS: the RFC 9146 connection ID to receive under (see
    /// [`pc_dtls_cfg_set_connection_id`] / [`pc_dtls_cfg_set_connection_id_len`]).
    connection_id: Option<crate::tls::ConnectionId>,
    /// TLS 1.2 renegotiation policy (see [`pc_tls_cfg_set_renegotiation`]).
    renegotiation: crate::tls::RenegotiationPolicy,
}

struct CertAndKey {
    chain_der: Vec<Vec<u8>>,
    key: PcKey,
}

/// A private key accepted by `pc_tls_cfg_set_certificate` and
/// `pc_quic_cfg_set_certificate`. One type for both stacks, so the set of
/// key algorithms the two C entry points accept can never drift apart.
#[allow(clippy::large_enum_variant)]
pub(super) enum PcKey {
    Rsa(BoxedRsaPrivateKey),
    Ecdsa(BoxedEcdsaPrivateKey),
    Ed25519(Ed25519PrivateKey),
    Ed448(Ed448PrivateKey),
}

impl PcKey {
    pub(super) fn to_signing_key(&self) -> SigningKey {
        match self {
            PcKey::Rsa(k) => SigningKey::Rsa(k.clone()),
            PcKey::Ecdsa(k) => SigningKey::Ecdsa(k.clone()),
            PcKey::Ed25519(k) => SigningKey::Ed25519(k.clone()),
            PcKey::Ed448(k) => SigningKey::Ed448(k.clone()),
        }
    }
}

/// Parses the private-key PEM handed to `pc_tls_cfg_set_certificate` /
/// `pc_quic_cfg_set_certificate` — the one loader both use, so they accept
/// exactly the same forms: PKCS#1 RSA (the OpenSSL legacy
/// `-----BEGIN RSA PRIVATE KEY-----`), SEC1 EC
/// (`-----BEGIN EC PRIVATE KEY-----`), and PKCS#8
/// (`-----BEGIN PRIVATE KEY-----`, what `openssl pkey` / `openssl genpkey`
/// emit) wrapping RSA, EC, Ed25519 or Ed448. Formats are tried in roughly
/// best-known-first order; the PKCS#8 parsers each check the algorithm OID,
/// so the shared label is not ambiguous. `None` when nothing matches.
pub(super) fn parse_private_key_pem(key_str: &str) -> Option<PcKey> {
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs1_pem(key_str) {
        Some(PcKey::Rsa(k))
    } else if let Ok(k) = BoxedRsaPrivateKey::from_pkcs8_pem(key_str) {
        Some(PcKey::Rsa(k))
    } else if let Ok(k) = BoxedEcdsaPrivateKey::from_sec1_pem(key_str) {
        Some(PcKey::Ecdsa(k))
    } else if let Ok(k) = BoxedEcdsaPrivateKey::from_pkcs8_pem(key_str) {
        Some(PcKey::Ecdsa(k))
    } else if let Ok(k) = Ed25519PrivateKey::from_pkcs8_pem(key_str) {
        Some(PcKey::Ed25519(k))
    } else if let Ok(k) = Ed448PrivateKey::from_pkcs8_pem(key_str) {
        Some(PcKey::Ed448(k))
    } else {
        None
    }
}

impl PcTlsCfg {
    fn new(role: Role, version: Version) -> Self {
        PcTlsCfg {
            role,
            version,
            roots_pem: Vec::new(),
            crls_pem: Vec::new(),
            client_auth_roots_pem: Vec::new(),
            client_auth_required: false,
            server_name: None,
            cert: None,
            alpn: Vec::new(),
            groups: Vec::new(),
            verify_certs: true,
            cookie_secret: None,
            no_cookie: false,
            peer_addr: None,
            connection_id: None,
            renegotiation: crate::tls::RenegotiationPolicy::default(),
        }
    }

    /// Consistency check shared by [`pc_tls_cfg_validate`] and
    /// [`pc_tls_new`]. A cookie-requiring DTLS server (the default; only
    /// [`pc_dtls_cfg_set_no_cookie`] opts out) needs both a cookie secret and
    /// the peer's transport address — without the address the engine refuses
    /// the first ClientHello (`Error::InappropriateState`, surfaced as a bare
    /// `Internal` from `pc_tls_feed`), which is exactly the silent failure
    /// this check turns into an up-front, named status.
    fn validate(&self) -> PcStatus {
        if self.role == Role::Server
            && self.version.is_dtls()
            && !self.no_cookie
            && (self.cookie_secret.is_none() || self.peer_addr.is_none())
        {
            return PcStatus::BadConfig;
        }
        PcStatus::Ok
    }

    // The three `build_*` helpers re-parse PEM strings that were already
    // validated by their `pc_tls_cfg_add_*_pem` entry points (each adds to a
    // throwaway store and rejects on failure before persisting). A failure
    // here therefore indicates a parser regression, not user input — we use
    // `expect` instead of silently dropping certificates from the trust store.

    fn build_roots(&self) -> RootCertStore {
        let mut store = RootCertStore::new();
        for pem in &self.roots_pem {
            store
                .add_pem(pem)
                .expect("build_roots: pre-validated PEM failed to re-parse");
        }
        store
    }

    fn build_crls(&self) -> CrlStore {
        let mut store = CrlStore::new();
        for pem in &self.crls_pem {
            store
                .add_pem(pem)
                .expect("build_crls: pre-validated PEM failed to re-parse");
        }
        store
    }

    fn build_client_auth_roots(&self) -> RootCertStore {
        let mut store = RootCertStore::new();
        for pem in &self.client_auth_roots_pem {
            store
                .add_pem(pem)
                .expect("build_client_auth_roots: pre-validated PEM failed to re-parse");
        }
        store
    }

    fn build_config(&self) -> Option<Config> {
        let mut b: ConfigBuilder = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(
                self.version.to_protocol_version(),
                self.version.to_protocol_version(),
            )
            .verify_certificates(self.verify_certs)
            .roots(self.build_roots());
        if !self.alpn.is_empty() {
            b = b.alpn(self.alpn.clone());
        }
        if !self.groups.is_empty() {
            b = b.key_exchange_groups(&self.groups);
        }
        if !self.crls_pem.is_empty() {
            b = b.crls(self.build_crls());
        }
        if let Some(sni) = &self.server_name {
            b = b.server_name(sni.clone());
        }
        if let Some(secret) = &self.cookie_secret {
            b = b.cookie_secret(secret.clone());
        }
        if self.no_cookie {
            b = b.no_cookie();
        }
        if let Some(addr) = &self.peer_addr {
            b = b.peer_address(addr.to_vec());
        }
        match &self.connection_id {
            Some(crate::tls::ConnectionId::Fixed(cid)) => b = b.connection_id(cid.clone()),
            Some(crate::tls::ConnectionId::Random(len)) => b = b.connection_id_len(*len),
            _ => {}
        }
        b = b.renegotiation(self.renegotiation.clone());
        if let Some(ck) = &self.cert {
            b = b.identity(ck.chain_der.clone(), ck.key.to_signing_key());
        }
        if !self.client_auth_roots_pem.is_empty() {
            b = b.client_auth(ClientAuth {
                roots: self.build_client_auth_roots(),
                required: self.client_auth_required,
            });
        }
        Some(b.build())
    }
}

/// Allocates a new TLS configuration handle.
#[unsafe(no_mangle)]
pub extern "C" fn pc_tls_cfg_new(role: i32, version: i32) -> *mut PcTlsCfg {
    crate::ffi::common::guard_ptr(|| {
        let Some(r) = Role::from_i32(role) else {
            return core::ptr::null_mut();
        };
        let Some(v) = Version::from_i32(version) else {
            return core::ptr::null_mut();
        };
        Box::into_raw(Box::new(PcTlsCfg::new(r, v)))
    })
}

/// Frees a TLS configuration. NULL is ignored.
///
/// # Safety
/// `cfg` from [`pc_tls_cfg_new`], not freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_free(cfg: *mut PcTlsCfg) {
    if !cfg.is_null() {
        drop(unsafe { Box::from_raw(cfg) });
    }
}

/// Adds a root certificate (PEM) to the configuration's trust store.
///
/// # Safety
/// `cfg`, `pem` valid for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_add_root_pem(
    cfg: *mut PcTlsCfg,
    pem: *const u8,
    len: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(b) = (unsafe { slice(pem, len) }) else {
            return PcStatus::NullPointer;
        };
        let Ok(s) = core::str::from_utf8(b) else {
            return PcStatus::BadEncoding;
        };
        // Validate by parsing into a transient store first.
        let mut tmp = RootCertStore::new();
        if tmp.add_pem(s).is_err() {
            return PcStatus::BadEncoding;
        }
        unsafe { &mut *cfg }.roots_pem.push(s.to_string());
        PcStatus::Ok
    })
}

/// Sets the SNI hostname for the next client-side handshake.
///
/// # Safety
/// `cfg` valid; `sni` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_set_server_name(
    cfg: *mut PcTlsCfg,
    sni: *const core::ffi::c_char,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() || sni.is_null() {
            return PcStatus::NullPointer;
        }
        let cs = unsafe { core::ffi::CStr::from_ptr(sni) };
        let Ok(s) = cs.to_str() else {
            return PcStatus::BadEncoding;
        };
        unsafe { &mut *cfg }.server_name = Some(s.to_string());
        PcStatus::Ok
    })
}

/// Installs a certificate chain (concatenated PEM, leaf first) plus a private
/// key (PEM). Detects RSA / EC / Ed25519 / Ed448 from the key PEM; see
/// [`parse_private_key_pem`] for the accepted forms (shared with
/// `pc_quic_cfg_set_certificate`).
///
/// # Safety
/// All pointers valid for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_set_certificate(
    cfg: *mut PcTlsCfg,
    chain_pem: *const u8,
    chain_len: usize,
    key_pem: *const u8,
    key_pem_len: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        let (Some(chain), Some(kp)) = (unsafe { slice(chain_pem, chain_len) }, unsafe {
            slice(key_pem, key_pem_len)
        }) else {
            return PcStatus::NullPointer;
        };
        let chain_str = match core::str::from_utf8(chain) {
            Ok(s) => s,
            Err(_) => return PcStatus::BadEncoding,
        };
        let chain_der = match pem_split_cert_chain(chain_str) {
            Ok(v) => v,
            Err(e) => return e.to_status(),
        };
        let key_str = match core::str::from_utf8(kp) {
            Ok(s) => s,
            Err(_) => return PcStatus::BadEncoding,
        };
        let Some(key) = parse_private_key_pem(key_str) else {
            return PcStatus::BadEncoding;
        };
        // Both halves parsed; now make sure they are the SAME pair. Without
        // this a wrong key is only detected by the peer, as a signature
        // failure after a full handshake round trip.
        if let Err(st) = check_key_matches_leaf(&chain_der, &key.to_signing_key()) {
            return st;
        }
        unsafe { &mut *cfg }.cert = Some(CertAndKey { chain_der, key });
        PcStatus::Ok
    })
}

/// Maps [`Identity::check_key_matches_leaf`](crate::tls::Identity::check_key_matches_leaf)
/// onto the FFI status space: a key that belongs to a different pair is
/// [`PcStatus::KeyMismatch`]; a leaf that does not parse is `BadEncoding`;
/// an ECDSA key on a curve without a TLS signature scheme is `Unsupported`.
pub(super) fn check_key_matches_leaf(
    chain_der: &[Vec<u8>],
    key: &SigningKey,
) -> Result<(), PcStatus> {
    use crate::tls::{Error, Identity};
    // Same rule as `ConfigBuilder::try_identity`: an ECDSA key on a curve
    // with no IANA TLS `SignatureScheme` (secp256k1, SM2) could never sign a
    // handshake a conformant peer verifies, so refuse it at configuration
    // time rather than after a full round trip.
    if let SigningKey::Ecdsa(k) = key
        && crate::tls::crypto::sign::tls_signature_scheme_for_curve(k.curve()).is_none()
    {
        return Err(PcStatus::Unsupported);
    }
    match Identity::new(chain_der.to_vec(), key.clone()).check_key_matches_leaf() {
        Ok(()) => Ok(()),
        Err(Error::IdentityKeyMismatch) => Err(PcStatus::KeyMismatch),
        Err(_) => Err(PcStatus::BadEncoding),
    }
}

/// Sets the ALPN protocol list. `protocols` is an array of `n` NUL-terminated
/// C strings, in preference order. Pass `n == 0` to disable ALPN.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_set_alpn(
    cfg: *mut PcTlsCfg,
    protocols: *const *const core::ffi::c_char,
    n: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        // Cap the caller-controlled count BEFORE reserving so a garbage
        // `n` can't drive `Vec::with_capacity` into `handle_alloc_error`
        // (an abort the panic guard can't catch). 256 comfortably
        // exceeds any realistic ALPN preference list.
        const PC_ALPN_MAX: usize = 256;
        if n > PC_ALPN_MAX {
            return PcStatus::Unsupported;
        }
        if n > 0 && protocols.is_null() {
            return PcStatus::NullPointer;
        }
        let mut out: Vec<Vec<u8>> = Vec::with_capacity(n);
        for i in 0..n {
            let p = unsafe { protocols.add(i).read_unaligned() };
            if p.is_null() {
                return PcStatus::NullPointer;
            }
            let cs = unsafe { core::ffi::CStr::from_ptr(p) };
            let bytes = cs.to_bytes();
            // RFC 7301: a protocol name is 1..=255 bytes. Empty is
            // illegal; >255 later trips a release assert in the
            // ClientHello encoder. Reject cleanly at set time.
            if bytes.is_empty() || bytes.len() > 255 {
                return PcStatus::Unsupported;
            }
            out.push(bytes.to_vec());
        }
        unsafe { &mut *cfg }.alpn = out;
        PcStatus::Ok
    })
}

/// Restricts (and orders) the key-exchange groups: `codepoints` is an
/// array of `n` IANA "TLS Supported Groups" identifiers (the `PC_GROUP_*`
/// constants in `purecrypto.h`) in preference order. A client offers them
/// in this order; a server accepts them and selects in this order (RFC 8446
/// §4.2.7, asking with a HelloRetryRequest for a listed group the client
/// only advertised). Pass `n == 0` to restore the engine's defaults. A
/// codepoint the engine does not implement is `Unsupported` and leaves the
/// configuration unchanged. Has no effect on a TLS 1.2 configuration, whose
/// engines use a fixed list. See `Config::key_exchange_groups`.
///
/// # Safety
/// `cfg` valid; `codepoints` valid for `n` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_set_groups(
    cfg: *mut PcTlsCfg,
    codepoints: *const u16,
    n: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        // There are seven implemented groups; a list longer than the
        // registry itself is garbage, bounded before any allocation.
        const PC_GROUPS_MAX: usize = 64;
        if n > PC_GROUPS_MAX {
            return PcStatus::Unsupported;
        }
        if n > 0 && codepoints.is_null() {
            return PcStatus::NullPointer;
        }
        let mut out: Vec<crate::tls::NamedGroup> = Vec::with_capacity(n);
        for i in 0..n {
            let cp = unsafe { codepoints.add(i).read_unaligned() };
            let Some(g) = crate::tls::NamedGroup::from_codepoint(cp) else {
                return PcStatus::Unsupported;
            };
            if !out.contains(&g) {
                out.push(g);
            }
        }
        unsafe { &mut *cfg }.groups = out;
        PcStatus::Ok
    })
}

/// Enables or disables the chain-validity / host-name check on the peer
/// certificate (client side). Default is enabled. Pass `0` for an
/// `-insecure`-style override (the leaf signature in `CertificateVerify`
/// is still checked).
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_set_verify_certificates(
    cfg: *mut PcTlsCfg,
    verify: i32,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        unsafe { &mut *cfg }.verify_certs = verify != 0;
        PcStatus::Ok
    })
}

/// Server-side: require client authentication (mTLS) under the supplied root
/// store (PEM). `required` mirrors the library's bool: when true a connecting
/// client MUST present a chain we can verify. Honoured by the TLS and the
/// DTLS servers alike.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_set_client_auth(
    cfg: *mut PcTlsCfg,
    required: i32,
    roots_pem: *const u8,
    roots_pem_len: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(rp) = (unsafe { slice(roots_pem, roots_pem_len) }) else {
            return PcStatus::NullPointer;
        };
        let Ok(s) = core::str::from_utf8(rp) else {
            return PcStatus::BadEncoding;
        };
        // Validate that each cert parses, then save the PEMs.
        let blocks = match pem_split(s, "CERTIFICATE") {
            Ok(v) => v,
            Err(e) => return e.to_status(),
        };
        let mut tmp = RootCertStore::new();
        for cert in &blocks {
            if tmp.add_pem(cert).is_err() {
                return PcStatus::BadEncoding;
            }
        }
        let cfg_ref = unsafe { &mut *cfg };
        cfg_ref.client_auth_roots_pem = blocks;
        cfg_ref.client_auth_required = required != 0;
        PcStatus::Ok
    })
}

/// Adds a CRL (PEM) consulted during chain validation.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_add_crl_pem(
    cfg: *mut PcTlsCfg,
    pem: *const u8,
    len: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(b) = (unsafe { slice(pem, len) }) else {
            return PcStatus::NullPointer;
        };
        let Ok(s) = core::str::from_utf8(b) else {
            return PcStatus::BadEncoding;
        };
        let mut tmp = CrlStore::new();
        if tmp.add_pem(s).is_err() {
            return PcStatus::BadEncoding;
        }
        unsafe { &mut *cfg }.crls_pem.push(s.to_string());
        PcStatus::Ok
    })
}

/// TLS 1.2 secure renegotiation (RFC 5746). `enabled` non-zero accepts the
/// peer's renegotiation requests and allows [`pc_tls_renegotiate`]; zero
/// (the default) declines them with a warning `no_renegotiation` alert.
///
/// Server only, the limit on client-initiated renegotiations (PHP's
/// `reneg_limit` / `reneg_window`): `limit` renegotiations per
/// `window_secs` seconds, a negative `limit` lifting it (PHP's `-1`); the
/// default is 2 per 300 s. `on_exceeded` picks what exceeding it does: `0`
/// closes the connection (the default; `pc_tls_feed` fails), `1` declines
/// the renegotiation and keeps the session, `2` lets it proceed and only
/// raises [`pc_tls_renegotiation_limit_exceeded`] — the hook for PHP's
/// `reneg_limit_callback`.
///
/// A renegotiation must also run Extended Master Secret and keep the peer's
/// certificate; see `tls::RenegotiationPolicy`. Inert on TLS 1.3 and DTLS.
/// Returns [`PcStatus::Unsupported`] for an unknown `on_exceeded`.
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_set_renegotiation(
    cfg: *mut PcTlsCfg,
    enabled: i32,
    limit: i32,
    window_secs: u32,
    on_exceeded: i32,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        let action = match on_exceeded {
            0 => crate::tls::RenegotiationLimitAction::Close,
            1 => crate::tls::RenegotiationLimitAction::Refuse,
            2 => crate::tls::RenegotiationLimitAction::Notify,
            _ => return PcStatus::Unsupported,
        };
        let client_limit = u32::try_from(limit)
            .ok()
            .map(|max| crate::tls::RenegotiationLimit { max, window_secs });
        let policy = if enabled != 0 {
            crate::tls::RenegotiationPolicy::enabled()
        } else {
            crate::tls::RenegotiationPolicy::disabled()
        };
        unsafe { &mut *cfg }.renegotiation = policy
            .with_client_limit(client_limit)
            .with_limit_action(action);
        PcStatus::Ok
    })
}

/// DTLS server-only: disables the HelloVerifyRequest (1.2) /
/// HelloRetryRequest cookie (1.3) round-trip. Recommended only for tests
/// where the cookie exchange is not needed for amplification defense.
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_cfg_set_no_cookie(cfg: *mut PcTlsCfg) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        unsafe { &mut *cfg }.no_cookie = true;
        PcStatus::Ok
    })
}

/// DTLS server-only: sets the HelloVerifyRequest cookie secret. `secret_len`
/// MUST be 32; any other length is rejected with [`PcStatus::Unsupported`].
/// Taking an explicit length (rather than the silently-32-only earlier
/// signature) keeps the wire-format mismatch visible to the caller and rules
/// out an out-of-bounds read from a short buffer.
///
/// # Safety
/// `cfg` valid; `secret` non-NULL and points to at least `secret_len` readable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_cfg_set_cookie_secret(
    cfg: *mut PcTlsCfg,
    secret: *const u8,
    secret_len: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(bytes) = (unsafe { slice(secret, secret_len) }) else {
            return PcStatus::NullPointer;
        };
        let mut buf: [u8; 32] = match bytes.try_into() {
            Ok(a) => a,
            Err(_) => return PcStatus::Unsupported,
        };
        unsafe { &mut *cfg }.cookie_secret = Some(Secret32::from(buf));
        // `Secret32::from` copied the array; scrub the stack copy.
        wipe_array(&mut buf);
        PcStatus::Ok
    })
}

/// DTLS server-only: binds the cookie exchange to the peer's transport
/// address. `addr` is the raw address the datagrams arrive from — either 4
/// bytes (IPv4) or 16 bytes (IPv6; an IPv4-mapped `::ffff:a.b.c.d` is fine);
/// any other length is rejected with [`PcStatus::Unsupported`]. `port` is in
/// host byte order. The address is stored in the canonical form the engine
/// binds into every HelloVerifyRequest / HelloRetryRequest cookie
/// (`ConfigBuilder::peer_socket_addr`), so the cookie proves the source is
/// return-routable rather than merely that *someone* saw the ClientHello.
///
/// A connection is single-peer: each `pc_tls_new` built from this cfg serves
/// exactly the address configured here. A server demultiplexing several
/// clients on one socket sets the address (from `recvfrom`) on a fresh cfg —
/// or re-sets it on the shared cfg — immediately before each `pc_tls_new`.
///
/// # Safety
/// `cfg` valid; `addr` non-NULL and points to at least `addr_len` readable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_cfg_set_peer_addr(
    cfg: *mut PcTlsCfg,
    addr: *const u8,
    addr_len: usize,
    port: u16,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(bytes) = (unsafe { slice(addr, addr_len) }) else {
            return PcStatus::NullPointer;
        };
        let mut canon = [0u8; 18];
        match bytes.len() {
            4 => {
                // IPv4 → v4-mapped IPv6 (`::ffff:a.b.c.d`), the same canonical
                // form `ConfigBuilder::peer_socket_addr` produces.
                canon[10] = 0xff;
                canon[11] = 0xff;
                canon[12..16].copy_from_slice(bytes);
            }
            16 => canon[..16].copy_from_slice(bytes),
            _ => return PcStatus::Unsupported,
        }
        canon[16..18].copy_from_slice(&port.to_be_bytes());
        unsafe { &mut *cfg }.peer_addr = Some(canon);
        PcStatus::Ok
    })
}

/// DTLS: negotiate RFC 9146 connection IDs, receiving under exactly the
/// `cid_len` bytes at `cid` (`ConfigBuilder::connection_id`). `cid_len` may
/// be 0 (then `cid` may be NULL): this side sends with the peer's CID but
/// asks for none in return. More than `dtls::MAX_LOCAL_CID_LEN` (20) bytes
/// is [`PcStatus::Unsupported`]. A server routing datagrams by CID gives
/// every connection a distinct value of one length; see
/// [`pc_dtls_cfg_set_connection_id_len`] for the random form.
///
/// # Safety
/// `cfg` valid; `cid` points to at least `cid_len` readable bytes when
/// `cid_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_cfg_set_connection_id(
    cfg: *mut PcTlsCfg,
    cid: *const u8,
    cid_len: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        let bytes: Vec<u8> = if cid_len == 0 {
            Vec::new()
        } else {
            match unsafe { slice(cid, cid_len) } {
                Some(b) => b.to_vec(),
                None => return PcStatus::NullPointer,
            }
        };
        if bytes.len() > crate::dtls::MAX_LOCAL_CID_LEN {
            return PcStatus::Unsupported;
        }
        unsafe { &mut *cfg }.connection_id = Some(crate::tls::ConnectionId::Fixed(bytes));
        PcStatus::Ok
    })
}

/// DTLS: negotiate RFC 9146 connection IDs, receiving under a random
/// `len`-byte one drawn per connection (`ConfigBuilder::connection_id_len`)
/// — the recommended form: unguessable, and one length for every
/// connection so a server can parse any datagram's CID with
/// [`pc_dtls_peek_connection_id`]. `len` outside `1..=20` is
/// [`PcStatus::Unsupported`].
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_cfg_set_connection_id_len(
    cfg: *mut PcTlsCfg,
    len: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        if len == 0 || len > crate::dtls::MAX_LOCAL_CID_LEN {
            return PcStatus::Unsupported;
        }
        unsafe { &mut *cfg }.connection_id = Some(crate::tls::ConnectionId::Random(len));
        PcStatus::Ok
    })
}

/// Checks that the configuration is complete for its role. Returns `Ok`,
/// or [`PcStatus::BadConfig`] when a cookie-requiring DTLS server config
/// (any DTLS server without [`pc_dtls_cfg_set_no_cookie`]) lacks either its
/// cookie secret or its peer address. [`pc_tls_new`] applies the same check
/// and returns NULL on failure; call this first to learn why.
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_cfg_validate(cfg: *const PcTlsCfg) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        unsafe { &*cfg }.validate()
    })
}

/// A TLS or DTLS connection handle, wrapping a [`crate::tls::Connection`].
pub struct PcTls {
    inner: Connection,
    /// Wire bytes already popped from the engine but not yet delivered to the
    /// caller (e.g. the output buffer was too small, or a size query with zero
    /// capacity). Re-served by the next [`pc_tls_pop`] so a `BufferTooSmall`
    /// round-trip loses nothing — popping is destructive on the engine side.
    pending_pop: Option<Vec<u8>>,
    /// Decrypted application bytes already drained from the engine but not yet
    /// delivered. Re-served by the next [`pc_tls_recv`] (same rationale).
    pending_recv: Option<Vec<u8>>,
    /// Set by [`pc_tls_close`]. The engines keep accepting application data
    /// after their own close_notify (RFC 8446 §6.1 only forbids *reading*
    /// after one), so without this flag a `pc_tls_send` on a handle the
    /// caller had already closed would either succeed (TLS: a record the
    /// peer must ignore) or come back as an unexplained `Internal`. Tracking
    /// the local close here lets it be reported by name, as `Closed`.
    closed_locally: bool,
}

impl Drop for PcTls {
    fn drop(&mut self) {
        // Undelivered plaintext must not be handed back to the allocator
        // un-scrubbed.
        if let Some(buf) = self.pending_recv.as_mut() {
            wipe_vec(buf);
        }
    }
}

/// Materialises a connection from a finished configuration. Returns NULL on a
/// configuration that's missing required fields (e.g. server cert + key, SNI
/// for a client, or — for a cookie-requiring DTLS server — the cookie secret
/// / peer address; [`pc_tls_cfg_validate`] reports that last class by name).
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_new(cfg: *const PcTlsCfg) -> *mut PcTls {
    crate::ffi::common::guard_ptr(|| {
        if cfg.is_null() {
            return core::ptr::null_mut();
        }
        let c = unsafe { &*cfg };
        if c.validate() != PcStatus::Ok {
            return core::ptr::null_mut();
        }
        let config = match c.build_config() {
            Some(cfg) => cfg,
            None => return core::ptr::null_mut(),
        };
        let conn = match c.role {
            Role::Client => Connection::client(&config),
            Role::Server => Connection::server(&config),
        };
        let Ok(inner) = conn else {
            return core::ptr::null_mut();
        };
        Box::into_raw(Box::new(PcTls {
            inner,
            pending_pop: None,
            pending_recv: None,
            closed_locally: false,
        }))
    })
}

/// Frees a connection. NULL is ignored.
///
/// # Safety
/// `tls` from [`pc_tls_new`], not freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_free(tls: *mut PcTls) {
    if !tls.is_null() {
        drop(unsafe { Box::from_raw(tls) });
    }
}

// ---- Wire / app I/O -------------------------------------------------------

/// Maps an engine error to the status the header documents: a received
/// close_notify is `Closed`, any other received alert is `TlsAlert`, and
/// everything else stays `Internal`.
fn status_for_error(e: &Error) -> PcStatus {
    match e {
        Error::AlertReceived(AlertDescription::CloseNotify) => PcStatus::Closed,
        Error::AlertReceived(_) => PcStatus::TlsAlert,
        _ => PcStatus::Internal,
    }
}

/// Push `len` wire bytes received from the peer into the engine. For DTLS
/// the input is one datagram; for TLS it is any contiguous stream slice.
///
/// If `consumed` is non-NULL, the number of bytes the engine accepted into
/// its input buffer is written before this call returns — including on the
/// error paths. Callers MUST consult `*consumed` after a non-`Ok` return so
/// they neither re-feed already-buffered bytes nor lose the still-unbuffered
/// tail.
///
/// Returns:
///   * `Ok` — bytes accepted; the engine may need more (call `feed` again)
///     or be ready to make progress (call `handshake` / `pop` / `recv`).
///   * `TlsAlert` — the buffered bytes carried a fatal alert from the peer;
///     the connection is dead. `Closed` — likewise for a close_notify
///     surfaced as an error (a close_notify processed normally returns `Ok`
///     and is observable via [`pc_tls_received_close_notify`]).
///   * `Internal` — the engine produced any other fatal error while
///     processing the bytes that were already buffered. For every error
///     status `*consumed` reflects what was accepted before the failure
///     (today: the whole slice — `read_tls` buffers eagerly, the diagnostic
///     is raised by post-buffer processing).
///   * `NullPointer` — `tls` is NULL, or `wire_in` is NULL with non-zero
///     `in_len`.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_feed(
    tls: *mut PcTls,
    wire_in: *const u8,
    in_len: usize,
    consumed: *mut usize,
) -> PcStatus {
    guard(|| {
        // Helper: report how many bytes the engine took into its buffer
        // before returning to the caller. Done as an inline closure so the
        // error and success paths share the same write — easy to keep them
        // in sync if `feed` ever stops buffering eagerly.
        let write_consumed = |n: usize| {
            if !consumed.is_null() {
                unsafe { *consumed = n };
            }
        };
        // Initialise `*consumed` to 0 BEFORE touching the engine. The
        // documented contract guarantees it is written before return on
        // every path; without this an unwind out of `conn.feed` (caught
        // by the outer `guard` and turned into `Internal`) would leave
        // the caller reading an uninitialised `size_t`.
        write_consumed(0);
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(b) = (unsafe { slice(wire_in, in_len) }) else {
            return PcStatus::NullPointer;
        };
        let conn = &mut unsafe { &mut *tls }.inner;
        match conn.feed(b) {
            Ok(n) => {
                write_consumed(n);
                PcStatus::Ok
            }
            Err(e) => {
                // The TLS engines `read_tls(wire_in)` before
                // `process_new_packets()` errors, so every byte the caller
                // handed in is already inside the engine's input buffer.
                // Reporting that lets the caller advance its read cursor
                // and avoid double-feeding the tail.
                write_consumed(in_len);
                status_for_error(&e)
            }
        }
    })
}

/// Return a drained stream allocation to the engine after delivery. A
/// size query may have been followed by another send or feed before the
/// retry, so the live queue may already contain newer data. Avoid pinning
/// a large one-off batch for the lifetime of the connection.
fn recycle_stream_buffer(queue: &mut Vec<u8>, mut drained: Vec<u8>) {
    if queue.is_empty() && drained.capacity() > queue.capacity() && drained.capacity() <= 64 * 1024
    {
        drained.clear();
        *queue = drained;
    }
}

/// Pop the next chunk of wire bytes the engine wants to send to the peer.
/// For DTLS the output is one datagram (the caller MUST send it whole). For
/// TLS it is any number of records; the caller may chunk it freely on the
/// underlying byte stream. Writes `*out_len = 0` when there is nothing
/// pending.
///
/// A [`PcStatus::BufferTooSmall`] return (including the size-query call with
/// zero capacity) is non-destructive: the chunk is retained and re-served by
/// the next call, with `*out_len` reporting the required length.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_pop(
    tls: *mut PcTls,
    wire_out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let handle = unsafe { &mut *tls };
        // Serve a previously popped-but-undelivered chunk before draining
        // anything new — popping is destructive on the engine side.
        let bytes = match handle.pending_pop.take() {
            Some(b) => b,
            None => handle.inner.pop().unwrap_or_default(),
        };
        let st = unsafe { out_write(&bytes, wire_out, out_len) };
        // Keep an undelivered chunk for the next call; an empty one
        // (nothing was popped) must not be stashed, or the next call would
        // report 0 bytes once before serving what the engine has by then.
        if st == PcStatus::Ok {
            if let Some((_, wire)) = handle.inner.stream_buffers() {
                recycle_stream_buffer(wire, bytes);
            }
        } else if !bytes.is_empty() {
            handle.pending_pop = Some(bytes);
        }
        st
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Encrypts `len` application bytes for transmission. Returns
/// [`PcStatus::WantHandshake`] when called before the handshake completes
/// and [`PcStatus::Closed`] once the connection has been closed from either
/// side — the peer's close_notify has been received, or [`pc_tls_close`] was
/// called on this handle (TLS and DTLS alike). Nothing is queued in either
/// case.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_send(
    tls: *mut PcTls,
    app_in: *const u8,
    in_len: usize,
) -> PcStatus {
    guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(b) = (unsafe { slice(app_in, in_len) }) else {
            return PcStatus::NullPointer;
        };
        let handle = unsafe { &mut *tls };
        // A locally closed handle is reported before the handshake check:
        // `Closed` is the more specific answer, and a caller that closed
        // mid-handshake must not be told to keep handshaking.
        if handle.closed_locally {
            return PcStatus::Closed;
        }
        let conn = &mut handle.inner;
        if !conn.is_handshake_complete() {
            return PcStatus::WantHandshake;
        }
        if conn.received_close_notify() {
            return PcStatus::Closed;
        }
        match conn.send(b) {
            Ok(()) => PcStatus::Ok,
            Err(e) => status_for_error(&e),
        }
    })
}

/// Drains decrypted application bytes. Writes `*out_len = 0` when nothing is
/// pending.
///
/// Returns [`PcStatus::Closed`] (with `*out_len = 0`) once no plaintext is
/// pending AND the peer's close_notify has been processed — the TLS-level
/// EOF. Plaintext received before the close_notify is always delivered
/// first. A transport EOF observed *without* this status means the stream
/// was truncated (RFC 8446 §6.1); see [`pc_tls_received_close_notify`].
/// DTLS engines report `Closed` the same way, once the peer's close_notify
/// (a protected record) has been authenticated; a datagram transport has
/// no EOF and the alert can be lost, so its absence proves nothing there.
///
/// A [`PcStatus::BufferTooSmall`] return (including the size-query call with
/// zero capacity) is non-destructive: the plaintext is retained and re-served
/// by the next call, with `*out_len` reporting the required length.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_recv(
    tls: *mut PcTls,
    app_out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let handle = unsafe { &mut *tls };
        // Serve previously drained-but-undelivered plaintext first — draining
        // is destructive on the engine side.
        let mut bytes = match handle.pending_recv.take() {
            Some(b) => b,
            None => handle.inner.recv().unwrap_or_default(),
        };
        let st = unsafe { out_write(&bytes, app_out, out_len) };
        if st == PcStatus::Ok {
            // Delivered: scrub plaintext before reusing or freeing the allocation.
            wipe_vec(&mut bytes);
            // Nothing pending and the peer has said goodbye: report the
            // TLS-level EOF so the caller can tell it apart from a bare
            // transport close (truncation).
            if bytes.is_empty() && handle.inner.received_close_notify() {
                return PcStatus::Closed;
            }
            if let Some((plain, _)) = handle.inner.stream_buffers() {
                recycle_stream_buffer(plain, bytes);
            }
        } else if !bytes.is_empty() {
            handle.pending_recv = Some(bytes);
        }
        st
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Returns 1 once the peer's close_notify alert has been processed, 0
/// otherwise, and -1 when `tls` is NULL. After a transport EOF, 0 means the
/// peer (or an on-path attacker injecting a FIN/RST) cut the stream without
/// the closure alert — a truncation attack for EOF-delimited application
/// framing. DTLS engines report the peer's authenticated close_notify the
/// same way; since datagrams can be lost (and there is no transport EOF),
/// 0 on DTLS does not mean the peer is still there.
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_received_close_notify(tls: *const PcTls) -> i32 {
    crate::ffi::common::guard_i32(-1, || {
        if tls.is_null() {
            return -1;
        }
        i32::from(unsafe { &*tls }.inner.received_close_notify())
    })
}

/// Drives the handshake forward. Returns:
///  - `Ok` on completion
///  - `WantWrite` when the engine has wire bytes to drain (caller should
///    call `pc_tls_pop` and send them to the peer)
///  - `WantRead`  when the engine needs more wire bytes (caller should
///    receive from the peer and call `pc_tls_feed`)
///  - `TlsAlert` / `Closed` when the engine failed on a received fatal alert
///    / close_notify; `Internal` on any other engine error
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_handshake(tls: *mut PcTls) -> PcStatus {
    guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *tls }.inner;
        match conn.handshake() {
            Ok(HandshakeStatus::Complete) => PcStatus::Ok,
            Ok(HandshakeStatus::WantWrite) => PcStatus::WantWrite,
            Ok(HandshakeStatus::WantRead) => PcStatus::WantRead,
            Err(e) => status_for_error(&e),
        }
    })
}

/// Returns 1 if the handshake has completed, 0 otherwise.
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_is_handshake_complete(tls: *const PcTls) -> i32 {
    crate::ffi::common::guard_i32(0, || {
        if tls.is_null() {
            return 0;
        }
        if unsafe { &*tls }.inner.is_handshake_complete() {
            1
        } else {
            0
        }
    })
}

/// Returns the negotiated wire version in `out`, e.g. `0x0304` for TLS 1.3.
///
/// # Safety
/// `tls`, `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_negotiated_version(tls: *const PcTls, out: *mut u16) -> PcStatus {
    guard(|| {
        unsafe { zero_out(out) };
        if tls.is_null() || out.is_null() {
            return PcStatus::NullPointer;
        }
        let v = unsafe { &*tls }
            .inner
            .negotiated_version()
            .map(|p| p.as_u16())
            .unwrap_or(0);
        unsafe { *out = v };
        PcStatus::Ok
    })
}

/// Writes the IANA cipher-suite identifier of the negotiated suite to `*out`,
/// or `0` if no suite has been selected yet (handshake not started / not yet
/// past ServerHello). Always returns `Ok` once the pointer check passes.
///
/// Codes follow the IANA TLS Cipher Suite Registry:
///   0x1301 TLS_AES_128_GCM_SHA256, 0x1302 TLS_AES_256_GCM_SHA384,
///   0x1303 TLS_CHACHA20_POLY1305_SHA256, and the TLS 1.2 ECDHE-AEAD set
///   (0xC02B/C02C/C02F/C030, 0xCCA8/CCA9).
///
/// # Safety
/// `tls`, `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_negotiated_cipher_suite(
    tls: *const PcTls,
    out: *mut u16,
) -> PcStatus {
    guard(|| {
        unsafe { zero_out(out) };
        if tls.is_null() || out.is_null() {
            return PcStatus::NullPointer;
        }
        let v = unsafe { &*tls }
            .inner
            .negotiated_cipher_suite()
            .unwrap_or(0);
        unsafe { *out = v };
        PcStatus::Ok
    })
}

/// Writes the IANA `SignatureScheme` code point (RFC 8446 §4.2.3; RFC 8422
/// §5.1.3 for `ed25519` / `ed448` on 1.2) the peer's handshake signature
/// was verified under to `*out` — the server's CertificateVerify on a
/// (D)TLS 1.3 client, its ServerKeyExchange on a (D)TLS 1.2 client, the
/// client's CertificateVerify on a server that received client
/// authentication — or `0` before that signature was verified, on a resumed
/// session, and on a server the client did not authenticate to. Always
/// returns `Ok` once the pointer check passes.
///
/// # Safety
/// `tls`, `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_peer_signature_scheme(
    tls: *const PcTls,
    out: *mut u16,
) -> PcStatus {
    guard(|| {
        unsafe { zero_out(out) };
        if tls.is_null() || out.is_null() {
            return PcStatus::NullPointer;
        }
        let v = unsafe { &*tls }.inner.peer_signature_scheme().unwrap_or(0);
        unsafe { *out = v };
        PcStatus::Ok
    })
}

/// Writes the IANA name of the negotiated cipher suite (e.g.
/// `"TLS_AES_128_GCM_SHA256"`) into `out` as raw UTF-8 bytes (no trailing
/// NUL — `*out_len` is the exact byte count, matching the convention used
/// by [`pc_tls_alpn_selected`] / [`pc_tls_peer_server_name`]). When no suite
/// is selected yet, `*out_len = 0` and `Ok` is returned.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_negotiated_cipher_suite_name(
    tls: *const PcTls,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let name: &[u8] = unsafe { &*tls }
            .inner
            .negotiated_cipher_suite_name()
            .map(str::as_bytes)
            .unwrap_or(&[]);
        unsafe { out_write(name, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Writes the IANA "TLS Supported Groups" codepoint of the key-exchange
/// group the handshake used to `*out` (the `PC_GROUP_*` constants in
/// `purecrypto.h`), or `0` while no group has been fixed yet and on a
/// resumed TLS 1.2 session (no key exchange). Always returns `Ok` once the
/// pointer check passes.
///
/// # Safety
/// `tls`, `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_negotiated_group(tls: *const PcTls, out: *mut u16) -> PcStatus {
    guard(|| {
        unsafe { zero_out(out) };
        if tls.is_null() || out.is_null() {
            return PcStatus::NullPointer;
        }
        let v = unsafe { &*tls }
            .inner
            .negotiated_group()
            .map(crate::tls::NamedGroup::codepoint)
            .unwrap_or(0);
        unsafe { *out = v };
        PcStatus::Ok
    })
}

/// Writes the IANA name of the negotiated key-exchange group (e.g.
/// `"X25519MLKEM768"`, `"secp521r1"`) into `out` as raw UTF-8 bytes (no
/// trailing NUL — `*out_len` is the exact byte count, as
/// [`pc_tls_negotiated_cipher_suite_name`] does it). When no group has
/// been fixed yet, `*out_len = 0` and `Ok` is returned.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_negotiated_group_name(
    tls: *const PcTls,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let name: &[u8] = unsafe { &*tls }
            .inner
            .negotiated_group()
            .map(|g| g.name().as_bytes())
            .unwrap_or(&[]);
        unsafe { out_write(name, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Whether `name` has the shape of a DNS host name: non-empty labels of ASCII
/// letters, digits, `-` and `_` (common in practice, if not strictly legal),
/// at most 253 bytes, with an optional trailing dot.
pub(super) fn is_host_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// Server-side: writes the SNI host_name the client offered in its
/// ClientHello to `out` as ASCII bytes (no trailing NUL — `*out_len`
/// is the exact byte count). If the client omitted the extension, or this
/// is a client engine, or no ClientHello has been processed yet,
/// `*out_len = 0` and `Ok` is returned.
///
/// The name comes from an unauthenticated peer. One that is not shaped like a
/// host name — control bytes, NUL, `/`, an empty label as in `..`, non-ASCII
/// text — is never handed out: the result is [`PcStatus::BadEncoding`] with
/// `*out_len = 0`. The handshake is not affected.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_peer_server_name(
    tls: *const PcTls,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(name) = unsafe { &*tls }.inner.peer_server_name() else {
            return unsafe { out_write(&[], out, out_len) };
        };
        // The engine checks the extension for UTF-8 only.
        if !is_host_name(name) {
            return PcStatus::BadEncoding;
        }
        unsafe { out_write(name.as_bytes(), out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Writes the negotiated ALPN protocol bytes (if any) to `out`. With no ALPN
/// selected, `*out_len = 0` and `Ok` is returned.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_alpn_selected(
    tls: *const PcTls,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let alpn: &[u8] = unsafe { &*tls }.inner.alpn_selected().unwrap_or(&[]);
        unsafe { out_write(alpn, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Writes the peer's leaf certificate DER to `out`, or
/// [`PcStatus::BadEncoding`] when the peer has sent none or has not yet
/// proved that it holds the key, and after a handshake that failed.
///
/// The proof can come before the handshake is complete, and the handshake
/// can still fail: only grant anything on the certificate once
/// [`pc_tls_is_handshake_complete`] returns 1.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_peer_certificate(
    tls: *const PcTls,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let chain: &[Vec<u8>] = unsafe { &*tls }.inner.peer_certificates();
        let Some(leaf) = chain.first() else {
            return PcStatus::BadEncoding;
        };
        unsafe { out_write(leaf, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Queues a close_notify and marks the handle closed: every later
/// [`pc_tls_send`] returns [`PcStatus::Closed`]. Drain the alert with
/// [`pc_tls_pop`]. Plaintext the peer sent before its own close_notify
/// stays readable through [`pc_tls_recv`]. Idempotent.
///
/// DTLS engines send the close_notify too, as one protected record — so
/// only once the handshake has completed: before that nothing is queued
/// (a plaintext alert would be spoofable) and the handle is just marked
/// closed. A DTLS 1.3 client holds the alert back while
/// [`pc_dtls_handshake_flight_pending`] reports 1; keep driving the
/// connection until it turns 0, then pop and send it. The alert is a
/// single datagram and is not retransmitted.
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_close(tls: *mut PcTls) -> PcStatus {
    guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let handle = unsafe { &mut *tls };
        let _ = handle.inner.close();
        handle.closed_locally = true;
        PcStatus::Ok
    })
}

/// Aborts the connection with a fatal TLS alert of code `alert` (e.g. 48
/// `unknown_ca`, 42 `bad_certificate`, 45 `certificate_expired`) — for a
/// caller that rejected the peer's certificate itself — and marks the
/// handle closed like [`pc_tls_close`]. The alert is queued: drain it with
/// [`pc_tls_pop`] and send it before closing the transport, so the peer
/// reports the alert instead of an unexpected EOF. Afterwards
/// [`pc_tls_feed`] and [`pc_tls_handshake`] fail and [`pc_tls_send`]
/// returns [`PcStatus::Closed`]. Idempotent: a second call queues nothing.
/// Returns [`PcStatus::Unsupported`] on DTLS.
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_abort(tls: *mut PcTls, alert: u8) -> PcStatus {
    guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let handle = unsafe { &mut *tls };
        if handle
            .inner
            .abort_with_alert(AlertDescription::from_u8(alert))
            .is_err()
        {
            return PcStatus::Unsupported;
        }
        handle.closed_locally = true;
        PcStatus::Ok
    })
}

/// TLS 1.2 renegotiation (RFC 5746): a client sends a new ClientHello, a
/// server a HelloRequest. Drive it like any traffic — drain with
/// [`pc_tls_pop`], keep feeding the peer's bytes; [`pc_tls_send`] data is
/// held back until it completes. Returns [`PcStatus::Unsupported`] when
/// renegotiation is not enabled ([`pc_tls_cfg_set_renegotiation`]) or the
/// connection cannot renegotiate (not an established TLS 1.2 session with
/// Extended Master Secret, one already in flight, or closed).
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_renegotiate(tls: *mut PcTls) -> PcStatus {
    guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let handle = unsafe { &mut *tls };
        if handle.closed_locally {
            return PcStatus::Closed;
        }
        match handle.inner.renegotiate() {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Unsupported,
        }
    })
}

/// Completed TLS 1.2 renegotiations on this connection, or -1 on a NULL
/// handle.
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_renegotiation_count(tls: *const PcTls) -> i32 {
    crate::ffi::common::guard_i32(-1, || {
        if tls.is_null() {
            return -1;
        }
        let n = unsafe { &*tls }.inner.renegotiation_count();
        i32::try_from(n).unwrap_or(i32::MAX)
    })
}

/// Server: 1 once the client exceeded the renegotiation limit (sticky), 0
/// otherwise, -1 on a NULL handle. See [`pc_tls_cfg_set_renegotiation`].
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_tls_renegotiation_limit_exceeded(tls: *const PcTls) -> i32 {
    crate::ffi::common::guard_i32(-1, || {
        if tls.is_null() {
            return -1;
        }
        i32::from(unsafe { &*tls }.inner.renegotiation_limit_exceeded())
    })
}

/// DTLS: returns the time `(seconds, nanos)` of the next retransmission, or of
/// the deadline of an unfinished handshake, on the clock
/// [`pc_dtls_on_timeout`] takes — a deadline, not the time left — with
/// `has_timeout` set to 1 if a timeout is currently scheduled and 0
/// otherwise. Returns [`PcStatus::Unsupported`] for TLS connections (all
/// three outputs are then 0).
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_next_timeout(
    tls: *const PcTls,
    seconds_out: *mut u64,
    nanos_out: *mut u32,
    has_timeout: *mut i32,
) -> PcStatus {
    guard(|| {
        unsafe {
            zero_out(seconds_out);
            zero_out(nanos_out);
            zero_out(has_timeout);
        }
        if tls.is_null() || seconds_out.is_null() || nanos_out.is_null() || has_timeout.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = unsafe { &*tls };
        let v = conn.inner.negotiated_version();
        if !matches!(
            v,
            Some(ProtocolVersion::DTLSv1_2) | Some(ProtocolVersion::DTLSv1_3)
        ) {
            return PcStatus::Unsupported;
        }
        let dur = conn.inner.next_timeout();
        match dur {
            Some(d) => unsafe {
                *seconds_out = d.as_secs();
                *nanos_out = d.subsec_nanos();
                *has_timeout = 1;
            },
            None => unsafe {
                *seconds_out = 0;
                *nanos_out = 0;
                *has_timeout = 0;
            },
        }
        PcStatus::Ok
    })
}

/// DTLS: notifies the engine that a timeout has elapsed. `now_seconds` and
/// `now_nanos` are the time since the connection started.
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_on_timeout(
    tls: *mut PcTls,
    now_seconds: u64,
    now_nanos: u32,
) -> PcStatus {
    guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = unsafe { &mut *tls };
        let v = conn.inner.negotiated_version();
        if !matches!(
            v,
            Some(ProtocolVersion::DTLSv1_2) | Some(ProtocolVersion::DTLSv1_3)
        ) {
            return PcStatus::Unsupported;
        }
        let dur = core::time::Duration::new(now_seconds, now_nanos);
        conn.inner.on_timeout(dur);
        PcStatus::Ok
    })
}

/// DTLS: advances the engine's clock to `now_seconds` + `now_nanos`, a time
/// on the same monotonic clock as [`pc_dtls_next_timeout`] and
/// [`pc_dtls_on_timeout`]. Call it before [`pc_tls_feed`]: a flight queued
/// while a datagram is processed arms its retransmission timer relative to
/// the last time the engine was told. Older times are ignored. Returns
/// [`PcStatus::Unsupported`] for TLS connections.
///
/// A server's address-validation cookies do not age on this clock but on the
/// system clock, so its epoch is the caller's choice. Only where there is no
/// system clock (`wasm32-unknown-unknown`) are cookies stamped and validated
/// with it as well: there it must be an absolute, advancing clock shared by
/// all of a listener's connections. One that starts over with each
/// connection leaves a captured cookie valid until the cookie secret is
/// replaced.
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_set_now(
    tls: *mut PcTls,
    now_seconds: u64,
    now_nanos: u32,
) -> PcStatus {
    guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = unsafe { &mut *tls };
        let v = conn.inner.negotiated_version();
        if !matches!(
            v,
            Some(ProtocolVersion::DTLSv1_2) | Some(ProtocolVersion::DTLSv1_3)
        ) {
            return PcStatus::Unsupported;
        }
        conn.inner
            .set_now(core::time::Duration::new(now_seconds, now_nanos));
        PcStatus::Ok
    })
}

/// DTLS: sets `pending` to 1 while the handshake is not known to be over on
/// both sides — a DTLS 1.3 client's Finished is unacknowledged, a server's
/// client has not been seen to move on, a flight or `KeyUpdate` is in the
/// air — and to 0 otherwise. While it is 1 the connection must still be
/// driven (datagrams fed, [`pc_dtls_on_timeout`] called, output sent) for
/// the peer's handshake to complete, and [`pc_tls_close`] on a DTLS 1.3
/// client holds its close_notify back until it turns 0. Returns
/// [`PcStatus::Unsupported`] for TLS connections (`pending` is then 0).
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_handshake_flight_pending(
    tls: *const PcTls,
    pending: *mut i32,
) -> PcStatus {
    guard(|| {
        unsafe { zero_out(pending) };
        if tls.is_null() || pending.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = unsafe { &*tls };
        let v = conn.inner.negotiated_version();
        if !matches!(
            v,
            Some(ProtocolVersion::DTLSv1_2) | Some(ProtocolVersion::DTLSv1_3)
        ) {
            return PcStatus::Unsupported;
        }
        unsafe {
            *pending = i32::from(conn.inner.handshake_flight_pending());
        }
        PcStatus::Ok
    })
}

/// DTLS: the RFC 9146 connection ID the peer puts in the records it sends
/// this endpoint (`Connection::local_connection_id`). `*out_len = 0` and
/// `Ok` when CIDs were negotiated but this side receives none;
/// [`PcStatus::Unsupported`] when they were not negotiated (or before the
/// ServerHello, or on TLS). A server routing datagrams by CID keeps this
/// value per connection and matches [`pc_dtls_peek_connection_id`] against
/// it.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_local_connection_id(
    tls: *const PcTls,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        match unsafe { &*tls }.inner.local_connection_id() {
            Some(cid) => unsafe { out_write(cid, out, out_len) },
            None => PcStatus::Unsupported,
        }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// DTLS: the RFC 9146 connection ID this endpoint currently puts in the
/// records it sends (`Connection::peer_connection_id`). `*out_len = 0` and
/// `Ok` when the peer receives none; [`PcStatus::Unsupported`] when CIDs
/// were not negotiated.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_peer_connection_id(
    tls: *const PcTls,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        match unsafe { &*tls }.inner.peer_connection_id() {
            Some(cid) => unsafe { out_write(cid, out, out_len) },
            None => PcStatus::Unsupported,
        }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// DTLS: `*allowed = 1` when the datagram most recently fed with
/// [`pc_tls_feed`] carried a connection ID, authenticated, and was newer
/// than every record received before it — the record-layer conditions
/// RFC 9146 §6 sets before the peer's transport address may be moved to
/// that datagram's source (`Connection::datagram_allows_peer_address_update`);
/// 0 otherwise. The engine never sees addresses: the caller compares the
/// datagram's source with the address it sends to and, when they differ and
/// this is 1, decides — and does not send to the new address before
/// testing that it is reachable, unless what it sends is no larger than
/// what it received (RFC 9146 §6 / RFC 9147 §9: a spoofed source address
/// must not turn this endpoint into a reflector). [`PcStatus::Unsupported`]
/// for TLS connections (`*allowed` is then 0).
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_datagram_allows_peer_address_update(
    tls: *const PcTls,
    allowed: *mut i32,
) -> PcStatus {
    guard(|| {
        unsafe { zero_out(allowed) };
        if tls.is_null() || allowed.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = unsafe { &*tls };
        if !matches!(
            conn.inner.negotiated_version(),
            Some(ProtocolVersion::DTLSv1_2) | Some(ProtocolVersion::DTLSv1_3)
        ) {
            return PcStatus::Unsupported;
        }
        unsafe {
            *allowed = i32::from(conn.inner.datagram_allows_peer_address_update());
        }
        PcStatus::Ok
    })
}

/// DTLS: reads the connection ID off the front of a datagram without any
/// key (`dtls::peek_connection_id`), so a server can route it to the
/// connection it belongs to by comparing against each connection's
/// [`pc_dtls_local_connection_id`]. `cid_len` is the length this server
/// issues (the record does not carry it; RFC 9146 §4). Writes the CID and
/// returns `Ok`; `*out_len = 0` and `Ok` when the first record carries no
/// CID (a plaintext handshake record, a CID-less protected record) or the
/// datagram is too short. Nothing is authenticated here: the connection
/// the CID names still has to verify the record.
///
/// # Safety
/// `datagram` points to `datagram_len` readable bytes; `out` / `out_len`
/// valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_peek_connection_id(
    datagram: *const u8,
    datagram_len: usize,
    cid_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        let Some(dg) = (unsafe { slice(datagram, datagram_len) }) else {
            return PcStatus::NullPointer;
        };
        let cid = crate::dtls::peek_connection_id(dg, cid_len).unwrap_or(&[]);
        unsafe { out_write(cid, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// DTLS 1.3: asks the peer for `num` fresh connection IDs to send with
/// (`RequestConnectionId`, RFC 9147 §9; `Connection::request_connection_ids`),
/// ahead of an expected path change. The message is retransmitted until
/// acknowledged like any handshake message; the peer's answer shows up in
/// [`pc_dtls_spare_connection_ids`]. [`PcStatus::Unsupported`] before the
/// handshake completes, on DTLS 1.2 / TLS, when CIDs were not negotiated or
/// this side sends without one, and while an earlier request is unanswered.
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_request_connection_ids(tls: *mut PcTls, num: u8) -> PcStatus {
    guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        match unsafe { &mut *tls }.inner.request_connection_ids(num) {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Unsupported,
        }
    })
}

/// DTLS 1.3: `*count` = the spare connection IDs the peer issued that this
/// side has not switched to yet (`Connection::spare_connection_ids`); 0 on
/// every other protocol.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_spare_connection_ids(
    tls: *const PcTls,
    count: *mut usize,
) -> PcStatus {
    guard(|| {
        unsafe { zero_out(count) };
        if tls.is_null() || count.is_null() {
            return PcStatus::NullPointer;
        }
        unsafe {
            *count = (*tls).inner.spare_connection_ids();
        }
        PcStatus::Ok
    })
}

/// DTLS 1.3: switches the connection ID this side sends with to the next
/// spare the peer issued (`Connection::use_spare_connection_id`; RFC 9147
/// §9: a new CID for a new path). [`PcStatus::Unsupported`] when there is
/// no spare, and on every other protocol.
///
/// # Safety
/// `tls` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_dtls_use_spare_connection_id(tls: *mut PcTls) -> PcStatus {
    guard(|| {
        if tls.is_null() {
            return PcStatus::NullPointer;
        }
        match unsafe { &mut *tls }.inner.use_spare_connection_id() {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Unsupported,
        }
    })
}

// ---- Helpers --------------------------------------------------------------

/// Distinct PEM-parsing failure modes the FFI callers want to surface as
/// distinct [`PcStatus`] codes (per the FFI-4 audit finding). Without this,
/// every PEM-related failure collapsed into `BadEncoding` and the C caller
/// could not tell "you passed me empty bytes" from "you passed me a real but
/// broken PEM block".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PemSplitError {
    /// The input is well-formed at the framing layer but contains no blocks
    /// of the requested `LABEL`. Maps to [`PcStatus::BadEncoding`] today; a
    /// future header revision may promote it to a dedicated code.
    NoBlocks,
    /// A `-----BEGIN LABEL-----` marker was found with no matching
    /// `-----END LABEL-----` trailer. Maps to [`PcStatus::BadEncoding`] but
    /// kept distinct so the caller can log the precise reason and we don't
    /// pretend the input was simply empty.
    Malformed,
}

impl PemSplitError {
    /// Maps to the FFI status code surfaced to the C caller. Today both
    /// variants are `BadEncoding`; the enum lives so the call sites can
    /// log the precise reason and a future ABI revision can split them.
    pub(crate) fn to_status(self) -> PcStatus {
        match self {
            PemSplitError::NoBlocks | PemSplitError::Malformed => PcStatus::BadEncoding,
        }
    }
}

/// Splits a PEM bundle into individual labeled blocks. Each non-empty
/// concatenated chunk between matching `-----BEGIN $LABEL-----` /
/// `-----END $LABEL-----` markers is returned as a separate string.
///
/// Errors:
///   * [`PemSplitError::NoBlocks`]  — no `-----BEGIN $LABEL-----` found at all.
///   * [`PemSplitError::Malformed`] — at least one `-----BEGIN-----` is not
///     paired with a matching `-----END-----`.
fn pem_split(pem: &str, label: &str) -> Result<Vec<String>, PemSplitError> {
    let begin = alloc::format!("-----BEGIN {label}-----");
    let end = alloc::format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = pem;
    let mut saw_begin = false;
    while let Some(b_off) = rest.find(&begin) {
        saw_begin = true;
        let after_b = b_off;
        if let Some(e_off) = rest[after_b..].find(&end) {
            let abs_end = after_b + e_off + end.len();
            out.push(rest[after_b..abs_end].to_string());
            rest = &rest[abs_end..];
        } else {
            // BEGIN with no matching END — this is "malformed", not "empty".
            return Err(PemSplitError::Malformed);
        }
    }
    if out.is_empty() {
        // Distinguish "I found nothing at all" (NoBlocks) from "I tried and
        // gave up because the framing was wrong" (Malformed, returned above).
        if saw_begin {
            // Unreachable: a BEGIN without END returns Malformed above.
            return Err(PemSplitError::Malformed);
        }
        return Err(PemSplitError::NoBlocks);
    }
    Ok(out)
}

/// Splits a PEM bundle of `CERTIFICATE` blocks into DER chunks, leaf first.
///
/// Errors mirror [`pem_split`] plus [`PemSplitError::Malformed`] when a
/// well-framed block's base64 body fails to decode.
fn pem_split_cert_chain(pem: &str) -> Result<Vec<Vec<u8>>, PemSplitError> {
    let blocks = pem_split(pem, "CERTIFICATE")?;
    let mut chain = Vec::with_capacity(blocks.len());
    for block in blocks {
        // A block with framing but unparseable base64 / DER is *malformed*;
        // the old code silently dropped it, masking the bug from the C caller.
        let der =
            crate::der::pem_decode(&block, "CERTIFICATE").map_err(|_| PemSplitError::Malformed)?;
        chain.push(der);
    }
    if chain.is_empty() {
        // Shouldn't reach here (pem_split returns NoBlocks for empty input),
        // but stay defensive — surfacing NoBlocks is the truthful answer.
        return Err(PemSplitError::NoBlocks);
    }
    Ok(chain)
}

#[cfg(test)]
mod tls_ffi_tests {
    //! FFI-3 and FFI-4 regression coverage:
    //!   * FFI-3 — [`pc_tls_feed`] writes the consumed byte count even on
    //!     the error path so the C caller can advance its read cursor.
    //!   * FFI-4 — [`pem_split`] / [`pem_split_cert_chain`] distinguish
    //!     "no blocks" from "malformed framing" from "well-framed but
    //!     undecodable body".
    use super::*;
    use crate::ffi::common::PcStatus;

    // ---- FFI-4 -----------------------------------------------------------

    #[test]
    fn pem_split_no_blocks_returns_no_blocks() {
        let err = pem_split("no PEM here, just chatter", "CERTIFICATE").unwrap_err();
        assert_eq!(err, PemSplitError::NoBlocks);
        assert_eq!(err.to_status(), PcStatus::BadEncoding);
    }

    #[test]
    fn pem_split_empty_input_returns_no_blocks() {
        let err = pem_split("", "CERTIFICATE").unwrap_err();
        assert_eq!(err, PemSplitError::NoBlocks);
    }

    #[test]
    fn pem_split_begin_without_end_returns_malformed() {
        let bad = "-----BEGIN CERTIFICATE-----\nAAAA\n(missing END)\n";
        let err = pem_split(bad, "CERTIFICATE").unwrap_err();
        assert_eq!(err, PemSplitError::Malformed);
        assert_eq!(err.to_status(), PcStatus::BadEncoding);
    }

    #[test]
    fn pem_split_label_mismatch_treated_as_no_blocks() {
        // A PUBLIC KEY block doesn't satisfy a request for CERTIFICATE
        // blocks, and the call must say "no blocks of that label" rather
        // than silently succeeding with an empty Vec.
        let p = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
        let err = pem_split(p, "CERTIFICATE").unwrap_err();
        assert_eq!(err, PemSplitError::NoBlocks);
    }

    #[test]
    fn pem_split_two_valid_blocks_returns_both() {
        let two = "\
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
BBBB
-----END CERTIFICATE-----
";
        let blocks = pem_split(two, "CERTIFICATE").unwrap();
        assert_eq!(blocks.len(), 2);
        assert!(blocks[0].contains("AAAA"));
        assert!(blocks[1].contains("BBBB"));
    }

    #[test]
    fn pem_split_cert_chain_undecodable_block_is_malformed() {
        // Framing is fine, but the base64 body is garbage; the old code
        // silently dropped this and returned an empty chain (looking
        // identical to "no blocks"). The new code distinguishes them.
        let bad = "\
-----BEGIN CERTIFICATE-----
!!! not base64 !!!
-----END CERTIFICATE-----
";
        let err = pem_split_cert_chain(bad).unwrap_err();
        assert_eq!(err, PemSplitError::Malformed);
    }

    #[test]
    fn pem_split_cert_chain_no_blocks_is_no_blocks() {
        let err = pem_split_cert_chain("not pem at all").unwrap_err();
        assert_eq!(err, PemSplitError::NoBlocks);
    }

    // ---- FFI-3 -----------------------------------------------------------

    /// Builds a minimal client `PcTls` that accepts any cert (no roots
    /// configured). We never run the handshake — we only need a real
    /// engine sitting in the "expecting ServerHello" state.
    fn client_tls() -> *mut PcTls {
        // `pc_tls_cfg_new` is `extern "C" fn` (not `unsafe extern "C" fn`).
        let cfg = pc_tls_cfg_new(Role::Client as i32, Version::Tls13 as i32);
        assert!(!cfg.is_null());
        // Disable verification so no roots are required.
        let st = unsafe { pc_tls_cfg_set_verify_certificates(cfg, 0) };
        assert_eq!(st, PcStatus::Ok);
        // SNI is required for a TLS 1.3 client config to build.
        let sni = b"loopback.example\0";
        let st =
            unsafe { pc_tls_cfg_set_server_name(cfg, sni.as_ptr() as *const core::ffi::c_char) };
        assert_eq!(st, PcStatus::Ok);
        let tls = unsafe { pc_tls_new(cfg) };
        unsafe { pc_tls_cfg_free(cfg) };
        assert!(!tls.is_null());
        tls
    }

    /// `pc_tls_feed` with a valid (zero-byte) slice must report 0 consumed,
    /// not leave `*consumed` undefined.
    #[test]
    fn feed_empty_reports_zero_consumed() {
        let tls = client_tls();
        let mut consumed: usize = 0xdead_beef;
        let st = unsafe { pc_tls_feed(tls, core::ptr::null(), 0, &mut consumed) };
        assert_eq!(st, PcStatus::Ok);
        assert_eq!(consumed, 0);
        unsafe { pc_tls_free(tls) };
    }

    /// FFI-3 — feed bytes that the engine will reject during processing.
    /// `*consumed` MUST be written before the error code is returned so
    /// the caller can advance its read cursor past the rejected bytes
    /// (otherwise the next feed re-delivers them, looping forever or
    /// silently dropping the unbuffered tail).
    #[test]
    fn feed_writes_consumed_on_error_path() {
        let tls = client_tls();
        // Garbage at the record layer: a TLS record header claiming
        // version 0x0000 / length 0xFFFF and zero payload — the engine
        // rejects the first record, not after coalescing more bytes.
        let bad: [u8; 12] = [0x17, 0x03, 0x03, 0x00, 0xff, 0xee, 0xdd, 0, 0, 0, 0, 0];
        let mut consumed: usize = 0xdead_beef;
        let st = unsafe { pc_tls_feed(tls, bad.as_ptr(), bad.len(), &mut consumed) };
        // Either the engine swallows it (Ok) — in which case all bytes
        // were buffered — or it errors. EITHER WAY, `consumed` must have
        // been overwritten from its sentinel.
        assert_ne!(
            consumed, 0xdead_beef,
            "pc_tls_feed must write *consumed before returning",
        );
        // On the error path today, `read_tls` buffers all of `in_len`
        // before `process_new_packets` errors, so we expect a full
        // consumed count when feeding fails.
        if st != PcStatus::Ok {
            assert_eq!(
                consumed,
                bad.len(),
                "engine buffered all bytes before erroring",
            );
        }
        unsafe { pc_tls_free(tls) };
    }

    /// NULL `consumed` is allowed (the C caller may opt out of the
    /// count). The function must not crash when passed NULL there.
    #[test]
    fn feed_with_null_consumed_does_not_crash() {
        let tls = client_tls();
        let bytes = [0u8; 4];
        let st = unsafe { pc_tls_feed(tls, bytes.as_ptr(), bytes.len(), core::ptr::null_mut()) };
        // Either Ok (buffered) or an error — the precise status is
        // not the point; the point is that we didn't deref the NULL.
        let _ = st;
        unsafe { pc_tls_free(tls) };
    }

    /// `pc_tls_feed(NULL, ...)` must write `*consumed = 0` so the C
    /// caller can rely on `*consumed` being initialised across every
    /// error path.
    #[test]
    fn feed_null_handle_reports_zero_consumed() {
        let mut consumed: usize = 99;
        let st = unsafe { pc_tls_feed(core::ptr::null_mut(), core::ptr::null(), 0, &mut consumed) };
        assert_eq!(st, PcStatus::NullPointer);
        assert_eq!(consumed, 0);
    }

    /// Client auth is honoured on DTLS servers as on TLS ones: the setter
    /// no longer refuses a DTLS server configuration up front (it reaches
    /// the PEM handling, which rejects the empty input for its own
    /// reasons), and a configuration carrying client-auth state validates.
    /// The end-to-end handshake is `ffi::tests::dtls_mutual_authentication`.
    #[test]
    fn dtls_server_client_auth_is_accepted() {
        for version in [Version::Dtls12, Version::Dtls13] {
            let cfg = pc_tls_cfg_new(Role::Server as i32, version as i32);
            assert!(!cfg.is_null());
            let st = unsafe { pc_tls_cfg_set_client_auth(cfg, 1, core::ptr::null(), 0) };
            assert_ne!(st, PcStatus::Unsupported);
            {
                let c = unsafe { &mut *cfg };
                c.no_cookie = true;
                c.client_auth_required = true;
                assert_eq!(c.validate(), PcStatus::Ok);
            }
            unsafe { pc_tls_cfg_free(cfg) };
        }

        // TLS servers still accept the setting (here: reach PEM handling,
        // which rejects the empty input for its own reasons).
        let cfg = pc_tls_cfg_new(Role::Server as i32, Version::Tls13 as i32);
        let st = unsafe { pc_tls_cfg_set_client_auth(cfg, 1, core::ptr::null(), 0) };
        assert_ne!(st, PcStatus::Unsupported);
        unsafe { pc_tls_cfg_free(cfg) };
    }
}
