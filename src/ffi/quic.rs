//! Memory-BIO C ABI for the QUIC v1 (RFC 9000 / 9001 / 9002 / 9221) stack.
//! Mirrors the structure of [`crate::ffi::tls`] — opaque [`PcQuicCfg`] +
//! [`PcQuic`] handles, in/out length convention for variable-width outputs,
//! `guard` panic-catch on every entry point.
//!
//! The underlying engine is sans-I/O: the caller pumps UDP datagrams
//! through [`pc_quic_feed_datagram`] / [`pc_quic_pop_datagram`] and
//! application bytes through the stream API. Mirrors OpenSSL 3.5's
//! `OSSL_QUIC_*_method` surface, less HTTP/3.
//!
//! Status-code reuse:
//!  - `WantRead`     — engine has no datagram to emit yet
//!  - `WantWrite`    — engine has a datagram to send; drain via `pc_quic_pop_datagram`
//!  - `WantHandshake`— application I/O attempted before the handshake completed
//!  - `Closed`       — the connection is closing or closed (a local
//!    `pc_quic_close`, the peer's CONNECTION_CLOSE, an idle timeout or a
//!    stateless reset); every send-side entry point reports it by name

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::time::Duration;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::common::{PcStatus, guard, out_write, settle_out_len, slice, wipe_vec, zero_out};
use super::tls::{PcKey, parse_private_key_pem};
use crate::quic::{
    CloseInitiator, CloseKind, QuicConfig, QuicConnection, QuicVersion, Role as QuicRole, StreamId,
    TransportParameters,
};
use crate::tls::{Config, ConfigBuilder, ProtocolVersion, RootCertStore};

/// QUIC v1 wire version (RFC 9000). Mirrors the `PC_QUIC_V1` macro in
/// `include/purecrypto.h`.
#[allow(dead_code)]
pub const PC_QUIC_V1: i32 = 0x0000_0001;

/// QUIC v2 wire version (RFC 9369, `0x6b3343cf`). Mirrors `PC_QUIC_V2`.
/// The value is negative as `i32` (its top bit is set); the C header
/// exposes it as an `int32_t` with the same bit pattern.
#[allow(dead_code)]
pub const PC_QUIC_V2: i32 = 0x6b33_43cfu32 as i32;

/// Maps a `PC_QUIC_V1` / `PC_QUIC_V2` constant to a [`QuicVersion`].
fn version_from_i32(v: i32) -> Option<QuicVersion> {
    QuicVersion::from_wire(v as u32)
}

/// QUIC client / server discriminant. Mirrors the values of
/// `pc_tls_role` (`PC_TLS_CLIENT = 0`, `PC_TLS_SERVER = 1`) so a caller
/// using the same OpenSSL-style constants for both stacks can pass them
/// straight through.
fn role_from_i32(v: i32) -> Option<QuicRole> {
    Some(match v {
        0 => QuicRole::Client,
        1 => QuicRole::Server,
        _ => return None,
    })
}

/// Lazily-built QUIC configuration. Mirrors [`crate::ffi::tls::PcTlsCfg`]:
/// the configuration stores PEM blobs / settings until [`pc_quic_new`]
/// materialises a [`QuicConfig`] from them. Many connections may be
/// spawned from the same cfg.
pub struct PcQuicCfg {
    role: QuicRole,
    roots_pem: Vec<String>,
    server_name: Option<String>,
    cert: Option<CertAndKey>,
    alpn: Vec<Vec<u8>>,
    verify_certs: bool,
    // Transport parameters with library defaults baked in. Each setter
    // overwrites just one field.
    tp: TransportParameters,
    require_retry: bool,
    // QUIC versions in preference order, and the client's original version.
    versions: Vec<QuicVersion>,
    original_version: Option<QuicVersion>,
}

/// The identity `pc_quic_cfg_set_certificate` installs. The key is the
/// TLS FFI's [`PcKey`], parsed by the same loader, so QUIC accepts exactly
/// the key algorithms and PEM forms TLS does.
struct CertAndKey {
    chain_der: Vec<Vec<u8>>,
    key: PcKey,
}

impl PcQuicCfg {
    fn new(role: QuicRole) -> Self {
        // Defaults per the Phase 10 brief — match the CLI's
        // `default_transport_params` from `quic_cli.rs`. The
        // `active_connection_id_limit = 2` ceiling avoids the
        // cid_remote-pool bug surfaced in Phase 9 (>2 breaks rotation).
        let tp = TransportParameters {
            max_idle_timeout_ms: Some(60_000),
            initial_max_data: Some(1 << 20),
            initial_max_stream_data_bidi_local: Some(256 * 1024),
            initial_max_stream_data_bidi_remote: Some(256 * 1024),
            initial_max_stream_data_uni: Some(256 * 1024),
            initial_max_streams_bidi: Some(16),
            initial_max_streams_uni: Some(16),
            ack_delay_exponent: Some(3),
            max_ack_delay_ms: Some(25),
            active_connection_id_limit: Some(2),
            max_datagram_frame_size: Some(1200),
            ..TransportParameters::default()
        };
        PcQuicCfg {
            role,
            roots_pem: Vec::new(),
            server_name: None,
            cert: None,
            alpn: Vec::new(),
            verify_certs: true,
            tp,
            require_retry: false,
            versions: crate::quic::SUPPORTED_VERSIONS.to_vec(),
            original_version: None,
        }
    }

    // `roots_pem` strings are validated at add-time by `pc_quic_cfg_add_root_pem`
    // (against a throwaway store). A failure here would mean a parser regression,
    // not user input — `expect` instead of silently dropping certificates.
    fn build_roots(&self) -> RootCertStore {
        let mut store = RootCertStore::new();
        for pem in &self.roots_pem {
            store
                .add_pem(pem)
                .expect("build_roots: pre-validated PEM failed to re-parse");
        }
        store
    }

    fn build_tls_config(&self) -> Option<Config> {
        let mut b: ConfigBuilder = Config::builder()
            // QUIC is TLS 1.3 only (RFC 9001 §4.2).
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(self.verify_certs)
            .roots(self.build_roots());
        if !self.alpn.is_empty() {
            b = b.alpn(self.alpn.clone());
        }
        if let Some(sni) = &self.server_name {
            b = b.server_name(sni.clone());
        }
        if let Some(ck) = &self.cert {
            b = b.identity(ck.chain_der.clone(), ck.key.to_signing_key());
        }
        Some(b.build())
    }
}

/// Allocates a new QUIC configuration. `role` is
/// `PC_TLS_CLIENT` (0) or `PC_TLS_SERVER` (1).
#[unsafe(no_mangle)]
pub extern "C" fn pc_quic_cfg_new(role: i32) -> *mut PcQuicCfg {
    crate::ffi::common::guard_ptr(|| {
        let Some(r) = role_from_i32(role) else {
            return core::ptr::null_mut();
        };
        Box::into_raw(Box::new(PcQuicCfg::new(r)))
    })
}

/// Frees a QUIC configuration. NULL is ignored.
///
/// # Safety
/// `cfg` from [`pc_quic_cfg_new`], not freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_free(cfg: *mut PcQuicCfg) {
    if !cfg.is_null() {
        drop(unsafe { Box::from_raw(cfg) });
    }
}

/// Adds a root certificate (PEM) to the configuration's trust store.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_add_root_pem(
    cfg: *mut PcQuicCfg,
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
pub unsafe extern "C" fn pc_quic_cfg_set_server_name(
    cfg: *mut PcQuicCfg,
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

/// Installs a server certificate chain (concatenated PEM, leaf first)
/// plus a private key (PEM). Detects RSA / EC / Ed25519 / Ed448 from the
/// key PEM through the loader shared with `pc_tls_cfg_set_certificate`
/// ([`parse_private_key_pem`]): PKCS#1 RSA, SEC1 EC, or PKCS#8 wrapping
/// RSA / EC / Ed25519 / Ed448.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_set_certificate(
    cfg: *mut PcQuicCfg,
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
        // Both halves parsed; now make sure they are the SAME pair (else the
        // peer is the first to notice, as a CertificateVerify failure).
        if let Err(st) = super::tls::check_key_matches_leaf(&chain_der, &key.to_signing_key()) {
            return st;
        }
        unsafe { &mut *cfg }.cert = Some(CertAndKey { chain_der, key });
        PcStatus::Ok
    })
}

/// Sets the ALPN protocol list. `protocols` is an array of `n`
/// NUL-terminated C strings, in preference order.
///
/// ALPN is mandatory for QUIC (RFC 9001 §8.1): a configuration with no
/// ALPN protocols is rejected by [`pc_quic_new`]. `n == 0` clears a
/// previously-set list (which guarantees that rejection).
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_set_alpn(
    cfg: *mut PcQuicCfg,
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

/// Toggles peer-certificate chain validation (client side). Default is
/// enabled.
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_set_verify_certificates(
    cfg: *mut PcQuicCfg,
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

/// `max_idle_timeout` transport parameter (milliseconds). 0 disables.
/// Above `2^62 − 1` (the varint range) is refused with
/// [`PcStatus::Unsupported`].
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_set_max_idle_timeout_ms(
    cfg: *mut PcQuicCfg,
    ms: u64,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        if ms > crate::quic::varint::MAX {
            return PcStatus::Unsupported;
        }
        unsafe { &mut *cfg }.tp.max_idle_timeout_ms = Some(ms);
        PcStatus::Ok
    })
}

/// `initial_max_data` transport parameter (connection-level flow
/// control, bytes). Transport parameters are QUIC varints, so a value
/// above `2^62 − 1` is refused with [`PcStatus::Unsupported`] rather than
/// clamped at encoding time.
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_set_initial_max_data(
    cfg: *mut PcQuicCfg,
    bytes: u64,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        if bytes > crate::quic::varint::MAX {
            return PcStatus::Unsupported;
        }
        unsafe { &mut *cfg }.tp.initial_max_data = Some(bytes);
        PcStatus::Ok
    })
}

/// `initial_max_streams_bidi` transport parameter (peer-initiable
/// bidirectional stream count). Values above `2^60` are refused with
/// [`PcStatus::Unsupported`] (RFC 9000 §18.2).
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_set_initial_max_streams_bidi(
    cfg: *mut PcQuicCfg,
    streams: u64,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        // RFC 9000 §18.2: a stream limit above 2^60 cannot be encoded as a
        // stream ID and is a TRANSPORT_PARAMETER_ERROR for the peer.
        if streams > crate::quic::frame::MAX_STREAMS_LIMIT {
            return PcStatus::Unsupported;
        }
        unsafe { &mut *cfg }.tp.initial_max_streams_bidi = Some(streams);
        PcStatus::Ok
    })
}

/// `max_datagram_frame_size` transport parameter (RFC 9221 §3). 0
/// disables unreliable DATAGRAM. Any other value enables DATAGRAM with
/// the given per-frame ceiling; above `2^62 − 1` (the varint range) is
/// refused with [`PcStatus::Unsupported`].
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_set_max_datagram_frame_size(
    cfg: *mut PcQuicCfg,
    bytes: u64,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        if bytes > crate::quic::varint::MAX {
            return PcStatus::Unsupported;
        }
        unsafe { &mut *cfg }.tp.max_datagram_frame_size = Some(bytes);
        PcStatus::Ok
    })
}

/// Server-only: enable stateless Retry (RFC 9000 §8.1.2). The retry
/// secret is generated internally on [`pc_quic_new`] when this is set.
/// Ignored on the client side.
///
/// Every token is bound to the client's address, which the engine learns only
/// from [`pc_quic_set_peer_addr`]: call it on each connection before the
/// first [`pc_quic_feed_datagram`], which otherwise returns
/// [`PcStatus::BadConfig`].
///
/// Retry tokens are time-bounded (30-second lifetime). The C API sources
/// the required clock internally from system time — it is set on
/// [`pc_quic_new`] and refreshed before each [`pc_quic_feed_datagram`].
/// If the system clock reads before the Unix epoch, token handling fails
/// closed (no Retry is emitted and no token is accepted) but the Retry
/// *requirement* itself fails open: the handshake proceeds without one,
/// and address validation falls back to the RFC 9000 §8.1 3×
/// anti-amplification limit.
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_set_require_retry(
    cfg: *mut PcQuicCfg,
    require: i32,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        unsafe { &mut *cfg }.require_retry = require != 0;
        PcStatus::Ok
    })
}

/// Sets the QUIC versions this endpoint speaks, in preference order (RFC
/// 9368 §3 / RFC 9369). `versions` points to `n` entries, each `PC_QUIC_V1`
/// or `PC_QUIC_V2`; the first is the client's original (first-flight)
/// version. A `NULL`/empty list, an unknown value, or a repeated entry is
/// rejected with [`PcStatus::Unsupported`]. Without a call the default is
/// `{PC_QUIC_V1, PC_QUIC_V2}` — v1 on the wire, v2 offered for a compatible
/// upgrade.
///
/// # Safety
/// `cfg` valid; `versions` points to `n` readable `int32_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_cfg_set_versions(
    cfg: *mut PcQuicCfg,
    versions: *const i32,
    n: usize,
) -> PcStatus {
    guard(|| {
        if cfg.is_null() {
            return PcStatus::NullPointer;
        }
        // Two versions exist and repeats are rejected, so a list longer
        // than this is garbage; bound it before any allocation or read
        // (the same cap-first shape as `pc_tls_cfg_set_groups`), and read
        // the entries one at a time instead of materialising a slice
        // whose byte length might not even be addressable.
        const PC_QUIC_VERSIONS_MAX: usize = 16;
        if n > PC_QUIC_VERSIONS_MAX {
            return PcStatus::Unsupported;
        }
        if n != 0 && versions.is_null() {
            return PcStatus::NullPointer;
        }
        if n == 0 {
            return PcStatus::Unsupported;
        }
        let mut vs = Vec::with_capacity(n);
        for i in 0..n {
            let r = unsafe { versions.add(i).read_unaligned() };
            match version_from_i32(r) {
                Some(v) if !vs.contains(&v) => vs.push(v),
                _ => return PcStatus::Unsupported,
            }
        }
        let c = unsafe { &mut *cfg };
        c.original_version = Some(vs[0]);
        c.versions = vs;
        PcStatus::Ok
    })
}

/// Writes the QUIC version in use on the connection — the Negotiated
/// Version once version negotiation has settled (RFC 9368 §1.2), else the
/// first-flight version — into `*out` as a `PC_QUIC_V1` / `PC_QUIC_V2`
/// value.
///
/// # Safety
/// `q` and `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_version(q: *const PcQuic, out: *mut i32) -> PcStatus {
    guard(|| {
        unsafe { zero_out(out) };
        if q.is_null() || out.is_null() {
            return PcStatus::NullPointer;
        }
        unsafe { *out = (&*q).inner.version().wire() as i32 };
        PcStatus::Ok
    })
}

/// Wall-clock seconds since the Unix epoch, for the retry-token clock
/// ([`QuicConnection::set_now_secs`]). Returns 0 — the engine's "no
/// clock" sentinel, under which no Retry token is minted or accepted and
/// the Retry requirement is not enforced — if the system clock reads
/// before the epoch.
fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A QUIC connection handle, wrapping a [`crate::quic::QuicConnection`].
pub struct PcQuic {
    inner: QuicConnection,
    /// `true` for a server with stateless Retry enabled
    /// ([`pc_quic_cfg_set_require_retry`]): the retry-token clock is
    /// sourced internally from system time and refreshed before each
    /// inbound datagram so token expiry (RFC 9000 §8.1.2) tracks real
    /// elapsed time.
    retry_clock: bool,
    /// Outbound UDP datagram already popped from the engine but not yet
    /// delivered to the caller (e.g. the output buffer was too small, or a
    /// size query with zero capacity). Re-served by the next
    /// [`pc_quic_pop_datagram`] so a `BufferTooSmall` round-trip loses
    /// nothing — popping is destructive on the engine side.
    pending_pop: Option<Vec<u8>>,
    /// Received DATAGRAM payload already dequeued from the engine but not yet
    /// delivered. Re-served by the next [`pc_quic_recv_datagram`].
    pending_recv: Option<Vec<u8>>,
}

impl Drop for PcQuic {
    fn drop(&mut self) {
        // Undelivered application payload must not be handed back to the
        // allocator un-scrubbed.
        if let Some(buf) = self.pending_recv.as_mut() {
            wipe_vec(buf);
        }
    }
}

/// Materialises a QUIC connection from a configuration. Returns NULL if
/// configuration is incomplete (e.g. server cert missing for a server
/// role, SNI missing for a client role).
///
/// # Safety
/// `cfg` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_new(cfg: *const PcQuicCfg) -> *mut PcQuic {
    crate::ffi::common::guard_ptr(|| {
        if cfg.is_null() {
            return core::ptr::null_mut();
        }
        let c = unsafe { &*cfg };
        let tls_cfg = match c.build_tls_config() {
            Some(t) => t,
            None => return core::ptr::null_mut(),
        };
        let mut qcfg = QuicConfig {
            tls: tls_cfg,
            transport_params: c.tp.clone(),
            versions: c.versions.clone(),
            original_version: c.original_version,
            ..QuicConfig::default()
        };
        if c.role == QuicRole::Server && c.require_retry {
            // Mint a fresh random retry secret per connection. The C API
            // takes no key — production callers that want a long-lived
            // key should manage the retry token externally. This default
            // matches the CLI's `-retry` flag behaviour in Phase 9.
            let mut secret = [0u8; 32];
            crate::rng::RngCore::fill_bytes(&mut crate::rng::OsRng, &mut secret);
            qcfg.require_retry = true;
            qcfg.retry_secret = Some(secret.into());
            super::common::wipe_array(&mut secret);
        }
        let conn = match c.role {
            QuicRole::Client => {
                let sni = match c.server_name.as_deref() {
                    Some(s) => s,
                    None => return core::ptr::null_mut(),
                };
                QuicConnection::client(qcfg, sni)
            }
            QuicRole::Server => QuicConnection::server(qcfg),
        };
        let Ok(mut inner) = conn else {
            return core::ptr::null_mut();
        };
        let retry_clock = c.role == QuicRole::Server && c.require_retry;
        if retry_clock {
            // Retry tokens are time-bounded; while its clock is unset the
            // engine mints and accepts none (and does not enforce Retry),
            // so seed it before the first datagram is fed.
            inner.set_now_secs(unix_now_secs());
        }
        Box::into_raw(Box::new(PcQuic {
            inner,
            retry_clock,
            pending_pop: None,
            pending_recv: None,
        }))
    })
}

/// Frees a QUIC connection. NULL is ignored.
///
/// # Safety
/// `q` from [`pc_quic_new`], not freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_free(q: *mut PcQuic) {
    if !q.is_null() {
        drop(unsafe { Box::from_raw(q) });
    }
}

// ---- Wire I/O -------------------------------------------------------------

/// Feeds one received UDP datagram into the engine.
///
/// Malformed or unauthenticated datagrams are silently discarded and return
/// [`PcStatus::Ok`] (RFC 9000 §5.2 / §12.2): anyone can forge them. A
/// non-`Ok` status means the datagram ended the connection, except for
/// [`PcStatus::BadConfig`]: the server requires Retry
/// ([`pc_quic_cfg_set_require_retry`]) but has no peer address to bind the
/// token to. The datagram is then not processed; call
/// [`pc_quic_set_peer_addr`] and feed it again.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_feed_datagram(
    q: *mut PcQuic,
    dg: *const u8,
    len: usize,
) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(b) = (unsafe { slice(dg, len) }) else {
            return PcStatus::NullPointer;
        };
        let handle = unsafe { &mut *q };
        let conn = &mut handle.inner;
        if handle.retry_clock {
            // Without an address the engine can neither mint nor check a
            // token, and would take the Initial as if Retry were off.
            if conn.peer_address().is_none() {
                return PcStatus::BadConfig;
            }
            // Refresh the retry-token clock so token expiry tracks real
            // elapsed time (RFC 9000 §8.1.2).
            conn.set_now_secs(unix_now_secs());
        }
        match conn.feed_datagram(b) {
            Ok(()) => PcStatus::Ok,
            // A feed error is fatal only when it ended the connection.
            // Unauthenticated junk (RFC 9000 §5.2 / §12.2) is dropped by
            // the engine without an error; this guard keeps a forged
            // datagram from ever surfacing as a failure here.
            Err(_) if conn.is_closing() || conn.is_draining() || conn.is_closed() => {
                PcStatus::Internal
            }
            Err(_) => PcStatus::Ok,
        }
    })
}

/// Drains the next outbound UDP datagram. `*out_len = 0` when there is
/// nothing pending. Each call returns at most one datagram.
///
/// A [`PcStatus::BufferTooSmall`] return (including the size-query call with
/// zero capacity) is non-destructive: the datagram is retained and re-served
/// by the next call, with `*out_len` reporting the required length.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_pop_datagram(
    q: *mut PcQuic,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let handle = unsafe { &mut *q };
        // Serve a previously popped-but-undelivered datagram before draining
        // anything new — popping is destructive on the engine side.
        let dg = match handle.pending_pop.take() {
            Some(d) => d,
            None => handle.inner.pop_datagram(),
        };
        let st = unsafe { out_write(&dg, out, out_len) };
        // Keep an undelivered datagram for the next call; an empty one
        // (nothing was popped) must not be stashed, or the next call would
        // report 0 bytes once before serving what the engine has by then.
        if st != PcStatus::Ok && !dg.is_empty() {
            handle.pending_pop = Some(dg);
        }
        st
    });
    unsafe { settle_out_len(out_len, st) }
}

/// `Some(Closed)` once the connection can no longer carry application data
/// in the send direction: it is closing (a local [`pc_quic_close`] queued
/// the CONNECTION_CLOSE), draining (the peer closed), or fully closed (idle
/// timeout, stateless reset, or the closing/draining period expired). The
/// send-side entry points check this first so the caller gets `Closed` by
/// name instead of an unexplained `Internal` (or a silently discarded
/// write) from an engine that will never transmit again.
fn closed_status(conn: &QuicConnection) -> Option<PcStatus> {
    (conn.is_closed() || conn.is_draining() || conn.is_closing()).then_some(PcStatus::Closed)
}

// ---- Handshake state ------------------------------------------------------

/// Returns `Ok` if the handshake is complete, `WantRead` otherwise. The
/// caller drives the handshake by pumping `pop_datagram` /
/// `feed_datagram` until this returns `Ok`.
///
/// # Safety
/// `q` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_handshake(q: *mut PcQuic) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *q }.inner;
        if conn.is_handshake_complete() {
            PcStatus::Ok
        } else {
            PcStatus::WantRead
        }
    })
}

/// Writes `1` to `*out` if the handshake has completed, `0` otherwise.
///
/// # Safety
/// `q`, `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_is_handshake_complete(
    q: *const PcQuic,
    out: *mut i32,
) -> PcStatus {
    guard(|| {
        // Written before anything is checked, so a NULL `q` or a caught
        // panic (`Internal`) still leaves a defined `*out`.
        unsafe { zero_out(out) };
        if q.is_null() || out.is_null() {
            return PcStatus::NullPointer;
        }
        unsafe {
            *out = if (*q).inner.is_handshake_complete() {
                1
            } else {
                0
            }
        };
        PcStatus::Ok
    })
}

// ---- Timers ---------------------------------------------------------------

/// Reports the time at which the engine's next timer fires (PTO, idle,
/// etc.), measured from [`pc_quic_new`] on a monotonic clock — a deadline on
/// the clock [`pc_quic_on_timeout`] takes, not the time left. `*has_timeout =
/// 1` when there's a pending timer and its deadline is written to
/// `*seconds_out` / `*nanos_out`; otherwise both are zero and `*has_timeout =
/// 0`.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_next_timeout(
    q: *const PcQuic,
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
        if q.is_null() || seconds_out.is_null() || nanos_out.is_null() || has_timeout.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = unsafe { &*q };
        match conn.inner.next_timeout() {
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

/// Notifies the engine that `(since_start_secs, since_start_nanos)` has
/// elapsed since this connection was created (monotonic clock).
///
/// # Safety
/// `q` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_on_timeout(
    q: *mut PcQuic,
    since_start_secs: u64,
    since_start_nanos: u32,
) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *q }.inner;
        conn.on_timeout(Duration::new(since_start_secs, since_start_nanos));
        PcStatus::Ok
    })
}

// ---- Streams --------------------------------------------------------------

/// Opens a new client-initiated bidirectional stream. The 62-bit stream
/// id is written to `*id_out` (`0` on any error). Returns
/// [`PcStatus::Closed`] once the connection is closing or closed.
///
/// # Safety
/// `q`, `id_out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_open_bidi(q: *mut PcQuic, id_out: *mut u64) -> PcStatus {
    guard(|| {
        unsafe { zero_out(id_out) };
        if q.is_null() || id_out.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *q }.inner;
        if let Some(st) = closed_status(conn) {
            return st;
        }
        match conn.open_bidi() {
            Ok(id) => {
                unsafe { *id_out = id.value() };
                PcStatus::Ok
            }
            Err(_) => PcStatus::Internal,
        }
    })
}

/// Opens a new client-initiated unidirectional (send-only) stream. As
/// [`pc_quic_open_bidi`]: `*id_out = 0` on error, [`PcStatus::Closed`] once
/// the connection is closing or closed.
///
/// # Safety
/// `q`, `id_out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_open_uni(q: *mut PcQuic, id_out: *mut u64) -> PcStatus {
    guard(|| {
        unsafe { zero_out(id_out) };
        if q.is_null() || id_out.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *q }.inner;
        if let Some(st) = closed_status(conn) {
            return st;
        }
        match conn.open_uni() {
            Ok(id) => {
                unsafe { *id_out = id.value() };
                PcStatus::Ok
            }
            Err(_) => PcStatus::Internal,
        }
    })
}

/// Queues `data` for transmission on `id`. `*written_out` receives the
/// number of bytes accepted (0 when the credit is exhausted, and 0 on every
/// error). Returns [`PcStatus::Closed`] once the connection is closing or
/// closed; nothing is queued then.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_stream_write(
    q: *mut PcQuic,
    id: u64,
    data: *const u8,
    len: usize,
    written_out: *mut usize,
) -> PcStatus {
    guard(|| {
        unsafe { zero_out(written_out) };
        if q.is_null() || written_out.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(b) = (unsafe { slice(data, len) }) else {
            return PcStatus::NullPointer;
        };
        let conn = &mut unsafe { &mut *q }.inner;
        if let Some(st) = closed_status(conn) {
            return st;
        }
        match conn.write(StreamId(id), b) {
            Ok(n) => {
                unsafe { *written_out = n };
                PcStatus::Ok
            }
            Err(_) => PcStatus::Internal,
        }
    })
}

/// Writes to `*out` the number of bytes a [`pc_quic_stream_write`] on `id`
/// would accept right now — the smaller of the remaining connection-level and
/// stream-level flow-control credit. `0` means the stream is blocked; poll
/// again after a `pop_datagram` / `feed_datagram` cycle has surfaced fresh
/// credit from the peer.
///
/// Returns [`PcStatus::Internal`] if `id` is unknown, has no send side, or is
/// already finished or reset, and [`PcStatus::Closed`] once the connection
/// is closing or closed. `*out = 0` on every error.
///
/// # Safety
/// `q`, `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_stream_send_capacity(
    q: *const PcQuic,
    id: u64,
    out: *mut usize,
) -> PcStatus {
    guard(|| {
        unsafe { zero_out(out) };
        if q.is_null() || out.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &unsafe { &*q }.inner;
        if let Some(st) = closed_status(conn) {
            return st;
        }
        match conn.send_capacity(StreamId(id)) {
            Ok(n) => {
                unsafe { *out = n };
                PcStatus::Ok
            }
            Err(_) => PcStatus::Internal,
        }
    })
}

/// Signals FIN on `id`'s send side. Returns [`PcStatus::Closed`] once the
/// connection is closing or closed.
///
/// # Safety
/// `q` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_stream_finish(q: *mut PcQuic, id: u64) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *q }.inner;
        if let Some(st) = closed_status(conn) {
            return st;
        }
        match conn.finish(StreamId(id)) {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Internal,
        }
    })
}

/// Reads available bytes from `id` into `out`. On entry `*out_len` is
/// the buffer capacity; on return it is the number of bytes copied.
/// `*fin_seen = 1` once every byte through FIN has been delivered.
///
/// At most 1 MiB is delivered per call: a larger capacity is clamped to that
/// ceiling (an ordinary short read — call again for the rest), never
/// answered with an allocation of the caller-supplied size.
///
/// On every non-`Ok` return both out-parameters are defined and zero:
/// `*fin_seen = 0` and `*out_len = 0`. A read on an unknown stream id (or
/// one whose receive side is gone) is `Internal`.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_stream_read(
    q: *mut PcQuic,
    id: u64,
    out: *mut u8,
    out_len: *mut usize,
    fin_seen: *mut i32,
) -> PcStatus {
    let st = guard(|| {
        // Defined on every path: `settle_out_len` below resets `*out_len`
        // on error, and `*fin_seen` is rewritten only on success.
        unsafe { zero_out(fin_seen) };
        if q.is_null() || out_len.is_null() || fin_seen.is_null() {
            return PcStatus::NullPointer;
        }
        // Clamp the caller-controlled capacity so a pathological / hostile
        // `*out_len` (e.g. `SIZE_MAX`) cannot drive a multi-GiB scratch
        // allocation. 1 MiB matches the largest legitimate single QUIC
        // stream-read flow-control window realistic callers configure; a
        // larger buffer just gets a short read, which stream readers must
        // handle anyway. (This used to return `BufferTooSmall` with a
        // "required" length *smaller* than the capacity offered, the one
        // exception to the in/out-length contract.)
        const PC_QUIC_STREAM_READ_MAX: usize = 1 << 20; // 1 MiB
        let cap = unsafe { *out_len }.min(PC_QUIC_STREAM_READ_MAX);
        if cap > 0 && out.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *q }.inner;
        // Use a local scratch sized to the caller's capacity. Avoids a
        // direct &mut [u8] over the caller's buffer (which would
        // require validating the alignment + writability up-front);
        // `out_write` would memcpy unnecessarily. Instead we slice into
        // an in-place owned vector and copy the chunk back out
        // ourselves — matching the size-first convention.
        let mut tmp: Vec<u8> = alloc::vec![0u8; cap];
        let (n, fin) = match conn.read(StreamId(id), &mut tmp) {
            Ok(p) => p,
            Err(_) => {
                wipe_vec(&mut tmp);
                return PcStatus::Internal;
            }
        };
        unsafe { *out_len = n };
        unsafe { *fin_seen = if fin { 1 } else { 0 } };
        if n > 0 {
            unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), out, n) };
        }
        // Scrub the decrypted stream plaintext from our scratch before
        // dropping it — matches `pc_quic_recv_datagram` / `pc_tls_recv`.
        wipe_vec(&mut tmp);
        PcStatus::Ok
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Aborts the send side of `id` with the given application error code.
/// Returns [`PcStatus::Closed`] once the connection is closing or closed.
///
/// # Safety
/// `q` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_stream_reset(q: *mut PcQuic, id: u64, app_error: u64) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *q }.inner;
        if let Some(st) = closed_status(conn) {
            return st;
        }
        match conn.reset(StreamId(id), app_error) {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Internal,
        }
    })
}

/// Asks the peer to abort sending on `id` with the given application
/// error code. Returns [`PcStatus::Closed`] once the connection is closing
/// or closed.
///
/// # Safety
/// `q` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_stream_stop_sending(
    q: *mut PcQuic,
    id: u64,
    app_error: u64,
) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *q }.inner;
        if let Some(st) = closed_status(conn) {
            return st;
        }
        match conn.stop_sending(StreamId(id), app_error) {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Internal,
        }
    })
}

// ---- Unreliable datagrams (RFC 9221) --------------------------------------

/// Queues `data` for transmission as a DATAGRAM frame. Returns `Closed`
/// once the connection is closing or closed, `WantHandshake` before the
/// handshake completes, and `BadEncoding` if the peer didn't advertise
/// `max_datagram_frame_size` or the payload would exceed the limit.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_send_datagram(
    q: *mut PcQuic,
    data: *const u8,
    len: usize,
) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(b) = (unsafe { slice(data, len) }) else {
            return PcStatus::NullPointer;
        };
        let conn = &mut unsafe { &mut *q }.inner;
        if let Some(st) = closed_status(conn) {
            return st;
        }
        if !conn.is_handshake_complete() {
            return PcStatus::WantHandshake;
        }
        match conn.send_datagram(b) {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::BadEncoding,
        }
    })
}

/// Drains the next received DATAGRAM payload (arrival order).
/// `*out_len = 0` when the inbound queue is empty.
///
/// A [`PcStatus::BufferTooSmall`] return (including the size-query call with
/// zero capacity) is non-destructive: the payload is retained and re-served
/// by the next call, with `*out_len` reporting the required length.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_recv_datagram(
    q: *mut PcQuic,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let handle = unsafe { &mut *q };
        // Serve a previously dequeued-but-undelivered payload first —
        // dequeueing is destructive on the engine side.
        let mut payload = match handle.pending_recv.take() {
            Some(p) => p,
            None => handle.inner.recv_datagram().unwrap_or_default(),
        };
        let st = unsafe { out_write(&payload, out, out_len) };
        if st == PcStatus::Ok {
            // Delivered: scrub our copy of the payload before dropping it.
            wipe_vec(&mut payload);
        } else {
            handle.pending_recv = Some(payload);
        }
        st
    });
    unsafe { settle_out_len(out_len, st) }
}

// ---- Connection close (RFC 9000 §10.2) -----------------------------------

/// Closes the connection gracefully (RFC 9000 §10.2 immediate close),
/// queueing an application CONNECTION_CLOSE with `error_code` and the
/// optional `reason` phrase (`reason` may be NULL when `reason_len` is 0).
///
/// The frame is not sent by this call: keep pumping [`pc_quic_pop_datagram`]
/// to drain it, then keep driving [`pc_quic_on_timeout`] until
/// [`pc_quic_is_closed`] reports `1` — the connection lingers for three PTOs
/// so it can repeat the close to a peer that did not hear it.
///
/// Idempotent; a second call, or a call after the peer already closed, is a
/// no-op.
///
/// # Safety
/// `q` valid; `reason` valid for `reason_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_close(
    q: *mut PcQuic,
    error_code: u64,
    reason: *const u8,
    reason_len: usize,
) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let r: &[u8] = if reason_len == 0 {
            &[]
        } else {
            match unsafe { slice(reason, reason_len) } {
                Some(b) => b,
                None => return PcStatus::NullPointer,
            }
        };
        let conn = &mut unsafe { &mut *q }.inner;
        match conn.close(error_code, r) {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Internal,
        }
    })
}

/// Writes `1` to `*out` once the connection is fully closed — the closing or
/// draining period has expired, or a stateless reset / idle timeout ended it.
/// `pc_quic_feed_datagram` and `pc_quic_pop_datagram` are no-ops from then on.
///
/// # Safety
/// `q`, `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_is_closed(q: *const PcQuic, out: *mut i32) -> PcStatus {
    guard(|| {
        unsafe { zero_out(out) };
        if q.is_null() || out.is_null() {
            return PcStatus::NullPointer;
        }
        unsafe { *out = i32::from((*q).inner.is_closed()) };
        PcStatus::Ok
    })
}

/// Reports why the connection terminated: the error code to `*code_out` and
/// the reason phrase to `reason` / `*reason_len` (as for
/// [`pc_quic_pop_datagram`], a too-small buffer sets `*reason_len` to the
/// required length and returns [`PcStatus::BufferTooSmall`] without
/// consuming anything).
///
/// `*initiator_out` is 0 local, 1 peer, 2 idle timeout, 3 stateless reset;
/// `*is_app_out` is 1 for an application close (frame 0x1d), 0 for a
/// transport close (0x1c). Returns [`PcStatus::WantRead`] while the
/// connection is still live and has no close to report.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_close_info(
    q: *const PcQuic,
    code_out: *mut u64,
    initiator_out: *mut i32,
    is_app_out: *mut i32,
    reason: *mut u8,
    reason_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        // Defined on every path: a NULL argument, `WantRead` (nothing to
        // report yet) and `BufferTooSmall` leave all three at 0.
        unsafe {
            zero_out(code_out);
            zero_out(initiator_out);
            zero_out(is_app_out);
        }
        if q.is_null()
            || code_out.is_null()
            || initiator_out.is_null()
            || is_app_out.is_null()
            || reason_len.is_null()
        {
            return PcStatus::NullPointer;
        }
        let Some(info) = unsafe { &*q }.inner.close_info() else {
            return PcStatus::WantRead;
        };
        let st = unsafe { out_write(info.reason.as_bytes(), reason, reason_len) };
        if st != PcStatus::Ok {
            return st;
        }
        unsafe {
            *code_out = info.error_code;
            *initiator_out = match info.initiator {
                CloseInitiator::Local => 0,
                CloseInitiator::Peer => 1,
                CloseInitiator::IdleTimeout => 2,
                CloseInitiator::StatelessReset => 3,
            };
            *is_app_out = i32::from(info.kind == CloseKind::Application);
        }
        PcStatus::Ok
    });
    unsafe { settle_out_len(reason_len, st) }
}

// ---- Key update (RFC 9001 §6) --------------------------------------------

/// Initiates a 1-RTT key update. Returns [`PcStatus::Closed`] once the
/// connection is closing or closed, and [`PcStatus::Internal`] when the
/// handshake isn't yet *confirmed* (RFC 9001 §4.1.2: on a client that means
/// HANDSHAKE_DONE has been received, so it can lag `pc_quic_is_handshake_complete`
/// by one round trip) or a previous update is still unconfirmed (RFC 9001
/// §6.1).
///
/// # Safety
/// `q` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_initiate_key_update(q: *mut PcQuic) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let conn = &mut unsafe { &mut *q }.inner;
        if let Some(st) = closed_status(conn) {
            return st;
        }
        match conn.initiate_key_update() {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Internal,
        }
    })
}

// ---- Address binding ------------------------------------------------------

/// Records the peer's UDP address. `ipv6_bytes` is the IPv6 representation
/// (IPv4-mapped is fine: `::ffff:a.b.c.d`); `ipv6_bytes_len` MUST be 16 —
/// any other length is rejected with [`PcStatus::Unsupported`]. `port` is
/// host-byte-order. Mandatory before the first `feed_datagram` on a server
/// that uses `pc_quic_cfg_set_require_retry`. Taking an explicit length
/// rules out an out-of-bounds read from a short buffer (previously the
/// 16-byte width was implicit in the signature).
///
/// # Safety
/// `q` valid; `ipv6_bytes` non-NULL and points to at least `ipv6_bytes_len`
/// readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_set_peer_addr(
    q: *mut PcQuic,
    ipv6_bytes: *const u8,
    ipv6_bytes_len: usize,
    port: u16,
) -> PcStatus {
    guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        let Some(bytes) = (unsafe { slice(ipv6_bytes, ipv6_bytes_len) }) else {
            return PcStatus::NullPointer;
        };
        let octets: [u8; 16] = match bytes.try_into() {
            Ok(a) => a,
            Err(_) => return PcStatus::Unsupported,
        };
        // Recognize IPv4-mapped (::ffff:0:0/96) and surface as a V4 addr.
        let addr =
            if octets[..10].iter().all(|b| *b == 0) && octets[10] == 0xff && octets[11] == 0xff {
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(
                        octets[12], octets[13], octets[14], octets[15],
                    )),
                    port,
                )
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)
            };
        let conn = &mut unsafe { &mut *q }.inner;
        conn.set_peer_addr(addr);
        PcStatus::Ok
    })
}

// ---- Negotiated info ------------------------------------------------------

/// Writes the negotiated ALPN protocol bytes (if any) to `out`. With no
/// ALPN selected, `*out_len = 0` and `Ok` is returned.
///
/// # Safety
/// All pointers valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_negotiated_alpn(
    q: *const PcQuic,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        // Mirrors `pc_tls_alpn_selected`: the negotiated protocol id from
        // the embedded TLS engine, or empty while the handshake hasn't
        // selected one yet.
        let alpn: &[u8] = unsafe { &*q }.inner.alpn_protocol().unwrap_or(&[]);
        unsafe { out_write(alpn, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Writes the peer's leaf certificate DER to `out`, or
/// [`PcStatus::BadEncoding`] when the peer has sent none or has not yet
/// proved that it holds the key.
///
/// The proof can come before the handshake is complete, and the handshake
/// can still fail: only grant anything on the certificate once
/// [`pc_quic_is_handshake_complete`] reports 1.
///
/// # Safety
/// All pointers valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_quic_peer_certificate(
    q: *const PcQuic,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if q.is_null() {
            return PcStatus::NullPointer;
        }
        // Mirrors `pc_tls_peer_certificate`: leaf certificate DER from the
        // chain the peer presented, or BadEncoding when it sent none (yet).
        let chain: &[Vec<u8>] = unsafe { &*q }.inner.peer_certificates();
        let Some(leaf) = chain.first() else {
            return PcStatus::BadEncoding;
        };
        unsafe { out_write(leaf, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

// ---- Helpers --------------------------------------------------------------

/// Distinct PEM-parsing failure modes the FFI callers want to surface as
/// distinct [`PcStatus`] codes (per the FFI-4 audit finding). Without this,
/// every PEM-related failure collapsed into `BadEncoding` and the C caller
/// could not tell "you passed me empty bytes" from "you passed me a real but
/// broken PEM block".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PemSplitError {
    /// The input is well-formed at the framing layer but contains no blocks
    /// of the requested `LABEL`.
    NoBlocks,
    /// A `-----BEGIN LABEL-----` marker was found with no matching
    /// `-----END LABEL-----` trailer, or a block's base64 body failed to decode.
    Malformed,
}

impl PemSplitError {
    /// Maps to the FFI status code surfaced to the C caller. Today both
    /// variants are `BadEncoding`; the enum lives so the call sites can
    /// log the precise reason and a future ABI revision can split them.
    fn to_status(self) -> PcStatus {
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
    while let Some(b_off) = rest.find(&begin) {
        let after_b = b_off;
        if let Some(e_off) = rest[after_b..].find(&end) {
            let abs_end = after_b + e_off + end.len();
            out.push(rest[after_b..abs_end].to_string());
            rest = &rest[abs_end..];
        } else {
            return Err(PemSplitError::Malformed);
        }
    }
    if out.is_empty() {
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
        let der =
            crate::der::pem_decode(&block, "CERTIFICATE").map_err(|_| PemSplitError::Malformed)?;
        chain.push(der);
    }
    if chain.is_empty() {
        return Err(PemSplitError::NoBlocks);
    }
    Ok(chain)
}
