//! Unified [`Connection`] enum over the four TLS/DTLS connection engines.
//!
//! All eight per-(version, role) connection types live behind a single
//! state-machine-pump API: [`Connection::handshake`], [`feed`](Connection::feed),
//! [`pop`](Connection::pop), [`send`](Connection::send), and
//! [`recv`](Connection::recv). The variants are `pub(crate)` so the public API
//! is the methods only.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::time::Duration;

use crate::rng::{CryptoRng, RngCore};

use super::config::Config;
use super::error::{AlertDescription, Error};
use super::groups::NamedGroup;
#[cfg(feature = "dtls")]
use super::opts::DtlsOpts;
use super::opts::{ClientOpts, CommonOpts, ServerOpts};
use super::version::ProtocolVersion;

/// Type-erased RNG the public [`Connection`] hands to its engines: the
/// caller-supplied [`EntropySource`](super::config::EntropySource), wrapped so
/// it satisfies the `R: RngCore` bound the per-(version, role) engines are
/// generic over (the public enum itself cannot be generic).
///
/// There is deliberately no `OsRng` default — a sans-I/O engine takes entropy
/// as an input, so the caller must always supply a source via
/// [`ConfigBuilder::rng`](super::ConfigBuilder::rng). `OsRng` is just one
/// [`EntropySource`] the caller may choose to pass.
struct ConfigRng(alloc::sync::Arc<dyn super::config::EntropySource>);

impl RngCore for ConfigRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill(dest);
    }
}

// The configured source is contractually a CSPRNG — the caller promises the
// `EntropySource` is cryptographically secure — so it is valid wherever the
// engines require `CryptoRng`.
impl CryptoRng for ConfigRng {}

/// The engine RNG for `cfg`. Errors with [`Error::MissingEntropySource`] when
/// the caller did not install one: the engine never falls back to a default.
fn config_rng(cfg: &Config) -> Result<ConfigRng, Error> {
    match &cfg.rng {
        Some(src) => Ok(ConfigRng(src.clone())),
        None => Err(Error::MissingEntropySource),
    }
}

/// Handshake progress, as observed from the uniform API.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum HandshakeStatus {
    /// The handshake is complete; application data may flow.
    Complete,
    /// The engine has nothing to emit; the caller should
    /// [`feed`](Connection::feed) bytes from the peer — **or**, for an
    /// [`SigningKey::External`](super::config::SigningKey::External) identity,
    /// supply a pending external signature. Check
    /// [`signature_request`](Connection::signature_request) before blocking on
    /// a read: when it returns `Some`, the handshake is suspended awaiting a
    /// `CertificateVerify` signature, not peer bytes.
    WantRead,
    /// The engine has wire bytes ready; the caller should drain them with
    /// [`pop`](Connection::pop) and forward them to the peer.
    WantWrite,
}

/// What [`Connection::drive`] needs next — the unified, key-agnostic drive
/// surface. Unlike [`HandshakeStatus`], this folds the signing device into the
/// same loop, so a caller services peer I/O *and* (transparently) a TPM/HSM
/// without ever branching on the kind of key behind [`Config::signer`].
///
/// `#[non_exhaustive]`: future drive reasons can be added without breaking
/// exhaustive matches.
#[non_exhaustive]
pub enum Step {
    /// The engine needs bytes from the peer: read the socket and
    /// [`feed`](Connection::feed) them.
    WantRead,
    /// The engine has wire bytes to send: [`pop`](Connection::pop) and write
    /// them to the peer.
    WantWrite,
    /// The signing device needs servicing. If `Some`, wait on the
    /// [`Readiness`](super::signer::Readiness) (sync: [`wait`][super::signer::Readiness::wait];
    /// async: register its fd with your reactor), then call
    /// [`drive`](Connection::drive) again. `None` means the op has no waitable
    /// descriptor — just call `drive` again. In-process keys never yield this.
    #[cfg_attr(
        not(feature = "std"),
        doc = "",
        doc = "[super::signer::Readiness::wait]: crate#no_std"
    )]
    WantSigner(Option<super::signer::Readiness>),
    /// The handshake is complete; application data may flow.
    Complete,
}

/// A request for an external `CertificateVerify` signature, returned by
/// [`Connection::signature_request`]. The caller signs `message` under the
/// algorithm identified by `scheme` (the signature operation applies the
/// scheme's own hashing/padding) and resumes via
/// [`Connection::provide_signature`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignatureRequest {
    /// IANA `SignatureScheme` code point (RFC 8446 §4.2.3) negotiated for this
    /// handshake — the algorithm the returned signature must use.
    pub scheme: u16,
    /// The exact bytes to sign: the TLS 1.3 `CertificateVerify` signature input
    /// (the 64-octet pad, context string, `0x00`, and transcript hash).
    pub message: Vec<u8>,
}

/// An opaque, resumable TLS or DTLS session captured from a completed
/// client handshake.
///
/// Obtain one with [`Connection::take_session`] after the handshake finishes,
/// persist it, and prime a later connection to the same server by passing it
/// to [`super::ConfigBuilder::resumption_session`]. A (D)TLS 1.3 session
/// resumes via PSK (RFC 8446 §2.2, RFC 9147 §5); a (D)TLS 1.2 session via an
/// RFC 5077 ticket. The contents are protocol- and version-specific (a
/// session only resumes on the protocol that issued it) and deliberately not
/// inspectable.
#[derive(Clone)]
pub struct ResumptionSession(ResumptionSessionKind);

#[derive(Clone)]
enum ResumptionSessionKind {
    Tls13(super::conn::StoredSession),
    Tls12(super::conn::StoredSession12),
    /// A DTLS 1.3 session. Its `StoredSession` shape is the TLS 1.3 one,
    /// but the variant keeps it single-protocol: a DTLS session offered to
    /// a TLS client (or the reverse) is ignored, not misused (RFC 9147
    /// §5.9 — the keys would differ anyway).
    #[cfg(feature = "dtls")]
    Dtls13(super::conn::StoredSession),
    /// A DTLS 1.2 session: the TLS 1.2 `StoredSession12` shape, kept
    /// single-protocol the same way (the server seals DTLS 1.2 tickets
    /// under their own AAD, so a TLS 1.2 ticket would not open anyway).
    #[cfg(feature = "dtls")]
    Dtls12(super::conn::StoredSession12),
}

/// A unified TLS or DTLS connection (client or server, any supported
/// version).
///
/// Construct via [`Connection::client`] or [`Connection::server`], passing a
/// shared [`super::Config`]. The internal engine is picked from
/// `config.max_version`.
pub struct Connection {
    inner: Engine,
    /// Pending outbound DTLS datagrams; [`Connection::pop`] returns one per
    /// call. Empty for TLS engines, which return their entire write buffer
    /// in one call. Always constructed (keeps the connection constructors
    /// uniform); only read on the DTLS paths, hence dead when `dtls` is off.
    #[cfg_attr(not(feature = "dtls"), allow(dead_code))]
    pending_dtls: alloc::collections::VecDeque<Vec<u8>>,
    /// Transparent pluggable signer (from [`Config::signer`]), brokered by
    /// [`Connection::drive`]. `None` when the identity signs in-process.
    signer: Option<alloc::sync::Arc<dyn super::signer::HandshakeSigner>>,
    /// The in-flight external signing operation, while [`Connection::drive`] is
    /// waiting on the signer's device.
    active_sign: Option<Box<dyn super::signer::SignOp>>,
    /// Set by [`Connection::abort_with_alert`]: the connection is dead and
    /// only drains its queued output.
    aborted: bool,
}

#[allow(clippy::large_enum_variant)]
enum Engine {
    /// TLS 1.3 client.
    ClientTls13(Box<super::conn::ClientConnection>),
    /// TLS 1.2 client.
    ClientTls12(Box<super::conn::ClientConnection12>),
    /// TLS 1.3 server.
    ServerTls13(Box<super::conn::ServerConnection<ConfigRng>>),
    /// TLS 1.2 server.
    ServerTls12(Box<super::conn::ServerConnection12<ConfigRng>>),
    /// Deferred TLS server whose concrete version (1.2 or 1.3) is chosen from
    /// the first ClientHello — used when the configured range spans both.
    ServerTlsAuto(Box<ServerConnectionAuto>),
    /// Version-spanning TLS client: starts as a 1.3 client emitting a hybrid
    /// ClientHello and downgrades to a 1.2 client (adopting that ClientHello)
    /// if the server selects TLS 1.2.
    ClientTlsAuto(Box<ClientConnectionAuto>),
    /// DTLS 1.3 client.
    #[cfg(feature = "dtls")]
    ClientDtls13(Box<crate::dtls::DtlsClientConnection13>),
    /// DTLS 1.2 client.
    #[cfg(feature = "dtls")]
    ClientDtls12(Box<crate::dtls::DtlsClientConnection12>),
    /// DTLS 1.3 server.
    #[cfg(feature = "dtls")]
    ServerDtls13(Box<crate::dtls::DtlsServerConnection13<ConfigRng>>),
    /// DTLS 1.2 server.
    #[cfg(feature = "dtls")]
    ServerDtls12(Box<crate::dtls::DtlsServerConnection12<ConfigRng>>),
}

/// Upper bound on bytes *retained* while waiting to decide a deferred
/// connection's version (the server's first ClientHello, the client's first
/// ServerHello). A ClientHello (even with PQ key shares / ECH / large CA lists)
/// fits comfortably under this; a peer that dribbles bytes without ever
/// completing its hello is cut off with `decode_error` rather than buffered
/// unboundedly. The bound is checked after the pending bytes have been offered
/// to the engine, never before: a single large read that decides the version
/// on its own (a ServerHello followed by a big certificate chain, a ClientHello
/// followed by 0-RTT data) retains nothing and is never cut off.
const MAX_HS_PEEK: usize = 64 * 1024;

/// The single concrete server engine a [`ServerConnectionAuto`] resolves to.
#[allow(clippy::large_enum_variant)]
enum ResolvedServer {
    Tls13(Box<super::conn::ServerConnection<ConfigRng>>),
    Tls12(Box<super::conn::ServerConnection12<ConfigRng>>),
}

/// Deferred TLS server front-end for a config whose version range spans TLS 1.2
/// and 1.3. `Connection::server` runs before any ClientHello exists, so the
/// concrete engine cannot be chosen from config alone. This buffers the opening
/// bytes, peeks the first ClientHello's `supported_versions` (RFC 8446 §4.1.1 /
/// Appendix D.1), then builds the ONE matching engine and replays the buffered
/// bytes into it. Exactly one engine is ever constructed.
struct ServerConnectionAuto {
    /// Raw wire bytes received before the version was resolved.
    buffered: Vec<u8>,
    /// Incremental ClientHello reassembly over `buffered`. Keeps a cursor so
    /// each wire byte is parsed once regardless of how the transport segments
    /// them (re-scanning from offset 0 on every `feed` is quadratic in the
    /// record count).
    peeker: super::peek::ClientHelloPeeker,
    /// Owned config the selected engine is built from; taken (dropped) on
    /// resolution. `Config` is immutable, so this clone never diverges.
    config: Option<Config>,
    /// The selected engine, once the version is known.
    resolved: Option<ResolvedServer>,
    /// A fatal alert queued by [`Self::abort`] before any engine existed.
    aborted_out: Vec<u8>,
}

impl ServerConnectionAuto {
    /// Feed wire bytes. Before resolution, buffer and try to decide the
    /// version from the first ClientHello; after resolution, delegate.
    fn feed(&mut self, wire_in: &[u8]) -> Result<(), Error> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => {
                c.read_tls(wire_in);
                c.process_new_packets()
            }
            Some(ResolvedServer::Tls12(c)) => {
                c.read_tls(wire_in);
                c.process_new_packets()
            }
            None => {
                // Resolve first, bound what is retained afterwards: one
                // `feed` carrying a complete ClientHello followed by a large
                // 0-RTT flight is legitimate and resolves on the spot (the
                // peeker copies no more than the ClientHello itself), so the
                // bound must only apply to bytes still held for a later
                // replay.
                self.buffered.extend_from_slice(wire_in);
                let r = self.try_resolve();
                if r.is_ok() && self.resolved.is_none() && self.buffered.len() > MAX_HS_PEEK {
                    return Err(Error::Decode);
                }
                r
            }
        }
    }

    /// Once enough of the first ClientHello is buffered, select the version,
    /// build the one matching engine, and replay the buffered bytes into it.
    fn try_resolve(&mut self) -> Result<(), Error> {
        let offers13 = match self.peeker.feed(&self.buffered)? {
            None => return Ok(()), // need more bytes; nothing to emit yet
            Some(ch) => super::peek::client_hello_offers_tls13(&ch)?,
        };
        let config = self.config.take().ok_or(Error::InappropriateState)?;
        let buffered = core::mem::take(&mut self.buffered);
        if offers13 {
            let mut c = Box::new(build_tls13_server(&config)?);
            c.read_tls(&buffered);
            let r = c.process_new_packets();
            self.resolved = Some(ResolvedServer::Tls13(c));
            r
        } else {
            // Client offered no TLS 1.3: build the 1.2 (or legacy) engine. A key
            // that cannot sign TLS 1.2 suites (ML-DSA) makes the build fail;
            // surface that as `handshake_failure`.
            let mut c = Box::new(build_tls12_server(&config).map_err(|_| Error::HandshakeFailure)?);
            c.read_tls(&buffered);
            let r = c.process_new_packets();
            self.resolved = Some(ResolvedServer::Tls12(c));
            r
        }
    }

    fn write_tls(&mut self) -> Vec<u8> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.write_tls(),
            Some(ResolvedServer::Tls12(c)) => c.write_tls(),
            None => core::mem::take(&mut self.aborted_out),
        }
    }

    /// Queues a fatal alert and closes. Before the ClientHello resolved the
    /// version there is no engine (and no key): the alert goes out as a
    /// plaintext record, and nothing further is ever processed.
    fn abort(&mut self, description: AlertDescription) {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.abort(description),
            Some(ResolvedServer::Tls12(c)) => c.abort(description),
            None => {
                self.config = None;
                self.buffered = Vec::new();
                let _ = super::codec::write_record(
                    &mut self.aborted_out,
                    super::ContentType::Alert,
                    ProtocolVersion::TLSv1_2,
                    &[2, description.as_u8()],
                );
            }
        }
    }

    fn send_application_data(&mut self, app: &[u8]) -> Result<(), Error> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.send_application_data(app),
            Some(ResolvedServer::Tls12(c)) => c.send_application_data(app),
            None => Err(Error::InappropriateState),
        }
    }

    fn take_received_plaintext(&mut self) -> Vec<u8> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.take_received_plaintext(),
            Some(ResolvedServer::Tls12(c)) => c.take_received_plaintext(),
            None => Vec::new(),
        }
    }

    fn take_early_data(&mut self) -> Vec<u8> {
        // Only the resolved TLS 1.3 engine can have accepted 0-RTT.
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.take_early_data(),
            _ => Vec::new(),
        }
    }

    fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let ctx12 = if context.is_empty() {
            None
        } else {
            Some(context)
        };
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.tls_exporter(label, context, out),
            Some(ResolvedServer::Tls12(c)) => c.tls_exporter(label, ctx12, out),
            None => Err(Error::InappropriateState),
        }
    }

    fn close(&mut self) {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.send_close_notify(),
            Some(ResolvedServer::Tls12(c)) => c.send_close_notify(),
            None => {}
        }
    }

    /// `true` while still handshaking — which includes the pre-resolution
    /// buffering window.
    fn is_handshaking(&self) -> bool {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.is_handshaking(),
            Some(ResolvedServer::Tls12(c)) => c.is_handshaking(),
            None => true,
        }
    }

    /// `true` only once a resolved engine actually completed its handshake.
    fn is_handshake_complete(&self) -> bool {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.is_handshake_complete(),
            Some(ResolvedServer::Tls12(c)) => c.is_handshake_complete(),
            None => false,
        }
    }

    fn received_close_notify(&self) -> bool {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.received_close_notify(),
            Some(ResolvedServer::Tls12(c)) => c.received_close_notify(),
            None => false,
        }
    }

    fn negotiated_version(&self) -> Option<ProtocolVersion> {
        match &self.resolved {
            Some(ResolvedServer::Tls13(_)) => Some(ProtocolVersion::TLSv1_3),
            Some(ResolvedServer::Tls12(c)) => c.negotiated_protocol_version(),
            None => None,
        }
    }

    fn negotiated_cipher_suite(&self) -> Option<u16> {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.negotiated_cipher_suite(),
            Some(ResolvedServer::Tls12(c)) => c.negotiated_cipher_suite(),
            None => None,
        }
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.alpn_protocol(),
            Some(ResolvedServer::Tls12(c)) => c.alpn_protocol(),
            None => None,
        }
    }

    fn peer_server_name(&self) -> Option<&str> {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.peer_server_name(),
            Some(ResolvedServer::Tls12(c)) => c.peer_server_name(),
            None => None,
        }
    }

    fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.peer_certificates(),
            Some(ResolvedServer::Tls12(c)) => c.peer_certificates(),
            None => &[],
        }
    }

    fn wants_write(&self) -> bool {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.wants_write(),
            Some(ResolvedServer::Tls12(c)) => c.wants_write(),
            None => !self.aborted_out.is_empty(),
        }
    }

    fn pending_signature(&self) -> Option<(u16, Vec<u8>)> {
        // Only the TLS 1.3 server brokers an external CertificateVerify here.
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.pending_signature(),
            _ => None,
        }
    }

    fn provide_signature(&mut self, signature: Vec<u8>) -> Result<(), Error> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.provide_signature(signature),
            _ => Err(Error::InappropriateState),
        }
    }
}

/// The active engine inside a [`ClientConnectionAuto`].
#[allow(clippy::large_enum_variant)]
enum ClientInner {
    Tls13(Box<super::conn::ClientConnection>),
    Tls12(Box<super::conn::ClientConnection12>),
}

/// Version-spanning TLS client front-end. Starts as a TLS 1.3 client that
/// emitted a hybrid ClientHello (offering 1.2 too). If the server's ServerHello
/// selects TLS 1.2, it builds a TLS 1.2 client that ADOPTS the already-sent
/// ClientHello and replays the buffered server flight into it. At most one
/// downgrade happens; once the version is `decided`, every call delegates
/// straight to the chosen engine.
struct ClientConnectionAuto {
    inner: ClientInner,
    /// Owned config used to build the 1.2 engine on downgrade. `Config` is
    /// immutable, so the clone never diverges.
    config: Config,
    /// The exact ClientHello handshake-message bytes the 1.3 engine emitted —
    /// used to seed the 1.2 engine's transcript on downgrade.
    sent_ch: Vec<u8>,
    /// Server bytes received before the version is decided; replayed into the
    /// 1.2 engine on downgrade so it sees the full flight from offset 0.
    recv_buffer: Vec<u8>,
    /// `true` once the negotiated version is fixed (1.3 kept, or downgraded to
    /// 1.2). Until then only the 1.3 engine is live and bytes are buffered.
    decided: bool,
}

impl ClientConnectionAuto {
    fn feed(&mut self, wire_in: &[u8]) -> Result<(), Error> {
        if self.decided {
            return match &mut self.inner {
                ClientInner::Tls13(c) => {
                    c.read_tls(wire_in);
                    c.process_new_packets()
                }
                ClientInner::Tls12(c) => {
                    c.read_tls(wire_in);
                    c.process_new_packets()
                }
            };
        }
        // Undecided: only the 1.3 engine is live. It sees the bytes first;
        // whatever it has not settled is then retained so it can be replayed
        // into a 1.2 engine if the server downgrades us. Processing before
        // bounding the retained copy matters: a single `feed` carrying a
        // valid TLS 1.3 ServerHello plus a large first flight (a big
        // certificate chain) is legitimate and decides the version by
        // itself, so the peek bound must only ever apply to bytes we would
        // actually keep around.
        let ClientInner::Tls13(c) = &mut self.inner else {
            return Err(Error::InappropriateState);
        };
        c.read_tls(wire_in);
        c.process_new_packets()?;
        if c.downgrade_requested() {
            // Server selected TLS 1.2: build a 1.2 engine adopting our sent
            // ClientHello, then replay the full buffered server flight into it.
            let mut t12 = Box::new(build_tls12_client_adopt(&self.config, &self.sent_ch)?);
            let mut buffered = core::mem::take(&mut self.recv_buffer);
            buffered.extend_from_slice(wire_in);
            t12.read_tls(&buffered);
            let r = t12.process_new_packets();
            self.inner = ClientInner::Tls12(t12);
            self.decided = true;
            return r;
        }
        // The 1.3 engine fixed its suite (ServerHello processed) ⇒ committed
        // to 1.3; stop buffering. A HelloRetryRequest commits the server to
        // 1.3 just the same (RFC 8446 §4.1.4 — the engine refuses a 1.2
        // ServerHello after one), so nothing after it can ever be replayed.
        if c.negotiated_cipher_suite().is_some() || c.hello_retry_request_seen() {
            self.decided = true;
            self.recv_buffer = Vec::new();
            return Ok(());
        }
        // Still undecided (a partial ServerHello): retain the bytes for a
        // possible replay, bounded — a server that dribbles without ever
        // completing a ServerHello is cut off rather than buffered forever.
        if self.recv_buffer.len().saturating_add(wire_in.len()) > MAX_HS_PEEK {
            return Err(Error::Decode);
        }
        self.recv_buffer.extend_from_slice(wire_in);
        Ok(())
    }

    fn write_tls(&mut self) -> Vec<u8> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.write_tls(),
            ClientInner::Tls12(c) => c.write_tls(),
        }
    }

    fn send_application_data(&mut self, app: &[u8]) -> Result<(), Error> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.send_application_data(app),
            ClientInner::Tls12(c) => c.send_application_data(app),
        }
    }

    fn take_received_plaintext(&mut self) -> Vec<u8> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.take_received_plaintext(),
            ClientInner::Tls12(c) => c.take_received_plaintext(),
        }
    }

    fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let ctx12 = if context.is_empty() {
            None
        } else {
            Some(context)
        };
        match &self.inner {
            ClientInner::Tls13(c) => c.tls_exporter(label, context, out),
            ClientInner::Tls12(c) => c.tls_exporter(label, ctx12, out),
        }
    }

    fn write_early_data(&mut self, data: &[u8]) -> Result<(), Error> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.write_early_data(data),
            ClientInner::Tls12(_) => Err(Error::InappropriateState),
        }
    }

    fn take_session(&mut self) -> Option<ResumptionSession> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c
                .take_session()
                .map(|s| ResumptionSession(ResumptionSessionKind::Tls13(s))),
            ClientInner::Tls12(c) => c
                .take_session()
                .map(|s| ResumptionSession(ResumptionSessionKind::Tls12(s))),
        }
    }

    fn close(&mut self) {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.send_close_notify(),
            ClientInner::Tls12(c) => c.send_close_notify(),
        }
    }

    fn abort(&mut self, description: AlertDescription) {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.abort(description),
            ClientInner::Tls12(c) => c.abort(description),
        }
        // Nothing the server sends afterwards may reach a fresh engine.
        self.decided = true;
        self.recv_buffer = Vec::new();
    }

    fn is_handshaking(&self) -> bool {
        match &self.inner {
            ClientInner::Tls13(c) => c.is_handshaking(),
            ClientInner::Tls12(c) => c.is_handshaking(),
        }
    }

    /// `true` only once the live engine actually completed its handshake.
    fn is_handshake_complete(&self) -> bool {
        match &self.inner {
            ClientInner::Tls13(c) => c.is_handshake_complete(),
            ClientInner::Tls12(c) => c.is_handshake_complete(),
        }
    }

    fn received_close_notify(&self) -> bool {
        match &self.inner {
            ClientInner::Tls13(c) => c.received_close_notify(),
            ClientInner::Tls12(c) => c.received_close_notify(),
        }
    }

    fn negotiated_version(&self) -> Option<ProtocolVersion> {
        // Unknown until the ServerHello fixes the version.
        if !self.decided {
            return None;
        }
        match &self.inner {
            ClientInner::Tls13(_) => Some(ProtocolVersion::TLSv1_3),
            ClientInner::Tls12(c) => c.negotiated_protocol_version(),
        }
    }

    fn negotiated_cipher_suite(&self) -> Option<u16> {
        match &self.inner {
            ClientInner::Tls13(c) => c.negotiated_cipher_suite(),
            ClientInner::Tls12(c) => c.negotiated_cipher_suite(),
        }
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.inner {
            ClientInner::Tls13(c) => c.alpn_protocol(),
            ClientInner::Tls12(c) => c.alpn_protocol(),
        }
    }

    fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.inner {
            ClientInner::Tls13(c) => c.peer_certificates(),
            ClientInner::Tls12(c) => c.peer_certificates(),
        }
    }

    fn wants_write(&self) -> bool {
        match &self.inner {
            ClientInner::Tls13(c) => c.wants_write(),
            ClientInner::Tls12(c) => c.wants_write(),
        }
    }

    fn pending_signature(&self) -> Option<(u16, Vec<u8>)> {
        // Client-side external mTLS signing is a TLS 1.3 path here.
        match &self.inner {
            ClientInner::Tls13(c) => c.pending_signature(),
            ClientInner::Tls12(_) => None,
        }
    }

    fn provide_signature(&mut self, signature: Vec<u8>) -> Result<(), Error> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.provide_signature(signature),
            ClientInner::Tls12(_) => Err(Error::InappropriateState),
        }
    }
}

impl Connection {
    /// Build a client connection. Picks the engine from `config.max_version`.
    pub fn client(config: &Config) -> Result<Self, Error> {
        config.check_versions()?;
        // When the range spans TLS 1.2 and 1.3 (e.g. the default
        // `min 1.2 / max 1.3`), the client speaks first and so must offer both
        // versions in one ClientHello and pick the engine from the ServerHello.
        // Start a 1.3 client emitting a hybrid ClientHello; it downgrades to a
        // 1.2 engine if the server selects 1.2. Pinning `min_version = TLSv1_3`
        // keeps a pure-1.3 client.
        if config.max_version == ProtocolVersion::TLSv1_3
            && config.min_version != ProtocolVersion::TLSv1_3
        {
            let t13 = build_tls13_client(config)?;
            // The hybrid ClientHello was emitted at construction; capture it to
            // seed the 1.2 engine on downgrade.
            let sent_ch = t13.sent_client_hello().to_vec();
            let inner = Engine::ClientTlsAuto(Box::new(ClientConnectionAuto {
                inner: ClientInner::Tls13(Box::new(t13)),
                config: config.clone(),
                sent_ch,
                recv_buffer: Vec::new(),
                decided: false,
            }));
            return Ok(Connection {
                inner,
                pending_dtls: alloc::collections::VecDeque::new(),
                signer: config.signer.clone(),
                active_sign: None,
                aborted: false,
            });
        }
        let inner = match config.max_version {
            ProtocolVersion::TLSv1_3 => Engine::ClientTls13(Box::new(build_tls13_client(config)?)),
            ProtocolVersion::TLSv1_2 => Engine::ClientTls12(Box::new(build_tls12_client(config)?)),
            // The TLS 1.2 engine also drives the opt-in legacy path; a caller
            // that tops out at TLS 1.0/1.1 still routes through it.
            #[cfg(feature = "tls-legacy")]
            ProtocolVersion::TLSv1_1 | ProtocolVersion::TLSv1_0 | ProtocolVersion::SSLv3 => {
                Engine::ClientTls12(Box::new(build_tls12_client(config)?))
            }
            #[cfg(feature = "dtls")]
            ProtocolVersion::DTLSv1_3 => {
                Engine::ClientDtls13(Box::new(build_dtls13_client(config)?))
            }
            #[cfg(feature = "dtls")]
            ProtocolVersion::DTLSv1_2 => {
                Engine::ClientDtls12(Box::new(build_dtls12_client(config)?))
            }
            _ => return Err(Error::UnsupportedVersion),
        };
        Ok(Connection {
            inner,
            pending_dtls: alloc::collections::VecDeque::new(),
            signer: config.signer.clone(),
            active_sign: None,
            aborted: false,
        })
    }

    /// Build a server connection. Picks the engine from `config.max_version`.
    /// Requires `config.identity.is_some()` — except for a server pinned to
    /// TLS 1.3 that serves [external PSKs](Config::external_psks) only (RFC
    /// 8446 §2.2: a PSK handshake sends no certificate).
    pub fn server(config: &Config) -> Result<Self, Error> {
        config.check_versions()?;
        if config.identity.is_none() {
            let psk_only = !config.external_psks.is_empty()
                && config.min_version == ProtocolVersion::TLSv1_3
                && config.max_version == ProtocolVersion::TLSv1_3;
            if !psk_only {
                return Err(Error::InappropriateState);
            }
        }
        // When the configured range spans TLS 1.2 and 1.3 (e.g. the default
        // `min 1.2 / max 1.3`), the engine cannot be chosen from config alone —
        // a 1.2-only client offers no `supported_versions`, so the version is
        // decided from the first ClientHello. Defer construction: keep an owned
        // (immutable) `Config` clone and let `ServerConnectionAuto` build the
        // ONE matching engine after peeking the ClientHello. Pinning
        // `min_version = TLSv1_3` opts back into 1.3-only.
        // A cipher-suite restriction that leaves only one of TLS 1.2 / 1.3
        // pins the server to that version (OpenSSL disables TLS 1.3 when no
        // 1.3 suite is configured); one that leaves neither fails closed.
        let spans = config.max_version == ProtocolVersion::TLSv1_3
            && config.min_version != ProtocolVersion::TLSv1_3;
        if spans {
            let suites = config.cipher_suites.as_deref();
            match (
                restriction_allows_tls13(suites),
                restriction_allows_tls12(suites),
            ) {
                (true, true) => {}
                (true, false) => {
                    let inner = Engine::ServerTls13(Box::new(build_tls13_server(config)?));
                    return Ok(Connection {
                        inner,
                        pending_dtls: alloc::collections::VecDeque::new(),
                        signer: config.signer.clone(),
                        active_sign: None,
                        aborted: false,
                    });
                }
                (false, true) => {
                    let inner = Engine::ServerTls12(Box::new(build_tls12_server(config)?));
                    return Ok(Connection {
                        inner,
                        pending_dtls: alloc::collections::VecDeque::new(),
                        signer: config.signer.clone(),
                        active_sign: None,
                        aborted: false,
                    });
                }
                (false, false) => return Err(Error::NoUsableCipherSuites),
            }
        }
        if spans {
            let inner = Engine::ServerTlsAuto(Box::new(ServerConnectionAuto {
                buffered: Vec::new(),
                peeker: super::peek::ClientHelloPeeker::default(),
                config: Some(config.clone()),
                resolved: None,
                aborted_out: Vec::new(),
            }));
            return Ok(Connection {
                inner,
                pending_dtls: alloc::collections::VecDeque::new(),
                signer: config.signer.clone(),
                active_sign: None,
                aborted: false,
            });
        }
        let inner = match config.max_version {
            ProtocolVersion::TLSv1_3 => Engine::ServerTls13(Box::new(build_tls13_server(config)?)),
            ProtocolVersion::TLSv1_2 => Engine::ServerTls12(Box::new(build_tls12_server(config)?)),
            #[cfg(feature = "tls-legacy")]
            ProtocolVersion::TLSv1_1 | ProtocolVersion::TLSv1_0 | ProtocolVersion::SSLv3 => {
                Engine::ServerTls12(Box::new(build_tls12_server(config)?))
            }
            #[cfg(feature = "dtls")]
            ProtocolVersion::DTLSv1_3 => {
                Engine::ServerDtls13(Box::new(build_dtls13_server(config)?))
            }
            #[cfg(feature = "dtls")]
            ProtocolVersion::DTLSv1_2 => {
                Engine::ServerDtls12(Box::new(build_dtls12_server(config)?))
            }
            _ => return Err(Error::UnsupportedVersion),
        };
        Ok(Connection {
            inner,
            pending_dtls: alloc::collections::VecDeque::new(),
            signer: config.signer.clone(),
            active_sign: None,
            aborted: false,
        })
    }

    /// Drive the handshake forward. Returns the next [`HandshakeStatus`].
    pub fn handshake(&mut self) -> Result<HandshakeStatus, Error> {
        if self.aborted {
            return Err(Error::InappropriateState);
        }
        if self.is_handshake_complete() {
            return Ok(HandshakeStatus::Complete);
        }
        // The engine closed without completing (a failed handshake, or a peer
        // alert such as an injected `close_notify`). Never report progress —
        // a caller that ignored the original error must not be able to loop
        // back in here and be told the handshake is fine.
        if self.handshake_failed() {
            return Err(Error::InappropriateState);
        }
        // Refill DTLS pending queue.
        #[cfg(feature = "dtls")]
        self.refill_dtls_pending();
        if self.wants_write() {
            Ok(HandshakeStatus::WantWrite)
        } else {
            Ok(HandshakeStatus::WantRead)
        }
    }

    /// Drive the handshake forward, transparently brokering the identity
    /// signature through the [`HandshakeSigner`](super::HandshakeSigner) installed via
    /// [`ConfigBuilder::private_key`](super::ConfigBuilder::private_key).
    ///
    /// This is the key-agnostic alternative to [`handshake`](Self::handshake):
    /// the same loop drives an in-process key, a local TPM, or a network HSM,
    /// because the signing device is folded into the returned [`Step`]. The
    /// caller services peer I/O on `WantRead`/`WantWrite` exactly as with
    /// `handshake`, and on `WantSigner` waits on the (opaque) device readiness
    /// before calling `drive` again — it never touches the message, the
    /// signature, or the device transport.
    ///
    /// ```no_run
    /// # #[cfg(feature = "std")] {
    /// # use purecrypto::tls::{Connection, Step};
    /// # fn run(conn: &mut Connection, sock: &mut std::net::TcpStream) -> std::io::Result<()> {
    /// use std::io::{Read, Write};
    /// let mut buf = [0u8; 16 * 1024];
    /// loop {
    ///     match conn.drive().map_err(std::io::Error::other)? {
    ///         Step::WantWrite => sock.write_all(&conn.pop().map_err(std::io::Error::other)?)?,
    ///         Step::WantRead => {
    ///             let n = sock.read(&mut buf)?;
    ///             conn.feed(&buf[..n]).map_err(std::io::Error::other)?;
    ///         }
    ///         // Sync: block on the device fd. Async: register
    ///         // `r.as_raw_fd()` with your reactor and `.await` instead.
    ///         Step::WantSigner(Some(r)) => r.wait()?,
    ///         Step::WantSigner(None) => {} // no fd: just loop and re-drive
    ///         Step::Complete => break,
    ///         _ => {} // `Step` is #[non_exhaustive]
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// # }
    /// ```
    pub fn drive(&mut self) -> Result<Step, Error> {
        // An aborted connection only flushes its fatal alert.
        if self.aborted {
            return if self.wants_write() {
                Ok(Step::WantWrite)
            } else {
                Err(Error::InappropriateState)
            };
        }
        // If the engine has parked awaiting the identity signature, broker it
        // through the installed HandshakeSigner rather than asking the caller.
        if self.active_sign.is_none()
            && let Some(req) = self.signature_request()
        {
            let op = {
                let signer = self.signer.as_ref().ok_or(Error::InappropriateState)?;
                signer.start_sign(req.scheme, &req.message)?
            };
            self.active_sign = Some(op);
        }
        if self.active_sign.is_some() {
            let progress = {
                let op = self.active_sign.as_mut().expect("checked is_some");
                op.resume()?
            };
            match progress {
                super::signer::SignProgress::Pending => {
                    let readiness = self
                        .active_sign
                        .as_ref()
                        .expect("still in flight")
                        .readiness();
                    return Ok(Step::WantSigner(readiness));
                }
                super::signer::SignProgress::Done(sig) => {
                    self.active_sign = None;
                    self.provide_signature(sig)?;
                    // Fall through: provide_signature drove the engine, so the
                    // CertificateVerify + Finished records are now pending.
                }
            }
        }
        // Drain any buffered output before reporting completion. The engine
        // marks the handshake complete as soon as it *builds* its last flight
        // (e.g. the TLS 1.3 client's Finished), so `handshake()` — which checks
        // completion first — would otherwise return `Complete` with that flight
        // still in the buffer and the driver would stop without sending it,
        // leaving the peer waiting forever. Prioritising the write here makes
        // `drive` fully flush the final flight first.
        if self.wants_write() {
            #[cfg(feature = "dtls")]
            self.refill_dtls_pending();
            return Ok(Step::WantWrite);
        }
        match self.handshake()? {
            HandshakeStatus::Complete => Ok(Step::Complete),
            HandshakeStatus::WantWrite => Ok(Step::WantWrite),
            HandshakeStatus::WantRead => Ok(Step::WantRead),
        }
    }

    /// If the handshake is suspended awaiting an external `CertificateVerify`
    /// signature (an [`SigningKey::External`](super::config::SigningKey::External)
    /// identity), returns the [`SignatureRequest`] describing what to sign;
    /// otherwise `None`.
    ///
    /// Drive loop: after [`feed`](Self::feed) and draining [`pop`](Self::pop),
    /// check this **before** blocking on a peer read. When it is `Some`, sign
    /// `request.message` under `request.scheme` (on a TPM/HSM, synchronously or
    /// `.await`ed) and call [`provide_signature`](Self::provide_signature); the
    /// engine then emits the rest of its flight.
    pub fn signature_request(&self) -> Option<SignatureRequest> {
        let pending = match &self.inner {
            Engine::ServerTls13(c) => c.pending_signature(),
            Engine::ClientTls13(c) => c.pending_signature(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.pending_signature(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.pending_signature(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.pending_signature(),
            Engine::ServerTlsAuto(c) => c.pending_signature(),
            Engine::ClientTlsAuto(c) => c.pending_signature(),
            _ => None,
        };
        pending.map(|(scheme, message)| SignatureRequest { scheme, message })
    }

    /// Resumes a handshake suspended by [`signature_request`](Self::signature_request),
    /// supplying the externally-produced `CertificateVerify` signature.
    ///
    /// # Errors
    /// Returns [`Error::InappropriateState`] if the handshake is not currently
    /// awaiting an external signature.
    pub fn provide_signature(&mut self, signature: Vec<u8>) -> Result<(), Error> {
        match &mut self.inner {
            Engine::ServerTls13(c) => c.provide_signature(signature),
            Engine::ClientTls13(c) => c.provide_signature(signature),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.provide_signature(signature),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.provide_signature(signature),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.provide_signature(signature),
            Engine::ServerTlsAuto(c) => c.provide_signature(signature),
            Engine::ClientTlsAuto(c) => c.provide_signature(signature),
            _ => Err(Error::InappropriateState),
        }
    }

    /// Whether the transport must preserve datagram boundaries (DTLS).
    /// Available even before the handshake selects a protocol version.
    pub fn is_datagram(&self) -> bool {
        #[cfg(feature = "dtls")]
        {
            matches!(
                self.inner,
                Engine::ClientDtls12(_)
                    | Engine::ClientDtls13(_)
                    | Engine::ServerDtls12(_)
                    | Engine::ServerDtls13(_)
            )
        }
        #[cfg(not(feature = "dtls"))]
        {
            false
        }
    }

    /// Wire bytes from the peer into the engine. Returns the number of
    /// bytes consumed.
    pub fn feed(&mut self, wire_in: &[u8]) -> Result<usize, Error> {
        if self.aborted {
            return Err(Error::InappropriateState);
        }
        match &mut self.inner {
            Engine::ClientTls13(c) => {
                c.read_tls(wire_in);
                c.process_new_packets()?;
            }
            Engine::ClientTls12(c) => {
                c.read_tls(wire_in);
                c.process_new_packets()?;
            }
            Engine::ServerTls13(c) => {
                c.read_tls(wire_in);
                c.process_new_packets()?;
            }
            Engine::ServerTls12(c) => {
                c.read_tls(wire_in);
                c.process_new_packets()?;
            }
            Engine::ServerTlsAuto(c) => c.feed(wire_in)?,
            Engine::ClientTlsAuto(c) => c.feed(wire_in)?,
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.feed_datagram(wire_in)?,
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.feed_datagram(wire_in)?,
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.feed_datagram(wire_in)?,
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.feed_datagram(wire_in)?,
        }
        // Eagerly pull DTLS datagrams into the buffer.
        #[cfg(feature = "dtls")]
        self.refill_dtls_pending();
        Ok(wire_in.len())
    }

    /// Wire bytes the engine wants to send to the peer. For TLS, this is a
    /// contiguous stream slice; for DTLS, this is one datagram per call.
    pub fn pop(&mut self) -> Result<Vec<u8>, Error> {
        let bytes: Vec<u8> = match &mut self.inner {
            Engine::ClientTls13(c) => c.write_tls(),
            Engine::ClientTls12(c) => c.write_tls(),
            Engine::ServerTls13(c) => c.write_tls(),
            Engine::ServerTls12(c) => c.write_tls(),
            Engine::ServerTlsAuto(c) => c.write_tls(),
            Engine::ClientTlsAuto(c) => c.write_tls(),
            #[cfg(feature = "dtls")]
            _ => {
                // Refill if buffer empty, then pop the next datagram.
                if self.pending_dtls.is_empty() {
                    self.refill_dtls_pending();
                }
                self.pending_dtls.pop_front().unwrap_or_default()
            }
        };
        Ok(bytes)
    }

    /// App bytes into the engine (post-handshake).
    pub fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        if self.aborted {
            return Err(Error::InappropriateState);
        }
        match &mut self.inner {
            Engine::ClientTls13(c) => c.send_application_data(app),
            Engine::ClientTls12(c) => c.send_application_data(app),
            Engine::ServerTls13(c) => c.send_application_data(app),
            Engine::ServerTls12(c) => c.send_application_data(app),
            Engine::ServerTlsAuto(c) => c.send_application_data(app),
            Engine::ClientTlsAuto(c) => c.send_application_data(app),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.send(app),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.send(app),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.send(app),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.send(app),
        }
    }

    /// App bytes out (post-handshake).
    pub fn recv(&mut self) -> Result<Vec<u8>, Error> {
        Ok(match &mut self.inner {
            Engine::ClientTls13(c) => c.take_received_plaintext(),
            Engine::ClientTls12(c) => c.take_received_plaintext(),
            Engine::ServerTls13(c) => c.take_received_plaintext(),
            Engine::ServerTls12(c) => c.take_received_plaintext(),
            Engine::ServerTlsAuto(c) => c.take_received_plaintext(),
            Engine::ClientTlsAuto(c) => c.take_received_plaintext(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.take_received(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.take_received(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.take_received(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.take_received(),
        })
    }

    /// Live plaintext and wire queues of the selected stream engine. A
    /// deferred server has neither before it resolves the ClientHello.
    /// DTLS has datagram boundaries and must use its own drain operations.
    pub(crate) fn stream_buffers(&mut self) -> Option<(&mut Vec<u8>, &mut Vec<u8>)> {
        Some(match &mut self.inner {
            Engine::ClientTls13(c) => c.stream_buffers(),
            Engine::ClientTls12(c) => c.stream_buffers(),
            Engine::ServerTls13(c) => c.stream_buffers(),
            Engine::ServerTls12(c) => c.stream_buffers(),
            Engine::ClientTlsAuto(c) => match &mut c.inner {
                ClientInner::Tls13(c) => c.stream_buffers(),
                ClientInner::Tls12(c) => c.stream_buffers(),
            },
            Engine::ServerTlsAuto(c) => match c.resolved.as_mut()? {
                ResolvedServer::Tls13(c) => c.stream_buffers(),
                ResolvedServer::Tls12(c) => c.stream_buffers(),
            },
            #[cfg(feature = "dtls")]
            _ => return None,
        })
    }

    /// [`recv`](Self::recv) appending to `out` and returning the number of
    /// bytes appended. The engine keeps its receive buffer capacity.
    pub fn recv_into(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        let before = out.len();
        if let Some((input, _)) = self.stream_buffers() {
            out.extend_from_slice(input);
            super::conn::wipe(input);
            input.clear();
        } else {
            #[cfg(feature = "dtls")]
            match &mut self.inner {
                Engine::ClientDtls12(c) => c.take_received_into(out),
                Engine::ClientDtls13(c) => c.take_received_into(out),
                Engine::ServerDtls12(c) => c.take_received_into(out),
                Engine::ServerDtls13(c) => c.take_received_into(out),
                _ => {}
            }
        }
        Ok(out.len() - before)
    }

    /// [`pop`](Self::pop) appending to `out` instead of returning a new
    /// buffer — one datagram per call on DTLS — and returning the number of
    /// bytes appended (0 when nothing is pending). TLS retains the engine's
    /// output allocation for the next record.
    pub fn pop_into(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        let before = out.len();
        if let Some((_, wire)) = self.stream_buffers() {
            out.append(wire);
        } else {
            // Also handles alerts queued before version selection.
            out.extend_from_slice(&self.pop()?);
        }
        Ok(out.len() - before)
    }

    /// Accepted 0-RTT early-data plaintext out (server side).
    ///
    /// Early data is **replayable by an active attacker** (RFC 8446 §8), so
    /// it is quarantined away from [`recv`](Connection::recv) — `recv` only
    /// ever returns data protected by the completed handshake. Drain the
    /// replayable bytes explicitly here and only act on them when doing so
    /// is idempotent. Returns an empty vector on client engines, on engines
    /// without 0-RTT support, when the server did not accept early data, or
    /// once the buffer has been drained.
    pub fn take_early_data(&mut self) -> Result<Vec<u8>, Error> {
        Ok(match &mut self.inner {
            Engine::ServerTls13(c) => c.take_early_data(),
            Engine::ServerTlsAuto(c) => c.take_early_data(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.take_early_data(),
            // No other engine accepts 0-RTT early data today.
            _ => Vec::new(),
        })
    }

    /// Exports keying material bound to this connection (RFC 8446 §7.5 for
    /// TLS 1.3, RFC 5705 for TLS 1.2 / DTLS). `label` and `context` namespace
    /// the output; `out` is filled with `out.len()` bytes derived from the
    /// connection's master/exporter secret. Available once the handshake has
    /// completed on every TLS and DTLS engine; an error is returned if called
    /// too early.
    pub fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        // RFC 5705 (TLS 1.2 / DTLS 1.2) distinguishes "no context" from an
        // empty context; RFC 8446 (TLS 1.3) always carries a context value.
        // Unify on `&[u8]` where empty means "no context", matching the 1.3
        // empty-context behaviour across versions.
        let ctx12 = if context.is_empty() {
            None
        } else {
            Some(context)
        };
        match &self.inner {
            Engine::ClientTls13(c) => c.tls_exporter(label, context, out),
            Engine::ClientTls12(c) => c.tls_exporter(label, ctx12, out),
            Engine::ServerTls13(c) => c.tls_exporter(label, context, out),
            Engine::ServerTls12(c) => c.tls_exporter(label, ctx12, out),
            Engine::ServerTlsAuto(c) => c.tls_exporter(label, context, out),
            Engine::ClientTlsAuto(c) => c.tls_exporter(label, context, out),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.tls_exporter(label, ctx12, out),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.tls_exporter(label, context, out),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.tls_exporter(label, ctx12, out),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.tls_exporter(label, context, out),
        }
    }

    /// Client 0-RTT: queue application `data` to be sent under the
    /// early-traffic key before `ServerHello` arrives. Valid only on a TLS 1.3
    /// client whose [`super::ConfigBuilder::resumption_session`] enabled 0-RTT
    /// (the stored session carried a non-zero `max_early_data_size`); any other
    /// engine returns [`Error::InappropriateState`]. See the 0-RTT replay
    /// caveat in the crate docs — early data is replayable.
    pub fn write_early_data(&mut self, data: &[u8]) -> Result<(), Error> {
        match &mut self.inner {
            Engine::ClientTls13(c) => c.write_early_data(data),
            Engine::ClientTlsAuto(c) => c.write_early_data(data),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.write_early_data(data),
            _ => Err(Error::InappropriateState),
        }
    }

    /// Client only: move out a [`ResumptionSession`] derived from a
    /// `NewSessionTicket` the server sent, for resumption on a later
    /// connection (feed it back via
    /// [`super::ConfigBuilder::resumption_session`]). Returns `None` on a
    /// server engine, or when the server issued no resumable ticket.
    pub fn take_session(&mut self) -> Option<ResumptionSession> {
        match &mut self.inner {
            Engine::ClientTls13(c) => c
                .take_session()
                .map(|s| ResumptionSession(ResumptionSessionKind::Tls13(s))),
            Engine::ClientTls12(c) => c
                .take_session()
                .map(|s| ResumptionSession(ResumptionSessionKind::Tls12(s))),
            Engine::ClientTlsAuto(c) => c.take_session(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c
                .take_session()
                .map(|s| ResumptionSession(ResumptionSessionKind::Dtls13(s))),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c
                .take_session()
                .map(|s| ResumptionSession(ResumptionSessionKind::Dtls12(s))),
            _ => None,
        }
    }

    /// Snapshot an established TLS server connection so another process can
    /// carry it on — live handover during a binary upgrade. Pass
    /// [`ExportedState::as_bytes`](super::ExportedState::as_bytes) (plus the
    /// socket itself) to the new process, which rebuilds the connection with
    /// [`import_established`](Self::import_established). See
    /// [`ExportedState`](super::ExportedState) for what is carried, and treat
    /// the blob as the connection's keys.
    ///
    /// Succeeds only on a TLS 1.2 or 1.3 **server** whose handshake has
    /// completed and which is *quiescent*:
    ///
    /// * every byte fed has been processed as whole records (no partial
    ///   record or handshake message buffered);
    /// * everything queued has been taken with [`pop`](Self::pop), and all
    ///   received plaintext with [`recv`](Self::recv);
    /// * no `KeyUpdate` reply, NewSessionTicket, renegotiation, or external
    ///   signature is pending;
    /// * `close_notify` has been neither sent nor received.
    ///
    /// Otherwise [`Error::InappropriateState`]; flush, drain and retry. A
    /// client, DTLS, QUIC, or aborted connection, likewise. The TLS 1.0 /
    /// 1.1 CBC suites of the `tls-legacy` feature fail with
    /// [`Error::UnsupportedVersion`].
    ///
    /// Exporting does not alter this connection. Once the importer has taken
    /// over, stop using it — and never let both sides write: two writers
    /// would reuse a sequence number, and with it an AEAD nonce.
    pub fn export_established(&self) -> Result<super::ExportedState, Error> {
        if self.aborted || self.active_sign.is_some() || !self.pending_dtls.is_empty() {
            return Err(Error::InappropriateState);
        }
        let st = match &self.inner {
            Engine::ServerTls13(c) => c.export_established()?,
            Engine::ServerTls12(c) => c.export_established()?,
            Engine::ServerTlsAuto(a) => match &a.resolved {
                Some(ResolvedServer::Tls13(c)) => c.export_established()?,
                Some(ResolvedServer::Tls12(c)) => c.export_established()?,
                None => return Err(Error::InappropriateState),
            },
            _ => return Err(Error::InappropriateState),
        };
        Ok(st.encode())
    }

    /// Rebuild an established TLS server connection from a state produced by
    /// [`export_established`](Self::export_established), possibly by another
    /// process running another (older) purecrypto version. The connection
    /// resumes exactly where the exporter stopped: [`feed`](Self::feed) the
    /// peer's next records, [`send`](Self::send) / [`recv`](Self::recv) /
    /// [`close`](Self::close) as usual; `KeyUpdate`s (TLS 1.3) and — per
    /// `config`'s policy — renegotiation (TLS 1.2) keep working.
    ///
    /// `config` must be a server configuration equivalent to the exporter's:
    /// it supplies the entropy source, the key log, the renegotiation policy
    /// and the identity a TLS 1.2 renegotiation would present. Its version
    /// range and cipher-suite list are not re-checked against the imported
    /// session, which was negotiated already.
    ///
    /// Errors: [`Error::UnsupportedExportFormat`] when the blob's format
    /// version is unknown to this build (e.g. a newer exporter);
    /// [`Error::Decode`] when the blob is truncated, corrupted, or
    /// inconsistent. Either way nothing was imported — close the
    /// connection.
    pub fn import_established(state: &[u8], config: &Config) -> Result<Self, Error> {
        let st = super::handover::Established::decode(state)?;
        let inner = match st.version {
            ProtocolVersion::TLSv1_3 => {
                let sc = tls13_server_config(config, Tls13Transport::Tls)?;
                Engine::ServerTls13(Box::new(super::conn::ServerConnection::import_established(
                    sc,
                    config_rng(config)?,
                    &st,
                )?))
            }
            ProtocolVersion::TLSv1_2 => {
                let sc = tls12_server_config(config)?;
                Engine::ServerTls12(Box::new(
                    super::conn::ServerConnection12::import_established(
                        sc,
                        config_rng(config)?,
                        &st,
                    )?,
                ))
            }
            _ => return Err(Error::Decode),
        };
        Ok(Connection {
            inner,
            pending_dtls: alloc::collections::VecDeque::new(),
            signer: config.signer.clone(),
            active_sign: None,
            aborted: false,
        })
    }

    /// Close the connection, emitting a close_notify alert (RFC 8446 §6.1 /
    /// RFC 5246 §7.2.1; a protected record on DTLS). The alert is queued
    /// for [`pop`](Self::pop); nothing more can be sent afterwards, but the
    /// peer's records — its answering close_notify above all — are still
    /// read.
    ///
    /// DTLS, while [`handshake_flight_pending`](Self::handshake_flight_pending):
    /// the peer may not have completed the handshake yet, and a
    /// close_notify reaching it there makes that handshake fail. A DTLS
    /// 1.3 client therefore *holds* the alert while its Finished is
    /// unacknowledged, keeps retransmitting the Finished (RFC 9147 §5.8.1)
    /// and queues the alert by itself once the server's ACK arrives (or
    /// the retransmission budget is spent) — keep driving the connection
    /// until `handshake_flight_pending` is `false`, then send what `pop`
    /// returns. The servers, which have no such event to wait for, queue
    /// one more copy of their final flight (DTLS 1.2: ChangeCipherSpec +
    /// Finished, RFC 6347 §4.2.4; DTLS 1.3: the ACK of the client's
    /// Finished, RFC 9147 §7.1) ahead of the alert.
    pub fn close(&mut self) -> Result<(), Error> {
        match &mut self.inner {
            Engine::ClientTls13(c) => c.send_close_notify(),
            Engine::ClientTls12(c) => c.send_close_notify(),
            Engine::ServerTls13(c) => c.send_close_notify(),
            Engine::ServerTls12(c) => c.send_close_notify(),
            Engine::ServerTlsAuto(c) => c.close(),
            Engine::ClientTlsAuto(c) => c.close(),
            // The DTLS engines queue the alert as one protected record (an
            // error before the handshake completes: there are no keys to
            // protect it with, and a plaintext alert is spoofable).
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.send_close_notify()?,
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.send_close_notify()?,
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.send_close_notify()?,
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.send_close_notify()?,
        }
        Ok(())
    }

    /// Aborts the connection with a fatal alert of `description` — e.g.
    /// [`AlertDescription::UNKNOWN_CA`], [`BadCertificate`] or
    /// [`CertificateExpired`] after the caller's own check of
    /// [`peer_certificates`](Self::peer_certificates) failed, the way an
    /// OpenSSL verify callback makes the peer see `tlsv1 alert unknown ca`
    /// instead of an unexpected EOF.
    ///
    /// Works in either role, during the handshake or after it. The alert is
    /// queued in the outgoing buffer — protected under the current write key
    /// once one is installed, in a plaintext record before that — so the
    /// caller must still [`pop`](Self::pop) and send it before closing the
    /// transport ([`drive`](Self::drive) reports
    /// [`Step::WantWrite`] until it is drained). Afterwards the connection
    /// is dead: [`feed`](Self::feed), [`send`](Self::send),
    /// [`handshake`](Self::handshake) and [`drive`](Self::drive) fail with
    /// [`Error::InappropriateState`]. A second call queues nothing.
    ///
    /// For a graceful shutdown use [`close`](Self::close) (`close_notify`)
    /// instead. To have the alert chosen during the handshake, before the
    /// handshake completes, install a
    /// [`CertificateVerifier`](super::CertificateVerifier).
    ///
    /// # Errors
    /// [`Error::InappropriateState`] on a DTLS connection, whose engines do
    /// not send caller-chosen alerts.
    ///
    /// [`BadCertificate`]: AlertDescription::BadCertificate
    /// [`CertificateExpired`]: AlertDescription::CertificateExpired
    pub fn abort_with_alert(&mut self, description: AlertDescription) -> Result<(), Error> {
        if self.aborted {
            return Ok(());
        }
        match &mut self.inner {
            Engine::ClientTls13(c) => c.abort(description),
            Engine::ClientTls12(c) => c.abort(description),
            Engine::ServerTls13(c) => c.abort(description),
            Engine::ServerTls12(c) => c.abort(description),
            Engine::ServerTlsAuto(c) => c.abort(description),
            Engine::ClientTlsAuto(c) => c.abort(description),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(_)
            | Engine::ClientDtls13(_)
            | Engine::ServerDtls12(_)
            | Engine::ServerDtls13(_) => return Err(Error::InappropriateState),
        }
        self.aborted = true;
        self.active_sign = None;
        Ok(())
    }

    /// True once the handshake has completed.
    pub fn is_handshake_complete(&self) -> bool {
        match &self.inner {
            // NOT `!is_handshaking()`: the engines also park in their closed
            // state when the handshake *fails* (a protocol error, or a peer
            // alert — including an injected pre-handshake `close_notify`).
            // Completion must be reported only for a handshake that really
            // finished, so an attacker cannot make an unauthenticated
            // connection look established.
            Engine::ClientTls13(c) => c.is_handshake_complete(),
            Engine::ClientTls12(c) => c.is_handshake_complete(),
            Engine::ServerTls13(c) => c.is_handshake_complete(),
            Engine::ServerTls12(c) => c.is_handshake_complete(),
            Engine::ServerTlsAuto(c) => c.is_handshake_complete(),
            Engine::ClientTlsAuto(c) => c.is_handshake_complete(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.is_handshake_complete(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.is_handshake_complete(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.is_handshake_complete(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.is_handshake_complete(),
        }
    }

    /// True when a TLS engine has closed without ever completing its
    /// handshake — i.e. the handshake failed (protocol error, or a peer alert
    /// such as an injected pre-handshake `close_notify`).
    fn handshake_failed(&self) -> bool {
        match &self.inner {
            Engine::ClientTls13(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ClientTls12(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ServerTls13(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ServerTls12(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ServerTlsAuto(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ClientTlsAuto(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(_)
            | Engine::ClientDtls13(_)
            | Engine::ServerDtls12(_)
            | Engine::ServerDtls13(_) => false,
        }
    }

    /// True once the peer's close_notify alert has been processed.
    ///
    /// Distinguishes a graceful TLS shutdown from an abrupt transport
    /// close: after transport EOF, `false` here means the peer (or an
    /// active attacker injecting a TCP FIN/RST) cut the stream without
    /// the RFC 8446 §6.1 / RFC 5246 §7.2.1 closure alert. Callers using
    /// EOF-delimited application framing should treat that as a
    /// truncation attack and reject the data.
    ///
    /// On DTLS the alert arrives in a protected record, so `true` here is
    /// an authenticated end of session; a datagram transport has no EOF,
    /// so `false` only means no closure alert has been seen (yet).
    pub fn received_close_notify(&self) -> bool {
        match &self.inner {
            Engine::ClientTls13(c) => c.received_close_notify(),
            Engine::ClientTls12(c) => c.received_close_notify(),
            Engine::ServerTls13(c) => c.received_close_notify(),
            Engine::ServerTls12(c) => c.received_close_notify(),
            Engine::ServerTlsAuto(c) => c.received_close_notify(),
            Engine::ClientTlsAuto(c) => c.received_close_notify(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.received_close_notify(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.received_close_notify(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.received_close_notify(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.received_close_notify(),
        }
    }

    /// The negotiated wire version, if the handshake has progressed enough
    /// to determine it.
    pub fn negotiated_version(&self) -> Option<ProtocolVersion> {
        match &self.inner {
            Engine::ClientTls13(_) | Engine::ServerTls13(_) => Some(ProtocolVersion::TLSv1_3),
            // The TLS 1.2 engine also drives the opt-in legacy versions, so it
            // reports its own negotiated version (TLS 1.0/1.1 when lowered).
            Engine::ClientTls12(c) => c.negotiated_protocol_version(),
            Engine::ServerTls12(c) => c.negotiated_protocol_version(),
            Engine::ServerTlsAuto(c) => c.negotiated_version(),
            Engine::ClientTlsAuto(c) => c.negotiated_version(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(_) | Engine::ServerDtls12(_) => Some(ProtocolVersion::DTLSv1_2),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(_) | Engine::ServerDtls13(_) => Some(ProtocolVersion::DTLSv1_3),
        }
    }

    /// IANA cipher-suite identifier of the negotiated suite. `None`
    /// until the handshake has advanced far enough to fix the suite
    /// (ServerHello processed on the client, ClientHello processed on
    /// the server).
    pub fn negotiated_cipher_suite(&self) -> Option<u16> {
        match &self.inner {
            Engine::ClientTls13(c) => c.negotiated_cipher_suite(),
            Engine::ClientTls12(c) => c.negotiated_cipher_suite(),
            Engine::ServerTls13(c) => {
                // The TLS 1.3 server tracks its suite internally; the
                // existing public surface is `negotiated_suite()`-shaped
                // (Option<CipherSuite>). Defer to the same accessor.
                c.negotiated_cipher_suite()
            }
            Engine::ServerTls12(c) => c.negotiated_cipher_suite(),
            Engine::ServerTlsAuto(c) => c.negotiated_cipher_suite(),
            Engine::ClientTlsAuto(c) => c.negotiated_cipher_suite(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.negotiated_cipher_suite(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.negotiated_cipher_suite(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.negotiated_cipher_suite(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.negotiated_cipher_suite(),
        }
    }

    /// The IANA name of the negotiated cipher suite, or `None` until the
    /// suite is fixed. Returns the well-known strings for the suites
    /// purecrypto negotiates (TLS 1.3 trio + the TLS 1.2 ECDHE-AEAD
    /// set); unknown codes resolve to `"UNKNOWN"`.
    pub fn negotiated_cipher_suite_name(&self) -> Option<&'static str> {
        self.negotiated_cipher_suite().map(cipher_suite_name)
    }

    /// The negotiated ALPN protocol, if any.
    pub fn alpn_selected(&self) -> Option<&[u8]> {
        match &self.inner {
            Engine::ClientTls13(c) => c.alpn_protocol(),
            Engine::ClientTls12(c) => c.alpn_protocol(),
            Engine::ServerTls13(c) => c.alpn_protocol(),
            Engine::ServerTls12(c) => c.alpn_protocol(),
            Engine::ServerTlsAuto(c) => c.alpn_protocol(),
            Engine::ClientTlsAuto(c) => c.alpn_protocol(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.alpn_protocol(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.alpn_protocol(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.alpn_protocol(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.alpn_protocol(),
        }
    }

    /// Server-side: the SNI host_name the client offered in the ClientHello
    /// `server_name` extension (RFC 6066 §3). `None` for client engines,
    /// for DTLS engines (no SNI plumbing yet), or when the peer omitted the
    /// extension. Available once the ClientHello has been processed.
    pub fn peer_server_name(&self) -> Option<&str> {
        match &self.inner {
            Engine::ServerTls13(c) => c.peer_server_name(),
            Engine::ServerTls12(c) => c.peer_server_name(),
            Engine::ServerTlsAuto(c) => c.peer_server_name(),
            _ => None,
        }
    }

    /// Encrypted Client Hello (RFC 9849): `true` when ECH was accepted.
    ///
    /// On a client this means the server's accept confirmation matched
    /// (RFC 9849 §6.1.4) and the handshake runs on the inner ClientHello —
    /// the configured `server_name` was never sent in cleartext. On a
    /// server it means the outer ClientHello decrypted under one of the
    /// configured keys. `false` for GREASE, for a rejected ECH offer (a
    /// client then fails the handshake with [`Error::EchRejected`]), for
    /// connections without ECH, before the ServerHello, and for DTLS.
    #[cfg(feature = "ech")]
    pub fn ech_accepted(&self) -> bool {
        use super::conn::EchOutcome;
        match &self.inner {
            Engine::ClientTls13(c) => c.ech_outcome() == Some(EchOutcome::Accepted),
            Engine::ClientTlsAuto(c) => match &c.inner {
                ClientInner::Tls13(c) => c.ech_outcome() == Some(EchOutcome::Accepted),
                ClientInner::Tls12(_) => false,
            },
            Engine::ServerTls13(c) => c.ech_accepted(),
            Engine::ServerTlsAuto(c) => match &c.resolved {
                Some(ResolvedServer::Tls13(c)) => c.ech_accepted(),
                _ => false,
            },
            _ => false,
        }
    }

    /// The peer's certificate chain (leaf first, DER) — on a server's
    /// resumed session, the client leaf its ticket recorded.
    ///
    /// Empty until the peer has proven that it holds the leaf's key (or the
    /// session), which can be before the handshake completes, and after a
    /// handshake that failed. An established connection keeps reporting it
    /// after it closes.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.inner {
            Engine::ClientTls13(c) => c.peer_certificates(),
            Engine::ClientTls12(c) => c.peer_certificates(),
            Engine::ServerTls13(c) => c.peer_certificates(),
            Engine::ServerTls12(c) => c.peer_certificates(),
            Engine::ServerTlsAuto(c) => c.peer_certificates(),
            Engine::ClientTlsAuto(c) => c.peer_certificates(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.peer_certificates(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.peer_certificates(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.peer_certificates(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.peer_certificates(),
        }
    }

    /// The TLS 1.3 client engine, when this connection is (still) one.
    fn tls13_client(&self) -> Option<&super::conn::ClientConnection> {
        match &self.inner {
            Engine::ClientTls13(c) => Some(c),
            Engine::ClientTlsAuto(a) => match &a.inner {
                ClientInner::Tls13(c) => Some(c),
                ClientInner::Tls12(_) => None,
            },
            _ => None,
        }
    }

    fn tls13_client_mut(&mut self) -> Option<&mut super::conn::ClientConnection> {
        match &mut self.inner {
            Engine::ClientTls13(c) => Some(c),
            Engine::ClientTlsAuto(a) => match &mut a.inner {
                ClientInner::Tls13(c) => Some(c),
                ClientInner::Tls12(_) => None,
            },
            _ => None,
        }
    }

    /// The TLS 1.3 server engine, once resolved.
    fn tls13_server(&self) -> Option<&super::conn::ServerConnection<ConfigRng>> {
        match &self.inner {
            Engine::ServerTls13(c) => Some(c),
            Engine::ServerTlsAuto(a) => match &a.resolved {
                Some(ResolvedServer::Tls13(c)) => Some(c),
                _ => None,
            },
            _ => None,
        }
    }

    fn tls13_server_mut(&mut self) -> Option<&mut super::conn::ServerConnection<ConfigRng>> {
        match &mut self.inner {
            Engine::ServerTls13(c) => Some(c),
            Engine::ServerTlsAuto(a) => match &mut a.resolved {
                Some(ResolvedServer::Tls13(c)) => Some(c),
                _ => None,
            },
            _ => None,
        }
    }

    fn tls12_client(&self) -> Option<&super::conn::ClientConnection12> {
        match &self.inner {
            Engine::ClientTls12(c) => Some(c),
            Engine::ClientTlsAuto(a) => match &a.inner {
                ClientInner::Tls12(c) => Some(c),
                ClientInner::Tls13(_) => None,
            },
            _ => None,
        }
    }

    fn tls12_client_mut(&mut self) -> Option<&mut super::conn::ClientConnection12> {
        match &mut self.inner {
            Engine::ClientTls12(c) => Some(c),
            Engine::ClientTlsAuto(a) => match &mut a.inner {
                ClientInner::Tls12(c) => Some(c),
                ClientInner::Tls13(_) => None,
            },
            _ => None,
        }
    }

    fn tls12_server_mut(&mut self) -> Option<&mut super::conn::ServerConnection12<ConfigRng>> {
        match &mut self.inner {
            Engine::ServerTls12(c) => Some(c),
            Engine::ServerTlsAuto(a) => match &mut a.resolved {
                Some(ResolvedServer::Tls12(c)) => Some(c),
                _ => None,
            },
            _ => None,
        }
    }

    fn tls12_server(&self) -> Option<&super::conn::ServerConnection12<ConfigRng>> {
        match &self.inner {
            Engine::ServerTls12(c) => Some(c),
            Engine::ServerTlsAuto(a) => match &a.resolved {
                Some(ResolvedServer::Tls12(c)) => Some(c),
                _ => None,
            },
            _ => None,
        }
    }

    /// The key-exchange group the handshake used: the group of the
    /// ServerHello `key_share` on (D)TLS 1.3, the `ServerKeyExchange` curve
    /// on (D)TLS 1.2. `None` until the handshake has fixed it and on a
    /// resumed TLS 1.2 session (no key exchange).
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        let wire = if let Some(c) = self.tls13_client() {
            c.negotiated_group()
        } else if let Some(c) = self.tls13_server() {
            c.negotiated_group()
        } else if let Some(c) = self.tls12_client() {
            c.negotiated_group()
        } else if let Some(c) = self.tls12_server() {
            c.negotiated_group()
        } else {
            match &self.inner {
                #[cfg(feature = "dtls")]
                Engine::ClientDtls12(c) => c.negotiated_group(),
                #[cfg(feature = "dtls")]
                Engine::ClientDtls13(c) => c.negotiated_group(),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls12(c) => c.negotiated_group(),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls13(c) => c.negotiated_group(),
                _ => None,
            }
        };
        wire.and_then(NamedGroup::from_wire)
    }

    /// The IANA `SignatureScheme` code point (RFC 8446 §4.2.3; RFC 8422
    /// §5.1.3 for `ed25519` / `ed448` on 1.2) the peer's handshake signature
    /// was verified under: the server's `CertificateVerify` on a (D)TLS 1.3
    /// client, its `ServerKeyExchange` on a (D)TLS 1.2 client, the client's
    /// `CertificateVerify` on a server that requested and received client
    /// authentication. `None` before that signature was verified, on a
    /// resumed session (no signature), and on a server the client did not
    /// authenticate to.
    pub fn peer_signature_scheme(&self) -> Option<u16> {
        if let Some(c) = self.tls13_client() {
            c.peer_signature_scheme()
        } else if let Some(c) = self.tls13_server() {
            c.peer_signature_scheme()
        } else if let Some(c) = self.tls12_client() {
            c.peer_signature_scheme()
        } else if let Some(c) = self.tls12_server() {
            c.peer_signature_scheme()
        } else {
            match &self.inner {
                #[cfg(feature = "dtls")]
                Engine::ClientDtls12(c) => c.peer_signature_scheme(),
                #[cfg(feature = "dtls")]
                Engine::ClientDtls13(c) => c.peer_signature_scheme(),
                _ => None,
            }
        }
    }

    /// `true` when a (D)TLS 1.3 HelloRetryRequest was part of this
    /// handshake (received, on a client; sent, on a server) — RFC 8446
    /// §4.1.4. On DTLS 1.3 that is the usual case: the server's stateless
    /// cookie exchange rides on one (RFC 9147 §5.1).
    pub fn hello_retry_request_used(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.hello_retry_request_seen()
        } else if let Some(c) = self.tls13_server() {
            c.hello_retry_request_sent()
        } else {
            match &self.inner {
                #[cfg(feature = "dtls")]
                Engine::ClientDtls13(c) => c.hello_retry_request_seen(),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls13(c) => c.hello_retry_request_sent(),
                _ => false,
            }
        }
    }

    /// The key-exchange mode of the TLS 1.3 PSK this handshake used (RFC
    /// 8446 §4.2.9) — a resumption ticket or an external PSK — or `None`
    /// when it used no PSK (a full handshake, or TLS 1.2).
    pub fn psk_key_exchange_mode(&self) -> Option<super::psk::PskKeyExchangeMode> {
        if let Some(c) = self.tls13_client() {
            c.psk_key_exchange_mode()
        } else if let Some(c) = self.tls13_server() {
            c.psk_key_exchange_mode()
        } else {
            None
        }
    }

    /// The identity of the [external PSK](Config::external_psks) this TLS
    /// 1.3 handshake was authenticated by, or `None` when it selected none
    /// (a certificate handshake, or a resumption).
    pub fn external_psk_identity(&self) -> Option<&[u8]> {
        if let Some(c) = self.tls13_client() {
            c.external_psk_identity()
        } else if let Some(c) = self.tls13_server() {
            c.external_psk_identity()
        } else {
            None
        }
    }

    /// `true` when the handshake resumed an earlier session: a (D)TLS 1.3
    /// PSK (RFC 8446 §2.2) or a (D)TLS 1.2 session ticket (RFC 5077). A
    /// handshake under an external PSK resumes nothing (see
    /// [`external_psk_identity`](Self::external_psk_identity)).
    pub fn resumed(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.psk_accepted()
        } else if let Some(c) = self.tls13_server() {
            c.psk_used()
        } else if let Some(c) = self.tls12_client() {
            c.did_resume()
        } else if let Some(c) = self.tls12_server() {
            c.did_resume()
        } else {
            match &self.inner {
                #[cfg(feature = "dtls")]
                Engine::ClientDtls13(c) => c.psk_accepted(),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls13(c) => c.psk_used(),
                #[cfg(feature = "dtls")]
                Engine::ClientDtls12(c) => c.did_resume(),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls12(c) => c.did_resume(),
                _ => false,
            }
        }
    }

    /// TLS 1.3 0-RTT: `true` when the server accepted the early data this
    /// client offered, or (on a server) when this server accepted the
    /// client's — RFC 8446 §4.2.10. Early data the server rejected was
    /// never delivered; the client must resend it after the handshake.
    pub fn early_data_accepted(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.early_data_accepted()
        } else if let Some(c) = self.tls13_server() {
            c.early_data_accepted()
        } else {
            match &self.inner {
                #[cfg(feature = "dtls")]
                Engine::ClientDtls13(c) => c.early_data_accepted(),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls13(c) => c.early_data_accepted(),
                _ => false,
            }
        }
    }

    /// TLS 1.3 0-RTT: `true` when early data was offered on this
    /// connection — by this client, or by the peer of this server — whether
    /// or not it was then accepted (see
    /// [`early_data_accepted`](Self::early_data_accepted)).
    pub fn early_data_offered(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.early_data_offered()
        } else if let Some(c) = self.tls13_server() {
            c.early_data_offered()
        } else {
            match &self.inner {
                #[cfg(feature = "dtls")]
                Engine::ClientDtls13(c) => c.early_data_offered(),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls13(c) => c.early_data_offered(),
                _ => false,
            }
        }
    }

    /// TLS 1.3 post-handshake rekey (RFC 8446 §4.6.3): sends
    /// `KeyUpdate(update_requested)`, rolls this side's write key forward
    /// at once, and asks the peer to do the same; the peer's answering
    /// `KeyUpdate` rolls the read key. Errors with
    /// [`Error::InappropriateState`] before the handshake completes, on a
    /// TLS 1.2 connection (no such mechanism) and on QUIC (which rekeys
    /// through its Key Phase bit, RFC 9001 §6). On DTLS 1.3 (RFC 9147 §8)
    /// the write keys advance only once the peer has acknowledged the
    /// `KeyUpdate`, and a second request while one is in flight is refused.
    pub fn request_key_update(&mut self) -> Result<(), Error> {
        if let Some(c) = self.tls13_client_mut() {
            c.request_key_update()
        } else if let Some(c) = self.tls13_server_mut() {
            c.request_key_update()
        } else {
            match &mut self.inner {
                #[cfg(feature = "dtls")]
                Engine::ClientDtls13(c) => c.request_key_update(true),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls13(c) => c.request_key_update(true),
                _ => Err(Error::InappropriateState),
            }
        }
    }

    /// Number of (D)TLS 1.3 `KeyUpdate` messages received from the peer so
    /// far.
    pub fn peer_key_updates(&self) -> u32 {
        if let Some(c) = self.tls13_client() {
            c.peer_key_updates()
        } else if let Some(c) = self.tls13_server() {
            c.peer_key_updates()
        } else {
            match &self.inner {
                #[cfg(feature = "dtls")]
                Engine::ClientDtls13(c) => c.peer_key_updates(),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls13(c) => c.peer_key_updates(),
                _ => 0,
            }
        }
    }

    /// Number of TLS 1.3 `KeyUpdate` messages this side has sent so far:
    /// explicit [`request_key_update`](Self::request_key_update) calls,
    /// replies to the peer's `update_requested`, and the engine's automatic
    /// pre-limit rekeys alike.
    pub fn sent_key_updates(&self) -> u32 {
        if let Some(c) = self.tls13_client() {
            c.sent_key_updates()
        } else if let Some(c) = self.tls13_server() {
            c.sent_key_updates()
        } else {
            match &self.inner {
                #[cfg(feature = "dtls")]
                Engine::ClientDtls13(c) => c.sent_key_updates(),
                #[cfg(feature = "dtls")]
                Engine::ServerDtls13(c) => c.sent_key_updates(),
                _ => 0,
            }
        }
    }

    /// TLS 1.2 secure renegotiation (RFC 5746). On a client, sends a new
    /// ClientHello (client-initiated renegotiation, OpenSSL's `R` in
    /// `s_client`); on a server, sends a `HelloRequest` asking the client to
    /// renegotiate (server-initiated, which the client may decline with a
    /// `no_renegotiation` warning). The new handshake runs under the current
    /// keys; drain it with [`pop`](Self::pop) and keep feeding the peer's
    /// bytes as usual. [`renegotiation_count`](Self::renegotiation_count)
    /// rises when it completes; application data sent meanwhile is held
    /// back until then, and data the peer sends meanwhile is delivered.
    ///
    /// Errors with [`Error::InappropriateState`] unless
    /// [`Config::renegotiation`](super::Config::renegotiation) is enabled and
    /// the connection is an established TLS 1.2 session with an AEAD suite
    /// (not a `tls-legacy` version), negotiated Extended Master Secret, has
    /// no renegotiation already in flight and has not sent `close_notify`.
    /// TLS 1.3 has no renegotiation (see
    /// [`request_key_update`](Self::request_key_update)); neither do DTLS
    /// and QUIC here.
    pub fn renegotiate(&mut self) -> Result<(), Error> {
        if self.aborted {
            return Err(Error::InappropriateState);
        }
        if let Some(c) = self.tls12_client_mut() {
            c.renegotiate()
        } else if let Some(c) = self.tls12_server_mut() {
            c.renegotiate()
        } else {
            Err(Error::InappropriateState)
        }
    }

    /// Completed TLS 1.2 renegotiations on this connection (either side
    /// initiating). Always 0 on other protocol versions.
    pub fn renegotiation_count(&self) -> u32 {
        if let Some(c) = self.tls12_client() {
            c.renegotiation_count()
        } else if let Some(c) = self.tls12_server() {
            c.renegotiation_count()
        } else {
            0
        }
    }

    /// Whether a TLS 1.2 renegotiation handshake is in flight.
    /// [`is_handshake_complete`](Self::is_handshake_complete) stays `true`
    /// meanwhile: the established session keeps working.
    pub fn is_renegotiating(&self) -> bool {
        if let Some(c) = self.tls12_client() {
            c.is_renegotiating()
        } else if let Some(c) = self.tls12_server() {
            c.is_renegotiating()
        } else {
            false
        }
    }

    /// Server: client-initiated TLS 1.2 renegotiation requests received so
    /// far, accepted or declined (a ClientHello answering our
    /// [`renegotiate`](Self::renegotiate) is not counted). 0 on a client.
    pub fn peer_renegotiation_requests(&self) -> u32 {
        self.tls12_server()
            .map_or(0, |c| c.peer_renegotiation_requests())
    }

    /// Server: `true` once the client exceeded
    /// [`RenegotiationPolicy::client_limit`](super::RenegotiationPolicy::client_limit)
    /// (sticky). Under
    /// [`RenegotiationLimitAction::Notify`](super::RenegotiationLimitAction::Notify)
    /// this is the event to act on — PHP's `reneg_limit_callback`, whose
    /// `true` return keeps the stream open; call [`close`](Self::close)
    /// otherwise. Under `Close` the connection has already failed with
    /// [`Error::RenegotiationLimitExceeded`], under `Refuse` the
    /// renegotiation was declined.
    pub fn renegotiation_limit_exceeded(&self) -> bool {
        self.tls12_server()
            .is_some_and(|c| c.renegotiation_limit_exceeded())
    }

    /// RFC 7250: `true` when the peer authenticated with a raw public key
    /// (a bare `SubjectPublicKeyInfo`) rather than an X.509 chain — the
    /// negotiated `server_certificate_type` on a client, the negotiated
    /// `client_certificate_type` on a server. `false` when the peer sent
    /// X.509, sent nothing (a resumed handshake, an anonymous client) or
    /// on TLS 1.2 / DTLS.
    pub fn peer_raw_public_key(&self) -> bool {
        const RAW_PUBLIC_KEY: u8 = super::codec::cert_type::RAW_PUBLIC_KEY;
        if let Some(c) = self.tls13_client() {
            c.negotiated_server_cert_type() == RAW_PUBLIC_KEY && !c.peer_certificates().is_empty()
        } else if let Some(c) = self.tls13_server() {
            c.negotiated_client_cert_type() == RAW_PUBLIC_KEY && !c.peer_certificates().is_empty()
        } else {
            false
        }
    }

    /// RFC 7250: `true` when this side's own identity went out as a raw
    /// public key (a client's mTLS identity, a server's identity) rather
    /// than an X.509 chain.
    pub fn own_raw_public_key(&self) -> bool {
        const RAW_PUBLIC_KEY: u8 = super::codec::cert_type::RAW_PUBLIC_KEY;
        if let Some(c) = self.tls13_client() {
            c.negotiated_client_cert_type() == RAW_PUBLIC_KEY
        } else if let Some(c) = self.tls13_server() {
            c.negotiated_server_cert_type() == RAW_PUBLIC_KEY
        } else {
            false
        }
    }

    /// RFC 8879: the `CertificateCompressionAlgorithm` codepoint the peer
    /// compressed its `Certificate` with (`1` = zlib, `2` = brotli, `3` =
    /// zstd), or `None` when it arrived uncompressed (or the peer sent no
    /// certificate). TLS 1.3 only: on a client the server's certificate,
    /// on a server the client's mTLS certificate.
    #[cfg(feature = "cert-compression")]
    pub fn peer_cert_compression(&self) -> Option<u16> {
        self.tls13_client()
            .and_then(|c| c.peer_cert_compression())
            .or_else(|| self.tls13_server().and_then(|s| s.peer_cert_compression()))
    }

    /// RFC 8879: the `CertificateCompressionAlgorithm` codepoint this side
    /// compressed its own `Certificate` with, or `None` when it went out
    /// uncompressed (or was not sent). TLS 1.3 only, both roles.
    #[cfg(feature = "cert-compression")]
    pub fn own_cert_compression(&self) -> Option<u16> {
        self.tls13_server()
            .and_then(|s| s.own_cert_compression())
            .or_else(|| self.tls13_client().and_then(|c| c.own_cert_compression()))
    }

    /// Client: the DER `OCSPResponse` the server stapled (RFC 6066 §8 /
    /// RFC 6960), when it did. TLS 1.3 only.
    pub fn peer_ocsp_response(&self) -> Option<&[u8]> {
        self.tls13_client().and_then(|c| c.peer_ocsp_response())
    }

    /// RFC 8449: `true` when both sides sent `record_size_limit`, so the
    /// negotiated limits bind this connection. TLS 1.3 only.
    pub fn record_size_limit_negotiated(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.record_size_limit_negotiated()
        } else if let Some(c) = self.tls13_server() {
            c.record_size_limit_negotiated()
        } else {
            false
        }
    }

    /// DTLS: `true` while the handshake is not known to be over on *both*
    /// sides, i.e. while the connection must still be driven — datagrams
    /// read and [`feed`](Self::feed), [`on_timeout`](Self::on_timeout)
    /// called at [`next_timeout`](Self::next_timeout), [`pop`](Self::pop)
    /// sent — for the peer's handshake to complete. Always `false` on TLS.
    ///
    /// [`is_handshake_complete`](Self::is_handshake_complete) says that
    /// *this* side is done, which on an unreliable transport does not
    /// imply the other is:
    ///
    /// - a DTLS 1.3 client is complete once it has sent its Finished; the
    ///   record may be lost, and is retransmitted until the server
    ///   acknowledges it (RFC 9147 §5.8.1, §7). `true` until that ACK;
    /// - a DTLS 1.3 server is complete on the client's Finished and
    ///   acknowledges it; the ACK may be lost, the client then retransmits
    ///   its Finished and must be acknowledged again (§5.8.1);
    /// - a DTLS 1.2 server is complete on the client's Finished and
    ///   answers with its final flight, which it re-sends when the client
    ///   retransmits (RFC 6347 §4.2.4). Both servers report `true` until
    ///   the client shows it has moved on — its first application data or
    ///   alert — which a client with nothing to say never does, so a
    ///   server bounds the wait;
    /// - a DTLS 1.2 client is complete on the server's Finished: `false`
    ///   after a full handshake. After an abbreviated (resumed) one the
    ///   roles swap (RFC 5077 §3.1, RFC 6347 §4.2.4): its CCS + Finished is
    ///   the final flight, and it reports `true` like a server does, until
    ///   the server's first application data or alert.
    ///
    /// It is also `true` during the handshake while a flight is in the
    /// air, and while a DTLS 1.3 `KeyUpdate` is unacknowledged.
    ///
    /// Application data may be sent while this is `true`, but a DTLS 1.3
    /// peer that has not completed the handshake discards or buffers it
    /// (RFC 9147 §5.8.1). See [`close`](Self::close) for what closing
    /// does.
    pub fn handshake_flight_pending(&self) -> bool {
        match &self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.handshake_flight_pending(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.handshake_flight_pending(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.handshake_flight_pending(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.handshake_flight_pending(),
            _ => false,
        }
    }

    /// DTLS: the RFC 9146 connection ID the peer puts in the records it
    /// sends this endpoint — the one [`Config::connection_id`] asked for
    /// (or the random one drawn from it). `Some(&[])` when CIDs were
    /// negotiated but this side receives none, `None` when they were not
    /// negotiated, before the ServerHello, and on TLS / QUIC. A server
    /// keeps this to route datagrams with
    /// `dtls::peek_connection_id`.
    pub fn local_connection_id(&self) -> Option<&[u8]> {
        match &self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.local_connection_id(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.local_connection_id(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.local_connection_id(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.local_connection_id(),
            _ => None,
        }
    }

    /// DTLS: the RFC 9146 connection ID this endpoint currently puts in
    /// the records it sends — the one the peer asked for, or on DTLS 1.3
    /// the one switched to since ([`use_spare_connection_id`](Self::use_spare_connection_id),
    /// a peer `NewConnectionId(cid_immediate)`). `Some(&[])` when the
    /// peer receives none, `None` when CIDs were not negotiated.
    pub fn peer_connection_id(&self) -> Option<&[u8]> {
        match &self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.peer_connection_id(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.peer_connection_id(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.peer_connection_id(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.peer_connection_id(),
            _ => None,
        }
    }

    /// DTLS: `true` when the datagram most recently [`feed`](Self::feed)
    /// contained a record that carried a connection ID, authenticated, and
    /// was newer (epoch, then sequence number) than every record received
    /// before it — the record-layer conditions RFC 9146 §6 sets before the
    /// peer's transport address may be moved to that datagram's source
    /// (a reordered or replayed datagram must not move it). `false`
    /// otherwise, and always on TLS / QUIC.
    ///
    /// The engine never sees addresses, so the caller compares the
    /// datagram's source with the address it sends to and, when they
    /// differ and this is `true`, decides. RFC 9146 §6 and RFC 9147 §9
    /// make a third condition the application's: **do not send to the new
    /// address before testing that it is reachable** (a ping-pong at the
    /// application layer, or a DTLS return-routability check), unless
    /// what would be sent is no larger than what was received — an
    /// on-path attacker rewriting source addresses could otherwise turn
    /// this endpoint into a reflector towards a victim (RFC 9146 §9).
    pub fn datagram_allows_peer_address_update(&self) -> bool {
        match &self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.datagram_allows_peer_address_update(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.datagram_allows_peer_address_update(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.datagram_allows_peer_address_update(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.datagram_allows_peer_address_update(),
            _ => false,
        }
    }

    /// DTLS 1.3: asks the peer for `num` fresh connection IDs to send
    /// with (`RequestConnectionId`, RFC 9147 §9) — ahead of an expected
    /// path change, so a new path can carry a CID an observer of the old
    /// one has not seen. The peer answers with `NewConnectionId`; the
    /// spares are then counted by [`spare_connection_ids`](Self::spare_connection_ids)
    /// and taken up by [`use_spare_connection_id`](Self::use_spare_connection_id).
    /// [`Error::InappropriateState`] before the handshake completes, on
    /// DTLS 1.2 / TLS / QUIC, when CIDs were not negotiated or this side
    /// sends without one, and while an earlier request is unanswered.
    #[cfg_attr(not(feature = "dtls"), allow(unused_variables))]
    pub fn request_connection_ids(&mut self, num: u8) -> Result<(), Error> {
        match &mut self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.request_connection_ids(num),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.request_connection_ids(num),
            _ => Err(Error::InappropriateState),
        }
    }

    /// DTLS 1.3: the spare connection IDs the peer issued
    /// (`NewConnectionId(cid_spare)`, RFC 9147 §9) that this side has not
    /// switched to yet. 0 on every other protocol.
    pub fn spare_connection_ids(&self) -> usize {
        match &self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.spare_connection_ids(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.spare_connection_ids(),
            _ => 0,
        }
    }

    /// DTLS 1.3: switches the connection ID this side sends with to the
    /// next spare the peer issued (RFC 9147 §9: "implementations SHOULD
    /// use a new CID whenever sending on a new path"). Every record from
    /// now on carries it. [`Error::InappropriateState`] when there is no
    /// spare, and on every other protocol.
    pub fn use_spare_connection_id(&mut self) -> Result<(), Error> {
        match &mut self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.use_spare_connection_id(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.use_spare_connection_id(),
            _ => Err(Error::InappropriateState),
        }
    }

    /// DTLS: advances the engine's clock to `now`, a time on the same
    /// monotonic clock as [`next_timeout`](Self::next_timeout) and
    /// [`on_timeout`](Self::on_timeout) (any epoch, e.g. the time since the
    /// connection was created — but one epoch for the connection's whole
    /// life; see below for servers without a system clock). No-op on TLS
    /// variants; older times are ignored.
    ///
    /// The engine never reads a clock for its timers. A flight queued while a
    /// datagram is processed arms its retransmission timer at "now + 1 s"
    /// (RFC 9147 §5.8.2 / RFC 6347 §4.2.4.1), and "now" is the last time
    /// the engine was told: call this before [`feed`](Self::feed) (and
    /// before [`request_key_update`](Self::request_key_update)), or those
    /// timers start from the time of the last `on_timeout` instead.
    ///
    /// A server's address-validation cookies expire on the system clock, not
    /// on this one. Where there is no system clock (builds without the `std`
    /// feature, `wasm32-unknown-unknown`) this clock stamps and validates
    /// them as well, and a cookie is minted by one connection and may be
    /// presented to another: there, drive all of a listener's connections
    /// from one absolute, advancing clock (the time since boot, say), never
    /// from one that starts over with each connection. Otherwise a captured
    /// cookie stays valid until the cookie secret is replaced.
    #[cfg_attr(not(feature = "dtls"), allow(unused_variables))]
    pub fn set_now(&mut self, now: Duration) {
        match &mut self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.set_now(now),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.set_now(now),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.set_now(now),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.set_now(now),
            _ => {}
        }
    }

    /// DTLS: the time, on the clock of [`set_now`](Self::set_now), at which
    /// to call [`on_timeout`](Self::on_timeout) next. `None` when nothing is
    /// scheduled, and on TLS variants.
    ///
    /// This is not only for retransmissions (and, on DTLS 1.3, delayed
    /// ACKs): an unfinished handshake also has a deadline. Once the peer has
    /// begun to answer there may be nothing left to retransmit, but the timer
    /// runs on to the end of the retransmission budget, about two minutes.
    /// A handshake the peer abandons closes then, drops what it had
    /// buffered, and reports `None` from there on. Only progress the peer
    /// has authenticated lifts the deadline (its Finished, on DTLS 1.2) or
    /// restarts it (any handshake message, on DTLS 1.3). Keep calling
    /// `on_timeout` for as long as this returns a time, or abandoned
    /// handshakes are never given up.
    ///
    /// There is no such deadline on a server before a client has passed the
    /// cookie exchange, nor while the handshake waits for this side's
    /// external signature.
    pub fn next_timeout(&self) -> Option<Duration> {
        match &self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.next_timeout(),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.next_timeout(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.next_timeout(),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.next_timeout(),
            _ => None,
        }
    }

    /// DTLS: notify the engine that the time
    /// [`next_timeout`](Self::next_timeout) returned has come. No-op on TLS
    /// variants.
    #[cfg_attr(not(feature = "dtls"), allow(unused_variables))]
    pub fn on_timeout(&mut self, now: Duration) {
        match &mut self.inner {
            #[cfg(feature = "dtls")]
            Engine::ClientDtls12(c) => c.on_timeout(now),
            #[cfg(feature = "dtls")]
            Engine::ClientDtls13(c) => c.on_timeout(now),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls12(c) => c.on_timeout(now),
            #[cfg(feature = "dtls")]
            Engine::ServerDtls13(c) => c.on_timeout(now),
            _ => {}
        }
        // A retransmission or an ACK the timer produced is wanted-write
        // right away.
        #[cfg(feature = "dtls")]
        self.refill_dtls_pending();
    }

    fn wants_write(&self) -> bool {
        match &self.inner {
            Engine::ClientTls13(c) => c.wants_write(),
            Engine::ClientTls12(c) => c.wants_write(),
            Engine::ServerTls13(c) => c.wants_write(),
            Engine::ServerTls12(c) => c.wants_write(),
            Engine::ServerTlsAuto(c) => c.wants_write(),
            Engine::ClientTlsAuto(c) => c.wants_write(),
            // DTLS: any pending datagram counts as wanting-write.
            #[cfg(feature = "dtls")]
            _ => !self.pending_dtls.is_empty(),
        }
    }

    /// Drain new outbound datagrams from the DTLS engine into the pending
    /// buffer. No-op for TLS variants.
    #[cfg(feature = "dtls")]
    fn refill_dtls_pending(&mut self) {
        // Moved straight into the queue: neither side reallocates.
        match &mut self.inner {
            Engine::ClientDtls12(c) => c.pop_outbound_into(&mut self.pending_dtls),
            Engine::ClientDtls13(c) => c.pop_outbound_into(&mut self.pending_dtls),
            Engine::ServerDtls12(c) => c.pop_outbound_into(&mut self.pending_dtls),
            Engine::ServerDtls13(c) => c.pop_outbound_into(&mut self.pending_dtls),
            _ => {}
        }
    }
}

/// Maps an IANA cipher-suite wire code to its registered name. Covers
/// every suite this crate negotiates; unknown codes resolve to
/// `"UNKNOWN"` so the function is total.
fn cipher_suite_name(id: u16) -> &'static str {
    match id {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        // Opt-in legacy CBC suites (tls-legacy).
        0x000A => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x003C => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003D => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0xC012 => "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xC027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xC028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256",
        _ => "UNKNOWN",
    }
}

// ---- Engine builders --------------------------------------------------------
//
// Each builder translates the shared `Config` into one engine's own config
// type. To keep them from drifting apart, every builder consumes the option
// groups of `Config::parts` (see `super::opts`) by destructuring them WITHOUT
// `..`: a field added to `Config` is a compile error in each builder until it
// is forwarded, refused (fail closed), or explicitly marked inert with a
// `let _ = field;` and a reason. The TLS 1.3 translation is shared with the
// QUIC adapters in `crate::quic::connection` through `tls13_client_config` /
// `tls13_server_config`, so the two cannot diverge.

/// The client's intended server name, used for SNI and (when enabled) hostname
/// verification. A name is **required only when `verify_certificates` is on** —
/// without it there is nothing to check the peer certificate against, so a
/// missing name is a misconfiguration. With verification off (e.g. connecting to
/// a device by IP), the name is optional; an empty string means "no SNI, no
/// hostname check", which the engines honour by omitting the SNI extension.
fn client_server_name(cfg: &Config) -> Result<&str, Error> {
    resolve_server_name(cfg.server_name.as_deref(), cfg.verify_certificates)
}

/// [`client_server_name`] over the already-split `ClientOpts` values.
fn resolve_server_name(
    server_name: Option<&str>,
    verify_certificates: bool,
) -> Result<&str, Error> {
    match server_name {
        Some(name) => Ok(name),
        None if !verify_certificates => Ok(""),
        None => Err(Error::MissingServerName),
    }
}

/// Which transport a TLS 1.3 engine config is being built for.
///
/// QUIC (RFC 9001) carries the TLS 1.3 handshake without TLS records and
/// pins the version, so the record-layer options and the version range do
/// not apply there; the QUIC adapter also owns 0-RTT sizing and resumption.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tls13Transport {
    /// A stream transport (TCP): the TLS record layer is in use.
    Tls,
    /// QUIC: no record layer, TLS 1.3 only.
    Quic,
}

/// Translates `cfg` into the TLS 1.3 client engine's config. Shared by
/// [`build_tls13_client`] and the QUIC client adapter; `quic_session` is the
/// QUIC caller's stored session (QUIC resumes from
/// `QuicConfig::resumption`, which carries the transport parameters the
/// ticket was issued under, not from `Config::resumption`).
pub(crate) fn tls13_client_config(
    cfg: &Config,
    transport: Tls13Transport,
    quic_session: Option<super::conn::StoredSession>,
) -> Result<super::conn::ClientConfig, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        renegotiation,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        #[cfg(feature = "cert-compression")]
        cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        own_cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        cert_compression_cache,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ClientOpts {
        server_name,
        verify_certificates,
        key_shares,
        expected_raw_public_keys,
        #[cfg(feature = "ech")]
        ech,
        resumption,
    } = parts.client;
    // Inert here: `max_version` chose this engine; EMS (RFC 7627) is a TLS
    // 1.2 mechanism; `rng` is drawn through `config_rng` and `signer` through
    // `Connection::drive`; the caller resolves `server_name` (see
    // `client_server_name` / `QuicConnection::client`).
    // Renegotiation is a TLS 1.2 mechanism (TLS 1.3 has KeyUpdate).
    let _ = (
        max_version,
        require_extended_master_secret,
        renegotiation,
        rng,
        signer,
        server_name,
    );

    let mut cc = super::conn::ClientConfig::new(roots.clone_store());
    cc.verify_certificates = verify_certificates;
    cc.certificate_verifier = certificate_verifier.clone();
    // RFC 8446 §4.2.9 / §4.2.11: the PSK key-exchange modes and the
    // external PSKs belong to the TLS 1.3 handshake, so they apply to QUIC
    // unchanged (RFC 9001 §4 places no restriction on either).
    cc.psk_modes = psk_modes.to_vec();
    cc.external_psks = external_psks.to_vec();
    if let Some(groups) = key_shares {
        cc.key_share_groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    if let Some(groups) = key_exchange_groups {
        // Fail closed on an empty restriction (see `Config::key_exchange_groups`).
        if groups.is_empty() {
            return Err(Error::HandshakeFailure);
        }
        cc.groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    match transport {
        Tls13Transport::Tls => {
            cc.cipher_suites = cipher_suites.map(<[u16]>::to_vec);
            // Offer TLS 1.2 alongside 1.3 when the configured range spans down
            // to 1.2 — so a 1.2-only server can negotiate and the engine can
            // downgrade, whatever session is stored. Pinned `min == 1.3` keeps
            // a pure 1.3 ClientHello. A stored 1.3 session rides as a PSK
            // offer next to the 1.2 suites; a stored 1.2 session presents its
            // ticket, and the downgraded engine picks the rest of it up
            // through `tls12_client_config`.
            cc.offer_tls12 = min_version != ProtocolVersion::TLSv1_3;
            // A floor below TLS 1.2 also offers the legacy CBC suites, so a
            // server capped at TLS 1.1/1.0 can still answer this hello.
            #[cfg(feature = "tls-legacy")]
            {
                cc.offer_legacy = min_version.as_u16() < ProtocolVersion::TLSv1_2.as_u16();
            }
            if cc.offer_tls12
                && let Some(ResumptionSession(ResumptionSessionKind::Tls12(s))) = resumption
            {
                cc.tls12_session = Some(s.clone());
            }
            if let Some(rsl) = record_size_limit {
                cc = cc.with_record_size_limit(rsl);
            }
        }
        Tls13Transport::Quic => {
            // QUIC v1 is TLS 1.3 only (`offer_tls12` stays off and
            // `min_version` is moot) and has no record layer, so RFC 8449
            // does not apply. The suite restriction is forwarded: the QUIC
            // client narrows its GCM / ChaCha20 offer by it (RFC 9001 §5.3
            // rules the CCM suites out, so those entries are dropped) — see
            // `crate::quic::client::offered_cipher_suites`.
            cc.cipher_suites = cipher_suites.map(<[u16]>::to_vec);
            let _ = (min_version, record_size_limit);
        }
    }
    if !alpn_protocols.is_empty() {
        cc = cc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        cc = cc.with_crls(crls.clone_store());
    }
    if let Some(t) = verification_time {
        cc.verification_time = Some(t.clone());
    }
    cc = cc.with_signature_policy(signature_policy.clone());
    if let Some(id) = identity
        && let Some(c) = client_cert_from_signing(id)
    {
        cc = cc.with_client_cert(c);
    }
    cc = cc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    cc = cc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    for spki in expected_raw_public_keys {
        cc = cc.add_expected_raw_public_key(spki.clone());
    }
    if let Some(spki) = raw_public_key_spki {
        cc = cc.with_client_raw_public_key_spki(spki.to_vec());
    }
    cc.key_log = key_log.clone();
    // ECH and certificate compression are TLS 1.3 handshake features that
    // apply to QUIC unchanged (ECH is how HTTP/3 hides its SNI).
    #[cfg(feature = "ech")]
    {
        cc.ech = ech.clone();
    }
    #[cfg(feature = "cert-compression")]
    {
        cc = cc
            .with_cert_compression_algorithms(cert_compression_algorithms.to_vec())
            .with_own_cert_compression_algorithms(own_cert_compression_algorithms.to_vec());
        cc.cert_compression_cache = cert_compression_cache.clone();
    }
    match transport {
        // Prime PSK resumption from a stored TLS 1.3 session, if one was
        // supplied (a 1.2 session here is simply ignored — version mismatch).
        Tls13Transport::Tls => {
            if let Some(ResumptionSession(ResumptionSessionKind::Tls13(s))) = resumption {
                cc = cc.with_session(s.clone());
            }
        }
        Tls13Transport::Quic => {
            let _ = resumption;
            if let Some(s) = quic_session {
                cc = cc.with_session(s);
            }
        }
    }
    Ok(cc)
}

fn build_tls13_client(cfg: &Config) -> Result<super::conn::ClientConnection, Error> {
    let cc = tls13_client_config(cfg, Tls13Transport::Tls, None)?;
    let server_name = client_server_name(cfg)?;
    super::conn::ClientConnection::new(cc, server_name, &mut config_rng(cfg)?)
}

/// Assembles the per-engine TLS 1.2 client config from the public `Config`.
/// Shared by [`build_tls12_client`] (fresh handshake) and
/// [`build_tls12_client_adopt`] (version-spanning downgrade).
fn tls12_client_config(cfg: &Config) -> Result<super::conn::ClientConfig12, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        renegotiation,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        #[cfg(feature = "cert-compression")]
        cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        own_cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        cert_compression_cache,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ClientOpts {
        server_name,
        verify_certificates,
        key_shares,
        expected_raw_public_keys,
        #[cfg(feature = "ech")]
        ech,
        resumption,
    } = parts.client;
    // Inert on the TLS 1.2 engine: RFC 8879 certificate compression and ECH
    // are TLS 1.3 features (see the `Config` field docs); `rng` is drawn
    // through `config_rng`, `signer` through `Connection::drive`, and the
    // caller resolves `server_name`.
    // TLS 1.2 has no key shares (its ECDHE group is picked by the server
    // from `supported_groups`). The PSK key-exchange modes and external
    // PSKs are TLS 1.3 mechanisms (RFC 8446 §4.2.9, §4.2.11): a 1.2
    // handshake is a certificate handshake.
    let _ = (
        rng,
        signer,
        server_name,
        key_shares,
        key_exchange_groups,
        psk_modes,
        external_psks,
    );
    #[cfg(feature = "cert-compression")]
    let _ = (
        cert_compression_algorithms,
        own_cert_compression_algorithms,
        cert_compression_cache,
    );
    #[cfg(feature = "ech")]
    let _ = ech;
    #[cfg(not(feature = "tls-legacy"))]
    let _ = (min_version, max_version);

    let mut cc = super::conn::ClientConfig12::new(roots.clone_store());
    cc.verify_certificates = verify_certificates;
    cc.certificate_verifier = certificate_verifier.clone();
    cc.cipher_suites = cipher_suites.map(<[u16]>::to_vec);
    if !alpn_protocols.is_empty() {
        cc = cc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        cc = cc.with_crls(crls.clone_store());
    }
    if let Some(t) = verification_time {
        cc = cc.with_verification_time(t.clone());
    }
    if let Some(rsl) = record_size_limit {
        cc = cc.with_record_size_limit(rsl);
    }
    cc = cc.with_signature_policy(signature_policy.clone());
    cc = cc.with_require_ems(require_extended_master_secret);
    cc.renegotiation = renegotiation.clone();
    if let Some(id) = identity
        && let Some(c) = client_cert_from_signing(id)
    {
        cc = cc.with_client_cert(c);
    }
    // RFC 7250 raw public keys, forwarded exactly as to the TLS 1.3 engine so
    // a version-spanning handshake authenticates the peer the same way
    // whichever version is negotiated.
    cc = cc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    cc = cc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    for spki in expected_raw_public_keys {
        cc = cc.add_expected_raw_public_key(spki.clone());
    }
    if let Some(spki) = raw_public_key_spki {
        cc = cc.with_client_raw_public_key_spki(spki.to_vec());
    }
    cc.key_log = key_log.clone();
    #[cfg(feature = "tls-legacy")]
    {
        cc = cc.with_min_version(min_version);
        // The 1.2 engine caps at TLS 1.2; only propagate a lower max so a
        // legacy-only caller offers `legacy_version` ≤ 1.1 and no AEAD suites.
        if max_version.as_u16() < ProtocolVersion::TLSv1_2.as_u16() {
            cc = cc.with_max_version(max_version);
        }
    }
    // Prime RFC 5077 ticket resumption from a stored TLS 1.2 session, if one
    // was supplied (a 1.3 session here is simply ignored — version mismatch).
    if let Some(ResumptionSession(ResumptionSessionKind::Tls12(s))) = resumption {
        cc = cc.with_session(s.clone());
    }
    Ok(cc)
}

/// Builds a TLS 1.2 client that adopts an already-sent (hybrid) ClientHello —
/// the downgrade target of [`ClientConnectionAuto`]. No new ClientHello is
/// emitted; the engine resumes at `WaitServerHello` with the transcript seeded
/// by `sent_ch`.
fn build_tls12_client_adopt(
    cfg: &Config,
    sent_ch: &[u8],
) -> Result<super::conn::ClientConnection12, Error> {
    let cc = tls12_client_config(cfg)?;
    let server_name = client_server_name(cfg)?;
    super::conn::ClientConnection12::adopt_sent_client_hello(
        cc,
        server_name,
        sent_ch,
        &mut config_rng(cfg)?,
    )
}

fn build_tls12_client(cfg: &Config) -> Result<super::conn::ClientConnection12, Error> {
    let cc = tls12_client_config(cfg)?;
    let server_name = client_server_name(cfg)?;
    super::conn::ClientConnection12::new(cc, server_name, &mut config_rng(cfg)?)
}

/// The TLS 1.3 server engine config for `id`'s chain and signing key.
fn tls13_server_config_from_identity(id: &super::config::Identity) -> super::conn::ServerConfig {
    let chain = id.cert_chain.clone();
    match &id.key {
        super::config::SigningKey::Rsa(k) => super::conn::ServerConfig::with_rsa(chain, k.clone()),
        super::config::SigningKey::Ecdsa(k) => {
            super::conn::ServerConfig::with_ecdsa(chain, k.clone())
        }
        super::config::SigningKey::Ed25519(k) => {
            super::conn::ServerConfig::with_ed25519(chain, k.clone())
        }
        super::config::SigningKey::Ed448(k) => {
            super::conn::ServerConfig::with_ed448(chain, k.clone())
        }
        #[cfg(feature = "mldsa")]
        super::config::SigningKey::MlDsa44(k) => {
            super::conn::ServerConfig::with_mldsa44(chain, k.clone())
        }
        #[cfg(feature = "mldsa")]
        super::config::SigningKey::MlDsa65(k) => {
            super::conn::ServerConfig::with_mldsa65(chain, k.clone())
        }
        #[cfg(feature = "mldsa")]
        super::config::SigningKey::MlDsa87(k) => {
            super::conn::ServerConfig::with_mldsa87(chain, k.clone())
        }
        super::config::SigningKey::External { schemes } => {
            super::conn::ServerConfig::with_external(chain, schemes.clone())
        }
    }
}

/// Translates `cfg` into the TLS 1.3 server engine's config. Shared by
/// [`build_tls13_server`] and the QUIC server adapter.
pub(crate) fn tls13_server_config(
    cfg: &Config,
    transport: Tls13Transport,
) -> Result<super::conn::ServerConfig, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        renegotiation,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        #[cfg(feature = "cert-compression")]
        cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        own_cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        cert_compression_cache,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ServerOpts {
        client_auth,
        prefer_server_cipher_order,
        stapled_crl,
        stapled_ocsp_response,
        ticket_key,
        max_early_data_size,
        #[cfg(feature = "std")]
        replay_window,
        expected_client_raw_public_keys,
        preferred_key_exchange_group,
        #[cfg(feature = "ech")]
        ech_server,
    } = parts.server;
    // Inert here: the version pair chose this engine; EMS is TLS 1.2 only;
    // a server's trust anchors for mTLS come from `client_auth`, not `roots`;
    // `rng` is drawn through `config_rng` and `signer` through
    // `Connection::drive`.
    // Renegotiation is a TLS 1.2 mechanism (TLS 1.3 has KeyUpdate).
    let _ = (
        min_version,
        max_version,
        require_extended_master_secret,
        renegotiation,
        roots,
        rng,
        signer,
    );

    let mut sc = match identity {
        Some(id) => {
            if transport == Tls13Transport::Quic
                && matches!(id.key, super::config::SigningKey::External { .. })
            {
                // External (suspend/resume) signing is not wired through the
                // QUIC driver — the QUIC connection has no
                // `provide_signature` resume path — so reject it at
                // construction rather than stalling the handshake.
                return Err(Error::InappropriateState);
            }
            tls13_server_config_from_identity(id)
        }
        // RFC 8446 §2.2: a PSK handshake sends no certificate, so a server
        // that only ever serves external PSKs needs none. Without PSKs to
        // serve it could not authenticate itself to anyone.
        None if !external_psks.is_empty() => super::conn::ServerConfig::psk_only(),
        None => return Err(Error::InappropriateState),
    };
    sc.psk_modes = psk_modes.to_vec();
    sc.external_psks = external_psks.to_vec();
    sc.certificate_verifier = certificate_verifier.clone();
    if !alpn_protocols.is_empty() {
        sc = sc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        sc = sc.with_crls(crls.clone_store());
    }
    if let Some(ca) = client_auth {
        sc = sc.with_client_auth(ca.roots.clone_store(), ca.required);
    }
    if let Some(tk) = ticket_key {
        sc = sc.with_ticket_key(*tk.as_bytes());
    }
    match transport {
        Tls13Transport::Tls => {
            if let Some(rsl) = record_size_limit {
                sc = sc.with_record_size_limit(rsl);
            }
            if max_early_data_size > 0 {
                sc = sc.with_max_early_data(max_early_data_size);
            }
            #[cfg(feature = "std")]
            if let Some(rw) = replay_window {
                sc = sc.with_replay_window(rw.clone());
            }
        }
        Tls13Transport::Quic => {
            // No record layer, so RFC 8449 does not apply. RFC 9001 §4.6.1
            // fixes the advertised early-data size at 0xffffffff, and the
            // QUIC adapter sets it — together with the replay window — only
            // when `QuicConfig::enable_early_data` opts in.
            let _ = (record_size_limit, max_early_data_size);
            #[cfg(feature = "std")]
            let _ = replay_window;
        }
    }
    if let Some(crl) = stapled_crl {
        sc = sc.with_stapled_crl(crl.to_vec());
    }
    if let Some(ocsp) = stapled_ocsp_response {
        sc = sc.with_stapled_ocsp_response(ocsp.to_vec());
    }
    sc = sc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    sc = sc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    if let Some(spki) = raw_public_key_spki {
        sc = sc.with_raw_public_key_spki(spki.to_vec());
    }
    for spki in expected_client_raw_public_keys {
        sc = sc.add_expected_client_raw_public_key(spki.clone());
    }
    sc = sc.with_signature_policy(signature_policy.clone());
    #[cfg(feature = "cert-compression")]
    {
        sc = sc
            .with_cert_compression_algorithms(cert_compression_algorithms.to_vec())
            .with_own_cert_compression_algorithms(own_cert_compression_algorithms.to_vec());
        sc.cert_compression_cache = cert_compression_cache.clone();
    }
    #[cfg(feature = "ech")]
    if let Some(ech) = ech_server.clone() {
        sc = sc.with_ech_server(ech);
    }
    if let Some(g) = preferred_key_exchange_group {
        sc = sc.with_preferred_key_exchange_group(g);
    }
    if let Some(groups) = key_exchange_groups {
        // Fail closed on a restriction naming nothing the engine implements
        // (see `Config::key_exchange_groups`); every public `NamedGroup` is
        // implemented, so only the empty list can trip this.
        if groups.is_empty() {
            return Err(Error::HandshakeFailure);
        }
        sc = sc.with_groups(groups.iter().map(|g| g.to_wire()).collect());
    }
    if let Some(list) = cipher_suites {
        // The server's accept-set and preference order (see
        // `Config::cipher_suites`); fail closed like the client when nothing
        // usable is left, rather than widening back to the full set.
        let supported: Vec<super::codec::CipherSuite> = super::crypto::supported_suites()
            .iter()
            .map(|s| s.suite)
            .collect();
        sc = sc.with_cipher_suites(super::conn::select_offered_suites(
            &Some(list.to_vec()),
            &supported,
        )?);
    }
    sc = sc.with_client_cipher_order(!prefer_server_cipher_order);
    if let Some(t) = verification_time {
        sc = sc.with_verification_time(t.clone());
    }
    sc.key_log = key_log.clone();
    Ok(sc)
}

/// Every cipher suite the TLS 1.2 server engine can negotiate: the AEAD
/// suites, then (with `tls-legacy`) the CBC suites of the legacy versions.
fn tls12_server_suites() -> Vec<super::codec::CipherSuite> {
    #[allow(unused_mut)]
    let mut suites: Vec<super::codec::CipherSuite> =
        super::conn::SUITES_12.iter().map(|s| s.suite).collect();
    #[cfg(feature = "tls-legacy")]
    suites.extend(
        super::crypto::cbc_rec::LEGACY_CBC_SUITES
            .iter()
            .map(|s| s.suite),
    );
    suites
}

/// Whether a [`Config::cipher_suites`] restriction leaves the server a
/// TLS 1.3 suite (`None` — no restriction — always does).
fn restriction_allows_tls13(list: Option<&[u16]>) -> bool {
    list.is_none_or(|l| {
        super::crypto::supported_suites()
            .iter()
            .any(|s| l.contains(&s.suite.0))
    })
}

/// Whether a [`Config::cipher_suites`] restriction leaves the server a suite
/// the TLS 1.2 engine implements.
fn restriction_allows_tls12(list: Option<&[u16]>) -> bool {
    list.is_none_or(|l| tls12_server_suites().iter().any(|s| l.contains(&s.0)))
}

fn build_tls13_server(cfg: &Config) -> Result<super::conn::ServerConnection<ConfigRng>, Error> {
    let sc = tls13_server_config(cfg, Tls13Transport::Tls)?;
    Ok(super::conn::ServerConnection::new(sc, config_rng(cfg)?))
}

fn build_tls12_server(cfg: &Config) -> Result<super::conn::ServerConnection12<ConfigRng>, Error> {
    let sc = tls12_server_config(cfg)?;
    Ok(super::conn::ServerConnection12::new(sc, config_rng(cfg)?))
}

/// The TLS 1.2 engine configuration for a server built from `cfg`.
fn tls12_server_config(cfg: &Config) -> Result<super::conn::ServerConfig12, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        renegotiation,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        #[cfg(feature = "cert-compression")]
        cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        own_cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        cert_compression_cache,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ServerOpts {
        client_auth,
        prefer_server_cipher_order,
        stapled_crl,
        stapled_ocsp_response,
        ticket_key,
        max_early_data_size,
        #[cfg(feature = "std")]
        replay_window,
        expected_client_raw_public_keys,
        preferred_key_exchange_group,
        #[cfg(feature = "ech")]
        ech_server,
    } = parts.server;
    // Inert on the TLS 1.2 engine (see the `Config` field docs): a server's
    // trust anchors for mTLS come from `client_auth`; there is no per-cert
    // extension slot for a stapled CRL, no 0-RTT, no RFC 8879 compression,
    // no ECH and no HelloRetryRequest group preference (the 1.2 engine
    // negotiates from its own fixed group list). `rng` is drawn through
    // `config_rng`, `signer` through `Connection::drive`.
    // The PSK key-exchange modes and external PSKs are TLS 1.3 mechanisms
    // (RFC 8446 §4.2.9, §4.2.11); RFC 5077 tickets have no such modes.
    let _ = (
        roots,
        stapled_crl,
        max_early_data_size,
        preferred_key_exchange_group,
        key_exchange_groups,
        rng,
        signer,
        psk_modes,
        external_psks,
    );
    #[cfg(feature = "std")]
    let _ = replay_window;
    #[cfg(feature = "cert-compression")]
    let _ = (
        cert_compression_algorithms,
        own_cert_compression_algorithms,
        cert_compression_cache,
    );
    #[cfg(feature = "ech")]
    let _ = ech_server;
    #[cfg(not(feature = "tls-legacy"))]
    let _ = min_version;

    let id = identity.ok_or(Error::InappropriateState)?;
    let chain = id.cert_chain.clone();
    let mut sc = id
        .key
        .try_into_server_config_12(chain)
        .ok_or(Error::UnsupportedVersion)?;
    // RFC 8446 §4.1.3 downgrade sentinel: only set it when this deployment is
    // actually TLS-1.3-capable (a version-spanning server). A pinned `max=1.2`
    // server must not, or 1.3-capable clients would abort — and neither must
    // a server whose `cipher_suites` leave it no TLS 1.3 suite.
    sc = sc.with_supports_tls13(
        max_version == ProtocolVersion::TLSv1_3 && restriction_allows_tls13(cipher_suites),
    );
    sc.certificate_verifier = certificate_verifier.clone();
    if let Some(list) = cipher_suites {
        // The accept-set and preference order (see `Config::cipher_suites`);
        // fail closed when it names nothing this engine implements.
        sc = sc.with_cipher_suites(super::conn::select_offered_suites(
            &Some(list.to_vec()),
            &tls12_server_suites(),
        )?);
    }
    sc = sc.with_client_cipher_order(!prefer_server_cipher_order);
    if !alpn_protocols.is_empty() {
        sc = sc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        sc = sc.with_crls(crls.clone_store());
    }
    if let Some(rsl) = record_size_limit {
        sc = sc.with_record_size_limit(rsl);
    }
    if let Some(ca) = client_auth {
        sc = sc.with_client_auth(ca.roots.clone_store(), ca.required);
    }
    if let Some(tk) = ticket_key {
        sc = sc.with_ticket_key(*tk.as_bytes());
    }
    if let Some(ocsp) = stapled_ocsp_response {
        sc = sc.with_stapled_ocsp_response(ocsp.to_vec());
    }
    sc = sc.with_signature_policy(signature_policy.clone());
    sc = sc.with_require_ems(require_extended_master_secret);
    sc.renegotiation = renegotiation.clone();
    if let Some(t) = verification_time {
        sc = sc.with_verification_time(t.clone());
    }
    // RFC 7250 raw public keys, forwarded exactly as to the TLS 1.3 engine.
    sc = sc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    sc = sc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    if let Some(spki) = raw_public_key_spki {
        sc = sc.with_raw_public_key_spki(spki.to_vec());
    }
    for spki in expected_client_raw_public_keys {
        sc = sc.add_expected_client_raw_public_key(spki.clone());
    }
    sc.key_log = key_log.clone();
    #[cfg(feature = "tls-legacy")]
    {
        sc = sc.with_min_version(min_version);
        // The 1.2 engine caps at TLS 1.2; only propagate a lower max so a
        // legacy-only server answers a 1.2 client with its configured maximum.
        if max_version.as_u16() < ProtocolVersion::TLSv1_2.as_u16() {
            sc = sc.with_max_version(max_version);
        }
    }
    Ok(sc)
}

/// The `Config` options a DTLS client engine consumes, checked once for both
/// DTLS versions by [`dtls_client_opts`].
#[cfg(feature = "dtls")]
struct DtlsClientOpts<'a> {
    roots: &'a super::pki::RootCertStore,
    identity: Option<&'a super::config::Identity>,
    server_name: &'a str,
    verify_certificates: bool,
    crls: &'a super::pki::CrlStore,
    verification_time: Option<&'a crate::x509::Time>,
    signature_policy: &'a crate::signature_registry::SignaturePolicy,
    key_log: &'a Option<alloc::sync::Arc<dyn super::keylog::KeyLog>>,
    cipher_suites: Option<&'a [u16]>,
    alpn_protocols: &'a [Vec<u8>],
    require_extended_master_secret: bool,
    max_record_size: usize,
    key_exchange_groups: Option<&'a [NamedGroup]>,
    key_shares: Option<&'a [NamedGroup]>,
    connection_id: Option<Vec<u8>>,
    resumption: &'a Option<ResumptionSession>,
    psk_modes: &'a [super::psk::PskKeyExchangeMode],
}

/// Takes `cfg` apart for a DTLS client and refuses, with
/// [`Error::InappropriateState`], any option the DTLS engines cannot honour
/// where ignoring it would weaken what the caller asked for: ECH (the server
/// name would go out in the clear), a `record_size_limit` (RFC 8449 is not
/// implemented over DTLS), and RFC 7250 raw public keys (a pinned raw key
/// with `verify_certificates` off would leave the peer entirely
/// unauthenticated). This mirrors the fail-closed posture of the cookie
/// check in the server builders. A client identity is presented when the
/// server asks for one, as over TLS.
#[cfg(feature = "dtls")]
fn dtls_client_opts(cfg: &Config) -> Result<DtlsClientOpts<'_>, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        renegotiation,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        #[cfg(feature = "cert-compression")]
        cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        own_cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        cert_compression_cache,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ClientOpts {
        server_name,
        verify_certificates,
        key_shares,
        expected_raw_public_keys,
        #[cfg(feature = "ech")]
        ech,
        resumption,
    } = parts.client;
    let DtlsOpts {
        cookie_secret,
        previous_cookie_secret,
        require_cookie,
        max_record_size,
        peer_address,
        connection_id,
    } = parts.dtls;
    // Inert on a DTLS client: the version pair chose the engine; the cookie
    // knobs and the peer address are server-side; `rng` is drawn through
    // `config_rng` and `signer` through `Connection::drive` (a signer without
    // an identity is impossible — `ConfigBuilder::private_key` sets both, and
    // an identity is refused below); a DTLS 1.3 session resumes by PSK
    // (`resumption`, forwarded below and matched to the `Dtls13` variant in
    // `build_dtls13_client`, which also honours `psk_modes`: the DTLS 1.3
    // engine resumes with `psk_dhe_ke` only). RFC 8879 certificate
    // compression is not implemented over DTLS: the advertisement is not
    // sent, and the peer's certificate arrives uncompressed.
    // The DTLS engines do not renegotiate: a DTLS 1.2 peer's request is
    // declined (RFC 5746 §4.2 / §4.4), as with renegotiation disabled.
    let _ = (
        min_version,
        max_version,
        renegotiation,
        cookie_secret,
        previous_cookie_secret,
        require_cookie,
        peer_address,
        rng,
        signer,
    );
    #[cfg(feature = "cert-compression")]
    let _ = (
        cert_compression_algorithms,
        own_cert_compression_algorithms,
        cert_compression_cache,
    );

    // Fail closed (see the doc comment above).
    #[cfg(feature = "ech")]
    if ech.is_some() {
        return Err(Error::InappropriateState);
    }
    // External PSKs are not implemented over DTLS: a caller that
    // provisioned one expects a PSK-authenticated handshake, which a
    // silent certificate handshake is not.
    if !external_psks.is_empty() {
        return Err(Error::InappropriateState);
    }
    // A certificate verifier is a security check: refuse rather than skip
    // it on engines that do not run it.
    if certificate_verifier.is_some() {
        return Err(Error::InappropriateState);
    }
    if record_size_limit.is_some() {
        return Err(Error::InappropriateState);
    }
    if server_cert_type_preference != [0]
        || client_cert_type_preference != [0]
        || raw_public_key_spki.is_some()
        || !expected_raw_public_keys.is_empty()
    {
        return Err(Error::InappropriateState);
    }
    let server_name = resolve_server_name(server_name, verify_certificates)?;
    let connection_id = resolve_connection_id(cfg, connection_id)?;
    Ok(DtlsClientOpts {
        roots,
        identity,
        server_name,
        verify_certificates,
        crls,
        verification_time,
        signature_policy,
        key_log,
        cipher_suites,
        alpn_protocols,
        require_extended_master_secret,
        max_record_size,
        key_exchange_groups,
        key_shares,
        connection_id,
        resumption,
        psk_modes,
    })
}

/// The connection ID this endpoint will receive under
/// ([`Config::connection_id`]): a fixed value checked against
/// [`crate::dtls::MAX_LOCAL_CID_LEN`], or one of the requested length drawn
/// from the config's entropy source — per connection, so a server routing
/// by CID never hands two connections the same one. A length the record
/// layer would not accept fails closed with [`Error::InappropriateState`]
/// rather than silently negotiating no CID.
#[cfg(feature = "dtls")]
fn resolve_connection_id(
    cfg: &Config,
    cid: Option<&super::config::ConnectionId>,
) -> Result<Option<Vec<u8>>, Error> {
    use crate::dtls::MAX_LOCAL_CID_LEN;
    match cid {
        None => Ok(None),
        Some(super::config::ConnectionId::Fixed(v)) => {
            if v.len() > MAX_LOCAL_CID_LEN {
                return Err(Error::InappropriateState);
            }
            Ok(Some(v.clone()))
        }
        Some(super::config::ConnectionId::Random(len)) => {
            if *len == 0 || *len > MAX_LOCAL_CID_LEN {
                return Err(Error::InappropriateState);
            }
            let mut v = alloc::vec![0u8; *len];
            config_rng(cfg)?.fill_bytes(&mut v);
            Ok(Some(v))
        }
        // `ConnectionId` is `#[non_exhaustive]`; nothing else exists today.
        #[allow(unreachable_patterns)]
        Some(_) => Err(Error::InappropriateState),
    }
}

/// Applies a [`Config::key_exchange_groups`] restriction to a DTLS
/// engine's group list: keeps the groups the engine implements that the
/// caller listed, in the caller's order, and fails closed with
/// [`Error::HandshakeFailure`] when nothing is left (an empty list, or one
/// naming only groups this engine lacks — the DTLS 1.2 engines have no
/// ML-KEM hybrid), exactly as the TLS engines do. Without a restriction
/// the engine keeps its `defaults`, which may be narrower than `supported`
/// (the DTLS 1.3 engines implement the RFC 7919 FFDHE groups but only use
/// them when listed).
#[cfg(feature = "dtls")]
fn restrict_dtls_groups(
    defaults: &[super::codec::NamedGroup],
    supported: &[super::codec::NamedGroup],
    wanted: Option<&[NamedGroup]>,
) -> Result<Vec<super::codec::NamedGroup>, Error> {
    let Some(wanted) = wanted else {
        return Ok(defaults.to_vec());
    };
    let mut picked: Vec<super::codec::NamedGroup> = Vec::new();
    for g in wanted {
        let w = g.to_wire();
        if supported.contains(&w) && !picked.contains(&w) {
            picked.push(w);
        }
    }
    if picked.is_empty() {
        return Err(Error::HandshakeFailure);
    }
    Ok(picked)
}

/// Applies a [`Config::cipher_suites`] restriction to a DTLS engine's
/// supported suite list: keeps the engine's suites that the caller listed, in
/// the caller's order, and fails closed with
/// [`Error::NoUsableCipherSuites`] when nothing is left — exactly as the TLS
/// engines do — so a typo'd list cannot silently re-enable every suite.
#[cfg(feature = "dtls")]
fn restrict_dtls_cipher_suites(
    supported: Vec<super::codec::CipherSuite>,
    wanted: Option<&[u16]>,
) -> Result<Vec<super::codec::CipherSuite>, Error> {
    let Some(wanted) = wanted else {
        return Ok(supported);
    };
    let mut picked: Vec<super::codec::CipherSuite> = Vec::new();
    for &id in wanted {
        if let Some(s) = supported.iter().find(|s| s.0 == id)
            && !picked.contains(s)
        {
            picked.push(*s);
        }
    }
    if picked.is_empty() {
        return Err(Error::NoUsableCipherSuites);
    }
    Ok(picked)
}

#[cfg(feature = "dtls")]
fn build_dtls12_client(cfg: &Config) -> Result<crate::dtls::DtlsClientConnection12, Error> {
    let DtlsClientOpts {
        roots,
        identity,
        server_name,
        verify_certificates,
        crls,
        verification_time,
        signature_policy,
        key_log,
        cipher_suites,
        alpn_protocols,
        require_extended_master_secret,
        max_record_size,
        key_exchange_groups,
        key_shares,
        connection_id,
        resumption,
        psk_modes,
    } = dtls_client_opts(cfg)?;
    // DTLS 1.2 fragments handshake records at a fixed 1100 bytes (see
    // `Config::max_record_size`) and has no key shares; `psk_modes` is a
    // TLS 1.3 extension (RFC 8446 §4.2.9) with no DTLS 1.2 counterpart.
    let _ = (max_record_size, key_shares, psk_modes);

    let mut dc = crate::dtls::ClientConfig12Internal::new(roots.clone_store(), server_name)
        .with_require_ems(require_extended_master_secret)
        .with_alpn(alpn_protocols.to_vec());
    if let Some(id) = identity {
        // The DTLS 1.2 client signs its `CertificateVerify` in-process, like
        // the TLS 1.2 client: an external signer is refused up front rather
        // than left to fail the handshake when the server asks for the
        // certificate.
        if matches!(id.key, super::config::SigningKey::External { .. }) {
            return Err(Error::InappropriateState);
        }
        if let Some(cc) = client_cert_from_signing(id) {
            dc = dc.with_client_cert(cc);
        }
    }
    if !verify_certificates {
        dc = dc.without_certificate_verification();
    }
    if !crls.is_empty() {
        dc = dc.with_crls(crls.clone_store());
    }
    if let Some(t) = verification_time {
        dc = dc.with_verification_time(t.clone());
    }
    dc = dc.with_signature_policy(signature_policy.clone());
    dc.cipher_suites = restrict_dtls_cipher_suites(dc.cipher_suites, cipher_suites)?;
    dc.groups = restrict_dtls_groups(&dc.groups, &dc.groups, key_exchange_groups)?;
    dc.key_log = key_log.clone();
    dc.connection_id = connection_id;
    // RFC 5077 ticket resumption from a stored DTLS 1.2 session; any other
    // protocol's session is ignored (the "wrong version is inert" rule).
    if let Some(ResumptionSession(ResumptionSessionKind::Dtls12(s))) = resumption {
        dc.session = Some(s.clone());
    }
    crate::dtls::DtlsClientConnection12::try_new(dc, Vec::new(), &mut config_rng(cfg)?)
}

#[cfg(feature = "dtls")]
fn build_dtls13_client(cfg: &Config) -> Result<crate::dtls::DtlsClientConnection13, Error> {
    let DtlsClientOpts {
        roots,
        identity,
        server_name,
        verify_certificates,
        crls,
        verification_time,
        signature_policy,
        key_log,
        cipher_suites,
        alpn_protocols,
        require_extended_master_secret,
        max_record_size,
        key_exchange_groups,
        key_shares,
        connection_id,
        resumption,
        psk_modes,
    } = dtls_client_opts(cfg)?;
    // EMS is a TLS 1.2 mechanism (DTLS 1.3 binds every secret to the
    // transcript).
    let _ = require_extended_master_secret;

    let mut dc = crate::dtls::ClientConfig13Internal::new(roots.clone_store(), server_name);
    if let Some(cc) = identity.and_then(client_cert_from_signing) {
        dc = dc.with_client_cert(cc);
    }
    if !verify_certificates {
        dc = dc.without_certificate_verification();
    }
    if !crls.is_empty() {
        dc = dc.with_crls(crls.clone_store());
    }
    if let Some(t) = verification_time {
        dc = dc.with_verification_time(t.clone());
    }
    dc = dc.with_signature_policy(alloc::sync::Arc::new(signature_policy.clone()));
    dc.cipher_suites = restrict_dtls_cipher_suites(dc.cipher_suites, cipher_suites)?;
    dc.groups = restrict_dtls_groups(
        &dc.groups,
        &super::conn::SUPPORTED_GROUPS,
        key_exchange_groups,
    )?;
    // `key_shares` narrows the shares, never the offer: a group listed here
    // but not offered is simply ignored, and a list naming none of the
    // offered groups sends no share at all (the server then asks for one).
    if let Some(shares) = key_shares {
        dc.key_share_groups = Some(shares.iter().map(|g| g.to_wire()).collect());
    }
    dc.alpn_protocols = alpn_protocols.to_vec();
    dc.max_record_size = max_record_size;
    dc.key_log = key_log.clone();
    dc.connection_id = connection_id;
    // RFC 8446 §2.2 PSK resumption from a stored DTLS 1.3 session. The
    // variant keeps sessions single-protocol: a TLS or DTLS 1.2 session
    // offered here is ignored (its keys would not match — RFC 9147 §5.9).
    // `psk_modes` (RFC 8446 §4.2.9): the DTLS 1.3 engine resumes with
    // `psk_dhe_ke` only, so a configuration that excludes it offers none.
    if let Some(ResumptionSession(ResumptionSessionKind::Dtls13(s))) = resumption
        && psk_modes.contains(&super::psk::PskKeyExchangeMode::PskDheKe)
    {
        dc.session = Some(s.clone());
    }
    crate::dtls::DtlsClientConnection13::try_new(dc, Vec::new(), &mut config_rng(cfg)?)
}

/// The `Config` options a DTLS server engine consumes, checked once for both
/// DTLS versions by [`dtls_server_opts`].
#[cfg(feature = "dtls")]
struct DtlsServerOpts<'a> {
    identity: &'a super::config::Identity,
    client_auth: Option<&'a super::config::ClientAuth>,
    cipher_suites: Option<&'a [u16]>,
    prefer_server_cipher_order: bool,
    crls: &'a super::pki::CrlStore,
    verification_time: Option<&'a crate::x509::Time>,
    cookie_secret: Option<&'a super::secret::Secret32>,
    previous_cookie_secret: Option<&'a super::secret::Secret32>,
    require_cookie: bool,
    peer_address: &'a [u8],
    key_log: &'a Option<alloc::sync::Arc<dyn super::keylog::KeyLog>>,
    signature_policy: &'a crate::signature_registry::SignaturePolicy,
    alpn_protocols: &'a [Vec<u8>],
    require_extended_master_secret: bool,
    max_record_size: usize,
    key_exchange_groups: Option<&'a [NamedGroup]>,
    connection_id: Option<Vec<u8>>,
    /// Session-ticket key: RFC 8446 §4.6.1 tickets on the DTLS 1.3 server,
    /// RFC 5077 tickets on the DTLS 1.2 server.
    ticket_key: Option<&'a super::secret::Secret32>,
    /// `psk_modes` allows `psk_dhe_ke`, the only DTLS 1.3 PSK mode
    /// (RFC 8446 §4.2.9); without it the DTLS 1.3 server resumes nothing
    /// and issues no ticket. Inert on DTLS 1.2.
    psk_dhe_ke: bool,
    max_early_data_size: u32,
    #[cfg(feature = "std")]
    replay_window: Option<&'a super::conn::ReplayWindow>,
}

/// Takes `cfg` apart for a DTLS server, failing closed on what the DTLS
/// engines cannot honour:
///
/// * a cookie-requiring server with no `cookie_secret` —
///   [`Error::InappropriateState`]. RFC 6347 §4.2.1 / RFC 9147 §5.1: the
///   cookie exchange defeats blind amplification attacks; silently disabling
///   it under a misconfiguration is the 50-100x DoS amplification vector, so
///   the operator must make a deliberate choice (`ConfigBuilder::no_cookie`);
/// * ECH, a `record_size_limit`, or RFC 7250 raw public keys /
///   certificate-type preferences — [`Error::InappropriateState`], as in
///   [`dtls_client_opts`].
#[cfg(feature = "dtls")]
fn dtls_server_opts(cfg: &Config) -> Result<DtlsServerOpts<'_>, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        renegotiation,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        #[cfg(feature = "cert-compression")]
        cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        own_cert_compression_algorithms,
        #[cfg(feature = "cert-compression")]
        cert_compression_cache,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ServerOpts {
        client_auth,
        prefer_server_cipher_order,
        stapled_crl,
        stapled_ocsp_response,
        ticket_key,
        max_early_data_size,
        #[cfg(feature = "std")]
        replay_window,
        expected_client_raw_public_keys,
        preferred_key_exchange_group,
        #[cfg(feature = "ech")]
        ech_server,
    } = parts.server;
    let DtlsOpts {
        cookie_secret,
        previous_cookie_secret,
        require_cookie,
        max_record_size,
        peer_address,
        connection_id,
    } = parts.dtls;
    // Inert on a DTLS server (see the `Config` docs): the version pair chose
    // the engine; a server's trust anchors for mTLS come from `client_auth`,
    // not `roots`; the DTLS 1.3 server issues RFC 8446 §4.6.1 tickets and
    // accepts 0-RTT — unless its clock is a pinned `verification_time`,
    // under which it neither advertises nor accepts early data — (so
    // `ticket_key`, `max_early_data_size` and `replay_window` are
    // forwarded; the DTLS 1.2 server issues RFC 5077 tickets under the
    // same key); the servers staple nothing, do not
    // compress certificates and take no `preferred_key_exchange_group`
    // (`key_exchange_groups` orders the accept-set instead). `rng` is drawn
    // through `config_rng` and `signer` through `Connection::drive`.
    // The DTLS engines do not renegotiate: a DTLS 1.2 client's request is
    // declined, as with renegotiation disabled.
    let _ = (
        min_version,
        max_version,
        renegotiation,
        roots,
        stapled_crl,
        stapled_ocsp_response,
        preferred_key_exchange_group,
        rng,
        signer,
    );
    #[cfg(feature = "cert-compression")]
    let _ = (
        cert_compression_algorithms,
        own_cert_compression_algorithms,
        cert_compression_cache,
    );

    let identity = identity.ok_or(Error::InappropriateState)?;
    // External PSKs are not implemented over DTLS (the engines resume only
    // their own tickets): refuse rather than run a certificate handshake
    // the caller did not ask for.
    if !external_psks.is_empty() {
        return Err(Error::InappropriateState);
    }
    // Nor is a certificate verifier, which must not be skipped silently.
    if certificate_verifier.is_some() {
        return Err(Error::InappropriateState);
    }
    #[cfg(feature = "ech")]
    if ech_server.is_some() {
        return Err(Error::InappropriateState);
    }
    if require_cookie && cookie_secret.is_none() {
        return Err(Error::InappropriateState);
    }
    if record_size_limit.is_some()
        || server_cert_type_preference != [0]
        || client_cert_type_preference != [0]
        || raw_public_key_spki.is_some()
        || !expected_client_raw_public_keys.is_empty()
    {
        return Err(Error::InappropriateState);
    }
    let connection_id = resolve_connection_id(cfg, connection_id)?;
    Ok(DtlsServerOpts {
        identity,
        client_auth,
        cipher_suites,
        prefer_server_cipher_order,
        crls,
        verification_time,
        cookie_secret,
        previous_cookie_secret,
        require_cookie,
        peer_address,
        key_log,
        signature_policy,
        alpn_protocols,
        require_extended_master_secret,
        max_record_size,
        key_exchange_groups,
        connection_id,
        ticket_key,
        psk_dhe_ke: psk_modes.contains(&super::psk::PskKeyExchangeMode::PskDheKe),
        max_early_data_size,
        #[cfg(feature = "std")]
        replay_window,
    })
}

#[cfg(feature = "dtls")]
fn build_dtls12_server(
    cfg: &Config,
) -> Result<crate::dtls::DtlsServerConnection12<ConfigRng>, Error> {
    let DtlsServerOpts {
        identity,
        client_auth,
        cipher_suites,
        prefer_server_cipher_order,
        crls,
        verification_time,
        cookie_secret,
        previous_cookie_secret,
        require_cookie,
        peer_address,
        key_log,
        signature_policy,
        alpn_protocols,
        require_extended_master_secret,
        max_record_size,
        key_exchange_groups,
        connection_id,
        ticket_key,
        psk_dhe_ke,
        max_early_data_size,
        #[cfg(feature = "std")]
        replay_window,
    } = dtls_server_opts(cfg)?;
    // DTLS 1.2 fragments at a fixed 1100 bytes and has no early data, so the
    // 0-RTT knobs are inert; see the `Config` docs. `psk_modes` is a TLS 1.3
    // extension (RFC 8446 §4.2.9).
    let _ = (max_record_size, max_early_data_size, psk_dhe_ke);
    #[cfg(feature = "std")]
    let _ = replay_window;

    let chain = identity.cert_chain.clone();
    let mut sc = match &identity.key {
        super::config::SigningKey::Ecdsa(k) => {
            crate::dtls::ServerConfig12Internal::with_ecdsa(chain, k.clone())
        }
        super::config::SigningKey::Rsa(k) => {
            crate::dtls::ServerConfig12Internal::with_rsa(chain, k.clone())
        }
        super::config::SigningKey::Ed25519(k) => {
            crate::dtls::ServerConfig12Internal::with_ed25519(chain, k.clone())
        }
        super::config::SigningKey::Ed448(k) => {
            crate::dtls::ServerConfig12Internal::with_ed448(chain, k.clone())
        }
        super::config::SigningKey::External { schemes } => {
            crate::dtls::ServerConfig12Internal::with_external(chain, schemes.clone())
        }
        // DTLS 1.2 mirrors TLS 1.2's scope: RSA, ECDSA and EdDSA (RFC 8422).
        // Nothing specifies ML-DSA for that version.
        #[cfg(feature = "mldsa")]
        super::config::SigningKey::MlDsa44(_)
        | super::config::SigningKey::MlDsa65(_)
        | super::config::SigningKey::MlDsa87(_) => return Err(Error::UnsupportedVersion),
    };
    if let Some(secret) = cookie_secret {
        sc = sc.with_cookie_secret(*secret.as_bytes());
    }
    if let Some(previous) = previous_cookie_secret {
        sc = sc.with_previous_cookie_secret(*previous.as_bytes());
    }
    if !require_cookie {
        sc = sc.require_cookie_exchange(false);
    }
    sc = sc.with_require_ems(require_extended_master_secret);
    sc = sc.with_alpn(alpn_protocols.to_vec());
    let groups = restrict_dtls_groups(&sc.groups, &sc.groups, key_exchange_groups)?;
    sc = sc.with_groups(groups);
    if cipher_suites.is_some() {
        let supported = super::conn::SUITES_12.iter().map(|s| s.suite).collect();
        sc.cipher_suites = restrict_dtls_cipher_suites(supported, cipher_suites)?;
    }
    sc.prefer_client_order = !prefer_server_cipher_order;
    sc = sc.with_signature_policy(signature_policy.clone());
    if let Some(ca) = client_auth {
        sc = sc.with_client_auth(ca.roots.clone_store(), ca.required);
    }
    if !crls.is_empty() {
        sc.crls = crls.clone_store();
    }
    sc.verification_time = verification_time.cloned();
    sc.key_log = key_log.clone();
    sc = sc.with_connection_id(connection_id);
    // RFC 5077 session tickets: issued and accepted only under a ticket key;
    // their clock is `verification_time` (else the system clock).
    if let Some(tk) = ticket_key {
        sc = sc.with_ticket_key(*tk.as_bytes());
    }
    if let Some(t) = verification_time {
        sc = sc.with_verification_time(t.clone());
    }
    Ok(crate::dtls::DtlsServerConnection12::new(
        alloc::sync::Arc::new(sc),
        peer_address.to_vec(),
        config_rng(cfg)?,
    ))
}

#[cfg(feature = "dtls")]
fn build_dtls13_server(
    cfg: &Config,
) -> Result<crate::dtls::DtlsServerConnection13<ConfigRng>, Error> {
    let DtlsServerOpts {
        identity,
        client_auth,
        cipher_suites,
        prefer_server_cipher_order,
        crls,
        verification_time,
        cookie_secret,
        previous_cookie_secret,
        require_cookie,
        peer_address,
        key_log,
        signature_policy,
        alpn_protocols,
        require_extended_master_secret,
        max_record_size,
        key_exchange_groups,
        connection_id,
        ticket_key,
        psk_dhe_ke,
        max_early_data_size,
        #[cfg(feature = "std")]
        replay_window,
    } = dtls_server_opts(cfg)?;
    // EMS is a TLS 1.2 mechanism; see the `Config` docs.
    let _ = require_extended_master_secret;

    let chain = identity.cert_chain.clone();
    let server_key = identity.key.to_server_key_13();
    let mut sc = crate::dtls::ServerConfig13Internal::with_signing_key(chain, server_key);
    if let Some(secret) = cookie_secret {
        sc = sc.with_cookie_secret(*secret.as_bytes());
    }
    if let Some(previous) = previous_cookie_secret {
        sc = sc.with_previous_cookie_secret(*previous.as_bytes());
    }
    if !require_cookie {
        sc = sc.with_no_cookie();
    }
    sc.max_record_size = max_record_size;
    sc.alpn_protocols = alpn_protocols.to_vec();
    sc.groups = restrict_dtls_groups(
        &sc.groups,
        &super::conn::SUPPORTED_GROUPS,
        key_exchange_groups,
    )?;
    if cipher_suites.is_some() {
        let supported = super::crypto::supported_suites()
            .iter()
            .map(|s| s.suite)
            .collect();
        sc.cipher_suites = restrict_dtls_cipher_suites(supported, cipher_suites)?;
    }
    sc.prefer_client_order = !prefer_server_cipher_order;
    sc.signature_policy = alloc::sync::Arc::new(signature_policy.clone());
    if let Some(ca) = client_auth {
        sc = sc.with_client_auth(ca.roots.clone_store(), ca.required);
    }
    if !crls.is_empty() {
        sc.crls = crls.clone_store();
    }
    sc.verification_time = verification_time.cloned();
    sc.key_log = key_log.clone();
    sc.connection_id = connection_id;
    // RFC 8446 §4.6.1 session tickets, RFC 8446 §4.2.10 0-RTT. The ticket
    // clock is `verification_time` (else the system clock, inside the
    // engine); without it — or without `psk_dhe_ke` among `psk_modes` —
    // no ticket is issued or accepted.
    if let Some(tk) = ticket_key.filter(|_| psk_dhe_ke) {
        sc = sc.with_ticket_key(*tk.as_bytes());
        if max_early_data_size > 0 {
            sc = sc.with_max_early_data(max_early_data_size);
        }
        #[cfg(feature = "std")]
        if let Some(rw) = replay_window {
            sc = sc.with_replay_window(rw.clone());
        }
    }
    if let Some(t) = verification_time {
        sc = sc.with_verification_time(t.clone());
    }
    Ok(crate::dtls::DtlsServerConnection13::new(
        alloc::sync::Arc::new(sc),
        peer_address.to_vec(),
        config_rng(cfg)?,
    ))
}

/// The TLS 1.3 / TLS 1.2 client-certificate config for `id`'s chain and
/// signing key (mTLS). Shared with the QUIC client adapter.
pub(crate) fn client_cert_from_signing(
    id: &super::config::Identity,
) -> Option<super::conn::ClientCertConfig> {
    Some(match &id.key {
        super::config::SigningKey::Rsa(k) => {
            super::conn::ClientCertConfig::with_rsa(id.cert_chain.clone(), k.clone())
        }
        super::config::SigningKey::Ecdsa(k) => {
            super::conn::ClientCertConfig::with_ecdsa(id.cert_chain.clone(), k.clone())
        }
        super::config::SigningKey::Ed25519(k) => {
            super::conn::ClientCertConfig::with_ed25519(id.cert_chain.clone(), k.clone())
        }
        super::config::SigningKey::Ed448(k) => {
            super::conn::ClientCertConfig::with_ed448(id.cert_chain.clone(), k.clone())
        }
        #[cfg(feature = "mldsa")]
        super::config::SigningKey::MlDsa44(k) => {
            super::conn::ClientCertConfig::with_mldsa44(id.cert_chain.clone(), k.clone())
        }
        #[cfg(feature = "mldsa")]
        super::config::SigningKey::MlDsa65(k) => {
            super::conn::ClientCertConfig::with_mldsa65(id.cert_chain.clone(), k.clone())
        }
        #[cfg(feature = "mldsa")]
        super::config::SigningKey::MlDsa87(k) => {
            super::conn::ClientCertConfig::with_mldsa87(id.cert_chain.clone(), k.clone())
        }
        super::config::SigningKey::External { schemes } => {
            super::conn::ClientCertConfig::with_external(id.cert_chain.clone(), schemes.clone())
        }
    })
}

// The `Connection` loopback harness seeds its configs from `rng::OsRng` and
// the external-signer cases model a device over unix fds, so the suite as a
// whole needs `std`. The engine itself does not.
#[cfg(all(test, feature = "std"))]
mod tests {
    use super::super::config::EntropySource;
    use super::*;
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::tls::AlertDescription;
    #[cfg(feature = "dtls")]
    use crate::tls::RootCertStore;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    /// Build a minimal DTLS server [`Config`] (P-256 ECDSA leaf, self-signed)
    /// with `require_cookie` defaulted to true and `cookie_secret = None`.
    #[cfg(feature = "dtls")]
    fn dtls_server_cfg_without_cookie_secret(max_version: ProtocolVersion) -> Config {
        let mut rng = HmacDrbg::<Sha256>::new(b"h3-dtls-cookie", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("dtls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["dtls.example"],
        )
        .unwrap();
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(max_version, max_version)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .build()
    }

    /// Minimal TLS 1.3 server [`Config`] (P-256 ECDSA self-signed leaf for
    /// `tls.example`). With `with_tickets`, a ticket key is installed so the
    /// server issues `NewSessionTicket` (enabling resumption).
    fn tls13_server_cfg(with_tickets: bool) -> Config {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls13-conn-test", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        let mut b = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            );
        if with_tickets {
            b = b.ticket_key([0x5a; 32]);
        }
        b.build()
    }

    /// Matching TLS 1.3 client `Config` (verification off, SNI `tls.example`),
    /// optionally primed with a resumption session.
    fn tls13_client_cfg(session: Option<ResumptionSession>) -> Config {
        let mut b = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false);
        if let Some(s) = session {
            b = b.resumption_session(s);
        }
        b.build()
    }

    /// `Config::cipher_suites` used to be inert on the server, which then
    /// took the first suite of ITS built-in order the client offered — so a
    /// client that cannot narrow its offer (Apple's Network.framework sends
    /// both AES-GCM suites for either) could never be steered to
    /// AES-256-GCM. It is now the server's accept-set in server preference
    /// order (RFC 8446 §4.1.3: the suite is the server's choice among the
    /// client's), and fails closed like the client's.
    #[test]
    fn tls13_server_honours_cipher_suites_preference() {
        const AES_128: u16 = 0x1301;
        const AES_256: u16 = 0x1302;
        const CHACHA20: u16 = 0x1303;
        for (server_list, client_list, expect) in [
            // Server preference wins among what the client offered.
            (&[AES_256, AES_128][..], &[AES_128, AES_256][..], AES_256),
            (&[CHACHA20][..], &[AES_128, AES_256, CHACHA20][..], CHACHA20),
            // A suite the engine lacks is skipped, not a fallback to all.
            (&[0x1304, AES_256][..], &[AES_128, AES_256][..], AES_256),
        ] {
            let server_cfg = tls13_server_builder().cipher_suites(server_list).build();
            let client_cfg = tls13_client_builder().cipher_suites(client_list).build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert_eq!(
                server.negotiated_cipher_suite(),
                Some(expect),
                "{server_list:?}"
            );
            assert_eq!(client.negotiated_cipher_suite(), Some(expect));
        }

        // No overlap between the server's accept-set and the client's offer:
        // the handshake is refused, not widened.
        let server_cfg = tls13_server_builder().cipher_suites(&[AES_256]).build();
        let client_cfg = tls13_client_builder().cipher_suites(&[AES_128]).build();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let _ = client.handshake();
        let ch = client.pop().unwrap();
        assert!(matches!(server.feed(&ch), Err(Error::HandshakeFailure)));

        // A list naming nothing the engine implements fails at construction.
        let server_cfg = tls13_server_builder()
            .cipher_suites(&[0x1304, 0x0000])
            .build();
        assert!(matches!(
            Connection::server(&server_cfg),
            Err(Error::NoUsableCipherSuites)
        ));
    }

    /// The builder behind [`tls13_server_cfg`] (no ticket key), for tests
    /// that add options of their own.
    fn tls13_server_builder() -> super::super::ConfigBuilder {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls13-conn-test", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
    }

    /// The builder behind [`tls13_client_cfg`] (no session).
    fn tls13_client_builder() -> super::super::ConfigBuilder {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
    }

    /// Drive two public [`Connection`]s to a completed handshake and then pump
    /// a few extra rounds so post-handshake flights (e.g. NewSessionTicket)
    /// are delivered. Panics if the handshake stalls.
    fn drive_pair(client: &mut Connection, server: &mut Connection) {
        let mut completed = false;
        for _ in 0..64 {
            let _ = client.handshake();
            let c = client.pop().unwrap();
            if !c.is_empty() {
                server.feed(&c).unwrap();
            }
            let _ = server.handshake();
            let s = server.pop().unwrap();
            if !s.is_empty() {
                client.feed(&s).unwrap();
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                if completed {
                    return; // one extra round after completion flushed tickets
                }
                completed = true;
            }
        }
        if !completed {
            panic!("TLS 1.3 handshake did not complete");
        }
    }

    /// Server `Config` whose version range spans TLS 1.2 and 1.3 (the
    /// `Config::default` shape): `Connection::server` builds the deferred
    /// `ServerTlsAuto` engine. P-256 ECDSA self-signed leaf for `tls.example`.
    fn auto_server_cfg() -> Config {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-test", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .build()
    }

    /// TLS 1.2-only client `Config` (verification off, SNI `tls.example`).
    fn tls12_client_cfg() -> Config {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
            .server_name("tls.example")
            .verify_certificates(false)
            .build()
    }

    /// `ConfigBuilder::key_shares` narrows the first ClientHello's
    /// `key_share` list without narrowing `supported_groups`, so a server
    /// preferring another offered group gets it through a HelloRetryRequest.
    #[test]
    fn key_shares_limits_the_first_hello_and_hrr_recovers() {
        use crate::tls::NamedGroup;
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{ClientHello, ExtensionType};
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_shares(&[NamedGroup::X25519])
            .build();
        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.preferred_key_exchange_group = Some(NamedGroup::Secp256r1);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();

        let _ = client.handshake();
        let ch1 = client.pop().unwrap();
        // One plaintext handshake record: 5-byte record header, then the
        // 4-byte handshake header, then the ClientHello structure.
        let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
        let shares = ext::parse_client_key_shares(
            ext::find(&hello.extensions, ExtensionType::KEY_SHARE).expect("key_share"),
        )
        .expect("key shares");
        let groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
        assert_eq!(groups, [NamedGroup::X25519.to_wire()]);
        let supported = ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS)
            .expect("supported_groups");
        assert!(
            supported
                .windows(2)
                .any(|w| w == NamedGroup::Secp256r1.to_wire().0.to_be_bytes())
        );

        server.feed(&ch1).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }

    /// The negotiated-parameter accessors on a plain TLS 1.3 handshake, and
    /// the client's `psk_key_exchange_modes` advertisement earning a ticket.
    #[test]
    fn negotiated_parameters_of_a_fresh_handshake() {
        use crate::tls::NamedGroup;
        let client_cfg = tls13_client_cfg(None);
        let server_cfg = tls13_server_cfg(true);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        for c in [&client, &server] {
            assert_eq!(c.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
            // The client shares X25519MLKEM768 and the server prefers it.
            assert_eq!(c.negotiated_group(), Some(NamedGroup::X25519MlKem768));
            assert!(!c.hello_retry_request_used());
            assert!(!c.resumed());
            assert!(!c.early_data_offered());
            assert!(!c.early_data_accepted());
            assert!(!c.peer_raw_public_key());
            assert!(!c.own_raw_public_key());
            assert!(!c.record_size_limit_negotiated());
            assert_eq!((c.sent_key_updates(), c.peer_key_updates()), (0, 0));
        }
        assert!(client.peer_ocsp_response().is_none());
        // A session was issued (the ticket rides on drive_pair's extra round).
        assert!(client.take_session().is_some());
    }

    /// `ConfigBuilder::key_exchange_groups` on the client narrows both the
    /// `supported_groups` offer and the shares to the listed groups, in
    /// order; an empty list fails closed.
    #[test]
    fn key_exchange_groups_restricts_the_client_offer() {
        use crate::tls::NamedGroup;
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{ClientHello, ExtensionType};
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_exchange_groups(&[NamedGroup::Secp384r1, NamedGroup::X25519])
            .build();
        let mut client = Connection::client(&client_cfg).unwrap();
        let _ = client.handshake();
        let ch1 = client.pop().unwrap();
        let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
        let shares = ext::parse_client_key_shares(
            ext::find(&hello.extensions, ExtensionType::KEY_SHARE).expect("key_share"),
        )
        .expect("key shares");
        let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
        assert_eq!(
            share_groups,
            [
                NamedGroup::Secp384r1.to_wire(),
                NamedGroup::X25519.to_wire()
            ]
        );
        let supported = ext::parse_supported_groups(
            ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS)
                .expect("supported_groups"),
        )
        .expect("supported groups");
        assert_eq!(
            supported,
            [
                NamedGroup::Secp384r1.to_wire(),
                NamedGroup::X25519.to_wire()
            ]
        );
        // The server selects in its own order (X25519 over the client's
        // first share), and both agree.
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        server.feed(&ch1).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_group(), Some(NamedGroup::X25519));
        assert_eq!(server.negotiated_group(), Some(NamedGroup::X25519));

        let empty = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .key_exchange_groups(&[])
            .build();
        assert!(Connection::client(&empty).is_err());
    }

    /// `ConfigBuilder::key_exchange_groups` on the server selects in the
    /// server's order among the client's shares, and asks for a listed group
    /// the client only advertised through a HelloRetryRequest.
    #[test]
    fn server_key_exchange_groups_selects_and_retries() {
        use crate::tls::NamedGroup;
        // The default client shares X25519MLKEM768, X25519 and P-256; a
        // server preferring P-256 takes it although the client listed it
        // last among its shares.
        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.key_exchange_groups =
            Some(alloc::vec![NamedGroup::Secp256r1, NamedGroup::X25519]);
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_group(), Some(NamedGroup::Secp256r1));
        assert_eq!(server.negotiated_group(), Some(NamedGroup::Secp256r1));
        assert!(!server.hello_retry_request_used());

        // A client sharing only X25519 against a P-256-only server: HRR.
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_shares(&[NamedGroup::X25519])
            .build();
        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.key_exchange_groups = Some(alloc::vec![NamedGroup::Secp256r1]);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.hello_retry_request_used());
        assert!(server.hello_retry_request_used());
        assert_eq!(client.negotiated_group(), Some(NamedGroup::Secp256r1));
        assert_eq!(server.negotiated_group(), Some(NamedGroup::Secp256r1));

        // A client that neither shares nor advertises the server's group
        // cannot be served.
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_exchange_groups(&[NamedGroup::X25519])
            .build();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        let _ = client.handshake();
        let ch = client.pop().unwrap();
        assert!(server.feed(&ch).is_err() || server.handshake().is_err());
    }

    /// The default ClientHello advertises every implemented group but
    /// carries shares only for the usual three (`DEFAULT_SHARE_GROUPS`): a
    /// share for each RFC 10024 NIST-curve hybrid, for secp384r1 and for
    /// secp521r1 would add some 3 kB and a 1.7 ms P-384 scalar
    /// multiplication to every handshake. A server that wants one of the
    /// share-less groups gets it through a HelloRetryRequest.
    #[test]
    fn default_offer_advertises_all_groups_but_shares_three() {
        use crate::tls::NamedGroup;
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{ClientHello, ExtensionType};
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let _ = client.handshake();
        let ch1 = client.pop().unwrap();
        let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
        let supported = ext::parse_supported_groups(
            ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).unwrap(),
        )
        .unwrap();
        let all: Vec<_> = NamedGroup::ALL.iter().map(|g| g.to_wire()).collect();
        assert_eq!(supported, all);
        let shares = ext::parse_client_key_shares(
            ext::find(&hello.extensions, ExtensionType::KEY_SHARE).unwrap(),
        )
        .unwrap();
        let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
        assert_eq!(share_groups, all[..3]);

        // Each share-less group is reachable through one HRR, on both the
        // server's preference knobs.
        for g in [
            NamedGroup::Secp384r1,
            NamedGroup::SecP256r1MlKem768,
            NamedGroup::SecP384r1MlKem1024,
            NamedGroup::Secp521r1,
        ] {
            let mut server_cfg = tls13_server_cfg(false);
            server_cfg.key_exchange_groups = Some(alloc::vec![g]);
            let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
            let mut server = Connection::server(&server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert!(client.hello_retry_request_used());
            assert_eq!(client.negotiated_group(), Some(g));
            assert_eq!(server.negotiated_group(), Some(g));

            let mut server_cfg = tls13_server_cfg(false);
            server_cfg.preferred_key_exchange_group = Some(g);
            let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
            let mut server = Connection::server(&server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert!(client.hello_retry_request_used());
            assert_eq!(client.negotiated_group(), Some(g));
            assert_eq!(server.negotiated_group(), Some(g));
        }

        // Listed explicitly, a group gets a share and no HRR is needed.
        for g in [
            NamedGroup::SecP256r1MlKem768,
            NamedGroup::SecP384r1MlKem1024,
            NamedGroup::Secp521r1,
        ] {
            let client_cfg = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .server_name("tls.example")
                .verify_certificates(false)
                .key_exchange_groups(&[g])
                .build();
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
            drive_pair(&mut client, &mut server);
            assert!(!client.hello_retry_request_used());
            assert_eq!(client.negotiated_group(), Some(g));
            assert_eq!(server.negotiated_group(), Some(g));
        }
    }

    /// RFC 7919 FFDHE over TLS 1.3 (RFC 8446 §4.2.8.1): opt-in on both
    /// sides, negotiated with a share or through a HelloRetryRequest, and
    /// never accepted by a server that did not list it.
    #[test]
    fn ffdhe_negotiates_over_tls13_when_listed() {
        use crate::tls::NamedGroup;
        let client_cfg = |groups: &[NamedGroup], shares: Option<&[NamedGroup]>| {
            let mut b = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .server_name("tls.example")
                .verify_certificates(false)
                .key_exchange_groups(groups);
            if let Some(s) = shares {
                b = b.key_shares(s);
            }
            b.build()
        };
        let g = NamedGroup::Ffdhe2048;
        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.key_exchange_groups = Some(alloc::vec![g, NamedGroup::X25519]);

        // Shared up front: no HelloRetryRequest; data flows.
        let mut client = Connection::client(&client_cfg(&[g], None)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(!client.hello_retry_request_used());
        assert_eq!(client.negotiated_group(), Some(g));
        assert_eq!(server.negotiated_group(), Some(g));
        client.send(b"over ffdhe").unwrap();
        server.feed(&client.pop().unwrap()).unwrap();
        assert_eq!(server.recv().unwrap(), b"over ffdhe");

        // Offered but not shared: a server that accepts only FFDHE asks
        // for it (the share is computed then, from the seed drawn up front).
        let mut client = Connection::client(&client_cfg(
            &[NamedGroup::X25519, g],
            Some(&[NamedGroup::X25519]),
        ))
        .unwrap();
        let mut ffdhe_only = tls13_server_cfg(false);
        ffdhe_only.key_exchange_groups = Some(alloc::vec![g]);
        let mut server = Connection::server(&ffdhe_only).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.hello_retry_request_used());
        assert_eq!(client.negotiated_group(), Some(g));
        assert_eq!(server.negotiated_group(), Some(g));

        // A default server does not accept FFDHE: an FFDHE-only client
        // fails, and one also offering X25519 lands on X25519.
        let mut client = Connection::client(&client_cfg(&[g], None)).unwrap();
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        for _ in 0..8 {
            let _ = client.handshake();
            if let Ok(c) = client.pop()
                && !c.is_empty()
            {
                let _ = server.feed(&c);
            }
            let _ = server.handshake();
            if let Ok(s) = server.pop()
                && !s.is_empty()
            {
                let _ = client.feed(&s);
            }
        }
        assert!(!client.is_handshake_complete() && !server.is_handshake_complete());
        let mut client = Connection::client(&client_cfg(&[g, NamedGroup::X25519], None)).unwrap();
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_group(), Some(NamedGroup::X25519));
    }

    /// Every RFC 7919 group end to end (the 6144/8192-bit exponentiations
    /// are slow in a debug build).
    #[test]
    #[ignore = "slow in debug builds; run with --release -- --ignored"]
    fn ffdhe_all_groups_over_tls13() {
        use crate::tls::NamedGroup;
        for g in NamedGroup::FFDHE {
            let client_cfg = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .server_name("tls.example")
                .verify_certificates(false)
                .key_exchange_groups(&[g])
                .build();
            let mut server_cfg = tls13_server_cfg(false);
            server_cfg.key_exchange_groups = Some(alloc::vec![g]);
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert_eq!(client.negotiated_group(), Some(g));
            assert_eq!(server.negotiated_group(), Some(g));
        }
    }

    /// `Connection::request_key_update` rolls both directions and the
    /// counters see the request and the peer's reply.
    #[test]
    fn key_update_round_trips_and_is_counted() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        drive_pair(&mut client, &mut server);
        client.request_key_update().unwrap();
        client.send(b"after rekey").unwrap();
        server.feed(&client.pop().unwrap()).unwrap();
        assert_eq!(server.recv().unwrap(), b"after rekey");
        assert_eq!(server.peer_key_updates(), 1);
        // The server owes a reply, sent with its next write.
        server.send(b"reply").unwrap();
        client.feed(&server.pop().unwrap()).unwrap();
        assert_eq!(client.recv().unwrap(), b"reply");
        assert_eq!(
            (client.sent_key_updates(), client.peer_key_updates()),
            (1, 1)
        );
        assert_eq!(
            (server.sent_key_updates(), server.peer_key_updates()),
            (1, 1)
        );
        // TLS 1.2 has no KeyUpdate.
        let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
        assert!(matches!(
            c12.request_key_update(),
            Err(Error::InappropriateState)
        ));
    }

    /// `resumed` / `early_data_*` follow a PSK resumption with 0-RTT.
    #[test]
    fn resumption_and_early_data_are_reported() {
        let server_cfg = {
            let mut c = tls13_server_cfg(true);
            c.max_early_data_size = 4096;
            c
        };
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        let session = client.take_session().expect("ticket");
        let mut client = Connection::client(&tls13_client_cfg(Some(session))).unwrap();
        client.write_early_data(b"0rtt").unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        for c in [&client, &server] {
            assert!(c.resumed());
            assert!(c.early_data_offered());
            assert!(c.early_data_accepted());
            assert!(!c.hello_retry_request_used());
        }
        assert_eq!(server.take_early_data().unwrap(), b"0rtt");
    }

    /// Drives a client and a server until one of them refuses a flight,
    /// returning that error; panics when both finish or stall instead.
    fn drive_until_error(client: &mut Connection, server: &mut Connection) -> Error {
        for _ in 0..16 {
            let _ = client.handshake();
            let c = client.pop().unwrap_or_default();
            if !c.is_empty()
                && let Err(e) = server.feed(&c)
            {
                return e;
            }
            let _ = server.handshake();
            let s = server.pop().unwrap_or_default();
            if !s.is_empty()
                && let Err(e) = client.feed(&s)
            {
                return e;
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                panic!("the handshake completed");
            }
        }
        panic!("the handshake stalled");
    }

    #[test]
    fn stream_drains_append_and_reuse_both_allocations() {
        for (client, server) in [
            (tls12_client_cfg(), auto_server_cfg()),
            (auto_client_cfg(), tls12_server_cfg()),
            (tls13_client_cfg(None), tls13_server_cfg(false)),
            (auto_client_cfg(), auto_server_cfg()),
        ] {
            let mut client = Connection::client(&client).unwrap();
            let mut server = Connection::server(&server).unwrap();
            let mut wire = alloc::vec![1];
            let mut app = alloc::vec![2];
            assert_eq!(server.pop_into(&mut wire).unwrap(), 0);
            assert_eq!(server.recv_into(&mut app).unwrap(), 0);
            drive_pair(&mut client, &mut server);
            for _ in 0..2 {
                client.send(b"data").unwrap();
                let cap = client.stream_buffers().unwrap().1.capacity();
                let n = client.pop_into(&mut wire).unwrap();
                assert!(n > 4);
                assert_eq!(wire.len(), n + 1);
                assert_eq!(wire[0], 1);
                assert_eq!(client.pop_into(&mut wire).unwrap(), 0);
                assert_eq!(client.stream_buffers().unwrap().1.capacity(), cap);
                server.feed(&wire[1..]).unwrap();
                let cap = server.stream_buffers().unwrap().0.capacity();
                assert!(cap >= 4);
                assert_eq!(server.recv_into(&mut app).unwrap(), 4);
                assert_eq!(server.recv_into(&mut app).unwrap(), 0);
                assert_eq!(server.stream_buffers().unwrap().0.capacity(), cap);
                assert_eq!(&app, b"\x02data");
                app.truncate(1);
                wire.truncate(1);
                core::mem::swap(&mut client, &mut server);
            }
        }
    }

    /// A completed handshake, then one application record each way.
    fn drive_and_exchange(client: &mut Connection, server: &mut Connection) {
        drive_pair(client, server);
        client.send(b"ping").unwrap();
        server.feed(&client.pop().unwrap()).unwrap();
        assert_eq!(server.recv().unwrap(), b"ping");
        server.send(b"pong").unwrap();
        client.feed(&server.pop().unwrap()).unwrap();
        assert_eq!(client.recv().unwrap(), b"pong");
    }

    /// RFC 8446 §4.2.9 `psk_ke`: when both sides allow PSK-only key
    /// exchange the resumed handshake carries no `key_share`, the (EC)DHE
    /// input of the key schedule is the zero string (§7.1) and 0-RTT works
    /// as under `psk_dhe_ke`. The mode is the SERVER's preference among
    /// the client's advertised ones, and a client that did not advertise
    /// `psk_ke` is never served it.
    #[test]
    fn psk_ke_resumption_with_early_data() {
        use crate::tls::PskKeyExchangeMode::{self, PskDheKe, PskKe};
        let session_from = |server_cfg: &Config, client_cfg: &Config| {
            let mut client = Connection::client(client_cfg).unwrap();
            let mut server = Connection::server(server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            client.take_session().expect("ticket")
        };
        let server_cfg = |modes: &[PskKeyExchangeMode]| {
            let mut c = tls13_server_builder()
                .ticket_key([0x5a; 32])
                .psk_modes(modes)
                .build();
            c.max_early_data_size = 4096;
            c
        };
        let client_cfg = |modes: &[PskKeyExchangeMode], session: Option<ResumptionSession>| {
            let mut b = tls13_client_builder().psk_modes(modes);
            if let Some(s) = session {
                b = b.resumption_session(s);
            }
            b.build()
        };
        for (server_modes, client_modes, expect) in [
            // The server prefers psk_ke; the client allows it.
            (&[PskKe, PskDheKe][..], &[PskDheKe, PskKe][..], PskKe),
            // The server allows only psk_ke; the client allows both.
            (&[PskKe][..], &[PskKe, PskDheKe][..], PskKe),
            // The server prefers psk_dhe_ke.
            (&[PskDheKe, PskKe][..], &[PskKe, PskDheKe][..], PskDheKe),
            // The client did not advertise psk_ke: the server may prefer
            // it, but "MUST NOT select a key exchange mode that is not
            // listed by the client".
            (&[PskKe, PskDheKe][..], &[PskDheKe][..], PskDheKe),
        ] {
            let scfg = server_cfg(server_modes);
            let session = session_from(&scfg, &client_cfg(client_modes, None));
            let mut client = Connection::client(&client_cfg(client_modes, Some(session))).unwrap();
            client.write_early_data(b"0rtt").unwrap();
            let mut server = Connection::server(&scfg).unwrap();
            drive_and_exchange(&mut client, &mut server);
            for c in [&client, &server] {
                assert!(c.resumed(), "{server_modes:?} / {client_modes:?}");
                assert!(c.early_data_accepted());
                assert_eq!(c.psk_key_exchange_mode(), Some(expect));
                assert_eq!(c.negotiated_group().is_none(), expect == PskKe);
                assert!(c.external_psk_identity().is_none());
            }
            assert_eq!(server.take_early_data().unwrap(), b"0rtt");
            // The resumed connection is itself resumable (a fresh ticket
            // came with it).
            assert!(client.take_session().is_some());
        }

        // No common mode: the server refuses the PSK and the handshake is a
        // full one — and a client that advertised only psk_ke can use no
        // ticket from a psk_dhe_ke-only server, so it is issued none
        // (§4.2.9). The full handshake itself is unaffected.
        let scfg = server_cfg(&[PskDheKe]);
        let mut client = Connection::client(&client_cfg(&[PskKe], None)).unwrap();
        let mut server = Connection::server(&scfg).unwrap();
        drive_and_exchange(&mut client, &mut server);
        assert!(client.take_session().is_none(), "no usable ticket");
        // With the ticket from a psk_ke-capable server and only psk_ke
        // advertised, a psk_dhe_ke-only server falls back to a full
        // handshake rather than pick a mode the client did not list.
        let session = session_from(&server_cfg(&[PskKe]), &client_cfg(&[PskKe], None));
        let mut client = Connection::client(&client_cfg(&[PskKe], Some(session))).unwrap();
        let mut server = Connection::server(&scfg).unwrap();
        drive_and_exchange(&mut client, &mut server);
        assert!(!client.resumed() && !server.resumed());
        assert_eq!(client.psk_key_exchange_mode(), None);
        // An empty mode list: no PSK offer, no ticket.
        let session = session_from(&server_cfg(&[PskKe]), &client_cfg(&[PskKe], None));
        let mut client = Connection::client(&client_cfg(&[], Some(session))).unwrap();
        let mut server = Connection::server(&server_cfg(&[PskKe, PskDheKe])).unwrap();
        drive_and_exchange(&mut client, &mut server);
        assert!(!client.resumed() && client.take_session().is_none());
    }

    /// A ServerHello without `key_share` is only acceptable when it selects
    /// a PSK the client offered for `psk_ke`: a server that drops the
    /// key_share against a client that only advertised `psk_dhe_ke` is
    /// refused with `illegal_parameter` (RFC 8446 §4.2.9), and one that
    /// does neither key exchange with `missing_extension` (§9.2).
    #[test]
    fn client_refuses_server_hello_without_key_share_unless_psk_ke_offered() {
        use crate::tls::PskKeyExchangeMode::{self, PskDheKe, PskKe};
        use crate::tls::codec::{ExtensionType, ReadCursor, ServerHello, read_handshake};
        // A real resumption ServerHello from a psk_ke server, captured.
        let server_cfg = tls13_server_builder()
            .ticket_key([0x5a; 32])
            .psk_modes(&[PskKe])
            .build();
        let client_cfg = |modes: &[PskKeyExchangeMode], s: Option<ResumptionSession>| {
            let mut b = tls13_client_builder().psk_modes(modes);
            if let Some(s) = s {
                b = b.resumption_session(s);
            }
            b.build()
        };
        let mut client = Connection::client(&client_cfg(&[PskKe, PskDheKe], None)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        let session = client.take_session().unwrap();
        // The same session offered under psk_dhe_ke only; the psk_ke server
        // then runs a full handshake (no common mode) — so instead splice a
        // key_share-less ServerHello in front of this client by hand:
        // replay the CH of a psk_ke-capable client to the server, strip
        // the ServerHello's key exchange, and feed it to the strict one.
        let strict_cfg = client_cfg(&[PskDheKe], Some(session.clone()));
        let mut strict = Connection::client(&strict_cfg).unwrap();
        let _ = strict.handshake();
        let _ch = strict.pop().unwrap();
        let mut lax = Connection::client(&client_cfg(&[PskKe, PskDheKe], Some(session))).unwrap();
        let _ = lax.handshake();
        let ch = lax.pop().unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        server.feed(&ch).unwrap();
        let flight = server.pop().unwrap();
        // The flight is `ServerHello ‖ CCS ‖ encrypted…`; its first record
        // is the plaintext ServerHello.
        let sh_len = 5 + u16::from_be_bytes([flight[3], flight[4]]) as usize;
        let (sh_record, _rest) = flight.split_at(sh_len);
        let mut c = ReadCursor::new(&sh_record[5..]);
        let (_, body) = read_handshake(&mut c).unwrap();
        let sh = ServerHello::decode(body).unwrap();
        assert!(
            ext_find(&sh, ExtensionType::KEY_SHARE).is_none()
                && ext_find(&sh, ExtensionType::PRE_SHARED_KEY).is_some(),
            "a psk_ke ServerHello: pre_shared_key, no key_share"
        );
        fn ext_find(sh: &ServerHello, t: ExtensionType) -> Option<&[u8]> {
            crate::tls::codec::extension::find(&sh.extensions, t)
        }
        fn record(sh: &ServerHello) -> Vec<u8> {
            let mut out = Vec::new();
            crate::tls::codec::write_record(
                &mut out,
                crate::tls::ContentType::Handshake,
                crate::tls::ProtocolVersion::TLSv1_2,
                &sh.encode(),
            )
            .unwrap();
            out
        }
        // The strict client did not offer psk_ke (its binder differs, but
        // the SH is checked before any key is derived): illegal_parameter.
        // (Its own transcript differs from the captured one; the SH
        // extension check comes first.)
        let strict_sh = ServerHello {
            session_id: Vec::new(),
            ..sh.clone()
        };
        assert!(matches!(
            strict.feed(&record(&strict_sh)),
            Err(Error::IllegalParameter)
        ));
        // Neither PSK nor key_share: missing_extension.
        let mut none = sh.clone();
        none.extensions
            .retain(|(t, _)| *t != ExtensionType::PRE_SHARED_KEY);
        let mut client = Connection::client(&client_cfg(&[PskKe, PskDheKe], None)).unwrap();
        let _ = client.handshake();
        let _ = client.pop().unwrap();
        assert!(matches!(
            client.feed(&record(&none)),
            Err(Error::MissingExtension)
        ));
        // A selected_identity past the offered list: illegal_parameter.
        let mut out_of_range = sh.clone();
        for (t, body) in out_of_range.extensions.iter_mut() {
            if *t == ExtensionType::PRE_SHARED_KEY {
                *body = alloc::vec![0x00, 0x07];
            }
        }
        assert!(matches!(
            lax.feed(&record(&out_of_range)),
            Err(Error::IllegalParameter)
        ));
    }

    /// RFC 8446 §4.2.11 external PSKs: the same key on both sides
    /// authenticates the handshake without any certificate, under
    /// `psk_dhe_ke` or `psk_ke`, on a server with an identity or without
    /// one; the client offers several and the server picks by identity; a
    /// wrong key with a known identity is `decrypt_error`; an unknown
    /// identity falls back to the certificate handshake.
    #[test]
    fn external_psk_handshakes() {
        use crate::tls::PskKeyExchangeMode::{PskDheKe, PskKe};
        use crate::tls::{ExternalPsk, HashAlg};
        let psk_a = ExternalPsk::new(b"client-a".to_vec(), alloc::vec![0xA1; 32]).unwrap();
        let psk_b = ExternalPsk::new(b"client-b".to_vec(), alloc::vec![0xB2; 48])
            .unwrap()
            .with_hash(HashAlg::Sha384);
        let wrong_b = ExternalPsk::new(b"client-b".to_vec(), alloc::vec![0xB3; 48])
            .unwrap()
            .with_hash(HashAlg::Sha384);

        for (server_modes, expect) in [(&[PskDheKe][..], PskDheKe), (&[PskKe][..], PskKe)] {
            // With a certificate, and without one.
            let with_identity = tls13_server_builder()
                .psk_modes(server_modes)
                .external_psk(psk_a.clone())
                .external_psk(psk_b.clone())
                .build();
            let psk_only = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .psk_modes(server_modes)
                .external_psk(psk_a.clone())
                .external_psk(psk_b.clone())
                .build();
            for server_cfg in [&with_identity, &psk_only] {
                for (offer, identity) in [
                    (alloc::vec![psk_a.clone()], &b"client-a"[..]),
                    // Both offered: the first known one is selected.
                    (alloc::vec![psk_b.clone(), psk_a.clone()], &b"client-b"[..]),
                ] {
                    // A client that verifies certificates against NO
                    // roots: the PSK must be what authenticates.
                    let mut b = tls13_client_builder()
                        .verify_certificates(true)
                        .psk_modes(&[PskKe, PskDheKe]);
                    for p in offer {
                        b = b.external_psk(p);
                    }
                    let mut client = Connection::client(&b.build()).unwrap();
                    let mut server = Connection::server(server_cfg).unwrap();
                    drive_and_exchange(&mut client, &mut server);
                    for c in [&client, &server] {
                        assert_eq!(c.external_psk_identity(), Some(identity));
                        assert_eq!(c.psk_key_exchange_mode(), Some(expect));
                        assert!(!c.resumed(), "an external PSK resumes nothing");
                        assert!(c.peer_certificates().is_empty());
                        assert_eq!(c.negotiated_group().is_none(), expect == PskKe);
                    }
                    // SHA-384 PSK ⇒ a SHA-384 suite.
                    if identity == b"client-b" {
                        assert_eq!(client.negotiated_cipher_suite(), Some(0x1302));
                    }
                }
            }
            // Known identity, wrong key: the binder does not validate and
            // "the server MUST abort the handshake" (decrypt_error).
            let mut client = Connection::client(
                &tls13_client_builder()
                    .psk_modes(&[PskKe, PskDheKe])
                    .external_psk(wrong_b.clone())
                    .build(),
            )
            .unwrap();
            let mut server = Connection::server(&with_identity).unwrap();
            assert!(matches!(
                drive_until_error(&mut client, &mut server),
                Error::DecryptError
            ));
        }

        // An unknown identity: the server ignores it and the handshake is
        // an ordinary certificate one (here with verification off).
        let unknown = ExternalPsk::new(b"nobody".to_vec(), alloc::vec![0x11; 32]).unwrap();
        let mut client =
            Connection::client(&tls13_client_builder().external_psk(unknown.clone()).build())
                .unwrap();
        let mut server = Connection::server(
            &tls13_server_builder()
                .external_psk(psk_a.clone())
                .ticket_key([0x5a; 32])
                .build(),
        )
        .unwrap();
        drive_and_exchange(&mut client, &mut server);
        assert!(client.external_psk_identity().is_none());
        assert!(!client.peer_certificates().is_empty());
        // ... but a PSK-only server has nothing else to offer it.
        let mut client =
            Connection::client(&tls13_client_builder().external_psk(unknown).build()).unwrap();
        let mut server = Connection::server(
            &Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .external_psk(psk_a.clone())
                .build(),
        )
        .unwrap();
        assert!(matches!(
            drive_until_error(&mut client, &mut server),
            Error::HandshakeFailure
        ));
        // A PSK-only server needs TLS 1.3 pinned: a version-spanning one
        // could be asked for a TLS 1.2 certificate handshake.
        assert!(matches!(
            Connection::server(&Config::builder().external_psk(psk_a.clone()).build()),
            Err(Error::InappropriateState)
        ));
        // A server that REQUIRES a client certificate accepts no external
        // PSK (a PSK handshake carries none).
        let mut roots = crate::tls::RootCertStore::new();
        roots
            .add_der(tls13_server_cfg(false).identity.unwrap().cert_chain[0].clone())
            .unwrap();
        let mut client =
            Connection::client(&tls13_client_builder().external_psk(psk_a.clone()).build())
                .unwrap();
        let mut server = Connection::server(
            &tls13_server_builder()
                .external_psk(psk_a.clone())
                .client_auth(crate::tls::ClientAuth::new(roots, true))
                .build(),
        )
        .unwrap();
        assert!(matches!(
            drive_until_error(&mut client, &mut server),
            Error::CertificateRequired
        ));
        // The key is wiped with the config; it never shows in Debug.
        assert!(!alloc::format!("{psk_a:?}").contains("161"));
    }

    /// `Connection::ech_accepted` reports real ECH on both ends, and stays
    /// `false` for GREASE.
    #[cfg(feature = "ech")]
    #[test]
    fn ech_accepted_reports_both_sides() {
        use crate::hpke::{HpkeAead, HpkeKdf, HpkeKem};
        use crate::tls::ech::{EchClient, EchKeyPair, EchKeyRing, EchServer, HpkeSymCipherSuite};
        let pair = EchKeyPair::generate(
            &mut crate::rng::OsRng,
            HpkeKem::DhkemX25519HkdfSha256,
            3,
            b"tls.example",
            32,
            alloc::vec![HpkeSymCipherSuite {
                kdf_id: HpkeKdf::HkdfSha256.id(),
                aead_id: HpkeAead::Aes128Gcm.id(),
            }],
        )
        .unwrap();
        let ring = EchKeyRing::from_pairs(alloc::vec![pair]);
        let list = ring.to_config_list();
        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.ech_server = Some(EchServer::new(ring, list.clone()));
        for (ech, accepted) in [
            (EchClient::from_config_list(list), true),
            (EchClient::default_grease(), false),
        ] {
            let mut client_cfg = tls13_client_cfg(None);
            client_cfg.ech = Some(ech);
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert_eq!(client.ech_accepted(), accepted);
            assert_eq!(server.ech_accepted(), accepted);
        }
    }

    /// A version-spanning (auto) server negotiates TLS 1.3 with a 1.3 client.
    #[test]
    fn auto_server_completes_with_tls13_client() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    }

    /// The same auto server negotiates TLS 1.2 with a 1.2-only client — the
    /// case that previously failed with `handshake_failure`.
    #[test]
    fn auto_server_completes_with_tls12_client() {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        // The auto server reports the 1.2 ECDHE-ECDSA suite it negotiated.
        assert_eq!(
            server.negotiated_cipher_suite(),
            client.negotiated_cipher_suite()
        );
    }

    /// Issue #81 through the public `Config`, mirroring php-src's
    /// `tls_min_v1.0_max_v1.1_wrapper.phpt`: a server with versions
    /// `TLSv1_0..=TLSv1_1` serves 1.0 and 1.1 clients, refuses a 1.2-only
    /// client, and answers a default-range (`..=TLSv1_3`) client with 1.1.
    #[cfg(feature = "tls-legacy")]
    #[test]
    fn tls_server_capped_below_tls12_negotiates_its_maximum() {
        let key = crate::test_util::rsa_test_key_a();
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let boxed = crate::rsa::BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_0, ProtocolVersion::TLSv1_1)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Rsa(boxed),
            )
            .build();
        let client_cfg = |min, max| {
            Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(min, max)
                .server_name("tls.example")
                .verify_certificates(false)
                .build()
        };
        use ProtocolVersion::{TLSv1_0, TLSv1_1, TLSv1_2, TLSv1_3};
        for (min, max, expect) in [
            (TLSv1_0, TLSv1_0, Some(TLSv1_0)),
            (TLSv1_1, TLSv1_1, Some(TLSv1_1)),
            (TLSv1_0, TLSv1_2, Some(TLSv1_1)),
            (TLSv1_0, TLSv1_3, Some(TLSv1_1)),
            (TLSv1_2, TLSv1_2, None),
            (TLSv1_2, TLSv1_3, None),
        ] {
            let mut client = Connection::client(&client_cfg(min, max)).unwrap();
            let mut server = Connection::server(&server_cfg).unwrap();
            let r = try_drive_pair(&mut client, &mut server);
            match expect {
                Some(v) => {
                    r.unwrap_or_else(|e| panic!("{min:?}..={max:?}: {e:?}"));
                    assert_eq!(server.negotiated_version(), Some(v), "{min:?}..={max:?}");
                    assert_eq!(client.negotiated_version(), Some(v), "{min:?}..={max:?}");
                }
                None => assert!(r.is_err(), "{min:?}..={max:?} should be refused"),
            }
        }
    }

    /// A version-spanning server `Config` whose identity is also offered as
    /// an RFC 7250 raw public key, plus the bare SPKI clients pin.
    fn rpk_auto_server_cfg() -> (Config, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-rpk", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let spki = crate::x509::AnyPublicKey::Ecdsa(key.public_key()).to_spki_der();
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        let cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .raw_public_key_spki(spki.clone())
            .server_cert_type_preference(alloc::vec![2, 0])
            .build();
        (cfg, spki)
    }

    /// A client `Config` that accepts only a raw public key pinned to `pin`,
    /// with X.509 verification off (the pin is its whole authentication),
    /// offering TLS 1.2 up to `max`.
    fn pinned_client_cfg(max: ProtocolVersion, pin: Vec<u8>) -> Config {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, max)
            .server_name("tls.example")
            .verify_certificates(false)
            .server_cert_type_preference(alloc::vec![2])
            .add_expected_raw_public_key(pin)
            .build()
    }

    /// Like [`drive_pair`] but surfaces the first failure instead of
    /// panicking, for handshakes that are expected to be refused.
    fn try_drive_pair(client: &mut Connection, server: &mut Connection) -> Result<(), Error> {
        for _ in 0..64 {
            client.handshake()?;
            let c = client.pop()?;
            if !c.is_empty() {
                server.feed(&c)?;
            }
            server.handshake()?;
            let s = server.pop()?;
            if !s.is_empty() {
                client.feed(&s)?;
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                return Ok(());
            }
        }
        panic!("handshake did not complete");
    }

    /// RFC 7250 through the public `Config`: a client that pins the server's
    /// raw public key with `verify_certificates(false)` and is capped at
    /// TLS 1.2 authenticates the server over TLS 1.2 exactly as it would
    /// over 1.3 — a bare SPKI in the `Certificate`, checked against the pin
    /// — and a wrong pin is refused instead of silently accepted.
    #[test]
    fn pinned_raw_public_key_authenticates_over_tls12() {
        let (server_cfg, spki) = rpk_auto_server_cfg();
        let mut client =
            Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, spki.clone())).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        try_drive_pair(&mut client, &mut server).unwrap();
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(client.peer_certificates(), core::slice::from_ref(&spki));

        let mut wrong = spki;
        let last = wrong.len() - 1;
        wrong[last] ^= 0x01;
        let mut client =
            Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, wrong)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        assert!(matches!(
            try_drive_pair(&mut client, &mut server),
            Err(Error::BadCertificate)
        ));
        assert!(!client.is_handshake_complete());
    }

    /// The same pinned client, allowed up to TLS 1.3, still negotiates 1.3
    /// with the same server — wiring RFC 7250 into the 1.2 engine changed
    /// nothing about version selection or the 1.3 raw-key path.
    #[test]
    fn pinned_raw_public_key_still_negotiates_tls13_when_available() {
        let (server_cfg, spki) = rpk_auto_server_cfg();
        let mut client =
            Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_3, spki.clone())).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        try_drive_pair(&mut client, &mut server).unwrap();
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(client.peer_certificates(), core::slice::from_ref(&spki));
    }

    /// A server pinned to TLS 1.3 (`min == max == 1.3`) still refuses a
    /// 1.2-only client — the auto path must not weaken the 1.3-only opt-out.
    #[test]
    fn pinned_tls13_server_rejects_tls12_client() {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        let _ = client.handshake();
        let ch = client.pop().unwrap();
        assert!(!ch.is_empty());
        // The pinned 1.3 engine cannot negotiate the 1.2-only ClientHello: it
        // rejects with handshake_failure (and emits a fatal alert) rather than
        // silently downgrading.
        assert!(matches!(server.feed(&ch), Err(Error::HandshakeFailure)));
    }

    /// The auto detector must not resolve on a partial ClientHello: feeding the
    /// 1.2 client's opening flight one byte at a time stays unresolved (no
    /// version, still handshaking) until the full ClientHello arrives, then the
    /// handshake completes normally.
    #[test]
    fn auto_server_resolves_on_fragmented_client_hello() {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        let _ = client.handshake();
        let ch = client.pop().unwrap();
        assert!(ch.len() > 8);
        // Feed all but the last byte one at a time: must never resolve early.
        for b in &ch[..ch.len() - 1] {
            server.feed(core::slice::from_ref(b)).unwrap();
            assert!(!server.is_handshake_complete());
            assert_eq!(server.negotiated_version(), None);
            assert!(server.pop().unwrap().is_empty());
        }
        // The final byte completes the ClientHello and resolves to TLS 1.2.
        server.feed(&ch[ch.len() - 1..]).unwrap();
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }

    /// Re-frames the single handshake record `rec` into records carrying
    /// `chunk` payload bytes each.
    fn refragment_handshake_record(rec: &[u8], chunk: usize) -> Vec<u8> {
        let parsed = super::super::codec::read_record(rec).unwrap().unwrap();
        assert_eq!(parsed.len, rec.len(), "expected exactly one record");
        let mut out = Vec::new();
        for frag in parsed.fragment.chunks(chunk) {
            super::super::codec::write_record(
                &mut out,
                crate::tls::ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                frag,
            )
            .unwrap();
        }
        out
    }

    /// TLS-CORE-5 — the deferred server used to re-parse its whole peek
    /// buffer from offset 0 on every `feed`, so a ClientHello chopped into
    /// one-byte-payload records and delivered a byte at a time cost
    /// O(records²) header parses before it resolved. The peeker keeps a
    /// cursor now; this drives that worst case end to end (a real 1.3
    /// ClientHello is ~1.5 KB → ~1,500 records → ~9,000 one-byte feeds) and
    /// checks the handshake still completes.
    #[test]
    fn auto_server_resolves_a_client_hello_in_one_byte_records_fed_bytewise() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        let _ = client.handshake();
        let ch = client.pop().unwrap();
        let wire = refragment_handshake_record(&ch, 1);
        assert!(wire.len() > 6 * 1000, "a fragmented CH of >1,000 records");

        let started = std::time::Instant::now();
        for b in &wire {
            server.feed(core::slice::from_ref(b)).unwrap();
        }
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        // Generous even for a debug build; the quadratic version took
        // multiple seconds here.
        assert!(
            started.elapsed() < core::time::Duration::from_secs(5),
            "ClientHello resolution must be linear in the record count"
        );
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }

    /// TLS-CORE-5 — RFC 8446 §5.1: a zero-length handshake fragment is a
    /// protocol violation; the deferred server refuses it instead of
    /// spending parse budget on records that never advance the message.
    #[test]
    fn auto_server_rejects_zero_length_handshake_fragment() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        let _ = client.handshake();
        let ch = client.pop().unwrap();
        let mut wire = alloc::vec![22u8, 0x03, 0x01, 0x00, 0x00];
        wire.extend_from_slice(&ch);
        assert!(matches!(server.feed(&wire), Err(Error::UnexpectedMessage)));
        assert_eq!(server.negotiated_version(), None);
    }

    /// A version-spanning server `Config` (TLS 1.2..=1.3) with a
    /// self-signed leaf for `tls.example` issued by `signer` over `key`.
    fn auto_server_cfg_with_key(
        signer: &CertSigner<'_>,
        key: super::super::config::SigningKey,
    ) -> Config {
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert =
            Certificate::self_signed_general(signer, &name, &validity, 1, false, &["tls.example"])
                .unwrap();
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .identity(alloc::vec![cert.to_der().to_vec()], key)
            .build()
    }

    /// Auto server with an **Ed25519** leaf serves a TLS 1.3 client and a
    /// 1.2-only client alike: RFC 8422 §2.2 puts EdDSA under the
    /// `ECDHE_ECDSA` suites, and the 1.2 engine signs the
    /// `ServerKeyExchange` with `ed25519` (0x0807). Ed448 likewise.
    #[test]
    fn auto_server_eddsa_serves_tls13_and_tls12() {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-eddsa", b"nonce", &[]);
        let ed25519 = crate::ec::Ed25519PrivateKey::generate(&mut rng);
        let ed448 = crate::ec::Ed448PrivateKey::generate(&mut rng);
        let cfgs = [
            (
                auto_server_cfg_with_key(
                    &CertSigner::Ed25519(&ed25519),
                    super::super::config::SigningKey::Ed25519(ed25519.clone()),
                ),
                0x0807u16,
            ),
            (
                auto_server_cfg_with_key(
                    &CertSigner::Ed448(&ed448),
                    super::super::config::SigningKey::Ed448(ed448.clone()),
                ),
                0x0808u16,
            ),
        ];
        for (cfg, scheme) in &cfgs {
            let mut c13 = Connection::client(&tls13_client_cfg(None)).unwrap();
            let mut s13 = Connection::server(cfg).unwrap();
            drive_pair(&mut c13, &mut s13);
            assert!(c13.is_handshake_complete() && s13.is_handshake_complete());
            assert_eq!(s13.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(c13.peer_signature_scheme(), Some(*scheme));

            let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
            let mut s12 = Connection::server(cfg).unwrap();
            drive_pair(&mut c12, &mut s12);
            assert!(c12.is_handshake_complete() && s12.is_handshake_complete());
            assert_eq!(s12.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
            // An ECDHE_ECDSA suite (RFC 8422 §2.2), signed under the key's
            // own scheme.
            assert_eq!(c12.negotiated_cipher_suite(), Some(0xc02b));
            assert_eq!(c12.peer_signature_scheme(), Some(*scheme));
        }
    }

    /// Auto server with an **ML-DSA-65** leaf (which no specification lets
    /// sign a TLS 1.2 handshake): serves a TLS 1.3 client normally, but a
    /// 1.2-only client is refused with `handshake_failure`. Proves the 1.2
    /// engine is built *lazily* — its unsupported-key failure surfaces at
    /// the (1.2) ClientHello, not at `Connection::server` construction, and
    /// the 1.3 path never needs it.
    #[cfg(feature = "mldsa")]
    #[test]
    fn auto_server_mldsa_serves_tls13_refuses_tls12() {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-mldsa", b"nonce", &[]);
        let (key, _) = crate::mldsa::MlDsa65PrivateKey::generate(&mut rng);
        let cfg = auto_server_cfg_with_key(
            &CertSigner::MlDsa65(&key),
            super::super::config::SigningKey::MlDsa65(key.clone()),
        );

        // TLS 1.3 client: completes (ML-DSA is a valid 1.3 identity), and
        // the server never builds a 1.2 engine.
        let mut c13 = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut s13 = Connection::server(&cfg).unwrap();
        drive_pair(&mut c13, &mut s13);
        assert!(c13.is_handshake_complete() && s13.is_handshake_complete());
        assert_eq!(s13.negotiated_version(), Some(ProtocolVersion::TLSv1_3));

        // TLS 1.2-only client: the lazy 1.2 build fails (no 1.2-capable key)
        // and surfaces as handshake_failure on the ClientHello.
        let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
        let mut s12 = Connection::server(&cfg).unwrap();
        let _ = c12.handshake();
        let ch = c12.pop().unwrap();
        assert!(!ch.is_empty());
        assert!(matches!(s12.feed(&ch), Err(Error::HandshakeFailure)));
        // And a pinned 1.2 server refuses to be built at all, with the
        // clear error.
        let pinned = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
            .identity(
                cfg.identity.as_ref().unwrap().cert_chain.clone(),
                cfg.identity.as_ref().unwrap().key.clone(),
            )
            .build();
        assert!(matches!(
            Connection::server(&pinned),
            Err(Error::UnsupportedVersion)
        ));
    }

    /// A version-spanning (auto) client `Config`: default min 1.2 / max 1.3,
    /// verification off, SNI `tls.example`. Builds `Engine::ClientTlsAuto`.
    fn auto_client_cfg() -> Config {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .build()
    }

    /// A pinned TLS 1.2-only server `Config` (ECDSA P-256 leaf for `tls.example`).
    fn tls12_server_cfg() -> Config {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls12-server-test", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .build()
    }

    /// A version-spanning (auto) client negotiates TLS 1.3 with a 1.3 server.
    #[test]
    fn auto_client_completes_with_tls13_server() {
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    }

    /// T13-F3: the version-spanning client's peek bound (`MAX_HS_PEEK`) used
    /// to be applied to a whole `feed` before the 1.3 engine saw any of it,
    /// so a single read carrying a valid TLS 1.3 ServerHello followed by a
    /// first flight larger than 64 KiB (here: a certificate chain padded well
    /// past it) failed with `decode_error`. The flight decides the version by
    /// itself, so nothing of it is ever retained for a 1.2 replay and the
    /// bound must not apply. An ML-DSA-87 chain (about 7 KiB per
    /// certificate) gets there within the client's 16-entry limit — the
    /// post-quantum chains that make first flights this big in practice.
    #[cfg(feature = "mldsa")]
    #[test]
    fn auto_client_accepts_a_first_flight_larger_than_the_peek_bound() {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls13-big-flight", b"nonce", &[]);
        let (key, _) = crate::mldsa::MlDsa87PrivateKey::generate(&mut rng);
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::MlDsa87(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap()
        .to_der()
        .to_vec();
        // Pad the chain (the client does not verify it) until the server's
        // first flight is comfortably past the 64 KiB peek bound.
        let copies = (70 * 1024) / cert.len() + 1;
        assert!(copies <= 16, "client caps the chain at 16 entries");
        let chain: Vec<Vec<u8>> = core::iter::repeat_n(cert, copies).collect();
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                chain,
                super::super::config::SigningKey::MlDsa87(key.clone()),
            );
        // RFC 8879 compression would squeeze the repeated chain back under
        // the bound; the point is the raw flight size.
        #[cfg(feature = "cert-compression")]
        let server_cfg = server_cfg.own_cert_compression_algorithms(Vec::new());
        let server_cfg = server_cfg.build();

        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        let _ = client.handshake();
        server.feed(&client.pop().unwrap()).unwrap();
        let _ = server.handshake();
        let flight = server.pop().unwrap();
        assert!(
            flight.len() > MAX_HS_PEEK,
            "flight is {} bytes",
            flight.len()
        );
        // The whole flight in one feed.
        client.feed(&flight).unwrap();
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }

    /// The same auto client completes with a TLS 1.2-only server by downgrading
    /// the engine (adopting the already-sent ClientHello) — the gap this fixes.
    #[test]
    fn auto_client_completes_with_tls12_server() {
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(
            client.negotiated_cipher_suite(),
            server.negotiated_cipher_suite()
        );
    }

    /// The downgraded engine validates the 1.2 server's curve against what
    /// the hybrid ClientHello really advertised. That hello offers every
    /// group the 1.3 engine implements — secp521r1 included — so a 1.2
    /// server restricted to P-521 gets it, where a fixed list of the 1.2
    /// engine's own curves used to reject the ServerKeyExchange as
    /// `illegal_parameter`. The auto client's restriction narrows the offer
    /// the same way.
    #[test]
    fn auto_client_downgraded_to_tls12_accepts_secp521r1() {
        use crate::tls::NamedGroup;
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        // The TLS 1.2 server picks from its own fixed order among what the
        // client advertised; a client offering only P-521 gets P-521.
        let server_cfg = tls12_server_cfg();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_exchange_groups(&[NamedGroup::Secp521r1, NamedGroup::X25519MlKem768])
            .build();
        let mut restricted = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut restricted, &mut server);
        assert!(restricted.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(
            restricted.negotiated_version(),
            Some(ProtocolVersion::TLSv1_2)
        );
        // The 1.2 server prefers X25519, then the NIST curves in size order,
        // among what was offered: P-521 is all this hello had.
        assert_eq!(restricted.negotiated_group(), Some(NamedGroup::Secp521r1));
        assert_eq!(server.negotiated_group(), Some(NamedGroup::Secp521r1));

        // The default auto client against the same server lands on X25519.
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(client.negotiated_group(), Some(NamedGroup::X25519));
    }

    /// RFC 5077 §3.1: the auto client's hybrid ClientHello requests a ticket,
    /// so a 1.2 server with tickets enabled issues one and the downgraded
    /// engine hands it back through `take_session`.
    #[test]
    fn auto_client_receives_a_tls12_session_ticket() {
        let mut server_cfg = tls12_server_cfg();
        server_cfg.ticket_key = Some([0x5a; 32].into());
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        let session = client
            .take_session()
            .expect("a 1.2 server with tickets on must issue one");
        assert!(matches!(session.0, ResumptionSessionKind::Tls12(_)));
    }

    /// RFC 5077 §3.4 through the version-spanning client: a stored TLS 1.2
    /// session keeps the 1.2 offer, presents its ticket with a fresh
    /// `session_id`, and the downgraded engine completes an abbreviated
    /// handshake. A 1.3 server handed the same hello ignores the ticket and
    /// runs a full 1.3 handshake.
    #[test]
    fn auto_client_resumes_a_tls12_session() {
        fn resumed(c: &Connection) -> bool {
            match &c.inner {
                Engine::ClientTlsAuto(a) => match &a.inner {
                    ClientInner::Tls12(c12) => c12.did_resume(),
                    ClientInner::Tls13(_) => false,
                },
                _ => panic!("expected the version-spanning client engine"),
            }
        }
        let mut server_cfg = tls12_server_cfg();
        server_cfg.ticket_key = Some([0x5a; 32].into());
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(!resumed(&client));
        let session = client.take_session().expect("1.2 ticket");

        let resumed_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .resumption_session(session)
            .build();
        let mut client2 = Connection::client(&resumed_cfg).unwrap();
        let mut server2 = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client2, &mut server2);
        assert_eq!(client2.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert!(resumed(&client2), "the 1.2 ticket must be resumed");
        let mut ce = [0u8; 16];
        let mut se = [0u8; 16];
        client2.tls_exporter(b"EXPORTER-r", b"", &mut ce).unwrap();
        server2.tls_exporter(b"EXPORTER-r", b"", &mut se).unwrap();
        assert_eq!(ce, se);

        // The same stored session against a 1.3 server: full 1.3 handshake.
        let mut client3 = Connection::client(&resumed_cfg).unwrap();
        let mut server3 = Connection::server(&tls13_server_cfg(false)).unwrap();
        drive_pair(&mut client3, &mut server3);
        assert_eq!(client3.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    }

    /// A stored TLS 1.3 session no longer pins the version-spanning client to
    /// a pure-1.3 hello: it resumes against a 1.3 server and still reaches a
    /// 1.2-only one (full 1.2 handshake). A session that makes the client
    /// offer 0-RTT fails against 1.2 instead, per RFC 8446 §4.2.10.
    #[test]
    fn auto_client_with_tls13_session_still_offers_tls12() {
        fn psk_accepted(c: &Connection) -> bool {
            match &c.inner {
                Engine::ClientTlsAuto(a) => match &a.inner {
                    ClientInner::Tls13(c13) => c13.psk_accepted(),
                    ClientInner::Tls12(_) => false,
                },
                _ => panic!("expected the version-spanning client engine"),
            }
        }
        let session_from = |server_cfg: &Config| {
            let mut client = Connection::client(&auto_client_cfg()).unwrap();
            let mut server = Connection::server(server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
            client.take_session().expect("1.3 ticket")
        };
        let resuming = |session: ResumptionSession| {
            Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
                .server_name("tls.example")
                .verify_certificates(false)
                .resumption_session(session)
                .build()
        };

        let server13 = tls13_server_cfg(true);
        let cfg = resuming(session_from(&server13));
        let mut client = Connection::client(&cfg).unwrap();
        let mut server = Connection::server(&server13).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert!(psk_accepted(&client), "the 1.3 session must resume");

        let mut client = Connection::client(&cfg).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));

        // 0-RTT-capable session: the hello offers early data, so a 1.2
        // ServerHello must fail the connection.
        let mut server13_0rtt = tls13_server_cfg(true);
        server13_0rtt.max_early_data_size = 1024;
        let cfg = resuming(session_from(&server13_0rtt));
        let mut client = Connection::client(&cfg).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        let _ = client.handshake();
        server.feed(&client.pop().unwrap()).unwrap();
        let _ = server.handshake();
        assert!(matches!(
            client.feed(&server.pop().unwrap()),
            Err(Error::UnsupportedVersion)
        ));
    }

    /// Auto client ↔ auto server: both default configs interoperate, and 1.3 is
    /// preferred (the server picks the 1.3 engine for the hybrid ClientHello).
    #[test]
    fn auto_client_auto_server_prefers_tls13() {
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    }

    /// A client pinned to TLS 1.3 (`min == max == 1.3`) cannot complete with a
    /// 1.2-only server — it offers no 1.2 suites, so there's no overlap.
    #[test]
    fn pinned_tls13_client_rejects_tls12_server() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        // The pure-1.3 ClientHello offers no 1.2 suite, so the 1.2-only server
        // (or the client, on the server's alert) MUST error out — they cannot
        // negotiate. Drive a bounded loop and require that a feed fails.
        let mut errored = false;
        for _ in 0..16 {
            let _ = client.handshake();
            let c = client.pop().unwrap_or_default();
            if !c.is_empty() && server.feed(&c).is_err() {
                errored = true;
                break;
            }
            let s = server.pop().unwrap_or_default();
            if !s.is_empty() && client.feed(&s).is_err() {
                errored = true;
                break;
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            errored,
            "a pinned TLS 1.3 client and a 1.2-only server must fail to negotiate"
        );
    }

    /// RFC 8446 §4.1.3 downgrade-attack guard: an auto client that offered 1.3
    /// MUST abort if it receives a TLS 1.2 ServerHello bearing the `DOWNGRD`
    /// sentinel. We obtain such a ServerHello from the (1.3-capable) auto server
    /// when it is fed a stripped, 1.2-only ClientHello — exactly what an in-path
    /// downgrade attacker would produce.
    #[test]
    fn auto_client_aborts_on_downgrade_sentinel() {
        // 1.3-capable server forced to 1.2 by a stripped (pure-1.2) ClientHello:
        // it negotiates 1.2 and sets the sentinel.
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        let mut stripped = Connection::client(&tls12_client_cfg()).unwrap();
        let _ = stripped.handshake();
        let ch12 = stripped.pop().unwrap();
        server.feed(&ch12).unwrap();
        let sh_flight = server.pop().unwrap();
        assert!(!sh_flight.is_empty());

        // A real auto client (which offered 1.3) must treat the sentinel-bearing
        // 1.2 ServerHello as a downgrade attack and abort.
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let _ = client.pop(); // drain our ClientHello
        assert!(matches!(
            client.feed(&sh_flight),
            Err(Error::IllegalParameter)
        ));
    }

    /// RFC 8446 §7.5: the exporter is a function of the (shared) master secret,
    /// so both peers MUST derive identical material for the same label/context,
    /// and different material for a different label.
    #[test]
    fn tls_exporter_agrees_across_peers() {
        let server_cfg = tls13_server_cfg(false);
        let client_cfg = tls13_client_cfg(None);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);

        let mut ce = [0u8; 32];
        let mut se = [0u8; 32];
        client
            .tls_exporter(b"EXPORTER-test", b"ctx", &mut ce)
            .unwrap();
        server
            .tls_exporter(b"EXPORTER-test", b"ctx", &mut se)
            .unwrap();
        assert_eq!(ce, se, "exporter material must match across peers");

        let mut ce2 = [0u8; 32];
        client
            .tls_exporter(b"EXPORTER-other", b"ctx", &mut ce2)
            .unwrap();
        assert_ne!(ce, ce2, "different label must derive different material");
    }

    /// `take_session` yields `None` on a server engine and before any ticket;
    /// `write_early_data` is rejected on a non-(TLS 1.3 client) engine.
    #[test]
    fn session_and_early_data_guards() {
        let server_cfg = tls13_server_cfg(true);
        let mut server = Connection::server(&server_cfg).unwrap();
        assert!(server.take_session().is_none());
        assert!(matches!(
            server.write_early_data(b"x"),
            Err(Error::InappropriateState)
        ));
    }

    /// End-to-end TLS 1.3 PSK resumption through the public API: a first
    /// handshake yields a `ResumptionSession` via `take_session`; feeding it
    /// back through `ConfigBuilder::resumption_session` drives a second
    /// handshake that still completes and still agrees on an exporter.
    #[test]
    fn tls13_resumption_round_trip() {
        let server_cfg = tls13_server_cfg(true);
        let client_cfg = tls13_client_cfg(None);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        let session = client
            .take_session()
            .expect("server should have issued a NewSessionTicket");

        // Second connection, primed with the stored session.
        let resumed_client_cfg = tls13_client_cfg(Some(session));
        let mut client2 = Connection::client(&resumed_client_cfg).unwrap();
        let mut server2 = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client2, &mut server2);
        assert!(client2.is_handshake_complete() && server2.is_handshake_complete());

        let mut ce = [0u8; 16];
        let mut se = [0u8; 16];
        client2.tls_exporter(b"EXPORTER-r", b"", &mut ce).unwrap();
        server2.tls_exporter(b"EXPORTER-r", b"", &mut se).unwrap();
        assert_eq!(ce, se);
    }

    // RFC 6347 §4.2.1 / RFC 9147 §5.1: the cookie exchange is the DoS-
    // amplification mitigation. A server that intends to require it but
    // forgot to wire a cookie secret used to silently downgrade to "no
    // cookies" — the AND-combine of `require_cookie && cookie_secret`.

    /// ECH is a TLS-only feature in this crate: the DTLS engines never emit
    /// or process the extension, so a DTLS `Config` carrying an `EchClient`
    /// (even the GREASE form) or an `EchServer` must fail at construction
    /// rather than silently downgrade to a cleartext SNI.
    #[cfg(all(feature = "dtls", feature = "ech"))]
    #[test]
    fn dtls_refuses_ech_configuration() {
        use crate::tls::ech::keys::EchKeyRing;
        use crate::tls::ech::{EchClient, EchConfigList, EchServer};
        for version in [ProtocolVersion::DTLSv1_2, ProtocolVersion::DTLSv1_3] {
            // Client: ECH configured, DTLS negotiated.
            let cfg = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(version, version)
                .roots(RootCertStore::new())
                .server_name("dtls.example")
                .ech(EchClient::default_grease())
                .build();
            assert!(matches!(
                Connection::client(&cfg),
                Err(Error::InappropriateState)
            ));
            // Same config without ECH builds.
            let cfg = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(version, version)
                .roots(RootCertStore::new())
                .server_name("dtls.example")
                .build();
            assert!(Connection::client(&cfg).is_ok());

            // Server: an ECH key ring on a DTLS server config.
            let mut cfg = dtls_server_cfg_without_cookie_secret(version);
            cfg.cookie_secret = Some([0x42u8; 32].into());
            assert!(Connection::server(&cfg).is_ok());
            cfg.ech_server = Some(EchServer::new(
                EchKeyRing::from_pairs(alloc::vec![]),
                EchConfigList::new(alloc::vec![]),
            ));
            assert!(matches!(
                Connection::server(&cfg),
                Err(Error::InappropriateState)
            ));
        }
    }
    // Fail-closed: refuse to construct the engine.
    // Exercises the DTLS engine paths.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls_server_refuses_construction_without_cookie_secret() {
        // DTLS 1.2 path.
        let cfg = dtls_server_cfg_without_cookie_secret(ProtocolVersion::DTLSv1_2);
        assert!(cfg.require_cookie);
        assert!(cfg.cookie_secret.is_none());
        match Connection::server(&cfg) {
            Err(Error::InappropriateState) => {}
            Err(e) => panic!("expected InappropriateState, got {e:?}"),
            Ok(_) => panic!("DTLS 1.2 server must refuse construction"),
        }

        // DTLS 1.3 path.
        let cfg = dtls_server_cfg_without_cookie_secret(ProtocolVersion::DTLSv1_3);
        match Connection::server(&cfg) {
            Err(Error::InappropriateState) => {}
            Err(e) => panic!("expected InappropriateState, got {e:?}"),
            Ok(_) => panic!("DTLS 1.3 server must refuse construction"),
        }

        // Explicit secret -> allowed.
        let mut cfg = dtls_server_cfg_without_cookie_secret(ProtocolVersion::DTLSv1_3);
        cfg.cookie_secret = Some([0x42u8; 32].into());
        assert!(Connection::server(&cfg).is_ok());

        // Explicit opt-out (require_cookie = false) -> allowed.
        let mut cfg = dtls_server_cfg_without_cookie_secret(ProtocolVersion::DTLSv1_3);
        cfg.require_cookie = false;
        assert!(Connection::server(&cfg).is_ok());
    }

    /// Mutual authentication over both DTLS versions through the unified
    /// `Config` / `Connection` API: `client_auth` on the server puts a
    /// `CertificateRequest` in its flight, the client's `identity` answers
    /// it, and both sides report the peer's chain. A client without an
    /// identity is refused when the certificate is required (the server
    /// fails its handshake with `certificate_required`) and admitted
    /// anonymously when it is optional.
    // Exercises the DTLS engine paths.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls_mutual_authentication_through_connection() {
        let (client_key, client_leaf) = ecdsa_identity(b"dtls-mtls-client", "client.example");
        for version in [ProtocolVersion::DTLSv1_2, ProtocolVersion::DTLSv1_3] {
            let mut roots = RootCertStore::new();
            roots.add_der(client_leaf.clone()).unwrap();
            let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
            server_cfg.require_cookie = false;
            server_cfg.verification_time = Some(Time::utc(2026, 6, 1, 0, 0, 0));
            let server_leaf = server_cfg.identity.as_ref().unwrap().cert_chain[0].clone();

            // Required, and presented.
            server_cfg.client_auth = Some(super::super::config::ClientAuth::new(
                roots.clone_store(),
                true,
            ));
            let client_cfg = dtls_client_builder(version)
                .identity(
                    alloc::vec![client_leaf.clone()],
                    super::super::config::SigningKey::Ecdsa(client_key.clone()),
                )
                .build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert_eq!(
                server.peer_certificates(),
                core::slice::from_ref(&client_leaf),
                "{version:?}"
            );
            assert_eq!(
                client.peer_certificates(),
                core::slice::from_ref(&server_leaf),
                "{version:?}"
            );

            // Required, and absent: the server refuses the empty
            // Certificate. On DTLS 1.3 it arrives authenticated and the
            // refusal is fatal (`certificate_required`); on DTLS 1.2 it is
            // plaintext, spoofable input, so the refusal is a silent drop
            // (a forged empty Certificate must not be a one-datagram kill)
            // and the handshake simply never completes.
            let anon_cfg = dtls_client_builder(version).build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&anon_cfg).unwrap();
            let mut refused = false;
            'outer: for _ in 0..16 {
                loop {
                    let out = client.pop().unwrap();
                    if out.is_empty() {
                        break;
                    }
                    match server.feed(&out) {
                        Ok(_) => {}
                        Err(Error::CertificateRequired) => {
                            refused = true;
                            break 'outer;
                        }
                        Err(e) => panic!("{version:?}: unexpected server error {e:?}"),
                    }
                }
                loop {
                    let out = server.pop().unwrap();
                    if out.is_empty() {
                        break;
                    }
                    let _ = client.feed(&out);
                }
            }
            assert_eq!(
                refused,
                version == ProtocolVersion::DTLSv1_3,
                "{version:?}: an anonymous client must be refused"
            );
            assert!(!server.is_handshake_complete(), "{version:?}");

            // Optional, and absent: admitted, with no peer chain.
            server_cfg.client_auth = Some(super::super::config::ClientAuth::new(
                roots.clone_store(),
                false,
            ));
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&anon_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert!(server.peer_certificates().is_empty(), "{version:?}");

            // Optional, and presented: verified all the same.
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert_eq!(
                server.peer_certificates(),
                core::slice::from_ref(&client_leaf),
                "{version:?}"
            );
        }
    }

    /// A client identity signed out of process ([`SigningKey::External`])
    /// is served by the DTLS 1.3 client through the same
    /// `signature_request` / `provide_signature` pair as over TLS 1.3, and
    /// refused at construction by the DTLS 1.2 client, which — like the TLS
    /// 1.2 client — signs its `CertificateVerify` in-process only.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls_client_external_identity() {
        let (client_key, client_leaf) = ecdsa_identity(b"dtls-mtls-ext", "client.example");
        let mut roots = RootCertStore::new();
        roots.add_der(client_leaf.clone()).unwrap();
        let external = |version| {
            dtls_client_builder(version)
                .identity(
                    alloc::vec![client_leaf.clone()],
                    super::super::config::SigningKey::External {
                        schemes: alloc::vec![
                            super::super::codec::SignatureScheme::ECDSA_SECP256R1_SHA256.0
                        ],
                    },
                )
                .build()
        };
        assert!(matches!(
            Connection::client(&external(ProtocolVersion::DTLSv1_2)),
            Err(Error::InappropriateState)
        ));

        let mut server_cfg = dtls_server_cfg_without_cookie_secret(ProtocolVersion::DTLSv1_3);
        server_cfg.require_cookie = false;
        server_cfg.verification_time = Some(Time::utc(2026, 6, 1, 0, 0, 0));
        server_cfg.client_auth = Some(super::super::config::ClientAuth::new(roots, true));
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&external(ProtocolVersion::DTLSv1_3)).unwrap();
        let mut signed = false;
        for _ in 0..64 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            if let Some(req) = client.signature_request() {
                assert_eq!(
                    req.scheme,
                    super::super::codec::SignatureScheme::ECDSA_SECP256R1_SHA256.0
                );
                let sig = client_key
                    .sign::<Sha256>(&req.message)
                    .unwrap()
                    .to_der(CurveId::P256);
                client.provide_signature(sig).unwrap();
                signed = true;
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(signed, "the external signer must have been asked");
        assert!(server.is_handshake_complete());
        assert_eq!(server.peer_certificates(), &[client_leaf]);
    }

    /// Pump two DTLS [`Connection`]s (one datagram per `pop`) until both
    /// sides report a completed handshake. Panics if it stalls.
    #[cfg(feature = "dtls")]
    fn drive_dtls_pair(client: &mut Connection, server: &mut Connection) {
        for _ in 0..64 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                return;
            }
        }
        panic!("DTLS handshake did not complete");
    }

    /// A DTLS client `Config` (verification off, SNI `dtls.example`) pinned
    /// to `version`.
    #[cfg(feature = "dtls")]
    fn dtls_client_builder(version: ProtocolVersion) -> super::super::ConfigBuilder {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(version, version)
            .verify_certificates(false)
            .server_name("dtls.example")
    }

    /// Session resumption through the unified API on both DTLS versions
    /// (RFC 9147 §5 PSK for DTLS 1.3, RFC 5077 tickets for DTLS 1.2), and
    /// sessions staying single-protocol: one version's session offered to
    /// the other version's client runs a full handshake.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls_resumption_through_connection() {
        let versions = [ProtocolVersion::DTLSv1_2, ProtocolVersion::DTLSv1_3];
        let mut sessions = Vec::new();
        for version in versions {
            let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
            server_cfg.require_cookie = false;
            server_cfg.ticket_key = Some([0x42; 32].into());
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&dtls_client_builder(version).build()).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert!(!client.resumed() && !server.resumed());
            // DTLS 1.3 sends its ticket after the handshake: one more pump.
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            let session = client
                .take_session()
                .unwrap_or_else(|| panic!("{version:?}: a session"));

            let mut server = Connection::server(&server_cfg).unwrap();
            let client_cfg = dtls_client_builder(version)
                .resumption_session(session.clone())
                .build();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert!(client.resumed(), "{version:?}: client resumed");
            assert!(server.resumed(), "{version:?}: server resumed");
            // Application data both ways on the resumed connection.
            client.send(b"ping").unwrap();
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            assert_eq!(server.recv().unwrap(), b"ping", "{version:?}");
            server.send(b"pong").unwrap();
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            assert_eq!(client.recv().unwrap(), b"pong", "{version:?}");
            sessions.push((version, server_cfg, session));
        }
        // Cross-version: each session offered to the other version.
        for (i, (version, server_cfg, _)) in sessions.iter().enumerate() {
            let other = &sessions[1 - i].2;
            let mut server = Connection::server(server_cfg).unwrap();
            let client_cfg = dtls_client_builder(*version)
                .resumption_session(other.clone())
                .build();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert!(
                !client.resumed() && !server.resumed(),
                "{version:?}: a foreign-version session must not resume"
            );
        }
    }

    /// `Config::cipher_suites` used to be silently ignored by the DTLS
    /// clients (the full suite set was offered whatever the caller wrote).
    /// It now restricts the offer exactly as over TLS — the negotiated suite
    /// is the one listed — and fails closed with `NoUsableCipherSuites` when
    /// the list matches nothing the engine supports.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls_client_honours_cipher_suites_restriction() {
        const ECDHE_ECDSA_CHACHA20: u16 = 0xCCA9;
        const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
        for (version, suite, other) in [
            (
                ProtocolVersion::DTLSv1_2,
                ECDHE_ECDSA_CHACHA20,
                TLS_CHACHA20_POLY1305_SHA256,
            ),
            (
                ProtocolVersion::DTLSv1_3,
                TLS_CHACHA20_POLY1305_SHA256,
                ECDHE_ECDSA_CHACHA20,
            ),
        ] {
            let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
            server_cfg.require_cookie = false;
            let client_cfg = dtls_client_builder(version).cipher_suites(&[suite]).build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert_eq!(
                client.negotiated_cipher_suite(),
                Some(suite),
                "{version:?}: the client must negotiate the one suite it listed"
            );
            assert_eq!(server.negotiated_cipher_suite(), Some(suite));

            // A list naming only suites of the other DTLS version leaves this
            // engine nothing to offer: refuse at construction rather than
            // falling back to the full set.
            let client_cfg = dtls_client_builder(version)
                .cipher_suites(&[other, 0x0000])
                .build();
            assert!(matches!(
                Connection::client(&client_cfg),
                Err(Error::NoUsableCipherSuites)
            ));
        }
    }

    /// `Config::alpn_protocols` is negotiated over DTLS 1.2 and 1.3 (RFC
    /// 7301): the server picks the first of its own preferences the client
    /// offered and both sides report it; a client offer the server cannot
    /// match is refused (the server answers nothing), and a client that
    /// offered nothing negotiates nothing even against a server with
    /// preferences.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls_negotiates_alpn() {
        for version in [ProtocolVersion::DTLSv1_2, ProtocolVersion::DTLSv1_3] {
            let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
            server_cfg.require_cookie = false;
            server_cfg.alpn_protocols = alloc::vec![b"coap".to_vec(), b"h2".to_vec()];

            // Overlap: the server's first preference the client listed.
            let client_cfg = dtls_client_builder(version)
                .alpn(alloc::vec![b"h2".to_vec(), b"coap".to_vec()])
                .build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert_eq!(client.alpn_selected(), Some(&b"coap"[..]), "{version:?}");
            assert_eq!(server.alpn_selected(), Some(&b"coap"[..]), "{version:?}");

            // No offer: nothing negotiated, handshake still completes.
            let client_cfg = dtls_client_builder(version).build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert_eq!(client.alpn_selected(), None);
            assert_eq!(server.alpn_selected(), None);

            // No overlap: the server refuses the ClientHello (silently, as
            // for any unauthenticated rejection) and never completes.
            let client_cfg = dtls_client_builder(version)
                .alpn(alloc::vec![b"http/1.1".to_vec()])
                .build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            for _ in 0..8 {
                loop {
                    let out = client.pop().unwrap();
                    if out.is_empty() {
                        break;
                    }
                    server.feed(&out).unwrap();
                }
                assert!(
                    server.pop().unwrap().is_empty(),
                    "{version:?}: a no-overlap ALPN offer must not be answered"
                );
            }
            assert!(!server.is_handshake_complete() && !client.is_handshake_complete());
        }
    }

    /// `Config::key_exchange_groups` and `key_shares` reach the DTLS engines
    /// as they do the TLS ones: the client offers (and shares) only what it
    /// listed, the server selects in its own order and steers a client that
    /// offered its choice without a share through a HelloRetryRequest
    /// (RFC 8446 §4.1.4, DTLS 1.3 only), and both report the group the
    /// handshake used. An empty restriction fails closed.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls_honours_key_exchange_groups() {
        use super::super::NamedGroup;
        for version in [ProtocolVersion::DTLSv1_2, ProtocolVersion::DTLSv1_3] {
            // The client pins P-384 (then P-521); the server's default order
            // (X25519 first) does not matter — it can only pick what was
            // offered.
            for group in [NamedGroup::Secp384r1, NamedGroup::Secp521r1] {
                let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
                server_cfg.require_cookie = false;
                let client_cfg = dtls_client_builder(version)
                    .key_exchange_groups(&[group])
                    .build();
                let mut server = Connection::server(&server_cfg).unwrap();
                let mut client = Connection::client(&client_cfg).unwrap();
                drive_dtls_pair(&mut client, &mut server);
                assert_eq!(client.negotiated_group(), Some(group), "{version:?}");
                assert_eq!(server.negotiated_group(), Some(group), "{version:?}");
            }

            // The server's list is its preference order, not the client's.
            let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
            server_cfg.require_cookie = false;
            server_cfg.key_exchange_groups =
                Some(alloc::vec![NamedGroup::Secp256r1, NamedGroup::X25519]);
            let client_cfg = dtls_client_builder(version)
                .key_exchange_groups(&[NamedGroup::X25519, NamedGroup::Secp256r1])
                .build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert_eq!(
                server.negotiated_group(),
                Some(NamedGroup::Secp256r1),
                "{version:?}"
            );
            assert_eq!(
                client.negotiated_group(),
                Some(NamedGroup::Secp256r1),
                "{version:?}"
            );

            // Fail closed: nothing left to offer / accept.
            let client_cfg = dtls_client_builder(version)
                .key_exchange_groups(&[])
                .build();
            assert!(matches!(
                Connection::client(&client_cfg),
                Err(Error::HandshakeFailure)
            ));
            let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
            server_cfg.require_cookie = false;
            server_cfg.key_exchange_groups = Some(Vec::new());
            assert!(matches!(
                Connection::server(&server_cfg),
                Err(Error::HandshakeFailure)
            ));
        }

        // DTLS 1.2 has no ML-KEM hybrid: a list naming only that group
        // leaves the engine nothing, and is refused rather than widened.
        let client_cfg = dtls_client_builder(ProtocolVersion::DTLSv1_2)
            .key_exchange_groups(&[NamedGroup::X25519MlKem768])
            .build();
        assert!(matches!(
            Connection::client(&client_cfg),
            Err(Error::HandshakeFailure)
        ));

        // DTLS 1.3: a client sharing only X25519 against a server pinned
        // to P-256 goes through a HelloRetryRequest and ends on P-256 —
        // and the HRR shows in both reports.
        let version = ProtocolVersion::DTLSv1_3;
        let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
        server_cfg.require_cookie = false;
        server_cfg.key_exchange_groups = Some(alloc::vec![NamedGroup::Secp256r1]);
        let client_cfg = dtls_client_builder(version)
            .key_exchange_groups(&[NamedGroup::X25519, NamedGroup::Secp256r1])
            .key_shares(&[NamedGroup::X25519])
            .build();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        drive_dtls_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_group(), Some(NamedGroup::Secp256r1));
        assert_eq!(server.negotiated_group(), Some(NamedGroup::Secp256r1));
        assert!(client.hello_retry_request_used());
        assert!(server.hello_retry_request_used());

        // The RFC 10024 NIST-curve hybrids and secp521r1 over DTLS 1.3:
        // share-less by default (so one HRR when the server insists), no
        // HRR when the client lists them.
        for g in [
            NamedGroup::SecP256r1MlKem768,
            NamedGroup::SecP384r1MlKem1024,
            NamedGroup::Secp521r1,
        ] {
            let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
            server_cfg.require_cookie = false;
            server_cfg.key_exchange_groups = Some(alloc::vec![g]);
            let client_cfg = dtls_client_builder(version).build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert_eq!(client.negotiated_group(), Some(g));
            assert_eq!(server.negotiated_group(), Some(g));
            assert!(client.hello_retry_request_used());

            let client_cfg = dtls_client_builder(version)
                .key_exchange_groups(&[g, NamedGroup::X25519])
                .build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_dtls_pair(&mut client, &mut server);
            assert_eq!(client.negotiated_group(), Some(g));
            assert_eq!(server.negotiated_group(), Some(g));
            assert!(!client.hello_retry_request_used());
        }

        // Without a group change and without a cookie there is no HRR.
        let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
        server_cfg.require_cookie = false;
        let client_cfg = dtls_client_builder(version).build();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        drive_dtls_pair(&mut client, &mut server);
        assert!(!client.hello_retry_request_used());
        assert!(!server.hello_retry_request_used());
    }

    /// RFC 7919 FFDHE over DTLS 1.3, as over TLS 1.3: opt-in on both sides,
    /// with a share or through a HelloRetryRequest. DTLS 1.2 has no DHE
    /// suites, so an FFDHE-only list leaves its engines nothing.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls13_negotiates_ffdhe_when_listed() {
        use super::super::NamedGroup;
        let version = ProtocolVersion::DTLSv1_3;
        let g = NamedGroup::Ffdhe2048;
        let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
        server_cfg.require_cookie = false;
        server_cfg.key_exchange_groups = Some(alloc::vec![g]);

        let client_cfg = dtls_client_builder(version)
            .key_exchange_groups(&[g])
            .build();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        drive_dtls_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_group(), Some(g));
        assert_eq!(server.negotiated_group(), Some(g));
        assert!(!client.hello_retry_request_used());

        let client_cfg = dtls_client_builder(version)
            .key_exchange_groups(&[NamedGroup::X25519, g])
            .key_shares(&[NamedGroup::X25519])
            .build();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        drive_dtls_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_group(), Some(g));
        assert_eq!(server.negotiated_group(), Some(g));
        assert!(client.hello_retry_request_used());

        let client_cfg = dtls_client_builder(ProtocolVersion::DTLSv1_2)
            .key_exchange_groups(&[g])
            .build();
        assert!(matches!(
            Connection::client(&client_cfg),
            Err(Error::HandshakeFailure)
        ));
    }

    /// `Connection::request_key_update` and the `KeyUpdate` tallies work
    /// over DTLS 1.3 (RFC 9147 §8): the requester's write epoch advances
    /// once the peer ACKs, the peer answers `update_requested` with its own
    /// `KeyUpdate`, and data still flows both ways afterwards. DTLS 1.2 has
    /// no such mechanism and refuses.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls13_key_update_through_connection() {
        let version = ProtocolVersion::DTLSv1_3;
        let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
        server_cfg.require_cookie = false;
        let client_cfg = dtls_client_builder(version).build();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        drive_dtls_pair(&mut client, &mut server);

        client.request_key_update().unwrap();
        // A few exchanges: KeyUpdate → ACK + the server's own KeyUpdate →
        // ACK.
        for _ in 0..4 {
            drive_dtls_pair(&mut client, &mut server);
        }
        assert_eq!(client.sent_key_updates(), 1);
        assert_eq!(server.peer_key_updates(), 1);
        assert_eq!(server.sent_key_updates(), 1, "update_requested is answered");
        assert_eq!(client.peer_key_updates(), 1);

        client.send(b"after rekey").unwrap();
        server.send(b"and back").unwrap();
        drive_dtls_pair(&mut client, &mut server);
        assert_eq!(server.recv().unwrap(), b"after rekey");
        assert_eq!(client.recv().unwrap(), b"and back");

        let version = ProtocolVersion::DTLSv1_2;
        let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
        server_cfg.require_cookie = false;
        let client_cfg = dtls_client_builder(version).build();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        drive_dtls_pair(&mut client, &mut server);
        assert!(matches!(
            client.request_key_update(),
            Err(Error::InappropriateState)
        ));
    }

    /// `Connection::close` sends a protected `close_notify` over DTLS and
    /// `received_close_notify` reports the peer's (RFC 8446 §6.1 / RFC 5246
    /// §7.2.1): the peer can still answer in kind after receiving one, no
    /// application data can follow a sent one, and closing before the
    /// handshake completes (no keys to protect the alert with) is refused.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls_close_notify_through_connection() {
        for version in [ProtocolVersion::DTLSv1_2, ProtocolVersion::DTLSv1_3] {
            let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
            server_cfg.require_cookie = false;
            let client_cfg = dtls_client_builder(version).build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            assert!(
                matches!(client.close(), Err(Error::InappropriateState)),
                "{version:?}: no keys before the handshake"
            );
            drive_dtls_pair(&mut client, &mut server);

            client.close().unwrap();
            assert!(matches!(
                client.send(b"late"),
                Err(Error::InappropriateState)
            ));
            let alert = client.pop().unwrap();
            assert!(!alert.is_empty(), "{version:?}: the alert is queued");
            assert!(!server.received_close_notify());
            server.feed(&alert).unwrap();
            assert!(server.received_close_notify(), "{version:?}");
            // The answer, after the peer's close_notify.
            server.close().unwrap();
            let reply = server.pop().unwrap();
            assert!(!reply.is_empty());
            assert!(!client.received_close_notify());
            client.feed(&reply).unwrap();
            assert!(client.received_close_notify(), "{version:?}");
        }
    }

    /// `Config` options the DTLS engines cannot honour, and whose silent
    /// loss would weaken what the caller asked for, are refused at
    /// construction with `InappropriateState` instead of being dropped: a
    /// `record_size_limit` (RFC 8449 is not implemented over DTLS), and RFC
    /// 7250 raw public keys / certificate-type preferences on either side.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls_refuses_options_it_cannot_honour() {
        type ClientTweak<'a> =
            Box<dyn Fn(super::super::ConfigBuilder) -> super::super::ConfigBuilder + 'a>;
        type ServerTweak = Box<dyn Fn(&mut Config)>;
        for version in [ProtocolVersion::DTLSv1_2, ProtocolVersion::DTLSv1_3] {
            // Control: the plain client and server configs build.
            assert!(Connection::client(&dtls_client_builder(version).build()).is_ok());
            let mut server_cfg = dtls_server_cfg_without_cookie_secret(version);
            server_cfg.require_cookie = false;
            assert!(Connection::server(&server_cfg).is_ok());

            let client_variants: [ClientTweak<'_>; 4] = [
                Box::new(|b| b.record_size_limit(1000)),
                Box::new(|b| b.server_cert_type_preference(alloc::vec![2, 0])),
                Box::new(|b| b.add_expected_raw_public_key(alloc::vec![0x30, 0x00])),
                Box::new(|b| b.raw_public_key_spki(alloc::vec![0x30, 0x00])),
            ];
            for (i, variant) in client_variants.iter().enumerate() {
                let cfg = variant(dtls_client_builder(version)).build();
                assert!(
                    matches!(Connection::client(&cfg), Err(Error::InappropriateState)),
                    "{version:?}: client variant {i} must be refused"
                );
            }

            let server_variants: [ServerTweak; 4] = [
                Box::new(|c| c.record_size_limit = Some(1000)),
                Box::new(|c| c.client_cert_type_preference = alloc::vec![2, 0]),
                Box::new(|c| {
                    c.expected_client_raw_public_keys = alloc::vec![alloc::vec![0x30, 0x00]]
                }),
                Box::new(|c| c.raw_public_key_spki = Some(alloc::vec![0x30, 0x00])),
            ];
            for (i, variant) in server_variants.iter().enumerate() {
                let mut cfg = server_cfg.clone();
                variant(&mut cfg);
                assert!(
                    matches!(Connection::server(&cfg), Err(Error::InappropriateState)),
                    "{version:?}: server variant {i} must be refused"
                );
            }
        }
    }

    /// `server_name` is required only when certificate verification is on.
    ///
    /// When verifying (audit F1), a missing name must be rejected at
    /// construction rather than silently substituted — the old `"localhost"`
    /// substitution was a footgun, since any local cert listing `localhost` as a
    /// SAN would then satisfy verification for an unintended peer. But with
    /// verification *off* there is nothing to verify against, so a name is
    /// optional (e.g. connecting to a device by IP); the engines simply omit the
    /// SNI extension. This holds across every TLS/DTLS engine path.
    // Exercises the DTLS engine paths.
    #[cfg(feature = "dtls")]
    #[test]
    fn client_server_name_required_only_when_verifying() {
        for v in [
            ProtocolVersion::TLSv1_3,
            ProtocolVersion::TLSv1_2,
            ProtocolVersion::DTLSv1_3,
            ProtocolVersion::DTLSv1_2,
        ] {
            // verify on (default) + no server_name → rejected at construction.
            let cfg = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(v, v)
                .build();
            assert!(cfg.verify_certificates && cfg.server_name.is_none());
            match Connection::client(&cfg) {
                Err(Error::MissingServerName) => {}
                Err(e) => panic!("{v:?}: expected MissingServerName, got {e:?}"),
                Ok(_) => panic!("{v:?}: verifying client must require server_name"),
            }

            // verify off + no server_name → allowed (no SNI, no hostname check).
            let cfg = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(v, v)
                .verify_certificates(false)
                .build();
            assert!(cfg.server_name.is_none());
            assert!(
                Connection::client(&cfg).is_ok(),
                "{v:?}: verify-off client must not require server_name"
            );

            // With an explicit server_name, construction succeeds either way.
            let cfg = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(v, v)
                .verify_certificates(false)
                .server_name("example.test")
                .build();
            assert!(Connection::client(&cfg).is_ok(), "{v:?}: explicit SNI ok");
        }
    }

    /// A non-empty `cipher_suites` restriction that excludes every suite the
    /// configured version supports must refuse construction. The old
    /// behaviour silently fell back to the engine's full default set, so a
    /// typo'd suite ID (or a list meant for the other protocol version)
    /// re-enabled everything the caller had deliberately disabled.
    #[test]
    fn cipher_suite_restriction_with_no_match_fails_closed() {
        let client_cfg = |max: ProtocolVersion, suites: &[u16]| {
            Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(max, max)
                .verify_certificates(false)
                .server_name("example.test")
                .cipher_suites(suites)
                .build()
        };

        // A TLS-1.3-only list handed to the TLS 1.2 engine, and vice versa.
        for (v, suites) in [
            (ProtocolVersion::TLSv1_2, &[0x1301u16, 0x1302, 0x1303][..]),
            (ProtocolVersion::TLSv1_3, &[0xC02Fu16, 0xC030][..]),
            // A typo'd / unknown codepoint matching nothing at all.
            (ProtocolVersion::TLSv1_3, &[0x1300u16][..]),
            // Explicitly empty is a vacuous restriction, not "defaults".
            (ProtocolVersion::TLSv1_2, &[][..]),
        ] {
            match Connection::client(&client_cfg(v, suites)) {
                Err(Error::NoUsableCipherSuites) => {}
                Err(e) => panic!("{v:?}/{suites:?}: expected NoUsableCipherSuites, got {e:?}"),
                Ok(_) => panic!("{v:?}/{suites:?}: empty intersection must fail closed"),
            }
        }

        // A list that matches at least one suite of the engine's version
        // range still constructs — extra IDs from the other version are
        // simply not offered.
        let cfg = client_cfg(ProtocolVersion::TLSv1_2, &[0x1301, 0xC02F]);
        assert!(Connection::client(&cfg).is_ok(), "partial match must work");
        let cfg = client_cfg(ProtocolVersion::TLSv1_3, &[0x1301, 0xC02F]);
        assert!(Connection::client(&cfg).is_ok(), "partial match must work");

        // Unset (None) keeps meaning "offer the defaults".
        let cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("example.test")
            .build();
        assert!(cfg.cipher_suites.is_none());
        assert!(Connection::client(&cfg).is_ok());
    }

    /// `cipher_suite_name` covers every suite the negotiator can pick,
    /// plus the unknown-fallback case.
    #[test]
    fn cipher_suite_name_table() {
        assert_eq!(cipher_suite_name(0x1301), "TLS_AES_128_GCM_SHA256");
        assert_eq!(cipher_suite_name(0x1302), "TLS_AES_256_GCM_SHA384");
        assert_eq!(cipher_suite_name(0x1303), "TLS_CHACHA20_POLY1305_SHA256");
        assert_eq!(
            cipher_suite_name(0xC02B),
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        );
        assert_eq!(
            cipher_suite_name(0xC02C),
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        );
        assert_eq!(
            cipher_suite_name(0xC02F),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        );
        assert_eq!(
            cipher_suite_name(0xC030),
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        );
        assert_eq!(
            cipher_suite_name(0xCCA8),
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        );
        assert_eq!(
            cipher_suite_name(0xCCA9),
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        );
        assert_eq!(cipher_suite_name(0xFFFF), "UNKNOWN");
    }

    /// Before any wire bytes are exchanged the suite is undetermined on
    /// every engine variant. (Once the handshake progresses far enough
    /// the existing per-engine loopback tests in `tls::conn::mod` /
    /// `dtls::*` verify the positive case.)
    #[test]
    fn negotiated_cipher_suite_is_none_before_handshake() {
        let mut rng = HmacDrbg::<Sha256>::new(b"suite-none", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("suite.example"),
            &validity,
            1,
            false,
            &["suite.example"],
        )
        .unwrap();

        // TLS 1.3 client (cipher selected from ServerHello — None
        // before any bytes flow in).
        let cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .tls_only()
            .server_name("suite.example")
            .build();
        let client = Connection::client(&cfg).unwrap();
        assert!(client.negotiated_cipher_suite().is_none());
        assert!(client.negotiated_cipher_suite_name().is_none());

        // TLS 1.3 server (cipher selected during ClientHello dispatch).
        let cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .tls_only()
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .build();
        let server = Connection::server(&cfg).unwrap();
        assert!(server.negotiated_cipher_suite().is_none());
    }

    /// A caller-supplied [`EntropySource`] (here an HMAC-DRBG behind a mutex)
    /// must feed every server-side random draw — server random, ephemeral
    /// (EC)DHE key, signature salts — so a full TLS 1.3 handshake completes
    /// with `Config::rng` set instead of the default `OsRng`.
    #[test]
    fn server_drives_handshake_from_injected_entropy_source() {
        struct DrbgSource(std::sync::Mutex<HmacDrbg<Sha256>>);
        impl EntropySource for DrbgSource {
            fn fill(&self, dest: &mut [u8]) {
                self.0.lock().unwrap().fill_bytes(dest);
            }
        }

        let mut kg = HmacDrbg::<Sha256>::new(b"rng-inject-leaf", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut kg);
        let name = DistinguishedName::common_name("rng.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["rng.example"],
        )
        .unwrap();

        let source: alloc::sync::Arc<dyn EntropySource> = alloc::sync::Arc::new(DrbgSource(
            std::sync::Mutex::new(HmacDrbg::<Sha256>::new(b"entropy-source", b"nonce", &[])),
        ));
        let server_cfg = Config::builder()
            .tls_only()
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .rng(source)
            .build();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("rng.example")
            .build();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        // Pump client <-> server until both sides finish (TLS 1.3 is 1-RTT, so
        // a handful of iterations is plenty).
        for _ in 0..16 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "TLS 1.3 handshake must complete using the injected EntropySource"
        );
    }

    /// The sans-I/O engine never invents entropy: a `Config` with no
    /// `EntropySource` fails closed at construction rather than reaching for a
    /// hidden `OsRng`. Covers both roles across TLS and DTLS.
    // Exercises the DTLS engine paths.
    #[cfg(feature = "dtls")]
    #[test]
    fn construction_requires_an_entropy_source() {
        for v in [
            ProtocolVersion::TLSv1_3,
            ProtocolVersion::TLSv1_2,
            ProtocolVersion::DTLSv1_3,
            ProtocolVersion::DTLSv1_2,
        ] {
            // Client: no rng, verification off + a name so server_name is not
            // the failure → the missing entropy source must be what trips.
            let client_cfg = Config::builder()
                .versions(v, v)
                .verify_certificates(false)
                .server_name("rng.example")
                .build();
            assert!(client_cfg.rng.is_none());
            assert!(matches!(
                Connection::client(&client_cfg),
                Err(Error::MissingEntropySource)
            ));

            // Same config but WITH an OsRng source constructs fine.
            let ok_cfg = Config::builder()
                .versions(v, v)
                .verify_certificates(false)
                .server_name("rng.example")
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .build();
            assert!(Connection::client(&ok_cfg).is_ok());

            // `os_rng()` is the same opt-in in one call.
            let os_cfg = Config::builder()
                .versions(v, v)
                .verify_certificates(false)
                .server_name("rng.example")
                .os_rng()
                .build();
            assert!(os_cfg.rng.is_some());
            assert!(Connection::client(&os_cfg).is_ok());
        }

        // Server path (TLS 1.3): an identity but no rng → MissingEntropySource.
        let (key, leaf) = ecdsa_p256_identity();
        let server_cfg = Config::builder()
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![leaf],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .build();
        assert!(matches!(
            Connection::server(&server_cfg),
            Err(Error::MissingEntropySource)
        ));
    }

    /// A self-signed ECDSA P-256 leaf + its key (seeded for reproducibility),
    /// for external-signing tests. `cn` is used as both the subject CN and the
    /// single DNS SAN.
    fn ecdsa_identity(seed: &[u8], cn: &str) -> (BoxedEcdsaPrivateKey, Vec<u8>) {
        let mut kg = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut kg);
        let name = DistinguishedName::common_name(cn);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            // A self-signed cert used as a client-auth trust anchor must be a CA.
            true,
            &[cn],
        )
        .unwrap();
        (key, cert.to_der().to_vec())
    }

    /// A self-signed ECDSA P-256 leaf + its key, for external-signing tests.
    fn ecdsa_p256_identity() -> (BoxedEcdsaPrivateKey, Vec<u8>) {
        ecdsa_identity(b"ext-sign-leaf", "ext.example")
    }

    /// A TLS 1.3 server using `SigningKey::External` completes the handshake
    /// when the caller fulfils the `signature_request` out-of-band (here with
    /// an in-process ECDSA key standing in for an HSM). Completion implies the
    /// client verified the externally-produced CertificateVerify, so the
    /// suspend/resume produces a wire-valid signature.
    #[test]
    fn server_external_signing_round_trips() {
        const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
        let (key, leaf) = ecdsa_p256_identity();

        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![leaf],
                super::super::config::SigningKey::External {
                    schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
                },
            )
            .build();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("ext.example")
            .build();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let mut signed = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            // Fulfil a pending external signature: sign exactly as the in-process
            // ECDSA path would (P-256 → ECDSA-SHA256, DER-encoded).
            if let Some(req) = server.signature_request() {
                assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
                let sig = key
                    .sign::<Sha256>(&req.message)
                    .unwrap()
                    .to_der(CurveId::P256);
                server.provide_signature(sig).unwrap();
                signed = true;
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            signed,
            "the server must have requested an external signature"
        );
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "external-signed TLS 1.3 handshake must complete and verify"
        );
    }

    /// mTLS with an **external client** key: the client's `CertificateVerify`
    /// is produced out-of-band via the suspend/resume API, and the server (which
    /// requires and verifies client auth) completes the handshake — proving the
    /// externally-produced client signature verified.
    #[test]
    fn client_mtls_external_signing_round_trips() {
        const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
        let (server_key, server_leaf) = ecdsa_identity(b"mtls-server", "srv.example");
        let (client_key, client_leaf) = ecdsa_identity(b"mtls-client", "cli.example");

        // Server: inline identity; requires + verifies client auth against the
        // client's self-signed cert as trust anchor.
        let mut roots = crate::tls::RootCertStore::new();
        roots.add_der(client_leaf.clone()).unwrap();
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![server_leaf],
                super::super::config::SigningKey::Ecdsa(server_key),
            )
            .client_auth(crate::tls::ClientAuth::new(roots, true))
            .build();

        // Client: external identity; does not verify the server here.
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("srv.example")
            .identity(
                alloc::vec![client_leaf],
                super::super::config::SigningKey::External {
                    schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
                },
            )
            .build();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let mut signed = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            // The client suspends to sign its own CertificateVerify.
            if let Some(req) = client.signature_request() {
                assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
                let sig = client_key
                    .sign::<Sha256>(&req.message)
                    .unwrap()
                    .to_der(CurveId::P256);
                client.provide_signature(sig).unwrap();
                signed = true;
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            signed,
            "the client must have requested an external signature"
        );
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "external-signed client mTLS handshake must complete and verify"
        );
    }

    /// A DTLS 1.3 server using `SigningKey::External` completes the handshake
    /// when the caller fulfils `signature_request` out-of-band — the
    /// suspend/resume path works over the datagram engine too.
    // Exercises the DTLS engine paths.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls13_server_external_signing_round_trips() {
        const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
        let (key, leaf) = ecdsa_identity(b"dtls-ext", "dtls.example");

        let mut server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::DTLSv1_3, ProtocolVersion::DTLSv1_3)
            .identity(
                alloc::vec![leaf],
                super::super::config::SigningKey::External {
                    schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
                },
            )
            .build();
        // Keep the test single-round: skip the cookie exchange.
        server_cfg.require_cookie = false;
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::DTLSv1_3, ProtocolVersion::DTLSv1_3)
            .verify_certificates(false)
            .server_name("dtls.example")
            .build();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let mut signed = false;
        for _ in 0..64 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            if let Some(req) = server.signature_request() {
                assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
                let sig = key
                    .sign::<Sha256>(&req.message)
                    .unwrap()
                    .to_der(CurveId::P256);
                server.provide_signature(sig).unwrap();
                signed = true;
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            signed,
            "the DTLS server must have requested an external signature"
        );
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "external-signed DTLS 1.3 handshake must complete and verify"
        );
    }

    /// DTLS 1.2 signs the `ServerKeyExchange` (not a CertificateVerify), so the
    /// suspend/resume seam sits at a different point in the flight than 1.3.
    /// Drive a full loopback handshake where the server's identity is an
    /// `External` ECDSA key and the test "HSM" signs the SKE bytes out-of-band.
    // Exercises the DTLS engine paths.
    #[cfg(feature = "dtls")]
    #[test]
    fn dtls12_server_external_signing_round_trips() {
        const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
        let (key, leaf) = ecdsa_identity(b"dtls12-ext", "dtls12.example");

        let mut server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::DTLSv1_2, ProtocolVersion::DTLSv1_2)
            .identity(
                alloc::vec![leaf],
                super::super::config::SigningKey::External {
                    schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
                },
            )
            .build();
        // Keep the test single-round: skip the cookie exchange.
        server_cfg.require_cookie = false;
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::DTLSv1_2, ProtocolVersion::DTLSv1_2)
            .verify_certificates(false)
            .server_name("dtls12.example")
            .build();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let mut signed = false;
        for _ in 0..64 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            if let Some(req) = server.signature_request() {
                assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
                let sig = key
                    .sign::<Sha256>(&req.message)
                    .unwrap()
                    .to_der(CurveId::P256);
                server.provide_signature(sig).unwrap();
                signed = true;
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            signed,
            "the DTLS 1.2 server must have requested an external signature"
        );
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "external-signed DTLS 1.2 handshake must complete and verify"
        );
    }

    /// If the client offers no signature scheme the external key advertises,
    /// the server aborts the handshake (handshake_failure) rather than stalling.
    #[test]
    fn server_external_signing_rejects_disjoint_schemes() {
        // Advertise only an unassigned scheme no client ever offers, so the
        // intersection with the ClientHello's signature_algorithms is empty.
        const UNOFFERED: u16 = 0xFFFF;
        let (_key, leaf) = ecdsa_p256_identity();
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![leaf],
                super::super::config::SigningKey::External {
                    schemes: alloc::vec![UNOFFERED],
                },
            )
            .build();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("ext.example")
            .build();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let ch = client.pop().unwrap();
        // The server rejects the ClientHello: no scheme its key can produce was
        // offered. It must error, not suspend awaiting a signature.
        let res = server.feed(&ch);
        assert!(
            res.is_err(),
            "disjoint signature schemes must fail the handshake"
        );
        assert!(server.signature_request().is_none());
    }

    /// `Connection::drive()` brokers an in-process key through the transparent
    /// `HandshakeSigner` path (via `LocalSigner`) without ever yielding `WantSigner`:
    /// the same loop a device key would use also completes a normal handshake.
    #[test]
    fn drive_with_local_signer_completes_without_signer_step() {
        use super::super::signer::LocalSigner;
        use alloc::sync::Arc;

        let (key, leaf) = ecdsa_p256_identity();
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .private_key(
                alloc::vec![leaf],
                Arc::new(LocalSigner::new(super::super::config::SigningKey::Ecdsa(
                    key,
                ))),
            )
            .build();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("ext.example")
            .build();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        // Drive the server via drive(); the client via the plain loop.
        let mut saw_signer_step = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            // Pump the server with drive() until it needs peer bytes / is done.
            loop {
                match server.drive().unwrap() {
                    Step::WantWrite => {
                        let out = server.pop().unwrap();
                        if out.is_empty() {
                            break;
                        }
                        client.feed(&out).unwrap();
                    }
                    Step::WantSigner(_) => saw_signer_step = true,
                    Step::WantRead | Step::Complete => break,
                }
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            !saw_signer_step,
            "an in-process LocalSigner must never yield WantSigner"
        );
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }

    /// A `LocalSigner` around an RSA key advertises both RSA-PSS families,
    /// and the server engine narrows them to the one the leaf's SPKI form
    /// permits (RFC 8446 §4.2.3): installed with an `id-RSASSA-PSS` leaf
    /// pinned to SHA-384 the server signs `rsa_pss_pss_sha384`, with an
    /// `rsaEncryption` leaf `rsa_pss_rsae_sha256`. The client verifies the
    /// CertificateVerify under the leaf key — which refuses the other
    /// family — so a completed handshake pins the choice.
    #[test]
    fn local_signer_rsa_follows_the_leaf_spki_form() {
        use super::super::signer::{HandshakeSigner, LocalSigner};
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::{CertSigner, Certificate, DistinguishedName, PssHash, Time, Validity};
        use alloc::sync::Arc;

        let key = crate::test_util::rsa_test_key_a();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("ext.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let pss_leaf = Certificate::self_signed_general(
            &CertSigner::RsaPss(&boxed, PssHash::Sha384),
            &name,
            &validity,
            1,
            false,
            &["ext.example"],
        )
        .unwrap()
        .to_der()
        .to_vec();
        let rsae_leaf = Certificate::self_signed_general(
            &CertSigner::Rsa(&boxed),
            &name,
            &validity,
            2,
            false,
            &["ext.example"],
        )
        .unwrap()
        .to_der()
        .to_vec();
        let signer: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(
            super::super::config::SigningKey::Rsa(boxed),
        ));
        assert_eq!(signer.schemes(), [0x0804, 0x0809, 0x080A, 0x080B]);

        for leaf in [pss_leaf, rsae_leaf] {
            let server_cfg = Config::builder()
                .rng(Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .try_private_key(alloc::vec![leaf], signer.clone())
                .unwrap()
                .build();
            let client_cfg = Config::builder()
                .rng(Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .verify_certificates(false)
                .server_name("ext.example")
                .build();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            // The server side goes through `drive()`, which brokers the
            // signer; the client through the plain loop.
            for _ in 0..32 {
                loop {
                    let out = client.pop().unwrap();
                    if out.is_empty() {
                        break;
                    }
                    server.feed(&out).unwrap();
                }
                loop {
                    match server.drive().unwrap() {
                        Step::WantWrite => {
                            let out = server.pop().unwrap();
                            if out.is_empty() {
                                break;
                            }
                            client.feed(&out).unwrap();
                        }
                        Step::WantSigner(_) => panic!("LocalSigner never yields WantSigner"),
                        Step::WantRead | Step::Complete => break,
                    }
                }
                if client.is_handshake_complete() && server.is_handshake_complete() {
                    break;
                }
            }
            assert!(client.is_handshake_complete() && server.is_handshake_complete());
        }
    }

    /// A device-backed `HandshakeSigner` whose `SignOp` returns `Pending` once
    /// (exposing a real, readable fd) before producing the signature drives a
    /// full handshake through `drive()` — exercising the `WantSigner` path and
    /// `Readiness::wait()`. The "device" is an in-process ECDSA key behind a
    /// `UnixStream` whose peer end is pre-armed so `wait()` returns at once.
    #[cfg(unix)]
    #[test]
    fn drive_with_device_signer_round_trips() {
        use super::super::signer::{HandshakeSigner, Readiness, SignOp, SignProgress};
        use alloc::sync::Arc;
        use std::os::fd::{AsFd, AsRawFd};
        use std::os::unix::net::UnixStream;

        const ECDSA_SECP256R1_SHA256: u16 = 0x0403;

        struct DeviceKey {
            key: BoxedEcdsaPrivateKey,
        }
        struct DeviceOp {
            key: BoxedEcdsaPrivateKey,
            message: Vec<u8>,
            // `near` is the fd we expose; `_far` keeps the peer end (and its
            // pre-written byte) alive so `near` stays readable.
            near: UnixStream,
            _far: UnixStream,
            polled: bool,
        }
        impl HandshakeSigner for DeviceKey {
            fn schemes(&self) -> Vec<u16> {
                alloc::vec![ECDSA_SECP256R1_SHA256]
            }
            fn start_sign(&self, _scheme: u16, message: &[u8]) -> Result<Box<dyn SignOp>, Error> {
                use std::io::Write;
                let (near, mut far) = UnixStream::pair().unwrap();
                // Pre-arm: a byte already waiting makes `near` readable, so the
                // test's wait() returns immediately (no real device latency).
                far.write_all(b"x").unwrap();
                Ok(Box::new(DeviceOp {
                    key: self.key.clone(),
                    message: message.to_vec(),
                    near,
                    _far: far,
                    polled: false,
                }))
            }
        }
        impl SignOp for DeviceOp {
            fn resume(&mut self) -> Result<SignProgress, Error> {
                if !self.polled {
                    // First step: not ready yet — make the caller wait.
                    self.polled = true;
                    return Ok(SignProgress::Pending);
                }
                let sig = self
                    .key
                    .sign::<Sha256>(&self.message)
                    .unwrap()
                    .to_der(CurveId::P256);
                Ok(SignProgress::Done(sig))
            }
            fn readiness(&self) -> Option<Readiness> {
                // SAFETY: `near` is owned by this `DeviceOp`, which outlives
                // every handshake step that polls the token; the socket is
                // only closed when the op is dropped after `Done`.
                #[allow(unsafe_code)]
                Some(unsafe { Readiness::from_raw_fd(self.near.as_raw_fd()) })
            }
        }

        let (key, leaf) = ecdsa_p256_identity();
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .private_key(alloc::vec![leaf], Arc::new(DeviceKey { key }))
            .build();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("ext.example")
            .build();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let mut waited = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                match server.drive().unwrap() {
                    Step::WantWrite => {
                        let out = server.pop().unwrap();
                        if out.is_empty() {
                            break;
                        }
                        client.feed(&out).unwrap();
                    }
                    Step::WantSigner(r) => {
                        if let Some(r) = r {
                            // Exercise the async-facing seam too: the std fd
                            // traits must yield the same valid descriptor an
                            // `AsyncFd`/`SourceFd` would register.
                            assert!(r.as_raw_fd() >= 0);
                            assert_eq!(r.as_fd().as_raw_fd(), r.as_raw_fd());
                            // Then the sync path: block until readable.
                            r.wait().unwrap();
                            waited = true;
                        }
                    }
                    Step::WantRead | Step::Complete => break,
                }
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(waited, "the device SignOp must have suspended on its fd");
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "device-signed handshake must complete and verify"
        );
    }

    /// A plaintext `close_notify` record injected before the handshake
    /// completes must be a hard error on every engine, and must never make
    /// the connection report a completed (i.e. peer-authenticated) handshake
    /// — not even when the caller ignores the error and drives again.
    #[test]
    fn injected_close_notify_before_handshake_never_completes() {
        // A warning-level close_notify in a TLS 1.2 plaintext record.
        const CLOSE_NOTIFY: &[u8] = &[21, 0x03, 0x03, 0, 2, 1, 0];

        let clients = [
            ("client-1.2", tls12_client_cfg()),
            ("client-1.3", tls13_client_cfg(None)),
            ("client-auto", auto_client_cfg()),
        ];
        for (name, cfg) in clients {
            let mut c = Connection::client(&cfg).unwrap();
            // Drain the ClientHello so `drive` cannot report `WantWrite`.
            let _ = c.pop().unwrap();
            assert!(
                matches!(
                    c.feed(CLOSE_NOTIFY),
                    Err(Error::AlertReceived(AlertDescription::CloseNotify))
                ),
                "{name}: pre-handshake close_notify must be fatal"
            );
            assert!(!c.is_handshake_complete(), "{name}");
            assert!(!c.received_close_notify(), "{name}");
            assert!(c.peer_certificates().is_empty(), "{name}");
            // A caller that ignores the error must not be told all is well.
            assert!(c.handshake().is_err(), "{name}");
            assert!(c.drive().is_err(), "{name}");
            assert!(c.send(b"secret").is_err(), "{name}");
        }

        let servers = [
            ("server-1.2", tls12_server_cfg()),
            ("server-1.3", tls13_server_cfg(false)),
        ];
        for (name, cfg) in servers {
            let mut s = Connection::server(&cfg).unwrap();
            assert!(
                matches!(
                    s.feed(CLOSE_NOTIFY),
                    Err(Error::AlertReceived(AlertDescription::CloseNotify))
                ),
                "{name}: pre-handshake close_notify must be fatal"
            );
            assert!(!s.is_handshake_complete(), "{name}");
            assert!(!s.received_close_notify(), "{name}");
            assert!(s.handshake().is_err(), "{name}");
            assert!(s.drive().is_err(), "{name}");
            assert!(s.send(b"secret").is_err(), "{name}");
        }

        // The version-spanning server never even resolves an engine: it must
        // report neither completion nor progress.
        let mut auto = Connection::server(&auto_server_cfg()).unwrap();
        let _ = auto.feed(CLOSE_NOTIFY);
        assert!(!auto.is_handshake_complete());
        assert!(auto.send(b"secret").is_err());
    }

    /// The same injection *mid-handshake* (after the ServerHello flight, while
    /// the client is still waiting for the server's Finished) is equally fatal.
    #[test]
    fn close_notify_mid_handshake_is_fatal() {
        const CLOSE_NOTIFY: &[u8] = &[21, 0x03, 0x03, 0, 2, 1, 0];
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        let _ = client.handshake();
        let ch = client.pop().unwrap();
        server.feed(&ch).unwrap();
        let flight = server.pop().unwrap();
        client.feed(&flight).unwrap();
        assert!(!client.is_handshake_complete());
        assert!(matches!(
            client.feed(CLOSE_NOTIFY),
            Err(Error::AlertReceived(AlertDescription::CloseNotify))
        ));
        assert!(!client.is_handshake_complete());
        assert!(client.handshake().is_err());
    }

    /// A close_notify *after* the handshake completed is still the graceful
    /// shutdown it always was.
    #[test]
    fn close_notify_after_handshake_is_graceful() {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        server.close().unwrap();
        let bye = server.pop().unwrap();
        client.feed(&bye).unwrap();
        assert!(client.received_close_notify());
        // Completion reporting is sticky: the handshake really did complete.
        assert!(client.is_handshake_complete());
    }
}
