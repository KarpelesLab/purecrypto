//! QUIC v1 (RFC 9000) and v2 (RFC 9369) — transport layer over UDP, secured
//! by TLS 1.3 keys per RFC 9001. Includes RFC 9002 loss recovery +
//! congestion control, RFC 9221 unreliable datagram extension and RFC 9368
//! compatible version negotiation.
//!
//! This module is sans-I/O: the engine takes wire datagrams via `feed`
//! and produces wire datagrams via `pop`. The host wires it to a
//! `UdpSocket`.
//!
//! The [`QuicConnection`] state machine drives the full v1 transport over
//! the sans-I/O feed/pop seam: varint / packet-number / frame codecs and
//! transport parameters, per-direction Initial + Handshake + 1-RTT keys
//! with header protection (RFC 9001 §5), the TLS-QUIC seam (`QuicHooks`),
//! per-level CRYPTO reassembly, ACK emission, RFC 9002 loss recovery with
//! NewReno congestion control, streams with flow control, Retry + address
//! validation, connection-ID rotation, key update, and RFC 9221 unreliable
//! DATAGRAMs, the RFC 9000 §10.1 idle timeout, the §10.2 immediate close
//! (application CONNECTION_CLOSE with the closing / draining states), and
//! §9 connection migration. [`QuicServer`] additionally emits §10.3
//! stateless resets for datagrams whose Connection ID it has no state for.
//! RFC 9001 §4.6 0-RTT is supported on both sides: a client that resumes with
//! a [`QuicSession`] can open streams and write before the handshake
//! completes, and a server that opts in accepts that early data. A server may
//! advertise a §9.6 [`PreferredAddress`] and a client migrate to it. Out of
//! scope: HTTP/3.

// QUIC v1 is shipped and interops with quic-go in both roles and with
// OpenSSL's QUIC client (`tools/quic-interop/`, CI). A
// number of parsed-but-not-yet-consumed packet/header
// fields, ACK/version-negotiation codec helpers, ECN counters, PnSet query
// methods, and reserved RFC 9000 stream-state variants are intentionally
// retained for that pending work and for protocol-completeness/auditability
// against the RFCs. Rather than scatter per-item `#[allow]`s, dead_code is
// suppressed module-wide here; revisit and tighten once interop work lands.
#![allow(dead_code)]

pub(crate) mod ack;
pub(crate) mod cid;
pub(crate) mod client;
pub(crate) mod congestion;
pub(crate) mod connection;
pub(crate) mod crypto;
pub(crate) mod crypto_buf;
pub(crate) mod datagram;
pub mod ecn;
pub(crate) mod endpoint;
pub(crate) mod frame;
pub(crate) mod loss;
pub(crate) mod path;
pub(crate) mod peek;
pub(crate) mod pkt;
pub(crate) mod pn;
pub(crate) mod reset;
pub(crate) mod retry;
pub(crate) mod server;
pub(crate) mod stream;
pub(crate) mod streams;
pub(crate) mod tls_glue;
pub mod transport_params;
pub(crate) mod varint;
pub mod version;

pub use cid::ConnectionIdGenerator;
pub use connection::handover::ExportedState;
pub use connection::{
    CloseInfo, CloseInitiator, CloseKind, DEFAULT_MAX_IDLE_TIMEOUT_MS, QuicConfig, QuicConnection,
    QuicSession, Role,
};
pub use ecn::EcnCodepoint;
pub use peek::{peek_destination_cid, peek_initial_sni, peek_initial_sni_datagrams};
// Re-export so callers can name the peek's return type from `quic` directly.
pub use crate::tls::ClientHelloInfo;
pub use server::{ClosedConnection, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_HALF_OPEN, QuicServer};
pub use stream::StreamId;
pub use transport_params::{PreferredAddress, TransportParameters, VersionInformation};
pub use version::{QuicVersion, SUPPORTED_VERSIONS};
