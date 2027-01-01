//! `purecrypto q_client` — open a QUIC v1 or v2 connection over UDP.
//!
//! This binary is a thin shim that injects `-quic` into the argument
//! list and dispatches into [`crate::s_client::run`]. The shared
//! `s_client.rs` dispatcher routes `-quic` to the QUIC-specific UDP
//! driver in [`crate::quic_cli`]. The plumbing mirrors the
//! `s_dtls_client` shim.
//!
//! Use `-quic_versions` to select v1 (RFC 9000) or v2 (RFC 9369).
//! Each exchange sends stdin over a bidirectional stream by default.
//! `-uni` uses one unidirectional stream each way. `-datagram` sends
//! one DATAGRAM frame per line (RFC 9221).

use crate::s_client;
use crate::util::Args;

pub(crate) fn run(args: Args) {
    // Inject `-quic` ahead of the user's flags. Right-most wins, so
    // `q_client -tls1_3 ...` still demotes to TLS 1.3 over TCP — useful
    // as an escape hatch when comparing behavior.
    s_client::run(args.with_prefix(&["-quic"]));
}
