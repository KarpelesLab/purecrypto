//! Export / import of an established server QUIC connection, for live
//! process handover (a seamless binary upgrade that keeps HTTP/3 connections
//! open).
//!
//! The old process waits until a connection is *quiescent*, exports it with
//! [`QuicConnection::export_established`], ships the blob to the new process
//! (over IPC, together with the shared UDP socket) and the new process
//! rebuilds it with [`QuicConnection::import_established`] — or, for a
//! connection hosted by a [`QuicServer`](crate::quic::QuicServer), with
//! [`QuicServer::export_connection`](crate::quic::QuicServer::export_connection)
//! and [`QuicServer::import_connection`](crate::quic::QuicServer::import_connection).
//! The peer notices nothing: packets keep arriving for the same connection
//! IDs, under the same 1-RTT keys, and streams, ACKs and key updates carry on
//! where they left off.
//!
//! # Quiescence
//!
//! A connection can only be exported when nothing about it is in motion, so
//! that no loss-recovery or retransmission state has to travel:
//!
//! * it is a server whose handshake is complete and confirmed —
//!   HANDSHAKE_DONE sent *and acknowledged* — and whose Initial, Handshake
//!   and 0-RTT keys are gone;
//! * no packet it sent is outstanding (everything ack-eliciting or counted
//!   in flight has been acknowledged), and no PTO probe is owed;
//! * no stream has unsent, unacknowledged or queued-for-retransmission data,
//!   an unsent FIN or RESET_STREAM / STOP_SENDING / MAX_STREAM_DATA, received
//!   bytes the application has not read yet, or out-of-order received
//!   fragments; no connection-level flow-control or stream-limit frame is
//!   queued. Open streams with empty buffers are fine and are carried (an
//!   HTTP/3 connection keeps its control and QPACK streams open for good);
//! * nothing else is queued for transmission — an ACK excepted, which is
//!   regenerated from the carried received-packet ranges (and sent at the
//!   importer's first opportunity);
//! * no key update awaits confirmation, no previous-phase read keys are
//!   still retained (RFC 9001 §6.5: they go 3×PTO after the update), no path
//!   validation or migration is in progress, no off-path PATH_RESPONSE is
//!   owed, no NEW_CONNECTION_ID / RETIRE_CONNECTION_ID is owed, and no
//!   DATAGRAM is queued in either direction;
//! * it is not closing, draining or closed.
//!
//! Otherwise the export fails with [`Error::InappropriateState`]; the caller
//! stops opening new work on the connection and retries later.
//!
//! # What travels
//!
//! The QUIC version (in use, original and negotiated); the 1-RTT traffic
//! secrets of both directions for the current key phase, the phase bit and
//! the header-protection keys (the next key-update generation is derived
//! from the secrets, RFC 9001 §6.1), the per-key replay window and the AEAD
//! usage / integrity counters; the negotiated TLS facts (ALPN, SNI, cipher
//! suite, key-exchange group, client certificate chain, resumption / HRR /
//! 0-RTT flags); every local and peer connection ID with its sequence number
//! and stateless-reset token, which of the peer's is in use, both
//! `retire_prior_to` values and the issuing high-water marks; the
//! Application packet-number space (next PN, largest received, largest
//! acknowledged, ranges still to acknowledge, ECN counts and the
//! ack-eliciting state); both transport-parameter sets; connection flow
//! control and stream limits in both directions; every open stream's
//! offsets, credit, FIN / RESET state; the path (peer address, validation
//! and anti-amplification state, `max_datagram_size`, ECN validation); the
//! RTT estimator; the congestion window and slow-start threshold; the
//! stateless-reset key; and the idle time already elapsed.
//!
//! # What does not
//!
//! * **The TLS engine.** An imported connection has none: QUIC owns the
//!   1-RTT keys and its own key updates, and a client sends no
//!   post-handshake TLS message over QUIC, so none is needed. Consequently
//!   the importer issues no further session tickets — the resumption master
//!   secret lives inside the engine and is not carried — and any CRYPTO data
//!   a client sends after the handover is answered like an unexpected
//!   message. Tickets the server issued during the handshake stay valid
//!   (they are sealed with `tls.ticket_key`, which both processes share).
//! * **Timestamps.** `Instant` is not portable across processes. The idle
//!   timer resumes with the time already elapsed, but the arrival times of
//!   packets still to be acknowledged are not kept: the regenerated ACK goes
//!   out at once, with a zero ACK Delay. The congestion controller's
//!   recovery period is closed; `cwnd` and `ssthresh` are kept.
//! * **The spin bit**, which this stack never sets.
//!
//! # Format
//!
//! `"PCQH"`, a big-endian `u16` format version, the fields, and a SHA-256
//! digest of everything before it. A blob from an unknown format version is
//! rejected with [`Error::UnsupportedVersion`] (the caller then closes the
//! connection); a malformed or corrupted one with [`Error::Decode`]. The
//! blob carries traffic secrets: it is wiped when dropped, its `Debug`
//! output is redacted, and it must only ever travel over a channel as
//! trusted as the process memory it came from.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::RangeInclusive;
use core::time::Duration;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Instant;

use super::{EngineSide, QuicConfig, QuicConnection, Role};
use crate::hash::{Digest, Sha256};
use crate::quic::cid::{CidEntry, CidPair, CidPool, ConnectionId, LocalCidSource};
use crate::quic::crypto::{
    AeadAlg, PnReplayWindow, derive_dir_keys_preserve_hp, derive_next_application_secret,
};
use crate::quic::crypto_buf::CryptoBuf;
use crate::quic::datagram::DatagramQueues;
use crate::quic::ecn::{EcnCodepoint, EcnValidation};
use crate::quic::endpoint::Endpoint;
use crate::quic::frame::EcnCounts;
use crate::quic::loss::{LossContext, LossState};
use crate::quic::path::{Path, PathChallengeState};
use crate::quic::pn::{AckRanges, PnSpace, PnSpaceId};
use crate::quic::stream::{RecvState, RecvStream, SendState, SendStream, Stream, StreamId};
use crate::quic::streams::Streams;
use crate::quic::transport_params::TransportParameters;
use crate::quic::version::QuicVersion;
use crate::tls::Error;
use crate::tls::quic_hooks::Level;
use crate::zeroize::Zeroizing;

/// Leading magic of an exported-connection blob ("PureCrypto Quic Handover").
const MAGIC: &[u8; 4] = b"PCQH";
/// The format version this build writes, and the only one it reads.
const FORMAT_VERSION: u16 = 1;
/// Length of the trailing SHA-256 digest.
const DIGEST_LEN: usize = 32;

/// The serialized state of an established, quiescent server QUIC connection,
/// produced by [`QuicConnection::export_established`] and consumed by
/// [`QuicConnection::import_established`].
///
/// The bytes are opaque and versioned (see the [module docs](self)). They
/// contain the connection's 1-RTT traffic secrets: the buffer is wiped on
/// drop, `Debug` prints only the length, and the blob must only cross a
/// channel as trusted as the memory of the processes at either end.
pub struct ExportedState(Zeroizing<Vec<u8>>);

impl ExportedState {
    /// The serialized blob, to hand to the importing process.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Length of the blob in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false`: a blob carries at least its header and digest.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for ExportedState {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for ExportedState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ExportedState([REDACTED; {} bytes])", self.0.len())
    }
}

/// What an imported connection reports in place of its (absent) TLS engine:
/// the facts the handshake settled. Nothing secret.
pub(super) struct ImportedTls {
    pub(super) alpn: Option<Vec<u8>>,
    pub(super) sni: Option<String>,
    pub(super) group: Option<crate::tls::NamedGroup>,
    pub(super) peer_certificates: Vec<Vec<u8>>,
    pub(super) psk_used: bool,
    pub(super) hello_retry_request: bool,
    pub(super) early_data_accepted: bool,
}

// ---------------------------------------------------------------------------
// Wire helpers
// ---------------------------------------------------------------------------

/// Append-only encoder. The buffer is wiped on drop (it holds secrets).
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    fn new() -> Self {
        Writer(Zeroizing::new(Vec::with_capacity(1024)))
    }
    fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.u8(v as u8);
    }
    fn u16(&mut self, v: u16) {
        self.raw(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.raw(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.raw(&v.to_be_bytes());
    }
    fn u128(&mut self, v: u128) {
        self.raw(&v.to_be_bytes());
    }
    fn len(&mut self, n: usize) {
        // Every collection here is tiny; u32 is ample and keeps the reader's
        // allocation bound simple.
        self.u32(u32::try_from(n).unwrap_or(u32::MAX));
    }
    fn bytes(&mut self, b: &[u8]) {
        self.len(b.len());
        self.raw(b);
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(v) => {
                self.u8(1);
                self.u64(v);
            }
            None => self.u8(0),
        }
    }
    fn opt_bytes(&mut self, v: Option<&[u8]>) {
        match v {
            Some(b) => {
                self.u8(1);
                self.bytes(b);
            }
            None => self.u8(0),
        }
    }
    fn dur(&mut self, d: Duration) {
        self.u64(d.as_secs());
        self.u32(d.subsec_nanos());
    }
    fn cid(&mut self, c: &ConnectionId) {
        self.bytes(c.as_slice());
    }
    fn addr(&mut self, a: Option<SocketAddr>) {
        match a {
            None => self.u8(0),
            Some(SocketAddr::V4(v4)) => {
                self.u8(4);
                self.raw(&v4.ip().octets());
                self.u16(v4.port());
            }
            Some(SocketAddr::V6(v6)) => {
                self.u8(6);
                self.raw(&v6.ip().octets());
                self.u16(v6.port());
                self.u32(v6.flowinfo());
                self.u32(v6.scope_id());
            }
        }
    }
}

/// Bounds-checked decoder. Every failure is [`Error::Decode`].
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Decode)?;
        let s = self.buf.get(self.pos..end).ok_or(Error::Decode)?;
        self.pos = end;
        Ok(s)
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Decode),
        }
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.arr()?))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
    fn u128(&mut self) -> Result<u128, Error> {
        Ok(u128::from_be_bytes(self.arr()?))
    }
    /// A collection length, refused when even `min_item` bytes per element
    /// would overrun the input (so a corrupt count cannot drive a huge
    /// allocation).
    fn count(&mut self, min_item: usize) -> Result<usize, Error> {
        let n = self.u32()? as usize;
        if n.saturating_mul(min_item.max(1)) > self.remaining() {
            return Err(Error::Decode);
        }
        Ok(n)
    }
    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = self.count(1)?;
        self.take(n)
    }
    fn opt_u64(&mut self) -> Result<Option<u64>, Error> {
        Ok(if self.bool()? {
            Some(self.u64()?)
        } else {
            None
        })
    }
    fn opt_bytes(&mut self) -> Result<Option<&'a [u8]>, Error> {
        Ok(if self.bool()? {
            Some(self.bytes()?)
        } else {
            None
        })
    }
    fn dur(&mut self) -> Result<Duration, Error> {
        let secs = self.u64()?;
        let nanos = self.u32()?;
        if nanos >= 1_000_000_000 {
            return Err(Error::Decode);
        }
        Ok(Duration::new(secs, nanos))
    }
    fn cid(&mut self) -> Result<ConnectionId, Error> {
        ConnectionId::from_slice(self.bytes()?).ok_or(Error::Decode)
    }
    fn addr(&mut self) -> Result<Option<SocketAddr>, Error> {
        Ok(match self.u8()? {
            0 => None,
            4 => {
                let ip = Ipv4Addr::from(self.arr::<4>()?);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, self.u16()?)))
            }
            6 => {
                let ip = Ipv6Addr::from(self.arr::<16>()?);
                let port = self.u16()?;
                let flow = self.u32()?;
                let scope = self.u32()?;
                Some(SocketAddr::V6(SocketAddrV6::new(ip, port, flow, scope)))
            }
            _ => return Err(Error::Decode),
        })
    }
}

fn send_state_code(s: SendState) -> u8 {
    match s {
        SendState::Ready => 0,
        SendState::Send => 1,
        SendState::DataSent => 2,
        SendState::DataRecvd => 3,
        SendState::ResetSent => 4,
        SendState::ResetRecvd => 5,
    }
}

fn send_state_from(c: u8) -> Result<SendState, Error> {
    Ok(match c {
        0 => SendState::Ready,
        1 => SendState::Send,
        2 => SendState::DataSent,
        3 => SendState::DataRecvd,
        4 => SendState::ResetSent,
        5 => SendState::ResetRecvd,
        _ => return Err(Error::Decode),
    })
}

fn recv_state_code(s: RecvState) -> u8 {
    match s {
        RecvState::Recv => 0,
        RecvState::SizeKnown => 1,
        RecvState::DataRecvd => 2,
        RecvState::DataRead => 3,
        RecvState::ResetRecvd => 4,
        RecvState::ResetRead => 5,
    }
}

fn recv_state_from(c: u8) -> Result<RecvState, Error> {
    Ok(match c {
        0 => RecvState::Recv,
        1 => RecvState::SizeKnown,
        2 => RecvState::DataRecvd,
        3 => RecvState::DataRead,
        4 => RecvState::ResetRecvd,
        5 => RecvState::ResetRead,
        _ => return Err(Error::Decode),
    })
}

fn ecn_validation_code(v: EcnValidation) -> u8 {
    match v {
        EcnValidation::Testing => 0,
        EcnValidation::Capable => 1,
        EcnValidation::Failed => 2,
    }
}

fn ecn_validation_from(c: u8) -> Result<EcnValidation, Error> {
    Ok(match c {
        0 => EcnValidation::Testing,
        1 => EcnValidation::Capable,
        2 => EcnValidation::Failed,
        _ => return Err(Error::Decode),
    })
}

fn write_ecn(w: &mut Writer, c: &EcnCounts) {
    w.u64(c.ect0);
    w.u64(c.ect1);
    w.u64(c.ce);
}

fn read_ecn(r: &mut Reader<'_>) -> Result<EcnCounts, Error> {
    Ok(EcnCounts {
        ect0: r.u64()?,
        ect1: r.u64()?,
        ce: r.u64()?,
    })
}

fn write_u64_set(w: &mut Writer, s: &BTreeSet<u64>) {
    w.len(s.len());
    for v in s {
        w.u64(*v);
    }
}

fn read_u64_set(r: &mut Reader<'_>) -> Result<BTreeSet<u64>, Error> {
    let n = r.count(8)?;
    let mut s = BTreeSet::new();
    for _ in 0..n {
        s.insert(r.u64()?);
    }
    Ok(s)
}

fn write_u64_map(w: &mut Writer, m: &BTreeMap<u64, u64>) {
    w.len(m.len());
    for (k, v) in m {
        w.u64(*k);
        w.u64(*v);
    }
}

fn read_u64_map(r: &mut Reader<'_>) -> Result<BTreeMap<u64, u64>, Error> {
    let n = r.count(16)?;
    let mut m = BTreeMap::new();
    for _ in 0..n {
        let k = r.u64()?;
        m.insert(k, r.u64()?);
    }
    Ok(m)
}

fn write_cid_pool(w: &mut Writer, p: &CidPool) {
    w.len(p.entries.len());
    for e in p.entries.values() {
        w.u64(e.sequence);
        w.cid(&e.cid);
        match e.reset_token {
            Some(t) => {
                w.u8(1);
                w.raw(&t);
            }
            None => w.u8(0),
        }
    }
    w.u64(p.active_seq);
    w.u64(p.retire_prior_to);
    w.u64(p.limit);
    w.u64(p.issued_high);
    w.len(p.pending_retire.len());
    for s in &p.pending_retire {
        w.u64(*s);
    }
}

fn read_cid_pool(r: &mut Reader<'_>) -> Result<CidPool, Error> {
    let n = r.count(8 + 4 + 1)?;
    if n == 0 {
        return Err(Error::Decode);
    }
    let mut entries = BTreeMap::new();
    for _ in 0..n {
        let sequence = r.u64()?;
        let cid = r.cid()?;
        let reset_token = if r.bool()? {
            Some(r.arr::<16>()?)
        } else {
            None
        };
        let entry = CidEntry {
            cid,
            sequence,
            reset_token,
        };
        if entries.insert(sequence, entry).is_some() {
            return Err(Error::Decode);
        }
    }
    let active_seq = r.u64()?;
    let retire_prior_to = r.u64()?;
    let limit = r.u64()?;
    let issued_high = r.u64()?;
    let m = r.count(8)?;
    let mut pending_retire = Vec::with_capacity(m);
    for _ in 0..m {
        pending_retire.push(r.u64()?);
    }
    // Bounded like a live pool: an entry per active CID, never more than the
    // largest limit either side will grant.
    if limit < 2
        || entries.len() as u64 > limit.max(2) + 1
        || entries.keys().any(|&s| s > issued_high)
    {
        return Err(Error::Decode);
    }
    let first = entries.values().next().cloned().ok_or(Error::Decode)?;
    let mut pool = CidPool::new(first.cid, first.reset_token);
    pool.entries = entries;
    pool.active_seq = active_seq;
    pool.retire_prior_to = retire_prior_to;
    pool.limit = limit;
    pool.issued_high = issued_high;
    pool.pending_retire = pending_retire;
    Ok(pool)
}

/// The length of a traffic secret under `alg`'s hash.
fn secret_len(alg: AeadAlg) -> usize {
    match alg {
        AeadAlg::Aes256Gcm => 48,
        AeadAlg::Aes128Gcm | AeadAlg::ChaCha20Poly1305 => 32,
    }
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

impl QuicConnection {
    /// Checks every quiescence condition of the [module docs](self).
    fn handover_quiescent(&self) -> Result<(), Error> {
        let fail = Err(Error::InappropriateState);
        if self.role != Role::Server
            || self.closed
            || self.draining
            || self.pending_close.is_some()
            || self.close_deadline.is_some()
        {
            return fail;
        }
        // Handshake complete, confirmed, HANDSHAKE_DONE acknowledged.
        if !self.handshake_complete
            || !self.handshake_confirmed
            || !self.handshake_done_acked
            || self.handshake_done_pending
            || !self.one_rtt_phase_initialized
            || self.peer_params.is_none()
            || self.peer_params_remembered
            || self.pending_retry_datagram.is_some()
        {
            return fail;
        }
        // Initial / Handshake / 0-RTT keys discarded.
        for lvl in [Level::Initial, Level::Handshake, Level::EarlyData] {
            let lk = self.endpoint.crypto.at(lvl);
            if lk.tx.is_some() || lk.rx.is_some() {
                return fail;
            }
        }
        if self.original_initial_rx.is_some() {
            return fail;
        }
        // No key update in flight, no retained previous-phase read keys.
        let lk = self.endpoint.crypto.at(Level::OneRtt);
        if lk.tx_phase_pending_confirm
            || lk.prev_rx_keys.is_some()
            || self.endpoint.crypto.one_rtt_phase != self.endpoint.crypto.rx_phase
        {
            return fail;
        }
        // Nothing outstanding: no packet still tracked as ack-eliciting or
        // in flight in any space, no probe owed.
        if self.endpoint.loss.per_space.iter().any(|ps| {
            ps.sent_packets
                .values()
                .any(|p| p.ack_eliciting || p.in_flight)
        }) || self.endpoint.loss.probe_space().is_some()
            || self.ping_pending
        {
            return fail;
        }
        // CRYPTO streams idle at every level.
        for lvl in [
            Level::Initial,
            Level::EarlyData,
            Level::Handshake,
            Level::OneRtt,
        ] {
            if !self.endpoint.bufs.at(lvl).is_idle() {
                return fail;
            }
        }
        // Streams: nothing queued at the connection level, every open stream
        // with empty buffers.
        let streams = self.streams.as_ref().ok_or(Error::InappropriateState)?;
        if streams.has_pending()
            || streams.data_blocked_at.is_some()
            || streams.streams_blocked_bidi_at.is_some()
            || streams.streams_blocked_uni_at.is_some()
        {
            return fail;
        }
        for s in streams.map.values() {
            if let Some(send) = s.send.as_ref()
                && (send.has_outbound()
                    || send.has_unacked()
                    || send.reset_pending
                    || send.write_off != send.sent_offset)
            {
                return fail;
            }
            if let Some(recv) = s.recv.as_ref()
                && (!recv.delivered.is_empty()
                    || !recv.pending.is_empty()
                    || recv.max_data_pending
                    || recv.stop_sending_pending.is_some()
                    || recv.read_off != recv.next_offset)
            {
                return fail;
            }
        }
        // Path: no validation or migration in progress, nothing owed.
        if self.migration.is_some()
            || self.path.has_outstanding()
            || self.path.has_pending_challenge()
            || self.path.has_pending_response()
            || !self.offpath_responses.is_empty()
        {
            return fail;
        }
        // Connection IDs: both pools set up, nothing owed either way.
        let (Some(_), Some(remote)) = (self.cid_local.as_ref(), self.cid_remote.as_ref()) else {
            return fail;
        };
        if !remote.pending_retire.is_empty() || !self.new_cids_issued {
            return fail;
        }
        // DATAGRAM queues empty in both directions.
        if !self.datagram_queues.outbound.is_empty() || !self.datagram_queues.inbound.is_empty() {
            return fail;
        }
        Ok(())
    }

    /// Serializes this established server connection for a live process
    /// handover (see the [`handover`](self) module docs).
    ///
    /// Fails with [`Error::InappropriateState`] unless the connection is a
    /// server and *quiescent*: handshake confirmed (HANDSHAKE_DONE
    /// acknowledged) and earlier-level keys discarded, nothing sent still
    /// unacknowledged, no buffered stream data either way, nothing queued but
    /// an ACK, no key update / path validation / migration in progress, not
    /// closing or draining. Open streams with empty buffers are carried. The
    /// caller stops opening new work on the connection and retries.
    ///
    /// After a successful export the connection must not process further
    /// packets or be polled for output: the importing process owns it from
    /// then on (a datagram fed here would advance state the importer never
    /// sees). Drop it once the importer has confirmed.
    pub fn export_established(&self) -> Result<ExportedState, Error> {
        self.handover_quiescent()?;
        let alg = self
            .negotiated_suite
            .and_then(super::suite_to_aead)
            .ok_or(Error::InappropriateState)?;
        let suite = self.negotiated_suite.unwrap_or_default();
        let now = self.now_since_start();
        let peer_params = self.peer_params.as_ref().ok_or(Error::InappropriateState)?;
        let streams = self.streams.as_ref().ok_or(Error::InappropriateState)?;
        let cid_local = self.cid_local.as_ref().ok_or(Error::InappropriateState)?;
        let cid_remote = self.cid_remote.as_ref().ok_or(Error::InappropriateState)?;

        let mut w = Writer::new();
        w.raw(MAGIC);
        w.u16(FORMAT_VERSION);

        // -- version / role -------------------------------------------------
        w.u8(1); // role: server
        w.u32(self.version.wire());
        w.u32(self.original_version.wire());
        match self.negotiated_version {
            Some(v) => {
                w.u8(1);
                w.u32(v.wire());
            }
            None => w.u8(0),
        }

        // -- TLS facts ------------------------------------------------------
        w.u16(suite);
        w.opt_bytes(self.alpn_protocol());
        w.opt_bytes(self.peer_server_name().map(str::as_bytes));
        match self.negotiated_group() {
            Some(g) => {
                w.u8(1);
                w.u16(g.codepoint());
            }
            None => w.u8(0),
        }
        let certs = self.peer_certificates();
        w.len(certs.len());
        for c in certs {
            w.bytes(c);
        }
        w.bool(self.is_resumed());
        w.bool(self.hello_retry_request_used());
        w.bool(self.early_data_accepted() == Some(true));

        // -- 1-RTT keys -----------------------------------------------------
        let phase = self.endpoint.crypto.one_rtt_phase & 1;
        let lk = self.endpoint.crypto.at(Level::OneRtt);
        let tx = lk
            .tx_by_phase
            .get(phase as usize)
            .and_then(Option::as_ref)
            .or(lk.tx.as_ref())
            .ok_or(Error::InappropriateState)?;
        let rx = lk
            .rx_by_phase
            .get(phase as usize)
            .and_then(Option::as_ref)
            .or(lk.rx.as_ref())
            .ok_or(Error::InappropriateState)?;
        if tx.secret.len() != secret_len(alg)
            || rx.secret.len() != secret_len(alg)
            || lk.tx_hp_key_bytes.len() != alg.key_len()
            || lk.rx_hp_key_bytes.len() != alg.key_len()
        {
            return Err(Error::InappropriateState);
        }
        w.u8(phase);
        w.bytes(&tx.secret);
        w.bytes(&rx.secret);
        w.bytes(&lk.tx_hp_key_bytes);
        w.bytes(&lk.rx_hp_key_bytes);
        let (top, low, bits, seeded) = lk.rx_pn_window.to_parts();
        w.u64(top);
        w.u64(low);
        w.u128(bits);
        w.bool(seeded);
        w.u64(lk.tx_packets);
        w.u64(lk.rx_aead_failures);
        let (crypto_rx, crypto_tx) = self.endpoint.bufs.at(Level::OneRtt).offsets();
        w.u64(crypto_rx);
        w.u64(crypto_tx);

        // -- connection IDs -------------------------------------------------
        w.cid(&self.endpoint.cids.local);
        w.cid(&self.endpoint.cids.peer);
        write_cid_pool(&mut w, cid_local);
        write_cid_pool(&mut w, cid_remote);
        w.opt_bytes(self.original_dcid.as_ref().map(ConnectionId::as_slice));
        w.opt_bytes(self.retry_scid.as_ref().map(ConnectionId::as_slice));
        w.raw(self.reset_key.as_bytes());

        // -- Application packet-number space --------------------------------
        let pn = &self.endpoint.pn.application;
        w.u64(pn.next_tx);
        w.opt_u64(pn.largest_rx);
        w.opt_u64(pn.largest_acked_tx);
        let ranges = pn.pending_ack.ranges();
        w.len(ranges.len());
        for r in ranges {
            w.u64(*r.start());
            w.u64(*r.end());
        }
        w.bool(pn.ack_eliciting_pending);
        w.u8(pn.eliciting_since_ack);
        w.bool(pn.ack_due);
        write_ecn(&mut w, &pn.rx_ecn);

        // -- transport parameters -------------------------------------------
        let mut tp = Vec::new();
        self.our_params.encode(&mut tp);
        w.bytes(&tp);
        tp.clear();
        peer_params.encode(&mut tp);
        w.bytes(&tp);

        // -- streams --------------------------------------------------------
        for v in [
            streams.peer_max_bidi,
            streams.peer_max_uni,
            streams.self_max_bidi,
            streams.self_max_uni,
            streams.self_max_bidi_announced,
            streams.self_max_uni_announced,
            streams.peer_bidi_used,
            streams.peer_uni_used,
            streams.peer_bidi_closed,
            streams.peer_uni_closed,
            streams.self_max_bidi_window,
            streams.self_max_uni_window,
            streams.next_local_bidi,
            streams.next_local_uni,
            streams.opened_local_bidi,
            streams.opened_local_uni,
            streams.conn_send_max,
            streams.conn_send_used,
            streams.conn_recv_max,
            streams.conn_recv_max_announced,
            streams.conn_recv_used,
            streams.conn_recv_window,
            streams.conn_consumed,
            streams.peer_initial_max_stream_data_bidi_local,
            streams.peer_initial_max_stream_data_bidi_remote,
            streams.peer_initial_max_stream_data_uni,
            streams.self_initial_max_stream_data_bidi_local,
            streams.self_initial_max_stream_data_bidi_remote,
            streams.self_initial_max_stream_data_uni,
        ] {
            w.u64(v);
        }
        write_u64_set(&mut w, &streams.implicit_open_bidi);
        write_u64_set(&mut w, &streams.implicit_open_uni);
        write_u64_map(&mut w, &streams.retired_final_size);
        write_u64_map(&mut w, &streams.stream_high_offset);
        w.len(streams.map.len());
        for (id, s) in &streams.map {
            w.u64(*id);
            match s.send.as_ref() {
                Some(send) => {
                    w.u8(1);
                    w.u8(send_state_code(send.state));
                    w.u64(send.sent_offset);
                    w.u64(send.acked_offset);
                    w.opt_u64(send.fin_offset);
                    w.bool(send.fin_sent);
                    w.bool(send.fin_acked);
                    w.u64(send.peer_max_data);
                    w.opt_u64(send.reset_code);
                    w.opt_u64(send.blocked_at);
                    write_u64_map(&mut w, &send.acked_ranges);
                }
                None => w.u8(0),
            }
            match s.recv.as_ref() {
                Some(recv) => {
                    w.u8(1);
                    w.u8(recv_state_code(recv.state));
                    w.u64(recv.next_offset);
                    w.opt_u64(recv.fin_offset);
                    w.u64(recv.max_data);
                    w.u64(recv.max_data_announced);
                    w.u64(recv.window);
                    w.opt_u64(recv.reset_code);
                    w.bool(recv.stop_sending_sent);
                    w.u64(recv.conn_fc_credited);
                }
                None => w.u8(0),
            }
        }

        // -- path -----------------------------------------------------------
        w.addr(self.peer_addr);
        w.bool(self.peer_addr_validated);
        w.bool(self.active_path.validated);
        w.u64(self.active_path.bytes_recv);
        w.u64(self.active_path.bytes_sent);
        w.u64(self.endpoint.cc.max_datagram_size);
        w.u8(ecn_validation_code(self.ecn_tx));
        write_ecn(&mut w, &self.ecn_acked);
        w.u64(self.endpoint.cc.ecn_ce_counters[PnSpaceId::Application as usize]);

        // -- RTT estimator / congestion ---------------------------------------
        let loss = &self.endpoint.loss;
        w.dur(loss.latest_rtt);
        w.dur(loss.smoothed_rtt);
        w.dur(loss.rttvar);
        w.dur(loss.min_rtt);
        w.bool(loss.first_rtt_sample.is_some());
        w.dur(loss.max_ack_delay);
        w.u8(loss.ack_delay_exponent);
        w.u32(loss.pto_count);
        w.opt_u64(loss.per_space[PnSpaceId::Application as usize].largest_acked_packet);
        w.u64(self.endpoint.cc.cwnd);
        w.u64(self.endpoint.cc.ssthresh);

        // -- idle timer -------------------------------------------------------
        let idle = now
            .saturating_sub(self.last_recv_activity)
            .saturating_add(self.idle_elapsed_before_start);
        w.dur(idle);

        let digest = Sha256::digest(&w.0);
        w.raw(&digest);
        Ok(ExportedState(w.0))
    }

    // -----------------------------------------------------------------------
    // Import
    // -----------------------------------------------------------------------

    /// Rebuilds a server connection from a blob made by
    /// [`Self::export_established`] — possibly in another process, running
    /// another build of this crate.
    ///
    /// `cfg` supplies what is not connection state: the connection-ID
    /// generator for the IDs issued from now on, the versions this
    /// deployment speaks, the retry and stateless-reset keys (the reset key
    /// carried in the blob is used when `cfg.reset_key` is `None`), and
    /// whether client certificates are required. Its TLS identity is not
    /// used: no handshake runs. The connection's transport parameters are
    /// the ones it advertised originally and come from the blob.
    ///
    /// `now` anchors the connection's clock: [`Self::next_timeout`] /
    /// [`Self::on_timeout`] and the `*_at` feeds measure time since `now`,
    /// as they measure time since construction on a fresh connection. The
    /// idle time already elapsed in the exporting process still counts
    /// against the idle timeout.
    ///
    /// The connection answers to every local connection ID it had issued and
    /// sends to the peer address it was using. If the peer was owed an
    /// acknowledgment, it goes out with the first datagram.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedVersion`] for a blob in a format version this
    /// build does not read (close the connection instead), [`Error::Decode`]
    /// for a malformed or corrupted blob, [`Error::IllegalParameter`] when the
    /// connection's IDs are not as long as the CIDs `cfg` mints
    /// ([`QuicConfig::connection_id_generator`], 8 random bytes by default —
    /// the exporting and importing processes must agree), and the
    /// [`Self::server`] errors for an unusable `cfg`.
    pub fn import_established(state: &[u8], cfg: &QuicConfig, now: Instant) -> Result<Self, Error> {
        super::validate_versions(cfg)?;
        if state.len() < MAGIC.len() + 2 + DIGEST_LEN || &state[..MAGIC.len()] != MAGIC {
            return Err(Error::Decode);
        }
        let format = u16::from_be_bytes([state[4], state[5]]);
        if format != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let (body, digest) = state.split_at(state.len() - DIGEST_LEN);
        if Sha256::digest(body)[..] != digest[..] {
            return Err(Error::Decode);
        }
        let mut r = Reader {
            buf: body,
            pos: MAGIC.len() + 2,
        };
        let conn = Self::decode_established(&mut r, cfg, now)?;
        if r.remaining() != 0 {
            return Err(Error::Decode);
        }
        Ok(conn)
    }

    fn decode_established(
        r: &mut Reader<'_>,
        cfg: &QuicConfig,
        now: Instant,
    ) -> Result<Self, Error> {
        let version_of = |w: u32| QuicVersion::from_wire(w).ok_or(Error::Decode);

        // -- version / role -------------------------------------------------
        if r.u8()? != 1 {
            return Err(Error::Decode);
        }
        let version = version_of(r.u32()?)?;
        let original_version = version_of(r.u32()?)?;
        let negotiated_version = if r.bool()? {
            Some(version_of(r.u32()?)?)
        } else {
            None
        };

        // -- TLS facts ------------------------------------------------------
        let suite = r.u16()?;
        let alg = super::suite_to_aead(suite).ok_or(Error::Decode)?;
        let alpn = r.opt_bytes()?.map(<[u8]>::to_vec);
        let sni = match r.opt_bytes()? {
            Some(b) => Some(String::from(
                core::str::from_utf8(b).map_err(|_| Error::Decode)?,
            )),
            None => None,
        };
        let group = if r.bool()? {
            Some(crate::tls::NamedGroup::from_codepoint(r.u16()?).ok_or(Error::Decode)?)
        } else {
            None
        };
        let ncerts = r.count(4)?;
        let mut peer_certificates = Vec::with_capacity(ncerts);
        for _ in 0..ncerts {
            peer_certificates.push(r.bytes()?.to_vec());
        }
        let psk_used = r.bool()?;
        let hello_retry_request = r.bool()?;
        let early_data_accepted = r.bool()?;

        // -- 1-RTT keys -----------------------------------------------------
        let phase = r.u8()?;
        if phase > 1 {
            return Err(Error::Decode);
        }
        let tx_secret = Zeroizing::new(r.bytes()?.to_vec());
        let rx_secret = Zeroizing::new(r.bytes()?.to_vec());
        let tx_hp = r.bytes()?.to_vec();
        let rx_hp = r.bytes()?.to_vec();
        if tx_secret.len() != secret_len(alg)
            || rx_secret.len() != secret_len(alg)
            || tx_hp.len() != alg.key_len()
            || rx_hp.len() != alg.key_len()
        {
            return Err(Error::Decode);
        }
        let window = PnReplayWindow::from_parts(r.u64()?, r.u64()?, r.u128()?, r.bool()?)
            .ok_or(Error::Decode)?;
        let tx_packets = r.u64()?;
        let rx_aead_failures = r.u64()?;
        let crypto_rx = r.u64()?;
        let crypto_tx = r.u64()?;

        // -- connection IDs -------------------------------------------------
        let local_cid = r.cid()?;
        let peer_cid = r.cid()?;
        let cid_local = read_cid_pool(r)?;
        let cid_remote = read_cid_pool(r)?;
        if !cid_remote.entries.contains_key(&cid_remote.active_seq)
            || cid_remote.entries[&cid_remote.active_seq].cid != peer_cid
            || !cid_local
                .entries
                .values()
                .all(|e| e.cid.len() == local_cid.len())
        {
            return Err(Error::Decode);
        }
        let original_dcid = match r.opt_bytes()? {
            Some(b) => Some(ConnectionId::from_slice(b).ok_or(Error::Decode)?),
            None => None,
        };
        let retry_scid = match r.opt_bytes()? {
            Some(b) => Some(ConnectionId::from_slice(b).ok_or(Error::Decode)?),
            None => None,
        };
        let carried_reset_key = Zeroizing::new(r.arr::<32>()?);
        let reset_key = cfg
            .reset_key
            .clone()
            .unwrap_or_else(|| crate::tls::Secret32::from(*carried_reset_key));

        // -- Application packet-number space --------------------------------
        let mut pn = PnSpace {
            next_tx: r.u64()?,
            largest_rx: r.opt_u64()?,
            largest_acked_tx: r.opt_u64()?,
            ..PnSpace::default()
        };
        let nranges = r.count(16)?;
        let mut ranges: Vec<RangeInclusive<u64>> = Vec::with_capacity(nranges);
        for _ in 0..nranges {
            let start = r.u64()?;
            ranges.push(start..=r.u64()?);
        }
        pn.pending_ack = AckRanges::from_ranges(ranges).ok_or(Error::Decode)?;
        pn.ack_eliciting_pending = r.bool()?;
        pn.eliciting_since_ack = r.u8()?;
        pn.ack_due = r.bool()?;
        pn.rx_ecn = read_ecn(r)?;
        if pn.ack_eliciting_pending {
            // The arrival times did not survive the move (see the module
            // docs): acknowledge right away, as of the import.
            pn.largest_eliciting_arrival_us = Some(0);
            pn.first_eliciting_arrival_us = Some(0);
            pn.ack_due = true;
        }

        // -- transport parameters -------------------------------------------
        let our_params = TransportParameters::decode(r.bytes()?)?;
        let peer_params = TransportParameters::decode(r.bytes()?)?;

        // -- streams --------------------------------------------------------
        let mut streams = Streams::new(Role::Server, &our_params, &peer_params);
        {
            let fields: [&mut u64; 29] = [
                &mut streams.peer_max_bidi,
                &mut streams.peer_max_uni,
                &mut streams.self_max_bidi,
                &mut streams.self_max_uni,
                &mut streams.self_max_bidi_announced,
                &mut streams.self_max_uni_announced,
                &mut streams.peer_bidi_used,
                &mut streams.peer_uni_used,
                &mut streams.peer_bidi_closed,
                &mut streams.peer_uni_closed,
                &mut streams.self_max_bidi_window,
                &mut streams.self_max_uni_window,
                &mut streams.next_local_bidi,
                &mut streams.next_local_uni,
                &mut streams.opened_local_bidi,
                &mut streams.opened_local_uni,
                &mut streams.conn_send_max,
                &mut streams.conn_send_used,
                &mut streams.conn_recv_max,
                &mut streams.conn_recv_max_announced,
                &mut streams.conn_recv_used,
                &mut streams.conn_recv_window,
                &mut streams.conn_consumed,
                &mut streams.peer_initial_max_stream_data_bidi_local,
                &mut streams.peer_initial_max_stream_data_bidi_remote,
                &mut streams.peer_initial_max_stream_data_uni,
                &mut streams.self_initial_max_stream_data_bidi_local,
                &mut streams.self_initial_max_stream_data_bidi_remote,
                &mut streams.self_initial_max_stream_data_uni,
            ];
            for f in fields {
                *f = r.u64()?;
            }
        }
        // Server-initiated stream IDs end in 0b01 (bidi) / 0b11 (uni).
        if streams.next_local_bidi & 3 != 1 || streams.next_local_uni & 3 != 3 {
            return Err(Error::Decode);
        }
        streams.implicit_open_bidi = read_u64_set(r)?;
        streams.implicit_open_uni = read_u64_set(r)?;
        streams.retired_final_size = read_u64_map(r)?;
        streams.stream_high_offset = read_u64_map(r)?;
        let nstreams = r.count(8 + 2)?;
        for _ in 0..nstreams {
            let id = r.u64()?;
            let sid = StreamId(id);
            let send = if r.bool()? {
                let mut send = SendStream::new(0);
                send.state = send_state_from(r.u8()?)?;
                send.sent_offset = r.u64()?;
                send.write_off = send.sent_offset;
                send.acked_offset = r.u64()?;
                send.fin_offset = r.opt_u64()?;
                send.fin_sent = r.bool()?;
                send.fin_acked = r.bool()?;
                send.peer_max_data = r.u64()?;
                send.reset_code = r.opt_u64()?;
                send.blocked_at = r.opt_u64()?;
                send.acked_ranges = read_u64_map(r)?;
                Some(send)
            } else {
                None
            };
            let recv = if r.bool()? {
                let mut recv = RecvStream::new(0);
                recv.state = recv_state_from(r.u8()?)?;
                recv.next_offset = r.u64()?;
                recv.read_off = recv.next_offset;
                recv.fin_offset = r.opt_u64()?;
                recv.max_data = r.u64()?;
                recv.max_data_announced = r.u64()?;
                recv.window = r.u64()?;
                recv.reset_code = r.opt_u64()?;
                recv.stop_sending_sent = r.bool()?;
                recv.conn_fc_credited = r.u64()?;
                Some(recv)
            } else {
                None
            };
            // The halves must match the stream's type (RFC 9000 §2.1): a
            // bidi stream has both, a uni stream only the side its
            // initiator gives us.
            let shape_ok = if sid.is_bidi() {
                send.is_some() && recv.is_some()
            } else if sid.is_server_initiated() {
                send.is_some() && recv.is_none()
            } else {
                send.is_none() && recv.is_some()
            };
            if !shape_ok {
                return Err(Error::Decode);
            }
            if recv.as_ref().is_some_and(RecvStream::is_readable) {
                streams.readable.insert(id);
            }
            let stream = Stream {
                id: sid,
                send,
                recv,
            };
            if streams.map.insert(id, stream).is_some() {
                return Err(Error::Decode);
            }
        }

        // -- path -----------------------------------------------------------
        let peer_addr = r.addr()?;
        let peer_addr_validated = r.bool()?;
        let active_path = Path {
            validated: r.bool()?,
            bytes_recv: r.u64()?,
            bytes_sent: r.u64()?,
        };
        let max_datagram_size = r.u64()?;
        if max_datagram_size < super::MIN_INITIAL_DATAGRAM as u64 || max_datagram_size > 65_527 {
            return Err(Error::Decode);
        }
        let ecn_tx = ecn_validation_from(r.u8()?)?;
        let ecn_acked = read_ecn(r)?;
        let ecn_ce_app = r.u64()?;

        // -- RTT estimator / congestion ---------------------------------------
        let mut loss = LossState::new();
        loss.latest_rtt = r.dur()?;
        loss.smoothed_rtt = r.dur()?;
        loss.rttvar = r.dur()?;
        loss.min_rtt = r.dur()?;
        // Persistent congestion (RFC 9002 §7.6.1) only counts packets sent
        // after the first RTT sample; every packet this object sends is.
        loss.first_rtt_sample = r.bool()?.then_some(Duration::ZERO);
        loss.max_ack_delay = r.dur()?;
        loss.ack_delay_exponent = r.u8()?;
        if loss.ack_delay_exponent > 20 || loss.max_ack_delay >= Duration::from_millis(1 << 14) {
            return Err(Error::Decode);
        }
        loss.pto_count = r.u32()?;
        loss.per_space[PnSpaceId::Application as usize].largest_acked_packet = r.opt_u64()?;
        loss.ctx = LossContext {
            is_server: true,
            handshake_confirmed: true,
            ..LossContext::default()
        };
        let cwnd = r.u64()?;
        let ssthresh = r.u64()?;

        // -- idle timer -------------------------------------------------------
        let idle_elapsed = r.dur()?;

        // Every CID the connection issues from now on comes from the
        // importer's generator; mixing lengths would break routing by a fixed
        // DCID length.
        let cid_len = cfg
            .connection_id_generator
            .as_ref()
            .map_or(crate::quic::cid::DEFAULT_LOCAL_CID_LEN, |g| g.cid_len());
        if local_cid.len() != cid_len {
            return Err(Error::IllegalParameter);
        }

        // ===================================================================
        // Assemble.
        // ===================================================================
        let mut endpoint = Endpoint::new(CidPair::new(peer_cid, local_cid));
        {
            let lk = endpoint.crypto.at_mut(Level::OneRtt);
            let p = phase as usize;
            let tx_next = Zeroizing::new(derive_next_application_secret(version, alg, &tx_secret));
            let rx_next = Zeroizing::new(derive_next_application_secret(version, alg, &rx_secret));
            lk.tx = Some(derive_dir_keys_preserve_hp(
                version, alg, &tx_secret, &tx_hp,
            ));
            lk.rx = Some(derive_dir_keys_preserve_hp(
                version, alg, &rx_secret, &rx_hp,
            ));
            lk.tx_by_phase[p] = Some(derive_dir_keys_preserve_hp(
                version, alg, &tx_secret, &tx_hp,
            ));
            lk.rx_by_phase[p] = Some(derive_dir_keys_preserve_hp(
                version, alg, &rx_secret, &rx_hp,
            ));
            lk.tx_by_phase[p ^ 1] =
                Some(derive_dir_keys_preserve_hp(version, alg, &tx_next, &tx_hp));
            lk.rx_by_phase[p ^ 1] =
                Some(derive_dir_keys_preserve_hp(version, alg, &rx_next, &rx_hp));
            lk.tx_hp_key_bytes = tx_hp;
            lk.rx_hp_key_bytes = rx_hp;
            lk.rx_pn_window = window;
            lk.tx_packets = tx_packets;
            lk.rx_aead_failures = rx_aead_failures;
        }
        endpoint.crypto.one_rtt_phase = phase;
        endpoint.crypto.rx_phase = phase;
        *endpoint.bufs.at_mut(Level::OneRtt) = CryptoBuf::with_offsets(crypto_rx, crypto_tx);
        endpoint.pn.application = pn;
        endpoint.loss = loss;
        endpoint.cc.max_datagram_size = max_datagram_size;
        endpoint.cc.cwnd = cwnd.max(crate::quic::congestion::k_minimum_window(max_datagram_size));
        endpoint.cc.ssthresh = ssthresh;
        endpoint.cc.ecn_ce_counters[PnSpaceId::Application as usize] = ecn_ce_app;
        endpoint.sent_first_datagram = true;
        endpoint.handshake_complete = true;

        let (_engine_hooks, hooks) = crate::quic::tls_glue::build_hooks(our_params.clone());
        let datagram_queues = DatagramQueues::new(
            peer_params.max_datagram_frame_size,
            our_params.max_datagram_frame_size,
        );
        let require_client_auth = cfg.tls.client_auth.as_ref().is_some_and(|ca| ca.required);
        let local_cids = LocalCidSource::new(cfg.connection_id_generator.clone())?;
        let mut conn = QuicConnection {
            local_cids,
            role: Role::Server,
            endpoint,
            engine: EngineSide::Imported(Box::new(ImportedTls {
                alpn,
                sni,
                group,
                peer_certificates,
                psk_used,
                hello_retry_request,
                early_data_accepted,
            })),
            hooks,
            our_params,
            peer_params: Some(peer_params),
            negotiated_suite: Some(suite),
            handshake_complete: true,
            server_name: None,
            streams: Some(streams),
            peer_addr,
            active_path,
            require_retry: cfg.require_retry && cfg.retry_secret.is_some(),
            retry_secret: cfg.retry_secret.clone(),
            retry_sent: false,
            pending_retry_datagram: None,
            retry_processed: false,
            retry_token: Vec::new(),
            original_dcid,
            retry_scid,
            pending_scid: None,
            reset_key,
            path: PathChallengeState::new(),
            offpath_responses: alloc::collections::VecDeque::new(),
            cid_local: Some(cid_local),
            cid_remote: Some(cid_remote),
            now_secs: 0,
            new_cids_issued: true,
            datagram_queues,
            closed: false,
            peer_params_remembered: false,
            early_data_offered: false,
            early_data_accepted: None,
            early_keys_discarded: true,
            migration: None,
            peer_addr_validated,
            current_rx_addr: None,
            rx_packet_dcid: Vec::new(),
            current_rx_len: 0,
            rx_non_probing: false,
            pending_close: None,
            close_deadline: None,
            draining: false,
            close_info: None,
            close_rx_since_send: 0,
            close_resend_threshold: 1,
            one_rtt_phase_initialized: true,
            start: now,
            now_cached: None,
            tx_datagram: Vec::new(),
            tx_payload: Vec::new(),
            rx_scratch: Vec::new(),
            last_recv_activity: Duration::ZERO,
            idle_elapsed_before_start: idle_elapsed,
            current_rx_ecn: EcnCodepoint::NotEct,
            ecn_tx,
            ecn_acked,
            peer_ack_params_installed: true,
            peer_packet_seen: true,
            prev_rx_keys_installed_at: None,
            rx_packet_authenticated: false,
            rx_dropped_datagrams: 0,
            pending_error_code: None,
            require_client_auth,
            initial_keys_installed: true,
            server_scid: None,
            handshake_confirmed: true,
            handshake_done_pending: false,
            handshake_done_acked: true,
            ping_pending: false,
            versions: cfg.versions.clone(),
            original_version,
            version,
            negotiated_version,
            original_initial_rx: None,
            reacted_to_vn: false,
            restart_cfg: None,
            initial_keying_dcid: ConnectionId::empty(),
        };
        // The idle deadline of a connection whose peer went quiet long ago may
        // already have passed; let the first timer tick close it as usual.
        conn.sync_loss_context();
        Ok(conn)
    }
}
