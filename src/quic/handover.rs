//! Export / import of an established server QUIC connection, for live
//! process handover (a seamless binary upgrade that keeps HTTP/3 connections
//! open).
//!
//! The format, the quiescence rules and what is (not) carried are documented
//! on [`ExportedState`].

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
use crate::quic::frame::{EcnCounts, MAX_STREAMS_LIMIT};
use crate::quic::loss::{LossContext, LossState};
use crate::quic::path::{Path, PathChallengeState};
use crate::quic::pn::{AckRanges, PnSpace, PnSpaceId};
use crate::quic::stream::{RecvState, RecvStream, SendState, SendStream, Stream, StreamId};
use crate::quic::streams::Streams;
use crate::quic::transport_params::TransportParameters;
use crate::quic::varint::MAX as VARINT_MAX;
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
/// [`QuicConnection::import_established`], for a live process handover.
///
/// The bytes are opaque and versioned. They contain the connection's 1-RTT
/// traffic secrets: the buffer is wiped on drop, `Debug` prints only the
/// length, and the blob must only cross a channel as trusted as the memory of
/// the processes at either end.
///
/// The old process waits until a connection is *quiescent*, exports it with
/// [`QuicConnection::export_established`], ships the blob to the new process
/// (over IPC, together with the shared UDP socket) and the new process
/// rebuilds it with [`QuicConnection::import_established`] — or, for a
/// connection hosted by a [`QuicServer`](crate::quic::QuicServer), with
/// [`QuicServer::export_connection`](crate::quic::QuicServer::export_connection)
/// and [`QuicServer::import_connection`](crate::quic::QuicServer::import_connection).
/// The peer notices nothing: packets keep arriving for the same connection
/// IDs, under the same 1-RTT keys, and streams, ACKs and key updates carry on
/// where they left off.
///
/// # Quiescence
///
/// A connection can only be exported when nothing about it is in motion, so
/// that no loss-recovery or retransmission state has to travel:
///
/// * it is a server whose handshake is complete and confirmed —
///   HANDSHAKE_DONE sent *and acknowledged* — and whose Initial, Handshake
///   and 0-RTT keys are gone;
/// * no packet it sent is outstanding (everything ack-eliciting or counted
///   in flight has been acknowledged), and no PTO probe is owed;
/// * no stream has unsent, unacknowledged or queued-for-retransmission data,
///   an unsent FIN or RESET_STREAM / STOP_SENDING / MAX_STREAM_DATA, received
///   bytes the application has not read yet, or out-of-order received
///   fragments; no connection-level flow-control or stream-limit frame is
///   queued. Open streams with empty buffers are fine and are carried (an
///   HTTP/3 connection keeps its control and QPACK streams open for good);
/// * nothing else is queued for transmission — an ACK excepted, which is
///   regenerated from the carried received-packet ranges (and sent at the
///   importer's first opportunity);
/// * no key update awaits confirmation, no previous-phase read keys are
///   still retained (RFC 9001 §6.5: they go 3×PTO after the update), no path
///   validation or migration is in progress, no off-path PATH_RESPONSE is
///   owed, no NEW_CONNECTION_ID / RETIRE_CONNECTION_ID is owed, and no
///   DATAGRAM is queued in either direction;
/// * it is not closing, draining or closed.
///
/// Otherwise the export fails with [`Error::InappropriateState`]; the caller
/// stops opening new work on the connection and retries later.
///
/// # What travels
///
/// The QUIC version (in use, original and negotiated); the 1-RTT traffic
/// secrets of both directions for the current key phase, the phase bit and
/// the header-protection keys (the next key-update generation is derived
/// from the secrets, RFC 9001 §6.1), the per-key replay window and the AEAD
/// usage / integrity counters; the negotiated TLS facts (ALPN, SNI, cipher
/// suite, key-exchange group, client certificate chain, resumption / HRR /
/// 0-RTT flags); every local and peer connection ID with its sequence number
/// and stateless-reset token, which of the peer's is in use, both
/// `retire_prior_to` values and the issuing high-water marks; the
/// Application packet-number space (next PN, largest received, largest
/// acknowledged, ranges still to acknowledge, ECN counts and the
/// ack-eliciting state); both transport-parameter sets; connection flow
/// control and stream limits in both directions; every open stream's
/// offsets, credit, FIN / RESET state; the path (peer address, validation
/// and anti-amplification state, `max_datagram_size`, ECN validation); the
/// RTT estimator; the congestion window and slow-start threshold; the
/// stateless-reset key; and the idle time already elapsed.
///
/// # What does not
///
/// * **The TLS engine.** An imported connection has none: QUIC owns the
///   1-RTT keys and its own key updates, and a client sends no
///   post-handshake TLS message over QUIC, so none is needed. Consequently
///   the importer issues no further session tickets — the resumption master
///   secret lives inside the engine and is not carried — and any CRYPTO data
///   a client sends after the handover is answered like an unexpected
///   message. Tickets the server issued during the handshake stay valid
///   (they are sealed with `tls.ticket_key`, which both processes share).
/// * **Timestamps.** `Instant` is not portable across processes. The idle
///   timer resumes with the time already elapsed, but the arrival times of
///   packets still to be acknowledged are not kept: the regenerated ACK goes
///   out at once, with a zero ACK Delay. The congestion controller's
///   recovery period is closed; `cwnd` and `ssthresh` are kept.
/// * **The spin bit**, which this stack never sets.
///
/// # Format
///
/// `"PCQH"`, a big-endian `u16` format version, the fields, and a SHA-256
/// digest of everything before it. A blob from an unknown format version is
/// rejected with [`Error::UnsupportedVersion`] (the caller then closes the
/// connection); a malformed or corrupted one with [`Error::Decode`]. The
/// blob carries traffic secrets: it is wiped when dropped, its `Debug`
/// output is redacted, and it must only ever travel over a channel as
/// trusted as the process memory it came from.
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

/// Append-only encoder. The buffer holds secrets: it is wiped on drop, and so
/// is every smaller one it outgrows. All writes go through [`Self::raw`].
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    fn new() -> Self {
        // Enough for a connection with a handful of open streams.
        Writer(Zeroizing::new(Vec::with_capacity(4096)))
    }
    fn raw(&mut self, b: &[u8]) {
        let len = self.0.len() + b.len();
        if len > self.0.capacity() {
            // `Vec` would grow by freeing the old allocation as it is, with
            // the traffic secrets in it. Replacing it drops, and so wipes, it.
            let mut grown = Zeroizing::new(Vec::with_capacity(len.max(2 * self.0.capacity())));
            grown.extend_from_slice(&self.0);
            self.0 = grown;
        }
        self.0.extend_from_slice(b);
    }
    fn u8(&mut self, v: u8) {
        self.raw(&[v]);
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

/// Reads ECN counts. Either end sends them as varints (RFC 9000 §19.3.2).
fn read_ecn(r: &mut Reader<'_>) -> Result<EcnCounts, Error> {
    let c = EcnCounts {
        ect0: r.u64()?,
        ect1: r.u64()?,
        ce: r.u64()?,
    };
    if c.ect0.max(c.ect1).max(c.ce) > VARINT_MAX {
        return Err(Error::Decode);
    }
    Ok(c)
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

fn read_cid_pool(r: &mut Reader<'_>, local: bool) -> Result<CidPool, Error> {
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
    // No connection is exported while it owes a RETIRE_CONNECTION_ID.
    if r.count(8)? != 0 {
        return Err(Error::Decode);
    }
    // A rotation can leave one full retiring batch alongside the new one.
    // The remote pool can retain just its current ID pending a replacement.
    let retiring = entries.range(..retire_prior_to).count() as u64;
    if !(2..=super::MAX_LOCAL_ACTIVE_CID_LIMIT).contains(&limit)
        || retiring > if local { limit } else { 1 }
        || entries.len() as u64 - retiring > limit
        || issued_high > VARINT_MAX
        || entries.keys().any(|&s| s > issued_high)
        // `CidPool::retire` refuses to drop the last usable ID by way of the
        // active one, so that has to exist. A rotation retires up to and
        // including the highest sequence issued, never beyond.
        || !entries.contains_key(&active_seq)
        || retire_prior_to > issued_high + 1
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
    // The blob does not say which of the IDs that are not in the pool were
    // retired and which had yet to arrive. Either way the peer may announce
    // them again; taken for retired, they are answered by retiring them, and
    // the peer issues others.
    pool.announced = AckRanges::from_ranges(alloc::vec![0..=issued_high]).ok_or(Error::Decode)?;
    Ok(pool)
}

/// Whether a send half is one a quiescent connection can have: all of its
/// data sent within the credit the peer gave, its final size (if the FIN is
/// out) where the data ends, and a state that agrees.
///
/// This and the checks below hold the values the engine computes with, and
/// the offsets and limits it puts on the wire as varints (RFC 9000 §16), to
/// relations it maintains itself. So what passes here stays in range however
/// long the connection goes on.
fn send_half_ok(s: &SendStream) -> bool {
    let state_ok = match s.state {
        SendState::Ready | SendState::Send => !s.fin_sent,
        SendState::DataSent | SendState::DataRecvd => s.fin_sent,
        SendState::ResetSent | SendState::ResetRecvd => s.reset_code.is_some(),
    };
    // Merged intervals: ascending, neither overlapping nor touching.
    let mut above = None;
    let acked_ok = s.acked_ranges.iter().all(|(&start, &end)| {
        let ok = above.is_none_or(|e| e < start) && start < end && end <= s.sent_offset;
        above = Some(end);
        ok
    });
    s.peer_max_data <= VARINT_MAX
        && s.sent_offset <= s.peer_max_data
        && s.acked_offset <= s.sent_offset
        && acked_ok
        && s.fin_offset == s.fin_sent.then_some(s.sent_offset)
        && (s.fin_sent || !s.fin_acked)
        && s.blocked_at.is_none_or(|at| at <= s.peer_max_data)
        && state_ok
}

/// Whether a receive half is one a quiescent connection can have. `window`
/// is the credit its kind of stream starts with, `high` the highest offset
/// the peer has used on it (RFC 9000 §4.1).
fn recv_half_ok(r: &RecvStream, window: u64, high: u64) -> bool {
    let final_size_ok = match r.state {
        RecvState::Recv => r.fin_offset.is_none(),
        RecvState::DataRecvd | RecvState::DataRead => r.fin_offset == Some(r.next_offset),
        RecvState::SizeKnown | RecvState::ResetRecvd | RecvState::ResetRead => r
            .fin_offset
            .is_some_and(|fin| (r.next_offset..=high).contains(&fin)),
    };
    // Bytes are credited as they are read, which at this point all of them
    // are, or as they are discarded: after STOP_SENDING, or by a reset.
    let discards =
        r.stop_sending_sent || matches!(r.state, RecvState::ResetRecvd | RecvState::ResetRead);
    let credited_ok = if discards {
        (r.next_offset..=high).contains(&r.conn_fc_credited)
    } else {
        r.conn_fc_credited == r.next_offset && r.next_offset <= high
    };
    r.window == window
        && (window..=VARINT_MAX).contains(&r.max_data)
        && r.max_data <= r.next_offset.saturating_add(window)
        && r.max_data_announced <= r.max_data
        && high <= r.max_data
        && credited_ok
        && final_size_ok
}

/// The peer-initiated streams of one type, as [`Streams`] counts them.
struct PeerStreams<'a> {
    bidi: bool,
    /// Opened, and of those retired.
    used: u64,
    closed: u64,
    /// The limit in force, the one last announced and the initial one.
    max: u64,
    announced: u64,
    window: u64,
    /// Opened by a higher-numbered stream only.
    implicit: &'a BTreeSet<u64>,
}

impl PeerStreams<'_> {
    /// Whether the counts agree with each other and with the streams in
    /// `map`: every stream opened is live, implicitly open or retired, and
    /// the limit is at most one window ahead of the retired ones.
    fn ok(&self, map: &BTreeMap<u64, Stream>) -> bool {
        // Client-initiated stream IDs end in 0b00 (bidi) / 0b10 (uni).
        let kind = if self.bidi { 0 } else { 2 };
        let live = map.keys().filter(|&&id| id & 3 == kind);
        self.used <= self.max
            && (self.window..=MAX_STREAMS_LIMIT).contains(&self.max)
            && self.max <= self.closed.saturating_add(self.window)
            && self.announced <= self.max
            && live.clone().all(|&id| id / 4 < self.used)
            && self
                .implicit
                .iter()
                .all(|&n| n < self.used && !map.contains_key(&(n * 4 + kind)))
            && self
                .closed
                .checked_add((live.count() + self.implicit.len()) as u64)
                == Some(self.used)
    }
}

/// Whether imported stream state is such as the engine can have built from
/// the two sets of transport parameters. See [`send_half_ok`] for the why.
fn streams_ok(
    s: &Streams,
    our_params: &TransportParameters,
    peer_params: &TransportParameters,
) -> bool {
    // What the transport parameters settle once and for all.
    let fresh = Streams::new(Role::Server, our_params, peer_params);
    let fixed = |s: &Streams| {
        [
            s.self_max_bidi_window,
            s.self_max_uni_window,
            s.conn_recv_window,
            s.peer_initial_max_stream_data_bidi_local,
            s.peer_initial_max_stream_data_bidi_remote,
            s.peer_initial_max_stream_data_uni,
            s.self_initial_max_stream_data_bidi_local,
            s.self_initial_max_stream_data_bidi_remote,
            s.self_initial_max_stream_data_uni,
        ]
    };
    if fixed(s) != fixed(&fresh) {
        return false;
    }

    // Streams opened by the peer, and by us: our IDs end in 0b01 (bidi) /
    // 0b11 (uni) and are assigned in order.
    let peer_bidi = PeerStreams {
        bidi: true,
        used: s.peer_bidi_used,
        closed: s.peer_bidi_closed,
        max: s.self_max_bidi,
        announced: s.self_max_bidi_announced,
        window: s.self_max_bidi_window,
        implicit: &s.implicit_open_bidi,
    };
    let peer_uni = PeerStreams {
        bidi: false,
        used: s.peer_uni_used,
        closed: s.peer_uni_closed,
        max: s.self_max_uni,
        announced: s.self_max_uni_announced,
        window: s.self_max_uni_window,
        implicit: &s.implicit_open_uni,
    };
    if !peer_bidi.ok(&s.map)
        || !peer_uni.ok(&s.map)
        || s.peer_max_bidi > MAX_STREAMS_LIMIT
        || s.peer_max_uni > MAX_STREAMS_LIMIT
        || s.opened_local_bidi > s.peer_max_bidi
        || s.opened_local_uni > s.peer_max_uni
        || s.next_local_bidi != 4 * s.opened_local_bidi + 1
        || s.next_local_uni != 4 * s.opened_local_uni + 3
        || !s
            .stream_high_offset
            .keys()
            .all(|id| s.map.get(id).is_some_and(|st| st.recv.is_some()))
    {
        return false;
    }

    // Each stream, adding up what the peer has used and was not credited.
    let mut uncredited = 0u64;
    for (&id, stream) in &s.map {
        let (next_local, window) = match id & 3 {
            0 => (None, s.self_initial_max_stream_data_bidi_remote),
            1 => (
                Some(s.next_local_bidi),
                s.self_initial_max_stream_data_bidi_local,
            ),
            2 => (None, s.self_initial_max_stream_data_uni),
            _ => (Some(s.next_local_uni), 0),
        };
        if next_local.is_some_and(|next| id >= next) || !stream.send.iter().all(send_half_ok) {
            return false;
        }
        if let Some(recv) = stream.recv.as_ref() {
            let high = s.stream_high_offset.get(&id).copied().unwrap_or(0);
            if !recv_half_ok(recv, window, high) {
                return false;
            }
            uncredited = uncredited.saturating_add(high - recv.conn_fc_credited);
        }
    }

    // Connection-level flow control, in the same terms.
    s.conn_send_used <= s.conn_send_max
        && s.conn_send_max <= VARINT_MAX
        && s.conn_recv_used <= s.conn_recv_max
        && (s.conn_recv_window..=VARINT_MAX).contains(&s.conn_recv_max)
        && s.conn_recv_max <= s.conn_consumed.saturating_add(s.conn_recv_window)
        && s.conn_recv_max_announced <= s.conn_recv_max
        && s.conn_consumed
            .checked_add(uncredited)
            .is_some_and(|total| total <= s.conn_recv_used)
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
    /// Checks every quiescence condition listed on [`ExportedState`].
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
        // Packet numbers left to send with (RFC 9000 §12.3).
        if self.endpoint.pn.application.next_tx > VARINT_MAX {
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
    /// handover (see [`ExportedState`]).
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
    /// acknowledgment, it goes out with the first datagram. To replace the
    /// exporter's IDs with ones from the new generator, call
    /// [`Self::rotate_local_cids`] and route all [`Self::local_cids`] until
    /// the peer retires the old ones.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedVersion`] for a blob in a format version this
    /// build does not read (close the connection instead), [`Error::Decode`]
    /// for a malformed, corrupted or inconsistent blob,
    /// [`Error::IllegalParameter`] when the connection's IDs are not as long
    /// as the CIDs `cfg` mints ([`QuicConfig::connection_id_generator`], 8
    /// random bytes by default — the exporting and importing processes must
    /// agree), and the [`Self::server`] errors for an unusable `cfg`.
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
        let tx_hp = Zeroizing::new(r.bytes()?.to_vec());
        let rx_hp = Zeroizing::new(r.bytes()?.to_vec());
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
        // RFC 9000 §19.6.
        if crypto_rx > VARINT_MAX || crypto_tx > VARINT_MAX {
            return Err(Error::Decode);
        }

        // -- connection IDs -------------------------------------------------
        let local_cid = r.cid()?;
        let peer_cid = r.cid()?;
        let cid_local = read_cid_pool(r, true)?;
        let cid_remote = read_cid_pool(r, false)?;
        if cid_remote.entries[&cid_remote.active_seq].cid != peer_cid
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
        // Packet numbers are varints, only packets already sent can have been
        // acknowledged, and only received ones are owed an acknowledgment, in
        // the replay window or ECN-marked.
        let ecn_marked = pn
            .rx_ecn
            .ect0
            .saturating_add(pn.rx_ecn.ect1)
            .saturating_add(pn.rx_ecn.ce);
        if pn.next_tx > VARINT_MAX
            || pn.largest_acked_tx.is_some_and(|acked| acked >= pn.next_tx)
            || pn.largest_rx.is_some_and(|rx| rx > VARINT_MAX)
            || pn.pending_ack.largest() > pn.largest_rx
            || window.largest() > pn.largest_rx
            || ecn_marked > pn.largest_rx.map_or(0, |rx| rx + 1)
        {
            return Err(Error::Decode);
        }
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
        // The checks both sets passed when the connection was made; the code
        // using them relies on it (`ack_delay_exponent` is a shift count).
        super::validate_local_transport_params(&our_params)
            .and_then(|()| Self::validate_peer_transport_param_ranges(&peer_params))
            .map_err(|_| Error::Decode)?;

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
        if !streams_ok(&streams, &our_params, &peer_params) {
            return Err(Error::Decode);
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
        let largest_acked_packet = r.opt_u64()?;
        if largest_acked_packet.is_some_and(|acked| acked >= pn.next_tx) {
            return Err(Error::Decode);
        }
        loss.per_space[PnSpaceId::Application as usize].largest_acked_packet = largest_acked_packet;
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

        // The blob does not say whether a packet sent in the current key phase
        // was acknowledged (RFC 9001 §6.1), but when the phase began: a server
        // sends nothing but 1-RTT packets in this space, `tx_packets` of them
        // since. An exporter that let it go unacknowledged owes the peer
        // something to acknowledge, as when following a key update.
        let phase_start = pn.next_tx.saturating_sub(tx_packets);
        let phase_acked = pn
            .largest_acked_tx
            .is_some_and(|acked| acked >= phase_start);

        // ===================================================================
        // Assemble.
        // ===================================================================
        let mut endpoint = Endpoint::new(CidPair::new(peer_cid, local_cid));
        {
            let lk = endpoint.crypto.at_mut(Level::OneRtt);
            let p = phase as usize;
            let tx_next = derive_next_application_secret(version, alg, &tx_secret);
            let rx_next = derive_next_application_secret(version, alg, &rx_secret);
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
            lk.tx_phase_unacked_from = (!phase_acked).then_some(phase_start);
            lk.rx_aead_failures = rx_aead_failures;
        }
        endpoint.crypto.one_rtt_phase = phase;
        endpoint.crypto.rx_phase = phase;
        *endpoint.bufs.at_mut(Level::OneRtt) = CryptoBuf::with_offsets(crypto_rx, crypto_tx);
        endpoint.pn.application = pn;
        endpoint.loss = loss;
        endpoint.cc.max_datagram_size = max_datagram_size;
        endpoint.cc.cwnd = cwnd.clamp(
            crate::quic::congestion::k_minimum_window(max_datagram_size),
            crate::quic::congestion::k_maximum_window(max_datagram_size),
        );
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
            ping_pending: !phase_acked,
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

#[cfg(test)]
mod tests {
    use super::super::tests::{
        drive_until_complete, ed25519_server, ip4, migration_pair, quiesce,
        streams_loopback_pair_with_limits,
    };
    use super::*;

    fn import_cfg() -> QuicConfig {
        QuicConfig {
            tls: ed25519_server().0,
            ..QuicConfig::default()
        }
    }

    fn import(state: &ExportedState) -> QuicConnection {
        QuicConnection::import_established(state.as_bytes(), &import_cfg(), Instant::now())
            .expect("import")
    }

    /// Reads everything readable on `conn`, returning `(stream, bytes, fin)`.
    fn read_all(conn: &mut QuicConnection) -> Vec<(StreamId, Vec<u8>, bool)> {
        let ids: Vec<StreamId> = conn.readable_streams().collect();
        let mut out = Vec::new();
        for id in ids {
            let mut data = Vec::new();
            let mut fin = false;
            loop {
                let mut buf = [0u8; 4096];
                let (n, f) = conn.read(id, &mut buf).expect("read");
                data.extend_from_slice(&buf[..n]);
                fin |= f;
                if n == 0 {
                    break;
                }
            }
            out.push((id, data, fin));
        }
        out
    }

    /// Pumps and drains reads until the server exports, as a host would poll.
    fn export_when_quiescent(
        c: &mut QuicConnection,
        s: &mut QuicConnection,
        addr: SocketAddr,
    ) -> ExportedState {
        for _ in 0..8 {
            quiesce(c, s, addr);
            read_all(c);
            read_all(s);
            if let Ok(state) = s.export_established() {
                return state;
            }
        }
        panic!("server never became quiescent");
    }

    /// An HTTP/3-shaped session: one request/response finished on a bidi
    /// stream, three uni streams open in each direction carrying a few bytes.
    /// Returns the client's and the server's uni stream ids.
    fn h3_like_session(
        c: &mut QuicConnection,
        s: &mut QuicConnection,
        addr: SocketAddr,
    ) -> (Vec<StreamId>, Vec<StreamId>) {
        let req = c.open_bidi().unwrap();
        c.write(req, b"GET /").unwrap();
        c.finish(req).unwrap();
        let mut c_uni = Vec::new();
        for i in 0..3u8 {
            let id = c.open_uni().unwrap();
            c.write(id, &[i, 0xc0]).unwrap();
            c_uni.push(id);
        }
        quiesce(c, s, addr);
        let got = read_all(s);
        let (rid, body, fin) = got.iter().find(|(id, ..)| *id == req).unwrap().clone();
        assert_eq!((body.as_slice(), fin), (&b"GET /"[..], true));
        s.write(rid, b"200 OK").unwrap();
        s.finish(rid).unwrap();
        let mut s_uni = Vec::new();
        for i in 0..3u8 {
            let id = s.open_uni().unwrap();
            s.write(id, &[i, 0x50]).unwrap();
            s_uni.push(id);
        }
        quiesce(c, s, addr);
        let got = read_all(c);
        assert!(
            got.iter()
                .any(|(id, b, f)| *id == req && b == b"200 OK" && *f)
        );
        (c_uni, s_uni)
    }

    /// Exercises a (possibly imported) server against the unchanged client:
    /// existing uni streams continue in both directions at the right
    /// offsets, and a new request/response round-trips.
    fn continue_session(
        c: &mut QuicConnection,
        s: &mut QuicConnection,
        addr: SocketAddr,
        c_uni: &[StreamId],
        s_uni: &[StreamId],
        tag: &[u8],
    ) {
        for id in c_uni {
            c.write(*id, tag).unwrap();
        }
        for id in s_uni {
            s.write(*id, tag).unwrap();
        }
        let req = c.open_bidi().unwrap();
        c.write(req, b"GET /again").unwrap();
        c.finish(req).unwrap();
        quiesce(c, s, addr);
        let got = read_all(s);
        for id in c_uni {
            assert!(
                got.iter().any(|(g, b, _)| g == id && b == tag),
                "client uni stream {id:?} continues on the server"
            );
        }
        let (rid, ..) = got
            .iter()
            .find(|(_, b, f)| b == b"GET /again" && *f)
            .expect("new request reaches the server")
            .clone();
        s.write(rid, b"OK again").unwrap();
        s.finish(rid).unwrap();
        quiesce(c, s, addr);
        let got = read_all(c);
        for id in s_uni {
            assert!(
                got.iter().any(|(g, b, _)| g == id && b == tag),
                "server uni stream {id:?} continues"
            );
        }
        assert!(
            got.iter()
                .any(|(g, b, f)| *g == req && b == b"OK again" && *f)
        );
        assert!(!c.is_closing() && !c.is_closed() && !s.is_closing() && !s.is_closed());
    }

    /// Advances `s`'s clock by two seconds (well past 3×PTO on loopback, far
    /// short of the idle timeout) and runs its timers.
    fn let_time_pass(s: &mut QuicConnection) {
        let start = s.started_at();
        s.set_start_for_test(start - Duration::from_secs(2));
        s.on_timeout(s.now_since_start());
    }

    #[test]
    fn round_trip_mid_session_with_open_idle_streams() {
        let addr = ip4(192, 0, 2, 7, 4433);
        let (mut c, mut s) = migration_pair(addr);
        let (c_uni, s_uni) = h3_like_session(&mut c, &mut s, addr);
        continue_session(&mut c, &mut s, addr, &c_uni, &s_uni, b"pre");

        let state = export_when_quiescent(&mut c, &mut s, addr);
        let mut s2 = import(&state);
        // The negotiated facts survive without a TLS engine.
        assert_eq!(s2.alpn_protocol(), s.alpn_protocol());
        assert_eq!(s2.peer_server_name(), Some("loopback.example"));
        assert_eq!(s2.negotiated_cipher_suite(), s.negotiated_cipher_suite());
        assert_eq!(s2.negotiated_group(), s.negotiated_group());
        assert_eq!(s2.version(), s.version());
        assert_eq!(s2.original_dcid(), s.original_dcid());
        assert_eq!(s2.peer_address(), Some(addr));
        assert_eq!(s2.local_cid_snapshot(), s.local_cid_snapshot());
        assert!(s2.is_handshake_complete());
        drop(s);

        continue_session(&mut c, &mut s2, addr, &c_uni, &s_uni, b"post");
        // Export → import again, from the imported connection.
        let state = export_when_quiescent(&mut c, &mut s2, addr);
        let mut s3 = import(&state);
        drop(s2);
        continue_session(&mut c, &mut s3, addr, &c_uni, &s_uni, b"again");
    }

    #[test]
    fn round_trip_after_key_updates_and_key_updates_keep_working() {
        let addr = ip4(192, 0, 2, 8, 4433);
        let (mut c, mut s) = migration_pair(addr);
        let (c_uni, s_uni) = h3_like_session(&mut c, &mut s, addr);
        s.initiate_key_update().expect("server key update");
        continue_session(&mut c, &mut s, addr, &c_uni, &s_uni, b"ku");
        assert_eq!(s.key_phase(), 1);
        // The previous-phase read keys are retained for 3×PTO (RFC 9001
        // §6.5): the update is not over until then.
        assert_eq!(
            s.export_established().unwrap_err(),
            Error::InappropriateState
        );
        let_time_pass(&mut s);
        let state = export_when_quiescent(&mut c, &mut s, addr);
        let mut s2 = import(&state);
        assert_eq!(s2.key_phase(), 1);
        drop(s);
        continue_session(&mut c, &mut s2, addr, &c_uni, &s_uni, b"after");
        // A peer-initiated update onto the next generation, derived from the
        // carried secrets...
        c.initiate_key_update().expect("client key update");
        continue_session(&mut c, &mut s2, addr, &c_uni, &s_uni, b"peer-ku");
        assert_eq!((c.key_phase(), s2.key_phase()), (0, 0));
        // ...and one the imported server initiates itself.
        let_time_pass(&mut s2);
        quiesce(&mut c, &mut s2, addr);
        s2.initiate_key_update()
            .expect("imported server key update");
        continue_session(&mut c, &mut s2, addr, &c_uni, &s_uni, b"own-ku");
        assert_eq!((c.key_phase(), s2.key_phase()), (1, 1));
    }

    #[test]
    fn round_trip_after_connection_id_churn() {
        let addr = ip4(192, 0, 2, 9, 4433);
        let (mut c, mut s) = migration_pair(addr);
        let (c_uni, s_uni) = h3_like_session(&mut c, &mut s, addr);
        // The client retires the server CID it used (the server issues a
        // replacement) and the server retires the client's.
        c.switch_connection_id().expect("client switches CID");
        s.switch_connection_id().expect("server switches CID");
        continue_session(&mut c, &mut s, addr, &c_uni, &s_uni, b"churn");
        let state = export_when_quiescent(&mut c, &mut s, addr);
        let before = s.local_cid_snapshot();
        let mut s2 = import(&state);
        assert_eq!(s2.local_cid_snapshot(), before);
        assert_eq!(s2.cid_pair_for_test(), s.cid_pair_for_test());
        assert_eq!(
            s2.cid_remote.as_ref().unwrap().active_seq,
            s.cid_remote.as_ref().unwrap().active_seq
        );
        drop(s);
        continue_session(&mut c, &mut s2, addr, &c_uni, &s_uni, b"same");
        // The client moves to another CID the old process issued: still
        // accepted, and the importer mints a replacement.
        c.switch_connection_id().expect("client switches again");
        continue_session(&mut c, &mut s2, addr, &c_uni, &s_uni, b"moved");
        let (dcid, _) = c.cid_pair_for_test();
        assert!(before.contains(&dcid), "client uses an exported CID");
        quiesce(&mut c, &mut s2, addr);
        assert!(
            s2.local_cid_snapshot()
                .iter()
                .any(|cid| !before.contains(cid)),
            "the importer issued a fresh CID"
        );
        c.switch_connection_id()
            .expect("client moves to the fresh CID");
        continue_session(&mut c, &mut s2, addr, &c_uni, &s_uni, b"fresh");
    }

    #[test]
    fn imported_connection_rotates_with_the_new_generator_and_survives_overlap() {
        use std::sync::atomic::{AtomicU64, Ordering};
        struct Tagged(u8, AtomicU64);
        impl crate::quic::ConnectionIdGenerator for Tagged {
            fn cid_len(&self) -> usize {
                8
            }
            fn generate(&self, out: &mut [u8]) {
                out.copy_from_slice(&self.1.fetch_add(1, Ordering::Relaxed).to_be_bytes());
                out[0] = self.0;
            }
        }
        let restore = |state: ExportedState, tag| {
            let mut cfg = import_cfg();
            cfg.connection_id_generator =
                Some(alloc::sync::Arc::new(Tagged(tag, AtomicU64::new(0))));
            QuicConnection::import_established(state.as_bytes(), &cfg, Instant::now()).unwrap()
        };
        let addr = ip4(192, 0, 2, 9, 4433);
        let (mut c, mut first) = migration_pair(addr);
        let (c_uni, s_uni) = h3_like_session(&mut c, &mut first, addr);
        let mut second = restore(export_when_quiescent(&mut c, &mut first, addr), b'B');
        assert!(second.local_cids().eq(first.local_cids()));
        drop(first);
        let imported = second.local_cid_snapshot();
        assert!(second.retiring_local_cids().next().is_none());
        second.rotate_local_cids().unwrap();
        assert!(
            second
                .retiring_local_cids()
                .eq(imported.iter().map(ConnectionId::as_slice))
        );
        assert_eq!(
            second.export_established().unwrap_err(),
            Error::InappropriateState
        );
        let dg = second.pop_datagram();
        c.feed_datagram(&dg).unwrap();
        assert_eq!(c.endpoint.cids.peer.as_slice()[0], b'B');
        assert_eq!(second.local_cids().count(), 4);
        assert!(second.local_cids().skip(2).all(|cid| cid[0] == b'B'));

        // ACK the announcement, but let the peer send RETIRE_CONNECTION_ID
        // in a later packet. The snapshot must preserve both sets of routes.
        let retires = core::mem::take(&mut c.cid_remote.as_mut().unwrap().pending_retire);
        assert_eq!(retires.len(), 2);
        let mut third = restore(export_when_quiescent(&mut c, &mut second, addr), b'C');
        assert!(third.local_cids().eq(second.local_cids()));
        assert!(
            third
                .retiring_local_cids()
                .eq(imported.iter().map(ConnectionId::as_slice))
        );
        drop(second);
        assert_eq!(third.rotate_local_cids(), Err(Error::InappropriateState));
        c.cid_remote.as_mut().unwrap().pending_retire = retires;
        quiesce(&mut c, &mut third, addr);
        assert_eq!(third.local_cids().count(), 2);
        assert!(third.local_cids().all(|cid| cid[0] == b'B'));
        assert!(third.retiring_local_cids().next().is_none());
        third.rotate_local_cids().unwrap();
        quiesce(&mut c, &mut third, addr);
        assert_eq!(c.cid_remote.as_ref().unwrap().retire_prior_to, 4);
        assert_eq!(third.local_cids().count(), 2);
        assert!(third.local_cids().all(|cid| cid[0] == b'C'));
        continue_session(&mut c, &mut third, addr, &c_uni, &s_uni, b"rotated");
    }

    #[test]
    fn export_refuses_non_quiescent_connections() {
        // Before the handshake completes.
        let (mut c, mut s) = streams_loopback_pair_with_limits(1 << 16, 1 << 18);
        assert_eq!(
            s.export_established().unwrap_err(),
            Error::InappropriateState
        );
        drive_until_complete(&mut c, &mut s, 8);
        assert!(s.is_handshake_complete());
        // A client is never exported.
        assert_eq!(
            c.export_established().unwrap_err(),
            Error::InappropriateState
        );

        // Complete but HANDSHAKE_DONE not yet acknowledged.
        let (mut c, mut s) = streams_loopback_pair_with_limits(1 << 16, 1 << 18);
        for _ in 0..8 {
            for dg in core::iter::from_fn(|| Some(c.pop_datagram())).take_while(|d| !d.is_empty()) {
                s.feed_datagram(&dg).unwrap();
            }
            if s.is_handshake_complete() {
                break;
            }
            for dg in core::iter::from_fn(|| Some(s.pop_datagram())).take_while(|d| !d.is_empty()) {
                c.feed_datagram(&dg).unwrap();
            }
        }
        assert!(s.is_handshake_complete() && !s.handshake_done_acked);
        assert_eq!(
            s.export_established().unwrap_err(),
            Error::InappropriateState
        );

        let addr = ip4(192, 0, 2, 10, 4433);
        let (mut c, mut s) = migration_pair(addr);
        let (_c_uni, s_uni) = h3_like_session(&mut c, &mut s, addr);
        drop(export_when_quiescent(&mut c, &mut s, addr));
        // Buffered unsent stream data.
        s.write(s_uni[0], b"x").unwrap();
        assert_eq!(
            s.export_established().unwrap_err(),
            Error::InappropriateState
        );
        // Sent but unacknowledged.
        let dg = s.pop_datagram();
        assert!(!dg.is_empty());
        assert_eq!(
            s.export_established().unwrap_err(),
            Error::InappropriateState
        );
        c.feed_datagram(&dg).unwrap();
        // Received but not read by the application.
        let id = c.open_bidi().unwrap();
        c.write(id, b"y").unwrap();
        quiesce(&mut c, &mut s, addr);
        read_all(&mut c);
        assert_eq!(
            s.export_established().unwrap_err(),
            Error::InappropriateState
        );
        read_all(&mut s);
        drop(export_when_quiescent(&mut c, &mut s, addr));
        // A key update awaiting confirmation.
        s.initiate_key_update().unwrap();
        assert_eq!(
            s.export_established().unwrap_err(),
            Error::InappropriateState
        );
        // Path validation in progress.
        let (mut c, mut s) = migration_pair(addr);
        drop(export_when_quiescent(&mut c, &mut s, addr));
        s.send_path_challenge().unwrap();
        assert_eq!(
            s.export_established().unwrap_err(),
            Error::InappropriateState
        );
        // Closing.
        let (mut c, mut s) = migration_pair(addr);
        drop(export_when_quiescent(&mut c, &mut s, addr));
        s.close(0, b"bye").unwrap();
        assert_eq!(
            s.export_established().unwrap_err(),
            Error::InappropriateState
        );
    }

    #[test]
    fn corrupted_and_unknown_version_blobs_are_rejected() {
        let addr = ip4(192, 0, 2, 11, 4433);
        let (mut c, mut s) = migration_pair(addr);
        let state = export_when_quiescent(&mut c, &mut s, addr);
        let blob = state.as_bytes().to_vec();
        let cfg = import_cfg();
        let now = Instant::now();
        let try_import = |b: &[u8]| QuicConnection::import_established(b, &cfg, now).err();
        assert_eq!(try_import(&blob), None);

        let mut v = blob.clone();
        v[4] = 0xff;
        v[5] = 0xfe;
        assert_eq!(try_import(&v), Some(Error::UnsupportedVersion));
        let mut m = blob.clone();
        m[0] ^= 1;
        assert_eq!(try_import(&m), Some(Error::Decode));
        for i in [
            6,
            blob.len() / 3,
            blob.len() / 2,
            blob.len() - 40,
            blob.len() - 1,
        ] {
            let mut x = blob.clone();
            x[i] ^= 0x40;
            assert_eq!(try_import(&x), Some(Error::Decode), "flipped byte {i}");
        }
        for n in [0, 5, 6, 37, blob.len() - 1] {
            assert_eq!(
                try_import(&blob[..n]),
                Some(Error::Decode),
                "truncated to {n}"
            );
        }
        let mut long = blob.clone();
        long.push(0);
        assert!(try_import(&long).is_some());

        // A config minting CIDs of another length cannot take it over.
        struct Twelve;
        impl crate::quic::ConnectionIdGenerator for Twelve {
            fn cid_len(&self) -> usize {
                12
            }
            fn generate(&self, out: &mut [u8]) {
                out.fill(7);
            }
        }
        let mut other = import_cfg();
        other.connection_id_generator = Some(alloc::sync::Arc::new(Twelve));
        assert_eq!(
            QuicConnection::import_established(&blob, &other, now).err(),
            Some(Error::IllegalParameter)
        );
    }

    /// The server's side of stream `id`.
    fn stream(s: &mut QuicConnection, id: u64) -> &mut Stream {
        s.streams.as_mut().unwrap().map.get_mut(&id).unwrap()
    }

    /// The digest shows that a blob arrived as it was written, not that what
    /// was written makes sense. Values the rest of the engine takes for
    /// granted — validated when the connection was made, or true by
    /// construction — are checked again on import.
    #[test]
    fn inconsistent_blobs_are_rejected() {
        let addr = ip4(192, 0, 2, 13, 4433);
        let (mut c, mut s) = migration_pair(addr);
        h3_like_session(&mut c, &mut s, addr);
        // A request left open. The client streams are now 0 (retired), 4 and
        // the uni ones 2, 6 and 10; the server's are 3, 7 and 11.
        let open = c.open_bidi().unwrap();
        assert_eq!(open, StreamId(4));
        c.write(open, b"GET /slow").unwrap();
        quiesce(&mut c, &mut s, addr);
        read_all(&mut s);
        s.write(open, b"200").unwrap();
        let good = export_when_quiescent(&mut c, &mut s, addr);
        type Tamper = fn(&mut QuicConnection);
        let cases: &[(&str, Tamper)] = &[
            ("local ack_delay_exponent", |s| {
                s.our_params.ack_delay_exponent = Some(64)
            }),
            ("local max_ack_delay", |s| {
                s.our_params.max_ack_delay_ms = Some(1 << 14)
            }),
            ("local active_connection_id_limit", |s| {
                s.our_params.active_connection_id_limit = Some(1)
            }),
            ("local initial_max_streams_bidi", |s| {
                s.our_params.initial_max_streams_bidi = Some(1 << 40)
            }),
            ("peer ack_delay_exponent", |s| {
                s.peer_params.as_mut().unwrap().ack_delay_exponent = Some(21)
            }),
            ("peer max_udp_payload_size", |s| {
                s.peer_params.as_mut().unwrap().max_udp_payload_size = Some(1199)
            }),
            ("peer initial_max_streams_uni", |s| {
                s.peer_params.as_mut().unwrap().initial_max_streams_uni = Some((1 << 60) + 1)
            }),
            ("local pool without its active ID", |s| {
                s.cid_local.as_mut().unwrap().active_seq = 99
            }),
            ("remote pool without its active ID", |s| {
                s.cid_remote.as_mut().unwrap().active_seq = 99
            }),
            ("retirement beyond the IDs issued", |s| {
                let pool = s.cid_local.as_mut().unwrap();
                pool.retire_prior_to = pool.issued_high + 2;
            }),
            ("retirement owed", |s| {
                s.cid_local.as_mut().unwrap().pending_retire.push(0)
            }),
            ("more IDs allowed than ever advertised", |s| {
                s.cid_remote.as_mut().unwrap().limit = 65
            }),
            ("largest acknowledged never sent", |s| {
                let pn = &mut s.endpoint.pn.application;
                pn.largest_acked_tx = Some(pn.next_tx);
            }),
            ("loss recovery's largest acknowledged never sent", |s| {
                let next = s.endpoint.pn.application.next_tx;
                s.endpoint.loss.per_space[PnSpaceId::Application as usize].largest_acked_packet =
                    Some(next);
            }),
            ("largest received out of range", |s| {
                s.endpoint.pn.application.largest_rx = Some(1 << 62)
            }),
            ("owed an acknowledgment for a packet not received", |s| {
                let pn = &mut s.endpoint.pn.application;
                pn.pending_ack.insert(pn.largest_rx.unwrap() + 1);
            }),
            ("replay window over a packet not received", |s| {
                let next = s.endpoint.pn.application.largest_rx.unwrap() + 1;
                let lk = s.endpoint.crypto.at_mut(Level::OneRtt);
                lk.rx_pn_window.record(next);
            }),
            ("received ECN count out of range", |s| {
                s.endpoint.pn.application.rx_ecn.ect0 = 1 << 62
            }),
            ("more ECN marks than packets", |s| {
                let pn = &mut s.endpoint.pn.application;
                pn.rx_ecn.ect0 = pn.largest_rx.unwrap() + 1;
                pn.rx_ecn.ce = 1;
            }),
            ("acknowledged ECN count out of range", |s| {
                s.ecn_acked.ce = 1 << 62
            }),
            ("CRYPTO offset out of range", |s| {
                *s.endpoint.bufs.at_mut(Level::OneRtt) = CryptoBuf::with_offsets(0, 1 << 62)
            }),
            ("sent past the credit", |s| {
                let send = stream(s, 3).send.as_mut().unwrap();
                send.sent_offset = send.peer_max_data + 1;
                send.write_off = send.sent_offset;
            }),
            ("stream send credit out of range", |s| {
                stream(s, 3).send.as_mut().unwrap().peer_max_data = 1 << 62
            }),
            ("acknowledged more than was sent", |s| {
                let send = stream(s, 3).send.as_mut().unwrap();
                send.acked_ranges = BTreeMap::from([(0, send.sent_offset + 1)]);
            }),
            ("overlapping acknowledged ranges", |s| {
                let send = stream(s, 4).send.as_mut().unwrap();
                send.acked_ranges = BTreeMap::from([(0, 2), (1, 3)]);
            }),
            ("send half blocked beyond its credit", |s| {
                let send = stream(s, 3).send.as_mut().unwrap();
                send.blocked_at = Some(send.peer_max_data + 1);
            }),
            ("sent final size not where the data ends", |s| {
                let send = stream(s, 3).send.as_mut().unwrap();
                send.state = SendState::DataSent;
                send.fin_sent = true;
                send.fin_offset = Some(send.sent_offset + 1);
            }),
            ("reset without a code", |s| {
                stream(s, 3).send.as_mut().unwrap().state = SendState::ResetRecvd
            }),
            ("stream credit out of range", |s| {
                stream(s, 2).recv.as_mut().unwrap().max_data = 1 << 62
            }),
            ("stream credit beyond the window", |s| {
                let recv = stream(s, 2).recv.as_mut().unwrap();
                recv.max_data = recv.next_offset + recv.window + 1;
            }),
            ("stream window not the one advertised", |s| {
                stream(s, 2).recv.as_mut().unwrap().window += 1
            }),
            ("received final size out of range", |s| {
                let recv = stream(s, 2).recv.as_mut().unwrap();
                recv.state = RecvState::SizeKnown;
                recv.fin_offset = Some(1 << 62);
            }),
            ("all received but no final size", |s| {
                stream(s, 2).recv.as_mut().unwrap().state = RecvState::DataRecvd
            }),
            ("read bytes not credited", |s| {
                stream(s, 2).recv.as_mut().unwrap().conn_fc_credited -= 1
            }),
            ("received more than the highest offset seen", |s| {
                s.streams.as_mut().unwrap().stream_high_offset.remove(&2);
            }),
            ("offsets of a stream that is not there", |s| {
                let streams = s.streams.as_mut().unwrap();
                streams.stream_high_offset.insert(0, 1);
            }),
            ("connection credit out of range", |s| {
                s.streams.as_mut().unwrap().conn_recv_max = 1 << 62
            }),
            ("connection credit beyond the window", |s| {
                let streams = s.streams.as_mut().unwrap();
                streams.conn_recv_max = streams.conn_consumed + streams.conn_recv_window + 1;
            }),
            ("connection window not the one advertised", |s| {
                s.streams.as_mut().unwrap().conn_recv_window = 1 << 61
            }),
            ("more consumed than received", |s| {
                let streams = s.streams.as_mut().unwrap();
                streams.conn_consumed = streams.conn_recv_used + 1;
            }),
            ("connection send credit out of range", |s| {
                s.streams.as_mut().unwrap().conn_send_max = 1 << 62
            }),
            ("sent past the connection credit", |s| {
                let streams = s.streams.as_mut().unwrap();
                streams.conn_send_used = streams.conn_send_max + 1;
            }),
            ("stream limit beyond the window", |s| {
                s.streams.as_mut().unwrap().self_max_bidi = 1 << 32
            }),
            ("stream limit out of range", |s| {
                s.streams.as_mut().unwrap().peer_max_uni = (1 << 60) + 1
            }),
            ("local stream IDs out of step", |s| {
                s.streams.as_mut().unwrap().next_local_uni += 4
            }),
            ("live stream of ours never opened", |s| {
                let streams = s.streams.as_mut().unwrap();
                streams.opened_local_uni = 0;
                streams.next_local_uni = 3;
            }),
            ("live stream of the peer never opened", |s| {
                let streams = s.streams.as_mut().unwrap();
                streams.peer_uni_used = 2;
                streams.implicit_open_uni.clear();
            }),
            ("open stream not accounted for", |s| {
                s.streams.as_mut().unwrap().peer_bidi_closed = 0
            }),
            ("live stream also implicitly open", |s| {
                let streams = s.streams.as_mut().unwrap();
                streams.peer_bidi_closed = 0;
                streams.implicit_open_bidi.insert(1);
            }),
        ];
        for &(what, tamper) in cases {
            let mut s = import(&good);
            let same = s.export_established().expect("still quiescent");
            drop(import(&same));
            tamper(&mut s);
            let bad = s.export_established().expect("still quiescent");
            assert_eq!(
                QuicConnection::import_established(bad.as_bytes(), &import_cfg(), Instant::now())
                    .err(),
                Some(Error::Decode),
                "{what}"
            );
        }
    }

    /// RFC 9000 §19.15 — connection IDs the exporter retired stay retired when
    /// the peer announces them to the importer again.
    #[test]
    fn retired_peer_connection_ids_stay_retired() {
        let addr = ip4(192, 0, 2, 16, 4433);
        let (mut c, mut s) = migration_pair(addr);
        quiesce(&mut c, &mut s, addr);
        s.switch_connection_id().unwrap();
        quiesce(&mut c, &mut s, addr);
        let retired = s.cid_remote.as_ref().unwrap().active().unwrap().clone();
        s.switch_connection_id().unwrap();
        let mut s = import(&export_when_quiescent(&mut c, &mut s, addr));
        let mut frame = Vec::new();
        crate::quic::frame::Frame::NewConnectionId {
            seq: retired.sequence,
            retire_prior_to: 0,
            cid: retired.cid.as_slice(),
            reset_token: retired.reset_token.unwrap(),
        }
        .encode(&mut frame);
        let pn = s.endpoint.pn.application.largest_rx.unwrap() + 1;
        s.dispatch_frames(Level::OneRtt, pn, &frame).unwrap();
        let pool = s.cid_remote.as_ref().unwrap();
        assert!(!pool.entries.contains_key(&retired.sequence));
        assert_eq!(pool.pending_retire, [retired.sequence]);
    }

    /// RFC 9001 §6.1 — an exporter of an earlier release may have followed a
    /// key update without the peer knowing. The importer finds out first,
    /// before it goes on to another.
    #[test]
    fn unacknowledged_key_phase_is_acknowledged_after_the_import() {
        let addr = ip4(192, 0, 2, 17, 4433);
        let (mut c, mut s) = migration_pair(addr);
        quiesce(&mut c, &mut s, addr);
        c.initiate_key_update().unwrap();
        s.feed_datagram_from(addr, &c.pop_datagram()).unwrap();
        s.ping_pending = false;
        s.expire_ack_delay();
        assert!(!s.pop_datagram().is_empty(), "the answer, which is lost");
        let_time_pass(&mut s);
        let mut s = import(&s.export_established().expect("quiescent"));
        assert!(s.key_update_pending());
        assert_eq!(s.initiate_key_update(), Err(Error::InappropriateState));
        quiesce(&mut c, &mut s, addr);
        assert!(!s.key_update_pending());
        s.initiate_key_update().unwrap();
        quiesce(&mut c, &mut s, addr);
        assert_eq!((c.key_phase(), s.key_phase()), (0, 0));
    }

    /// A connection that used every packet number cannot go on elsewhere
    /// either: it is not exported, and a blob claiming so is not imported.
    #[test]
    fn used_up_packet_numbers_are_neither_exported_nor_imported() {
        let addr = ip4(192, 0, 2, 14, 4433);
        let (mut c, mut s) = migration_pair(addr);
        let mut s = import(&export_when_quiescent(&mut c, &mut s, addr));
        let mut export_at = |next_tx| {
            s.endpoint.pn.application.next_tx = next_tx;
            s.export_established()
        };
        assert_eq!(
            export_at(VARINT_MAX + 1).unwrap_err(),
            Error::InappropriateState
        );
        let last = export_at(VARINT_MAX).unwrap();
        drop(import(&last));
        // The field sits where two exports that differ in it do.
        let other = export_at(VARINT_MAX - 1).unwrap();
        let (last, other) = (last.as_bytes(), other.as_bytes());
        let end = 1 + last.iter().zip(other).position(|(a, b)| a != b).unwrap();
        let mut body = last[..last.len() - DIGEST_LEN].to_vec();
        assert_eq!(body[end - 8..end], VARINT_MAX.to_be_bytes());
        body[end - 8..end].copy_from_slice(&(VARINT_MAX + 1).to_be_bytes());
        let digest = Sha256::digest(&body);
        body.extend_from_slice(&digest);
        assert_eq!(
            QuicConnection::import_established(&body, &import_cfg(), Instant::now()).err(),
            Some(Error::Decode)
        );
    }

    /// Whatever state a connection goes quiet in, the importer accepts it.
    /// Two ends with small windows open, write, read, finish, reset and give
    /// up streams, update their keys and switch connection IDs at random, over
    /// a link that marks datagrams and, half of the time, loses and reorders
    /// them. The server is handed over whenever it can be.
    #[test]
    fn every_quiescent_state_can_be_handed_over() {
        let addr = ip4(192, 0, 2, 15, 4433);
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rand = move |n: usize| {
            // xorshift*
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            (seed.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
        };
        // (A stream can be gone as soon as its last byte is read.)
        let drain = |conn: &mut QuicConnection| {
            for id in conn.readable_streams().collect::<Vec<_>>() {
                while conn.read(id, &mut [0; 512]).is_ok_and(|(n, _)| n != 0) {}
            }
        };
        let (mut handovers, mut with_streams, mut retired) = (0, 0, 0);
        for _ in 0..12 {
            let (mut c, mut s) = streams_loopback_pair_with_limits(1500, 4000);
            // One clock; the server's restarts with each import.
            let (mut now, mut epoch) = (Duration::ZERO, Duration::ZERO);
            for round in 0..60 {
                let calm = round % 2 == 0;
                for _ in 0..rand(6) * usize::from(round > 0) {
                    let end = if rand(2) == 0 { &mut c } else { &mut s };
                    let ids: Vec<StreamId> = end
                        .streams
                        .as_ref()
                        .map(|st| st.map.keys().map(|&id| StreamId(id)).collect())
                        .unwrap_or_default();
                    let id = ids.get(rand(ids.len().max(1))).copied();
                    match (rand(18), id) {
                        (0, _) => drop(end.open_bidi()),
                        (1, _) => drop(end.open_uni()),
                        (2..=5, Some(id)) => drop(end.finish(id)),
                        (6, Some(id)) => drop(end.reset(id, 7)),
                        (7, Some(id)) => drop(end.stop_sending(id, 7)),
                        (8, Some(id)) => drop(end.read(id, &mut [0; 99])),
                        (9, _) => drop(end.initiate_key_update()),
                        (10, _) => drop(end.switch_connection_id()),
                        (_, Some(id)) => drop(end.write(id, &alloc::vec![0x55; rand(2000)])),
                        _ => {}
                    }
                }
                // A few flights run into loss, the rest settle things.
                for i in 0..24 {
                    let lossy = !calm && i < 3;
                    for to_server in [true, false] {
                        let mut flight = Vec::new();
                        loop {
                            let dg = if to_server {
                                c.pop_datagram_at(now)
                            } else {
                                s.pop_datagram_at(now - epoch)
                            };
                            if dg.is_empty() {
                                break;
                            }
                            flight.push(dg);
                        }
                        while !flight.is_empty() {
                            let pick = if lossy { rand(flight.len()) } else { 0 };
                            let dg = flight.remove(pick);
                            if lossy && rand(4) == 0 {
                                continue;
                            }
                            if to_server {
                                s.current_rx_ecn = match rand(4) {
                                    0 => EcnCodepoint::Ce,
                                    1 => EcnCodepoint::NotEct,
                                    _ => EcnCodepoint::Ect0,
                                };
                                s.feed_datagram_from_at(now - epoch, addr, &dg).unwrap();
                                s.current_rx_ecn = EcnCodepoint::NotEct;
                            } else {
                                c.feed_datagram_at(now, &dg).unwrap();
                            }
                        }
                    }
                    now += Duration::from_millis(40);
                    c.on_timeout(now);
                    s.on_timeout(now - epoch);
                    if lossy {
                        continue;
                    }
                    if rand(3) != 0 {
                        drain(&mut c);
                    }
                    drain(&mut s);
                    let Ok(state) = s.export_established() else {
                        continue;
                    };
                    handovers += 1;
                    with_streams += usize::from(!s.streams.as_ref().unwrap().map.is_empty());
                    retired = retired.max(s.streams.as_ref().unwrap().retired_final_size.len());
                    s = import(&state);
                    epoch = now;
                    break;
                }
                assert!(!c.is_closing() && !c.is_closed() && !s.is_closing() && !s.is_closed());
            }
        }
        assert!(
            handovers > 300 && with_streams > 100 && retired > 5,
            "{handovers} handovers, {with_streams} with open streams, {retired} retired"
        );
    }

    #[test]
    fn writer_keeps_its_contents_when_it_outgrows_the_buffer() {
        let mut w = Writer::new();
        let n = w.0.capacity() as u32;
        for i in 0..n {
            w.u32(i);
        }
        w.u8(0xA5);
        assert_eq!(w.0.len(), 4 * n as usize + 1);
        let words = w.0.chunks_exact(4).zip(0..n);
        assert!(words.into_iter().all(|(b, i)| b == i.to_be_bytes()));
        assert_eq!(w.0.last(), Some(&0xA5));
    }

    #[test]
    fn exported_state_debug_is_redacted() {
        let addr = ip4(192, 0, 2, 12, 4433);
        let (mut c, mut s) = migration_pair(addr);
        let state = export_when_quiescent(&mut c, &mut s, addr);
        let dbg = alloc::format!("{state:?}");
        assert_eq!(
            dbg,
            alloc::format!("ExportedState([REDACTED; {} bytes])", state.len())
        );
    }

    #[test]
    fn quic_server_hands_a_connection_over_to_another_server() {
        use crate::quic::{EcnCodepoint, QuicServer};
        let (_, cert) = ed25519_server();
        let params = TransportParameters {
            max_idle_timeout_ms: Some(30_000),
            initial_max_data: Some(1 << 20),
            initial_max_stream_data_bidi_local: Some(1 << 16),
            initial_max_stream_data_bidi_remote: Some(1 << 16),
            initial_max_stream_data_uni: Some(1 << 16),
            initial_max_streams_bidi: Some(100),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let make = {
            let params = params.clone();
            move || {
                Ok(QuicConfig {
                    tls: ed25519_server().0,
                    transport_params: params.clone(),
                    ..QuicConfig::default()
                })
            }
        };
        let key = [0x42u8; 32];
        let mut old = QuicServer::with_reset_key(key, make.clone()).unwrap();
        let mut new = QuicServer::with_reset_key(key, make).unwrap();
        let mut roots = crate::tls::RootCertStore::new();
        roots.add_der(cert).unwrap();
        let mut c = QuicConnection::client(
            QuicConfig {
                tls: crate::tls::Config {
                    roots,
                    alpn_protocols: alloc::vec![b"test".to_vec()],
                    max_version: crate::tls::ProtocolVersion::TLSv1_3,
                    min_version: crate::tls::ProtocolVersion::TLSv1_3,
                    ..crate::tls::Config::default()
                },
                transport_params: params,
                ..QuicConfig::default()
            },
            "loopback.example",
        )
        .unwrap();
        let ca = ip4(198, 51, 100, 1, 5000);
        let pump = |srv: &mut QuicServer, c: &mut QuicConnection| {
            for _ in 0..16 {
                let mut moved = false;
                c.expire_ack_delay();
                loop {
                    let d = c.pop_datagram();
                    if d.is_empty() {
                        break;
                    }
                    moved = true;
                    srv.recv(ca, EcnCodepoint::NotEct, &d).unwrap();
                }
                for (_, conn) in srv.connections_mut() {
                    conn.expire_ack_delay();
                }
                while let Some((to, _, d)) = srv.poll_transmit() {
                    assert_eq!(to, ca);
                    moved = true;
                    c.feed_datagram(&d).unwrap();
                }
                if !moved {
                    return;
                }
            }
        };
        pump(&mut old, &mut c);
        assert!(c.is_handshake_complete());
        let id = c.open_uni().unwrap();
        c.write(id, b"control").unwrap();
        pump(&mut old, &mut c);
        let handle = {
            let (_, conn) = old.connections_mut().next().unwrap();
            let mut buf = [0u8; 16];
            assert_eq!(conn.read(id, &mut buf).unwrap(), (7, false));
            conn.original_dcid().unwrap().to_vec()
        };
        pump(&mut old, &mut c);

        let state = old.export_connection(&handle).expect("export");
        assert_eq!(old.connection_count(), 0);
        assert_eq!(
            old.export_connection(&handle).unwrap_err(),
            Error::InappropriateState
        );
        assert_eq!(new.import_connection(state.as_bytes()).unwrap(), handle);
        assert_eq!(
            new.import_connection(state.as_bytes()).unwrap_err(),
            Error::InappropriateState,
            "the same connection cannot be imported twice"
        );

        c.write(id, b"+more").unwrap();
        pump(&mut new, &mut c);
        let (_, conn) = new.connections_mut().next().unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(conn.read(id, &mut buf).unwrap(), (5, false));
        assert_eq!(&buf[..5], b"+more");
        assert!(!c.is_closing() && !c.is_closed());
    }
}
