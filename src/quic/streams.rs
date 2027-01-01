//! `Streams` — the per-connection map of QUIC streams plus the
//! connection-level flow-control and round-robin scheduler.
//!
//! Responsibilities:
//!
//! * Own the [`BTreeMap<u64, Stream>`] keyed by stream id.
//! * Track the peer's `MAX_STREAMS_bidi` / `MAX_STREAMS_uni` (what the
//!   peer has authorized US to open) and our `self_max_streams_*` (what
//!   we have authorized the peer to open).
//! * Track connection-level flow control (RFC 9000 §4.1): `conn_send_max`
//!   (the peer's MAX_DATA — our outgoing ceiling) and `conn_recv_max`
//!   (the credit we have promised the peer).
//! * Provide [`Streams::pop_frame`] — the packet packer's entry point
//!   that returns the next ready frame (STREAM, RESET_STREAM,
//!   STOP_SENDING, MAX_DATA, MAX_STREAM_DATA, DATA_BLOCKED,
//!   STREAM_DATA_BLOCKED, MAX_STREAMS, STREAMS_BLOCKED).
//! * Drive STREAM frame fragmentation: the packet packer's budget covers
//!   the on-wire bytes of the entire STREAM frame, so we account for the
//!   per-frame header overhead (type byte + varint(id) + varint(offset)
//!   + varint(len)) when deciding the payload slice.
//!
//! The connection-level flow control invariant (RFC 9000 §4.1.2):
//! `conn_send_used` counts NEW bytes only. Retransmissions don't bump
//! it. On the receive side, `conn_recv_used` is the high-water mark of
//! bytes received across all streams (checked against `conn_recv_max`),
//! while fresh credit is anchored on `conn_consumed` — bytes the
//! application has READ (or that were discarded by a stream reset).
//! When `conn_consumed + threshold > conn_recv_max_announced`, we queue
//! a fresh MAX_DATA at `conn_consumed + window`. Anchoring credit on
//! consumption rather than receipt means a peer can never force more
//! than ~one window of unread bytes to sit in `RecvStream::delivered`:
//! if the application stops reading, the announced limits stop growing
//! and the sender blocks.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use crate::quic::connection::Role;
use crate::quic::frame::{Frame, StreamDir};
use crate::quic::loss::SentPacket;
use crate::quic::stream::{RecvState, SendState, Stream, StreamError, StreamId};
use crate::quic::transport_params::TransportParameters;
use crate::quic::varint;
use crate::tls::Error;

/// Conservative MAX_*-credit replenishment threshold (RFC 9000 §4.5).
/// When `used + window/4 > announced`, we bump the announced limit by a
/// fresh window. The threshold is the QUIC implementation's choice; we
/// pick "consume 1/2 of the window" so we don't flood the peer with
/// MAX_STREAM_DATA frames during slow-start.
const REPLENISH_RATIO_NUM: u64 = 1;
const REPLENISH_RATIO_DEN: u64 = 2;

/// Floor for the hard cap on how many streams may be alive in
/// [`Streams::map`] at once (QUIC-A2). Peer-opened streams are already
/// bounded by `self_max_bidi` / `self_max_uni`, and those limits now only
/// advance as peer streams CLOSE (see
/// [`Streams::maybe_replenish_streams`]), so a peer cannot inflate them.
/// This is a belt-and-braces ceiling in case a future caller advertises an
/// enormous `initial_max_streams_*`: the effective cap is the larger of
/// this floor and what we ourselves advertised, so a conformant peer is
/// never refused a stream it was authorized to open.
const MIN_LIVE_STREAMS: usize = 4096;

/// How many retired streams keep their final size around
/// ([`Streams::retired_final_size`]) so a late frame past it can still be
/// reported as a FINAL_SIZE_ERROR (RFC 9000 §4.5). Beyond this the final
/// size is forgotten and late frames on the stream are silently discarded,
/// which §3.2 / §4.5 permit (an endpoint "SHOULD", not MUST, report the
/// violation). Retirement bookkeeping used to keep one map entry per peer
/// stream for the life of the connection, so a peer churning streams grew
/// our memory without bound; every retirement structure is now bounded.
const RETIRED_FINAL_SIZES: usize = 256;

/// How many retired streams of ours are remembered as read to their FIN
/// ([`Streams::retired_local_fins`]).
const RETIRED_LOCAL_FINS: usize = 256;

/// Frame produced by [`Streams::pop_frame`]. Owned so the packet packer
/// can serialize it without juggling lifetimes against the borrow on
/// the [`Streams`] map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PoppedFrame {
    /// STREAM frame (RFC 9000 §19.8). The encoded form sets OFF iff
    /// `offset != 0` and LEN always (length-prefixed; the connection
    /// packer never needs the implicit-length form because we know the
    /// budget up front).
    Stream {
        /// Stream identifier.
        id: u64,
        /// Stream offset.
        offset: u64,
        /// Length of the stream data the frame carried. The data itself
        /// was written into the packet by [`Streams::pop_frame_into`] as
        /// it was carved; the sender keeps its own copy for retransmission.
        len: u64,
        /// FIN bit.
        fin: bool,
    },
    /// RESET_STREAM (§19.4).
    ResetStream {
        /// Stream identifier.
        id: u64,
        /// Application error code.
        code: u64,
        /// Final size.
        final_size: u64,
    },
    /// STOP_SENDING (§19.5).
    StopSending {
        /// Stream identifier.
        id: u64,
        /// Application error code.
        code: u64,
    },
    /// MAX_DATA (§19.9).
    MaxData(u64),
    /// MAX_STREAM_DATA (§19.10).
    MaxStreamData {
        /// Stream identifier.
        id: u64,
        /// New limit.
        limit: u64,
    },
    /// DATA_BLOCKED (§19.12).
    DataBlocked(u64),
    /// STREAM_DATA_BLOCKED (§19.13).
    StreamDataBlocked {
        /// Stream identifier.
        id: u64,
        /// Stream-data limit at which we were blocked.
        limit: u64,
    },
    /// MAX_STREAMS (§19.11).
    MaxStreams {
        /// Bidi or uni.
        dir: StreamDir,
        /// New maximum count of streams the peer may open.
        limit: u64,
    },
    /// STREAMS_BLOCKED (§19.14).
    StreamsBlocked {
        /// Bidi or uni.
        dir: StreamDir,
        /// Stream count at which we were blocked.
        limit: u64,
    },
}

/// What [`Streams::pop_frame_into`] found on one stream.
enum StreamPop {
    /// A frame was written; `more` says the stream still has work queued.
    Frame { frame: PoppedFrame, more: bool },
    /// The stream's next frame does not fit the budget; try it again later.
    NoRoom,
    /// Nothing to send on this stream.
    Idle,
}

/// Pops the next frame of `stream` (id `id`) into `out`, in the
/// [`Streams::pop_frame`] priority order: RESET_STREAM, STOP_SENDING,
/// MAX_STREAM_DATA, STREAM_DATA_BLOCKED, then a retransmission ahead of
/// fresh STREAM data.
fn pop_stream_frame(stream: &mut Stream, id: u64, budget: usize, out: &mut Vec<u8>) -> StreamPop {
    // RESET_STREAM on the send side.
    if let Some(send) = stream.send.as_mut()
        && send.reset_pending
    {
        let frame = PoppedFrame::ResetStream {
            id,
            code: send.reset_code.unwrap_or(0),
            final_size: send.sent_offset,
        };
        if frame.encoded_len() > budget {
            return StreamPop::NoRoom;
        }
        send.reset_pending = false;
        frame.encode(out);
        let more = stream_needs_to_send(stream);
        return StreamPop::Frame { frame, more };
    }
    // STOP_SENDING (recv side has been signaled).
    if let Some(recv) = stream.recv.as_mut()
        && let Some(code) = recv.stop_sending_pending
    {
        let frame = PoppedFrame::StopSending { id, code };
        if frame.encoded_len() > budget {
            return StreamPop::NoRoom;
        }
        // Clear the trigger so we don't re-emit.
        recv.stop_sending_pending = None;
        frame.encode(out);
        let more = stream_needs_to_send(stream);
        return StreamPop::Frame { frame, more };
    }
    // MAX_STREAM_DATA (recv side).
    if let Some(recv) = stream.recv.as_mut()
        && recv.max_data_pending
    {
        let frame = PoppedFrame::MaxStreamData {
            id,
            limit: recv.max_data,
        };
        if frame.encoded_len() > budget {
            return StreamPop::NoRoom;
        }
        recv.max_data_pending = false;
        recv.max_data_announced = recv.max_data;
        frame.encode(out);
        let more = stream_needs_to_send(stream);
        return StreamPop::Frame { frame, more };
    }
    // STREAM_DATA_BLOCKED (send side).
    if let Some(send) = stream.send.as_mut()
        && let Some(lim) = send.blocked_at
    {
        let frame = PoppedFrame::StreamDataBlocked { id, limit: lim };
        if frame.encoded_len() > budget {
            return StreamPop::NoRoom;
        }
        send.blocked_at = None;
        frame.encode(out);
        let more = stream_needs_to_send(stream);
        return StreamPop::Frame { frame, more };
    }
    // Retransmissions before fresh data: a queued rtx chunk is (usually)
    // the receiver's contiguity gap, so it unblocks the peer's delivery
    // (and credit consumption) fastest.
    if let Some(send) = stream.send.as_mut()
        && let Some((r_off, r_len)) = send.peek_rtx()
    {
        // Header sized with the FULL chunk length; the emitted length is
        // ≤ that, so its varint is never wider.
        let header_overhead = 1
            + varint::encoded_len(id)
            + (if r_off > 0 {
                varint::encoded_len(r_off)
            } else {
                0
            })
            + varint::encoded_len(r_len as u64);
        let min_payload = usize::from(r_len > 0);
        if budget < header_overhead + min_payload {
            return StreamPop::NoRoom;
        }
        let max_payload = budget - header_overhead;
        let (off, len, fin) = send
            .pop_rtx_frame(id, max_payload, out)
            .expect("just-peeked");
        let more = stream_needs_to_send(stream);
        return StreamPop::Frame {
            frame: PoppedFrame::Stream {
                id,
                offset: off,
                len: len as u64,
                fin,
            },
            more,
        };
    }
    // Fresh STREAM data: carve as much as fits the budget. The per-stream
    // and connection credit already capped what was accepted into
    // `write_buf` (charged at `write()` time; retransmits are not
    // re-charged), so the carve only respects the packet budget.
    if let Some(send) = stream.send.as_mut()
        && send.has_outbound()
    {
        let offset = send.write_off;
        // Pessimistically sized with OFF + LEN always, matching the
        // encoding.
        let header_overhead = 1
            + varint::encoded_len(id)
            + (if offset > 0 {
                varint::encoded_len(offset)
            } else {
                0
            })
            + varint::encoded_len(send.write_buf.len() as u64);
        if budget < header_overhead + 1 {
            // Not even one byte of payload fits.
            return StreamPop::NoRoom;
        }
        let payload_budget = budget.saturating_sub(header_overhead);
        let chunk_size = core::cmp::min(payload_budget, send.write_buf.len());
        if chunk_size == 0 {
            // The budget has room for a byte, so `write_buf` is empty and a
            // FIN-only frame is all there can be to carve: finish() was
            // called, every byte before the FIN is out and the FIN is not.
            if send.fin_offset != Some(offset) || send.fin_sent {
                return StreamPop::Idle;
            }
            // header_overhead recomputed for length=0.
            let header0 = 1
                + varint::encoded_len(id)
                + (if offset > 0 {
                    varint::encoded_len(offset)
                } else {
                    0
                })
                + varint::encoded_len(0);
            if budget >= header0 {
                let (off, len, fin) = send.carve_frame(id, 0, out).expect("FIN-only carve");
                return StreamPop::Frame {
                    frame: PoppedFrame::Stream {
                        id,
                        offset: off,
                        len: len as u64,
                        fin,
                    },
                    more: false,
                };
            }
            return StreamPop::NoRoom;
        }
        let (off, len, fin) = send.carve_frame(id, chunk_size, out).expect("just-checked");
        let more = send.has_outbound();
        return StreamPop::Frame {
            frame: PoppedFrame::Stream {
                id,
                offset: off,
                len: len as u64,
                fin,
            },
            more,
        };
    }
    StreamPop::Idle
}

impl PoppedFrame {
    /// Serialize this control frame into `out`. Mirrors `Frame::encode` so
    /// the connection packer doesn't need to construct borrowed `Frame<'a>`
    /// values for owned data. A STREAM frame is written by
    /// [`Streams::pop_frame_into`] as its data is carved, so for one this
    /// adds nothing.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        match self {
            PoppedFrame::Stream { .. } => {}
            PoppedFrame::ResetStream {
                id,
                code,
                final_size,
            } => {
                let frame = Frame::ResetStream {
                    id: *id,
                    code: *code,
                    final_size: *final_size,
                };
                frame.encode(out);
            }
            PoppedFrame::StopSending { id, code } => {
                let frame = Frame::StopSending {
                    id: *id,
                    code: *code,
                };
                frame.encode(out);
            }
            PoppedFrame::MaxData(v) => {
                Frame::MaxData(*v).encode(out);
            }
            PoppedFrame::MaxStreamData { id, limit } => {
                Frame::MaxStreamData {
                    id: *id,
                    limit: *limit,
                }
                .encode(out);
            }
            PoppedFrame::DataBlocked(v) => {
                Frame::DataBlocked(*v).encode(out);
            }
            PoppedFrame::StreamDataBlocked { id, limit } => {
                Frame::StreamDataBlocked {
                    id: *id,
                    limit: *limit,
                }
                .encode(out);
            }
            PoppedFrame::MaxStreams { dir, limit } => {
                Frame::MaxStreams {
                    dir: *dir,
                    limit: *limit,
                }
                .encode(out);
            }
            PoppedFrame::StreamsBlocked { dir, limit } => {
                Frame::StreamsBlocked {
                    dir: *dir,
                    limit: *limit,
                }
                .encode(out);
            }
        }
    }

    /// Exact on-wire size of this frame, matching [`Self::encode`] (and,
    /// for STREAM, `Frame::Stream`'s LEN-always / OFF-iff-nonzero form).
    /// Used by the packet packer to budget the next frame against the
    /// packet's remaining bytes.
    pub(crate) fn encoded_len(&self) -> usize {
        match *self {
            PoppedFrame::Stream {
                id, offset, len, ..
            } => {
                1 + varint::encoded_len(id)
                    + if offset != 0 {
                        varint::encoded_len(offset)
                    } else {
                        0
                    }
                    + varint::encoded_len(len)
                    + usize::try_from(len).unwrap_or(usize::MAX)
            }
            PoppedFrame::ResetStream {
                id,
                code,
                final_size,
            } => {
                1 + varint::encoded_len(id)
                    + varint::encoded_len(code)
                    + varint::encoded_len(final_size)
            }
            PoppedFrame::StopSending { id, code } => {
                1 + varint::encoded_len(id) + varint::encoded_len(code)
            }
            PoppedFrame::MaxData(v) | PoppedFrame::DataBlocked(v) => 1 + varint::encoded_len(v),
            PoppedFrame::MaxStreamData { id, limit }
            | PoppedFrame::StreamDataBlocked { id, limit } => {
                1 + varint::encoded_len(id) + varint::encoded_len(limit)
            }
            PoppedFrame::MaxStreams { limit, .. } | PoppedFrame::StreamsBlocked { limit, .. } => {
                1 + varint::encoded_len(limit)
            }
        }
    }

    /// What the packet carrying this frame must remember of it for RFC
    /// 9000 §13.3 loss recovery ([`Streams::on_control_lost`]); `None` for
    /// STREAM data, which the packet tracks by byte range instead.
    pub(crate) fn control_hint(&self) -> Option<ControlHint> {
        Some(match *self {
            PoppedFrame::Stream { .. } => return None,
            PoppedFrame::ResetStream { id, .. } => ControlHint::ResetStream { id },
            PoppedFrame::StopSending { id, code } => ControlHint::StopSending { id, code },
            PoppedFrame::MaxData(limit) => ControlHint::MaxData(limit),
            PoppedFrame::MaxStreamData { id, limit } => ControlHint::MaxStreamData { id, limit },
            PoppedFrame::DataBlocked(limit) => ControlHint::DataBlocked(limit),
            PoppedFrame::StreamDataBlocked { id, limit } => {
                ControlHint::StreamDataBlocked { id, limit }
            }
            PoppedFrame::MaxStreams { dir, limit } => ControlHint::MaxStreams { dir, limit },
            PoppedFrame::StreamsBlocked { dir, limit } => {
                ControlHint::StreamsBlocked { dir, limit }
            }
        })
    }
}

/// A stream-layer control frame a sent packet carried, as the packet
/// remembers it so the frame can be sent again if the packet is lost
/// (RFC 9000 §13.3). The connection records one per non-STREAM frame
/// [`Streams::pop_frame`] hands it, and feeds them back through
/// [`Streams::on_control_lost`] / [`Streams::on_control_acked`].
///
/// Only the identity of the frame is kept, not its bytes: §13.3 wants the
/// *current* value re-sent (the latest MAX_DATA, a `*_BLOCKED` limit only
/// while still blocked), so each hint is judged against the live state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlHint {
    /// RESET_STREAM for stream `id`.
    ResetStream {
        /// Stream identifier.
        id: u64,
    },
    /// STOP_SENDING for stream `id` with application error `code`.
    StopSending {
        /// Stream identifier.
        id: u64,
        /// Application error code.
        code: u64,
    },
    /// MAX_DATA announcing `limit`.
    MaxData(u64),
    /// MAX_STREAM_DATA announcing `limit` on stream `id`.
    MaxStreamData {
        /// Stream identifier.
        id: u64,
        /// The announced limit.
        limit: u64,
    },
    /// DATA_BLOCKED at `limit`.
    DataBlocked(u64),
    /// STREAM_DATA_BLOCKED at `limit` on stream `id`.
    StreamDataBlocked {
        /// Stream identifier.
        id: u64,
        /// The limit we were blocked at.
        limit: u64,
    },
    /// MAX_STREAMS announcing `limit` for `dir`.
    MaxStreams {
        /// Bidi or uni.
        dir: StreamDir,
        /// The announced count.
        limit: u64,
    },
    /// STREAMS_BLOCKED at `limit` for `dir`.
    StreamsBlocked {
        /// Bidi or uni.
        dir: StreamDir,
        /// The count we were blocked at.
        limit: u64,
    },
}

/// Connection-wide stream state.
pub(crate) struct Streams {
    pub(crate) map: BTreeMap<u64, Stream>,

    /// Maximum number of bidi streams the peer has authorized US to
    /// open. Initialized from peer's `initial_max_streams_bidi`.
    pub(crate) peer_max_bidi: u64,
    /// Maximum number of uni streams the peer has authorized US to open.
    pub(crate) peer_max_uni: u64,

    /// Maximum number of bidi streams WE have authorized the peer to
    /// open. Initialized from our `initial_max_streams_bidi`.
    pub(crate) self_max_bidi: u64,
    /// Maximum number of uni streams WE have authorized the peer to open.
    pub(crate) self_max_uni: u64,
    /// Most-recently-announced `self_max_bidi` (for hysteresis).
    pub(crate) self_max_bidi_announced: u64,
    /// Most-recently-announced `self_max_uni`.
    pub(crate) self_max_uni_announced: u64,
    /// Highest bidi stream the peer has actually opened. Compared against
    /// `self_max_bidi` to enforce STREAM_LIMIT (RFC 9000 §4.6).
    pub(crate) peer_bidi_used: u64,
    /// Highest uni stream the peer has actually opened.
    pub(crate) peer_uni_used: u64,
    /// Peer-initiated bidi streams that have reached a terminal state and
    /// been retired. Stream credit is anchored HERE, not on how many
    /// streams the peer has opened — see [`Streams::maybe_replenish_streams`].
    pub(crate) peer_bidi_closed: u64,
    /// Peer-initiated uni streams that have been retired.
    pub(crate) peer_uni_closed: u64,
    /// Ordinals (`id / 4`) of peer-initiated bidi streams below
    /// `peer_bidi_used` that were opened *implicitly* — RFC 9000 §3.2 /
    /// §2.1: using a stream ID opens every lower-numbered stream of the
    /// same type — but have not yet been materialized in [`Self::map`] and
    /// have not been retired.
    ///
    /// This is what tells a late frame on a RETIRED stream apart from the
    /// first frame of an implicitly-opened one: a peer-initiated ordinal
    /// below `peer_*_used` that is neither live in `map` nor listed here is
    /// retired. Tracking the *non*-retired set instead of the retired one
    /// keeps the bookkeeping bounded: `peer_*_used - peer_*_closed` never
    /// exceeds the stream window we advertised (the limit only advances as
    /// streams retire — [`Self::maybe_replenish_streams`]), and every
    /// non-retired ordinal is either in `map` or in here.
    pub(crate) implicit_open_bidi: BTreeSet<u64>,
    /// Same for peer-initiated uni streams.
    pub(crate) implicit_open_uni: BTreeSet<u64>,
    /// Final size of the most recently retired streams the peer sends on
    /// (its own and our bidi ones), so a frame claiming bytes past it can
    /// still be rejected as FINAL_SIZE_ERROR (RFC 9000 §4.5). Bounded to
    /// [`RETIRED_FINAL_SIZES`] entries, oldest (lowest id) evicted first; a
    /// late frame on an evicted stream is silently discarded.
    pub(crate) retired_final_size: BTreeMap<u64, u64>,
    /// The bidi streams of ours retired most recently, in that order, whose
    /// data the application read up to the FIN. Keeps a further
    /// [`Self::read`] on one — as a loop reading until it gets no more
    /// bytes makes — reporting the end of the stream, and not reporting one
    /// for a stream that was reset. Bounded to [`RETIRED_LOCAL_FINS`].
    retired_local_fins: VecDeque<u64>,
    /// Size of the bidi stream-credit window: the `initial_max_streams_bidi`
    /// WE advertised. Fresh credit is granted as `peer_bidi_closed + window`,
    /// so this stays FIXED for the connection's lifetime (unlike
    /// `self_max_bidi_announced`, which grows and would compound).
    pub(crate) self_max_bidi_window: u64,
    /// Size of the uni stream-credit window. Same conventions.
    pub(crate) self_max_uni_window: u64,

    /// Next bidi-stream ID this side will assign. Already includes the
    /// initiator + direction bit pattern.
    pub(crate) next_local_bidi: u64,
    /// Next uni-stream ID this side will assign.
    pub(crate) next_local_uni: u64,

    /// Count of bidi streams we have opened so far.
    pub(crate) opened_local_bidi: u64,
    /// Count of uni streams we have opened so far.
    pub(crate) opened_local_uni: u64,

    /// Connection-level send credit ceiling — the peer's MAX_DATA.
    pub(crate) conn_send_max: u64,
    /// Bytes that have ever been counted toward the peer's MAX_DATA
    /// (sum of new bytes accepted for STREAM frames, less those a reset
    /// kept from ever being sent). Retransmissions don't bump this; per
    /// RFC 9000 §4.1.2 only new bytes count.
    pub(crate) conn_send_used: u64,
    /// Connection-level receive limit we have promised the peer.
    pub(crate) conn_recv_max: u64,
    /// Last `conn_recv_max` we ANNOUNCED via MAX_DATA. Used for
    /// hysteresis to avoid issuing a MAX_DATA every byte.
    pub(crate) conn_recv_max_announced: u64,
    /// Highest contiguous bytes received across all streams (sum of
    /// per-stream `next_offset` advances).
    pub(crate) conn_recv_used: u64,
    /// Connection-level receive credit window — the `initial_max_data`
    /// WE advertised. Fresh credit is granted as `conn_consumed +
    /// conn_recv_window`.
    pub(crate) conn_recv_window: u64,
    /// Total bytes CONSUMED across all streams: application reads
    /// (per-stream `read_off` advances) plus bytes discarded when a
    /// receive stream is reset. Connection-level credit replenishment
    /// is anchored HERE, not on bytes received, so a slow (or absent)
    /// reader bounds the peer at one window of in-flight data instead
    /// of letting it grow `RecvStream::delivered` without limit.
    pub(crate) conn_consumed: u64,

    /// RFC 9000 §4.1 — per-stream maximum offset *ever observed* on any
    /// inbound STREAM frame. Used to compute the connection-level
    /// flow-control charge for a frame independently of whether the
    /// stream has been admitted into [`Self::map`] yet, and
    /// independently of whether the bytes have become contiguous (which
    /// is what `RecvStream::on_data` tracks).
    ///
    /// Holds an entry only while the stream is live in [`Self::map`]: on
    /// retirement the entry moves to [`Self::retired_final_size`], and a
    /// late retransmit on a retired stream is never charged at all
    /// (`on_stream` returns before the charge). Keeping the entries forever
    /// let a peer grow this map by one entry per stream it ever opened.
    pub(crate) stream_high_offset: BTreeMap<u64, u64>,

    /// True if a DATA_BLOCKED frame at level `conn_send_max` is queued.
    pub(crate) data_blocked_at: Option<u64>,
    /// True if a MAX_DATA frame is queued.
    pub(crate) max_data_pending: bool,
    /// True if STREAMS_BLOCKED(bidi) is queued at `peer_max_bidi`.
    pub(crate) streams_blocked_bidi_at: Option<u64>,
    /// True if STREAMS_BLOCKED(uni) is queued at `peer_max_uni`.
    pub(crate) streams_blocked_uni_at: Option<u64>,
    /// True if MAX_STREAMS(bidi) is queued.
    pub(crate) max_streams_bidi_pending: bool,
    /// True if MAX_STREAMS(uni) is queued.
    pub(crate) max_streams_uni_pending: bool,

    /// Round-robin queue of stream IDs that have outbound STREAM bytes
    /// or RESET_STREAM / STOP_SENDING / MAX_STREAM_DATA /
    /// STREAM_DATA_BLOCKED queued.
    pub(crate) ready_to_send: VecDeque<u64>,
    /// Set tracking which IDs are already in `ready_to_send` to avoid
    /// duplicates.
    pub(crate) ready_set: BTreeSet<u64>,
    /// Streams that have unread bytes — surfaced through
    /// `QuicConnection::readable_streams`.
    pub(crate) readable: BTreeSet<u64>,

    /// Our peer's per-direction stream-data limits, captured at the
    /// start of the connection. Used to initialize new SendStream
    /// `peer_max_data` when the peer opens a bidi stream we hadn't yet
    /// seen (the peer's `initial_max_stream_data_bidi_remote` is what
    /// constrains writes on the recv-initiator's send half). For
    /// streams we initiate, we use `initial_max_stream_data_bidi_remote`
    /// for the bidi case or `initial_max_stream_data_uni` for uni.
    pub(crate) peer_initial_max_stream_data_bidi_local: u64,
    pub(crate) peer_initial_max_stream_data_bidi_remote: u64,
    pub(crate) peer_initial_max_stream_data_uni: u64,

    /// Our advertised per-stream credit. Same conventions as above but
    /// for the receive direction.
    pub(crate) self_initial_max_stream_data_bidi_local: u64,
    pub(crate) self_initial_max_stream_data_bidi_remote: u64,
    pub(crate) self_initial_max_stream_data_uni: u64,

    pub(crate) role: Role,
}

impl Streams {
    /// Fresh state. `our_params` is what THIS side advertised; `peer_params`
    /// is what the peer advertised (captured after the TLS handshake
    /// exposed it).
    pub(crate) fn new(
        role: Role,
        our_params: &TransportParameters,
        peer_params: &TransportParameters,
    ) -> Self {
        let (next_bidi, next_uni) = match role {
            // Client-initiated: low bit = 0; bidi has bit1 = 0, uni bit1 = 1.
            Role::Client => (0u64, 2u64),
            // Server-initiated: low bit = 1.
            Role::Server => (1u64, 3u64),
        };
        Self {
            map: BTreeMap::new(),
            peer_max_bidi: peer_params.initial_max_streams_bidi.unwrap_or(0),
            peer_max_uni: peer_params.initial_max_streams_uni.unwrap_or(0),
            self_max_bidi: our_params.initial_max_streams_bidi.unwrap_or(0),
            self_max_uni: our_params.initial_max_streams_uni.unwrap_or(0),
            self_max_bidi_announced: our_params.initial_max_streams_bidi.unwrap_or(0),
            self_max_uni_announced: our_params.initial_max_streams_uni.unwrap_or(0),
            peer_bidi_used: 0,
            peer_uni_used: 0,
            peer_bidi_closed: 0,
            peer_uni_closed: 0,
            implicit_open_bidi: BTreeSet::new(),
            implicit_open_uni: BTreeSet::new(),
            retired_final_size: BTreeMap::new(),
            retired_local_fins: VecDeque::new(),
            self_max_bidi_window: our_params.initial_max_streams_bidi.unwrap_or(0),
            self_max_uni_window: our_params.initial_max_streams_uni.unwrap_or(0),
            next_local_bidi: next_bidi,
            next_local_uni: next_uni,
            opened_local_bidi: 0,
            opened_local_uni: 0,
            conn_send_max: peer_params.initial_max_data.unwrap_or(0),
            conn_send_used: 0,
            conn_recv_max: our_params.initial_max_data.unwrap_or(0),
            conn_recv_max_announced: our_params.initial_max_data.unwrap_or(0),
            conn_recv_used: 0,
            conn_recv_window: our_params.initial_max_data.unwrap_or(0),
            conn_consumed: 0,
            stream_high_offset: BTreeMap::new(),
            data_blocked_at: None,
            max_data_pending: false,
            streams_blocked_bidi_at: None,
            streams_blocked_uni_at: None,
            max_streams_bidi_pending: false,
            max_streams_uni_pending: false,
            ready_to_send: VecDeque::new(),
            ready_set: BTreeSet::new(),
            readable: BTreeSet::new(),
            peer_initial_max_stream_data_bidi_local: peer_params
                .initial_max_stream_data_bidi_local
                .unwrap_or(0),
            peer_initial_max_stream_data_bidi_remote: peer_params
                .initial_max_stream_data_bidi_remote
                .unwrap_or(0),
            peer_initial_max_stream_data_uni: peer_params.initial_max_stream_data_uni.unwrap_or(0),
            self_initial_max_stream_data_bidi_local: our_params
                .initial_max_stream_data_bidi_local
                .unwrap_or(0),
            self_initial_max_stream_data_bidi_remote: our_params
                .initial_max_stream_data_bidi_remote
                .unwrap_or(0),
            self_initial_max_stream_data_uni: our_params.initial_max_stream_data_uni.unwrap_or(0),
            role,
        }
    }

    /// Mark `id` as ready to send. No-op if already queued.
    fn enqueue_ready(&mut self, id: u64) {
        if self.ready_set.insert(id) {
            self.ready_to_send.push_back(id);
        }
    }

    /// Update the `readable` set for `id` based on the current recv state.
    fn refresh_readable(&mut self, id: u64) {
        let readable = self
            .map
            .get(&id)
            .and_then(|s| s.recv.as_ref())
            .map(|r| r.is_readable())
            .unwrap_or(false);
        if readable {
            self.readable.insert(id);
        } else {
            self.readable.remove(&id);
        }
    }

    /// Iterator over IDs of streams that have unread bytes.
    pub(crate) fn readable_iter(&self) -> impl Iterator<Item = StreamId> + '_ {
        self.readable.iter().map(|&id| StreamId(id))
    }

    /// Bytes a [`Self::write`] on `id` would accept right now.
    ///
    /// This is the exact quantity `write` computes before enqueueing: the
    /// smaller of the connection-level credit (`max_data` minus what we have
    /// already charged) and the stream's own remaining credit (`max_stream_data`
    /// minus bytes stamped into frames, minus what is already buffered but not
    /// yet framed). Zero means the next `write` returns `Ok(0)` and queues the
    /// matching DATA_BLOCKED / STREAM_DATA_BLOCKED.
    pub(crate) fn send_capacity(&self, id: StreamId) -> Result<usize, Error> {
        let stream = self.map.get(&id.0).ok_or(Error::InappropriateState)?;
        let send = stream.send.as_ref().ok_or(Error::InappropriateState)?;
        if !matches!(send.state, SendState::Ready | SendState::Send) || send.fin_offset.is_some() {
            return Err(Error::InappropriateState);
        }
        Ok(self.send_capacity_of(send))
    }

    /// Shared by [`Self::send_capacity`] and [`Self::writable_iter`]; assumes
    /// the send state has already been checked.
    fn send_capacity_of(&self, send: &crate::quic::stream::SendStream) -> usize {
        let conn_room = self.conn_send_max.saturating_sub(self.conn_send_used);
        let stream_room = send
            .available_credit()
            .saturating_sub(send.write_buf.len() as u64);
        // Saturate rather than truncate: on a 32-bit target a peer-granted
        // credit above 4 GiB would otherwise wrap to a tiny (or zero) value.
        usize::try_from(core::cmp::min(conn_room, stream_room)).unwrap_or(usize::MAX)
    }

    /// RFC 9001 §4.6.1 — adopt the peer's real transport parameters after a
    /// 0-RTT flight was sent under the values remembered from an earlier
    /// connection.
    ///
    /// Returns `false` when the peer *reduced* any limit the client relied
    /// on, which §4.6.1 forbids ("the server MUST NOT reduce limits") and the
    /// caller turns into a connection error: data already queued or sent
    /// could otherwise sit outside the window the server will honour.
    ///
    /// Per-stream limits already handed to open streams are raised in place;
    /// streams opened later read the new values directly.
    pub(crate) fn adopt_peer_limits(&mut self, peer: &TransportParameters) -> bool {
        let new_conn_max = peer.initial_max_data.unwrap_or(0);
        let new_bidi = peer.initial_max_streams_bidi.unwrap_or(0);
        let new_uni = peer.initial_max_streams_uni.unwrap_or(0);
        let new_sd_bidi_local = peer.initial_max_stream_data_bidi_local.unwrap_or(0);
        let new_sd_bidi_remote = peer.initial_max_stream_data_bidi_remote.unwrap_or(0);
        let new_sd_uni = peer.initial_max_stream_data_uni.unwrap_or(0);
        if new_conn_max < self.conn_send_max
            || new_bidi < self.peer_max_bidi
            || new_uni < self.peer_max_uni
            || new_sd_bidi_local < self.peer_initial_max_stream_data_bidi_local
            || new_sd_bidi_remote < self.peer_initial_max_stream_data_bidi_remote
            || new_sd_uni < self.peer_initial_max_stream_data_uni
        {
            return false;
        }
        // Raise the per-stream allowance of streams already open under the
        // remembered values. `peer_max_data` is the send-side credit ceiling
        // each stream was created with.
        for (&id, stream) in self.map.iter_mut() {
            let Some(send) = stream.send.as_mut() else {
                continue;
            };
            let raised = if id % 4 == 2 || id % 4 == 3 {
                new_sd_uni
            } else {
                new_sd_bidi_remote
            };
            if raised > send.peer_max_data {
                send.peer_max_data = raised;
            }
        }
        self.conn_send_max = new_conn_max;
        self.peer_max_bidi = new_bidi;
        self.peer_max_uni = new_uni;
        self.peer_initial_max_stream_data_bidi_local = new_sd_bidi_local;
        self.peer_initial_max_stream_data_bidi_remote = new_sd_bidi_remote;
        self.peer_initial_max_stream_data_uni = new_sd_uni;
        true
    }

    /// RFC 9001 §4.6 — the server rejected our 0-RTT. Every byte we sent in
    /// 0-RTT packets must be retransmitted at the 1-RTT level: requeue every
    /// sent-but-unconfirmed chunk so the next packet build re-emits it
    /// (chunks whose ranges have meanwhile been acked are pruned by
    /// `requeue_all_sent`; the receiver's reassembly drops duplicates).
    pub(crate) fn requeue_all_unacked(&mut self) {
        for (&id, stream) in self.map.iter_mut() {
            if let Some(send) = stream.send.as_mut()
                && send.has_unacked()
            {
                send.requeue_all_sent();
                if !self.ready_set.contains(&id) {
                    self.ready_set.insert(id);
                    self.ready_to_send.push_back(id);
                }
            }
        }
    }

    /// Iterator over IDs of streams that can accept at least one byte now.
    ///
    /// The connection-level credit is shared, so when it is exhausted this
    /// yields nothing even if individual streams still have stream credit —
    /// which is the truth the caller needs, since `write` would return `Ok(0)`
    /// on every one of them.
    pub(crate) fn writable_iter(&self) -> impl Iterator<Item = StreamId> + '_ {
        self.map.iter().filter_map(move |(&id, stream)| {
            let send = stream.send.as_ref()?;
            // A finished stream keeps its `Send` state until the FIN chunk is
            // actually carved, but the application may not write to it again.
            if !matches!(send.state, SendState::Ready | SendState::Send)
                || send.fin_offset.is_some()
            {
                return None;
            }
            (self.send_capacity_of(send) > 0).then_some(StreamId(id))
        })
    }

    // ====================================================================
    // Outbound side — public API plumbed through QuicConnection.
    // ====================================================================

    /// Opens a new bidirectional stream initiated by this side. Returns
    /// the new `StreamId` or queues a STREAMS_BLOCKED frame and returns
    /// `Err`.
    pub(crate) fn open_bidi(&mut self) -> Result<StreamId, Error> {
        if self.opened_local_bidi >= self.peer_max_bidi {
            self.streams_blocked_bidi_at = Some(self.peer_max_bidi);
            return Err(Error::InappropriateState);
        }
        let id = StreamId(self.next_local_bidi);
        // For bidi streams we open: our send-side credit is the peer's
        // initial_max_stream_data_bidi_remote (the peer's authorization
        // for streams we initiate). Our recv-side credit is the value
        // WE advertised under initial_max_stream_data_bidi_local.
        let peer_max_data = self.peer_initial_max_stream_data_bidi_remote;
        let self_max_data = self.self_initial_max_stream_data_bidi_local;
        self.map
            .insert(id.0, Stream::new_bidi(id, peer_max_data, self_max_data));
        self.next_local_bidi += 4; // step by 4 to preserve the (initiator,dir) bits
        self.opened_local_bidi += 1;
        Ok(id)
    }

    /// Opens a new unidirectional (send-only) stream.
    pub(crate) fn open_uni(&mut self) -> Result<StreamId, Error> {
        if self.opened_local_uni >= self.peer_max_uni {
            self.streams_blocked_uni_at = Some(self.peer_max_uni);
            return Err(Error::InappropriateState);
        }
        let id = StreamId(self.next_local_uni);
        let peer_max_data = self.peer_initial_max_stream_data_uni;
        self.map.insert(id.0, Stream::new_send(id, peer_max_data));
        self.next_local_uni += 4;
        self.opened_local_uni += 1;
        Ok(id)
    }

    /// Queue `data` for transmission. Returns the number of bytes
    /// accepted; the caller may need to retry after a credit
    /// replenishment.
    pub(crate) fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, Error> {
        // Verify the stream exists and we are allowed to write to it.
        let stream = self.map.get_mut(&id.0).ok_or(Error::InappropriateState)?;
        let send = stream.send.as_mut().ok_or(Error::InappropriateState)?;
        // RFC 9000 §3.1 — once FIN has been signalled the send side is in
        // "Data Sent"; no further data may be queued behind the final offset.
        // The state field only flips once the FIN chunk is carved, so the
        // `fin_offset` check is what actually closes the window.
        if !matches!(send.state, SendState::Ready | SendState::Send) || send.fin_offset.is_some() {
            return Err(Error::InappropriateState);
        }
        // Connection-level credit.
        let conn_room = self.conn_send_max.saturating_sub(self.conn_send_used);
        // Saturating u64 -> usize: `as` would wrap a > 4 GiB credit on
        // 32-bit targets.
        let conn_room_usize = usize::try_from(conn_room).unwrap_or(usize::MAX);
        let cap = core::cmp::min(conn_room_usize, data.len());
        if cap == 0 {
            // If the per-stream credit is also exhausted, queue a
            // STREAM_DATA_BLOCKED. If the conn credit is exhausted,
            // queue a DATA_BLOCKED.
            if conn_room == 0 {
                self.data_blocked_at = Some(self.conn_send_max);
            }
            if send.available_credit() == 0 {
                send.blocked_at = Some(send.peer_max_data);
                self.enqueue_ready(id.0);
            }
            return Ok(0);
        }
        let stream_take = send.enqueue(&data[..cap]);
        if stream_take == 0 {
            // Per-stream credit exhausted: queue STREAM_DATA_BLOCKED.
            send.blocked_at = Some(send.peer_max_data);
            self.enqueue_ready(id.0);
            return Ok(0);
        }
        // Charge against the connection-level credit at write time, so
        // the next write() observes the correct remaining room. This is
        // mirrored at carve time: the packet packer does NOT charge
        // again for these same bytes. RFC 9000 §4.1.2 only counts new
        // bytes; we count them at the earliest possible moment.
        self.conn_send_used += stream_take as u64;
        // Surface DATA_BLOCKED if conn-level credit was the limiter and
        // we accepted strictly less than `data.len()`.
        if cap < data.len() && conn_room_usize == cap {
            self.data_blocked_at = Some(self.conn_send_max);
        }
        // Surface STREAM_DATA_BLOCKED if the per-stream credit limited.
        if stream_take < cap {
            send.blocked_at = Some(send.peer_max_data);
        }
        self.enqueue_ready(id.0);
        Ok(stream_take)
    }

    /// FIN the send side of `id`.
    pub(crate) fn finish(&mut self, id: StreamId) -> Result<(), Error> {
        let stream = self.map.get_mut(&id.0).ok_or(Error::InappropriateState)?;
        let send = stream.send.as_mut().ok_or(Error::InappropriateState)?;
        if matches!(send.state, SendState::ResetSent | SendState::ResetRecvd) {
            return Err(Error::InappropriateState);
        }
        send.finish();
        self.enqueue_ready(id.0);
        Ok(())
    }

    /// RESET_STREAM on `id` with `app_error`.
    pub(crate) fn reset(&mut self, id: StreamId, app_error: u64) -> Result<(), Error> {
        if self.is_retired_local(id) {
            return Ok(()); // complete already, nothing left to abort
        }
        let stream = self.map.get_mut(&id.0).ok_or(Error::InappropriateState)?;
        let send = stream.send.as_mut().ok_or(Error::InappropriateState)?;
        let unsent = send.enter_reset(app_error);
        self.conn_send_used = self.conn_send_used.saturating_sub(unsent);
        self.enqueue_ready(id.0);
        Ok(())
    }

    /// STOP_SENDING on `id` with `app_error`.
    pub(crate) fn stop_sending(&mut self, id: StreamId, app_error: u64) -> Result<(), Error> {
        if id.is_bidi() && self.is_retired_local(id) {
            return Ok(()); // the peer is done sending already
        }
        let stream = self.map.get_mut(&id.0).ok_or(Error::InappropriateState)?;
        let recv = stream.recv.as_mut().ok_or(Error::InappropriateState)?;
        recv.stop_sending_sent = true;
        recv.stop_sending_pending = Some(app_error);
        self.enqueue_ready(id.0);
        self.end_recv_if_stopped(id.0);
        self.refresh_readable(id.0);
        Ok(())
    }

    /// Ends the receive half of `id` if the application has sent
    /// STOP_SENDING and the final size is known
    /// ([`RecvStream::end_if_stopped`]). The bytes it will never read count
    /// as consumed, so the connection-level window does not leak.
    ///
    /// [`RecvStream::end_if_stopped`]: crate::quic::stream::RecvStream::end_if_stopped
    fn end_recv_if_stopped(&mut self, id: u64) {
        let unread = self
            .map
            .get_mut(&id)
            .and_then(|s| s.recv.as_mut())
            .map_or(0, |r| r.end_if_stopped());
        if unread > 0 {
            self.conn_consumed = self.conn_consumed.saturating_add(unread);
            self.maybe_replenish_conn();
        }
    }

    // ====================================================================
    // Inbound side — dispatched from connection's frame handler.
    // ====================================================================

    /// Inbound STREAM frame. A rejection names the RFC 9000 §20.1 code the
    /// connection must close with.
    pub(crate) fn on_stream(
        &mut self,
        id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<(), StreamError> {
        // RFC 9000 §19.8 — a STREAM_STATE_ERROR whatever became of the
        // stream, so checked before a retired one is ignored.
        self.reject_recv_half_frame_on_local_uni(id)?;
        // RFC 9000 §4.6 — admit the stream (and enforce STREAM_LIMIT)
        // BEFORE charging any connection-level flow-control credit. A
        // peer probing unknown stream IDs above its advertised limit
        // must be rejected with STREAM_LIMIT_ERROR without first
        // mutating `conn_recv_used` / `stream_high_offset` — otherwise
        // the rejected (and now connection-fatal) frame would have left
        // those counters perturbed. This keeps the QUIC-3 audit fix
        // (conn-FC charged against the high-water mark, not contiguous
        // progress) but runs it strictly after stream admission.
        if !self.ensure_remote_stream_exists(id)? {
            // QUIC-A2: the stream reached a terminal state and was
            // retired. While its final size is still recorded in
            // `retired_final_size`, a late retransmit is discarded and a
            // frame claiming bytes PAST the final size is still
            // FINAL_SIZE_ERROR (RFC 9000 §4.5); once that bounded record
            // has forgotten the stream, any late frame is discarded. No
            // connection-level credit is charged either way: those bytes
            // were charged (and returned) while the stream was live.
            let end = offset.saturating_add(data.len() as u64);
            if let Some(&high) = self.retired_final_size.get(&id)
                && end > high
            {
                return Err(StreamError::FinalSize);
            }
            return Ok(());
        }

        // RFC 9000 §4.1 — connection-level flow control is charged
        // against the highest byte offset *ever observed* on each
        // stream, not against contiguous progress.
        //
        // `new_high = max(0, end - prev_high)` is the count of "newly
        // seen high-water bytes" for this stream. Retransmits of
        // already-seen ranges contribute 0.
        let end = offset.saturating_add(data.len() as u64);
        let prev_high = self.stream_high_offset.get(&id).copied().unwrap_or(0);
        let new_high = end.saturating_sub(prev_high);
        let projected = if new_high > 0 {
            // Cap-check FIRST so that a frame that would overflow the
            // peer's MAX_DATA is rejected before we mutate any state.
            let projected = self.conn_recv_used.saturating_add(new_high);
            if projected > self.conn_recv_max {
                // RFC 9000 §4.1 — FLOW_CONTROL_ERROR.
                return Err(StreamError::FlowControl);
            }
            Some(projected)
        } else {
            None
        };

        let stream = self.map.get_mut(&id).expect("just-ensured");
        // RFC 9000 §19.8 — STREAM on a send-only (locally-initiated
        // unidirectional) stream is a STREAM_STATE_ERROR.
        let recv = stream.recv.as_mut().ok_or(StreamError::StreamState)?;
        // We no longer use the contig-progress return value at the
        // connection level — the QUIC-3 fix above already charged
        // conn-level credit against the high-water mark. The per-stream
        // FC check inside `on_data` is still required.
        //
        // The connection-level charge is committed only once `on_data` has
        // accepted the frame: a frame it rejects (per-stream flow control, a
        // final-size violation) is a connection error, but until the caller
        // acts on that the counters must not be left perturbed by a frame
        // that was never applied.
        // RFC 9000 §4.5 / §4.1 — `on_data` reports a per-stream flow-control
        // or final-size violation as such.
        recv.on_data(offset, data, fin)?;
        if let Some(projected) = projected {
            self.conn_recv_used = projected;
            self.stream_high_offset.insert(id, end);
        }
        let stream = self.map.get_mut(&id).expect("just-ensured");
        let recv = stream.recv.as_mut().ok_or(StreamError::StreamState)?;
        // L-3: if we have already sent STOP_SENDING on this stream,
        // `on_data` silently DROPS the payload (returns Ok(0)) — but the
        // high-water bytes (`new_high`) were just charged to
        // `conn_recv_used` above. The application will never read them,
        // so — mirroring `on_reset` — count them as consumed once so the
        // connection-level window is replenished and does not leak. A
        // malicious peer could otherwise keep sending after STOP_SENDING
        // (without ever resetting) to exhaust connection-level credit.
        // `conn_fc_credited` makes a later RESET_STREAM credit only the
        // not-yet-credited remainder, avoiding any double-count.
        let credit_discarded = if recv.stop_sending_sent && new_high > 0 {
            recv.conn_fc_credited = recv.conn_fc_credited.saturating_add(new_high);
            true
        } else {
            false
        };
        // NOTE: outside the STOP_SENDING discard case there is no credit
        // replenishment here. Flow-control credit is anchored on
        // CONSUMPTION (application reads / reset & stop-sending discards),
        // not on receipt — see `read` and `maybe_replenish_conn`. If we
        // re-issued credit as fast as data arrived, a peer could grow
        // `RecvStream::delivered` without bound whenever the
        // application reads slower than the network delivers.
        if credit_discarded {
            self.conn_consumed = self.conn_consumed.saturating_add(new_high);
            self.maybe_replenish_conn();
        }
        self.end_recv_if_stopped(id);
        self.refresh_readable(id);
        self.reap_if_terminal(id);
        Ok(())
    }

    /// Connection-level credit replenishment, anchored on
    /// `conn_consumed`. Once the consumed total comes within the
    /// hysteresis threshold of the last announced limit, queue a
    /// MAX_DATA granting `conn_consumed + window`.
    fn maybe_replenish_conn(&mut self) {
        let window = self.conn_recv_window;
        if window == 0 {
            return;
        }
        let threshold = window * REPLENISH_RATIO_NUM / REPLENISH_RATIO_DEN.max(1);
        if self.conn_consumed + threshold > self.conn_recv_max_announced {
            let new_max = self.conn_consumed.saturating_add(window).min(varint::MAX);
            if new_max > self.conn_recv_max {
                self.conn_recv_max = new_max;
                self.max_data_pending = true;
            }
        }
    }

    /// Inbound RESET_STREAM. A rejection names the RFC 9000 §20.1 code the
    /// connection must close with.
    pub(crate) fn on_reset(
        &mut self,
        id: u64,
        app_error: u64,
        final_size: u64,
    ) -> Result<(), StreamError> {
        // RFC 9000 §19.4 — likewise, retired or not.
        self.reject_recv_half_frame_on_local_uni(id)?;
        if !self.ensure_remote_stream_exists(id)? {
            // Retired stream (QUIC-A2): a duplicate or late RESET_STREAM
            // for a stream that already reached a terminal state carries
            // no new information. RFC 9000 §3.4 lets the receiver ignore
            // it; the flow-control credit for those bytes was already
            // charged and returned while the stream was live.
            return Ok(());
        }
        // RFC 9000 §4.5 — the declared final size counts against
        // connection-level flow control exactly like received bytes:
        // charge the delta above the stream's prior high offset.
        let prev_high = self.stream_high_offset.get(&id).copied().unwrap_or(0);
        if final_size < prev_high {
            // FINAL_SIZE_ERROR — final size below an offset already
            // observed on the stream (RFC 9000 §4.5).
            return Err(StreamError::FinalSize);
        }
        let new_high = final_size - prev_high;
        let projected = self.conn_recv_used.saturating_add(new_high);
        if projected > self.conn_recv_max {
            // FLOW_CONTROL_ERROR (RFC 9000 §4.1).
            return Err(StreamError::FlowControl);
        }
        let stream = self.map.get_mut(&id).expect("just-ensured");
        // RFC 9000 §19.4 — RESET_STREAM on a send-only stream is a
        // STREAM_STATE_ERROR.
        let recv = stream.recv.as_mut().ok_or(StreamError::StreamState)?;
        // A half that is already reset, or that holds (or has delivered)
        // the whole stream, ignores the frame and discards nothing.
        let aborts = matches!(recv.state, RecvState::Recv | RecvState::SizeKnown);
        recv.on_reset(app_error, final_size)?;
        // The application will never read the discarded remainder of
        // the stream; count it as consumed exactly once, so the
        // connection-level window does not leak. Credit only the bytes
        // not yet credited for this stream (`conn_fc_credited` already
        // covers bytes the app read AND bytes discarded post-STOP_SENDING
        // — L-3), so a reset that follows a STOP_SENDING does not
        // double-count the already-credited discards.
        let discarded = if aborts {
            final_size.saturating_sub(recv.conn_fc_credited)
        } else {
            0
        };
        // Record the credit on the stream before releasing the borrow so
        // any later reset re-credits nothing.
        recv.conn_fc_credited = recv.conn_fc_credited.saturating_add(discarded);
        // All validations passed — commit the flow-control charge.
        self.conn_recv_used = projected;
        if new_high > 0 {
            self.stream_high_offset.insert(id, final_size);
        }
        if aborts {
            self.conn_consumed = self.conn_consumed.saturating_add(discarded);
            self.maybe_replenish_conn();
        }
        self.end_recv_if_stopped(id);
        self.refresh_readable(id);
        self.reap_if_terminal(id);
        Ok(())
    }

    /// Inbound STOP_SENDING. RFC 9000 §3.5: triggers us to RESET_STREAM
    /// our own send side with the same application error code.
    pub(crate) fn on_stop_sending(&mut self, id: u64, app_error: u64) -> Result<(), StreamError> {
        // RFC 9000 §19.5: STOP_SENDING targets our send half. A peer-initiated
        // unidirectional stream has no local send half, so such a frame is a
        // STREAM_STATE_ERROR. Reject it BEFORE lazily instantiating any state,
        // otherwise processing a protocol violation would create a recv-only
        // stream, advance `peer_uni_used`, and possibly queue MAX_STREAMS.
        self.reject_send_half_frame_on_peer_uni(id)?;
        // A peer may legally send STOP_SENDING on a stream it opened before we
        // have processed its first STREAM frame (so the stream is not yet in
        // `map`). Mirror `on_reset` and lazily instantiate peer-initiated
        // streams; `ensure_remote_stream_exists` still rejects never-opened
        // locally-initiated ids as STREAM_STATE_ERROR (RFC 9000 §19.5).
        if !self.ensure_remote_stream_exists(id)? {
            // Retired stream (QUIC-A2): our send half is already finished,
            // so there is nothing left to reset. Ignore.
            return Ok(());
        }
        let stream = self.map.get_mut(&id).expect("just-ensured");
        // RFC 9000 §19.5: receiving STOP_SENDING for a receive-only stream
        // is a STREAM_STATE_ERROR.
        let send = stream.send.as_mut().ok_or(StreamError::StreamState)?;
        let unsent = send.enter_reset(app_error);
        self.conn_send_used = self.conn_send_used.saturating_sub(unsent);
        self.enqueue_ready(id);
        Ok(())
    }

    /// Inbound MAX_DATA. Raises `conn_send_max` if higher.
    pub(crate) fn on_max_data(&mut self, limit: u64) {
        if limit > self.conn_send_max {
            self.conn_send_max = limit;
            // Clear any pending DATA_BLOCKED if we're no longer blocked
            // at the old limit.
            if let Some(prev) = self.data_blocked_at
                && limit > prev
            {
                self.data_blocked_at = None;
            }
        }
    }

    /// Inbound MAX_STREAM_DATA.
    pub(crate) fn on_max_stream_data(&mut self, id: u64, limit: u64) -> Result<(), StreamError> {
        // RFC 9000 §19.10: MAX_STREAM_DATA grants credit to our send half. A
        // peer-initiated unidirectional stream has no local send half, so such
        // a frame is a STREAM_STATE_ERROR. Reject it BEFORE lazily creating any
        // state, otherwise processing a protocol violation would create a
        // recv-only stream, advance `peer_uni_used`, and possibly queue
        // MAX_STREAMS.
        self.reject_send_half_frame_on_peer_uni(id)?;
        // As with STOP_SENDING, a conformant peer may grant MAX_STREAM_DATA on
        // a stream it opened before its first STREAM frame reaches us. Mirror
        // `on_reset`: lazily instantiate peer-initiated streams, while
        // `ensure_remote_stream_exists` keeps never-opened locally-initiated ids
        // a STREAM_STATE_ERROR (RFC 9000 §19.10).
        if !self.ensure_remote_stream_exists(id)? {
            // Retired stream (QUIC-A2): extra send credit for a finished
            // send half is a no-op.
            return Ok(());
        }
        let stream = self.map.get_mut(&id).expect("just-ensured");
        // RFC 9000 §19.10: receiving MAX_STREAM_DATA on a recv-only
        // stream is a STREAM_STATE_ERROR.
        let send = stream.send.as_mut().ok_or(StreamError::StreamState)?;
        if limit > send.peer_max_data {
            send.peer_max_data = limit;
            if let Some(prev) = send.blocked_at
                && limit > prev
            {
                send.blocked_at = None;
            }
        }
        Ok(())
    }

    /// Inbound DATA_BLOCKED. If the peer reports being blocked below
    /// the limit we have already granted, the MAX_DATA announcing that
    /// grant was evidently lost — re-queue it. (Credit replenishment
    /// itself is driven by consumption in [`Self::read`]; this is the
    /// loss-recovery path.)
    pub(crate) fn on_data_blocked(&mut self, limit: u64) {
        if self.conn_recv_max > limit {
            self.max_data_pending = true;
        }
    }

    /// Inbound STREAM_DATA_BLOCKED — same recovery as
    /// [`Self::on_data_blocked`], at the stream level.
    pub(crate) fn on_stream_data_blocked(
        &mut self,
        id: u64,
        limit: u64,
    ) -> Result<(), StreamError> {
        if let Some(stream) = self.map.get_mut(&id)
            && let Some(recv) = stream.recv.as_mut()
            && recv.max_data > limit
            && matches!(recv.state, RecvState::Recv)
        {
            recv.max_data_pending = true;
            self.enqueue_ready(id);
        }
        Ok(())
    }

    /// Inbound MAX_STREAMS.
    pub(crate) fn on_max_streams(&mut self, dir: StreamDir, limit: u64) {
        match dir {
            StreamDir::Bidi => {
                if limit > self.peer_max_bidi {
                    self.peer_max_bidi = limit;
                    if let Some(prev) = self.streams_blocked_bidi_at
                        && limit > prev
                    {
                        self.streams_blocked_bidi_at = None;
                    }
                }
            }
            StreamDir::Uni => {
                if limit > self.peer_max_uni {
                    self.peer_max_uni = limit;
                    if let Some(prev) = self.streams_blocked_uni_at
                        && limit > prev
                    {
                        self.streams_blocked_uni_at = None;
                    }
                }
            }
        }
    }

    /// Inbound STREAMS_BLOCKED — informational; we may choose to bump
    /// our MAX_STREAMS.
    pub(crate) fn on_streams_blocked(&mut self, _dir: StreamDir, _limit: u64) {
        // No-op for now.
    }

    /// Application read on `id`. Returns `(bytes_copied, fin_seen)`.
    ///
    /// This is the credit-replenishment point: both the per-stream and
    /// the connection-level windows are re-anchored on the CONSUMED
    /// offsets (`recv.read_off` / `conn_consumed`) here. Data merely
    /// received does not generate credit.
    ///
    /// A bidi stream of ours can be read after it was retired, which happens
    /// behind the application's back as acknowledgements arrive: there is
    /// nothing more to get, and `fin_seen` stays true where the FIN was read
    /// (for the [`RETIRED_LOCAL_FINS`] streams retired last).
    pub(crate) fn read(&mut self, id: StreamId, into: &mut [u8]) -> Result<(usize, bool), Error> {
        if id.is_bidi() && self.is_retired_local(id) {
            return Ok((0, self.retired_local_fins.contains(&id.0)));
        }
        let stream = self.map.get_mut(&id.0).ok_or(Error::InappropriateState)?;
        let recv = stream.recv.as_mut().ok_or(Error::InappropriateState)?;
        // A read on a reset stream is the application observing the reset
        // (RFC 9000 §3.2 `Reset Recvd` → `Reset Read`). Recording it lets
        // the stream be retired — otherwise a peer could pin one stream
        // slot per RESET_STREAM forever.
        recv.ack_reset();
        let (copied, fin) = recv.read(into);
        // Track the per-stream cumulative connection-FC credit (L-3) so
        // the reset path credits only the not-yet-credited remainder.
        recv.conn_fc_credited = recv.conn_fc_credited.saturating_add(copied as u64);
        // Stream-level replenishment, anchored on the consumed offset.
        // Once the final size is known (FIN or reset) the peer has all the
        // credit it can use, and a MAX_STREAM_DATA still queued would only
        // delay the stream's retirement.
        let r_window = recv.window;
        if r_window > 0 && matches!(recv.state, RecvState::Recv) {
            let r_threshold = r_window * REPLENISH_RATIO_NUM / REPLENISH_RATIO_DEN.max(1);
            if recv.read_off + r_threshold > recv.max_data_announced {
                let new_max = recv.read_off.saturating_add(r_window).min(varint::MAX);
                if new_max > recv.max_data {
                    recv.max_data = new_max;
                    recv.max_data_pending = true;
                    self.enqueue_ready(id.0);
                }
            }
        }
        // Connection-level consumption + replenishment.
        self.conn_consumed = self.conn_consumed.saturating_add(copied as u64);
        self.maybe_replenish_conn();
        self.refresh_readable(id.0);
        self.reap_if_terminal(id.0);
        Ok((copied, fin))
    }

    // ====================================================================
    // Packet packer hook.
    // ====================================================================

    /// Returns the next ready frame for inclusion in a packet, sized to
    /// fit within `budget` bytes (the packet's remaining payload room).
    /// Returns `None` if nothing fits or nothing is queued.
    ///
    /// Frame priority order:
    ///   1. Connection-level credit / stream-credit replenishment
    ///      (MAX_DATA, MAX_STREAM_DATA) — these unblock the peer.
    ///   2. RESET_STREAM / STOP_SENDING — terminate state machines fast.
    ///   3. MAX_STREAMS — let the peer open more streams.
    ///   4. STREAM data (round-robin across the ready queue).
    ///   5. *_BLOCKED frames — informational.
    #[cfg(test)]
    pub(crate) fn pop_frame(&mut self, budget: usize) -> Option<PoppedFrame> {
        let mut out = Vec::new();
        self.pop_frame_into(budget, &mut out)
    }

    /// [`Self::pop_frame`] writing the frame's encoding into `out` as it is
    /// popped — STREAM data goes straight from the send buffer into the
    /// packet — and returning what was written, for the packet's
    /// ack/loss bookkeeping. Nothing is appended when `None` is returned.
    pub(crate) fn pop_frame_into(
        &mut self,
        budget: usize,
        out: &mut Vec<u8>,
    ) -> Option<PoppedFrame> {
        // 1. MAX_DATA.
        if self.max_data_pending {
            let frame = PoppedFrame::MaxData(self.conn_recv_max);
            if frame.encoded_len() <= budget {
                self.max_data_pending = false;
                self.conn_recv_max_announced = self.conn_recv_max;
                frame.encode(out);
                return Some(frame);
            }
        }

        // 2. MAX_STREAMS (bidi / uni).
        if self.max_streams_bidi_pending {
            let frame = PoppedFrame::MaxStreams {
                dir: StreamDir::Bidi,
                limit: self.self_max_bidi,
            };
            if frame.encoded_len() <= budget {
                self.max_streams_bidi_pending = false;
                self.self_max_bidi_announced = self.self_max_bidi;
                frame.encode(out);
                return Some(frame);
            }
        }
        if self.max_streams_uni_pending {
            let frame = PoppedFrame::MaxStreams {
                dir: StreamDir::Uni,
                limit: self.self_max_uni,
            };
            if frame.encoded_len() <= budget {
                self.max_streams_uni_pending = false;
                self.self_max_uni_announced = self.self_max_uni;
                frame.encode(out);
                return Some(frame);
            }
        }

        // 3. DATA_BLOCKED.
        if let Some(lim) = self.data_blocked_at {
            let frame = PoppedFrame::DataBlocked(lim);
            if frame.encoded_len() <= budget {
                self.data_blocked_at = None;
                frame.encode(out);
                return Some(frame);
            }
        }

        // 4. STREAMS_BLOCKED.
        if let Some(lim) = self.streams_blocked_bidi_at {
            let frame = PoppedFrame::StreamsBlocked {
                dir: StreamDir::Bidi,
                limit: lim,
            };
            if frame.encoded_len() <= budget {
                self.streams_blocked_bidi_at = None;
                frame.encode(out);
                return Some(frame);
            }
        }
        if let Some(lim) = self.streams_blocked_uni_at {
            let frame = PoppedFrame::StreamsBlocked {
                dir: StreamDir::Uni,
                limit: lim,
            };
            if frame.encoded_len() <= budget {
                self.streams_blocked_uni_at = None;
                frame.encode(out);
                return Some(frame);
            }
        }

        // 5. Per-stream urgent frames (RESET_STREAM, STOP_SENDING,
        //    MAX_STREAM_DATA, STREAM_DATA_BLOCKED) and STREAM data. We walk
        //    the `ready_to_send` queue round-robin; each iteration emits at
        //    most one frame and re-enqueues the stream if more work
        //    remains. The stream is worked on in place; the ready queue is
        //    only touched once the borrow is over.
        let scan_count = self.ready_to_send.len();
        for _ in 0..scan_count {
            let id = match self.ready_to_send.pop_front() {
                Some(id) => id,
                None => break,
            };
            self.ready_set.remove(&id);
            let Some(stream) = self.map.get_mut(&id) else {
                continue;
            };
            match pop_stream_frame(stream, id, budget, out) {
                StreamPop::Frame { frame, more } => {
                    if more {
                        self.enqueue_ready(id);
                    } else if !matches!(frame, PoppedFrame::Stream { .. }) {
                        // A queued control frame holds off retirement. If
                        // both halves finished while this one waited, no
                        // other event may come along to retire the stream.
                        self.reap_if_terminal(id);
                    }
                    return Some(frame);
                }
                StreamPop::NoRoom => self.enqueue_ready(id),
                StreamPop::Idle => {}
            }
        }
        None
    }
    /// A packet carrying stream chunk `[offset, offset+len)` (with
    /// `fin` per its FIN bit) on stream `id` was acknowledged. Prunes
    /// the sender-side retransmission state for that range.
    pub(crate) fn on_chunk_acked(&mut self, id: u64, offset: u64, len: u64, fin: bool) {
        if let Some(stream) = self.map.get_mut(&id)
            && let Some(send) = stream.send.as_mut()
        {
            send.on_range_acked(offset, len, fin);
        }
        self.reap_if_terminal(id);
    }

    /// A packet carrying stream chunk `[offset, offset+len)` on stream
    /// `id` was declared lost (RFC 9002 §6.1): queue the overlapping
    /// unacked chunks for retransmission.
    pub(crate) fn on_chunk_lost(&mut self, id: u64, offset: u64, len: u64, fin: bool) {
        let moved = if let Some(stream) = self.map.get_mut(&id)
            && let Some(send) = stream.send.as_mut()
        {
            send.on_range_lost(offset, len, fin)
        } else {
            false
        };
        if moved {
            self.enqueue_ready(id);
        }
    }

    /// A batch of packets was declared lost (RFC 9002 §6.1): everything
    /// [`Self::on_chunk_lost`] and [`Self::on_control_lost`] would do for
    /// each packet's hints in turn, with the same result — the same chunks
    /// queued for retransmission in the same order, the same control frames
    /// re-armed, streams marked ready in the same order.
    ///
    /// What differs is the cost. The peer decides how many packets are in
    /// flight and how many of them one acknowledgement declares lost, and
    /// handling the lost chunks of a stream one call at a time can cost a
    /// pass over all its in-flight chunks per call. Here each stream gets
    /// its lost ranges in one [`SendStream::on_ranges_lost`] batch.
    ///
    /// The regrouping is sound because the two kinds of hint do not read
    /// each other's state: a lost chunk only moves data between a send
    /// half's in-flight set and its retransmit queue, which no control hint
    /// consults. The only thing they share is the ready queue, and that is
    /// replayed in the original hint order below.
    ///
    /// [`SendStream::on_ranges_lost`]: crate::quic::stream::SendStream::on_ranges_lost
    pub(crate) fn on_packets_lost(&mut self, lost: &[SentPacket]) {
        let total: usize = lost
            .iter()
            .map(|p| (&p.stream_hints).into_iter().count())
            .sum();
        if total <= 1 {
            for pkt in lost {
                for h in &pkt.stream_hints {
                    self.on_chunk_lost(h.id, h.offset, h.length, h.fin);
                }
                for &h in &pkt.control_hints {
                    self.on_control_lost(h);
                }
            }
            return;
        }
        // Every stream hint, tagged with its position in the batch and
        // grouped by stream (the sort is stable, so each stream keeps its
        // hints in batch order).
        let mut by_stream: Vec<(u64, usize, (u64, u64, bool))> = Vec::with_capacity(total);
        for h in lost.iter().flat_map(|p| &p.stream_hints) {
            by_stream.push((h.id, by_stream.len(), (h.offset, h.length, h.fin)));
        }
        by_stream.sort_by_key(|&(id, _, _)| id);
        // `readies[seq]`: hint `seq` is the first of its stream to queue a
        // retransmission, i.e. the one whose `on_chunk_lost` would have
        // marked the stream ready.
        let mut readies = alloc::vec![false; total];
        let mut ranges: Vec<(u64, u64, bool)> = Vec::new();
        let mut start = 0usize;
        while start < by_stream.len() {
            let id = by_stream[start].0;
            let len = by_stream[start..]
                .iter()
                .take_while(|&&(i, _, _)| i == id)
                .count();
            let group = &by_stream[start..start + len];
            if let Some(stream) = self.map.get_mut(&id)
                && let Some(send) = stream.send.as_mut()
            {
                ranges.clear();
                ranges.extend(group.iter().map(|&(_, _, r)| r));
                if let Some(first) = send.on_ranges_lost(&ranges) {
                    readies[group[first].1] = true;
                }
            }
            start += len;
        }
        let mut seq = 0usize;
        for pkt in lost {
            for h in &pkt.stream_hints {
                if readies[seq] {
                    self.enqueue_ready(h.id);
                }
                seq += 1;
            }
            for &h in &pkt.control_hints {
                self.on_control_lost(h);
            }
        }
    }

    /// RFC 9000 §13.3 — a packet carrying the control frame `hint` was
    /// declared lost: queue the frame again if it is still needed, with
    /// its current value.
    ///
    /// * MAX_DATA / MAX_STREAM_DATA / MAX_STREAMS: re-sent when the lost
    ///   frame is still the most recent announcement for its scope (a newer
    ///   one, sent or pending, supersedes it). Stream credit is only
    ///   re-sent while the receive half is in `Recv`: once the final size
    ///   is known the peer has all the credit it can use (§13.3, §4.5).
    /// * DATA_BLOCKED / STREAM_DATA_BLOCKED / STREAMS_BLOCKED: re-sent only
    ///   while this endpoint is still blocked at that limit.
    /// * RESET_STREAM: re-sent until acknowledged ([`Self::on_control_acked`]).
    /// * STOP_SENDING: re-sent until the peer's data or reset ends the
    ///   receive half.
    ///
    /// The lost MAX_STREAM_DATA is what deadlocks a transfer otherwise: the
    /// peer fills the announced window, sends STREAM_DATA_BLOCKED once, and
    /// waits; our replenishment is anchored on what the application read
    /// and fires only once — in the packet that was lost. Nothing on either
    /// side would send again.
    pub(crate) fn on_control_lost(&mut self, hint: ControlHint) {
        match hint {
            ControlHint::ResetStream { id } => {
                if let Some(stream) = self.map.get_mut(&id)
                    && let Some(send) = stream.send.as_mut()
                    && send.on_reset_lost()
                {
                    self.enqueue_ready(id);
                }
            }
            ControlHint::StopSending { id, code } => {
                if let Some(stream) = self.map.get_mut(&id)
                    && let Some(recv) = stream.recv.as_mut()
                    && recv.stop_sending_sent
                    && matches!(recv.state, RecvState::Recv | RecvState::SizeKnown)
                {
                    recv.stop_sending_pending = Some(code);
                    self.enqueue_ready(id);
                }
            }
            ControlHint::MaxData(limit) => {
                if self.conn_recv_max_announced == limit {
                    self.max_data_pending = true;
                }
            }
            ControlHint::MaxStreamData { id, limit } => {
                if let Some(stream) = self.map.get_mut(&id)
                    && let Some(recv) = stream.recv.as_mut()
                    && recv.max_data_announced == limit
                    && matches!(recv.state, RecvState::Recv)
                {
                    recv.max_data_pending = true;
                    self.enqueue_ready(id);
                }
            }
            ControlHint::DataBlocked(limit) => {
                if self.conn_send_max == limit && self.conn_send_used >= limit {
                    self.data_blocked_at = Some(limit);
                }
            }
            ControlHint::StreamDataBlocked { id, limit } => {
                if let Some(stream) = self.map.get_mut(&id)
                    && let Some(send) = stream.send.as_mut()
                    && send.peer_max_data == limit
                    && send.available_credit() == 0
                    && matches!(send.state, SendState::Ready | SendState::Send)
                {
                    send.blocked_at = Some(limit);
                    self.enqueue_ready(id);
                }
            }
            ControlHint::MaxStreams { dir, limit } => match dir {
                StreamDir::Bidi => {
                    if self.self_max_bidi_announced == limit {
                        self.max_streams_bidi_pending = true;
                    }
                }
                StreamDir::Uni => {
                    if self.self_max_uni_announced == limit {
                        self.max_streams_uni_pending = true;
                    }
                }
            },
            ControlHint::StreamsBlocked { dir, limit } => match dir {
                StreamDir::Bidi => {
                    if self.peer_max_bidi == limit {
                        self.streams_blocked_bidi_at = Some(limit);
                    }
                }
                StreamDir::Uni => {
                    if self.peer_max_uni == limit {
                        self.streams_blocked_uni_at = Some(limit);
                    }
                }
            },
        }
    }

    /// A packet carrying the control frame `hint` was acknowledged. Only
    /// RESET_STREAM has state that waits for this: the send half enters
    /// `Reset Recvd` (RFC 9000 §3.1) and the stream can be retired.
    pub(crate) fn on_control_acked(&mut self, hint: ControlHint) {
        if let ControlHint::ResetStream { id } = hint {
            if let Some(stream) = self.map.get_mut(&id)
                && let Some(send) = stream.send.as_mut()
            {
                send.on_reset_acked();
            }
            self.reap_if_terminal(id);
        }
    }

    /// True if any frames are ready to send (from `pop_frame`'s POV).
    pub(crate) fn has_pending(&self) -> bool {
        if self.max_data_pending
            || self.max_streams_bidi_pending
            || self.max_streams_uni_pending
            || self.data_blocked_at.is_some()
            || self.streams_blocked_bidi_at.is_some()
            || self.streams_blocked_uni_at.is_some()
        {
            return true;
        }
        !self.ready_to_send.is_empty()
    }

    /// Guard for frames that target a local send half (STOP_SENDING,
    /// MAX_STREAM_DATA). A peer-initiated unidirectional stream has no local
    /// send half, so such a frame is a STREAM_STATE_ERROR (RFC 9000
    /// §19.5/§19.10). Returns the error WITHOUT touching any stream state, so a
    /// protocol violation can never lazily create a recv-only stream, advance
    /// `peer_uni_used`, or queue MAX_STREAMS as a side effect. Locally-opened
    /// and bidirectional ids fall through to the normal handler path.
    fn reject_send_half_frame_on_peer_uni(&self, id: u64) -> Result<(), StreamError> {
        let sid = StreamId(id);
        if !sid.is_uni() {
            return Ok(());
        }
        let peer_initiated = match self.role {
            Role::Client => sid.is_server_initiated(),
            Role::Server => sid.is_client_initiated(),
        };
        if peer_initiated {
            // No local send half exists, nor will one ever — reject.
            return Err(StreamError::StreamState);
        }
        Ok(())
    }

    /// The mirror image for frames that carry (or end) the peer's data —
    /// STREAM and RESET_STREAM. A unidirectional stream of ours has no
    /// receive half, so the peer may send neither on it: STREAM_STATE_ERROR
    /// (RFC 9000 §19.4/§19.8), whether it is open, retired or was never
    /// opened.
    fn reject_recv_half_frame_on_local_uni(&self, id: u64) -> Result<(), StreamError> {
        let sid = StreamId(id);
        if sid.is_uni() && !self.is_peer_initiated(sid) {
            return Err(StreamError::StreamState);
        }
        Ok(())
    }

    /// True if `id` names a stream the PEER opens (as opposed to one we
    /// open ourselves), per the initiator bit of RFC 9000 §2.1.
    fn is_peer_initiated(&self, sid: StreamId) -> bool {
        match self.role {
            Role::Client => sid.is_server_initiated(),
            Role::Server => sid.is_client_initiated(),
        }
    }

    /// True if `id` names a stream we opened and have since retired
    /// ([`Self::reap_if_terminal`]).
    fn is_retired_local(&self, id: StreamId) -> bool {
        let next_local = if id.is_bidi() {
            self.next_local_bidi
        } else {
            self.next_local_uni
        };
        !self.is_peer_initiated(id) && id.0 < next_local && !self.map.contains_key(&id.0)
    }

    /// Effective ceiling on live entries in [`Self::map`] (QUIC-A2). The
    /// larger of [`MIN_LIVE_STREAMS`] and the total stream count we
    /// ourselves advertised, so a conformant peer is never refused a
    /// stream it was authorized to open.
    fn live_stream_cap(&self) -> usize {
        let advertised = self
            .self_max_bidi_window
            .saturating_add(self.self_max_uni_window);
        let advertised = usize::try_from(advertised).unwrap_or(usize::MAX);
        advertised.max(MIN_LIVE_STREAMS)
    }

    /// Grants fresh peer stream credit, anchored on RETIRED streams.
    ///
    /// QUIC-A1: the previous version grew the limit by one window every
    /// time the peer OPENED a stream, and read the window back out of the
    /// (already grown) announced limit, so the value compounded without
    /// bound — a peer could drive `self_max_*` to `u64::MAX` in a handful
    /// of round trips and then panic the varint encoder with it. Credit is
    /// now anchored exactly like the connection-level MAX_DATA credit in
    /// [`Self::maybe_replenish_conn`]: on CONSUMPTION (here, stream
    /// closure), against a FIXED window, and clamped to the largest legal
    /// MAX_STREAMS value. That bounds the concurrently-live peer streams
    /// at one window and bounds the announced limit at 2^60.
    fn maybe_replenish_streams(&mut self, bidi: bool) {
        let (window, closed, announced) = if bidi {
            (
                self.self_max_bidi_window,
                self.peer_bidi_closed,
                self.self_max_bidi_announced,
            )
        } else {
            (
                self.self_max_uni_window,
                self.peer_uni_closed,
                self.self_max_uni_announced,
            )
        };
        if window == 0 {
            return;
        }
        let threshold = window * REPLENISH_RATIO_NUM / REPLENISH_RATIO_DEN.max(1);
        if closed.saturating_add(threshold) <= announced {
            return;
        }
        let new_max = closed
            .saturating_add(window)
            .min(crate::quic::frame::MAX_STREAMS_LIMIT);
        if bidi {
            if new_max > self.self_max_bidi {
                self.self_max_bidi = new_max;
                self.max_streams_bidi_pending = true;
            }
        } else if new_max > self.self_max_uni {
            self.self_max_uni = new_max;
            self.max_streams_uni_pending = true;
        }
    }

    /// Retires `id` if both halves have reached a terminal state (QUIC-A2).
    ///
    /// Streams used to live in [`Self::map`] forever, so a peer could turn
    /// ~3 wire bytes into a permanent per-stream allocation, and every
    /// stream we opened ourselves pinned up to a stream window of buffer
    /// capacity. A retired stream is dropped from `map`, `readable`, the
    /// ready queue and [`Self::stream_high_offset`]; its final size moves
    /// to the bounded [`Self::retired_final_size`]. Retirement itself needs
    /// no per-stream record: a peer ordinal below `peer_*_used` that is
    /// neither live nor in [`Self::implicit_open_bidi`] /
    /// [`Self::implicit_open_uni`] is retired, and so is an id of ours
    /// below `next_local_*` that is not live. A late frame therefore cannot
    /// resurrect a finished stream and replay its bytes, nor be taken for
    /// one on a stream we never opened (a connection error) — and nothing
    /// here grows with the number of streams either side ever opened.
    fn reap_if_terminal(&mut self, id: u64) {
        let sid = StreamId(id);
        let peer_initiated = self.is_peer_initiated(sid);
        let Some(stream) = self.map.get(&id) else {
            return;
        };
        if stream_needs_to_send(stream) {
            return;
        }
        let recv_done = stream.recv.as_ref().is_none_or(|r| r.is_finished());
        let send_done = stream.send.as_ref().is_none_or(|s| s.is_finished());
        if !recv_done || !send_done {
            return;
        }
        // Final size of the recv half, so a post-retirement retransmit can
        // still be checked against it (RFC 9000 §4.5). A send-only stream
        // has none and needs no record.
        if let Some(recv) = stream.recv.as_ref() {
            let high = recv.fin_offset.unwrap_or(recv.next_offset);
            let high = high.max(self.stream_high_offset.remove(&id).unwrap_or(0));
            self.retired_final_size.insert(id, high);
            while self.retired_final_size.len() > RETIRED_FINAL_SIZES {
                self.retired_final_size.pop_first();
            }
            if !peer_initiated && matches!(recv.state, RecvState::DataRead) {
                if self.retired_local_fins.len() >= RETIRED_LOCAL_FINS {
                    self.retired_local_fins.pop_front();
                }
                self.retired_local_fins.push_back(id);
            }
        }
        self.map.remove(&id);
        self.readable.remove(&id);
        if self.ready_set.remove(&id) {
            self.ready_to_send.retain(|&q| q != id);
        }
        // The MAX_STREAMS credit we grant covers the peer's streams only.
        if !peer_initiated {
            return;
        }
        if sid.is_bidi() {
            self.peer_bidi_closed = self.peer_bidi_closed.saturating_add(1);
        } else {
            self.peer_uni_closed = self.peer_uni_closed.saturating_add(1);
        }
        self.maybe_replenish_streams(sid.is_bidi());
    }

    /// Materializes the peer-initiated stream `id` if we have not seen it
    /// before (RFC 9000 §3.2 — the first STREAM frame implicitly opens
    /// the stream).
    ///
    /// Returns `Ok(true)` when `id` is live in [`Self::map`] afterwards and
    /// `Ok(false)` when it names an ALREADY-RETIRED stream, in which case
    /// the caller must ignore the frame rather than act on it.
    fn ensure_remote_stream_exists(&mut self, id: u64) -> Result<bool, StreamError> {
        if self.map.contains_key(&id) {
            return Ok(true);
        }
        let sid = StreamId(id);
        // Streams we initiate can never first appear from the peer.
        // Initiator bit of `id`: 0 = client, 1 = server.
        if !self.is_peer_initiated(sid) {
            if self.is_retired_local(sid) {
                return Ok(false);
            }
            // Peer is referencing a stream we should have opened — but
            // didn't. Per RFC 9000 §19.8 this is STREAM_STATE_ERROR.
            return Err(StreamError::StreamState);
        }
        // Stream number (ordinal) within its type: id / 4.
        let ordinal = id / 4;
        let (used, implicit) = if sid.is_bidi() {
            (self.peer_bidi_used, &self.implicit_open_bidi)
        } else {
            (self.peer_uni_used, &self.implicit_open_uni)
        };
        // Below the high-water mark of streams the peer has opened, an
        // ordinal that is not live and was not implicitly opened has been
        // retired by `reap_if_terminal` — not new. Its frame is ignored.
        let implicitly_opened = ordinal < used;
        if implicitly_opened && !implicit.contains(&ordinal) {
            return Ok(false);
        }
        // QUIC-A2 — hard ceiling on live stream state, independent of the
        // per-direction stream limits below.
        if self.map.len() >= self.live_stream_cap() {
            return Err(StreamError::StreamLimit);
        }
        // Stream-limit check (RFC 9000 §4.6): the count of streams the peer
        // has opened, which this id may raise to `ordinal + 1`. An
        // implicitly-opened ordinal is already counted.
        if sid.is_bidi() {
            let used = self.peer_bidi_used.max(ordinal + 1);
            if used > self.self_max_bidi {
                return Err(StreamError::StreamLimit);
            }
            // RFC 9000 §3.2 — the ordinals skipped over are now open too.
            // Bounded: `used - peer_bidi_closed` never exceeds the window
            // we advertised, and every such ordinal is either live in
            // `map` or listed here. The window itself is capped at
            // construction (`MAX_LOCAL_INITIAL_MAX_STREAMS` in
            // `connection.rs`), so the burst of inserts a single frame on
            // a high ordinal can cause is bounded too — and each ordinal
            // is inserted at most once over the connection's lifetime
            // (`peer_bidi_used` only grows), so the cost amortises to O(1)
            // per peer frame.
            self.implicit_open_bidi
                .extend(self.peer_bidi_used.min(ordinal)..ordinal);
            self.implicit_open_bidi.remove(&ordinal);
            self.peer_bidi_used = used;
            let peer_max_data = self.peer_initial_max_stream_data_bidi_local;
            let self_max_data = self.self_initial_max_stream_data_bidi_remote;
            self.map
                .insert(id, Stream::new_bidi(sid, peer_max_data, self_max_data));
        } else {
            let used = self.peer_uni_used.max(ordinal + 1);
            if used > self.self_max_uni {
                return Err(StreamError::StreamLimit);
            }
            self.implicit_open_uni
                .extend(self.peer_uni_used.min(ordinal)..ordinal);
            self.implicit_open_uni.remove(&ordinal);
            self.peer_uni_used = used;
            let self_max_data = self.self_initial_max_stream_data_uni;
            self.map.insert(id, Stream::new_recv(sid, self_max_data));
        }
        Ok(true)
    }
}

/// True if the stream still has any frame to emit (RESET_STREAM,
/// STOP_SENDING, MAX_STREAM_DATA, STREAM_DATA_BLOCKED, or STREAM data).
fn stream_needs_to_send(stream: &Stream) -> bool {
    if let Some(send) = stream.send.as_ref() {
        if send.reset_pending {
            return true;
        }
        if send.has_outbound() {
            return true;
        }
        if send.blocked_at.is_some() {
            return true;
        }
    }
    if let Some(recv) = stream.recv.as_ref() {
        if recv.max_data_pending {
            return true;
        }
        if recv.stop_sending_pending.is_some() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params_with(stream_data: u64, conn_data: u64, max_streams: u64) -> TransportParameters {
        TransportParameters {
            initial_max_data: Some(conn_data),
            initial_max_stream_data_bidi_local: Some(stream_data),
            initial_max_stream_data_bidi_remote: Some(stream_data),
            initial_max_stream_data_uni: Some(stream_data),
            initial_max_streams_bidi: Some(max_streams),
            initial_max_streams_uni: Some(max_streams),
            ..TransportParameters::default()
        }
    }

    /// QUIC-A1 regression: the peer must not be able to drive our
    /// announced MAX_STREAMS limit past the RFC 9000 §19.11 ceiling of
    /// 2^60. The old code grew `self_max_*` by a full window on every
    /// stream the peer OPENED, read that window back out of the already
    /// grown announced limit, and never clamped — so the value compounded
    /// to `u64::MAX` within a handful of round trips, at which point
    /// `varint::encode` (a release-mode `assert!` back then) aborted the
    /// process while packing the MAX_STREAMS frame.
    #[test]
    fn max_streams_growth_stays_within_the_rfc_ceiling() {
        let our = params_with(1 << 16, 1 << 24, 4);
        let peer = params_with(1 << 16, 1 << 24, 4);
        let mut s = Streams::new(Role::Server, &our, &peer);
        let mut buf = [0u8; 8];
        let mut closed = 0u64;
        for i in 0..500u64 {
            // Client-initiated unidirectional ids: 2, 6, 10, ...
            let id = i * 4 + 2;
            if s.on_stream(id, 0, true, b"x").is_err() {
                break;
            }
            let _ = s.read(StreamId(id), &mut buf);
            closed += 1;
            // The credit we would announce must always be encodable.
            assert!(
                s.self_max_uni <= crate::quic::frame::MAX_STREAMS_LIMIT,
                "self_max_uni={} exceeds 2^60 after {closed} streams",
                s.self_max_uni
            );
            let frame = PoppedFrame::MaxStreams {
                dir: StreamDir::Uni,
                limit: s.self_max_uni,
            };
            // 1 type byte + at most an 8-byte varint.
            assert!(frame.encoded_len() <= 9);
            // Drain the queued MAX_STREAMS so `_announced` tracks reality.
            while s.pop_frame(64).is_some() {}
        }
        assert!(
            closed >= 400,
            "stream-credit replenishment stalled after {closed} streams"
        );
        // Growth is one stream per RETIRED stream, never a compounding
        // multiple of the window.
        assert!(
            s.self_max_uni <= closed + 8,
            "self_max_uni={}",
            s.self_max_uni
        );
    }

    /// QUIC-A1: the replenishment arithmetic clamps to the largest legal
    /// MAX_STREAMS value instead of saturating at `u64::MAX`.
    #[test]
    fn stream_credit_is_clamped_to_the_max_streams_limit() {
        let our = params_with(1 << 16, 1 << 24, 1 << 40);
        let peer = params_with(1 << 16, 1 << 24, 1 << 40);
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.peer_uni_closed = crate::quic::frame::MAX_STREAMS_LIMIT;
        s.self_max_uni_announced = 0;
        s.maybe_replenish_streams(false);
        assert_eq!(s.self_max_uni, crate::quic::frame::MAX_STREAMS_LIMIT);
        let frame = PoppedFrame::MaxStreams {
            dir: StreamDir::Uni,
            limit: s.self_max_uni,
        };
        assert_eq!(frame.encoded_len(), 9);

        s.peer_bidi_closed = u64::MAX;
        s.self_max_bidi_announced = 0;
        s.maybe_replenish_streams(true);
        assert_eq!(s.self_max_bidi, crate::quic::frame::MAX_STREAMS_LIMIT);
    }

    /// Likewise for MAX_DATA and MAX_STREAM_DATA: the credit stops at the
    /// largest value a varint holds, also with an "unlimited" window.
    #[test]
    fn flow_control_credit_is_clamped_to_the_varint_limit() {
        let our = params_with(varint::MAX, varint::MAX, 8);
        let peer = params_with(1 << 16, 1 << 24, 8);
        let mut s = Streams::new(Role::Server, &our, &peer);
        let near = varint::MAX - 8;
        s.on_stream(0, 0, false, b"").unwrap();
        let recv = s.map.get_mut(&0).unwrap().recv.as_mut().unwrap();
        recv.window = 1 << 20;
        (recv.next_offset, recv.read_off, recv.conn_fc_credited) = (near, near, near);
        (recv.max_data, recv.max_data_announced) = (near + 1, near + 1);
        s.stream_high_offset.insert(0, near);
        s.conn_recv_window = 1 << 20;
        (s.conn_recv_used, s.conn_consumed) = (near, near);
        (s.conn_recv_max, s.conn_recv_max_announced) = (near + 1, near + 1);

        s.on_stream(0, near, false, b"x").unwrap();
        assert_eq!(s.read(StreamId(0), &mut [0; 4]).unwrap(), (1, false));
        assert_eq!(s.pop_frame(1200), Some(PoppedFrame::MaxData(varint::MAX)));
        let limit = varint::MAX;
        assert_eq!(
            s.pop_frame(1200),
            Some(PoppedFrame::MaxStreamData { id: 0, limit })
        );
        // Nothing left to grant: reading on raises no limit again.
        s.on_stream(0, near + 1, false, b"y").unwrap();
        assert_eq!(s.read(StreamId(0), &mut [0; 4]).unwrap(), (1, false));
        assert_eq!(s.pop_frame(1200), None);
    }

    /// QUIC-A2 regression: a STREAM frame with `LEN=1, length=0, FIN=0`
    /// charges no connection-level flow control (`end == 0`), yet each id
    /// used to allocate a full `Stream` that was never freed *and* bumped
    /// our MAX_STREAMS limit — roughly 3 wire bytes per permanent
    /// allocation. Live peer-stream state must stay bounded by the stream
    /// limit we ourselves advertised.
    #[test]
    fn zero_length_stream_flood_is_bounded_by_the_advertised_limit() {
        let our = params_with(1 << 16, 1 << 20, 8);
        let peer = params_with(1 << 16, 1 << 20, 8);
        let mut s = Streams::new(Role::Server, &our, &peer);
        let mut opened = 0usize;
        for i in 0..1000u64 {
            // Client-initiated bidi ids: 0, 4, 8, ...
            if s.on_stream(i * 4, 0, false, b"").is_err() {
                break;
            }
            opened += 1;
        }
        assert!(
            opened <= 8,
            "peer opened {opened} streams against an advertised limit of 8"
        );
        assert!(s.map.len() <= 8, "map holds {} streams", s.map.len());
        assert_eq!(
            s.conn_recv_used, 0,
            "zero-length frames must charge no connection credit"
        );
        // The limit was not inflated by merely opening streams.
        assert_eq!(s.self_max_bidi, 8);
    }

    /// QUIC-A2: a peer stream that reaches a terminal state is dropped
    /// from every per-stream structure, returns stream credit, and cannot
    /// be resurrected by a late frame.
    #[test]
    fn completed_peer_stream_is_retired() {
        let our = params_with(1 << 16, 1 << 20, 4);
        let peer = params_with(1 << 16, 1 << 20, 4);
        let mut s = Streams::new(Role::Server, &our, &peer);
        // Client-initiated uni stream 2, two bytes with FIN.
        s.on_stream(2, 0, true, b"hi").expect("stream");
        assert_eq!(s.map.len(), 1);
        let mut buf = [0u8; 8];
        let (n, fin) = s.read(StreamId(2), &mut buf).expect("read");
        assert_eq!((n, fin), (2, true));
        assert!(s.map.is_empty(), "terminal stream not retired");
        assert!(!s.readable.contains(&2));
        assert_eq!(s.peer_uni_closed, 1);

        // A late retransmit of the same bytes is ignored, not resurrected.
        s.on_stream(2, 0, true, b"hi")
            .expect("late retransmit ignored");
        assert!(s.map.is_empty(), "retired stream was resurrected");
        // A frame claiming bytes past the final size is FINAL_SIZE_ERROR.
        assert!(s.on_stream(2, 0, false, b"hi!").is_err());
        // A late RESET_STREAM / STOP_SENDING / MAX_STREAM_DATA is ignored.
        s.on_reset(2, 1, 2).expect("late reset ignored");
        assert!(s.map.is_empty());
    }

    /// Retirement bookkeeping must not grow with the number of peer streams
    /// ever opened. `stream_high_offset` used to keep one entry per retired
    /// stream for the life of the connection, so a peer churning streams
    /// grew our memory without bound. Every structure involved is now
    /// bounded — by the live-stream population, the advertised stream
    /// window or a fixed cap — while the retired/implicitly-open
    /// distinction stays exact.
    #[test]
    fn retired_peer_stream_bookkeeping_stays_bounded() {
        let our = params_with(1 << 16, 1 << 30, 8);
        let peer = params_with(1 << 16, 1 << 30, 8);
        let mut s = Streams::new(Role::Server, &our, &peer);
        let mut buf = [0u8; 8];
        let churn = 20_000u64;
        // Client-initiated uni ids 2, 6, 10, ...: open with data + FIN, read
        // to completion (which retires the stream).
        for i in 0..churn {
            let id = i * 4 + 2;
            s.on_stream(id, 0, true, b"x").expect("open");
            let (n, fin) = s.read(StreamId(id), &mut buf).expect("read");
            assert_eq!((n, fin), (1, true));
            // Feed it a while after: the stream is on record as retired.
            if i >= 3 {
                let old = (i - 3) * 4 + 2;
                s.on_stream(old, 0, true, b"x")
                    .expect("late retransmit ignored");
            }
        }
        assert!(s.map.is_empty());
        assert_eq!(s.peer_uni_closed, churn);
        assert!(
            s.stream_high_offset.is_empty(),
            "no high-water entry survives retirement"
        );
        assert!(
            s.retired_final_size.len() <= RETIRED_FINAL_SIZES,
            "the final-size record is capped, got {}",
            s.retired_final_size.len()
        );
        assert!(s.implicit_open_uni.is_empty());
        // A late frame on a long-forgotten stream is silently discarded
        // (RFC 9000 §4.5 only says SHOULD for the final-size check) and
        // does not resurrect it; a recently retired one still gets the
        // FINAL_SIZE_ERROR.
        s.on_stream(2, 0, false, b"xyz")
            .expect("forgotten stream: ignored");
        assert!(s.map.is_empty(), "retired stream was resurrected");
        assert_eq!(
            s.on_stream((churn - 1) * 4 + 2, 0, false, b"xyz"),
            Err(StreamError::FinalSize)
        );

        // Same churn with the lowest stream held open the whole time, so a
        // "retired floor" alone would not help: still bounded.
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(2, 0, false, b"x").expect("pinned open");
        for i in 1..churn {
            let id = i * 4 + 2;
            s.on_stream(id, 0, true, b"x").expect("open");
            let _ = s.read(StreamId(id), &mut buf).expect("read");
        }
        assert_eq!(s.map.len(), 1);
        assert_eq!(s.stream_high_offset.len(), 1);
        assert!(s.retired_final_size.len() <= RETIRED_FINAL_SIZES);
        assert!(s.implicit_open_uni.is_empty());
    }

    /// RFC 9000 §3.2 / §2.1 — using a stream ID opens every lower-numbered
    /// stream of the same type. With retirement no longer recorded per
    /// stream, the streams the peer skipped over must still be told apart
    /// from retired ones: they stay openable (bounded by the stream window),
    /// while a retired ordinal below them is ignored.
    #[test]
    fn implicitly_opened_streams_are_not_mistaken_for_retired_ones() {
        let our = params_with(1 << 16, 1 << 20, 8);
        let peer = params_with(1 << 16, 1 << 20, 8);
        let mut s = Streams::new(Role::Server, &our, &peer);
        let mut buf = [0u8; 8];
        // Open ordinal 3 (uni id 14) first: ordinals 0..3 are implicitly
        // open and remembered as such.
        s.on_stream(14, 0, true, b"x").expect("open 14");
        assert_eq!(s.peer_uni_used, 4);
        assert_eq!(
            s.implicit_open_uni.iter().copied().collect::<Vec<_>>(),
            alloc::vec![0, 1, 2]
        );
        // Retire ordinal 3.
        let _ = s.read(StreamId(14), &mut buf).expect("read");
        assert!(s.map.is_empty());
        // A late frame on the retired ordinal is ignored ...
        s.on_stream(14, 0, true, b"x").expect("ignored");
        assert!(s.map.is_empty());
        // ... while the implicitly-opened ordinal 1 (id 6) is a real stream
        // the first time it carries data, and is then no longer "implicit".
        s.on_stream(6, 0, false, b"hi")
            .expect("implicitly-open stream");
        assert_eq!(s.map.len(), 1);
        assert_eq!(
            s.implicit_open_uni.iter().copied().collect::<Vec<_>>(),
            alloc::vec![0, 2]
        );
        assert_eq!(s.peer_uni_used, 4, "materializing it opens nothing new");
        // The implicit set never exceeds the advertised window: ordinals
        // 4..8 fit, ordinal 8 (id 34) is over the limit and leaves the
        // bookkeeping untouched.
        s.on_stream(30, 0, false, b"x").expect("ordinal 7");
        assert_eq!(s.implicit_open_uni.len(), 5);
        assert_eq!(
            s.on_stream(34, 0, false, b"x"),
            Err(StreamError::StreamLimit)
        );
        assert_eq!(s.implicit_open_uni.len(), 5);
        assert_eq!(s.peer_uni_used, 8);
        assert!(s.implicit_open_uni.len() as u64 + s.map.len() as u64 <= 8);
    }

    /// F1 — the largest stream window a connection may advertise
    /// (`MAX_LOCAL_INITIAL_MAX_STREAMS` in `connection.rs`, 2^16): one
    /// STREAM frame on the highest permitted ordinal implicitly opens every
    /// ordinal below it (RFC 9000 §3.2). The bookkeeping that creates stays
    /// bounded by the window, a second frame on the same ordinal costs
    /// nothing, and a frame one past the window is a STREAM_LIMIT_ERROR
    /// that leaves the state untouched.
    #[test]
    fn implicit_open_burst_is_bounded_by_the_largest_advertisable_window() {
        const WINDOW: u64 = 1 << 16;
        let our = params_with(1 << 16, 1 << 20, WINDOW);
        let peer = params_with(1 << 16, 1 << 20, 4);
        let mut s = Streams::new(Role::Server, &our, &peer);
        // Highest client-initiated bidi id the window allows: ordinal
        // WINDOW-1.
        let top = (WINDOW - 1) * 4;
        s.on_stream(top, 0, false, b"x").expect("top ordinal opens");
        assert_eq!(s.peer_bidi_used, WINDOW);
        assert_eq!(s.map.len(), 1);
        assert_eq!(s.implicit_open_bidi.len() as u64, WINDOW - 1);
        // Materialising one of the implicitly-open ordinals is O(log n)
        // and shrinks the set by exactly one.
        s.on_stream(4 * 1234, 0, false, b"y")
            .expect("implicitly-open ordinal");
        assert_eq!(s.implicit_open_bidi.len() as u64, WINDOW - 2);
        assert_eq!(s.map.len(), 2);
        // Over the window: rejected without growing anything.
        assert_eq!(
            s.on_stream(top + 4, 0, false, b"z"),
            Err(StreamError::StreamLimit)
        );
        assert_eq!(s.implicit_open_bidi.len() as u64, WINDOW - 2);
        assert_eq!(s.peer_bidi_used, WINDOW);
    }

    /// QUIC-A2: RESET_STREAM must not pin a stream slot forever. Reading
    /// the stream is the application observing the reset, after which the
    /// stream retires and its credit comes back.
    #[test]
    fn reset_peer_stream_is_retired_once_observed() {
        let our = params_with(1 << 16, 1 << 20, 4);
        let peer = params_with(1 << 16, 1 << 20, 4);
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(2, 0, false, b"hi").expect("stream");
        s.on_reset(2, 7, 2).expect("reset");
        assert_eq!(s.map.len(), 1);
        let mut buf = [0u8; 8];
        let _ = s.read(StreamId(2), &mut buf).expect("read");
        assert!(s.map.is_empty(), "reset stream not retired");
        assert_eq!(s.peer_uni_closed, 1);
    }

    /// The read that returns the FIN of a stream longer than half its window
    /// also crossed the replenishment threshold, and queued a
    /// MAX_STREAM_DATA for a stream that can receive nothing more. That
    /// blocked its retirement, and nothing retried it after the frame was
    /// sent: the peer's stream credit was never returned. Credit is only
    /// granted while the final size is unknown, and a stream whose last
    /// obstacle is a queued control frame retires when that frame goes out.
    #[test]
    fn reading_a_long_stream_to_its_fin_retires_it() {
        let our = params_with(1 << 16, 1 << 20, 4);
        let peer = params_with(1 << 16, 1 << 20, 4);
        let mut buf = [0u8; 40_000];

        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(2, 0, true, &[0u8; 40_000]).expect("uni");
        assert_eq!(s.read(StreamId(2), &mut buf).expect("read"), (40_000, true));
        assert!(s.map.is_empty(), "finished stream not retired");
        assert_eq!(s.peer_uni_closed, 1);
        assert!(
            !pop_all(&mut s)
                .iter()
                .any(|f| matches!(f, PoppedFrame::MaxStreamData { .. })),
            "no credit for a stream whose final size is known"
        );
        // Nor when the peer claims to be blocked on it.
        s.on_stream(6, 0, true, &[0u8; 40_000]).expect("uni");
        s.on_stream_data_blocked(6, 10).expect("blocked");
        assert!(pop_all(&mut s).is_empty());

        // Credit queued while the stream was still open, FIN after that.
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(2, 0, false, &[0u8; 40_000]).expect("uni");
        assert_eq!(
            s.read(StreamId(2), &mut buf).expect("read"),
            (40_000, false)
        );
        s.on_stream(2, 40_000, true, b"").expect("fin");
        assert_eq!(s.read(StreamId(2), &mut buf).expect("read"), (0, true));
        pop_all(&mut s);
        assert!(
            s.map.is_empty(),
            "not retired after its last frame went out"
        );
        assert_eq!(s.peer_uni_closed, 1);
    }

    /// `Data Recvd` and `Data Read` are not left again (RFC 9000 §3.2). A
    /// duplicate FIN used to move a stream the application had read to its
    /// end back to `Data Recvd`, and a RESET_STREAM moved either state to
    /// `Reset Recvd`: the stream was listed as readable again and retired
    /// only if the application read a stream it was done with.
    #[test]
    fn late_frames_do_not_reopen_a_fully_received_stream() {
        let our = params_with(1 << 16, 1 << 20, 4);
        let peer = params_with(1 << 16, 1 << 20, 4);
        let mut s = Streams::new(Role::Server, &our, &peer);
        let mut buf = [0u8; 8];
        let recv_state = |s: &Streams| s.map[&0].recv.as_ref().unwrap().state;

        // Client bidi stream 0: our send half stays open throughout.
        s.on_stream(0, 0, true, b"hi").expect("stream");
        // All data received, not read yet: a reset changes nothing, the data
        // stays readable and its credit is returned once, by the read.
        s.on_reset(0, 9, 2).expect("late reset");
        assert_eq!(recv_state(&s), RecvState::DataRecvd);
        assert_eq!(s.conn_consumed, 0);
        assert_eq!(s.read(StreamId(0), &mut buf).expect("read"), (2, true));
        assert_eq!(&buf[..2], b"hi");
        assert_eq!(s.conn_consumed, 2);

        // Read to the end: duplicates of the FIN in every shape.
        s.on_stream(0, 0, true, b"hi").expect("duplicate");
        s.on_stream(0, 1, true, b"i").expect("partial duplicate");
        s.on_stream(0, 2, true, b"").expect("bare FIN");
        s.on_stream(0, 2, false, b"").expect("empty frame");
        s.on_reset(0, 9, 2).expect("late reset");
        assert_eq!(recv_state(&s), RecvState::DataRead);
        assert_eq!(s.readable_iter().count(), 0, "listed as readable again");
        assert_eq!((s.conn_recv_used, s.conn_consumed), (2, 2));
        // The final size still holds.
        assert_eq!(s.on_reset(0, 9, 3), Err(StreamError::FinalSize));
        assert_eq!(s.on_stream(0, 2, false, b"!"), Err(StreamError::FinalSize));

        // Our half completes: retired without another read.
        s.finish(StreamId(0)).expect("finish");
        pop_all(&mut s);
        s.on_chunk_acked(0, 0, 0, true);
        assert!(s.map.is_empty(), "finished stream not retired");
        assert_eq!(s.peer_bidi_closed, 1);
    }

    /// RFC 9000 §3.5 — after our STOP_SENDING the peer may end the stream
    /// with a FIN instead of a RESET_STREAM, if it had sent everything
    /// already. That used to leave the receive half in `Recv` for good.
    /// Once a stopped stream's final size is known, whichever frame or call
    /// comes last, its receive half is done: what the application did not
    /// read counts as consumed, once, and the stream retires.
    #[test]
    fn stopped_stream_ends_with_its_final_size() {
        let our = params_with(1 << 16, 1 << 20, 4);
        let peer = params_with(1 << 16, 1 << 20, 4);
        type Step = fn(&mut Streams);
        let data: Step = |s| s.on_stream(2, 0, false, &[0u8; 30]).expect("data");
        let read: Step = |s| {
            let (n, _) = s.read(StreamId(2), &mut [0u8; 10]).expect("read");
            assert_eq!(n, 10);
        };
        let stop: Step = |s| s.stop_sending(StreamId(2), 5).expect("stop");
        let bare_fin: Step = |s| s.on_stream(2, 30, true, b"").expect("FIN");
        let data_fin: Step = |s| s.on_stream(2, 30, true, &[0u8; 50]).expect("FIN");
        let gap_fin: Step = |s| s.on_stream(2, 60, true, &[0u8; 20]).expect("FIN");
        let reset: Step = |s| s.on_reset(2, 5, 80).expect("reset");
        let cases: [(&str, u64, &[Step]); 8] = [
            ("stop, bare FIN", 30, &[data, stop, bare_fin]),
            ("stop, data and FIN", 80, &[data, read, stop, data_fin]),
            ("stop, FIN past a gap", 80, &[data, read, stop, gap_fin]),
            ("stop, reset", 80, &[data, read, stop, reset]),
            ("unread complete stream, stop", 30, &[data, bare_fin, stop]),
            ("half-read stream, stop", 80, &[data, data_fin, read, stop]),
            ("size known past a gap, stop", 80, &[data, gap_fin, stop]),
            ("unobserved reset, stop", 80, &[data, read, reset, stop]),
        ];
        for (name, size, steps) in cases {
            let mut s = Streams::new(Role::Server, &our, &peer);
            for step in steps {
                step(&mut s);
            }
            assert_eq!(s.readable_iter().count(), 0, "{name}: still readable");
            let stops = pop_all(&mut s)
                .iter()
                .filter(|f| matches!(f, PoppedFrame::StopSending { id: 2, code: 5 }))
                .count();
            assert_eq!(stops, 1, "{name}: STOP_SENDING");
            assert!(s.map.is_empty(), "{name}: not retired");
            assert_eq!(s.peer_uni_closed, 1, "{name}");
            assert_eq!(
                (s.conn_recv_used, s.conn_consumed),
                (size, size),
                "{name}: credit"
            );
            // Retransmissions the peer had in flight are ignored.
            s.on_stream(2, 0, false, &[0u8; 30]).expect("late data");
            assert_eq!(s.conn_consumed, size, "{name}: credit counted twice");
        }

        // With our send half still open the stream stays, its receive half
        // done: nothing to read, no end of stream reported, late frames
        // ignored.
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(0, 0, false, b"hello").expect("data");
        s.stop_sending(StreamId(0), 5).expect("stop");
        s.on_stream(0, 5, true, b" world").expect("FIN");
        s.on_stream(0, 5, true, b" world").expect("duplicate");
        s.on_reset(0, 5, 11).expect("late reset");
        assert_eq!(s.readable_iter().count(), 0);
        assert_eq!((s.conn_recv_used, s.conn_consumed), (11, 11));
        let mut buf = [0u8; 16];
        assert_eq!(s.read(StreamId(0), &mut buf).expect("read"), (0, false));
        assert_eq!(s.write(StreamId(0), b"reply").expect("write"), 5);
        s.finish(StreamId(0)).expect("finish");
        pop_all(&mut s);
        s.on_chunk_acked(0, 0, 5, true);
        assert!(s.map.is_empty());
        assert_eq!(s.peer_bidi_closed, 1);
    }

    /// Pops every queued frame and reports the packets that carried them as
    /// acknowledged.
    fn deliver_all(s: &mut Streams) {
        for f in pop_all(s) {
            match f {
                PoppedFrame::Stream {
                    id,
                    offset,
                    len,
                    fin,
                } => s.on_chunk_acked(id, offset, len, fin),
                control => s.on_control_acked(control.control_hint().expect("control")),
            }
        }
    }

    /// Streams we open retire like the peer's. They used to stay in the map
    /// for the life of the connection, each with its high-water entry and
    /// the peak capacity of its buffers, so a client making many requests —
    /// or a server the peer can cause to open streams — grew without bound.
    #[test]
    fn local_stream_bookkeeping_stays_bounded() {
        let our = params_with(1 << 16, 1 << 30, 8);
        let peer = params_with(1 << 16, 1 << 30, 1 << 20);
        let mut buf = [0u8; 16];
        let churn = 20_000u64;
        for role in [Role::Client, Role::Server] {
            let mut s = Streams::new(role, &our, &peer);
            let mut last = None;
            for i in 0..churn {
                // A request and its response ...
                let bidi = s.open_bidi().expect("open bidi");
                assert_eq!(s.write(bidi, b"request").expect("write"), 7);
                s.finish(bidi).expect("finish");
                // ... which may be complete before our FIN is acknowledged.
                let response_first = i % 2 == 0;
                if !response_first {
                    deliver_all(&mut s);
                }
                s.on_stream(bidi.0, 0, true, b"response").expect("response");
                assert_eq!(s.read(bidi, &mut buf).expect("read"), (8, true));
                if response_first {
                    deliver_all(&mut s);
                }
                // A one-way message, every third one given up half way.
                let uni = s.open_uni().expect("open uni");
                s.write(uni, b"message").expect("write");
                if i % 3 == 0 {
                    s.reset(uni, 1).expect("reset");
                } else {
                    s.finish(uni).expect("finish");
                }
                deliver_all(&mut s);
                assert!(s.map.is_empty(), "stream {i} not retired");
                last = Some((bidi, uni));
            }
            assert!(s.stream_high_offset.is_empty());
            assert!(s.retired_final_size.len() <= RETIRED_FINAL_SIZES);
            assert!(s.retired_local_fins.len() <= RETIRED_LOCAL_FINS);
            assert!(s.readable.is_empty() && s.ready_set.is_empty());
            assert!(s.ready_to_send.is_empty() && !s.has_pending());
            assert_eq!(s.writable_iter().count(), 0);
            // Only streams the PEER opens count towards its stream credit.
            assert_eq!((s.peer_bidi_closed, s.peer_uni_closed), (0, 0));
            assert_eq!((s.self_max_bidi, s.self_max_uni), (8, 8));
            assert_eq!(s.conn_consumed, churn * 8);

            // Frames still in flight when a stream retired are ignored: a
            // response retransmitted, credit, a request to stop.
            let (bidi, uni) = last.unwrap();
            let used = s.conn_recv_used;
            for id in [bidi.0, bidi.0 - 4 * (churn - 1)] {
                s.on_stream(id, 0, true, b"response").expect("late data");
                s.on_reset(id, 3, 8).expect("late reset");
            }
            for id in [bidi.0, uni.0] {
                s.on_max_stream_data(id, 1 << 20).expect("late credit");
                s.on_stop_sending(id, 3).expect("late STOP_SENDING");
            }
            assert!(s.map.is_empty(), "retired stream was resurrected");
            assert!(!s.has_pending());
            assert_eq!(s.conn_recv_used, used);
            // The final size of a recently retired one still holds.
            assert_eq!(
                s.on_stream(bidi.0, 8, false, b"!"),
                Err(StreamError::FinalSize)
            );
        }
    }

    /// When a stream of ours retires depends on acknowledgements the
    /// application does not see, so calls that were fine on a complete
    /// stream stay fine: reading on finds nothing, aborting does nothing.
    /// The end of a stream is reported again only where it was reached.
    #[test]
    fn retired_local_streams_still_answer_the_application() {
        let our = params_with(1 << 16, 1 << 20, 4);
        let peer = params_with(1 << 16, 1 << 20, 1 << 20);
        let mut s = Streams::new(Role::Client, &our, &peer);
        let mut buf = [0u8; 16];
        let (read, reset) = (s.open_bidi().unwrap(), s.open_bidi().unwrap());
        let (stopped, uni) = (s.open_bidi().unwrap(), s.open_uni().unwrap());
        for id in [read, reset, stopped, uni] {
            s.finish(id).expect("finish");
        }
        s.on_stream(read.0, 0, true, b"all").expect("data");
        assert_eq!(s.read(read, &mut buf).expect("read"), (3, true));
        s.on_stream(reset.0, 0, false, b"some").expect("data");
        s.on_reset(reset.0, 1, 9).expect("reset");
        assert_eq!(s.read(reset, &mut buf).expect("read"), (0, false));
        s.stop_sending(stopped, 1).expect("stop");
        s.on_stream(stopped.0, 0, true, b"late").expect("data");

        for retired in [false, true] {
            assert_eq!(s.map.is_empty(), retired);
            assert_eq!(s.read(read, &mut buf).expect("read"), (0, true));
            assert_eq!(s.read(reset, &mut buf).expect("read"), (0, false));
            assert_eq!(s.read(stopped, &mut buf).expect("read"), (0, false));
            assert!(s.read(uni, &mut buf).is_err());
            assert!(s.write(read, b"x").is_err());
            assert!(s.send_capacity(read).is_err());
            deliver_all(&mut s);
        }
        for id in [read, reset, stopped, uni] {
            s.reset(id, 1).expect("reset");
        }
        s.stop_sending(read, 1).expect("stop");
        assert!(s.stop_sending(uni, 1).is_err());
        assert!(s.map.is_empty() && !s.has_pending());
        // A stream we never opened is still unknown.
        let next = StreamId(s.next_local_bidi);
        assert!(s.read(next, &mut buf).is_err());
        assert!(s.reset(next, 1).is_err());
        assert!(s.stop_sending(next, 1).is_err());

        // What is remembered is bounded; a stream it has forgotten is not
        // claimed to have ended cleanly.
        for _ in 0..=RETIRED_LOCAL_FINS {
            let id = s.open_bidi().expect("open");
            s.finish(id).expect("finish");
            s.on_stream(id.0, 0, true, b"").expect("FIN");
            assert_eq!(s.read(id, &mut buf).expect("read"), (0, true));
            deliver_all(&mut s);
            assert_eq!(s.read(id, &mut buf).expect("read"), (0, true));
        }
        assert!(s.map.is_empty());
        assert_eq!(s.retired_local_fins.len(), RETIRED_LOCAL_FINS);
        assert_eq!(s.read(read, &mut buf).expect("read"), (0, false));
    }

    /// A frame for a stream of ours is ignored once that stream is retired,
    /// but stays a STREAM_STATE_ERROR when we never opened it — or when it
    /// carries the peer's data on a stream only we send on, retired or not
    /// (RFC 9000 §19.4, §19.5, §19.8, §19.10).
    #[test]
    fn frames_for_local_streams_never_opened_are_rejected() {
        let our = params_with(1 << 16, 1 << 20, 8);
        let peer = params_with(1 << 16, 1 << 20, 8);
        for role in [Role::Client, Role::Server] {
            let mut s = Streams::new(role, &our, &peer);
            // One stream of each kind still open, one retired.
            let (uni_open, uni_done) = (s.open_uni().unwrap(), s.open_uni().unwrap());
            let (_, bidi_done) = (s.open_bidi().unwrap(), s.open_bidi().unwrap());
            s.finish(uni_done).expect("finish");
            s.finish(bidi_done).expect("finish");
            s.on_stream(bidi_done.0, 0, true, b"").expect("FIN");
            s.read(bidi_done, &mut [0u8; 1]).expect("read");
            deliver_all(&mut s);
            assert_eq!(s.map.len(), 2);

            let bad = Err(StreamError::StreamState);
            for id in [s.next_local_bidi, s.next_local_uni, s.next_local_bidi + 40] {
                assert_eq!(s.on_stream(id, 0, false, b"x"), bad);
                assert_eq!(s.on_reset(id, 0, 1), bad);
                assert_eq!(s.on_stop_sending(id, 0), bad);
                assert_eq!(s.on_max_stream_data(id, 1), bad);
            }
            for id in [uni_open.0, uni_done.0] {
                assert_eq!(s.on_stream(id, 0, false, b"x"), bad);
                assert_eq!(s.on_reset(id, 0, 1), bad);
            }
            assert_eq!(s.map.len(), 2);
            assert_eq!(s.conn_recv_used, 0);
            assert!(s.stream_high_offset.is_empty());
        }
    }

    /// A half that reached its end gives its buffers' peak capacity back
    /// even while the other half keeps the stream alive.
    #[test]
    fn finished_halves_release_their_buffers() {
        let our = params_with(1 << 16, 1 << 20, 4);
        let peer = params_with(1 << 16, 1 << 20, 4);
        fn held(s: &Streams, id: StreamId) -> (usize, usize) {
            let st = &s.map[&id.0];
            let (send, recv) = (st.send.as_ref().unwrap(), st.recv.as_ref().unwrap());
            (
                send.write_buf.capacity() + send.sent_chunks.capacity() + send.rtx_queue.capacity(),
                recv.delivered.capacity() + recv.pending.len(),
            )
        }
        let data = [0u8; 50_000];
        let mut buf = [0u8; 50_000];

        // Receive half: read to the end, reset, stopped.
        let mut s = Streams::new(Role::Client, &our, &peer);
        let ids: [StreamId; 3] = core::array::from_fn(|_| s.open_bidi().expect("open"));
        for id in ids {
            s.on_stream(id.0, 0, false, &data[..40_000]).expect("data");
            assert!(held(&s, id).1 >= 40_000);
        }
        s.on_stream(ids[0].0, 40_000, true, &data[40_000..])
            .expect("FIN");
        assert_eq!(s.read(ids[0], &mut buf).expect("read"), (50_000, true));
        s.on_reset(ids[1].0, 1, 40_000).expect("reset");
        s.stop_sending(ids[2], 1).expect("stop");
        s.on_stream(ids[2].0, 40_000, true, b"").expect("FIN");
        for id in ids {
            assert_eq!(held(&s, id).1, 0, "stream {}", id.0);
        }

        // Send half: everything acknowledged, reset.
        for id in &ids[..2] {
            s.write(*id, &data).expect("write");
            assert!(held(&s, *id).0 >= 50_000);
        }
        s.reset(ids[1], 1).expect("reset");
        assert_eq!(held(&s, ids[1]).0, 0, "reset");
        let open = s.open_bidi().expect("open");
        s.write(open, &data).expect("write");
        s.finish(open).expect("finish");
        deliver_all(&mut s);
        assert_eq!(held(&s, open).0, 0, "finished");
    }

    #[test]
    fn open_bidi_assigns_proper_id() {
        let our = params_with(64, 1024, 10);
        let peer = params_with(64, 1024, 10);
        let mut s = Streams::new(Role::Client, &our, &peer);
        let id = s.open_bidi().expect("open bidi");
        // Client-initiated bidi → id = 0.
        assert_eq!(id.0, 0);
        let id2 = s.open_bidi().expect("open bidi");
        assert_eq!(id2.0, 4);
    }

    #[test]
    fn open_uni_assigns_proper_id() {
        let our = params_with(64, 1024, 10);
        let peer = params_with(64, 1024, 10);
        let mut s = Streams::new(Role::Client, &our, &peer);
        let id = s.open_uni().expect("open uni");
        assert_eq!(id.0, 2);
    }

    #[test]
    fn send_half_frames_on_peer_uni_error_without_creating_state() {
        // A peer-initiated unidirectional stream has no local send half.
        // STOP_SENDING / MAX_STREAM_DATA targeting it is a STREAM_STATE_ERROR
        // (RFC 9000 §19.5/§19.10) and must be rejected BEFORE any lazy state
        // is created — no Stream entry, no peer_uni_used advance.
        let our = params_with(64, 1024, 10);
        let peer = params_with(64, 1024, 10);
        // Client: server-initiated uni id = 3 (low bit 1, bit1 set).
        let peer_uni = 3u64;

        let mut s = Streams::new(Role::Client, &our, &peer);
        assert!(s.on_stop_sending(peer_uni, 7).is_err());
        assert!(!s.map.contains_key(&peer_uni));
        assert_eq!(s.peer_uni_used, 0);

        let mut s = Streams::new(Role::Client, &our, &peer);
        assert!(s.on_max_stream_data(peer_uni, 1234).is_err());
        assert!(!s.map.contains_key(&peer_uni));
        assert_eq!(s.peer_uni_used, 0);

        // Server role: client-initiated uni id = 2 is peer-initiated.
        let mut s = Streams::new(Role::Server, &our, &peer);
        assert!(s.on_stop_sending(2, 7).is_err());
        assert!(!s.map.contains_key(&2));
        assert_eq!(s.peer_uni_used, 0);
    }

    #[test]
    fn flow_control_blocks_writes_at_stream_limit() {
        let our = params_with(1024, 1024 * 1024, 100);
        // Peer's initial_max_stream_data_bidi_remote = 100, which is
        // what limits OUR writes on client-initiated bidi streams.
        let peer = TransportParameters {
            initial_max_data: Some(1 << 20),
            initial_max_stream_data_bidi_local: Some(1024),
            initial_max_stream_data_bidi_remote: Some(100),
            initial_max_stream_data_uni: Some(1024),
            initial_max_streams_bidi: Some(100),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let mut s = Streams::new(Role::Client, &our, &peer);
        let id = s.open_bidi().expect("open bidi");
        let accepted = s.write(id, &[0u8; 150]).expect("write");
        assert_eq!(accepted, 100);
        // A STREAM_DATA_BLOCKED should be queued.
        let pop = s.pop_frame(64).expect("pop");
        // The packer may emit the STREAM frame first; loop until we see
        // a STREAM_DATA_BLOCKED or empty.
        let mut saw_blocked = matches!(pop, PoppedFrame::StreamDataBlocked { .. });
        for _ in 0..20 {
            match s.pop_frame(256) {
                None => break,
                Some(f) => {
                    if matches!(f, PoppedFrame::StreamDataBlocked { .. }) {
                        saw_blocked = true;
                    }
                }
            }
        }
        assert!(saw_blocked, "STREAM_DATA_BLOCKED must be queued");
    }

    #[test]
    fn flow_control_blocks_writes_at_conn_limit() {
        let our = params_with(1 << 20, 1024, 100);
        let peer = params_with(1 << 20, 100, 100);
        let mut s = Streams::new(Role::Client, &our, &peer);
        let id1 = s.open_bidi().expect("bidi 1");
        let id2 = s.open_bidi().expect("bidi 2");
        let n1 = s.write(id1, &[0u8; 80]).expect("w1");
        let n2 = s.write(id2, &[0u8; 80]).expect("w2");
        assert!(n1 + n2 <= 100, "conn-level cap: {} + {} <= 100", n1, n2);
    }

    #[test]
    fn reset_clears_buffers_and_blocks_writes() {
        let our = params_with(1024, 1024 * 1024, 100);
        let peer = params_with(1024, 1024 * 1024, 100);
        let mut s = Streams::new(Role::Client, &our, &peer);
        let id = s.open_bidi().expect("open");
        let _ = s.write(id, &[0u8; 200]).unwrap();
        s.reset(id, 42).expect("reset");
        let err = s.write(id, &[0u8; 10]);
        assert!(err.is_err());
        // A RESET_STREAM frame is queued.
        let frame = s.pop_frame(64).expect("pop");
        assert!(matches!(frame, PoppedFrame::ResetStream { code: 42, .. }));
    }

    #[test]
    fn stop_sending_triggers_local_reset() {
        let our = params_with(1024, 1024 * 1024, 100);
        let peer = params_with(1024, 1024 * 1024, 100);
        let mut s = Streams::new(Role::Server, &our, &peer);
        // Client-initiated bidi id=0; the server receives data first.
        s.on_stream(0, 0, false, b"data").unwrap();
        // Now the peer (client) sends STOP_SENDING for id=0; we should
        // RESET_STREAM our send side.
        s.on_stop_sending(0, 7).expect("stop");
        // Pop a frame; we expect a RESET_STREAM.
        let mut saw_reset = false;
        for _ in 0..10 {
            match s.pop_frame(64) {
                None => break,
                Some(PoppedFrame::ResetStream { code: 7, .. }) => {
                    saw_reset = true;
                    break;
                }
                _ => continue,
            }
        }
        assert!(saw_reset, "RESET_STREAM must be queued after STOP_SENDING");
    }

    /// A reset abandons the FIN along with the unsent data. STOP_SENDING
    /// (or a local reset) arriving after `write` + `finish` used to leave
    /// the unsent FIN behind: the stream stayed "ready" after its
    /// RESET_STREAM, the packer went on to emit a zero-length STREAM frame
    /// without FIN (tripping a debug assertion, i.e. a panic the peer could
    /// cause), and the stream was never retired. RFC 9000 §3.3: no STREAM or
    /// STREAM_DATA_BLOCKED frame follows a RESET_STREAM.
    #[test]
    fn reset_after_finish_leaves_no_phantom_fin() {
        for by_peer in [true, false] {
            let our = params_with(1 << 16, 1 << 20, 4);
            let peer = params_with(1 << 16, 1 << 20, 4);
            let mut s = Streams::new(Role::Server, &our, &peer);
            // A complete request on client bidi stream 0, and a response
            // larger than what is packetised before the reset, with a
            // STREAM_DATA_BLOCKED queued as well.
            s.on_stream(0, 0, true, b"get").expect("request");
            let mut buf = [0u8; 8];
            assert_eq!(s.read(StreamId(0), &mut buf).expect("read"), (3, true));
            s.write(StreamId(0), &[0u8; 100_000]).expect("write");
            s.finish(StreamId(0)).expect("finish");
            while !matches!(
                s.pop_frame(1000).expect("response data"),
                PoppedFrame::Stream { .. }
            ) {}
            s.map.get_mut(&0).unwrap().send.as_mut().unwrap().blocked_at = Some(1 << 16);

            if by_peer {
                s.on_stop_sending(0, 7).expect("stop sending");
            } else {
                s.reset(StreamId(0), 7).expect("reset");
            }
            let frames = pop_all(&mut s);
            assert!(
                matches!(
                    frames[..],
                    [PoppedFrame::ResetStream { id: 0, code: 7, .. }]
                ),
                "exactly one RESET_STREAM: {frames:?}"
            );
            assert!(!s.has_pending());
            assert!(s.map.contains_key(&0), "waits for the acknowledgement");
            s.on_control_acked(ControlHint::ResetStream { id: 0 });
            assert!(s.map.is_empty(), "reset stream not retired");
            assert_eq!(s.peer_bidi_closed, 1);
        }
    }

    /// `write` charges the connection-level send credit for what it
    /// accepts, but a reset stream only ever uses its final size, i.e. what
    /// was put into frames (RFC 9000 §4.5). The credit of the rest used to
    /// be lost: a peer cancelling responses with STOP_SENDING would bring
    /// the whole connection's sending to a stop.
    #[test]
    fn resetting_a_stream_returns_the_credit_of_unsent_data() {
        for by_peer in [true, false] {
            let our = params_with(1 << 16, 1 << 20, 100);
            let peer = params_with(1 << 16, 100_000, 100);
            let mut s = Streams::new(Role::Server, &our, &peer);
            let mut sent = 0;
            for id in (0..40).step_by(4) {
                s.on_stream(id, 0, true, b"get").expect("request");
                let n = s.write(StreamId(id), &[0u8; 50_000]).expect("write");
                assert_eq!(n, 50_000, "stream {id}: credit lost");
                let Some(PoppedFrame::Stream { len, .. }) = s.pop_frame(1000) else {
                    panic!("response data")
                };
                sent += len;
                for _ in 0..2 {
                    if by_peer {
                        s.on_stop_sending(id, 7).expect("stop sending");
                    } else {
                        s.reset(StreamId(id), 7).expect("reset");
                    }
                }
                let frames = pop_all(&mut s);
                assert!(
                    matches!(frames[..], [PoppedFrame::ResetStream { final_size, .. }]
                        if final_size == len),
                    "{frames:?}"
                );
                assert_eq!(s.conn_send_used, sent, "the sum of the final sizes");
            }
        }
    }

    #[test]
    fn max_streams_exhaustion_emits_streams_blocked() {
        let our = params_with(1024, 1024 * 1024, 100);
        // Peer authorized only 2 bidi streams.
        let peer = TransportParameters {
            initial_max_data: Some(1 << 20),
            initial_max_stream_data_bidi_local: Some(1024),
            initial_max_stream_data_bidi_remote: Some(1024),
            initial_max_stream_data_uni: Some(1024),
            initial_max_streams_bidi: Some(2),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let mut s = Streams::new(Role::Client, &our, &peer);
        let _ = s.open_bidi().expect("1");
        let _ = s.open_bidi().expect("2");
        // 3rd open: must fail and queue STREAMS_BLOCKED.
        let err = s.open_bidi();
        assert!(err.is_err());
        let frame = s.pop_frame(64).expect("pop");
        assert!(matches!(
            frame,
            PoppedFrame::StreamsBlocked {
                dir: StreamDir::Bidi,
                limit: 2
            }
        ));
    }

    #[test]
    fn max_data_credit_replenishment() {
        let our = TransportParameters {
            initial_max_data: Some(100),
            initial_max_stream_data_bidi_local: Some(100),
            initial_max_stream_data_bidi_remote: Some(100),
            initial_max_stream_data_uni: Some(100),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(100, 100, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        // Peer (client) opens id=0 and sends 80 bytes.
        s.on_stream(0, 0, false, &[0u8; 80]).expect("recv");
        // The application CONSUMES them — this is what generates fresh
        // credit (receipt alone must not).
        let mut buf = [0u8; 128];
        let (n, _) = s.read(StreamId(0), &mut buf).expect("read");
        assert_eq!(n, 80);
        // We should have queued a MAX_DATA frame.
        let mut saw_max_data = false;
        for _ in 0..5 {
            match s.pop_frame(64) {
                Some(PoppedFrame::MaxData(limit)) => {
                    // Credit is anchored on consumption: 80 consumed +
                    // a 100-byte window.
                    assert_eq!(limit, 180);
                    saw_max_data = true;
                    break;
                }
                Some(_) => continue,
                None => break,
            }
        }
        assert!(saw_max_data, "MAX_DATA must be queued for replenishment");
    }

    /// ISSUE 1 (memory exhaustion) — flow-control credit must be
    /// anchored on bytes CONSUMED, not bytes received. If the
    /// application never reads, the announced limits stop growing and
    /// the sender blocks at ~one window; `RecvStream::delivered` can
    /// never grow without bound.
    #[test]
    fn no_credit_growth_without_consumption() {
        let our = TransportParameters {
            initial_max_data: Some(100),
            initial_max_stream_data_bidi_local: Some(100),
            initial_max_stream_data_bidi_remote: Some(100),
            initial_max_stream_data_uni: Some(100),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 20, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        // Peer fills the entire window in small chunks; the app never
        // reads.
        for off in (0..100u64).step_by(20) {
            s.on_stream(0, off, false, &[0u8; 20]).expect("recv");
        }
        // No credit may have been issued or queued.
        assert_eq!(s.conn_recv_max, 100, "conn limit must not grow unread");
        assert!(!s.max_data_pending);
        for _ in 0..10 {
            match s.pop_frame(256) {
                None => break,
                Some(f) => assert!(
                    !matches!(
                        f,
                        PoppedFrame::MaxData(_) | PoppedFrame::MaxStreamData { .. }
                    ),
                    "no credit frame may be emitted without consumption: {f:?}"
                ),
            }
        }
        {
            let recv = s.map.get(&0).unwrap().recv.as_ref().unwrap();
            assert_eq!(recv.max_data, 100, "stream limit must not grow unread");
            assert!(!recv.max_data_pending);
        }
        // The sender is now blocked: one more byte overflows both the
        // stream and the connection limit.
        assert!(
            s.on_stream(0, 100, false, &[0u8; 1]).is_err(),
            "window-overflowing byte must be rejected"
        );
        // Once the application reads, credit replenishes — anchored on
        // the consumed offset.
        let mut buf = [0u8; 100];
        let (n, _) = s.read(StreamId(0), &mut buf).expect("read");
        assert_eq!(n, 100);
        assert!(s.max_data_pending);
        assert_eq!(s.conn_recv_max, 200);
        let recv = s.map.get(&0).unwrap().recv.as_ref().unwrap();
        assert!(recv.max_data_pending);
        assert_eq!(recv.max_data, 200);
    }

    /// RFC 9000 §4.5 — RESET_STREAM's declared final size counts
    /// against connection-level flow control like received bytes, and
    /// the discarded unread remainder counts as consumed (replenishing
    /// the window) exactly once.
    #[test]
    fn reset_stream_charges_connection_flow_control() {
        let our = TransportParameters {
            initial_max_data: Some(100),
            initial_max_stream_data_bidi_local: Some(1 << 20),
            initial_max_stream_data_bidi_remote: Some(1 << 20),
            initial_max_stream_data_uni: Some(1 << 20),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 20, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        // 30 bytes arrive; the app reads 20 of them.
        s.on_stream(0, 0, false, &[0u8; 30]).expect("recv");
        let mut buf = [0u8; 20];
        let (n, _) = s.read(StreamId(0), &mut buf).expect("read");
        assert_eq!(n, 20);
        assert_eq!(s.conn_recv_used, 30);
        assert_eq!(s.conn_consumed, 20);
        // RESET_STREAM with final_size 80: charges the 50-byte delta
        // above the prior high offset against conn credit, and counts
        // the 60 never-to-be-read bytes (80 - 20 read) as consumed.
        s.on_reset(0, 9, 80).expect("reset");
        assert_eq!(s.conn_recv_used, 80);
        assert_eq!(s.stream_high_offset.get(&0).copied(), Some(80));
        assert_eq!(s.conn_consumed, 80);
        // Consumption crossed the hysteresis threshold → fresh MAX_DATA.
        assert!(s.max_data_pending);
        assert_eq!(s.conn_recv_max, 180);
        // Duplicate RESET_STREAM: fully idempotent, no double charge.
        s.on_reset(0, 9, 80).expect("dup reset");
        assert_eq!(s.conn_recv_used, 80);
        assert_eq!(s.conn_consumed, 80);
        // The discarded bytes can never be read back (no double count).
        let (n, _) = s.read(StreamId(0), &mut buf).expect("post-reset read");
        assert_eq!(n, 0);
        assert_eq!(s.conn_consumed, 80);
    }

    /// L-3 — RFC 9000 §4.1: bytes that arrive AFTER we send STOP_SENDING
    /// are silently discarded by `RecvStream::on_data`, but the
    /// connection-level credit charged for them must still be returned
    /// (counted as consumed) so the connection window is not leaked. A
    /// peer that keeps sending after STOP_SENDING without ever resetting
    /// must not be able to exhaust connection-level flow control.
    #[test]
    fn stop_sending_discarded_bytes_replenish_connection_credit() {
        let our = TransportParameters {
            initial_max_data: Some(100),
            initial_max_stream_data_bidi_local: Some(1 << 20),
            initial_max_stream_data_bidi_remote: Some(1 << 20),
            initial_max_stream_data_uni: Some(1 << 20),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 20, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);

        // 20 bytes arrive; charged to conn credit.
        s.on_stream(0, 0, false, &[0u8; 20]).expect("recv");
        assert_eq!(s.conn_recv_used, 20);
        assert_eq!(s.conn_consumed, 0);

        // The application sends STOP_SENDING on the stream.
        s.stop_sending(StreamId(0), 7).expect("stop_sending");

        // More bytes keep arriving. They are discarded by on_data, but
        // the high-water charge must be returned as consumed.
        s.on_stream(0, 20, false, &[0u8; 40])
            .expect("post-stop recv");
        assert_eq!(s.conn_recv_used, 60, "high-water still charged");
        assert_eq!(
            s.conn_consumed, 40,
            "discarded post-STOP_SENDING bytes counted as consumed"
        );

        // Keep flooding — every discarded byte is credited, so the
        // window never leaks no matter how much the peer sends.
        s.on_stream(0, 60, false, &[0u8; 39])
            .expect("more post-stop recv");
        assert_eq!(s.conn_recv_used, 99);
        assert_eq!(s.conn_consumed, 79);

        // Retransmits of already-charged bytes credit nothing (no
        // double-count).
        s.on_stream(0, 0, false, &[0u8; 50]).expect("retransmit");
        assert_eq!(s.conn_recv_used, 99, "no re-charge on retransmit");
        assert_eq!(s.conn_consumed, 79, "no double credit on retransmit");

        // A later RESET_STREAM (final_size 99) must credit only the
        // not-yet-credited remainder (here: 0, all already consumed),
        // never double-counting the discarded bytes.
        s.on_reset(0, 7, 99).expect("reset");
        assert_eq!(s.conn_recv_used, 99);
        assert_eq!(
            s.conn_consumed, 99,
            "reset credits only the uncredited remainder"
        );
    }

    /// L-3 companion — STOP_SENDING followed by a RESET_STREAM that
    /// declares MORE bytes than were ever delivered. The reset's extra
    /// bytes are credited once; the already-discarded bytes are not
    /// re-credited.
    #[test]
    fn stop_sending_then_reset_with_larger_final_size() {
        let our = TransportParameters {
            initial_max_data: Some(1000),
            initial_max_stream_data_bidi_local: Some(1 << 20),
            initial_max_stream_data_bidi_remote: Some(1 << 20),
            initial_max_stream_data_uni: Some(1 << 20),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 20, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);

        s.on_stream(0, 0, false, &[0u8; 30]).expect("recv");
        s.stop_sending(StreamId(0), 7).expect("stop_sending");
        s.on_stream(0, 30, false, &[0u8; 20])
            .expect("post-stop recv");
        // 50 charged, 20 discarded+credited.
        assert_eq!(s.conn_recv_used, 50);
        assert_eq!(s.conn_consumed, 20);

        // Reset declares final_size 80 (30 bytes beyond what we saw).
        s.on_reset(0, 7, 80).expect("reset");
        // conn_recv_used charges the 30-byte high-water delta (50 -> 80).
        assert_eq!(s.conn_recv_used, 80);
        // conn_consumed: 80 - conn_fc_credited(20) = 60 more, total 80.
        assert_eq!(s.conn_consumed, 80, "no double count, no leak");
    }

    /// A RESET_STREAM whose final size overflows our MAX_DATA is a
    /// FLOW_CONTROL_ERROR, with no partial state mutation.
    #[test]
    fn reset_stream_final_size_overflow_rejected() {
        let our = TransportParameters {
            initial_max_data: Some(100),
            initial_max_stream_data_bidi_local: Some(1 << 20),
            initial_max_stream_data_bidi_remote: Some(1 << 20),
            initial_max_stream_data_uni: Some(1 << 20),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 20, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(0, 0, false, &[0u8; 30]).expect("recv");
        let err = s.on_reset(0, 9, 150);
        assert!(err.is_err(), "final_size past MAX_DATA must be rejected");
        assert_eq!(s.conn_recv_used, 30, "no partial charge");
        assert_eq!(s.conn_consumed, 0);
        assert_eq!(s.stream_high_offset.get(&0).copied(), Some(30));
    }

    /// A RESET_STREAM declaring a final size below the stream's
    /// observed high offset is a FINAL_SIZE_ERROR.
    #[test]
    fn reset_stream_final_size_below_high_offset_rejected() {
        let our = params_with(1 << 20, 1 << 20, 10);
        let peer = params_with(1 << 20, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(0, 0, false, &[0u8; 30]).expect("recv");
        assert!(s.on_reset(0, 9, 20).is_err());
    }

    /// Lost-credit recovery: a DATA_BLOCKED / STREAM_DATA_BLOCKED at a
    /// limit below what we already granted re-queues the (evidently
    /// lost) MAX_DATA / MAX_STREAM_DATA announcement.
    #[test]
    fn blocked_frames_requeue_lost_credit() {
        let our = params_with(100, 100, 10);
        let peer = params_with(1 << 20, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(0, 0, false, &[0u8; 100]).expect("recv");
        let mut buf = [0u8; 100];
        let _ = s.read(StreamId(0), &mut buf).expect("read");
        // Drain the queued credit frames (pretend they were sent —
        // and then lost on the wire).
        while s.pop_frame(256).is_some() {}
        assert!(!s.max_data_pending);
        // The peer reports being blocked at the OLD limits.
        s.on_data_blocked(100);
        assert!(s.max_data_pending, "lost MAX_DATA must be re-queued");
        s.on_stream_data_blocked(0, 100).expect("sdb");
        let recv = s.map.get(&0).unwrap().recv.as_ref().unwrap();
        assert!(
            recv.max_data_pending,
            "lost MAX_STREAM_DATA must be re-queued"
        );
        // But a report at the CURRENT limit re-queues nothing.
        while s.pop_frame(256).is_some() {}
        s.on_data_blocked(s.conn_recv_max);
        assert!(!s.max_data_pending);
    }

    /// Pops every queued frame, returning them.
    fn pop_all(s: &mut Streams) -> Vec<PoppedFrame> {
        let mut out = Vec::new();
        while let Some(f) = s.pop_frame(256) {
            out.push(f);
        }
        out
    }

    /// RFC 9000 §13.3 — the packet carrying our latest MAX_STREAM_DATA /
    /// MAX_DATA was lost: the credit is queued again, at its current value.
    /// This is the receiver-side half of the deadlock the interop matrix
    /// hit: the peer had filled the window and reported STREAM_DATA_BLOCKED
    /// *before* fresh credit existed, so nothing would ever prompt a
    /// resend once the one packet carrying the credit was dropped.
    #[test]
    fn lost_credit_frames_are_sent_again() {
        let our = params_with(100, 100, 10);
        let peer = params_with(1 << 20, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(0, 0, false, &[0u8; 100]).expect("recv");
        let mut buf = [0u8; 100];
        let _ = s.read(StreamId(0), &mut buf).expect("read");
        let sent = pop_all(&mut s);
        let max_data = sent
            .iter()
            .find_map(|f| {
                f.control_hint()
                    .filter(|h| matches!(h, ControlHint::MaxData(_)))
            })
            .expect("MAX_DATA was queued");
        let max_stream_data = sent
            .iter()
            .find_map(|f| {
                f.control_hint()
                    .filter(|h| matches!(h, ControlHint::MaxStreamData { .. }))
            })
            .expect("MAX_STREAM_DATA was queued");
        assert!(pop_all(&mut s).is_empty(), "nothing else queued");

        // The packet was lost: both frames come back with the same values.
        s.on_control_lost(max_data);
        s.on_control_lost(max_stream_data);
        let again = pop_all(&mut s);
        let hints: Vec<ControlHint> = again.iter().filter_map(|f| f.control_hint()).collect();
        assert!(hints.contains(&max_data), "MAX_DATA re-sent: {hints:?}");
        assert!(
            hints.contains(&max_stream_data),
            "MAX_STREAM_DATA re-sent: {hints:?}"
        );
        assert!(pop_all(&mut s).is_empty());

        // A stale loss — a newer announcement has gone out since — re-sends
        // nothing: the newer frame supersedes it.
        let ControlHint::MaxData(old_limit) = max_data else {
            unreachable!()
        };
        s.on_control_lost(ControlHint::MaxData(old_limit - 1));
        s.on_control_lost(ControlHint::MaxStreamData {
            id: 0,
            limit: old_limit - 1,
        });
        assert!(
            pop_all(&mut s).is_empty(),
            "a superseded value is not re-sent"
        );

        // Nor is stream credit for a stream whose final size is known: the
        // peer cannot send past it, so no more credit is ever needed.
        s.on_stream(0, 100, true, b"").expect("fin");
        let recv = s.map.get(&0).unwrap().recv.as_ref().unwrap();
        let current = ControlHint::MaxStreamData {
            id: 0,
            limit: recv.max_data_announced,
        };
        s.on_control_lost(current);
        assert!(
            pop_all(&mut s).is_empty(),
            "no credit for a size-known stream"
        );
    }

    /// RFC 9000 §13.3 — MAX_STREAMS is re-sent on loss while it is still
    /// the latest announcement; a `*_BLOCKED` frame only while we are still
    /// blocked at that limit.
    #[test]
    fn lost_max_streams_and_blocked_frames_are_sent_again_while_relevant() {
        let our = params_with(1 << 16, 1 << 20, 2);
        let peer = params_with(1 << 16, 1 << 20, 1);
        let mut s = Streams::new(Role::Client, &our, &peer);
        // MAX_STREAMS: the peer's uni streams 3 and 7 complete, which grows
        // the limit we announce.
        let mut buf = [0u8; 8];
        for id in [3, 7] {
            s.on_stream(id, 0, true, b"x").expect("peer uni");
            let _ = s.read(StreamId(id), &mut buf).expect("read");
        }
        let sent = pop_all(&mut s);
        let max_streams = sent
            .iter()
            .find_map(|f| {
                f.control_hint()
                    .filter(|h| matches!(h, ControlHint::MaxStreams { .. }))
            })
            .expect("MAX_STREAMS was queued");
        s.on_control_lost(max_streams);
        let hints: Vec<ControlHint> = pop_all(&mut s)
            .iter()
            .filter_map(|f| f.control_hint())
            .collect();
        assert_eq!(hints, alloc::vec![max_streams], "MAX_STREAMS re-sent");

        // STREAMS_BLOCKED: we may open one uni stream; the second is refused.
        s.open_uni().expect("first uni");
        assert!(s.open_uni().is_err(), "second uni is over the limit");
        let sent = pop_all(&mut s);
        let blocked = sent
            .iter()
            .find_map(|f| {
                f.control_hint()
                    .filter(|h| matches!(h, ControlHint::StreamsBlocked { .. }))
            })
            .expect("STREAMS_BLOCKED was queued");
        s.on_control_lost(blocked);
        let hints: Vec<ControlHint> = pop_all(&mut s)
            .iter()
            .filter_map(|f| f.control_hint())
            .collect();
        assert_eq!(
            hints,
            alloc::vec![blocked],
            "STREAMS_BLOCKED re-sent while blocked"
        );
        // Once the peer raises the limit, the lost frame is moot.
        s.on_max_streams(StreamDir::Uni, 8);
        s.on_control_lost(blocked);
        assert!(pop_all(&mut s).is_empty(), "not blocked any more");

        // STREAM_DATA_BLOCKED, same rule: the peer's stream limit (100) is
        // hit first.
        let our = params_with(1 << 16, 1 << 20, 4);
        let peer = params_with(100, 1000, 4);
        let mut s = Streams::new(Role::Client, &our, &peer);
        let id = s.open_bidi().expect("bidi");
        assert_eq!(s.write(id, &[0u8; 200]).expect("write"), 100);
        let sent = pop_all(&mut s);
        let sdb = sent
            .iter()
            .find_map(|f| {
                f.control_hint()
                    .filter(|h| matches!(h, ControlHint::StreamDataBlocked { .. }))
            })
            .expect("STREAM_DATA_BLOCKED was queued");
        s.on_control_lost(sdb);
        let hints: Vec<ControlHint> = pop_all(&mut s)
            .iter()
            .filter_map(|f| f.control_hint())
            .collect();
        assert_eq!(hints, alloc::vec![sdb], "STREAM_DATA_BLOCKED re-sent");
        s.on_max_stream_data(id.0, 1000).expect("credit");
        s.on_control_lost(sdb);
        assert!(pop_all(&mut s).is_empty(), "not blocked any more");

        // DATA_BLOCKED: the peer's connection limit (100) is hit first.
        let peer = params_with(1000, 100, 4);
        let mut s = Streams::new(Role::Client, &our, &peer);
        let id = s.open_bidi().expect("bidi");
        assert_eq!(s.write(id, &[0u8; 200]).expect("write"), 100);
        let sent = pop_all(&mut s);
        let db = sent
            .iter()
            .find_map(|f| {
                f.control_hint()
                    .filter(|h| matches!(h, ControlHint::DataBlocked(_)))
            })
            .expect("DATA_BLOCKED was queued");
        s.on_control_lost(db);
        let hints: Vec<ControlHint> = pop_all(&mut s)
            .iter()
            .filter_map(|f| f.control_hint())
            .collect();
        assert_eq!(hints, alloc::vec![db], "DATA_BLOCKED re-sent");
        s.on_max_data(1000);
        s.on_control_lost(db);
        assert!(pop_all(&mut s).is_empty(), "not blocked any more");
    }

    /// `on_packets_lost` hands each stream its lost ranges as one batch.
    /// The outcome must be what handling every hint of every lost packet in
    /// turn produces: the same retransmit queues, the same in-flight sets,
    /// the same order of streams in the ready queue (control hints
    /// included), and so the same frames on the wire afterwards.
    #[test]
    fn batched_loss_matches_per_hint_handling() {
        use crate::quic::loss::{StreamHint, StreamHints};
        use core::time::Duration;

        // Three streams with data in flight in small interleaved frames,
        // one of them blocked on stream credit; every frame popped is
        // recorded into "packets" of up to three frames.
        fn scenario() -> (Streams, Vec<SentPacket>) {
            let our = params_with(1 << 16, 1 << 20, 8);
            let peer = params_with(4000, 1 << 20, 8);
            let mut s = Streams::new(Role::Server, &our, &peer);
            let ids: Vec<StreamId> = (0..3).map(|_| s.open_bidi().expect("open")).collect();
            let data = [0x5au8; 6000];
            for (i, id) in ids.iter().enumerate() {
                // The first stream wants more than its 4000-byte window.
                let want = if i == 0 { 6000 } else { 2500 + i * 300 };
                let _ = s.write(*id, &data[..want]).expect("write");
            }
            s.finish(ids[2]).expect("finish");
            let mut packets: Vec<SentPacket> = Vec::new();
            let mut frames_in_packet = 0;
            while let Some(f) = s.pop_frame(48) {
                if frames_in_packet == 0 {
                    packets.push(SentPacket {
                        pn: packets.len() as u64,
                        sent_bytes: 100,
                        ack_eliciting: true,
                        in_flight: true,
                        time_sent: Duration::ZERO,
                        retransmit_hint: Vec::new(),
                        stream_hints: StreamHints::new(),
                        control_hints: Vec::new(),
                        cid_hints: Default::default(),
                        handshake_done: false,
                    });
                }
                let pkt = packets.last_mut().unwrap();
                match f {
                    PoppedFrame::Stream {
                        id,
                        offset,
                        len,
                        fin,
                    } => pkt.stream_hints.push(StreamHint {
                        id,
                        offset,
                        length: len,
                        fin,
                    }),
                    other => pkt
                        .control_hints
                        .push(other.control_hint().expect("a control frame")),
                }
                frames_in_packet = (frames_in_packet + 1) % 3;
            }
            assert!(packets.len() > 60, "{} packets", packets.len());
            assert!(
                packets.iter().any(|p| !p.control_hints.is_empty()),
                "a STREAM_DATA_BLOCKED went out"
            );
            (s, packets)
        }

        fn state(s: &mut Streams) -> alloc::string::String {
            let mut out = alloc::format!("{:?}", s.ready_to_send);
            for (id, st) in s.map.iter() {
                let send = st.send.as_ref().expect("bidi");
                out += &alloc::format!(
                    "\n{id}: rtx {:?} sent {:?} blocked {:?}",
                    send.rtx_queue
                        .iter()
                        .map(|c| (c.0, c.1.len(), c.2))
                        .collect::<Vec<_>>(),
                    send.sent_chunks
                        .iter()
                        .map(|c| (c.0, c.1.len(), c.2))
                        .collect::<Vec<_>>(),
                    send.blocked_at,
                );
            }
            // And what goes on the wire next.
            while let Some(f) = s.pop_frame(200) {
                out += &alloc::format!("\n{f:?}");
            }
            out
        }

        // Several loss patterns: everything, in send order and reversed
        // (which also leaves the in-flight sets unsorted for the next
        // round); a first small loss that is retransmitted, then the rest.
        for pattern in 0..4 {
            let (mut batched, packets) = scenario();
            let (mut one_by_one, _) = scenario();
            let mut rounds: Vec<Vec<SentPacket>> = Vec::new();
            match pattern {
                0 => rounds.push(packets.clone()),
                1 => rounds.push(packets.iter().rev().cloned().collect()),
                2 => {
                    rounds.push(packets[3..6].to_vec());
                    let mut rest: Vec<SentPacket> = packets[..3].to_vec();
                    rest.extend_from_slice(&packets[6..]);
                    // The first three packets' hints again: stale by now.
                    rest.extend_from_slice(&packets[3..6]);
                    rounds.push(rest);
                }
                _ => {
                    rounds.push(packets.iter().step_by(2).cloned().collect());
                    rounds.push(packets.iter().skip(1).step_by(2).rev().cloned().collect());
                }
            }
            let last = rounds.len() - 1;
            for (i, lost) in rounds.iter().enumerate() {
                batched.on_packets_lost(lost);
                for pkt in lost {
                    for h in &pkt.stream_hints {
                        one_by_one.on_chunk_lost(h.id, h.offset, h.length, h.fin);
                    }
                    for &h in &pkt.control_hints {
                        one_by_one.on_control_lost(h);
                    }
                }
                if i != last {
                    // Send a little of what was queued again, so the next
                    // round meets in-flight sets that are out of order.
                    for s in [&mut batched, &mut one_by_one] {
                        for _ in 0..4 {
                            let _ = s.pop_frame(48);
                        }
                    }
                }
            }
            let (a, b) = (state(&mut batched), state(&mut one_by_one));
            assert!(
                a.contains("rtx [("),
                "pattern {pattern}: something was lost"
            );
            assert_eq!(a, b, "pattern {pattern}");
        }
    }

    /// RFC 9000 §3.1 / §13.3 — a RESET_STREAM is retransmitted until it is
    /// acknowledged, and the stream is only retired once it is (`Reset
    /// Recvd`); STOP_SENDING is re-sent while the peer is still sending.
    #[test]
    fn lost_reset_stream_and_stop_sending_are_sent_again() {
        let our = params_with(1 << 16, 1 << 20, 4);
        let peer = params_with(1 << 16, 1 << 20, 4);
        let mut s = Streams::new(Role::Server, &our, &peer);
        // Peer bidi stream 0 arrives complete; we read it and reset our
        // half — the stream then only awaits the RESET_STREAM's fate.
        s.on_stream(0, 0, true, b"hi").expect("recv");
        let mut buf = [0u8; 8];
        let _ = s.read(StreamId(0), &mut buf).expect("read");
        s.reset(StreamId(0), 9).expect("reset");
        let sent = pop_all(&mut s);
        let reset = sent
            .iter()
            .find_map(|f| {
                f.control_hint()
                    .filter(|h| matches!(h, ControlHint::ResetStream { .. }))
            })
            .expect("RESET_STREAM was queued");
        assert!(
            s.map.contains_key(&0),
            "the stream waits for the RESET_STREAM to be acknowledged"
        );
        s.on_control_lost(reset);
        let hints: Vec<ControlHint> = pop_all(&mut s)
            .iter()
            .filter_map(|f| f.control_hint())
            .collect();
        assert_eq!(hints, alloc::vec![reset], "RESET_STREAM re-sent");
        s.on_control_acked(reset);
        assert!(
            !s.map.contains_key(&0),
            "acknowledged: Reset Recvd, retired"
        );
        // A stale loss for a retired stream is ignored.
        s.on_control_lost(reset);
        assert!(pop_all(&mut s).is_empty());

        // STOP_SENDING on a stream the peer is still sending on.
        s.on_stream(4, 0, false, b"hi").expect("recv");
        s.stop_sending(StreamId(4), 5).expect("stop");
        let sent = pop_all(&mut s);
        let stop = sent
            .iter()
            .find_map(|f| {
                f.control_hint()
                    .filter(|h| matches!(h, ControlHint::StopSending { .. }))
            })
            .expect("STOP_SENDING was queued");
        s.on_control_lost(stop);
        let hints: Vec<ControlHint> = pop_all(&mut s)
            .iter()
            .filter_map(|f| f.control_hint())
            .collect();
        assert_eq!(hints, alloc::vec![stop], "STOP_SENDING re-sent");
        // Once the peer resets the stream, it is moot.
        s.on_reset(4, 5, 2).expect("peer reset");
        s.on_control_lost(stop);
        assert!(
            pop_all(&mut s).is_empty(),
            "no STOP_SENDING after the peer's reset"
        );
    }

    // QUIC-3 — RFC 9000 §4.1: conn-level FC must be charged on receipt
    // of every STREAM frame's high-water-mark advance, regardless of
    // whether the per-stream admission step succeeds.

    /// A STREAM frame for a peer-initiated id that's *within* limits but
    /// whose high-water-mark advances must charge `conn_recv_used`
    /// proportionally to the frame's high-water rather than to the
    /// stream's contiguous progress.
    #[test]
    fn quic3_conn_fc_charges_on_high_offset_not_contig() {
        let our = TransportParameters {
            initial_max_data: Some(1 << 20),
            initial_max_stream_data_bidi_local: Some(1 << 16),
            initial_max_stream_data_bidi_remote: Some(1 << 16),
            initial_max_stream_data_uni: Some(1 << 16),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 16, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        // Client-initiated bidi id=0. Send an *out-of-order* fragment
        // [1000, 1100). Contiguous progress is still 0 (the [0, 1000)
        // gap hasn't filled), but conn-level FC must reflect 1100 bytes
        // of high-water reservation.
        s.on_stream(0, 1000, false, &[0u8; 100]).expect("recv");
        assert_eq!(
            s.conn_recv_used, 1100,
            "conn_recv_used must reflect high-water mark"
        );
        assert_eq!(s.stream_high_offset.get(&0).copied(), Some(1100));
    }

    /// A STREAM frame for a stream id that exceeds the negotiated
    /// stream limit (would fail `ensure_remote_stream_exists`) must NOT
    /// have already silently charged conn-level credit. The FC charge
    /// runs first, then admission; if admission fails we propagate
    /// the error but the credit IS charged (so the peer cannot probe
    /// gaps).
    ///
    /// More importantly: a duplicate frame on a never-admitted stream
    /// must not charge twice. We verify the high-water-mark dedup.
    #[test]
    fn quic3_conn_fc_charge_is_idempotent_on_retransmit() {
        let our = TransportParameters {
            initial_max_data: Some(1 << 20),
            initial_max_stream_data_bidi_local: Some(1 << 16),
            initial_max_stream_data_bidi_remote: Some(1 << 16),
            initial_max_stream_data_uni: Some(1 << 16),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 16, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        // Two non-overlapping in-order chunks.
        s.on_stream(0, 0, false, &[0u8; 100]).expect("r1");
        s.on_stream(0, 100, false, &[0u8; 50]).expect("r2");
        assert_eq!(s.conn_recv_used, 150);
        // Replay the FIRST chunk. Conn-level credit must not bump.
        let before = s.conn_recv_used;
        s.on_stream(0, 0, false, &[0u8; 100]).expect("replay");
        assert_eq!(s.conn_recv_used, before, "replay must not re-charge");
    }

    /// If a STREAM frame's high-water advance would push
    /// `conn_recv_used` above `conn_recv_max`, the frame must be
    /// rejected as a FLOW_CONTROL_ERROR.
    #[test]
    fn quic3_conn_fc_overflow_rejects_frame() {
        let our = TransportParameters {
            // Connection-level cap of 50 bytes.
            initial_max_data: Some(50),
            initial_max_stream_data_bidi_local: Some(1 << 16),
            initial_max_stream_data_bidi_remote: Some(1 << 16),
            initial_max_stream_data_uni: Some(1 << 16),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 16, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        let before = s.conn_recv_used;
        let err = s.on_stream(0, 0, false, &[0u8; 100]);
        assert!(err.is_err(), "must reject frame that overflows MAX_DATA");
        // No partial-state mutation: the high-water map and the credit
        // counter must remain at the pre-frame snapshot.
        assert_eq!(s.conn_recv_used, before);
        assert!(s.stream_high_offset.is_empty());
    }

    /// RFC 9000 §4.1 — connection-level flow-control credit must not be
    /// charged for a frame the stream layer goes on to reject. The charge
    /// (and the stream's high-water mark) used to be committed *before*
    /// `RecvStream::on_data` ran, so a frame refused for a per-stream
    /// flow-control or final-size violation still moved `conn_recv_used`.
    #[test]
    fn rejected_stream_frame_does_not_charge_conn_fc() {
        let our = TransportParameters {
            initial_max_data: Some(1 << 20),
            // Tiny per-stream window; the connection-level one is huge.
            initial_max_stream_data_bidi_local: Some(16),
            initial_max_stream_data_bidi_remote: Some(16),
            initial_max_stream_data_uni: Some(16),
            initial_max_streams_bidi: Some(10),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 16, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        let before = s.conn_recv_used;
        // 100 bytes blows the 16-byte per-stream window.
        assert_eq!(
            s.on_stream(0, 0, false, &[0u8; 100]),
            Err(StreamError::FlowControl)
        );
        assert_eq!(
            s.conn_recv_used, before,
            "a rejected frame must not charge connection-level credit"
        );
        assert!(
            !s.stream_high_offset.contains_key(&0),
            "nor move the stream's high-water mark"
        );

        // Same for a final-size violation.
        let mut s = Streams::new(Role::Server, &our, &peer);
        s.on_stream(0, 0, false, &[0u8; 8]).expect("in-window data");
        let before = s.conn_recv_used;
        assert_eq!(
            s.on_stream(0, 0, true, &[0u8; 2]),
            Err(StreamError::FinalSize),
            "a FIN below data already received is a FINAL_SIZE_ERROR"
        );
        assert_eq!(s.conn_recv_used, before);
    }

    /// A STREAM frame on a peer-initiated stream ID that exceeds the
    /// advertised stream limit (STREAM_LIMIT_ERROR) must be rejected
    /// WITHOUT charging connection-level flow-control credit or
    /// recording a high-water mark — admission runs before the FC
    /// charge.
    #[test]
    fn stream_limit_violation_does_not_charge_conn_fc() {
        let our = TransportParameters {
            initial_max_data: Some(1 << 20),
            initial_max_stream_data_bidi_local: Some(1 << 16),
            initial_max_stream_data_bidi_remote: Some(1 << 16),
            initial_max_stream_data_uni: Some(1 << 16),
            // Only ONE client-initiated bidi stream permitted (number 1,
            // i.e. stream id 0). Id 4 is stream number 2 → over limit.
            initial_max_streams_bidi: Some(1),
            initial_max_streams_uni: Some(3),
            ..TransportParameters::default()
        };
        let peer = params_with(1 << 16, 1 << 20, 10);
        let mut s = Streams::new(Role::Server, &our, &peer);
        let before = s.conn_recv_used;
        let err = s.on_stream(4, 0, false, &[0u8; 100]);
        assert_eq!(
            err,
            Err(StreamError::StreamLimit),
            "must reject stream over STREAM_LIMIT"
        );
        assert_eq!(s.conn_recv_used, before, "conn FC must not be charged");
        assert!(
            !s.stream_high_offset.contains_key(&4),
            "no high-water for the rejected stream"
        );
    }
}
