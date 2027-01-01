//! DTLS handshake fragmentation and reassembly (RFC 6347 §4.2.2).
//!
//! Whereas TLS handshake messages carry only `Type(1) ‖ Length(3) ‖ body`,
//! the DTLS handshake header inserts the message sequence number plus a
//! per-fragment offset and length so that an oversized message can be split
//! across multiple records and reassembled out of order at the receiver:
//!
//! ```text
//! struct {
//!     HandshakeType type;             //  1 byte
//!     uint24 length;                  //  3 bytes — full message length
//!     uint16 message_seq;             //  2 bytes — per-direction counter
//!     uint24 fragment_offset;         //  3 bytes
//!     uint24 fragment_length;         //  3 bytes
//!     opaque body[fragment_length];
//! } Handshake;
//! ```
//!
//! Total header = 12 bytes.
//!
//! The reassembler buffers fragments by `message_seq` and emits a complete
//! message body once *all* bytes of the next-expected message have arrived.
//! Duplicate fragments are idempotent (no panic, no corruption). A fragment
//! whose `offset + length` exceeds the message's claimed `length` is a
//! protocol violation and yields [`Error::Decode`] at parse time.
//!
//! Consumed by the DTLS client / server state machines.

use crate::tls::Error;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Fixed DTLS handshake header length: 12 bytes.
pub(crate) const HEADER_LEN: usize = 12;

/// Upper bound on a peer-supplied `message_seq` the server is willing to
/// "catch up" to when seeding a reassembler from a ClientHello. The DTLS
/// `message_seq` field is 16-bit, but a legitimate first/second ClientHello
/// only ever uses seq 0 (no HRR) or 1 (after a cookie-HRR or group-HRR).
/// Allowing an arbitrary value lets an attacker — even on the pre-cookie,
/// epoch-0, unauthenticated path — force up to 65 535 allocate/serialize/
/// parse/feed cycles per record (a CPU/allocation DoS). Cap it well above
/// any legitimate value but far below the 16-bit ceiling. Mirrors the spirit
/// of `MAX_IN_PROGRESS`.
pub(crate) const MAX_HS_MSG_SEQ: u16 = 8;

/// One incoming handshake fragment, borrowed from the record fragment.
pub(crate) struct HandshakeFragment<'a> {
    pub(crate) msg_type: u8,
    pub(crate) total_length: u32,
    pub(crate) message_seq: u16,
    pub(crate) fragment_offset: u32,
    pub(crate) fragment: &'a [u8],
    /// Total bytes consumed from the input (header + fragment body). Lets
    /// the caller iterate over multiple concatenated handshake fragments
    /// inside a single record (RFC 6347 §4.2.3 permits this).
    pub(crate) len: usize,
}

/// Parses the next DTLS handshake fragment from the front of `buf`.
///
/// The fragment header is fixed-width; the `fragment_length` field selects
/// the trailing body. Buffers shorter than the claimed fragment length, or
/// whose offset/length exceeds the total message length, yield
/// [`Error::Decode`].
pub(crate) fn read_fragment(buf: &[u8]) -> Result<HandshakeFragment<'_>, Error> {
    if buf.len() < HEADER_LEN {
        return Err(Error::Decode);
    }
    let msg_type = buf[0];
    let total_length = u24_be(&buf[1..4]);
    let message_seq = u16::from_be_bytes([buf[4], buf[5]]);
    let fragment_offset = u24_be(&buf[6..9]);
    let fragment_length = u24_be(&buf[9..12]);

    let body_len = fragment_length as usize;
    let end_in_buf = HEADER_LEN.checked_add(body_len).ok_or(Error::Decode)?;
    if end_in_buf > buf.len() {
        return Err(Error::Decode);
    }
    // Detect `offset + length > total_length` without overflow.
    let end = (fragment_offset as u64) + (fragment_length as u64);
    if end > total_length as u64 {
        return Err(Error::Decode);
    }
    Ok(HandshakeFragment {
        msg_type,
        total_length,
        message_seq,
        fragment_offset,
        fragment: &buf[HEADER_LEN..end_in_buf],
        len: end_in_buf,
    })
}

/// Writes one full handshake message (or several fragments thereof) to
/// `out`, each fragment prefixed with the 12-byte DTLS handshake header.
///
/// `max_fragment_size` bounds the body-bytes-per-fragment; the resulting
/// records still need to be wrapped by [`super::record::write_record`]. A
/// `max_fragment_size` of zero or larger than the message produces exactly
/// one fragment.
pub(crate) fn write_message(
    out: &mut Vec<u8>,
    msg_type: u8,
    message_seq: u16,
    full_message_body: &[u8],
    max_fragment_size: usize,
) {
    let total = full_message_body.len();
    debug_assert!(
        total <= 0xFF_FFFF,
        "handshake message exceeds the 24-bit length field",
    );

    // Single fragment if no chunking is requested or the body fits whole.
    let chunk = if max_fragment_size == 0 || max_fragment_size >= total {
        total.max(1)
    } else {
        max_fragment_size
    };

    if total == 0 {
        // Empty body (e.g. ServerHelloDone). Emit one zero-length fragment.
        write_fragment_header(out, msg_type, total as u32, message_seq, 0, 0);
        return;
    }

    let mut offset = 0usize;
    while offset < total {
        let n = core::cmp::min(chunk, total - offset);
        write_fragment_header(
            out,
            msg_type,
            total as u32,
            message_seq,
            offset as u32,
            n as u32,
        );
        out.extend_from_slice(&full_message_body[offset..offset + n]);
        offset += n;
    }
}

/// A handshake message as the DTLS 1.2 transcript hashes it (RFC 6347
/// §4.2.6): the 12-byte DTLS handshake header — `message_seq` included,
/// `fragment_offset` 0 and `fragment_length` equal to the length, "as if
/// each handshake message had been sent as a single fragment" — followed by
/// the body. This is the input to the Finished `verify_data` and to the
/// RFC 7627 `session_hash`. DTLS 1.3 differs (RFC 9147 §5.2 hashes the
/// TLS-shaped 4-byte header); this helper is for the 1.2 engines only.
pub(crate) fn transcript_message(msg_type: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    write_fragment_header(
        &mut out,
        msg_type,
        body.len() as u32,
        message_seq,
        0,
        body.len() as u32,
    );
    out.extend_from_slice(body);
    out
}

/// Like [`write_message`], but returns each fragment (12-byte header +
/// chunk) as its own buffer so the caller can frame every fragment into
/// its own record and datagram — a handshake message larger than the path
/// MTU must be split *across* datagrams, not merely fragmented inside one
/// record (RFC 9147 §4.4 / RFC 6347 §4.1.1). A `max_fragment_size` of
/// zero, or one larger than the body, yields exactly one fragment.
pub(crate) fn write_fragments(
    msg_type: u8,
    message_seq: u16,
    full_message_body: &[u8],
    max_fragment_size: usize,
) -> Vec<Vec<u8>> {
    let total = full_message_body.len();
    debug_assert!(
        total <= 0xFF_FFFF,
        "handshake message exceeds the 24-bit length field",
    );
    let chunk = if max_fragment_size == 0 || max_fragment_size >= total {
        total.max(1)
    } else {
        max_fragment_size
    };
    if total == 0 {
        let mut out = Vec::with_capacity(HEADER_LEN);
        write_fragment_header(&mut out, msg_type, 0, message_seq, 0, 0);
        return alloc::vec![out];
    }
    let mut fragments = Vec::with_capacity(total.div_ceil(chunk));
    let mut offset = 0usize;
    while offset < total {
        let n = core::cmp::min(chunk, total - offset);
        let mut out = Vec::with_capacity(HEADER_LEN + n);
        write_fragment_header(
            &mut out,
            msg_type,
            total as u32,
            message_seq,
            offset as u32,
            n as u32,
        );
        out.extend_from_slice(&full_message_body[offset..offset + n]);
        fragments.push(out);
        offset += n;
    }
    fragments
}

/// Key identifying one reassembly candidate.
///
/// Deliberately more than just `message_seq`: a peer (or, on the epoch-0
/// plaintext paths, an off-path spoofer) does not get to pin the
/// `(msg_type, total_length)` pair for a `message_seq` with whichever
/// fragment happens to arrive first. Competing claims for the same
/// `message_seq` coexist as separate candidates and whichever completes
/// first wins; the loser is evicted when the queue head advances. The tuple
/// orders by `message_seq` first, so all candidates for one sequence number
/// form a contiguous `BTreeMap` range.
type CandidateKey = (u16, u8, u32);

/// Partial-message buffer for one [`CandidateKey`].
struct PartialMessage {
    msg_type: u8,
    total_length: u32,
    /// Dense buffer of all message bytes (zero-initialised; sparse writes).
    buf: Vec<u8>,
    /// Per-byte arrival bitmap, packed 64 bits per word. One bit per message
    /// byte (8× smaller than the prior `Vec<bool>`). Mutated only through
    /// [`set_received`] / [`is_received`].
    received: Vec<u64>,
    /// Count of set bits in `received`.
    received_count: u32,
    /// Admission order (from [`Reassembler::admit_counter`]); drives the
    /// FIFO eviction of [`Reassembler::with_fifo_eviction`].
    admitted_at: u64,
}

impl PartialMessage {
    #[inline]
    fn is_received(&self, byte_idx: usize) -> bool {
        let word = byte_idx >> 6;
        let bit = byte_idx & 0x3f;
        match self.received.get(word) {
            Some(w) => (*w >> bit) & 1 != 0,
            None => false,
        }
    }

    /// Returns `true` if this call flipped the bit from 0 to 1 (i.e. it's a
    /// genuinely new byte). Out-of-range indices are no-ops returning `false`.
    #[inline]
    fn set_received(&mut self, byte_idx: usize) -> bool {
        let word = byte_idx >> 6;
        let bit = byte_idx & 0x3f;
        let Some(w) = self.received.get_mut(word) else {
            return false;
        };
        let mask = 1u64 << bit;
        if *w & mask != 0 {
            false
        } else {
            *w |= mask;
            true
        }
    }
}

/// Default upper bound on a single handshake message's `total_length`.
/// RFC 6347 / 9147 don't dictate one, but real-world handshake bodies are
/// well under 256 KiB even with PQC certificate chains and ML-DSA
/// signatures (~50 KB SLH-DSA signatures push the high end). Capping
/// prevents a hostile peer from claiming `total_length = 16 MiB` and
/// triggering a multi-MiB allocation per message_seq.
pub(crate) const MAX_MESSAGE_LEN: u32 = 256 * 1024;

/// Default upper bound on the number of reassembly candidates held in the
/// in-progress map. RFC allows `message_seq` up to 65 535; an attacker
/// emitting one fragment for each would otherwise pin tens of GiB of
/// allocations. Eight concurrent candidates is more than any legitimate
/// handshake flight needs, while still leaving room for a spoofed claim and
/// the genuine message to coexist at the same `message_seq`.
pub(crate) const MAX_IN_PROGRESS: usize = 8;

/// How far ahead of `expected_msg_seq` a fragment's `message_seq` may be
/// before it is refused outright. A legitimate DTLS flight is at most a
/// handful of messages (the largest, the 1.2 server's `ServerHello ..
/// ServerHelloDone`, is four), so any fragment more than this many
/// messages ahead cannot belong to the flight we are waiting for. Without
/// the bound, eight spoofed far-future candidates (`message_seq` 100..107)
/// fill `max_in_progress` and starve the genuine head-of-queue message —
/// `drop_stale_candidates` only ever evicts *below* `expected_msg_seq`.
pub(crate) const MAX_SEQ_AHEAD: u16 = 8;

/// Per-message ceiling for the DTLS 1.2 handshake reassemblers. Their
/// flights travel at epoch 0, in plaintext — the server's `ServerHello ..
/// ServerHelloDone`, the client's `Certificate .. CertificateVerify`, the
/// server's NewSessionTicket — so an off-path spoofer who knows the
/// 4-tuple can claim any `total_length` and have the dense buffer
/// allocated at once; under the defaults eight one-byte fragments pin
/// 2 MiB per handshake. The stream TLS 1.2 engines cap a handshake message
/// at [`MAX_HANDSHAKE_REASSEMBLY`](crate::tls::conn::MAX_HANDSHAKE_REASSEMBLY),
/// so a chain that fits there fits here. Nothing larger than a Finished
/// follows the key switch in DTLS 1.2, so the cap stays for the life of
/// the connection.
pub(crate) const DTLS12_MAX_MESSAGE_LEN: u32 = crate::tls::conn::MAX_HANDSHAKE_REASSEMBLY as u32;

/// `message_seq` lookahead for the DTLS 1.2 server once the cookie exchange
/// is done ([`Reassembler::dtls12_server`]): the client's flight is at most
/// `[Certificate] ClientKeyExchange [CertificateVerify] Finished`, and
/// nothing follows it.
pub(crate) const DTLS12_SERVER_MAX_SEQ_AHEAD: u16 = 4;
/// `message_seq` lookahead for the DTLS 1.2 client
/// ([`Reassembler::dtls12_client`]): the longest server flight is
/// `ServerHello Certificate ServerKeyExchange [CertificateRequest]
/// ServerHelloDone`.
pub(crate) const DTLS12_CLIENT_MAX_SEQ_AHEAD: u16 = 5;
/// Total bytes of reassembly buffers either DTLS 1.2 engine may hold at
/// once: one maximal (`DTLS12_MAX_MESSAGE_LEN`) `Certificate` plus room for
/// the rest of its flight (a `CertificateRequest` naming many CAs is the
/// largest of it, tens of KiB) — instead of `MAX_IN_PROGRESS ×
/// DTLS12_MAX_MESSAGE_LEN` (1 MiB), which eight 25-byte plaintext fragments
/// could claim.
pub(crate) const DTLS12_MAX_BUFFERED: usize = DTLS12_MAX_MESSAGE_LEN as usize + 64 * 1024;

/// Caps for the DTLS 1.3 client while it waits for the ServerHello /
/// HelloRetryRequest — the only messages that reach it at epoch 0, in
/// plaintext. Even a hybrid ML-KEM-1024 key share keeps a ServerHello
/// under 2 KiB, and one genuine candidate plus a few spoofed claims at the
/// same `message_seq` is all the map needs. [`Reassembler::set_limits`]
/// lifts them to the defaults once the handshake keys are installed and
/// every later message is authenticated.
pub(crate) const DTLS13_PLAINTEXT_MAX_MESSAGE_LEN: u32 = 16 * 1024;
pub(crate) const DTLS13_PLAINTEXT_MAX_IN_PROGRESS: usize = 4;

/// `message_seq` lookahead for the DTLS 1.3 server once the cookie
/// exchange is done ([`Reassembler::dtls13_server_post_cookie`]). The
/// client's flights there are at most `[EndOfEarlyData] [Certificate
/// CertificateVerify] Finished` — four messages — and later only
/// `KeyUpdate`, so nothing legitimate is further ahead.
pub(crate) const DTLS13_SERVER_MAX_SEQ_AHEAD: u16 = 4;
/// Candidate cap for the same reassembler: one per message of that flight.
pub(crate) const DTLS13_SERVER_MAX_IN_PROGRESS: usize = 4;
/// Total bytes of reassembly buffers the same reassembler may hold at
/// once: one maximal (`MAX_MESSAGE_LEN`) client `Certificate` chain plus
/// room for the `CertificateVerify` (an SLH-DSA signature is ~50 KB) and
/// `Finished` that follow it — instead of `MAX_IN_PROGRESS ×
/// MAX_MESSAGE_LEN` (2 MiB) per address-validated connection.
pub(crate) const DTLS13_SERVER_MAX_BUFFERED: usize = MAX_MESSAGE_LEN as usize + 64 * 1024;

/// Handshake-message reassembler. Tracks one in-flight reassembly per
/// `(message_seq, msg_type, total_length)` candidate and gates dispatch on
/// the next-expected sequence number.
///
/// Admission rules (all of them memory-DoS / starvation guards against a
/// spoofing peer):
///
/// - `message_seq` must lie in `expected .. expected + MAX_SEQ_AHEAD`;
///   older fragments belong to an already-dispatched message, far-future
///   ones cannot be part of the current flight.
/// - `total_length` is capped at `max_message_len`.
/// - At most `max_in_progress` candidates are buffered. When the budget is
///   exhausted, a fragment for the *head of the queue* (`message_seq ==
///   expected`) evicts the highest-sequence candidate rather than being
///   refused — the head is the only message that can make progress, so
///   it must always be admissible.
pub(crate) struct Reassembler {
    expected_msg_seq: u16,
    in_progress: BTreeMap<CandidateKey, PartialMessage>,
    /// Per-message ceiling on the claimed `total_length`; oversized claims
    /// are dropped before the dense buffer is allocated.
    max_message_len: u32,
    /// Cap on concurrently in-progress reassembly candidates.
    max_in_progress: usize,
    /// How far ahead of `expected_msg_seq` a fragment may be
    /// ([`MAX_SEQ_AHEAD`] unless narrowed).
    max_seq_ahead: u16,
    /// Cap on the summed size of the dense reassembly buffers held at once
    /// (`usize::MAX`, i.e. only `max_in_progress × max_message_len`, unless
    /// narrowed).
    max_buffered: usize,
    /// When `true`, a full map admits a new candidate by evicting the
    /// least-recently admitted one instead of applying the head-of-queue
    /// rule. See [`Self::with_fifo_eviction`].
    fifo_eviction: bool,
    /// Monotonic admission counter stamped on each new candidate.
    admit_counter: u64,
    /// Set whenever `feed` stores bytes it had not seen before; consumed by
    /// [`Self::clear_if_stalled`]. Tells the retransmit path whether the
    /// peer's flight is still trickling in (keep the partials) or has
    /// stopped arriving (drop them).
    progressed: bool,
    /// Consecutive [`Self::clear_if_stalled`] calls that saw no progress.
    stalled_fires: u8,
}

/// Consecutive retransmit-timer fires without a single new byte before the
/// in-progress reassemblies are dropped. Two: one lossy round trip in which
/// the peer's retransmission happened to lose exactly the fragments still
/// missing is common at the loss rates where fragments start to matter, two
/// in a row means the flight has stopped (or was spoofed to begin with).
const STALLED_FIRES_TO_CLEAR: u8 = 2;

impl Reassembler {
    /// Creates a fresh reassembler waiting on `message_seq = 0`, with the
    /// default post-handshake limits (256 KiB per message, 8 in flight).
    /// The engines all size theirs explicitly; tests use the defaults.
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_limits(MAX_MESSAGE_LEN, MAX_IN_PROGRESS)
    }

    /// Creates a reassembler with tighter memory-DoS caps. Used on the
    /// pre-cookie / pre-address-validation paths, where a spoofable peer
    /// must not be able to pin `default_max_message_len ×
    /// default_max_in_progress` (~2 MiB) of eagerly allocated reassembly
    /// buffers with a handful of one-byte fragments.
    pub(crate) fn with_limits(max_message_len: u32, max_in_progress: usize) -> Self {
        Self {
            expected_msg_seq: 0,
            in_progress: BTreeMap::new(),
            max_message_len,
            max_in_progress,
            max_seq_ahead: MAX_SEQ_AHEAD,
            max_buffered: usize::MAX,
            fifo_eviction: false,
            admit_counter: 0,
            progressed: false,
            stalled_fires: 0,
        }
    }

    /// The DTLS 1.3 server's reassembler after the cookie exchange: the
    /// per-message cap stays [`MAX_MESSAGE_LEN`] (a large client
    /// certificate chain must still fit), but the `message_seq` lookahead,
    /// the candidate count and the total buffered bytes are sized to the
    /// client's actual flights (see [`DTLS13_SERVER_MAX_SEQ_AHEAD`],
    /// [`DTLS13_SERVER_MAX_BUFFERED`]) rather than the generic 8 × 256 KiB.
    pub(crate) fn dtls13_server_post_cookie() -> Self {
        let mut r = Self::with_limits(MAX_MESSAGE_LEN, DTLS13_SERVER_MAX_IN_PROGRESS);
        r.max_seq_ahead = DTLS13_SERVER_MAX_SEQ_AHEAD;
        r.max_buffered = DTLS13_SERVER_MAX_BUFFERED;
        r
    }

    /// The DTLS 1.2 server's reassembler after the cookie exchange, sized
    /// to the client's one flight (see [`DTLS12_SERVER_MAX_SEQ_AHEAD`],
    /// [`DTLS12_MAX_BUFFERED`]). The flight arrives in plaintext, so the
    /// candidate count keeps its default: a spoofed claim and the genuine
    /// message must be able to coexist at one `message_seq`.
    pub(crate) fn dtls12_server() -> Self {
        Self::dtls12(DTLS12_SERVER_MAX_SEQ_AHEAD)
    }

    /// The DTLS 1.2 client's reassembler, sized to the server's flights
    /// (see [`DTLS12_CLIENT_MAX_SEQ_AHEAD`], [`DTLS12_MAX_BUFFERED`]).
    pub(crate) fn dtls12_client() -> Self {
        Self::dtls12(DTLS12_CLIENT_MAX_SEQ_AHEAD)
    }

    fn dtls12(max_seq_ahead: u16) -> Self {
        let mut r = Self::with_limits(DTLS12_MAX_MESSAGE_LEN, MAX_IN_PROGRESS);
        r.max_seq_ahead = max_seq_ahead;
        r.max_buffered = DTLS12_MAX_BUFFERED;
        r
    }

    /// Replaces the memory caps in place, keeping `expected_msg_seq` and
    /// whatever is buffered. The DTLS 1.3 client raises its tight
    /// pre-ServerHello caps to the defaults once the handshake keys are in
    /// and the peer's messages are authenticated.
    pub(crate) fn set_limits(&mut self, max_message_len: u32, max_in_progress: usize) {
        self.max_message_len = max_message_len;
        self.max_in_progress = max_in_progress;
    }

    /// Test-only: the bytes of dense reassembly buffers held right now.
    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.in_progress.values().map(|p| p.buf.len()).sum()
    }

    /// Switches the full-map policy to FIFO: a new candidate evicts the
    /// least-recently admitted one.
    ///
    /// For a pure fragment buffer with no meaningful head of queue — the
    /// servers' pre-cookie ClientHello buffer ([`PreCookieBuffer`]), where
    /// `message_seq` 0 and 1 are both legitimate and nothing else ever
    /// expires the contents — this is what keeps a handful of spoofed
    /// partial claims
    /// from blocking a genuine fragmented CH indefinitely: the genuine
    /// client's retransmits churn the junk out. The default head-of-queue
    /// rule is kept for the in-handshake reassemblers, where a competing
    /// claim at the head must never be able to evict the genuine partial.
    ///
    /// A FIFO buffer is also dispatch-free: `feed` never returns a message
    /// and never advances `expected_msg_seq`; completed messages are
    /// collected with [`Self::take_complete`].
    pub(crate) fn with_fifo_eviction(mut self) -> Self {
        self.fifo_eviction = true;
        self
    }

    /// The message sequence number this reassembler is currently waiting for.
    #[allow(dead_code)] // exercised by tests + future commits
    pub(crate) fn expected_msg_seq(&self) -> u16 {
        self.expected_msg_seq
    }

    /// Rewinds `expected_msg_seq` to a previously-snapshotted value.
    ///
    /// `feed` / `pop_ready` advance `expected_msg_seq` and remove the
    /// completed entry *before* the body is dispatched. On the unauthenticated
    /// (epoch-0, plaintext) handshake path a spoofed but well-framed message
    /// that fails handshake-layer validation is silently dropped — but if the
    /// reassembler stayed advanced, the genuine message at the same
    /// `message_seq` (e.g. a retransmitted ServerHello) would be rejected as
    /// stale, derailing the handshake. Restoring the snapshot lets the
    /// genuine message be accepted when it (re)arrives. Only valid to call
    /// with a value `<=` the current `expected_msg_seq`; never used on the
    /// authenticated path, where dispatch faults stay fatal.
    pub(crate) fn rewind_expected_msg_seq(&mut self, to: u16) {
        if to <= self.expected_msg_seq {
            self.expected_msg_seq = to;
        }
    }

    /// Feeds one fragment. Returns `Some((msg_type, body))` only if the
    /// next-expected message just completed. Future-sequence fragments are
    /// buffered silently; past-sequence fragments (already-dispatched) are
    /// dropped.
    pub(crate) fn feed(&mut self, frag: HandshakeFragment<'_>) -> Option<(u8, Vec<u8>)> {
        // Drop old fragments outright; they belong to a message we already
        // dispatched.
        if frag.message_seq < self.expected_msg_seq {
            return None;
        }
        // Refuse fragments too far ahead of the head of the queue: they
        // cannot belong to the flight in progress and would otherwise be
        // able to pin the whole `max_in_progress` budget (see
        // `MAX_SEQ_AHEAD`).
        if frag.message_seq - self.expected_msg_seq >= self.max_seq_ahead {
            return None;
        }
        // Reject implausibly large messages and out-of-budget concurrency
        // (memory-DoS protection).
        if frag.total_length > self.max_message_len {
            return None;
        }
        // Candidate key: `(message_seq, msg_type, total_length)`. Keying on
        // `message_seq` alone let the FIRST fragment seen pin the type and
        // length for that sequence number, so a single spoofed epoch-0
        // fragment claiming `total_length = 32768` permanently starved the
        // genuine message at the same `message_seq` — every real fragment
        // mismatched and was dropped, with no eviction path. Distinct claims
        // now become distinct candidates, bounded by `max_in_progress`;
        // whichever completes first is dispatched and the rest are evicted
        // when the queue head advances.
        let total_length = frag.total_length;
        let key: CandidateKey = (frag.message_seq, frag.msg_type, total_length);
        if !self.in_progress.contains_key(&key) && self.in_progress.len() >= self.max_in_progress {
            let victim = if self.fifo_eviction {
                // Pure fragment buffer: recycle the least-recently admitted
                // candidate.
                self.in_progress
                    .iter()
                    .min_by_key(|(_, v)| v.admitted_at)
                    .map(|(k, _)| *k)?
            } else {
                // Budget exhausted. A fragment for the head of the queue is
                // the only thing that can make progress, so admit it by
                // evicting the highest-sequence candidate — but never a
                // competing claim at the head itself, otherwise a spoofer
                // could churn the genuine partial out of the map with
                // fresh head-seq claims.
                if frag.message_seq != self.expected_msg_seq {
                    return None;
                }
                self.in_progress
                    .keys()
                    .next_back()
                    .copied()
                    .filter(|k| k.0 > self.expected_msg_seq)?
            };
            self.in_progress.remove(&victim);
        }
        // Byte budget: a new candidate whose buffer would push the total
        // past `max_buffered` is only admitted at the head of the queue,
        // and then by evicting higher-sequence candidates (never a
        // competing claim at the head, as above) until it fits.
        if !self.in_progress.contains_key(&key) && self.max_buffered != usize::MAX {
            loop {
                let held: usize = self.in_progress.values().map(|p| p.buf.len()).sum();
                if held.saturating_add(total_length as usize) <= self.max_buffered {
                    break;
                }
                if self.fifo_eviction || frag.message_seq != self.expected_msg_seq {
                    return None;
                }
                let victim = self
                    .in_progress
                    .keys()
                    .next_back()
                    .copied()
                    .filter(|k| k.0 > self.expected_msg_seq)?;
                self.in_progress.remove(&victim);
            }
        }

        let admit_counter = &mut self.admit_counter;
        let entry = self.in_progress.entry(key).or_insert_with(|| {
            let admitted_at = *admit_counter;
            *admit_counter += 1;
            PartialMessage {
                msg_type: frag.msg_type,
                total_length,
                buf: vec_zeroed(total_length as usize),
                received: vec_bitmap_words(total_length as usize),
                received_count: 0,
                admitted_at,
            }
        });

        let off = frag.fragment_offset as usize;
        // Bounds pre-check: `read_fragment` already verified offset + length
        // fit within total_length, but be defensive — bail before mutating
        // anything if any index would land out of range.
        if off
            .checked_add(frag.fragment.len())
            .is_none_or(|end| end > entry.buf.len())
        {
            return None;
        }
        // Overlap-conflict pre-scan (off-path hardening): if any byte this
        // fragment covers was already received but DISAGREES with the new
        // content, drop the whole fragment without mutating state. Without
        // this, a spoofed fragment that arrives first pins corrupt bytes and
        // the genuine overlapping fragment's bytes are silently discarded,
        // wedging the decode. Idempotent duplicates (identical overlapping
        // bytes) still agree and are accepted as before.
        for (i, &b) in frag.fragment.iter().enumerate() {
            let idx = off + i;
            if entry.is_received(idx) && entry.buf[idx] != b {
                return None;
            }
        }
        let mut stored_new = false;
        for (i, &b) in frag.fragment.iter().enumerate() {
            let idx = off + i;
            if entry.set_received(idx) {
                entry.buf[idx] = b;
                entry.received_count += 1;
                stored_new = true;
            }
            // else: duplicate byte — already verified to agree above.
        }
        if stored_new {
            self.progressed = true;
        }

        // Empty messages (ServerHelloDone, HelloRequest) complete on receipt
        // of the one zero-length fragment, which `received_count` happens to
        // capture as 0 == total_length=0.
        if entry.received_count == entry.total_length {
            // Only dispatch if this is the head of the queue. A pure
            // fragment buffer (`fifo_eviction`) never dispatches from
            // `feed`: its caller collects completed messages with
            // `take_complete`, so peer input can never move
            // `expected_msg_seq` (a spoofed, rejected seq-0 message would
            // otherwise leave the buffer expecting seq 1 and drop every
            // later seq-0 fragment as stale).
            if !self.fifo_eviction && frag.message_seq == self.expected_msg_seq {
                let done = self.in_progress.remove(&key).expect("entry just inserted");
                self.expected_msg_seq = self.expected_msg_seq.wrapping_add(1);
                self.drop_stale_candidates();
                return Some((done.msg_type, done.buf));
            }
        }
        None
    }

    /// Evicts candidates the queue head has moved past — including the
    /// losing `(msg_type, total_length)` claims for the sequence number
    /// just dispatched. Without this a competing (spoofed) candidate would
    /// hold its slice of the `max_in_progress` budget for the rest of the
    /// connection.
    fn drop_stale_candidates(&mut self) {
        let expected = self.expected_msg_seq;
        // `expected == 0` means `message_seq` just wrapped; nothing is
        // "below" it, so leave the map alone rather than clearing it.
        if expected != 0 {
            self.in_progress.retain(|k, _| k.0 >= expected);
        }
    }

    /// Drops every in-progress reassembly, keeping `expected_msg_seq`.
    pub(crate) fn clear(&mut self) {
        self.in_progress.clear();
        self.progressed = false;
        self.stalled_fires = 0;
    }

    /// Drops every in-progress reassembly and refuses all further input:
    /// the handshake was abandoned, and what still arrives for it must not
    /// pin memory again.
    pub(crate) fn shut(&mut self) {
        self.clear();
        self.set_limits(0, 0);
    }

    /// Drops every in-progress reassembly once [`STALLED_FIRES_TO_CLEAR`]
    /// consecutive calls have seen no new bytes arrive; a call that finds
    /// progress keeps the partials and resets the count.
    ///
    /// Called from the retransmit timer. The partials are worth dropping
    /// when the peer's flight has stopped arriving altogether: the retry
    /// lands in a clean map, which is also the only expiry a poisoned
    /// candidate seeded by a spoofed epoch-0 fragment ever gets. They are
    /// worth keeping while the flight is trickling in under loss: a
    /// fragmented ServerHello (hybrid key share) or Certificate must be
    /// able to assemble from fragments that survived *different*
    /// retransmissions (RFC 6347 §4.2.3 / RFC 9147 §5.5). Clearing on
    /// every one of our own retransmits threw away what the peer had just
    /// managed to deliver, so the handshake only completed once every
    /// fragment survived the same round trip; one lossy round trip with
    /// nothing new is still no evidence the flight has stopped, hence the
    /// two-strike rule.
    pub(crate) fn clear_if_stalled(&mut self) {
        if core::mem::take(&mut self.progressed) {
            self.stalled_fires = 0;
            return;
        }
        self.stalled_fires += 1;
        if self.stalled_fires >= STALLED_FIRES_TO_CLEAR {
            self.clear();
        }
    }

    /// Pops the next-expected message if it has already been fully
    /// assembled (e.g. its fragments arrived before earlier messages).
    /// Returns `None` when the head of the queue is still missing fragments.
    ///
    /// Callers typically loop `feed → handle → pop_ready → handle → …`
    /// until `pop_ready` yields `None`, so that an arbitrary delivery
    /// order ultimately releases everything in protocol order.
    pub(crate) fn pop_ready(&mut self) -> Option<(u8, Vec<u8>)> {
        // Several candidates may share `expected_msg_seq` (competing
        // `(msg_type, total_length)` claims); the first one to complete
        // wins.
        let seq = self.expected_msg_seq;
        let key = *self
            .in_progress
            .range((seq, 0u8, 0u32)..=(seq, u8::MAX, u32::MAX))
            .find(|(_, v)| v.received_count == v.total_length)
            .map(|(k, _)| k)?;
        let done = self.in_progress.remove(&key)?;
        self.expected_msg_seq = self.expected_msg_seq.wrapping_add(1);
        self.drop_stale_candidates();
        Some((done.msg_type, done.buf))
    }

    /// Removes and returns a fully assembled candidate at exactly `seq`,
    /// WITHOUT advancing `expected_msg_seq` or evicting anything.
    ///
    /// Used by the servers' pre-cookie ClientHello path
    /// ([`PreCookieBuffer`]), where the reassembler is only a fragment
    /// buffer: both `message_seq` 0 (a first CH) and 1 (the cookie-bearing
    /// second CH) are legitimate heads there, and neither may be gated on
    /// the other — the server is stateless across the cookie round trip,
    /// so it cannot know which one it is waiting for.
    pub(crate) fn take_complete(&mut self, seq: u16) -> Option<(u8, Vec<u8>)> {
        let key = *self
            .in_progress
            .range((seq, 0u8, 0u32)..=(seq, u8::MAX, u32::MAX))
            .find(|(_, v)| v.received_count == v.total_length)
            .map(|(k, _)| k)?;
        let done = self.in_progress.remove(&key)?;
        Some((done.msg_type, done.buf))
    }
}

// --- pre-cookie ClientHello buffer ------------------------------------------

/// Ceiling on the claimed `total_length` of a ClientHello fed through a
/// [`PreCookieBuffer`]. This is the pre-cookie, pre-address-validation
/// path: with the default reassembler limits (256 KiB × 8 messages) eight
/// spoofed one-byte fragments with distinct `message_seq` values, each
/// claiming the maximum `total_length`, would pin ~2 MiB of eagerly
/// allocated buffers before any return-routability check. The
/// cookie-bearing second ClientHello is a single `message_seq`.
///
/// A candidate's buffer is allocated to the claimed length on its first
/// fragment, so this ceiling is what one ~60-byte spoofed datagram costs.
/// Growing the buffer lazily would not change that: the spoofer simply
/// sends its one fragment at the tail of the claimed length. The ceiling
/// itself is therefore kept tight. A legitimate CH is 2–3 KiB even with an
/// ML-KEM-768 hybrid share next to classical ones (this crate's default
/// DTLS 1.3 offer is under 2 KiB, a DTLS 1.2 ClientHello a few hundred
/// bytes); 8 KiB leaves room for a few more hybrid shares, PSK identities
/// or padding.
pub(crate) const PRE_COOKIE_MAX_CH_LEN: u32 = 8 * 1024;

/// Number of concurrent reassembly candidates allowed on the pre-cookie
/// path.
///
/// It cannot be 1. The reassembler keys candidates on
/// `(message_seq, msg_type, total_length)` precisely so a spoofed claim and
/// the genuine ClientHello can coexist — but with a budget of one, the
/// spoofed candidate simply occupies the only slot and the genuine CH is
/// still refused, which is the wedge we are closing. Four keeps the
/// worst-case pinned memory at `4 × PRE_COOKIE_MAX_CH_LEN` = 32 KiB per
/// connection object (the application allocates one per 4-tuple it chooses
/// to answer), while giving the genuine CH room alongside a few bogus
/// claims.
pub(crate) const PRE_COOKIE_MAX_IN_PROGRESS: usize = 4;

/// Number of fragments a [`PreCookieBuffer`] absorbs without completing a
/// ClientHello before it is discarded wholesale.
///
/// The pre-cookie buffer has no other expiry: nothing is in flight on the
/// server side while it waits for a ClientHello (a DTLS 1.2
/// HelloVerifyRequest is never retransmitted by the server, RFC 6347
/// §4.2.1), so the retransmit timer (which clears reassembly state on
/// every other path) never fires. A spoofed partial claim would otherwise
/// sit in the buffer for the life of the connection object. A legitimate
/// fragmented CH is two or three fragments; a client retransmitting it a
/// few times stays well within this budget, while a spoofer's junk is
/// flushed after at most this many fragments and the genuine client's next
/// retransmit lands in a clean buffer.
pub(crate) const PRE_COOKIE_MAX_FRAGMENTS: u32 = 32;

/// Highest `message_seq` a pre-cookie ClientHello fragment may carry. A
/// first ClientHello is `message_seq = 0`; the second one — carrying the
/// HelloVerifyRequest cookie in DTLS 1.2 (RFC 6347 §4.2.2) or answering a
/// HelloRetryRequest in DTLS 1.3 (RFC 9147 §5.2) — is `message_seq = 1`.
/// Nothing higher is legitimate before the handshake state exists, and a
/// spoofed higher value must not be allowed to influence which sequence
/// numbers the server will accept.
pub(crate) const PRE_COOKIE_MAX_MSG_SEQ: u16 = 1;

/// Bounded fragment buffer for a ClientHello that arrives before the
/// server holds any handshake state: the first CH and the cookie-bearing
/// second CH of the stateless cookie exchange (DTLS 1.2 HelloVerifyRequest,
/// RFC 6347 §4.2.1; DTLS 1.3 HelloRetryRequest cookie, RFC 9147 §5.1).
///
/// A ClientHello may not fit one record: a multi-group DTLS 1.3 offer
/// (X25519 + P-256 + ML-KEM-768) overflows the per-record fragment budget,
/// and a DTLS 1.2 client on a small path MTU (OpenSSL's minimum link MTU
/// leaves ~200 bytes of handshake payload per record) splits even a plain
/// CH in two. Refusing anything but a whole-message fragment here would
/// keep such clients from ever completing the cookie round trip, so the
/// fragments are reassembled (RFC 6347 §4.2.3 / RFC 9147 §5.5) — inside a
/// buffer bounded on every axis, because this is unauthenticated,
/// attacker-spoofable input that no cookie has vouched for yet:
///
/// - the claimed message length ([`PRE_COOKIE_MAX_CH_LEN`]),
/// - the number of concurrent candidates ([`PRE_COOKIE_MAX_IN_PROGRESS`]),
/// - the number of fragments absorbed without a completion
///   ([`PRE_COOKIE_MAX_FRAGMENTS`]), after which everything is flushed,
/// - the `message_seq` values admitted ([`PRE_COOKIE_MAX_MSG_SEQ`]).
///
/// It is only a fragment buffer, never a sequencer: the underlying
/// [`Reassembler`] runs FIFO ([`Reassembler::with_fifo_eviction`]), its
/// `expected_msg_seq` stays at 0 and is never seeded from a peer-supplied
/// `message_seq` (a spoofed `message_seq = 3` fragment used to pin the
/// DTLS 1.3 buffer there, after which the genuine CH1/CH2 at 0/1 were
/// dropped as stale for ever — DTLS-M1), nor advanced by a completed CH
/// the caller then rejects: completions are collected with
/// [`Reassembler::take_complete`], so neither sequence number gates the
/// other. A complete, unfragmented CH never touches the buffer at all, so
/// no amount of buffered junk can keep it from being processed.
pub(crate) struct PreCookieBuffer {
    reasm: Option<Reassembler>,
    /// Fragments fed since `reasm` was created; see
    /// [`PRE_COOKIE_MAX_FRAGMENTS`].
    fed: u32,
}

impl PreCookieBuffer {
    /// An empty buffer. Nothing is allocated until a fragment arrives.
    pub(crate) const fn new() -> Self {
        Self {
            reasm: None,
            fed: 0,
        }
    }

    /// Whether `frag` may enter the pre-cookie path at all: a ClientHello
    /// at `message_seq` 0 or 1 whose claimed length is within
    /// [`PRE_COOKIE_MAX_CH_LEN`]. Anything else is spoofed or broken
    /// unauthenticated input, which the caller drops silently (RFC 6347
    /// §4.1.2.7 / RFC 9147 §4.5.2) — and, crucially, whose `message_seq`
    /// never influences which sequence numbers the buffer will accept.
    pub(crate) fn admits(frag: &HandshakeFragment<'_>) -> bool {
        frag.msg_type == crate::tls::codec::hs_type::CLIENT_HELLO
            && frag.message_seq <= PRE_COOKIE_MAX_MSG_SEQ
            && frag.total_length <= PRE_COOKIE_MAX_CH_LEN
    }

    /// Feeds one fragment that passed [`Self::admits`]. Returns the
    /// complete ClientHello body at `frag.message_seq` once every byte of
    /// it is in hand — immediately, without touching the buffer, for a
    /// whole-message fragment.
    pub(crate) fn feed(&mut self, frag: HandshakeFragment<'_>) -> Option<Vec<u8>> {
        // Fast path: a complete, unfragmented CH never enters the buffer.
        if frag.fragment_offset == 0 && frag.fragment.len() as u32 == frag.total_length {
            return Some(frag.fragment.to_vec());
        }
        // Flush a buffer that has absorbed too many fragments without ever
        // completing a CH: nothing else expires it.
        if self.fed >= PRE_COOKIE_MAX_FRAGMENTS {
            self.reasm = None;
        }
        let fed = &mut self.fed;
        let reasm = self.reasm.get_or_insert_with(|| {
            *fed = 0;
            Reassembler::with_limits(PRE_COOKIE_MAX_CH_LEN, PRE_COOKIE_MAX_IN_PROGRESS)
                .with_fifo_eviction()
        });
        *fed += 1;
        let seq = frag.message_seq;
        let _ = reasm.feed(frag);
        reasm.take_complete(seq).map(|(_, body)| body)
    }

    /// Discards every buffered fragment: the caller accepted a ClientHello
    /// (so whatever is left is stale), or its retransmit timer decided the
    /// peer's flight has stopped arriving.
    pub(crate) fn clear(&mut self) {
        self.reasm = None;
        self.fed = 0;
    }
}

// --- helpers ---------------------------------------------------------------

#[inline]
fn u24_be(bytes: &[u8]) -> u32 {
    ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32)
}

fn put_u24(out: &mut Vec<u8>, v: u32) {
    out.push(((v >> 16) & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push((v & 0xff) as u8);
}

fn write_fragment_header(
    out: &mut Vec<u8>,
    msg_type: u8,
    total_length: u32,
    message_seq: u16,
    fragment_offset: u32,
    fragment_length: u32,
) {
    out.push(msg_type);
    put_u24(out, total_length);
    out.extend_from_slice(&message_seq.to_be_bytes());
    put_u24(out, fragment_offset);
    put_u24(out, fragment_length);
}

fn vec_zeroed(n: usize) -> Vec<u8> {
    alloc::vec![0u8; n]
}

/// Allocates a zeroed bitmap large enough to hold `bits` bits, packed into
/// 64-bit words. `bits = 0` yields an empty vector.
fn vec_bitmap_words(bits: usize) -> Vec<u64> {
    alloc::vec![0u64; bits.div_ceil(64)]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6347 §4.2.6: the transcript form of a message is its 12-byte
    /// DTLS header with `fragment_offset` 0 and `fragment_length` equal to
    /// the length — the same bytes an unfragmented message puts on the wire,
    /// whichever fragments it was actually sent in.
    #[test]
    fn transcript_message_is_the_single_fragment_form() {
        let body = [0xaa; 300];
        let m = transcript_message(0x0b, 0x0102, &body);
        assert_eq!(
            &m[..HEADER_LEN],
            &[0x0b, 0, 1, 0x2c, 0x01, 0x02, 0, 0, 0, 0, 1, 0x2c]
        );
        assert_eq!(&m[HEADER_LEN..], &body);
        // The unfragmented wire encoding is identical ...
        assert_eq!(
            write_fragments(0x0b, 0x0102, &body, 0),
            alloc::vec![m.clone()]
        );
        // ... and a fragmented send hashes the same, not the fragments.
        let frags = write_fragments(0x0b, 0x0102, &body, 100);
        assert_eq!(frags.len(), 3);
        assert_ne!(frags[0], m);
        // An empty message (ServerHelloDone) is header-only.
        assert_eq!(
            transcript_message(0x0e, 4, &[]),
            alloc::vec![0x0e, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn single_unfragmented_message_completes_immediately() {
        let mut buf = Vec::new();
        write_message(&mut buf, 1, 0, b"hello world", 0);
        let frag = read_fragment(&buf).unwrap();
        assert_eq!(frag.msg_type, 1);
        assert_eq!(frag.total_length, 11);
        assert_eq!(frag.message_seq, 0);
        assert_eq!(frag.fragment_offset, 0);
        assert_eq!(frag.fragment, b"hello world");

        let mut r = Reassembler::new();
        let out = r.feed(frag).unwrap();
        assert_eq!(out.0, 1);
        assert_eq!(out.1, b"hello world");
        assert_eq!(r.expected_msg_seq(), 1);
    }

    #[test]
    fn empty_body_message_completes() {
        // ServerHelloDone has type 14 and zero body.
        let mut buf = Vec::new();
        write_message(&mut buf, 14, 3, b"", 0);
        // Exactly one 12-byte header, no body.
        assert_eq!(buf.len(), HEADER_LEN);
        let frag = read_fragment(&buf).unwrap();
        assert_eq!(frag.fragment.len(), 0);
        assert_eq!(frag.total_length, 0);

        let mut r = Reassembler::new();
        // Note: reassembler expects msg_seq=0 first; this test only verifies
        // the empty-body path works once we're caught up.
        for s in 0..3 {
            let mut tmp = Vec::new();
            write_message(&mut tmp, 14, s as u16, b"", 0);
            let f = read_fragment(&tmp).unwrap();
            let res = r.feed(f).unwrap();
            assert_eq!(res.0, 14);
            assert!(res.1.is_empty());
        }
        let f3 = read_fragment(&buf).unwrap();
        let res = r.feed(f3).unwrap();
        assert_eq!(res.0, 14);
        assert!(res.1.is_empty());
    }

    #[test]
    fn out_of_order_fragments_reassemble() {
        // Total message body: 20 bytes "AAAAAAAAAABBBBBBBBBB".
        let body: Vec<u8> = (b'A'..=b'T').collect();
        assert_eq!(body.len(), 20);

        // Emit two fragments: offset=10 (10 bytes), offset=0 (10 bytes).
        let total = body.len() as u32;
        let mut frag_late = Vec::new();
        write_fragment_header(&mut frag_late, 2, total, 0, 10, 10);
        frag_late.extend_from_slice(&body[10..]);

        let mut frag_early = Vec::new();
        write_fragment_header(&mut frag_early, 2, total, 0, 0, 10);
        frag_early.extend_from_slice(&body[..10]);

        let mut r = Reassembler::new();
        // Late half first: no completion yet.
        assert!(r.feed(read_fragment(&frag_late).unwrap()).is_none());
        // Early half completes it.
        let out = r.feed(read_fragment(&frag_early).unwrap()).unwrap();
        assert_eq!(out.0, 2);
        assert_eq!(out.1, body);
    }

    #[test]
    fn duplicate_fragment_is_idempotent() {
        let body = b"some message bytes".to_vec();
        let total = body.len() as u32;

        let mut buf = Vec::new();
        write_fragment_header(&mut buf, 11, total, 0, 0, total);
        buf.extend_from_slice(&body);

        let mut r = Reassembler::new();
        let out1 = r.feed(read_fragment(&buf).unwrap()).unwrap();
        assert_eq!(out1.1, body);
        assert_eq!(r.expected_msg_seq(), 1);
        // Replay of the same fragment is dropped (msg_seq < expected).
        assert!(r.feed(read_fragment(&buf).unwrap()).is_none());
    }

    #[test]
    fn duplicate_partial_fragment_no_corruption() {
        // Send the offset=0 half twice before the offset=10 half arrives.
        let body: Vec<u8> = (0u8..20).collect();
        let total = body.len() as u32;

        let mut early = Vec::new();
        write_fragment_header(&mut early, 5, total, 0, 0, 10);
        early.extend_from_slice(&body[..10]);

        let mut late = Vec::new();
        write_fragment_header(&mut late, 5, total, 0, 10, 10);
        late.extend_from_slice(&body[10..]);

        let mut r = Reassembler::new();
        assert!(r.feed(read_fragment(&early).unwrap()).is_none());
        assert!(r.feed(read_fragment(&early).unwrap()).is_none());
        assert!(r.feed(read_fragment(&early).unwrap()).is_none());
        let out = r.feed(read_fragment(&late).unwrap()).unwrap();
        assert_eq!(out.0, 5);
        assert_eq!(out.1, body);
    }

    #[test]
    fn fragment_out_of_bounds_rejected() {
        // Claim total_length=10 but offset=8, length=5 → end=13 > 10.
        let mut buf = Vec::new();
        write_fragment_header(&mut buf, 1, 10, 0, 8, 5);
        buf.extend_from_slice(&[0; 5]);
        match read_fragment(&buf) {
            Err(Error::Decode) => {}
            Ok(_) => panic!("expected Decode error, got Ok"),
            Err(e) => panic!("expected Decode, got {e:?}"),
        }
    }

    #[test]
    fn fragment_length_truncated_rejected() {
        // Header says 5 body bytes but only 3 are present.
        let mut buf = Vec::new();
        write_fragment_header(&mut buf, 1, 10, 0, 0, 5);
        buf.extend_from_slice(&[0; 3]);
        match read_fragment(&buf) {
            Err(Error::Decode) => {}
            Ok(_) => panic!("expected Decode error, got Ok"),
            Err(e) => panic!("expected Decode, got {e:?}"),
        }
    }

    #[test]
    fn fragment_with_trailing_bytes_consumes_only_its_own() {
        // Two concatenated fragments. read_fragment should yield exactly one.
        let mut buf = Vec::new();
        write_fragment_header(&mut buf, 1, 4, 0, 0, 4);
        buf.extend_from_slice(b"AAAA");
        let tail_start = buf.len();
        write_fragment_header(&mut buf, 2, 6, 7, 0, 6);
        buf.extend_from_slice(b"BBBBBB");

        let f1 = read_fragment(&buf).unwrap();
        assert_eq!(f1.msg_type, 1);
        assert_eq!(f1.fragment, b"AAAA");
        assert_eq!(f1.len, tail_start);

        let f2 = read_fragment(&buf[f1.len..]).unwrap();
        assert_eq!(f2.msg_type, 2);
        assert_eq!(f2.message_seq, 7);
        assert_eq!(f2.fragment, b"BBBBBB");
    }

    #[test]
    fn write_message_chunks_at_max_fragment_size() {
        // 25-byte message, chunked at 10 → fragments at offsets 0, 10, 20.
        let body: Vec<u8> = (0u8..25).collect();
        let mut out = Vec::new();
        write_message(&mut out, 7, 9, &body, 10);

        let f1 = read_fragment(&out).unwrap();
        assert_eq!(f1.message_seq, 9);
        assert_eq!(f1.fragment_offset, 0);
        assert_eq!(f1.fragment.len(), 10);
        let f2 = read_fragment(&out[f1.len..]).unwrap();
        assert_eq!(f2.fragment_offset, 10);
        assert_eq!(f2.fragment.len(), 10);
        let f3 = read_fragment(&out[f1.len + f2.len..]).unwrap();
        assert_eq!(f3.fragment_offset, 20);
        assert_eq!(f3.fragment.len(), 5);
        assert_eq!(f1.len + f2.len + f3.len, out.len());
    }

    #[test]
    fn fragmented_reassembly_with_bitmap_transitions() {
        // Drive 1024 bytes through 4-byte chunks delivered in a shuffled
        // order; the bitmap must complete the message exactly once and
        // produce the same body bytes regardless of arrival order.
        let body: Vec<u8> = (0..1024).map(|i| (i & 0xff) as u8).collect();
        let total = body.len() as u32;

        // Build 256 fragments of 4 bytes each, then shuffle deterministically.
        let mut frags: Vec<Vec<u8>> = (0..256)
            .map(|i| {
                let off = i * 4;
                let mut f = Vec::new();
                write_fragment_header(&mut f, 11, total, 0, off as u32, 4);
                f.extend_from_slice(&body[off..off + 4]);
                f
            })
            .collect();
        // Pseudo-shuffle: pair up halves.
        let mid = frags.len() / 2;
        let mut shuffled = Vec::new();
        for i in 0..mid {
            shuffled.push(frags.swap_remove(0));
            if !frags.is_empty() {
                shuffled.push(frags.remove(mid - i - 1));
            }
        }
        shuffled.extend(frags);

        let mut r = Reassembler::new();
        let mut completion = None;
        for f in &shuffled {
            let frag = read_fragment(f).unwrap();
            if let Some(out) = r.feed(frag) {
                assert!(completion.is_none(), "completed twice!");
                completion = Some(out);
            }
        }
        let (ty, got) = completion.expect("message must complete");
        assert_eq!(ty, 11);
        assert_eq!(got, body);
        assert_eq!(r.expected_msg_seq(), 1);
    }

    /// One-byte fragment at `offset` of a message claiming `total`.
    fn claim(msg_type: u8, seq: u16, total: u32, offset: u32) -> Vec<u8> {
        let mut f = Vec::new();
        write_fragment_header(&mut f, msg_type, total, seq, offset, 1);
        f.push(0x5a);
        f
    }

    /// DTLS-A2: the DTLS 1.3 server's post-cookie reassembler holds at most
    /// one maximal message plus change — not 8 × 256 KiB — and looks only
    /// four messages ahead; the head of the queue can still always make
    /// progress, and a maximal client Certificate chain still reassembles
    /// with its CertificateVerify and Finished buffered behind it.
    #[test]
    fn dtls13_server_post_cookie_bounds_buffered_bytes() {
        let max = MAX_MESSAGE_LEN;
        let mut r = Reassembler::dtls13_server_post_cookie();

        // Lookahead: seq 4 is refused, seq 3 admitted.
        assert!(
            r.feed(read_fragment(&claim(20, 4, 12, 0)).unwrap())
                .is_none()
        );
        assert_eq!(r.buffered_bytes(), 0);
        assert!(
            r.feed(read_fragment(&claim(20, 3, 12, 0)).unwrap())
                .is_none()
        );
        assert_eq!(r.buffered_bytes(), 12);

        // A maximal future claim fits the budget; a second one does not.
        assert!(
            r.feed(read_fragment(&claim(11, 1, max, 0)).unwrap())
                .is_none()
        );
        assert!(
            r.feed(read_fragment(&claim(11, 2, max, 0)).unwrap())
                .is_none()
        );
        assert!(r.buffered_bytes() <= DTLS13_SERVER_MAX_BUFFERED);
        assert_eq!(r.buffered_bytes(), max as usize + 12);

        // The head (seq 0) evicts the higher-sequence candidates to fit.
        assert!(
            r.feed(read_fragment(&claim(11, 0, max, 0)).unwrap())
                .is_none()
        );
        assert!(r.buffered_bytes() <= DTLS13_SERVER_MAX_BUFFERED);

        // A genuine flight: maximal Certificate, then CertificateVerify and
        // Finished arriving ahead of the certificate's last fragment.
        let mut r = Reassembler::dtls13_server_post_cookie();
        let cert: Vec<u8> = (0..max).map(|i| i as u8).collect();
        let mut frags = Vec::new();
        write_message(&mut frags, 11, 0, &cert, 1200);
        let mut rest = &frags[..];
        let mut cert_frags = Vec::new();
        while !rest.is_empty() {
            let f = read_fragment(rest).unwrap();
            cert_frags.push(rest[..f.len].to_vec());
            rest = &rest[f.len..];
        }
        let last = cert_frags.pop().unwrap();
        for f in &cert_frags {
            assert!(r.feed(read_fragment(f).unwrap()).is_none());
        }
        let mut cv = Vec::new();
        write_message(&mut cv, 15, 1, &[0x33; 50_000], 0);
        assert!(r.feed(read_fragment(&cv).unwrap()).is_none());
        let mut fin = Vec::new();
        write_message(&mut fin, 20, 2, &[0x44; 48], 0);
        assert!(r.feed(read_fragment(&fin).unwrap()).is_none());
        let (ty, body) = r.feed(read_fragment(&last).unwrap()).unwrap();
        assert_eq!((ty, body), (11, cert));
        assert_eq!(r.pop_ready().unwrap().0, 15);
        assert_eq!(r.pop_ready().unwrap().0, 20);
    }

    /// The DTLS 1.2 reassemblers, whose input is plaintext: what it can
    /// claim is bounded in total, not only per message, nothing is admitted
    /// further ahead than a flight is long, and the longest genuine flight
    /// fits. Once shut, nothing is admitted at all.
    #[test]
    fn dtls12_reassemblers_bound_buffered_bytes() {
        let claim = |message_seq: u16| {
            let mut f = Vec::new();
            write_fragment_header(&mut f, 11, DTLS12_MAX_MESSAGE_LEN, message_seq, 0, 1);
            f.push(0xab);
            f
        };
        for (mut r, flight) in [
            (Reassembler::dtls12_server(), DTLS12_SERVER_MAX_SEQ_AHEAD),
            (Reassembler::dtls12_client(), DTLS12_CLIENT_MAX_SEQ_AHEAD),
        ] {
            for seq in 0..MAX_IN_PROGRESS as u16 {
                assert!(r.feed(read_fragment(&claim(seq)).unwrap()).is_none());
            }
            assert!(r.buffered_bytes() <= DTLS12_MAX_BUFFERED);
            r.clear();

            // A maximal Certificate at the head, arriving last; the other
            // messages of the flight wait for it.
            for seq in 1..flight {
                let mut m = Vec::new();
                write_message(&mut m, 12, seq, &[seq as u8; 8 * 1024], 0);
                assert!(r.feed(read_fragment(&m).unwrap()).is_none());
            }
            let mut beyond = Vec::new();
            write_message(&mut beyond, 12, flight, b"beyond the flight", 0);
            assert!(r.feed(read_fragment(&beyond).unwrap()).is_none());
            let mut cert = Vec::new();
            let body = alloc::vec![0x5a; DTLS12_MAX_MESSAGE_LEN as usize];
            write_message(&mut cert, 11, 0, &body, 0);
            assert_eq!(r.feed(read_fragment(&cert).unwrap()).unwrap().1, body);
            for seq in 1..flight {
                assert_eq!(r.pop_ready().unwrap().1[0], seq as u8);
            }
            assert!(r.pop_ready().is_none());
            assert_eq!(r.buffered_bytes(), 0);

            r.shut();
            let head = r.expected_msg_seq();
            for body in [&b""[..], b"late"] {
                let mut m = Vec::new();
                write_message(&mut m, 12, head, body, 0);
                assert!(r.feed(read_fragment(&m).unwrap()).is_none());
            }
            assert_eq!(r.buffered_bytes(), 0);
        }
    }

    #[test]
    fn with_limits_rejects_oversized_total_length() {
        // A fragment claiming a total_length above the configured ceiling
        // is dropped before the dense buffer is allocated; a message within
        // the ceiling still reassembles on the same instance.
        let mut r = Reassembler::with_limits(1024, 1);

        let mut big = Vec::new();
        write_fragment_header(&mut big, 1, 64 * 1024, 0, 0, 1);
        big.push(0xab);
        assert!(r.feed(read_fragment(&big).unwrap()).is_none());
        assert_eq!(r.expected_msg_seq(), 0, "oversized claim must not advance");

        let mut ok = Vec::new();
        write_message(&mut ok, 1, 0, b"legit client hello", 0);
        let out = r.feed(read_fragment(&ok).unwrap()).unwrap();
        assert_eq!(out.1, b"legit client hello");
    }

    #[test]
    fn with_limits_caps_in_progress_messages() {
        // With max_in_progress = 1, a second distinct message_seq cannot
        // open another buffer while the first is incomplete.
        let mut r = Reassembler::with_limits(1024, 1);

        // Half of msg_seq=0 (incomplete, occupies the only slot).
        let mut half = Vec::new();
        write_fragment_header(&mut half, 1, 20, 0, 0, 10);
        half.extend_from_slice(&[0x11; 10]);
        assert!(r.feed(read_fragment(&half).unwrap()).is_none());

        // A future msg_seq=1 fragment is rejected (no second slot)...
        let mut other = Vec::new();
        write_message(&mut other, 1, 1, b"future", 0);
        assert!(r.feed(read_fragment(&other).unwrap()).is_none());

        // ...but completing msg_seq=0 still works.
        let mut rest = Vec::new();
        write_fragment_header(&mut rest, 1, 20, 0, 10, 10);
        rest.extend_from_slice(&[0x22; 10]);
        let out = r.feed(read_fragment(&rest).unwrap()).unwrap();
        assert_eq!(out.1.len(), 20);
    }

    /// DTLS-L6 regression: far-future candidates must not be able to fill
    /// the in-progress budget and starve the head of the queue.
    #[test]
    fn far_future_candidates_cannot_starve_head_of_queue() {
        let mut r = Reassembler::new();
        // Eight junk candidates at message_seq 100..107 — every one is
        // beyond MAX_SEQ_AHEAD and is refused before allocating.
        for i in 0..8u16 {
            let mut junk = Vec::new();
            write_fragment_header(&mut junk, 11, 2, 100 + i, 0, 1);
            junk.push(0x00);
            assert!(r.feed(read_fragment(&junk).unwrap()).is_none());
        }
        assert!(r.in_progress.is_empty());
        // The genuine head-of-queue message still dispatches.
        let mut genuine = Vec::new();
        write_message(&mut genuine, 2, 0, &[1, 2, 3], 0);
        let got = r.feed(read_fragment(&genuine).unwrap()).unwrap();
        assert_eq!(got, (2, alloc::vec![1, 2, 3]));
    }

    /// DTLS-L6 regression: near-future candidates inside the window can
    /// fill the budget, but a head-of-queue fragment then evicts the
    /// highest-sequence one instead of being refused.
    #[test]
    fn head_of_queue_fragment_evicts_highest_candidate_when_full() {
        let mut r = Reassembler::with_limits(1024, 4);
        // Four incomplete candidates at message_seq 1..=4 (inside the
        // window) exhaust the budget.
        for seq in 1..=4u16 {
            let mut junk = Vec::new();
            write_fragment_header(&mut junk, 11, 64, seq, 0, 1);
            junk.push(0xAA);
            assert!(r.feed(read_fragment(&junk).unwrap()).is_none());
        }
        assert_eq!(r.in_progress.len(), 4);
        // A non-head fragment is still refused...
        let mut more = Vec::new();
        write_fragment_header(&mut more, 12, 64, 2, 0, 1);
        more.push(0xBB);
        assert!(r.feed(read_fragment(&more).unwrap()).is_none());
        assert_eq!(r.in_progress.len(), 4);
        // ...but the head (seq 0) evicts seq 4 and is admitted. Feed it in
        // two halves so the admission (not just dispatch) is exercised.
        let mut h0 = Vec::new();
        write_fragment_header(&mut h0, 2, 4, 0, 0, 2);
        h0.extend_from_slice(&[1, 2]);
        assert!(r.feed(read_fragment(&h0).unwrap()).is_none());
        assert_eq!(r.in_progress.len(), 4);
        assert!(!r.in_progress.contains_key(&(4, 11, 64)));
        assert!(r.in_progress.contains_key(&(0, 2, 4)));
        let mut h1 = Vec::new();
        write_fragment_header(&mut h1, 2, 4, 0, 2, 2);
        h1.extend_from_slice(&[3, 4]);
        let got = r.feed(read_fragment(&h1).unwrap()).unwrap();
        assert_eq!(got, (2, alloc::vec![1, 2, 3, 4]));
    }

    /// The eviction never touches a competing claim at the head itself:
    /// with the budget full of head-seq candidates, a fresh head-seq claim
    /// is refused rather than churning the genuine partial out.
    #[test]
    fn eviction_never_removes_head_seq_candidates() {
        let mut r = Reassembler::with_limits(1024, 2);
        for total in [10u32, 20] {
            let mut f = Vec::new();
            write_fragment_header(&mut f, 1, total, 0, 0, 1);
            f.push(0x11);
            assert!(r.feed(read_fragment(&f).unwrap()).is_none());
        }
        let mut third = Vec::new();
        write_fragment_header(&mut third, 1, 30, 0, 0, 1);
        third.push(0x11);
        assert!(r.feed(read_fragment(&third).unwrap()).is_none());
        assert_eq!(r.in_progress.len(), 2);
        assert!(r.in_progress.contains_key(&(0, 1, 10)));
        assert!(r.in_progress.contains_key(&(0, 1, 20)));
    }

    #[test]
    fn fifo_eviction_recycles_oldest_candidate_when_full() {
        let mut r = Reassembler::with_limits(1024, 2).with_fifo_eviction();
        // Two junk claims at message_seq 0 fill the buffer.
        for total in [10u32, 20] {
            let mut f = Vec::new();
            write_fragment_header(&mut f, 1, total, 0, 0, 1);
            f.push(0x11);
            assert!(r.feed(read_fragment(&f).unwrap()).is_none());
        }
        // A third claim (even at the same seq) evicts the oldest (total 10).
        let mut h0 = Vec::new();
        write_fragment_header(&mut h0, 1, 4, 0, 0, 2);
        h0.extend_from_slice(&[1, 2]);
        assert!(r.feed(read_fragment(&h0).unwrap()).is_none());
        assert_eq!(r.in_progress.len(), 2);
        assert!(!r.in_progress.contains_key(&(0, 1, 10)));
        assert!(r.in_progress.contains_key(&(0, 1, 4)));
        // ...and the genuine message still completes (collected with
        // `take_complete`: a FIFO buffer never dispatches from `feed`).
        let mut h1 = Vec::new();
        write_fragment_header(&mut h1, 1, 4, 0, 2, 2);
        h1.extend_from_slice(&[3, 4]);
        assert!(r.feed(read_fragment(&h1).unwrap()).is_none());
        assert_eq!(r.expected_msg_seq(), 0);
        assert_eq!(r.take_complete(0), Some((1, alloc::vec![1, 2, 3, 4])));
    }

    #[test]
    fn fifo_buffer_rejected_head_does_not_wedge_seq_zero() {
        // A completed (spoofed) seq-0 message that the caller takes and
        // rejects must not leave the buffer refusing later seq-0 fragments.
        let mut r = Reassembler::with_limits(1024, 4).with_fifo_eviction();
        let mut junk = Vec::new();
        write_message(&mut junk, 1, 0, b"junk", 0);
        assert!(r.feed(read_fragment(&junk).unwrap()).is_none());
        assert_eq!(r.take_complete(0), Some((1, b"junk".to_vec())));
        assert_eq!(r.expected_msg_seq(), 0);
        let mut g0 = Vec::new();
        write_fragment_header(&mut g0, 1, 4, 0, 0, 2);
        g0.extend_from_slice(b"ok");
        assert!(r.feed(read_fragment(&g0).unwrap()).is_none());
        let mut g1 = Vec::new();
        write_fragment_header(&mut g1, 1, 4, 0, 2, 2);
        g1.extend_from_slice(b"!!");
        assert!(r.feed(read_fragment(&g1).unwrap()).is_none());
        assert_eq!(r.take_complete(0), Some((1, b"ok!!".to_vec())));
    }

    #[test]
    fn take_complete_returns_candidate_without_advancing() {
        let mut r = Reassembler::new();
        let mut b1 = Vec::new();
        write_message(&mut b1, 1, 1, b"one!", 0);
        assert!(r.feed(read_fragment(&b1).unwrap()).is_none());
        assert!(r.take_complete(0).is_none());
        assert_eq!(r.take_complete(1), Some((1, b"one!".to_vec())));
        assert_eq!(r.expected_msg_seq(), 0);
        assert!(r.take_complete(1).is_none());
    }

    #[test]
    fn out_of_order_message_sequence_buffered() {
        // Feed msg_seq=1 before msg_seq=0; only the second feed completes.
        let mut b0 = Vec::new();
        write_message(&mut b0, 1, 0, b"zero", 0);
        let mut b1 = Vec::new();
        write_message(&mut b1, 1, 1, b"one!", 0);

        let mut r = Reassembler::new();
        // Even though msg_seq=1 is "complete" inside its bucket, the
        // reassembler waits for msg_seq=0 to dispatch first.
        assert!(r.feed(read_fragment(&b1).unwrap()).is_none());
        // Now msg_seq=0 arrives → it dispatches; but msg_seq=1 stays buffered
        // until the next feed visits it. Our feed-driven design only emits
        // the message tied to the current feed; that's the documented API.
        let out0 = r.feed(read_fragment(&b0).unwrap()).unwrap();
        assert_eq!(out0.0, 1);
        assert_eq!(out0.1, b"zero");
        // Replay the b1 fragment (still in-buffer); the reassembler now
        // expects msg_seq=1 and the previously-buffered bytes complete it.
        let out1 = r.feed(read_fragment(&b1).unwrap()).unwrap();
        assert_eq!(out1.0, 1);
        assert_eq!(out1.1, b"one!");
    }

    #[test]
    fn conflicting_overlap_dropped_genuine_bytes_win() {
        // Pre-cookie hardening: a spoofed fragment must not be able to pin
        // corrupt bytes that then cause the genuine overlapping fragment to be
        // dropped under "first writer wins". A fragment whose overlapping
        // bytes DISAGREE with already-buffered content is itself dropped, so
        // the genuine content survives and completes the message.
        let body: Vec<u8> = (0u8..20).collect();
        let total = body.len() as u32;

        // Genuine first half (offset 0..10) and second half (offset 10..20).
        let mut early = Vec::new();
        write_fragment_header(&mut early, 5, total, 0, 0, 10);
        early.extend_from_slice(&body[..10]);
        let mut late = Vec::new();
        write_fragment_header(&mut late, 5, total, 0, 10, 10);
        late.extend_from_slice(&body[10..]);

        // Genuine first half pins the correct bytes for 0..10.
        let mut r = Reassembler::new();
        assert!(r.feed(read_fragment(&early).unwrap()).is_none());

        // A spoofed first half (offset 0..10) with corrupt bytes overlaps the
        // already-held genuine bytes and DISAGREES → it must be dropped.
        let mut spoof_early = Vec::new();
        write_fragment_header(&mut spoof_early, 5, total, 0, 0, 10);
        spoof_early.extend_from_slice(&[0xff; 10]);
        assert!(r.feed(read_fragment(&spoof_early).unwrap()).is_none());

        // The genuine second half completes the message with the ORIGINAL
        // (uncorrupted) first-half bytes — the spoof did not corrupt them.
        let out = r.feed(read_fragment(&late).unwrap()).unwrap();
        assert_eq!(
            out.1, body,
            "genuine bytes must survive a conflicting spoof"
        );
    }

    #[test]
    fn idempotent_duplicate_overlap_still_accepted() {
        // The conflict-drop must NOT break legitimate idempotent duplicates:
        // a fragment whose overlapping bytes AGREE with what's buffered is
        // still accepted (no spurious drop).
        let body: Vec<u8> = (0u8..16).collect();
        let total = body.len() as u32;

        let mut first = Vec::new();
        write_fragment_header(&mut first, 6, total, 0, 0, 8);
        first.extend_from_slice(&body[..8]);
        // Overlapping duplicate covering 4..12 with IDENTICAL bytes for 4..8.
        let mut overlap = Vec::new();
        write_fragment_header(&mut overlap, 6, total, 0, 4, 8);
        overlap.extend_from_slice(&body[4..12]);
        let mut tail = Vec::new();
        write_fragment_header(&mut tail, 6, total, 0, 12, 4);
        tail.extend_from_slice(&body[12..]);

        let mut r = Reassembler::new();
        assert!(r.feed(read_fragment(&first).unwrap()).is_none());
        // Agreeing overlap is accepted and extends coverage to 0..12.
        assert!(r.feed(read_fragment(&overlap).unwrap()).is_none());
        let out = r.feed(read_fragment(&tail).unwrap()).unwrap();
        assert_eq!(out.1, body);
    }
}
