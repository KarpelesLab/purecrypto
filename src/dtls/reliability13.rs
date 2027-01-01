//! DTLS 1.3 ACK-driven retransmission state machine (RFC 9147 §7).
//!
//! DTLS 1.2 retransmission ([`super::reliability`]) treats a flight as
//! atomic: if the next expected flight from the peer is not seen before
//! the timer fires, the *entire* previous flight is put back on the wire.
//! That works but wastes bandwidth when only one record was actually lost.
//!
//! DTLS 1.3 (RFC 9147 §7) replaces that model with **selective ACKs**: the
//! peer explicitly tells us which (epoch, sequence_number) pairs it
//! received via an [`super::ack::ACK_CONTENT_TYPE`] record, and we only
//! retransmit the records that have *not* yet been ACKed. The timer still
//! exists — it covers the case where the ACK itself is lost, or the peer
//! has not yet had a chance to send one — but each tick now retransmits
//! the *current in-flight set*, not the whole flight.
//!
//! State held per endpoint:
//!
//! - The in-flight set: every protected DTLS record we have emitted whose
//!   `(epoch, seq)` has not yet appeared in an ACK from the peer.
//! - One retransmit timer covering that set as a whole; cancelled when the
//!   set is empty, re-armed when we transmit a new record into an empty
//!   set.
//! - The current per-attempt timeout and a retransmit-attempts counter
//!   borrowed wholesale from the 1.2 design — same `INITIAL_TIMEOUT`,
//!   `MAX_TIMEOUT`, `MAX_RETRANSMITS` constants and same exponential
//!   backoff. RFC 9147 §5.8.1 and §7.2 explicitly recommend the same
//!   1-second initial / 60-second cap as RFC 6347.
//!
//! Composition with the 1.2 layer: the 1.2 [`super::reliability::Action`]
//! enum (Idle/Retransmit/GiveUp) is reused unchanged so the connection
//! poll loop in `client12` / `server12` and the upcoming `client13` /
//! `server13` can share the same outer dispatch shape — only the inner
//! "what bytes do we put back on the wire" differs (full last flight vs.
//! the current in-flight set).
//!
//! Sans-I/O shape (matches [`super::reliability::Retransmit`]):
//!
//! ```text
//! // After putting a protected record on the wire:
//! r13.on_record_sent(InFlightRecord::new(record_number, epoch, fragment), now);
//!
//! // When an ACK arrives from the peer:
//! let acks = ack::decode(body)?;
//! r13.on_ack(&acks);
//!
//! // Poll loop:
//! if let Some(deadline) = r13.next_timeout() {
//!     if clock.now() >= deadline {
//!         match r13.on_timeout(clock.now()) {
//!             Action::Retransmit => {
//!                 // Re-frame every `r13.in_flight()` record under a FRESH
//!                 // record number, then `r13.note_resent(idx, new_number)`.
//!             }
//!             Action::GiveUp     => return Err(Error::HandshakeTimeout),
//!             Action::Idle       => {},
//!         }
//!     }
//! }
//! ```
//!
//! While a handshake is in progress the timer is also its only deadline
//! ([`Retransmit13::for_handshake`]): `GiveUp` is what ends an attempt the
//! peer abandoned. An ACK that drains the in-flight set then only ends the
//! retransmissions, not the timer, which runs on towards `GiveUp` until the
//! engine reports progress ([`Retransmit13::note_progress`]) or the end of
//! the handshake ([`Retransmit13::end_handshake`]).
//!
//! Consumed by the DTLS 1.3 client / server state machines.

use super::ack::RecordNumber;
use super::reliability::Action;
use alloc::vec::Vec;
use core::time::Duration;

/// Initial retransmit timeout. RFC 9147 §5.8.1: "as in DTLS 1.2, the
/// recommended initial timer value is 1 second".
const INITIAL_TIMEOUT: Duration = Duration::from_millis(1000);

/// How long a receiver waits for the rest of a flight before acknowledging
/// the part it has (RFC 9147 §7.1 suggests a quarter of the retransmission
/// timer): the sender then retransmits only what is missing, instead of
/// the whole flight when its own timer fires.
pub(crate) const ACK_DELAY: Duration = Duration::from_millis(250);
/// Cap on per-attempt timeout. RFC 9147 §5.8.1 inherits the DTLS 1.2
/// recommendation of "at most 60 seconds".
const MAX_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum number of retransmits before the caller is told to give up.
/// Matches the 1.2 layer's choice so the two state machines behave
/// equivalently when no ACKs are ever produced.
const MAX_RETRANSMITS: u32 = 6;

/// Monotonic time abstraction (caller-chosen epoch).
type Instant = Duration;

/// One DTLS record that has been transmitted but not yet ACKed. The
/// reliability layer keeps both the [`RecordNumber`] (so it can match
/// incoming ACKs) and the original wire bytes (so it can put the record
/// back on the wire on a timeout).
pub(crate) struct InFlightRecord {
    /// Every record number this handshake record has been sent under: the
    /// original first, then one per retransmission. An ACK for ANY of them
    /// releases the record (RFC 9147 §7: the peer acknowledges whichever
    /// copy reached it).
    pub(crate) record_numbers: Vec<RecordNumber>,
    /// Epoch the record is protected under (0 = plaintext).
    pub(crate) epoch: u16,
    /// The handshake fragment bytes (12-byte DTLS header + body). Kept as
    /// plaintext so a retransmission is re-framed / re-encrypted under a
    /// FRESH record number — RFC 9147 §4.5.3 forbids reusing one, and the
    /// peer's replay window would reject a verbatim copy (DTLS-L3).
    pub(crate) fragment: Vec<u8>,
}

impl InFlightRecord {
    pub(crate) fn new(record_number: RecordNumber, epoch: u16, fragment: Vec<u8>) -> Self {
        Self {
            record_numbers: alloc::vec![record_number],
            epoch,
            fragment,
        }
    }
}

/// DTLS 1.3 retransmit state machine for one endpoint.
pub(crate) struct Retransmit13 {
    /// Records emitted but not yet acknowledged. Order is preserved so
    /// retransmissions go back on the wire in the same order they were
    /// originally sent (matters for fragment reassembly).
    in_flight: Vec<InFlightRecord>,
    /// Absolute deadline at which `on_timeout` should be invoked, or
    /// `None` if no records are in flight.
    deadline: Option<Instant>,
    /// Per-attempt timeout, doubling on each retransmit up to `MAX_TIMEOUT`.
    timeout: Duration,
    /// Retransmit attempts performed since the in-flight set last went
    /// from empty to non-empty. Resets when the set is fully drained.
    attempts: u32,
    /// The timer doubles as the deadline of a handshake in progress:
    /// draining the in-flight set does not stop it.
    handshake: bool,
}

impl Retransmit13 {
    /// Creates a fresh state machine with no in-flight records and no
    /// pending timer.
    pub(crate) fn new() -> Self {
        Self {
            in_flight: Vec::new(),
            deadline: None,
            timeout: INITIAL_TIMEOUT,
            attempts: 0,
            handshake: false,
        }
    }

    /// [`Self::new`] for a handshake in progress: armed by the first record
    /// sent, the timer then runs until [`Self::end_handshake`], whether or
    /// not anything is in flight. What the peer can do without having
    /// completed a step of the handshake (acknowledge records, answer with
    /// a message that turns out to be forged) ends retransmissions but
    /// never the wait, so an abandoned handshake always reaches
    /// [`Action::GiveUp`].
    pub(crate) fn for_handshake() -> Self {
        Self {
            handshake: true,
            ..Self::new()
        }
    }

    /// The peer completed a step of the handshake (one of its messages was
    /// authenticated and accepted) at `now`: with nothing of ours in
    /// flight, the wait for the next one starts over. Records in flight
    /// keep their schedule.
    pub(crate) fn note_progress(&mut self, now: Instant) {
        if self.handshake && self.in_flight.is_empty() {
            self.timeout = INITIAL_TIMEOUT;
            self.attempts = 0;
            self.deadline = Some(now + INITIAL_TIMEOUT);
        }
    }

    /// The handshake is over, or waits for something other than the peer:
    /// from now on the timer only covers records in flight.
    pub(crate) fn end_handshake(&mut self) {
        self.handshake = false;
        self.stop_if_drained();
    }

    /// The handshake waits for the peer again (see [`Self::end_handshake`]).
    /// The caller is about to send the record that arms the timer.
    pub(crate) fn resume_handshake(&mut self) {
        self.handshake = true;
    }

    /// Cancels the timer and resets the backoff when nothing is left to
    /// wait for.
    fn stop_if_drained(&mut self) {
        if self.in_flight.is_empty() && !self.handshake {
            self.deadline = None;
            self.timeout = INITIAL_TIMEOUT;
            self.attempts = 0;
        }
    }

    /// Registers a record we just sent at `now`. Adds it to the in-flight
    /// set; if that set was previously empty, arms the timer at
    /// `now + INITIAL_TIMEOUT` and resets the attempt counter / per-attempt
    /// timeout to their initial values.
    ///
    /// If the timer was already running, neither the deadline nor the
    /// backoff state is touched — sending more records does not extend or
    /// reset the existing retransmit schedule.
    pub(crate) fn on_record_sent(&mut self, rec: InFlightRecord, now: Instant) {
        let was_empty = self.in_flight.is_empty();
        self.in_flight.push(rec);
        if was_empty {
            self.timeout = INITIAL_TIMEOUT;
            self.attempts = 0;
            self.deadline = Some(now + INITIAL_TIMEOUT);
        }
    }

    /// Applies an ACK from the peer: removes every in-flight record whose
    /// `RecordNumber` appears in `acks`. If the in-flight set becomes
    /// empty, cancels the timer and resets backoff state so the next send
    /// starts from `INITIAL_TIMEOUT` again — except during a handshake
    /// ([`Self::for_handshake`]), whose deadline an ACK does not move.
    ///
    /// ACK entries that reference records we never sent (or that we
    /// already saw ACKed) are silently ignored — the peer is permitted to
    /// re-ACK and the protocol does not require us to police that.
    pub(crate) fn on_ack(&mut self, acks: &[RecordNumber]) {
        if acks.is_empty() {
            return;
        }
        // O(n*m) is fine here: ACK bodies and in-flight sets are both
        // bounded by the number of records in a single flight (a handful).
        self.in_flight
            .retain(|r| !r.record_numbers.iter().any(|rn| acks.contains(rn)));
        self.stop_if_drained();
    }

    /// RFC 9147 §7.1 implicit acknowledgement: removes every in-flight
    /// record sent at `epoch`. Plaintext (epoch 0) records are never
    /// explicitly ACKed by the peer — receipt of the peer's *responding*
    /// flight is the only proof of delivery — so the connection state
    /// machines call this when that proof arrives. Mirrors [`Self::on_ack`]:
    /// if the in-flight set drains, the timer is cancelled and the backoff
    /// state reset, except during a handshake.
    pub(crate) fn release_epoch(&mut self, epoch: u64) {
        if self.in_flight.is_empty() {
            return;
        }
        self.in_flight.retain(|r| r.epoch as u64 != epoch);
        self.stop_if_drained();
    }

    /// Returns the absolute time at which `on_timeout` should next be
    /// invoked, or `None` if nothing is waited for.
    pub(crate) fn next_timeout(&self) -> Option<Instant> {
        self.deadline
    }

    /// Timer-expiry handler. Mirrors [`super::reliability::Retransmit::on_timeout`]:
    ///
    /// - [`Action::Idle`] if nothing is waited for, or the caller polled
    ///   before the deadline.
    /// - [`Action::Retransmit`] if the deadline elapsed and attempts remain.
    ///   The caller re-frames every record in [`Self::in_flight`] (none, if
    ///   a handshake only waits for the peer) under a
    ///   fresh record number (registering it with [`Self::note_resent`])
    ///   and the next deadline is armed at `now + 2 * previous_timeout`
    ///   (capped at `MAX_TIMEOUT`).
    /// - [`Action::GiveUp`] once `MAX_RETRANSMITS` retransmits have happened
    ///   without the in-flight set being fully drained. The deadline is
    ///   cleared so subsequent polls return `Idle`.
    pub(crate) fn on_timeout(&mut self, now: Instant) -> Action {
        let Some(deadline) = self.deadline else {
            return Action::Idle;
        };
        if self.in_flight.is_empty() && !self.handshake {
            // Defensive: deadline should always be `None` when empty, but
            // never gives an early-fire on a stale timer.
            self.deadline = None;
            return Action::Idle;
        }
        if now < deadline {
            return Action::Idle;
        }
        if self.attempts >= MAX_RETRANSMITS {
            self.deadline = None;
            return Action::GiveUp;
        }
        self.attempts += 1;
        self.timeout = (self.timeout * 2).min(MAX_TIMEOUT);
        self.deadline = Some(now + self.timeout);
        Action::Retransmit
    }

    /// Returns the byte slices of every still-in-flight record. The
    /// caller iterates this on every [`Action::Retransmit`] and puts each
    /// slice back on the wire.
    pub(crate) fn in_flight(&self) -> &[InFlightRecord] {
        &self.in_flight
    }

    /// Records that the in-flight entry at `idx` was just re-sent under
    /// `record_number`, so a later ACK naming that copy releases it.
    pub(crate) fn note_resent(&mut self, idx: usize, record_number: RecordNumber) {
        if let Some(r) = self.in_flight.get_mut(idx) {
            r.record_numbers.push(record_number);
        }
    }

    /// True when nothing is in flight.
    pub(crate) fn is_empty(&self) -> bool {
        self.in_flight.is_empty()
    }

    /// The in-flight fragments, in send order.
    #[cfg(test)]
    pub(crate) fn in_flight_fragments(&self) -> impl Iterator<Item = &[u8]> {
        self.in_flight.iter().map(|r| r.fragment.as_slice())
    }

    /// Number of records currently in the in-flight set. Useful for tests
    /// and for emitting metrics.
    #[cfg(test)]
    pub(crate) fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }
}

impl Default for Retransmit13 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn rec(epoch: u64, seq: u64, datagram: &[u8]) -> InFlightRecord {
        InFlightRecord::new(RecordNumber { epoch, seq }, epoch as u16, datagram.to_vec())
    }

    /// An ACK naming the record number of a RETRANSMITTED copy releases
    /// the record just like one naming the original.
    #[test]
    fn ack_of_retransmitted_copy_releases_record() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(2, 0, b"fin"), Duration::from_secs(0));
        assert_eq!(r.on_timeout(Duration::from_secs(1)), Action::Retransmit);
        r.note_resent(0, RecordNumber { epoch: 2, seq: 7 });
        r.on_ack(&[RecordNumber { epoch: 2, seq: 7 }]);
        assert!(r.is_empty());
        assert_eq!(r.next_timeout(), None);
    }

    /// During a handshake the timer is a deadline: an ACK ends the
    /// retransmissions without moving it, however often it is repeated, and
    /// it ends in `GiveUp`. Progress starts it over; the end of the
    /// handshake stops it.
    #[test]
    fn handshake_deadline_survives_acks() {
        let ack = [RecordNumber { epoch: 2, seq: 0 }];
        let mut r = Retransmit13::for_handshake();
        assert_eq!(r.next_timeout(), None, "nothing sent yet");
        r.on_record_sent(rec(2, 0, b"flight"), Duration::ZERO);
        assert_eq!(r.on_timeout(Duration::from_secs(1)), Action::Retransmit);
        let deadline = r.next_timeout();
        for _ in 0..2 {
            r.on_ack(&ack);
            assert!(r.is_empty());
            assert_eq!(r.next_timeout(), deadline);
        }
        let mut fires = 1;
        while let Some(t) = r.next_timeout() {
            r.on_ack(&ack);
            fires += 1;
            if r.on_timeout(t) == Action::GiveUp {
                break;
            }
        }
        assert_eq!(fires, MAX_RETRANSMITS + 1);
        assert_eq!(r.next_timeout(), None);

        let mut r = Retransmit13::for_handshake();
        r.on_record_sent(rec(2, 0, b"flight"), Duration::ZERO);
        r.on_timeout(Duration::from_secs(1));
        r.note_progress(Duration::from_secs(2));
        assert_eq!(
            r.next_timeout(),
            Some(Duration::from_secs(3)),
            "records in flight keep their schedule (1 s + 2 s)"
        );
        r.on_ack(&ack);
        r.note_progress(Duration::from_secs(10));
        assert_eq!(r.next_timeout(), Some(Duration::from_secs(11)));
        r.end_handshake();
        assert_eq!(r.next_timeout(), None);
        r.note_progress(Duration::from_secs(12));
        assert_eq!(r.next_timeout(), None, "no deadline after the handshake");
    }

    #[test]
    fn new_is_idle() {
        let r = Retransmit13::new();
        assert!(r.next_timeout().is_none());
        assert_eq!(r.in_flight_len(), 0);
    }

    #[test]
    fn on_record_sent_starts_timer() {
        let mut r = Retransmit13::new();
        assert_eq!(r.next_timeout(), None);
        r.on_record_sent(rec(0, 1, b"hello"), Duration::from_secs(0));
        assert_eq!(r.next_timeout(), Some(Duration::from_secs(1)));
        assert_eq!(r.in_flight_len(), 1);
    }

    #[test]
    fn sending_more_records_does_not_re_arm_timer() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 1, b"a"), Duration::from_secs(0));
        let first = r.next_timeout();
        // Second send at a later time should NOT push the deadline back.
        r.on_record_sent(rec(0, 2, b"b"), Duration::from_millis(500));
        assert_eq!(r.next_timeout(), first);
        assert_eq!(r.in_flight_len(), 2);
    }

    #[test]
    fn ack_clears_matching_record_only() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(1, 10, b"x"), Duration::from_secs(0));
        r.on_record_sent(rec(1, 11, b"y"), Duration::from_secs(0));
        r.on_record_sent(rec(1, 12, b"z"), Duration::from_secs(0));

        // ACK only the middle one.
        r.on_ack(&[RecordNumber { epoch: 1, seq: 11 }]);
        assert_eq!(r.in_flight_len(), 2);
        // Timer remains armed because two records are still outstanding.
        assert!(r.next_timeout().is_some());

        // Surviving entries are 10 and 12, in original order.
        let remaining: Vec<&[u8]> = r.in_flight_fragments().collect();
        assert_eq!(remaining, vec![b"x".as_slice(), b"z".as_slice()]);
    }

    #[test]
    fn full_ack_cancels_timer() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 1, b"a"), Duration::from_secs(0));
        r.on_record_sent(rec(0, 2, b"b"), Duration::from_secs(0));
        assert!(r.next_timeout().is_some());

        r.on_ack(&[
            RecordNumber { epoch: 0, seq: 1 },
            RecordNumber { epoch: 0, seq: 2 },
        ]);
        assert_eq!(r.in_flight_len(), 0);
        assert_eq!(r.next_timeout(), None);
    }

    #[test]
    fn unknown_ack_is_ignored() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 1, b"a"), Duration::from_secs(0));
        let before = r.next_timeout();
        r.on_ack(&[RecordNumber {
            epoch: 999,
            seq: 999,
        }]);
        assert_eq!(r.in_flight_len(), 1);
        assert_eq!(r.next_timeout(), before);
    }

    #[test]
    fn empty_ack_is_no_op() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 1, b"a"), Duration::from_secs(0));
        let before = r.next_timeout();
        r.on_ack(&[]);
        assert_eq!(r.in_flight_len(), 1);
        assert_eq!(r.next_timeout(), before);
    }

    #[test]
    fn timeout_triggers_retransmit_of_all_in_flight() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 1, b"alpha"), Duration::from_secs(0));
        r.on_record_sent(rec(0, 2, b"beta"), Duration::from_secs(0));

        // Polling before the deadline is Idle.
        assert_eq!(r.on_timeout(Duration::from_millis(500)), Action::Idle);

        // At the deadline, Retransmit fires and the in-flight slice is
        // available for the caller to put back on the wire.
        assert_eq!(r.on_timeout(Duration::from_secs(1)), Action::Retransmit);
        let datagrams: Vec<&[u8]> = r.in_flight_fragments().collect();
        assert_eq!(datagrams, vec![b"alpha".as_slice(), b"beta".as_slice()]);
        // Next deadline doubled.
        assert_eq!(r.next_timeout(), Some(Duration::from_secs(3)));
    }

    #[test]
    fn backoff_doubles_and_caps_at_max() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 1, b"x"), Duration::from_secs(0));

        // Walk through MAX_RETRANSMITS attempts and check the gap between
        // successive deadlines equals the doubled per-attempt timeout,
        // capped at MAX_TIMEOUT. Starting at 1s the sequence is
        // 2, 4, 8, 16, 32, 60 (capped from 64) — exactly 6 doublings.
        let expected_gaps = [
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(8),
            Duration::from_secs(16),
            Duration::from_secs(32),
            MAX_TIMEOUT, // would be 64, clamped to 60
        ];
        assert_eq!(expected_gaps.len() as u32, MAX_RETRANSMITS);
        for expected in expected_gaps {
            let deadline = r.next_timeout().expect("armed");
            assert_eq!(r.on_timeout(deadline), Action::Retransmit);
            let next = r.next_timeout().expect("re-armed");
            assert_eq!(next - deadline, expected);
        }
    }

    #[test]
    fn give_up_after_max_retransmits() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 1, b"x"), Duration::from_secs(0));
        for _ in 0..MAX_RETRANSMITS {
            let deadline = r.next_timeout().expect("armed");
            assert_eq!(r.on_timeout(deadline), Action::Retransmit);
        }
        let deadline = r.next_timeout().expect("still armed");
        assert_eq!(r.on_timeout(deadline), Action::GiveUp);
        // Timer cleared so we don't fire again, but in-flight is still
        // populated — the caller will fail the connection regardless.
        assert_eq!(r.next_timeout(), None);
        assert_eq!(r.in_flight_len(), 1);
    }

    #[test]
    fn release_epoch_drops_only_that_epoch() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 0, b"plain"), Duration::from_secs(0));
        r.on_record_sent(rec(2, 0, b"enc0"), Duration::from_secs(0));
        r.on_record_sent(rec(2, 1, b"enc1"), Duration::from_secs(0));

        r.release_epoch(0);
        assert_eq!(r.in_flight_len(), 2);
        assert!(r.next_timeout().is_some());
        let remaining: Vec<&[u8]> = r.in_flight_fragments().collect();
        assert_eq!(remaining, vec![b"enc0".as_slice(), b"enc1".as_slice()]);

        // Releasing the remaining epoch drains the set and cancels the timer.
        r.release_epoch(2);
        assert_eq!(r.in_flight_len(), 0);
        assert_eq!(r.next_timeout(), None);
    }

    #[test]
    fn release_epoch_on_empty_is_no_op() {
        let mut r = Retransmit13::new();
        r.release_epoch(0);
        assert_eq!(r.in_flight_len(), 0);
        assert_eq!(r.next_timeout(), None);
    }

    #[test]
    fn idle_with_no_in_flight() {
        let mut r = Retransmit13::new();
        assert_eq!(r.on_timeout(Duration::from_secs(10)), Action::Idle);
        assert_eq!(r.next_timeout(), None);
    }

    #[test]
    fn timer_resets_to_initial_after_full_drain() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 1, b"x"), Duration::from_secs(0));
        // Drive one timeout so backoff doubles to 2s.
        assert_eq!(r.on_timeout(Duration::from_secs(1)), Action::Retransmit);

        // Full ACK clears in-flight and resets backoff.
        r.on_ack(&[RecordNumber { epoch: 0, seq: 1 }]);
        assert_eq!(r.next_timeout(), None);

        // A brand-new send at t=10s should arm at t=11s, not t=14s.
        r.on_record_sent(rec(0, 2, b"y"), Duration::from_secs(10));
        assert_eq!(r.next_timeout(), Some(Duration::from_secs(11)));
    }

    #[test]
    fn ack_does_not_cancel_until_all_records_drained() {
        let mut r = Retransmit13::new();
        r.on_record_sent(rec(0, 1, b"a"), Duration::from_secs(0));
        r.on_record_sent(rec(0, 2, b"b"), Duration::from_secs(0));
        r.on_record_sent(rec(0, 3, b"c"), Duration::from_secs(0));

        // ACK two of three; timer must remain armed.
        r.on_ack(&[
            RecordNumber { epoch: 0, seq: 1 },
            RecordNumber { epoch: 0, seq: 3 },
        ]);
        assert_eq!(r.in_flight_len(), 1);
        assert!(r.next_timeout().is_some());

        // Final ACK clears it.
        r.on_ack(&[RecordNumber { epoch: 0, seq: 2 }]);
        assert_eq!(r.in_flight_len(), 0);
        assert!(r.next_timeout().is_none());
    }
}
