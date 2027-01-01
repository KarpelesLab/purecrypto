//! The UDP side of `s_client` / `s_server` in DTLS mode: one clock and one
//! receive step for the whole life of a connection.
//!
//! The DTLS engines are sans-I/O: they never read a clock, and a flight
//! queued while a datagram is processed arms its retransmission timer from
//! the last time the engine was *told* ([`Connection::set_now`],
//! [`Connection::on_timeout`]). So the driver
//!
//! - keeps a single [`Clock`] per connection, handshake and data phase
//!   alike — restarting it at the end of the handshake sent every timer
//!   armed during the handshake (the DTLS 1.3 client's Finished above all)
//!   seconds into the future;
//! - tells the engine the time before every datagram it feeds;
//! - wakes up at the engine's deadline rather than at the next tick of a
//!   fixed poll interval.
//!
//! It also knows when a connection may be left alone:
//! [`Connection::handshake_flight_pending`] says that the peer may still
//! be inside its handshake — our Finished or our ACK for its Finished was
//! lost — and the socket must keep being read, and the timers fired, until
//! it is not (RFC 9147 §5.8.1, RFC 6347 §4.2.4).
//!
//! Nor do the engines see addresses. A [`Link`] is the socket plus, on a
//! server with connection IDs, the peer's current address: it follows the
//! peer to a new one only when the engine says the datagram qualifies
//! ([`Connection::datagram_allows_peer_address_update`], RFC 9146 §6).

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::util::{die, zero_buf};
use purecrypto::rng::{OsRng, RngCore};
use purecrypto::tls::{Config, Connection, Error};

/// How long a DTLS handshake may take. A flight lost `n` times in a row
/// costs 2ⁿ − 1 seconds of backoff (1 s doubling, RFC 9147 §5.8.2 / RFC
/// 6347 §4.2.4.1): this admits five consecutive losses of one flight.
pub(crate) const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(45);

/// How long a finished session is kept alive for the sake of a peer that
/// may not have completed its handshake
/// ([`Connection::handshake_flight_pending`]) before it is closed anyway:
/// four retransmissions of a final flight (1 + 2 + 4 + 8 s) and some slack.
pub(crate) const FINAL_FLIGHT_WAIT: Duration = Duration::from_secs(20);

/// Longest sleep in [`step`]: the callers' own deadlines are checked at
/// least this often.
const POLL: Duration = Duration::from_millis(250);

/// The connection's monotonic clock: the time since it was created, which
/// is what the engine's timers are expressed in.
pub(crate) struct Clock(Instant);

impl Clock {
    pub(crate) fn start() -> Self {
        Self(Instant::now())
    }

    pub(crate) fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// Encodes a peer's transport address the way the DTLS engines expect it
/// (RFC 9147 §5.1 return-routability / cookie binding, and the DTLS 1.3
/// ticket's address slot): 16 bytes of IPv6 (an IPv4 peer as its v4-mapped
/// form) followed by the 2-byte big-endian port.
fn peer_addr_bytes(peer: SocketAddr) -> Vec<u8> {
    let mut a = Vec::with_capacity(18);
    match peer.ip() {
        std::net::IpAddr::V4(v4) => a.extend_from_slice(&v4.to_ipv6_mapped().octets()),
        std::net::IpAddr::V6(v6) => a.extend_from_slice(&v6.octets()),
    }
    a.extend_from_slice(&peer.port().to_be_bytes());
    a
}

/// A server's connection with one client, from its first datagram on.
pub(crate) struct Served {
    pub(crate) conn: Connection,
    /// One clock for the connection's whole life (see the module docs).
    pub(crate) clock: Clock,
    pub(crate) peer: SocketAddr,
}

impl Served {
    /// An engine for the client at `peer`, given the ClientHello datagram
    /// it opened with.
    ///
    /// The DTLS cookie is bound to that source address. Without it a
    /// cookie-requiring server refuses to handshake at all (an
    /// address-independent cookie is replayable from any spoofed source),
    /// and with it the cookie becomes a real return-routability proof.
    pub(crate) fn start(cfg: &Config, peer: SocketAddr, hello: &[u8]) -> Self {
        let mut served = Self::new(cfg.clone(), peer, peer_addr_bytes(peer));
        served.feed(hello);
        served
    }

    /// An engine for a possible next connection from `peer`, whose current
    /// one is still being served: it accepts a ClientHello only once that
    /// has answered a cookie challenge *of this engine* — even on a
    /// `-no_cookie` server, and where the cookie could otherwise be skipped.
    fn challenger(cfg: &Config, peer: SocketAddr) -> Self {
        let mut cfg = cfg.clone();
        // A secret of its own: under the server's, the hellos that opened
        // the current connection would pass again when replayed.
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        cfg.cookie_secret = Some(secret.into());
        zero_buf(&mut secret);
        cfg.previous_cookie_secret = None;
        cfg.require_cookie = true;
        // A DTLS 1.3 ticket issued to this address would stand in for the
        // cookie (RFC 9147 §5.1), and the hello that presented it can be
        // replayed too. The engine compares addresses as opaque bytes, so
        // one more byte makes this a new address: resumption is unaffected,
        // at the price of a round trip (and of 0-RTT).
        let mut address = peer_addr_bytes(peer);
        address.push(0);
        Self::new(cfg, peer, address)
    }

    fn new(mut cfg: Config, peer: SocketAddr, address: Vec<u8>) -> Self {
        cfg.peer_address = address;
        let conn = Connection::server(&cfg)
            .unwrap_or_else(|e| die(format!("server config rejected: {e:?}")));
        Self {
            conn,
            clock: Clock::start(),
            peer,
        }
    }

    fn feed(&mut self, datagram: &[u8]) {
        self.conn.set_now(self.clock.now());
        let _ = self.conn.feed(datagram);
    }

    /// Whether the engine has accepted a ClientHello, and so has a flight
    /// of its own in the air. (A cookie challenge is not one: nothing is
    /// kept of it.)
    fn has_begun(&self) -> bool {
        self.conn.handshake_flight_pending()
    }
}

/// A connection's UDP socket and where its datagrams go.
///
/// A [`connected`](Self::connected) link is a `connect()`ed socket: the
/// kernel routes and filters by the 4-tuple, and a peer that moves is
/// simply not heard from any more. An [`addressed`](Self::addressed) link
/// keeps the socket unconnected and tracks the peer's address itself, so
/// that a client behind a NAT that rebinds, or one that moves networks,
/// keeps being served: a datagram from a new source address is fed to the
/// engine, and the address is adopted for replies only if the engine's
/// record layer vouches for it — a connection-ID record that authenticated
/// and is newer than anything received before (RFC 9146 §6; without a
/// connection ID no datagram ever qualifies). What this tool sends after
/// such a move is bounded by what it received (an echo, a close_notify),
/// so it cannot be turned into an amplifier by a spoofed source address;
/// an application whose replies are larger must test the new address
/// first (RFC 9147 §9: a reachability check before sending to it).
///
/// An [`accepting`](Self::accepting) link is the addressed link of a
/// `-naccept` server serving sequential connections on one socket. A
/// plaintext ClientHello is the start of the NEXT connection, and the
/// current engine would drop it as a stray epoch-0 record (RFC 9147
/// §4.5.2). It is unauthenticated and its source trivially spoofed, so it
/// must not by itself evict a live — possibly client-authenticated —
/// session; what the link does with it depends on where it comes from:
///
/// - from the current peer, once its handshake is complete (a
///   `-reconnect` client reusing its source port, whose close_notify for
///   the first connection may have been lost): answered with a cookie
///   challenge by the engine of a possible next connection, beside the
///   current one. Only when a ClientHello comes back with that cookie has
///   the client proved that it is there and has moved on (RFC 6347 §4.2.8,
///   RFC 9147 §5.11); then the current connection ends
///   ([`Step::Handoff`]) and that engine carries on as the next
///   ([`take_handoff`](Self::take_handoff));
/// - from any other address: discarded. The client that sent it
///   retransmits it on its backoff (RFC 6347 §4.2.4, RFC 9147 §5.8.2) and
///   is served once the current connection has ended, by the caller's own
///   wait for the next ClientHello.
pub(crate) struct Link {
    socket: UdpSocket,
    /// The peer, for an unconnected socket; `None` for a connected one.
    peer: Option<SocketAddr>,
    /// The last address change adopted, for the caller to report.
    moved: Option<(SocketAddr, SocketAddr)>,
    /// What to serve the next connection with, when there may be one (see
    /// the type docs).
    accepting: Option<Config>,
    /// The possible next connection of the current peer, once it has sent
    /// a ClientHello.
    next: Option<Served>,
}

impl Link {
    /// A link over a socket already `connect()`ed to the peer.
    pub(crate) fn connected(socket: UdpSocket) -> Self {
        Self {
            socket,
            peer: None,
            moved: None,
            accepting: None,
            next: None,
        }
    }

    /// A link over an unconnected socket, sending to `peer` until the
    /// engine lets a datagram move it.
    pub(crate) fn addressed(socket: UdpSocket, peer: SocketAddr) -> Self {
        Self {
            socket,
            peer: Some(peer),
            moved: None,
            accepting: None,
            next: None,
        }
    }

    /// An addressed link that also answers the current peer's ClientHello
    /// for its next connection, served with `cfg` (see the type docs).
    pub(crate) fn accepting(socket: UdpSocket, peer: SocketAddr, cfg: Config) -> Self {
        Self {
            accepting: Some(cfg),
            ..Self::addressed(socket, peer)
        }
    }

    /// Points an addressed link at the peer of the next connection.
    pub(crate) fn retarget(&mut self, peer: SocketAddr) {
        self.peer = Some(peer);
        self.moved = None;
        self.next = None;
    }

    /// Whether `src` is the current peer, and has been sent a cookie
    /// challenge: what it sends next is for [`offer`](Self::offer).
    pub(crate) fn has_challenged(&self, src: SocketAddr) -> bool {
        self.next.as_ref().is_some_and(|next| next.peer == src)
    }

    /// Gives a ClientHello (or a fragment of one) from the current peer to
    /// the engine of its next connection and sends the answer; `true` once
    /// that engine has accepted one.
    pub(crate) fn offer(&mut self, hello: &[u8]) -> bool {
        let (Some(cfg), Some(peer)) = (&self.accepting, self.peer) else {
            return false;
        };
        let mut next = match self.next.take() {
            Some(next) => next,
            None => Served::challenger(cfg, peer),
        };
        next.feed(hello);
        flush(&mut next.conn, self);
        self.next = Some(next);
        self.has_handoff()
    }

    /// The next connection, once its client has answered the cookie
    /// challenge.
    pub(crate) fn take_handoff(&mut self) -> Option<Served> {
        self.next.take_if(|next| next.has_begun())
    }

    /// Whether there is one to take.
    pub(crate) fn has_handoff(&self) -> bool {
        self.next.as_ref().is_some_and(Served::has_begun)
    }

    /// Replaces the socket (a client re-binding to a new local port, as a
    /// NAT rebinding would look to the server); the peer stays.
    pub(crate) fn replace_socket(&mut self, socket: UdpSocket) {
        self.socket = socket;
    }

    pub(crate) fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// The address change adopted since the last call, if any.
    pub(crate) fn take_move(&mut self) -> Option<(SocketAddr, SocketAddr)> {
        self.moved.take()
    }

    fn send(&self, dg: &[u8]) {
        let _ = match self.peer {
            Some(peer) => self.socket.send_to(dg, peer),
            None => self.socket.send(dg),
        };
    }

    fn recv(&self, buf: &mut [u8]) -> std::io::Result<(usize, Option<SocketAddr>)> {
        match self.peer {
            Some(_) => self.socket.recv_from(buf).map(|(n, a)| (n, Some(a))),
            None => self.socket.recv(buf).map(|n| (n, None)),
        }
    }

    /// After a datagram from `src` was fed: adopts `src` as the peer when
    /// it differs from the current address and the engine's record layer
    /// vouches for the datagram (see the type docs).
    fn note_source(&mut self, conn: &Connection, src: Option<SocketAddr>) {
        if let (Some(src), Some(cur)) = (src, self.peer)
            && src != cur
            && conn.datagram_allows_peer_address_update()
        {
            self.peer = Some(src);
            self.moved = Some((cur, src));
            // (A cookie challenge was for the old address.)
            self.next = None;
        }
    }
}

/// What one [`step`] saw.
pub(crate) enum Step {
    /// A datagram arrived and was processed.
    Datagram,
    /// Nothing arrived within the poll interval (a timer may have fired),
    /// or what arrived was not for this connection (on an accepting link, a
    /// ClientHello for the next one — see [`Link`]).
    Quiet,
    /// The socket failed — for a connected UDP socket typically an ICMP
    /// port-unreachable: the peer is gone.
    Gone,
    /// On an accepting link, the current peer has begun its next
    /// connection, and proved it ([`Link::take_handoff`]): this one is over.
    Handoff,
}

/// Sends every datagram the engine has queued (flights and their
/// retransmissions, ACKs, application data, alerts).
pub(crate) fn flush(conn: &mut Connection, link: &Link) {
    loop {
        let dg = conn.pop().unwrap_or_default();
        if dg.is_empty() {
            break;
        }
        link.send(&dg);
    }
}

/// Whether `dg` is a plaintext ClientHello — the start of a new DTLS
/// connection on a socket a `-naccept` server keeps across sequential
/// clients. Wire shape (RFC 9147 §4.1 / §5.3): a 13-byte plaintext record
/// header (`content_type = 22` handshake, `epoch = 0` at bytes 3..5)
/// carrying a handshake fragment whose type byte (at offset 13) is
/// `client_hello` (1). Once one connection is established, such a datagram
/// is the next client's opening flight: the current engine would drop it
/// as a spoofed epoch-0 record (RFC 9147 §4.5.2), so it is given to a
/// fresh engine — or, from an address other than the current peer's,
/// discarded until that connection has ended (see [`Link`]). The shape
/// is all that is checked: anyone can send it, which is why it must never
/// end a session on its own.
pub(crate) fn is_new_client_hello(dg: &[u8]) -> bool {
    dg.len() >= 14 && dg[0] == 22 && dg[3] == 0 && dg[4] == 0 && dg[13] == 1
}

/// Tells the engine the time and fires its retransmission timer if due.
pub(crate) fn tick(conn: &mut Connection, clock: &Clock) {
    let now = clock.now();
    conn.set_now(now);
    if let Some(t) = conn.next_timeout()
        && now >= t
    {
        conn.on_timeout(now);
    }
}

/// One turn of the driver: flushes what is queued, waits for a datagram
/// until the engine's next deadline (at most [`POLL`]), feeds it, fires
/// the timer if due, and flushes again. An error from the engine — an
/// authenticated protocol violation or a fatal alert; whatever is
/// spoofable is dropped silently inside it — is returned.
pub(crate) fn step(
    conn: &mut Connection,
    link: &mut Link,
    clock: &Clock,
    buf: &mut [u8],
) -> Result<Step, Error> {
    tick(conn, clock);
    flush(conn, link);
    let wait = match conn.next_timeout() {
        Some(t) => t.saturating_sub(clock.now()).min(POLL),
        None => POLL,
    };
    // A zero timeout means "block forever" to the socket API.
    let _ = link
        .socket
        .set_read_timeout(Some(wait.max(Duration::from_millis(1))));
    let seen = match link.recv(buf) {
        // A ClientHello on an accepting link (see `Link`). From another
        // address while this connection is live, in handshake or not:
        // discarded, and its sender retransmits. From the current peer:
        // its next connection, if it can show that it is there. (During
        // its handshake it is a retransmission, or its answer to a
        // HelloRetryRequest / HelloVerifyRequest, and is fed below.)
        Ok((n, Some(src)))
            if link.accepting.is_some()
                && is_new_client_hello(&buf[..n])
                && (Some(src) != link.peer || conn.is_handshake_complete()) =>
        {
            if Some(src) == link.peer && link.offer(&buf[..n]) {
                return Ok(Step::Handoff);
            }
            Step::Quiet
        }
        Ok((n, src)) => {
            conn.set_now(clock.now());
            let fed = conn.feed(&buf[..n]);
            // Adopt a new peer address before anything is sent in reply.
            link.note_source(conn, src);
            // An alert the engine queued on its way out still goes out.
            flush(conn, link);
            fed?;
            Step::Datagram
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Step::Quiet,
        Err(e) if crate::net::receive_again(&e) => Step::Quiet,
        // Windows reports an ICMP port-unreachable for an *earlier* send as
        // WSAECONNRESET on the next recv, even on an unconnected socket —
        // e.g. the reply that raced a client's rebind to its old, now
        // closed port (RFC 9146). On an unconnected (addressed) link that
        // says nothing about the current peer, so keep serving; only a
        // connected link treats it as the peer being gone.
        Err(e) if e.kind() == ErrorKind::ConnectionReset && link.peer.is_some() => Step::Quiet,
        Err(_) => Step::Gone,
    };
    tick(conn, clock);
    flush(conn, link);
    Ok(seen)
}

/// Keeps a finished session alive while the peer may still be inside its
/// handshake: reads and answers datagrams and fires the retransmission
/// timer until [`Connection::handshake_flight_pending`] turns `false`, the
/// peer closes, or [`FINAL_FLIGHT_WAIT`] passes. `on_data` receives the
/// application data that arrives meanwhile.
pub(crate) fn settle(
    conn: &mut Connection,
    link: &mut Link,
    clock: &Clock,
    buf: &mut [u8],
    mut on_data: impl FnMut(&mut Connection, Vec<u8>),
) {
    let until = clock.now() + FINAL_FLIGHT_WAIT;
    while conn.handshake_flight_pending() && !conn.received_close_notify() && clock.now() < until {
        match step(conn, link, clock, buf) {
            Ok(Step::Datagram) => {
                let plain = conn.recv().unwrap_or_default();
                if !plain.is_empty() {
                    on_data(conn, plain);
                    flush(conn, link);
                }
            }
            Ok(Step::Quiet) => {}
            // (A handoff: the next connection has begun, this one is over.)
            Ok(Step::Gone | Step::Handoff) | Err(_) => break,
        }
    }
}
