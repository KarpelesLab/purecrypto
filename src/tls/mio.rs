//! mio reactor I/O surface for the sans-I/O TLS engine (`mio` feature).
//!
//! Two pieces let a synchronous, single-threaded [`mio`] event loop drive the
//! engine, including a device-backed signer:
//!
//! - [`SignerSource`] (unix) wraps the signer's [`Readiness`](super::Readiness)
//!   as a [`mio::event::Source`], so its fd registers with a [`mio::Poll`]
//!   alongside your socket.
//! - [`drive_handshake`] runs a [`Connection`] handshake to
//!   completion against a non-blocking, mio-registered socket, registering the
//!   signer fd on demand when the engine asks for it;
//!   [`drive_handshake_deadline`] does so within a time limit, which a server
//!   facing untrusted clients needs.
//!
//! TLS only (stream transport); drive DTLS manually.

use std::io::{self, Read, Write};
use std::time::Instant;

use super::{Connection, Error, Step};

fn ioerr(e: Error) -> io::Error {
    io::Error::other(e)
}

/// The signer's [`Readiness`](super::Readiness) as a registerable
/// [`mio::event::Source`] (unix; a thin [`mio::unix::SourceFd`] over the fd).
///
/// Register it with your [`mio::Poll`] when [`drive`](super::Connection::drive)
/// yields [`Step::WantSigner`]; the fd is owned by the
/// signing operation and stays valid until the next
/// [`drive`](super::Connection::drive).
#[cfg(unix)]
pub struct SignerSource {
    fd: std::os::fd::RawFd,
}

#[cfg(unix)]
impl SignerSource {
    /// Wrap the readiness token's descriptor.
    pub fn new(readiness: &super::Readiness) -> Self {
        use std::os::fd::AsRawFd;
        SignerSource {
            fd: readiness.as_raw_fd(),
        }
    }
}

#[cfg(unix)]
impl ::mio::event::Source for SignerSource {
    fn register(
        &mut self,
        registry: &::mio::Registry,
        token: ::mio::Token,
        interests: ::mio::Interest,
    ) -> io::Result<()> {
        ::mio::unix::SourceFd(&self.fd).register(registry, token, interests)
    }
    fn reregister(
        &mut self,
        registry: &::mio::Registry,
        token: ::mio::Token,
        interests: ::mio::Interest,
    ) -> io::Result<()> {
        ::mio::unix::SourceFd(&self.fd).reregister(registry, token, interests)
    }
    fn deregister(&mut self, registry: &::mio::Registry) -> io::Result<()> {
        ::mio::unix::SourceFd(&self.fd).deregister(registry)
    }
}

/// Drive `conn`'s handshake to completion over a non-blocking, mio-compatible
/// `sock`, using `poll` as the reactor. `sock_token` / `signer_token` identify
/// the socket and (when the engine needs it) the signing device in the
/// `poll`'s event set; pass two distinct tokens.
///
/// The socket must already be non-blocking (e.g. `mio::net::TcpStream`). On
/// return, the socket has been deregistered from `poll`; the caller may
/// re-register it for application I/O.
///
/// This blocks the calling thread until the handshake ends, and **has no time
/// limit**: a peer that stays connected and silent holds it forever. Use
/// [`drive_handshake_deadline`] unless the peer is trusted or something else
/// closes the socket.
///
/// `poll` must be dedicated to this socket while the function runs. It waits
/// on `poll` with a private event buffer and discards every event it
/// receives, so the (edge-triggered) readiness of any other source registered
/// there would be lost. To run a handshake inside an event loop that serves
/// other sources, call [`Connection::drive`] from that loop instead.
pub fn drive_handshake<S>(
    conn: &mut Connection,
    sock: &mut S,
    poll: &mut ::mio::Poll,
    sock_token: ::mio::Token,
    signer_token: ::mio::Token,
) -> io::Result<()>
where
    S: ::mio::event::Source + Read + Write,
{
    drive_handshake_inner(conn, sock, poll, sock_token, signer_token, None)
}

/// [`drive_handshake`] with a time limit: fails with
/// [`io::ErrorKind::TimedOut`] if the handshake has not completed by
/// `deadline`, whether the time went into waiting for the peer, for the
/// signing device, or into a peer trickling bytes. `conn` cannot be resumed
/// after that; drop it with the socket.
///
/// The requirements on `sock`, `poll` and the tokens are those of
/// [`drive_handshake`].
pub fn drive_handshake_deadline<S>(
    conn: &mut Connection,
    sock: &mut S,
    poll: &mut ::mio::Poll,
    sock_token: ::mio::Token,
    signer_token: ::mio::Token,
    deadline: Instant,
) -> io::Result<()>
where
    S: ::mio::event::Source + Read + Write,
{
    drive_handshake_inner(conn, sock, poll, sock_token, signer_token, Some(deadline))
}

/// Waits on `poll`, failing with `TimedOut` once `deadline` has passed.
fn wait(
    poll: &mut ::mio::Poll,
    events: &mut ::mio::Events,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let timeout = match deadline {
        Some(d) => Some(check_deadline(d)?),
        None => None,
    };
    poll.poll(events, timeout)
}

/// The time left until `deadline`, or `TimedOut` when there is none.
fn check_deadline(deadline: Instant) -> io::Result<core::time::Duration> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(left) if !left.is_zero() => Ok(left),
        _ => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TLS handshake deadline passed",
        )),
    }
}

fn drive_handshake_inner<S>(
    conn: &mut Connection,
    sock: &mut S,
    poll: &mut ::mio::Poll,
    sock_token: ::mio::Token,
    signer_token: ::mio::Token,
    deadline: Option<Instant>,
) -> io::Result<()>
where
    S: ::mio::event::Source + Read + Write,
{
    use ::mio::{Events, Interest};

    poll.registry()
        .register(sock, sock_token, Interest::READABLE | Interest::WRITABLE)?;
    let mut events = Events::with_capacity(8);

    let result = drive_loop(conn, sock, poll, &mut events, signer_token, deadline);

    // A protocol failure leaves the fatal alert describing it queued in the
    // engine (`feed`/`drive` return before the loop's next `WantWrite`).
    // Make one non-blocking attempt to put it on the wire so the peer learns
    // *why* the handshake died instead of seeing a bare FIN; never block or
    // mask the primary error for it.
    if result.is_err()
        && let Ok(out) = conn.pop()
        && !out.is_empty()
    {
        let mut off = 0;
        while off < out.len() {
            match sock.write(&out[off..]) {
                Ok(0) => break,
                Ok(n) => off += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = sock.flush();
    }

    // Always leave the socket deregistered, regardless of outcome.
    let _ = poll.registry().deregister(sock);
    result
}

fn drive_loop<S>(
    conn: &mut Connection,
    sock: &mut S,
    poll: &mut ::mio::Poll,
    events: &mut ::mio::Events,
    signer_token: ::mio::Token,
    deadline: Option<Instant>,
) -> io::Result<()>
where
    S: ::mio::event::Source + Read + Write,
{
    let _ = signer_token;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let step = conn.drive().map_err(ioerr)?;
        // Checked on every step, not only when about to wait: a peer whose
        // next byte is always there already must not extend the handshake.
        if let Some(d) = deadline
            && !matches!(step, Step::Complete)
        {
            check_deadline(d)?;
        }
        match step {
            Step::Complete => return Ok(()),
            Step::WantWrite => {
                let out = conn.pop().map_err(ioerr)?;
                let mut off = 0;
                while off < out.len() {
                    match sock.write(&out[off..]) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(n) => off += n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            wait(poll, events, deadline)?;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            Step::WantRead => {
                // Drive again after every successful read. The final flight
                // can already include application data and close_notify,
                // with a transport EOF immediately behind it. Only block
                // after WouldBlock so the edge-triggered poll stays armed.
                match sock.read(&mut buf) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed during handshake",
                        ));
                    }
                    Ok(n) => {
                        let mut fed = 0;
                        while fed < n {
                            fed += conn.feed(&buf[fed..n]).map_err(ioerr)?;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        wait(poll, events, deadline)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            Step::WantSigner(readiness) => {
                #[cfg(unix)]
                if let Some(r) = readiness {
                    // Register the signer fd on a DEDICATED poll and block on it,
                    // so we never disturb (and lose, under edge-triggering) the
                    // socket's readiness on the caller's `poll`.
                    let mut src = SignerSource::new(&r);
                    let mut spoll = ::mio::Poll::new()?;
                    spoll
                        .registry()
                        .register(&mut src, signer_token, ::mio::Interest::READABLE)?;
                    let mut sev = ::mio::Events::with_capacity(4);
                    loop {
                        wait(&mut spoll, &mut sev, deadline)?;
                        if sev.iter().any(|ev| ev.token() == signer_token) {
                            break;
                        }
                    }
                    continue;
                }
                // No waitable fd (or non-unix): just re-drive. In-process keys
                // never reach here.
                let _ = &readiness;
            }
        }
    }
}
