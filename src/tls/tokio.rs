//! Tokio async I/O surface for the sans-I/O TLS engine (`tokio` feature).
//!
//! [`TlsStream`] wraps a [`Connection`] plus any tokio
//! [`AsyncRead`] + [`AsyncWrite`] transport (typically a `tokio::net::TcpStream`)
//! and turns the sans-I/O [`drive`](super::Connection::drive) loop into an
//! ordinary async stream: [`handshake`](TlsStream::handshake) runs the
//! handshake to completion. The stream implements [`AsyncRead`], [`AsyncBufRead`]
//! and [`AsyncWrite`] over the TLS record layer. For example,
//! `tokio::io::AsyncBufReadExt::read_line` works directly on the stream.
//!
//! When the server identity is a device-backed [`HandshakeSigner`](super::HandshakeSigner)
//! (TPM/HSM), the handshake transparently awaits the signer's
//! [`Readiness`](super::Readiness) through [`tokio::io::unix::AsyncFd`] — the
//! caller writes no signing glue and never sees the device.
//!
//! TLS only: an async byte stream maps onto TLS, not DTLS datagrams. Drive DTLS
//! connections manually with [`Connection::drive`](super::Connection::drive).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::pin::Pin;
use core::task::{Context, Poll, Waker, ready};
use std::io;

use ::tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{Connection, Error, Step};

fn ioerr(e: Error) -> io::Error {
    io::Error::other(e)
}

/// The most output the engine may have queued in answer to input, without the
/// transport accepting it, before the stream stops reading.
///
/// A TLS 1.3 peer can have us queue a `KeyUpdate` for every few dozen bytes it
/// sends (RFC 8446 §4.6.3). If it never reads, those replies have nowhere to
/// go, and a stream that kept reading would collect them without bound. Not
/// reading hands the problem to the transport's own flow control. A peer that
/// does read never gets here: the replies amount to some 600 `KeyUpdate`s.
///
/// Application data is not counted. Two peers that each wait for the other to
/// take a large write must both go on reading, and [`poll_write`] already
/// bounds what it queues.
///
/// [`poll_write`]: AsyncWrite::poll_write
const MAX_UNSENT_REPLIES: usize = 16 * 1024;

/// Yield to the executor exactly once, then resume. Dependency-free equivalent
/// of `tokio::task::yield_now` (avoids pulling tokio's `rt` feature); used only
/// on the degenerate no-fd-yet-pending signer path.
async fn yield_once() {
    struct YieldOnce(bool);
    impl core::future::Future for YieldOnce {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
    YieldOnce(false).await;
}

/// Which side of a [`TlsStream`] a poll came from. After
/// `::tokio::io::split` they are different tasks.
#[derive(Clone, Copy)]
enum Half {
    Read,
    Write,
}

impl Half {
    fn other(self) -> Self {
        match self {
            Half::Read => Half::Write,
            Half::Write => Half::Read,
        }
    }
}

/// A waker for the two tasks sharing a split stream.
struct WakeBoth(Waker, Waker);

impl std::task::Wake for WakeBoth {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}

/// An async TLS stream: a [`Connection`] bridged onto a tokio
/// [`AsyncRead`] + [`AsyncWrite`] transport. Construct via
/// [`handshake`](Self::handshake).
pub struct TlsStream<S> {
    conn: Connection,
    sock: S,
    // Cursors into the connection's own queues. Neither partial reads nor
    // partial writes require a memmove. Only extraction compacts them.
    rpos: usize,
    wpos: usize,
    write_error: Option<io::Error>,
    // The task of each `Half` whose last flush is still pending. Both wait
    // for the same transport readiness, and a transport keeps only the last
    // waker it was polled with.
    flushing: [Option<Waker>; 2],
    // Bytes queued by `feed` behind output the transport had yet to take.
    // See `MAX_UNSENT_REPLIES`.
    unsent_replies: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// Drive `conn`'s handshake to completion over `sock`, returning the ready
    /// stream. Build `conn` yourself with
    /// [`Connection::client`](super::Connection::client) /
    /// [`server`](super::Connection::server); the cert chain, RNG
    /// ([`ConfigBuilder::rng`](super::ConfigBuilder::rng)), and any device
    /// [`HandshakeSigner`](super::HandshakeSigner) come from its `Config`.
    pub async fn handshake(mut conn: Connection, mut sock: S) -> io::Result<Self> {
        if conn.is_datagram() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TlsStream requires a stream TLS connection",
            ));
        }
        match Self::handshake_loop(&mut conn, &mut sock).await {
            Ok(()) => Ok(TlsStream {
                conn,
                sock,
                rpos: 0,
                write_error: None,
                wpos: 0,
                flushing: [None, None],
                unsent_replies: 0,
            }),
            Err(e) => {
                // A protocol failure leaves the fatal alert describing it
                // queued in the engine (`feed`/`drive` return before the
                // loop's next `WantWrite`). Make one non-blocking attempt to
                // put it on the wire so the peer learns *why* the handshake
                // died instead of seeing a bare FIN; never delay or mask the
                // primary error for it.
                if let Ok(out) = conn.pop()
                    && !out.is_empty()
                {
                    let mut sock = Pin::new(&mut sock);
                    core::future::poll_fn(|cx| {
                        let _ = sock.as_mut().poll_write(cx, &out);
                        Poll::Ready(())
                    })
                    .await;
                }
                Err(e)
            }
        }
    }

    /// The handshake driver proper; `Ok(())` once the engine reports
    /// completion and its final flight has been flushed.
    async fn handshake_loop(conn: &mut Connection, sock: &mut S) -> io::Result<()> {
        let mut rd = [0u8; 16 * 1024];
        loop {
            match conn.drive().map_err(ioerr)? {
                Step::WantWrite => {
                    let out = conn.pop().map_err(ioerr)?;
                    if !out.is_empty() {
                        sock.write_all(&out).await?;
                        sock.flush().await?;
                    }
                }
                Step::WantRead => {
                    let n = sock.read(&mut rd).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed during handshake",
                        ));
                    }
                    let mut fed = 0;
                    while fed < n {
                        fed += conn.feed(&rd[fed..n]).map_err(ioerr)?;
                    }
                }
                Step::WantSigner(readiness) => {
                    // The signing device needs servicing. Await its fd through
                    // the reactor, then re-drive so the SignOp can make progress.
                    #[cfg(unix)]
                    if let Some(r) = readiness {
                        use ::tokio::io::Interest;
                        use ::tokio::io::unix::AsyncFd;
                        // AsyncFd registers the (borrowed) fd; dropping it only
                        // deregisters — `Readiness` does not own/close the fd, so
                        // the SignOp retains it.
                        //
                        // SAFETY: `Readiness::from_raw_fd`'s contract — the fd is
                        // valid, open, and refers to the same file description for
                        // as long as the token is in use. This `AsyncFd` lives only
                        // for the `readable().await` below, inside the handshake
                        // step that received the token, which is exactly the span
                        // the `SignOp` guarantees.
                        #[allow(unsafe_code)]
                        let afd = unsafe { AsyncFd::register_with_interest(r, Interest::READABLE) }
                            .map_err(io::Error::from)?;
                        let mut guard = afd.readable().await?;
                        guard.clear_ready();
                        continue;
                    }
                    // No waitable fd (or non-unix): cooperatively yield, then
                    // re-drive. In-process keys never reach here.
                    let _ = &readiness;
                    yield_once().await;
                }
                Step::Complete => return Ok(()),
            }
        }
    }

    /// The negotiated protocol version, once known.
    pub fn negotiated_version(&self) -> Option<super::ProtocolVersion> {
        self.conn.negotiated_version()
    }

    /// The application protocol selected by ALPN, if any.
    pub fn alpn_selected(&self) -> Option<&[u8]> {
        self.conn.alpn_selected()
    }

    /// Queue a TLS 1.3 KeyUpdate and ask the peer to update its keys too.
    /// Call `flush().await` to send it without waiting for the next write.
    /// An I/O error while flushing leaves the update queued for retry.
    /// TLS 1.2 has no KeyUpdate and returns [`Error::InappropriateState`].
    pub fn request_key_update(&mut self) -> Result<(), Error> {
        self.conn.request_key_update()
    }

    /// Server: take the 0-RTT early data accepted during the handshake, all
    /// of which has arrived by the time [`handshake`](Self::handshake)
    /// returns. Empty when none was accepted, or once taken.
    ///
    /// Reads never return these bytes, because early data is **replayable by
    /// an active attacker** (RFC 8446 §8): act on it only where doing so
    /// twice is harmless. See [`Connection::take_early_data`]. A server that
    /// enables [`max_early_data`](super::ConfigBuilder::max_early_data) must
    /// call this, or a request its client sent as early data is lost.
    pub fn take_early_data(&mut self) -> Result<Vec<u8>, Error> {
        self.conn.take_early_data()
    }

    /// Borrow the transport, for example to inspect its peer address.
    pub fn get_ref(&self) -> &S {
        &self.sock
    }

    /// Inspect the negotiated TLS parameters and peer certificates.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Consume the stream, returning the inner [`Connection`] and transport.
    /// [`Connection::recv`] returns any unread plaintext and [`Connection::pop`]
    /// returns the exact unsent wire suffix, even midway through a record.
    /// Keep using the same transport. Call `flush` first to observe any
    /// deferred I/O error or to finish sending before handover.
    pub fn into_inner(mut self) -> (Connection, S) {
        if let Some((plain, wire)) = self.conn.stream_buffers() {
            if self.rpos != 0 {
                let left = plain.len() - self.rpos;
                plain.copy_within(self.rpos.., 0);
                super::conn::wipe(&mut plain[left..]);
                plain.truncate(left);
            }
            wire.drain(..self.wpos);
        }
        (self.conn, self.sock)
    }

    /// Drain any output on behalf of `half`. If the other half is waiting for
    /// the same thing it stays registered, and is woken once the wait is over.
    fn flush_wbuf(&mut self, cx: &mut Context<'_>, half: Half) -> Poll<io::Result<()>> {
        let other = self.flushing[half.other() as usize].take();
        let res = match &other {
            Some(w) if !w.will_wake(cx.waker()) => {
                let both = Arc::new(WakeBoth(cx.waker().clone(), w.clone())).into();
                self.write_out(&mut Context::from_waker(&both))
            }
            _ => self.write_out(cx),
        };
        if res.is_pending() {
            self.flushing[half.other() as usize] = other;
            self.flushing[half as usize] = Some(cx.waker().clone());
        } else {
            self.flushing[half as usize] = None;
            if let Some(w) = other {
                w.wake();
            }
        }
        res
    }

    /// Write out the engine's output. An error after accepting plaintext
    /// belongs to the next explicit write, flush or shutdown, even if a read
    /// intervenes.
    fn write_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(e) = self.write_error.take() {
            return Poll::Ready(Err(e));
        }
        let (_, wire) = self.conn.stream_buffers().expect("established stream TLS");
        while self.wpos < wire.len() {
            match Pin::new(&mut self.sock).poll_write(cx, &wire[self.wpos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => self.wpos += n,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        wire.clear();
        self.wpos = 0;
        self.unsent_replies = 0;
        Poll::Ready(Ok(()))
    }

    fn try_flush(&mut self, cx: &mut Context<'_>, half: Half) {
        if self.write_error.is_none()
            && let Poll::Ready(Err(e)) = self.flush_wbuf(cx, half)
        {
            self.write_error = Some(e);
        }
    }

    // Drive inbound TLS until fill_buf can return plaintext or clean EOF.
    // Keep the borrow of the returned slice outside the loop, so the
    // engine can freely append to its input queue on each feed.
    fn poll_input(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let (plain, _) = self.conn.stream_buffers().expect("established stream TLS");
            if self.rpos < plain.len() {
                return Poll::Ready(Ok(()));
            }
            // A read-only application must still retry pending replies
            // (e.g. a KeyUpdate) when the socket becomes writable.
            self.try_flush(cx, Half::Read);
            // The peer may keep the transport open after closing its TLS
            // write side. Once all preceding plaintext is drained, the
            // close_notify itself is EOF (RFC 8446 §6.1).
            if self.conn.received_close_notify() {
                return Poll::Ready(Ok(()));
            }
            // Reading more would only queue more that cannot leave (or the
            // flush above would have reset the count).
            if self.unsent_replies > MAX_UNSENT_REPLIES {
                return match &self.write_error {
                    // Nothing retries the flush until the application takes
                    // the error from a write or flush, so waiting for it
                    // would never end. Leave it there to be taken.
                    Some(e) => Poll::Ready(Err(io::Error::new(
                        e.kind(),
                        "TLS replies to the peer cannot be sent",
                    ))),
                    // The flush registered this task.
                    None => Poll::Pending,
                };
            }
            // Need more ciphertext from the socket.
            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.sock).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        // Transport EOF before close_notify may be truncation.
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed connection without close_notify (possible truncation attack)",
                        )));
                    }
                    let (_, wire) = self.conn.stream_buffers().expect("established stream TLS");
                    let queued = wire.len();
                    let mut fed = 0;
                    let mut feed_err = None;
                    while fed < filled.len() {
                        match self.conn.feed(&filled[fed..]) {
                            Ok(n) => fed += n,
                            Err(e) => {
                                feed_err = Some(e);
                                break;
                            }
                        }
                    }
                    // What lands in an empty queue is not a backlog yet. It
                    // may also be application data a TLS 1.2 renegotiation
                    // held back: that is released by a flight that answers
                    // ours, so never behind unsent output.
                    if queued != 0 {
                        let (_, wire) = self.conn.stream_buffers().expect("established stream TLS");
                        self.unsent_replies += wire.len() - queued;
                    }
                    // Try to deliver replies and fatal alerts even on error.
                    // Never delay or replace the primary protocol error.
                    self.try_flush(cx, Half::Read);
                    if let Some(e) = feed_err {
                        return Poll::Ready(Err(ioerr(e)));
                    }
                }
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncBufRead for TlsStream<S> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        ready!(this.poll_input(cx))?;
        let (plain, _) = this.conn.stream_buffers().expect("established stream TLS");
        Poll::Ready(Ok(&plain[this.rpos..]))
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        let (plain, _) = this.conn.stream_buffers().expect("established stream TLS");
        assert!(
            amt <= plain.len() - this.rpos,
            "consumed beyond TLS plaintext"
        );
        this.rpos += amt;
        if this.rpos == plain.len() {
            super::conn::wipe(plain);
            plain.clear();
            this.rpos = 0;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let plain = ready!(self.as_mut().poll_fill_buf(cx))?;
        let n = plain.len().min(buf.remaining());
        buf.put_slice(&plain[..n]);
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.flush_wbuf(cx, Half::Write))?;
        // Bound queued application data even for very large write_all calls.
        let n = buf.len().min(64 * 1024);
        if n != 0 {
            this.conn.send(&buf[..n]).map_err(ioerr)?;
            // Once accepted, reporting a transport error here would cause
            // the caller to submit the same plaintext a second time.
            this.try_flush(cx, Half::Write);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.flush_wbuf(cx, Half::Write))?;
        Pin::new(&mut this.sock).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.flush_wbuf(cx, Half::Write))?;
        // Emit close_notify, then flush it before shutting the transport.
        this.conn.close().map_err(ioerr)?;
        ready!(this.flush_wbuf(cx, Half::Write))?;
        Pin::new(&mut this.sock).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    //! Liveness of the read path: replies the engine generates while the
    //! application only *reads* (a `KeyUpdate` answer, the fatal alert of a
    //! failed `feed`) must still reach the peer.

    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};
    use core::time::Duration;
    use std::io;

    use ::tokio::io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf,
        duplex,
    };

    use super::{MAX_UNSENT_REPLIES, TlsStream};
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
    use crate::hash::Sha256;
    use crate::rng::{HmacDrbg, OsRng};
    use crate::tls::conn::{ClientConfig, ClientConnection};
    use crate::tls::{AlertDescription, Config, Connection, Error, RootCertStore, SigningKey};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    const TIMEOUT: Duration = Duration::from_secs(10);

    /// A transport that answers the next `stalls` `poll_write`s with
    /// `Pending` (waking itself so the task is re-polled), then passes
    /// through. Models a socket whose send buffer is momentarily full — the
    /// case where a read-side flush cannot complete immediately.
    struct StallWrites<S> {
        inner: S,
        stalls: Arc<AtomicUsize>,
        // If set, make one short write (if requested) then fail once.
        failure: Option<(usize, io::ErrorKind)>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for StallWrites<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for StallWrites<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.stalls.load(Ordering::SeqCst) > 0 {
                self.stalls.fetch_sub(1, Ordering::SeqCst);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some((prefix, kind)) = self.failure.take() {
                if prefix == 0 {
                    return Poll::Ready(Err(kind.into()));
                }
                self.failure = Some((0, kind));
                let n = prefix.min(buf.len());
                return Pin::new(&mut self.inner).poll_write(cx, &buf[..n]);
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn server_config() -> (Config, Vec<u8>) {
        let mut kg = HmacDrbg::<Sha256>::new(b"tokio-unit", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut kg);
        let name = DistinguishedName::common_name("tokio.example");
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
            &["tokio.example"],
        )
        .unwrap();
        let leaf = cert.to_der().to_vec();
        let cfg = Config::builder()
            .tls_only()
            .rng(Arc::new(OsRng))
            .identity(alloc::vec![leaf.clone()], SigningKey::Ecdsa(key))
            .build();
        (cfg, leaf)
    }

    /// A raw (sans-I/O) client engine: the peer we drive by hand so the test
    /// controls exactly which records it sends and observes.
    fn raw_client(leaf: Vec<u8>) -> ClientConnection {
        let mut roots = RootCertStore::new();
        roots.add_der(leaf).unwrap();
        ClientConnection::new(ClientConfig::new(roots), "tokio.example", &mut OsRng).unwrap()
    }

    /// Pumps the raw client through its handshake over `pipe`, then drains
    /// whatever the server already wrote (its NewSessionTicket flight) so
    /// the pipe is empty when the test starts poking at it.
    async fn pump_raw_client(client: &mut ClientConnection, pipe: &mut DuplexStream) {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let out = client.write_tls();
            if !out.is_empty() {
                pipe.write_all(&out).await.unwrap();
            }
            if !client.is_handshaking() {
                break;
            }
            let n = pipe.read(&mut buf).await.unwrap();
            assert!(n > 0, "server closed during handshake");
            client.read_tls(&buf[..n]);
            client.process_new_packets().unwrap();
        }
        // The server's `handshake` future has already completed by the time
        // this matters, so everything it wrote is sitting in the duplex
        // buffer.
        client.read_tls(&available(pipe));
        client.process_new_packets().unwrap();
    }

    /// Everything `pipe` holds, without waiting for more.
    fn available(pipe: &mut DuplexStream) -> Vec<u8> {
        let mut cx = Context::from_waker(Waker::noop());
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let mut rb = ReadBuf::new(&mut buf);
            match Pin::new(&mut *pipe).poll_read(&mut cx, &mut rb) {
                Poll::Ready(r) => r.unwrap(),
                Poll::Pending => return out,
            }
            if rb.filled().is_empty() {
                return out;
            }
            out.extend_from_slice(rb.filled());
        }
    }

    /// Server `TlsStream` (over a stalling transport) handshaken against a
    /// raw client engine on the other end of a duplex pipe.
    async fn handshaken_pair() -> (
        TlsStream<StallWrites<DuplexStream>>,
        Arc<AtomicUsize>,
        ClientConnection,
        DuplexStream,
    ) {
        let (cfg, leaf) = server_config();
        let (a, mut b) = duplex(64 * 1024);
        let stalls = Arc::new(AtomicUsize::new(0));
        let sock = StallWrites {
            inner: a,
            stalls: stalls.clone(),
            failure: None,
        };
        let conn = Connection::server(&cfg).unwrap();
        let mut client = raw_client(leaf);
        let (tls, ()) = ::tokio::join!(
            TlsStream::handshake(conn, sock),
            pump_raw_client(&mut client, &mut b)
        );
        (tls.unwrap(), stalls, client, b)
    }

    /// Stands in for a task: records whether it was woken.
    #[derive(Default)]
    struct Task(AtomicBool);

    impl std::task::Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl Task {
        fn take_woken(&self) -> bool {
            self.0.swap(false, Ordering::SeqCst)
        }
    }

    /// Writes application data until the transport is full.
    fn fill_transport(tls: &mut TlsStream<StallWrites<DuplexStream>>, cx: &mut Context<'_>) {
        while let Poll::Ready(r) = Pin::new(&mut *tls).poll_write(cx, &[0x42; 16 * 1024]) {
            r.unwrap();
        }
    }

    /// The halves of a split stream wait on the same transport readiness,
    /// and the transport remembers one waker. A reader that retries pending
    /// output must not take the registration from a blocked writer: once the
    /// peer drained the transport, the writer slept forever.
    #[::tokio::test]
    async fn blocked_writer_is_woken_after_the_reader_polls() {
        // No cooperative budget: its forced yields would wake the tasks too.
        ::tokio::task::unconstrained(async {
            let (mut tls, _, _client, mut pipe) = handshaken_pair().await;
            let (writer, reader) = (Arc::new(Task::default()), Arc::new(Task::default()));
            let (ww, rw) = (writer.clone().into(), reader.clone().into());
            fill_transport(&mut tls, &mut Context::from_waker(&ww));
            let mut buf = [0u8; 16];
            let read = Pin::new(&mut tls)
                .poll_read(&mut Context::from_waker(&rw), &mut ReadBuf::new(&mut buf));
            assert!(read.is_pending());
            assert!(!writer.take_woken() && !reader.take_woken());

            assert!(!available(&mut pipe).is_empty());
            assert!(reader.take_woken());
            assert!(writer.take_woken(), "the blocked writer was forgotten");
        })
        .await;
    }

    /// The client's half of a key-update flood: each round is one record of
    /// application data and one `KeyUpdate(update_requested)`. Returns `false`
    /// once the transport takes no more, leaving the rest in `unsent`.
    fn send_flood_round(
        client: &mut ClientConnection,
        pipe: &mut DuplexStream,
        unsent: &mut Vec<u8>,
    ) -> bool {
        client.send_application_data(b"x").unwrap();
        client.request_key_update().unwrap();
        unsent.extend(client.write_tls());
        push(pipe, unsent)
    }

    /// Writes as much of `unsent` as `pipe` takes now; `true` if all of it.
    fn push(pipe: &mut DuplexStream, unsent: &mut Vec<u8>) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        while !unsent.is_empty()
            && let Poll::Ready(n) = Pin::new(&mut *pipe).poll_write(&mut cx, unsent)
        {
            unsent.drain(..n.unwrap());
        }
        unsent.is_empty()
    }

    /// Reads until the stream has nothing more to give, counting the
    /// plaintext bytes in `received`.
    fn read_available(
        tls: &mut TlsStream<StallWrites<DuplexStream>>,
        cx: &mut Context<'_>,
        received: &mut usize,
    ) -> io::Result<()> {
        loop {
            let mut buf = [0u8; 1024];
            let mut rb = ReadBuf::new(&mut buf);
            match Pin::new(&mut *tls).poll_read(cx, &mut rb) {
                Poll::Ready(r) => r?,
                Poll::Pending => return Ok(()),
            }
            assert!(!rb.filled().is_empty(), "unexpected EOF");
            *received += rb.filled().len();
        }
    }

    /// TLSAPI-6: a peer that requests key updates and never reads makes the
    /// engine queue a reply per request. The stream must stop reading instead
    /// of collecting them, and carry on, with nothing lost, once the peer
    /// reads again.
    #[::tokio::test]
    async fn unread_replies_stop_the_reader_until_the_peer_reads() {
        ::tokio::task::unconstrained(async {
            let (mut tls, _, mut client, mut pipe) = handshaken_pair().await;
            let (writer, reader) = (Arc::new(Task::default()), Arc::new(Task::default()));
            let (ww, rw) = (writer.clone().into(), reader.clone().into());
            let (mut wcx, mut rcx) = (Context::from_waker(&ww), Context::from_waker(&rw));
            fill_transport(&mut tls, &mut wcx);
            let app_data = tls.conn.stream_buffers().unwrap().1.len();

            let (mut unsent, mut rounds, mut received) = (Vec::new(), 1, 0);
            while send_flood_round(&mut client, &mut pipe, &mut unsent) {
                read_available(&mut tls, &mut rcx, &mut received).unwrap();
                let queued = tls.conn.stream_buffers().unwrap().1.len();
                assert!(
                    queued <= app_data + MAX_UNSENT_REPLIES + 1024,
                    "{queued} bytes queued after {rounds} rounds"
                );
                rounds += 1;
            }
            assert!(received < rounds, "the stream kept reading");

            // The writer polls last. Draining the transport must still wake
            // the reader, which waits for nothing else.
            assert!(
                Pin::new(&mut tls)
                    .poll_write(&mut wcx, b"more")
                    .is_pending()
            );
            writer.take_woken();
            reader.take_woken();
            let mut wire = available(&mut pipe);
            assert!(writer.take_woken() && reader.take_woken());

            while received < rounds {
                let before = (received, unsent.len());
                read_available(&mut tls, &mut rcx, &mut received).unwrap();
                wire.extend(available(&mut pipe));
                push(&mut pipe, &mut unsent);
                assert_ne!(before, (received, unsent.len()), "no progress");
            }
            assert_eq!(received, rounds);
            // Nothing was lost on the way out either: whole records, one or
            // more per write and one per reply. (The client's own flood
            // guard would refuse that many updates in a row.)
            tls.flush().await.unwrap();
            wire.extend(available(&mut pipe));
            let (mut off, mut replies) = (0, 0);
            while off < wire.len() {
                let len = usize::from(u16::from_be_bytes([wire[off + 3], wire[off + 4]]));
                replies += usize::from(len == 4 + 1 + 1 + 16);
                off += 5 + len;
            }
            assert_eq!(off, wire.len());
            assert_eq!(replies, tls.connection().sent_key_updates() as usize);
        })
        .await;
    }

    /// With a failed write waiting for the application to take it, no flush
    /// is retried, so the reader cannot wait for one: it reports the failure.
    /// The original error stays for the next flush.
    #[::tokio::test]
    async fn unsendable_replies_fail_the_reader() {
        ::tokio::task::unconstrained(async {
            let (mut tls, _, mut client, mut pipe) = handshaken_pair().await;
            tls.sock.failure = Some((0, io::ErrorKind::TimedOut));
            let mut cx = Context::from_waker(Waker::noop());
            let (mut unsent, mut rounds, mut received) = (Vec::new(), 0, 0);
            let err = loop {
                assert!(send_flood_round(&mut client, &mut pipe, &mut unsent));
                rounds += 1;
                assert!(rounds < 10_000, "the stream kept reading");
                if let Err(e) = read_available(&mut tls, &mut cx, &mut received) {
                    break e;
                }
            };
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);

            let err = tls.flush().await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            tls.flush().await.unwrap();
            while received < rounds {
                received += tls.read(&mut [0; 64]).await.unwrap();
            }
            assert_eq!(received, rounds);
        })
        .await;
    }

    #[::tokio::test]
    async fn retry_interrupted_write_exactly_once() {
        for prefix in [0, 7] {
            let (mut tls, _, mut client, mut pipe) = handshaken_pair().await;
            tls.sock.failure = Some((prefix, io::ErrorKind::Interrupted));
            tls.write_all(b"hello").await.unwrap();
            tls.shutdown().await.unwrap();
            let mut wire = Vec::new();
            pipe.read_to_end(&mut wire).await.unwrap();
            client.read_tls(&wire);
            client.process_new_packets().unwrap();
            assert_eq!(client.take_received_plaintext(), b"hello");
        }
    }

    #[::tokio::test]
    async fn flush_reports_error_after_a_partial_write() {
        let (mut tls, _, mut client, mut pipe) = handshaken_pair().await;
        tls.sock.failure = Some((7, io::ErrorKind::TimedOut));
        assert_eq!(tls.write(b"hello").await.unwrap(), 5);
        // An intervening read must not swallow the deferred error.
        client.send_application_data(b"ping").unwrap();
        pipe.write_all(&client.write_tls()).await.unwrap();
        tls.read_exact(&mut [0; 4]).await.unwrap();
        assert_eq!(
            tls.flush().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        tls.write_all(b" world").await.unwrap();
        tls.shutdown().await.unwrap();
        let mut wire = Vec::new();
        pipe.read_to_end(&mut wire).await.unwrap();
        client.read_tls(&wire);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"hello world");
    }

    #[::tokio::test]
    async fn into_inner_preserves_unread_plaintext_and_pending_output() {
        let (mut tls, stalls, mut client, mut pipe) = handshaken_pair().await;
        client.send_application_data(b"hello").unwrap();
        pipe.write_all(&client.write_tls()).await.unwrap();
        let mut one = [0; 1];
        tls.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"h");
        stalls.store(1, Ordering::SeqCst);
        tls.write_all(b"world").await.unwrap();

        let (mut conn, mut sock) = tls.into_inner();
        assert!(conn.export_established().is_err());
        assert_eq!(conn.recv().unwrap(), b"ello");
        assert!(conn.export_established().is_err());
        let pending = conn.pop().unwrap();
        assert!(!pending.is_empty());
        sock.write_all(&pending).await.unwrap();
        sock.shutdown().await.unwrap();
        let mut wire = Vec::new();
        pipe.read_to_end(&mut wire).await.unwrap();
        client.read_tls(&wire);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"world");
        conn.export_established().unwrap();
    }

    #[::tokio::test]
    async fn buffered_and_ordinary_reads_share_one_cursor() {
        let (mut tls, _, mut client, mut pipe) = handshaken_pair().await;
        client.send_application_data(b"one\ntwo\nthree").unwrap();
        pipe.write_all(&client.write_tls()).await.unwrap();

        let initial = tls.fill_buf().await.unwrap();
        assert_eq!(initial, b"one\ntwo\nthree");
        let ptr = initial.as_ptr();
        assert_eq!(tls.fill_buf().await.unwrap().as_ptr(), ptr);
        tls.consume(2);
        let mut pair = [0; 2];
        tls.read_exact(&mut pair).await.unwrap();
        assert_eq!(&pair, b"e\n");
        let mut line = std::string::String::new();
        assert_eq!(tls.read_line(&mut line).await.unwrap(), 4);
        assert_eq!(line, "two\n");
        assert_eq!(tls.fill_buf().await.unwrap(), b"three");
        let (mut conn, _) = tls.into_inner();
        assert_eq!(conn.recv().unwrap(), b"three");
    }

    #[::tokio::test]
    async fn buffered_reads_span_records_and_finish_at_tls_eof() {
        let (mut tls, _, mut client, mut pipe) = handshaken_pair().await;
        client.send_application_data(&[b'a'; 16384]).unwrap();
        client.send_application_data(b"b\nlast").unwrap();
        client.send_close_notify();
        pipe.write_all(&client.write_tls()).await.unwrap();
        let mut line = Vec::new();
        assert_eq!(tls.read_until(b'\n', &mut line).await.unwrap(), 16386);
        assert!(line[..16384].iter().all(|b| *b == b'a'));
        assert_eq!(&line[16384..], b"b\n");
        line.clear();
        assert_eq!(tls.read_until(b'\n', &mut line).await.unwrap(), 4);
        assert_eq!(line, b"last");
        assert!(tls.fill_buf().await.unwrap().is_empty());
        assert!(tls.fill_buf().await.unwrap().is_empty());
    }

    #[::tokio::test]
    async fn close_notify_ends_reads_after_plaintext_with_transport_open() {
        let (mut tls, _, mut client, mut pipe) = handshaken_pair().await;
        client.send_application_data(b"bye").unwrap();
        client.send_close_notify();
        pipe.write_all(&client.write_tls()).await.unwrap();

        // Keep the transport open while the reader drains the final record
        // one byte at a time. The TLS alert alone should end the stream.
        ::tokio::time::timeout(TIMEOUT, async {
            let mut buf = [0u8; 1];
            for byte in b"bye" {
                assert_eq!(tls.read(&mut buf).await.unwrap(), 1);
                assert_eq!(buf[0], *byte);
            }
            assert_eq!(tls.read(&mut buf).await.unwrap(), 0);
            assert_eq!(tls.read(&mut buf).await.unwrap(), 0);
        })
        .await
        .expect("TLS EOF waited for transport shutdown");
    }

    #[::tokio::test]
    async fn transport_eof_without_close_notify_is_unexpected_eof() {
        let (mut tls, _, _, mut pipe) = handshaken_pair().await;
        pipe.shutdown().await.unwrap();
        let err = tls.read(&mut [0u8; 1]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// RFC 8446 §4.6.3: a peer's `KeyUpdate(update_requested)` must be
    /// answered even though the application never writes — and even when
    /// the first flush attempt finds the socket unwritable. The server side
    /// only ever calls `read`; the raw client waits for the reply with a
    /// timeout (the pre-fix code left it in `wbuf` forever once the flush
    /// returned `Pending`, so the client's wait would expire).
    #[::tokio::test]
    async fn read_only_application_answers_key_update_request() {
        let (mut tls, stalls, mut client, mut pipe) = handshaken_pair().await;

        // The next server-side write attempt stalls: this is the read-path
        // flush of the KeyUpdate reply.
        stalls.store(1, Ordering::SeqCst);
        client.request_key_update().unwrap();
        client.send_application_data(b"hello").unwrap();
        pipe.write_all(&client.write_tls()).await.unwrap();

        let server_side = async {
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello");
            // Still read-only: the next read is what retries the stalled
            // flush and, later, receives the client's follow-up.
            let n = tls.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"again");
            // Only now does the application write; the client decrypting
            // this proves it processed our KeyUpdate reply (our write key
            // rolled forward when the reply was generated).
            tls.write_all(b"pong").await.unwrap();
            tls.flush().await.unwrap();
        };
        let client_side = async {
            let mut buf = [0u8; 4096];
            let n = pipe.read(&mut buf).await.unwrap();
            assert!(n > 0, "server hung up instead of answering the KeyUpdate");
            client.read_tls(&buf[..n]);
            client.process_new_packets().unwrap();
            assert!(
                client.take_received_plaintext().is_empty(),
                "the reply must be a KeyUpdate, not application data"
            );
            client.send_application_data(b"again").unwrap();
            pipe.write_all(&client.write_tls()).await.unwrap();
            let n = pipe.read(&mut buf).await.unwrap();
            client.read_tls(&buf[..n]);
            client.process_new_packets().unwrap();
            assert_eq!(client.take_received_plaintext(), b"pong");
        };
        ::tokio::time::timeout(TIMEOUT, async {
            ::tokio::join!(server_side, client_side);
        })
        .await
        .expect("KeyUpdate reply never reached the peer");
        assert_eq!(
            stalls.load(Ordering::SeqCst),
            0,
            "the stall must have been consumed"
        );
    }

    /// A record that fails deprotection is a fatal `bad_record_mac`. The
    /// alert the engine queues for it must be delivered before the read
    /// error surfaces to the application; the peer sees `AlertReceived`
    /// rather than a silent hang (the pre-fix `poll_read` returned on the
    /// `feed` error before ever popping the engine's output).
    #[::tokio::test]
    async fn fatal_alert_is_delivered_before_read_error_surfaces() {
        let (mut tls, _stalls, mut client, mut pipe) = handshaken_pair().await;

        // A well-formed application_data record whose payload is junk (long
        // enough to carry an AEAD tag, so the failure is the MAC check).
        let mut junk = alloc::vec![0x17, 0x03, 0x03, 0x00, 0x20];
        junk.extend((1..=32u8).collect::<Vec<u8>>());
        pipe.write_all(&junk).await.unwrap();

        let server_side = async {
            let mut buf = [0u8; 64];
            let err = tls.read(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Other);
        };
        let client_side = async {
            let mut buf = [0u8; 4096];
            let n = pipe.read(&mut buf).await.unwrap();
            assert!(n > 0, "server hung up without sending an alert");
            client.read_tls(&buf[..n]);
            let res = client.process_new_packets();
            assert!(
                matches!(
                    res,
                    Err(Error::AlertReceived(AlertDescription::BadRecordMac))
                ),
                "peer must receive the fatal bad_record_mac alert, got {res:?}"
            );
        };
        ::tokio::time::timeout(TIMEOUT, async {
            ::tokio::join!(server_side, client_side);
        })
        .await
        .expect("fatal alert never reached the peer");
    }

    /// Issue #84 through the async adapter: a client whose
    /// `CertificateVerifier` refuses the server fails its handshake, and the
    /// `unknown_ca` alert it chose reaches the server, whose own handshake
    /// fails with exactly that alert rather than an unexpected EOF.
    #[::tokio::test]
    async fn verifier_alert_reaches_the_peer_through_the_adapter() {
        struct Refuse;
        impl crate::tls::CertificateVerifier for Refuse {
            fn verify(
                &self,
                _peer: &crate::tls::PeerCertificates<'_>,
            ) -> Result<(), AlertDescription> {
                Err(AlertDescription::UNKNOWN_CA)
            }
        }
        let (server_cfg, _leaf) = server_config();
        let client_cfg = Config::builder()
            .tls_only()
            .rng(Arc::new(OsRng))
            .server_name("tokio.example")
            .verify_certificates(false)
            .certificate_verifier(Arc::new(Refuse))
            .build();
        let (a, b) = duplex(64 * 1024);
        let client = TlsStream::handshake(Connection::client(&client_cfg).unwrap(), a);
        let server = TlsStream::handshake(Connection::server(&server_cfg).unwrap(), b);
        let (c, s) = ::tokio::time::timeout(TIMEOUT, async { ::tokio::join!(client, server) })
            .await
            .expect("handshake hung");
        let unwrap_tls = |e: io::Error| e.into_inner().unwrap().downcast::<Error>().unwrap();
        assert_eq!(
            *unwrap_tls(c.err().unwrap()),
            Error::CertificateRejected(AlertDescription::UNKNOWN_CA)
        );
        assert_eq!(
            *unwrap_tls(s.err().unwrap()),
            Error::AlertReceived(AlertDescription::UNKNOWN_CA)
        );
    }
}
