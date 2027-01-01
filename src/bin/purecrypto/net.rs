//! Transport selection and socket address handling shared by the CLI clients and servers.

use crate::util::{Args, die};
use purecrypto::tls::ProtocolVersion as PcVersion;
use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ProtocolVersion {
    Tls12,
    Tls13,
    Dtls12,
    Dtls13,
}

impl ProtocolVersion {
    pub(crate) fn to_pc_version(self) -> PcVersion {
        match self {
            Self::Tls12 => PcVersion::TLSv1_2,
            Self::Tls13 => PcVersion::TLSv1_3,
            Self::Dtls12 => PcVersion::DTLSv1_2,
            Self::Dtls13 => PcVersion::DTLSv1_3,
        }
    }
}

pub(crate) const PROTOCOL_FLAGS: [&str; 5] =
    ["-tls1_2", "-tls1_3", "-dtls1_2", "-dtls1_3", "-quic"];

/// All transport flags participate in the same rightmost-wins selection.
/// None selects the separate QUIC driver.
pub(crate) fn tls_version(args: &Args) -> Option<ProtocolVersion> {
    use ProtocolVersion::*;
    [
        ("-tls1_2", Some(Tls12)),
        ("-tls1_3", Some(Tls13)),
        ("-dtls1_2", Some(Dtls12)),
        ("-dtls1_3", Some(Dtls13)),
        ("-quic", None),
    ]
    .into_iter()
    .filter_map(|(flag, version)| Some((args.last_pos(flag)?, version)))
    .max_by_key(|(i, _)| *i)
    .map_or(Some(Tls13), |(_, version)| version)
}

/// Split the connect argument for both socket lookup and server name
/// verification. A bare IPv6 address never loses its last component to
/// port parsing. An explicit IPv6 port requires brackets.
fn split_target(target: &str) -> Option<(&str, u16)> {
    if target.parse::<IpAddr>().is_ok() {
        return Some((target, 443));
    }
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']')?;
        ip.parse::<Ipv6Addr>().ok()?;
        (
            ip,
            if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':')?)
            },
        )
    } else {
        let (host, port) = target
            .split_once(':')
            .map_or((target, None), |(h, p)| (h, Some(p)));
        if host.is_empty() || host.contains(['[', ']']) {
            return None;
        }
        (host, port)
    };
    Some((
        host,
        match port {
            None => 443,
            Some(s) => s.parse().ok()?,
        },
    ))
}

pub(crate) fn connect_target(target: &str) -> (&str, u16) {
    split_target(target).unwrap_or_else(|| {
        die("invalid -connect address or port: expected host[:port] or [IPv6]:port")
    })
}

/// A bare port preserves the local-only default of all three drivers.
pub(crate) fn bind_target(args: &Args, default_port: u16) -> String {
    match args.value("-accept") {
        Some(addr) if addr.contains(':') => addr.to_owned(),
        Some(port) => format!(
            "127.0.0.1:{}",
            port.parse::<u16>()
                .unwrap_or_else(|_| die("-accept expects a port number or host:port"))
        ),
        None => format!("127.0.0.1:{default_port}"),
    }
}

pub(crate) fn connect_udp(peer: impl ToSocketAddrs) -> UdpSocket {
    let mut peers: Vec<SocketAddr> = peer
        .to_socket_addrs()
        .unwrap_or_else(|e| die(format!("cannot resolve UDP peer: {e}")))
        .collect();
    // A UDP connect may succeed even if the peer is not listening. Retain
    // IPv4 for dual-stack names such as localhost (the bare-port default).
    peers.sort_by_key(SocketAddr::is_ipv6);
    let mut last_error = None;
    for addr in peers {
        let bind = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        match UdpSocket::bind(bind).and_then(|sock| {
            sock.connect(addr)?;
            Ok(sock)
        }) {
            Ok(sock) => return sock,
            Err(e) => last_error = Some((addr, e)),
        }
    }
    match last_error {
        Some((addr, e)) => die(format!("UDP connect to {addr} failed: {e}")),
        None => die("UDP peer resolved to no addresses"),
    }
}

/// How long one address of the server may take to accept a TCP connection:
/// four SYN retransmissions (1 + 2 + 4 + 8 s) and some slack.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Connects to the first address of `host` that answers, giving each one
/// [`TCP_CONNECT_TIMEOUT`]: the system's own limit is minutes, or none.
pub(crate) fn connect_tcp(host: &str, port: u16) -> TcpStream {
    let attempt = || {
        let mut last_error = None;
        for addr in (host, port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, TCP_CONNECT_TIMEOUT) {
                Ok(sock) => return Ok(sock),
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("the name has no addresses")))
    };
    attempt().unwrap_or_else(|e| die(format!("TCP connect to {host}:{port} failed: {e}")))
}

/// One read that returns by `deadline`, with [`ErrorKind::TimedOut`] if
/// nothing arrived. A read timeout alone bounds each read, not what the
/// reads are for: a peer sending one byte at a time never trips it.
pub(crate) fn read_before(
    sock: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<usize> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        // (macOS refuses the option on a connection that is already over;
        // the read then reports that at once.)
        let _ = sock.set_read_timeout(Some(left));
        match sock.read(buf) {
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            result => return result,
        }
    }
}

/// Windows fails the receive of a datagram longer than the buffer
/// (`WSAEMSGSIZE`), where Unix cuts the datagram short.
pub(crate) fn datagram_too_long(e: &io::Error) -> bool {
    const WSAEMSGSIZE: i32 = 10040;
    cfg!(windows) && e.raw_os_error() == Some(WSAEMSGSIZE)
}

/// Whether a failed UDP receive says nothing about the socket or the peer,
/// so the loop just receives again: a signal arrived, or anyone at all sent
/// a datagram too long for the buffer — which is thereby dropped, as an
/// unauthenticated one must be.
pub(crate) fn receive_again(e: &io::Error) -> bool {
    e.kind() == ErrorKind::Interrupted || datagram_too_long(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer that sends a byte now and then keeps every single read short;
    /// the deadline must hold all the same.
    #[test]
    fn trickled_bytes_do_not_extend_the_deadline() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut sock, _) = listener.accept().unwrap();
        let trickle = std::thread::spawn(move || {
            while peer.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = Instant::now();
        let deadline = start + Duration::from_millis(300);
        let mut buf = [0u8; 16];
        let mut reads = 0;
        let end = loop {
            match read_before(&mut sock, &mut buf, deadline) {
                Ok(n) => assert_ne!(n, 0),
                Err(e) => break e,
            }
            reads += 1;
            assert!(start.elapsed() < Duration::from_secs(20), "no deadline");
        };
        assert_eq!(end.kind(), ErrorKind::TimedOut);
        assert!(reads > 0, "nothing arrived before the deadline");
        // The bytes still arriving are not read past the deadline either.
        let again = read_before(&mut sock, &mut buf, deadline).unwrap_err();
        assert_eq!(again.kind(), ErrorKind::TimedOut);
        drop(sock);
        trickle.join().unwrap();
    }

    #[test]
    fn connect_addresses() {
        for (target, host, port) in [
            ("example.org", "example.org", 443),
            ("localhost:4433", "localhost", 4433),
            ("127.0.0.1:5555", "127.0.0.1", 5555),
            ("::1", "::1", 443),
            ("[::1]", "::1", 443),
            ("[2001:db8::1234]:9443", "2001:db8::1234", 9443),
        ] {
            assert_eq!(split_target(target), Some((host, port)));
        }
        for bad in ["", ":123", "[::1", "host:", "[::1]1", "host:65536", "a:b:c"] {
            assert_eq!(split_target(bad), None, "{bad}");
        }
    }

    #[test]
    fn latest_protocol_flag_wins() {
        use ProtocolVersion::*;
        for (line, want) in [
            ("", Some(Tls13)),
            ("-tls1_2 --tls1_3", Some(Tls13)),
            ("-tls1_3 -tls1_2", Some(Tls12)),
            ("-quic -dtls1_2", Some(Dtls12)),
            ("--dtls1_3 --quic", None),
            ("--quic -serverName -tls1_2 -- -dtls1_3", None),
            ("-quic -dtls1_2 -tls1_3", Some(Tls13)),
        ] {
            let args = Args::new(line.split_whitespace().map(str::to_string).collect()).declare(
                &["-serverName"],
                &PROTOCOL_FLAGS,
                "test",
            );
            assert_eq!(tls_version(&args), want, "{line}");
        }
    }
}
