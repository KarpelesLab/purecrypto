//! `purecrypto s_client` — open a TLS 1.2, TLS 1.3, DTLS 1.2, or DTLS 1.3
//! connection and report the result, like a minimal `openssl s_client`.
//!
//! Version selection is via mutually-exclusive flags:
//!
//! | flag          | protocol      | transport |
//! |---------------|---------------|-----------|
//! | (default)     | TLS 1.3       | TCP       |
//! | `-tls1_2`     | TLS 1.2       | TCP       |
//! | `-dtls1_2`    | DTLS 1.2      | UDP       |
//! | `-dtls1_3`    | DTLS 1.3      | UDP       |
//!
//! If more than one is given, the rightmost (latest on the command line)
//! wins — matching how `openssl s_client` resolves conflicting protocol
//! flags. The dedicated `s_dtls_client` binary is a convenience shim
//! around `s_client -dtls1_2`.

use std::io::{IsTerminal, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::dtls_io::{self, Clock, Link, Step};
use crate::net::{self, ProtocolVersion};
use crate::pki::display_dn;
use crate::tlsinfo::{self, Role};
use crate::util::{Args, die, load_cert_chain, open_keylog, parse_alpn};
use purecrypto::tls::{
    Config, Connection, HandshakeStatus, ProtocolVersion as PcVersion, RootCertStore, SigningKey,
};
use purecrypto::x509::Certificate;

/// Everything the TCP driver needs besides the connection and the socket.
struct TcpOpts<'a> {
    insecure: bool,
    showcerts: bool,
    quiet: bool,
    /// `-key_update`: send `KeyUpdate(update_requested)` right after the
    /// handshake, before any application data.
    key_update: bool,
    /// The 0-RTT payload written before the handshake (`-early_data` on the
    /// resumed connection), re-sent as ordinary data if the server rejected
    /// it (RFC 8446 §4.2.10).
    early_data: Option<&'a [u8]>,
    /// `-read_timeout`: how long to wait for more data from the server
    /// after the last byte before ending the session with close_notify;
    /// zero waits for the server to end the stream.
    read_timeout: Duration,
    ech: &'a crate::ech::ClientEch,
}

/// Loads trust roots: from `ca_file` if given, else the embedded `cacrt`
/// bundle (portable, no filesystem access — unlike an OS bundle path).
fn load_roots(ca_file: Option<&str>) -> RootCertStore {
    match ca_file {
        Some(path) => crate::util::load_roots_file(path),
        None => RootCertStore::with_embedded_roots(),
    }
}

fn print_chain(chain: &[Vec<u8>], showcerts: bool) {
    eprintln!("peer certificate chain ({} certs):", chain.len());
    for (i, der) in chain.iter().enumerate() {
        match Certificate::from_der(der.clone()) {
            Ok(cert) => {
                let subject = cert.subject().map(|d| display_dn(&d)).unwrap_or_default();
                let issuer = cert.issuer().map(|d| display_dn(&d)).unwrap_or_default();
                eprintln!("  [{i}] subject: {subject}");
                eprintln!("      issuer:  {issuer}");
                if let Ok(v) = cert.validity() {
                    eprintln!(
                        "      valid:   {} .. {}",
                        crate::util::terminal_safe(v.not_before.as_str()),
                        crate::util::terminal_safe(v.not_after.as_str())
                    );
                }
                if showcerts {
                    eprint!("{}", cert.to_pem());
                }
            }
            Err(_) => eprintln!("  [{i}] <unparseable certificate>"),
        }
    }
}

/// Parses a comma-separated ALPN list ("h2,http/1.1") into a Vec<Vec<u8>>.
/// Loads a client identity (cert chain + key) from `-cert` + `-key` paths.
fn load_client_identity(cert_path: &str, key_path: &str) -> (Vec<Vec<u8>>, SigningKey) {
    let chain = load_cert_chain(cert_path);
    crate::util::warn_if_world_readable_key(key_path);
    // Plaintext private key: wiped when it goes out of scope.
    let key_pem = purecrypto::zeroize::Zeroizing::new(
        std::fs::read_to_string(key_path)
            .unwrap_or_else(|e| die(format!("cannot read key file {key_path}: {e}"))),
    );
    let key = crate::util::signing_key_from_pem(&key_pem).unwrap_or_else(|| {
        die(format!(
            "{key_path}: client cert key must be RSA (PKCS#1 or PKCS#8), ECDSA (SEC1 or PKCS#8), \
             Ed25519 or Ed448 (PKCS#8)"
        ))
    });
    (chain, key)
}

/// The value-taking options that both the TLS / DTLS driver below and
/// [`crate::quic_cli::run_client`] implement. An option only one of them
/// reads goes into that driver's own list instead (for a value-taking QUIC
/// one, [`crate::quic_cli::CLIENT_VALUE_FLAGS`]), which makes the other
/// refuse it: see [`tlsinfo::refuse_foreign_options`].
const SHARED_VALUE_FLAGS: [&str; 8] = [
    "-connect",
    "-servername",
    "-CAfile",
    "-alpn",
    "-keylogfile",
    "-key-shares",
    "-groups",
    "-ciphersuites",
];
/// Like [`SHARED_VALUE_FLAGS`], for the switches.
const SHARED_SWITCHES: [&str; 3] = ["-insecure", "-quiet", "-reconnect"];
/// The TLS / DTLS driver's own value-taking options, besides the `-ech-*`
/// and `-psk*` ones.
const TLS_VALUE_FLAGS: [&str; 13] = [
    "-cert",
    "-key",
    "-mtu",
    "-early_data",
    "-rpk_peer_key",
    "-record_size_limit",
    "-min_protocol",
    "-read_timeout",
    "-resend",
    "-cid",
    "-cid_len",
    "-cert_comp",
    "-cert_comp_own",
];
/// The TLS / DTLS driver's own switches.
const TLS_SWITCHES: [&str; 8] = [
    "-enable_client_rpk",
    "-enable_server_rpk",
    "-key_update",
    "-rebind",
    "-showcerts",
    "-ech-grease",
    "-no_cert_comp",
    "-psk_import",
];
/// The QUIC driver's own switches.
const QUIC_SWITCHES: [&str; 7] = [
    "-datagram",
    "-early-data",
    "-key-update",
    "-migrate",
    "-switch-cid",
    "-rotate-cids",
    "-uni",
];

pub(crate) fn run(args: Args) {
    // Every value-taking flag of the TLS/DTLS driver *and* of the QUIC one:
    // argv must be classified before `-quic` (a flag, never some other
    // flag's value) can pick the driver.
    let tls_values = [
        &TLS_VALUE_FLAGS[..],
        &crate::ech::CLIENT_VALUE_FLAGS,
        &tlsinfo::PSK_VALUE_FLAGS,
    ]
    .concat();
    let mut quic_values = crate::quic_cli::CLIENT_VALUE_FLAGS.to_vec();
    quic_values.retain(|f| !SHARED_VALUE_FLAGS.contains(f) && !tls_values.contains(f));
    let value_flags = [&SHARED_VALUE_FLAGS[..], &tls_values, &quic_values].concat();
    let switches = [
        &net::PROTOCOL_FLAGS[..],
        &SHARED_SWITCHES,
        &TLS_SWITCHES,
        &QUIC_SWITCHES,
    ]
    .concat();
    let args = args.declare(&value_flags, &switches, "usage: purecrypto s_client -connect HOST:PORT [-servername NAME] [-CAfile FILE]\n       purecrypto q_client -connect HOST:PORT -alpn ALPN");
    let Some(version) = net::tls_version(&args) else {
        let tls_only = [&tls_values[..], &TLS_SWITCHES].concat();
        tlsinfo::refuse_foreign_options(&args, /* quic = */ true, &tls_only);
        crate::quic_cli::run_client(args);
        return;
    };
    let quic_only = [&quic_values[..], &QUIC_SWITCHES].concat();
    tlsinfo::refuse_foreign_options(&args, /* quic = */ false, &quic_only);
    let connect = args
        .value("-connect")
        .or_else(|| args.positionals().first().copied())
        .unwrap_or_else(|| {
            die(
                "usage: purecrypto s_client -connect host:port [-tls1_2 | -tls1_3 | -dtls1_2 | -dtls1_3] [-min_protocol TLSv1.2] [-servername name] [-CAfile bundle.pem] [-insecure] [-showcerts] [-alpn h2,http/1.1] [-cert client.pem -key client.key] [-mtu N] [-key-shares x25519,...] [-groups x25519:secp256r1] [-ciphersuites TLS_AES_128_GCM_SHA256:...] [-reconnect [-early_data FILE]] [-key_update] [-enable_server_rpk -rpk_peer_key pub.pem] [-enable_client_rpk] [-record_size_limit N] [-no_cert_comp | -cert_comp LIST [-cert_comp_own LIST]] [-read_timeout SECS] [-resend N] [-cid HEX | -cid_len N] [-rebind] [-keylogfile keys.log] [-ech-config-list list.bin [-ech-retry-configs-out FILE] | -ech-grease] [-psk_modes psk_dhe_ke:psk_ke] [-psk_identity NAME (-psk HEX | -psk_file FILE) [-psk_hash sha384] [-psk_import [-psk_context STR]]]",
            )
        });
    let (host, port) = net::connect_target(connect);
    let server_name = args.value("-servername").unwrap_or(host);
    let insecure = args.flag("-insecure") || args.flag("--insecure");
    let showcerts = args.flag("-showcerts") || args.flag("--showcerts");
    let quiet = args.flag("-quiet") || args.flag("--quiet");
    let alpn = args.value("-alpn").map(parse_alpn);
    let mtu = crate::util::parse_mtu_flag(&args);
    let client_id = match (args.value("-cert"), args.value("-key")) {
        (Some(c), Some(k)) => Some((c, k, load_client_identity(c, k))),
        (Some(_), None) | (None, Some(_)) => die("both -cert and -key are required for mTLS"),
        _ => None,
    };
    let keylog = args.value("-keylogfile").map(open_keylog);
    let reconnect = args.flag("-reconnect") || args.flag("--reconnect");
    let key_update = args.flag("-key_update") || args.flag("--key_update");
    let enable_server_rpk = args.flag("-enable_server_rpk") || args.flag("--enable_server_rpk");
    let enable_client_rpk = args.flag("-enable_client_rpk") || args.flag("--enable_client_rpk");
    let early_data: Option<Vec<u8>> = args.value("-early_data").map(|path| {
        if !reconnect {
            die("-early_data needs -reconnect: 0-RTT rides on the resumed (second) connection");
        }
        std::fs::read(path).unwrap_or_else(|e| die(format!("cannot read -early_data {path}: {e}")))
    });
    // `-reconnect` resumes on a second connection: over TLS, DTLS 1.3 (RFC
    // 9147 rides RFC 8446 §2.2) or DTLS 1.2 (an RFC 5077 ticket).
    let dtls_reconnect =
        matches!(version, ProtocolVersion::Dtls12 | ProtocolVersion::Dtls13) && reconnect;
    let read_timeout = Duration::from_secs(
        args.value("-read_timeout")
            .unwrap_or("5")
            .parse()
            .unwrap_or_else(|_| die("-read_timeout expects a number of seconds")),
    );
    let resend: u32 = args
        .value("-resend")
        .unwrap_or("0")
        .parse()
        .unwrap_or_else(|_| die("-resend expects a number"));
    if resend != 0 && !matches!(version, ProtocolVersion::Dtls12 | ProtocolVersion::Dtls13) {
        die("-resend is a DTLS option: TLS delivers the input reliably");
    }
    // RFC 9146 connection IDs: `-cid HEX` receives under that exact CID
    // (`-cid ""` for a zero-length one: we send with the server's but need
    // none), `-cid_len N` under a random N-byte one. `-rebind` moves to a
    // new local port after the first exchange — what CIDs exist for.
    let cid = crate::util::dtls_cid_option(
        &args,
        matches!(version, ProtocolVersion::Dtls12 | ProtocolVersion::Dtls13),
    );
    let rebind = args.flag("-rebind") || args.flag("--rebind");
    if rebind && cid.is_none() {
        die(
            "-rebind needs -cid or -cid_len: without a connection ID the server cannot recognise the connection from a new port (RFC 9146)",
        );
    }
    let is_tcp = matches!(version, ProtocolVersion::Tls12 | ProtocolVersion::Tls13);
    if (enable_server_rpk || enable_client_rpk) && !is_tcp {
        die("-enable_*_rpk are TLS-over-TCP options");
    }
    // The pin applies to a raw public key, which a server sends only to a
    // client that offered to take one.
    if args.value("-rpk_peer_key").is_some() && !enable_server_rpk {
        die("-rpk_peer_key needs -enable_server_rpk: without it the key pin is not applied");
    }
    if early_data.is_some() && version == ProtocolVersion::Dtls12 {
        die("-early_data needs TLS or DTLS 1.3 (DTLS 1.2 has no 0-RTT)");
    }
    // DTLS 1.3 rekeys with KeyUpdate too (RFC 9147 §8); DTLS 1.2 has no
    // such mechanism.
    if key_update && !matches!(version, ProtocolVersion::Tls13 | ProtocolVersion::Dtls13) {
        die("-key_update needs TLS 1.3 or DTLS 1.3");
    }
    // `-min_protocol TLSv1.2` widens the pinned TLS 1.3 client into a
    // version-spanning one (1.2..=1.3), so a 1.2-only server can be
    // negotiated with — the fallback `openssl s_client` performs by default.
    let min_version = match args.value("-min_protocol") {
        None => version.to_pc_version(),
        Some("TLSv1.2") | Some("tls1_2") if version == ProtocolVersion::Tls13 => PcVersion::TLSv1_2,
        Some("TLSv1.3") | Some("tls1_3") if version == ProtocolVersion::Tls13 => PcVersion::TLSv1_3,
        Some(v) => die(format!(
            "-min_protocol: '{v}' is not TLSv1.2 or TLSv1.3 (the flag applies to TLS over TCP)"
        )),
    };

    // Build the unified config. Across TLS and DTLS, `-insecure` skips
    // verification; otherwise trust comes from `-CAfile` if supplied, else the
    // embedded `cacrt` bundle (so chain validation works out of the box).
    let roots = if insecure {
        RootCertStore::new()
    } else {
        load_roots(args.value("-CAfile"))
    };

    let mut builder = Config::builder()
        .rng(std::sync::Arc::new(purecrypto::rng::OsRng))
        .versions(min_version, version.to_pc_version())
        .roots(roots)
        .server_name(server_name)
        .verify_certificates(!insecure)
        .max_record_size(mtu);
    builder = crate::util::apply_dtls_cid(builder, cid);
    if let Some(a) = alpn {
        builder = builder.alpn(a);
    }
    // `-groups x25519:secp256r1`: the `supported_groups` offer, in this
    // order, with a key share for each (see `-key-shares` to narrow those).
    if let Some(list) = args.value("-groups") {
        builder = builder.key_exchange_groups(&tlsinfo::parse_groups(list, "-groups"));
    }
    // `-ciphersuites`: the TLS 1.3 suites offered, in this order.
    if let Some(list) = args.value("-ciphersuites") {
        builder = builder.cipher_suites(&tlsinfo::parse_ciphersuites(list, "-ciphersuites"));
    }
    if let Some(n) = tlsinfo::parse_record_size_limit(&args) {
        builder = builder.record_size_limit(n);
    }
    #[cfg(feature = "cert-compression")]
    {
        builder = tlsinfo::apply_cert_compression(&args, builder);
    }
    // RFC 7250 raw public keys. `-enable_server_rpk` offers
    // `server_certificate_type = RawPublicKey` (X.509 still accepted); the
    // server's bare key must then match one of the `-rpk_peer_key` pins,
    // since there is no chain to validate.
    if enable_server_rpk {
        let pins = args.value("-rpk_peer_key").unwrap_or_else(|| {
            die("-enable_server_rpk needs -rpk_peer_key FILE (the server's public key, PEM) to pin")
        });
        builder = builder.server_cert_type_preference(vec![2, 0]);
        for spki in tlsinfo::load_spki_pems(pins, "-rpk_peer_key") {
            builder = builder.add_expected_raw_public_key(spki);
        }
    }
    // `-key-shares x25519,secp256r1`: pre-share keys for these groups only;
    // a server preferring another offered group answers with a
    // HelloRetryRequest.
    if let Some(list) = args.value("-key-shares") {
        let groups: Vec<_> = list
            .split(',')
            .filter(|g| !g.is_empty())
            .map(|g| crate::util::parse_group(g, "-key-shares"))
            .collect();
        builder = builder.key_shares(&groups);
    }
    if let Some((cert_path, key_path, (chain, key))) = client_id {
        // `-enable_client_rpk`: offer to present this identity as a raw
        // public key (`client_certificate_type = RawPublicKey`, X.509 still
        // offered) when the server asks for a certificate.
        if enable_client_rpk {
            let spki = key
                .public_key()
                .unwrap_or_else(|| die("-enable_client_rpk: the client key has no public half"))
                .to_spki_der();
            builder = builder
                .client_cert_type_preference(vec![2, 0])
                .raw_public_key_spki(spki);
        }
        builder = builder
            .try_identity(chain, key)
            .unwrap_or_else(|e| die(crate::util::identity_error(cert_path, key_path, e)));
    } else if enable_client_rpk {
        die("-enable_client_rpk needs -cert and -key (the identity to present as a raw key)");
    }
    if let Some(sink) = keylog {
        builder = builder.key_log(sink);
    }
    let builder = tlsinfo::apply_psk_flags(&args, builder, version == ProtocolVersion::Tls13);
    let (builder, ech) = crate::ech::apply_client(&args, builder);
    // RFC 9849 is a TLS 1.3 mechanism (§6.1: the inner hello MUST NOT offer
    // 1.2), and this stack does not implement it for DTLS.
    if ech.any() && version != ProtocolVersion::Tls13 {
        die("ECH options require TLS 1.3 over TCP (drop -tls1_2 / -dtls1_2 / -dtls1_3)");
    }
    let cfg = builder.build();
    let opts = TcpOpts {
        insecure,
        showcerts,
        quiet,
        key_update,
        early_data: None,
        read_timeout,
        ech: &ech,
    };

    match version {
        ProtocolVersion::Tls12 | ProtocolVersion::Tls13 if reconnect => {
            // `-reconnect`: a first connection whose only purpose is to be
            // issued a session ticket, then a second one that resumes it —
            // carrying `-early_data` as 0-RTT when the ticket allows it.
            let mut conn = Connection::client(&cfg)
                .unwrap_or_else(|e| die(format!("client configuration rejected: {e:?}")));
            let mut sock = net::connect_tcp(host, port);
            if !quiet {
                eprintln!("=== connection 1 (full handshake)");
            }
            let session = run_tcp_for_ticket(&mut conn, &mut sock, &opts);
            drop(sock);
            let mut cfg2 = cfg.clone();
            cfg2.resumption = Some(session);
            let mut conn = Connection::client(&cfg2)
                .unwrap_or_else(|e| die(format!("client configuration rejected: {e:?}")));
            if let Some(data) = early_data.as_deref() {
                conn.write_early_data(data).unwrap_or_else(|e| {
                    die(format!(
                        "cannot send early data: {e:?} (the ticket did not permit 0-RTT?)"
                    ))
                });
            }
            let mut sock = net::connect_tcp(host, port);
            if !quiet {
                eprintln!("=== connection 2 (resumption offered)");
            }
            let opts = TcpOpts {
                early_data: early_data.as_deref(),
                ..opts
            };
            run_tcp(&mut conn, &mut sock, &opts);
        }
        ProtocolVersion::Tls12 | ProtocolVersion::Tls13 => {
            let mut conn = Connection::client(&cfg)
                .unwrap_or_else(|e| die(format!("client configuration rejected: {e:?}")));
            let mut sock = net::connect_tcp(host, port);
            run_tcp(&mut conn, &mut sock, &opts);
        }
        ProtocolVersion::Dtls12 | ProtocolVersion::Dtls13 => {
            let socket = net::connect_udp((host, port));
            let peer = socket
                .peer_addr()
                .unwrap_or_else(|e| die(format!("UDP peer address: {e}")));
            let udp = UdpOpts {
                mtu,
                version,
                insecure,
                showcerts,
                quiet,
                key_update,
                read_timeout,
                resend,
                rebind,
                peer,
                early_data: None,
                reconnected: false,
            };
            let mut link = Link::connected(socket);
            if dtls_reconnect {
                // `-reconnect` over DTLS: a first connection whose only
                // purpose is to collect a NewSessionTicket, then a second
                // that resumes it — over DTLS 1.3 carrying `-early_data` as
                // 0-RTT when the ticket allows it (RFC 9147 rides RFC 8446
                // §2.2 / §4.2.10), over DTLS 1.2 as an RFC 5077 abbreviated
                // handshake. The SAME local socket (source port) is reused,
                // matching how OpenSSL reconnects.
                if !quiet {
                    eprintln!("=== connection 1 (full handshake)");
                }
                let session = run_udp_for_ticket(&cfg, &mut link, &udp);
                let mut cfg2 = cfg.clone();
                cfg2.resumption = Some(session);
                let mut conn = Connection::client(&cfg2)
                    .unwrap_or_else(|e| die(format!("client configuration rejected: {e:?}")));
                if let Some(data) = early_data.as_deref() {
                    conn.write_early_data(data).unwrap_or_else(|e| {
                        die(format!(
                            "cannot send early data: {e:?} (the ticket did not permit 0-RTT?)"
                        ))
                    });
                }
                if !quiet {
                    eprintln!("=== connection 2 (resumption offered)");
                }
                let udp2 = UdpOpts {
                    early_data: early_data.clone(),
                    reconnected: true,
                    ..udp
                };
                run_udp(&mut conn, &mut link, &udp2);
            } else {
                let mut conn = Connection::client(&cfg)
                    .unwrap_or_else(|e| die(format!("client configuration rejected: {e:?}")));
                run_udp(&mut conn, &mut link, &udp);
            }
        }
    }
}

/// Everything the UDP (DTLS) driver needs besides the connection and the
/// socket.
struct UdpOpts {
    mtu: usize,
    version: ProtocolVersion,
    insecure: bool,
    showcerts: bool,
    quiet: bool,
    /// `-key_update` (DTLS 1.3): `KeyUpdate(update_requested)` right after
    /// the handshake, before any application data.
    key_update: bool,
    /// `-read_timeout`: how long to wait for more datagrams after the last
    /// one before ending the session with close_notify.
    read_timeout: Duration,
    /// `-resend`: how many more times the input is sent when
    /// `read_timeout` passes without application data from the server.
    resend: u32,
    /// `-rebind`: after the first exchange, move to a new local port and
    /// send the input again (RFC 9146: the connection ID lets the server
    /// find the connection from the new address).
    rebind: bool,
    /// The server, for the socket `-rebind` opens.
    peer: std::net::SocketAddr,
    /// The 0-RTT payload offered on a `-reconnect` second connection. If
    /// the server rejected it (RFC 8446 §4.2.10), it is re-sent as ordinary
    /// application data once the handshake completes. `None` when no 0-RTT
    /// was offered.
    early_data: Option<Vec<u8>>,
    /// This is a `-reconnect` second connection: ICMP port-unreachable is
    /// tolerated for [`RECONNECT_UNREACHABLE_GRACE`] while the server
    /// rebinds between connections.
    reconnected: bool,
}

/// How long the TCP handshake may take in all — the DTLS client's bound, so
/// that a server which accepts the connection and then stays silent, or
/// answers a byte at a time, cannot hold an unattended client for ever.
const HANDSHAKE_DEADLINE: Duration = dtls_io::HANDSHAKE_DEADLINE;

/// How long the server may go without reading anything while this side has
/// something to send.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Handshake + report, shared by the plain and the `-reconnect` flows.
fn tcp_handshake_and_report(conn: &mut Connection, sock: &mut TcpStream, opts: &TcpOpts<'_>) {
    drive_tcp_handshake(conn, sock, opts.ech);
    // The handshake loop stops at `Complete` without draining what that
    // last step queued — our Finished. Put it on the wire now rather than
    // with the first application data: a server that has nothing to read
    // from us (the `-reconnect` ticket wait) would otherwise never see the
    // handshake end.
    flush_out(conn, sock);

    // The "certificate NOT verified" warning is security-relevant: it
    // tells the operator that this connection's peer identity was not
    // checked. We print it to stderr *regardless* of -quiet so an
    // unattended pipeline using `-quiet -insecure` cannot accidentally
    // hide the fact. Match the DTLS path so the two transports speak
    // the same warning string.
    if opts.insecure {
        eprintln!("WARNING: certificate NOT verified (-insecure)");
    }

    if !opts.quiet {
        let v_str = match conn.negotiated_version() {
            Some(PcVersion::TLSv1_2) => "TLSv1.2",
            Some(PcVersion::TLSv1_3) => "TLSv1.3",
            #[cfg(feature = "tls-legacy")]
            Some(PcVersion::TLSv1_1) => "TLSv1.1",
            #[cfg(feature = "tls-legacy")]
            Some(PcVersion::TLSv1_0) => "TLSv1.0",
            _ => "?",
        };
        eprintln!(
            "connected: {v_str}{}",
            if opts.insecure {
                "  (certificate NOT verified)"
            } else {
                "  (certificate verified)"
            }
        );
        if let Some(p) = conn.alpn_selected() {
            eprintln!(
                "ALPN: {}",
                crate::util::terminal_safe(&String::from_utf8_lossy(p))
            );
        }
        crate::ech::report_client(conn, opts.ech);
        tlsinfo::report_handshake(conn, Role::Client);
        print_chain(conn.peer_certificates(), opts.showcerts);
    }
}

fn run_tcp(conn: &mut Connection, sock: &mut TcpStream, opts: &TcpOpts<'_>) {
    tcp_handshake_and_report(conn, sock, opts);
    // `-read_timeout 0`: no timeout — read until the server ends the
    // stream. Said explicitly: `set_read_timeout(Some(0))` is an error to
    // std, and an ignored one would silently mean the same thing.
    let timeout = (!opts.read_timeout.is_zero()).then_some(opts.read_timeout);
    sock.set_read_timeout(timeout)
        .unwrap_or_else(|e| die(format!("cannot set the read timeout: {e}")));
    drive_tcp_data(conn, sock, opts);
}

/// The `-reconnect` first connection: handshake, wait for the server's
/// `NewSessionTicket`, say goodbye, and hand the session back. Nothing
/// from stdin is sent on this connection.
///
/// A server need not issue tickets right after the handshake: Apple's
/// Network.framework bundles its NewSessionTickets with its first write —
/// which, for a client that sends nothing, is its close_notify in reply to
/// ours. So after `TICKET_WAIT` without a ticket we send close_notify and
/// keep reading until the peer closes, taking a ticket that arrives with
/// the goodbye.
fn run_tcp_for_ticket(
    conn: &mut Connection,
    sock: &mut TcpStream,
    opts: &TcpOpts<'_>,
) -> purecrypto::tls::ResumptionSession {
    const TICKET_WAIT: Duration = Duration::from_secs(2);
    tcp_handshake_and_report(conn, sock, opts);
    sock.set_read_timeout(Some(Duration::from_millis(250))).ok();
    let start = Instant::now();
    let mut buf = [0u8; 4096];
    let mut closed = false;
    let session = loop {
        if let Some(s) = conn.take_session() {
            break s;
        }
        if !closed && start.elapsed() > TICKET_WAIT {
            let _ = conn.close();
            flush_out(conn, sock);
            let _ = sock.shutdown(std::net::Shutdown::Write);
            closed = true;
        }
        if start.elapsed() > TICKET_WAIT * 2 {
            die("no session ticket arrived within 4 s; cannot -reconnect");
        }
        match sock.read(&mut buf) {
            Ok(0) => die("peer closed before issuing a session ticket"),
            Ok(n) => {
                if let Err(e) = conn.feed(&buf[..n]) {
                    die(format!("TLS error while waiting for a ticket: {e:?}"));
                }
                // Anything the server volunteered (a `-www` page, a banner)
                // is not this connection's business.
                let _ = conn.recv();
                flush_out(conn, sock);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => die(format!("socket read: {e}")),
        }
    };
    if !opts.quiet {
        eprintln!("session ticket received");
    }
    if !closed {
        let _ = conn.close();
        flush_out(conn, sock);
        let _ = sock.shutdown(std::net::Shutdown::Write);
    }
    session
}

/// Writes whatever the engine has queued (a KeyUpdate reply, an alert).
fn flush_out(conn: &mut Connection, sock: &mut TcpStream) {
    if let Ok(out) = conn.pop()
        && !out.is_empty()
    {
        let _ = sock.write_all(&out);
        let _ = sock.flush();
    }
}

/// The `-reconnect` first DTLS connection: handshake, then drive the
/// connection until the server's NewSessionTicket arrives (a post-handshake
/// flight over DTLS 1.3, RFC 9147 §5.8.4; part of the handshake over DTLS
/// 1.2, RFC 5077 §3.3), say goodbye, and hand the session back. Nothing
/// from stdin is sent on this connection.
fn run_udp_for_ticket(
    cfg: &purecrypto::tls::Config,
    link: &mut Link,
    opts: &UdpOpts,
) -> purecrypto::tls::ResumptionSession {
    let mut conn = Connection::client(cfg)
        .unwrap_or_else(|e| die(format!("client configuration rejected: {e:?}")));
    let clock = Clock::start();
    drive_udp_handshake(&mut conn, link, &clock, opts.mtu, Duration::ZERO);
    if !opts.quiet {
        tlsinfo::report_handshake(&conn, Role::Client);
    }
    // Drive datagrams until the ticket lands (bounded). The server ACKs
    // our Finished and then sends its NewSessionTicket; we ACK that.
    let mut buf = vec![0u8; opts.mtu.max(1500) + 256];
    let deadline = clock.now() + Duration::from_secs(10);
    let mut session = conn.take_session();
    while session.is_none() && clock.now() < deadline {
        match dtls_io::step(&mut conn, link, &clock, &mut buf) {
            Ok(Step::Datagram | Step::Quiet) => {}
            Ok(Step::Gone | Step::Handoff) | Err(_) => break,
        }
        session = conn.take_session();
    }
    let session = session
        .unwrap_or_else(|| die("no DTLS session ticket arrived within 10 s; cannot -reconnect"));
    if !opts.quiet {
        eprintln!("session ticket received");
    }
    // Say goodbye so the server does not keep the connection around. The
    // ticket may overtake the ACK of our Finished, and the engine holds the
    // close_notify back until that arrives: leaving at once would mean
    // opening the next connection from this same port beside a live one,
    // which a server meets with a cookie challenge at best (RFC 9147
    // §5.11) — and then there is no 0-RTT.
    if conn.close().is_ok() {
        dtls_io::flush(&mut conn, link);
        dtls_io::settle(&mut conn, link, &clock, &mut buf, |_, _| {});
        dtls_io::flush(&mut conn, link);
    }
    session
}

fn run_udp(conn: &mut Connection, link: &mut Link, opts: &UdpOpts) {
    // One clock for the connection's whole life: the engine's timers are
    // expressed in it (see `dtls_io`).
    let clock = Clock::start();
    let grace = if opts.reconnected {
        RECONNECT_UNREACHABLE_GRACE
    } else {
        Duration::ZERO
    };
    drive_udp_handshake(conn, link, &clock, opts.mtu, grace);

    // Unconditional security warning — see the TCP path for the rationale.
    if opts.insecure {
        eprintln!("WARNING: certificate NOT verified (-insecure)");
    }

    if !opts.quiet {
        let v_str = match opts.version {
            ProtocolVersion::Dtls12 => "DTLSv1.2",
            ProtocolVersion::Dtls13 => "DTLSv1.3",
            _ => "?",
        };
        eprintln!(
            "connected: {v_str}{}",
            if opts.insecure {
                "  (certificate NOT verified)"
            } else {
                "  (certificate verified)"
            }
        );
        if let Some(p) = conn.alpn_selected() {
            eprintln!(
                "ALPN: {}",
                crate::util::terminal_safe(&String::from_utf8_lossy(p))
            );
        }
        tlsinfo::report_handshake(conn, Role::Client);
        let chain = conn.peer_certificates();
        if !chain.is_empty() {
            print_chain(chain, opts.showcerts);
        }
    }

    drive_udp_data(conn, link, &clock, opts);
}

/// Fails the handshake: flushes any alert the engine queued (an ECH
/// rejection ends with `ech_required`, RFC 9849 §6.1.6), reports an ECH
/// rejection's `retry_configs`, and exits non-zero.
fn handshake_failed(
    conn: &mut Connection,
    sock: &mut TcpStream,
    ech: &crate::ech::ClientEch,
    what: &str,
    e: purecrypto::tls::Error,
) -> ! {
    if let Ok(out) = conn.pop()
        && !out.is_empty()
    {
        let _ = sock.write_all(&out);
        let _ = sock.flush();
    }
    crate::ech::report_client_error(&e, ech);
    die(format!("{what}: {e:?}"))
}

/// Ends the client on a failed write; a [`WRITE_TIMEOUT`] is said in words
/// (the system calls it "resource temporarily unavailable").
fn write_failed(e: std::io::Error) -> ! {
    use std::io::ErrorKind;
    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
        die(format!(
            "socket write: the server read nothing for {WRITE_TIMEOUT:?}"
        ));
    }
    die(format!("socket write: {e}"))
}

fn drive_tcp_handshake(conn: &mut Connection, sock: &mut TcpStream, ech: &crate::ech::ClientEch) {
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    sock.set_write_timeout(Some(WRITE_TIMEOUT)).ok();
    let mut read_buf = [0u8; 8192];
    loop {
        // Push outbound bytes first.
        let out = conn.pop().unwrap_or_default();
        if !out.is_empty() {
            sock.write_all(&out).unwrap_or_else(|e| write_failed(e));
        }
        match conn.handshake() {
            Ok(HandshakeStatus::Complete) => return,
            Ok(HandshakeStatus::WantWrite) => continue,
            Ok(HandshakeStatus::WantRead) => {
                let n = match net::read_before(sock, &mut read_buf, deadline) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => die(format!(
                        "TLS handshake deadline exceeded: not complete after {HANDSHAKE_DEADLINE:?}"
                    )),
                    Err(e) => die(format!("socket read: {e}")),
                };
                if n == 0 {
                    die("peer closed during handshake");
                }
                if let Err(e) = conn.feed(&read_buf[..n]) {
                    handshake_failed(conn, sock, ech, "TLS feed failed", e);
                }
            }
            Err(e) => handshake_failed(conn, sock, ech, "TLS handshake failed", e),
        }
    }
}

/// How the TCP data phase ends, as far as one `read` outcome can tell.
#[derive(Debug, PartialEq, Eq)]
enum StreamEnd {
    /// Nothing arrived within the read timeout: this side stops waiting and
    /// closes the session itself.
    Idle,
    /// The transport ended after the peer's close_notify: a clean end.
    Clean,
    /// The transport ended — a FIN, or an error such as a reset — *before*
    /// any close_notify. Whatever was printed may be a truncated response;
    /// the string says what happened.
    Cut(String),
}

/// Classifies a data-phase `read` result; `None` means "keep reading"
/// (bytes arrived, or the call was merely interrupted).
///
/// A TCP stream is only cleanly over once the peer's close_notify has been
/// seen (RFC 8446 §6.1 / RFC 5246 §7.2.1). Without it the stream was cut —
/// by the server, or by an on-path attacker — and it makes no difference
/// whether the cut shows up as an EOF (an injected FIN) or as a read error
/// (an injected RST): both are forgeable, neither is authenticated. The
/// error case used to count as a clean end and exit 0.
fn classify_stream_end(read: &std::io::Result<usize>, got_close_notify: bool) -> Option<StreamEnd> {
    use std::io::ErrorKind;
    let cut = |what: String| {
        Some(if got_close_notify {
            StreamEnd::Clean
        } else {
            StreamEnd::Cut(what)
        })
    };
    match read {
        Ok(0) => cut("connection closed without close_notify".into()),
        Ok(_) => None,
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            Some(StreamEnd::Idle)
        }
        Err(e) if e.kind() == ErrorKind::Interrupted => None,
        Err(e) => cut(format!("connection lost without close_notify ({e})")),
    }
}

/// Application writes must report errors, even if a later best-effort
/// close_notify or alert could no longer be sent.
fn send_tcp(conn: &mut Connection, sock: &mut TcpStream, input: &[u8]) {
    for part in input.chunks(64 * 1024) {
        conn.send(part)
            .unwrap_or_else(|e| die(format!("TLS send failed: {e:?}")));
        let out = conn
            .pop()
            .unwrap_or_else(|e| die(format!("TLS output failed: {e:?}")));
        sock.write_all(&out).unwrap_or_else(|e| write_failed(e));
    }
}

fn drive_tcp_data(conn: &mut Connection, sock: &mut TcpStream, opts: &TcpOpts<'_>) {
    // Drain any plaintext the engine already decoded during the
    // handshake — the server may have piggy-backed the
    // CCS/Finished/AppData/close_notify into one TCP segment, in which
    // case the handshake loop's last `feed` already gave us the
    // response (and possibly the EOF too) before we ever entered this
    // function. Print it before we touch the socket.
    let pre = conn.recv().unwrap_or_default();
    if !pre.is_empty() {
        crate::util::write_output(None, &pre);
    }

    // A TLS 1.2 peer may send its complete response and close_notify
    // in the same flight as Finished. RFC 5246 §7.2.1 requires us to
    // reply immediately and discard any pending application writes.
    if conn.received_close_notify() && conn.negotiated_version() == Some(PcVersion::TLSv1_2) {
        let _ = conn.close();
        flush_out(conn, sock);
        if !opts.quiet {
            eprintln!("peer closed during the final flight, skipping application writes");
            tlsinfo::report_session_end(conn);
        }
        return;
    }

    // `-key_update`: rekey before the first byte of application data
    // (RFC 8446 §4.6.3); the request asks the server to rekey too.
    if opts.key_update {
        conn.request_key_update()
            .unwrap_or_else(|e| die(format!("KeyUpdate refused: {e:?}")));
        flush_out(conn, sock);
    }
    // RFC 8446 §4.2.10: early data the server rejected was never
    // delivered; send it again under the 1-RTT keys.
    if let Some(early) = opts.early_data
        && !conn.early_data_accepted()
    {
        send_tcp(conn, sock, early);
    }

    if !std::io::stdin().is_terminal() {
        let input = crate::util::read_stdin_once();
        if !input.is_empty() {
            send_tcp(conn, sock, &input);
        }
    }

    // The server's close_notify is the end of its data (RFC 8446 §6.1),
    // whether or not it goes on to close the connection: waiting for the
    // FIN as well would, with `-read_timeout 0`, be up to the server.
    let mut buf = [0u8; 4096];
    while !conn.received_close_notify() {
        let read = sock.read(&mut buf);
        match classify_stream_end(&read, conn.received_close_notify()) {
            None => {}
            Some(StreamEnd::Idle | StreamEnd::Clean) => break,
            Some(StreamEnd::Cut(what)) => {
                // The stream was cut — by the server, or by an on-path
                // attacker injecting a FIN or a RST — and whatever we
                // printed may be a truncated response. Say so and fail,
                // like `openssl s_client` reporting "unexpected eof while
                // reading".
                eprintln!("WARNING: {what} (possible truncation)");
                std::process::exit(1);
            }
        }
        // (Only an `Interrupted` read is an `Err` here: every other error
        // ended the loop above.)
        let Ok(n) = read else { continue };
        if let Err(e) = conn.feed(&buf[..n]) {
            // A record that fails to decrypt / a fatal alert mid-stream is
            // a broken session, not a clean end.
            die(format!("TLS error after handshake: {e:?}"));
        }
        // The engine answers a `KeyUpdate(update_requested)` with its own
        // KeyUpdate: put it on the wire before anything else goes out under
        // the new key.
        flush_out(conn, sock);
        let plain = conn.recv().unwrap_or_default();
        if !plain.is_empty() {
            crate::util::write_output(None, &plain);
        }
    }
    // Tell the peer we are done (RFC 8446 §6.1 / RFC 5246 §7.2.1) rather
    // than just dropping the socket: without a close_notify the server sees
    // a bare FIN, which is indistinguishable from a truncation attack — the
    // very thing this client warns about on the receiving side. To a server
    // that closed first this is the answer, and the end. Failures are
    // ignored (the peer may already be gone).
    let server_closed_first = conn.received_close_notify();
    let _ = conn.close();
    flush_out(conn, sock);
    if !server_closed_first {
        let _ = sock.shutdown(std::net::Shutdown::Write);
        // RFC 8446 §6.1: the peer answers our close_notify with its own
        // before closing. Wait (bounded by the read timeout) so a peer that
        // just drops the connection is told apart from one that shuts down
        // cleanly; late application data is still printed.
        while !conn.received_close_notify() {
            match sock.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if conn.feed(&buf[..n]).is_err() {
                        break;
                    }
                    let plain = conn.recv().unwrap_or_default();
                    if !plain.is_empty() {
                        crate::util::write_output(None, &plain);
                    }
                }
                Err(_) => break,
            }
        }
    }
    if !opts.quiet {
        tlsinfo::report_session_end(conn);
    }
}

/// How long a `-reconnect` second connection keeps retransmitting through
/// ICMP port-unreachable errors: a server that serves connections one at a
/// time (the wolfSSL example server) closes its socket after the first and
/// rebinds the port for the next, and a ClientHello sent into that gap
/// bounces.
const RECONNECT_UNREACHABLE_GRACE: Duration = Duration::from_secs(5);

fn drive_udp_handshake(
    conn: &mut Connection,
    link: &mut Link,
    clock: &Clock,
    mtu: usize,
    unreachable_grace: Duration,
) {
    let mut buf = vec![0u8; mtu.max(1500) + 256];
    while !conn.is_handshake_complete() {
        if clock.now() > dtls_io::HANDSHAKE_DEADLINE {
            die("DTLS handshake deadline exceeded");
        }
        // The retransmit timer fires on the engine's own schedule (1 s,
        // doubling: RFC 6347 §4.2.4.1 / RFC 9147 §5.8.2), on the
        // connection's clock.
        match dtls_io::step(conn, link, clock, &mut buf) {
            // (Only an accepting server link hands off; a client never does.)
            Ok(Step::Datagram | Step::Quiet | Step::Handoff) => {}
            // UDP has no connection: a port-unreachable bounce during the
            // grace window is a server between sockets, not a dead one.
            // Wait and let the retransmit timer try again.
            Ok(Step::Gone) if clock.now() < unreachable_grace => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(Step::Gone) => die("UDP recv failed: the server is unreachable"),
            Err(e) => die(format!("DTLS handshake failed: {e:?}")),
        }
    }
    // The flight that completed the handshake (ACKs, our Finished).
    dtls_io::flush(conn, link);
}

/// What a [`pump_udp`] round saw.
struct Pumped {
    /// Application data arrived.
    data: bool,
    /// The socket reported the server gone.
    gone: bool,
}

/// Reads datagrams into the engine until `idle` passes without one (or the
/// peer's close_notify arrives), printing decrypted application data and
/// sending whatever the engine queues in reply; the engine's retransmit
/// timer is fired on the way.
fn pump_udp(
    conn: &mut Connection,
    link: &mut Link,
    clock: &Clock,
    buf: &mut [u8],
    idle: Duration,
    deadline: Duration,
) -> Pumped {
    let mut seen = Pumped {
        data: false,
        gone: false,
    };
    let mut last_inbound = Instant::now();
    while clock.now() < deadline && !conn.received_close_notify() {
        match dtls_io::step(conn, link, clock, buf) {
            Ok(Step::Datagram) => {
                last_inbound = Instant::now();
                let plain = conn.recv().unwrap_or_default();
                if !plain.is_empty() {
                    seen.data = true;
                    crate::util::write_output(None, &plain);
                }
                dtls_io::flush(conn, link);
            }
            Ok(Step::Quiet | Step::Handoff) => {
                if last_inbound.elapsed() > idle {
                    break;
                }
            }
            Ok(Step::Gone) => {
                seen.gone = true;
                break;
            }
            Err(e) => {
                die(format!("DTLS error after handshake: {e:?}"));
            }
        }
    }
    seen
}

/// Prints application data that arrives while the driver is waiting for
/// something else.
fn print_data(_conn: &mut Connection, plain: Vec<u8>) {
    crate::util::write_output(None, &plain);
}

/// Queues `input` as application data, one record per datagram
/// (application data is not fragmented by the engine, so each record stays
/// under the MTU), and sends it.
fn send_input(conn: &mut Connection, link: &Link, input: &[u8], mtu: usize) {
    let chunk = mtu.saturating_sub(64).max(64);
    for piece in input.chunks(chunk) {
        let _ = conn.send(piece);
    }
    dtls_io::flush(conn, link);
}

/// `-rebind`: moves the connection to a fresh local UDP port — what a NAT
/// rebinding or a change of network looks like from the server — and,
/// on DTLS 1.3, to a fresh connection ID for the new path (RFC 9147 §9:
/// "implementations SHOULD use a new CID whenever sending on a new
/// path"), asked from the server beforehand with `RequestConnectionId`.
/// The server can only follow because the records carry its CID
/// (RFC 9146 §6). Reports `rebind: OLD -> NEW`.
fn rebind(conn: &mut Connection, link: &mut Link, clock: &Clock, buf: &mut [u8], opts: &UdpOpts) {
    let old = link.socket().local_addr().ok();
    if opts.version == ProtocolVersion::Dtls13
        && conn.peer_connection_id().is_some_and(|c| !c.is_empty())
    {
        conn.set_now(clock.now());
        conn.request_connection_ids(1)
            .unwrap_or_else(|e| die(format!("RequestConnectionId refused: {e:?}")));
        dtls_io::flush(conn, link);
        // The spare arrives in the server's NewConnectionId, which we ACK.
        let until = clock.now() + Duration::from_secs(10);
        while conn.spare_connection_ids() == 0 && clock.now() < until {
            match dtls_io::step(conn, link, clock, buf) {
                Ok(Step::Datagram) => {
                    let plain = conn.recv().unwrap_or_default();
                    print_data(conn, plain);
                }
                Ok(Step::Quiet | Step::Handoff) => {}
                Ok(Step::Gone) => die("UDP recv failed: the server is unreachable"),
                Err(e) => die(format!("DTLS error after handshake: {e:?}")),
            }
        }
        if conn.spare_connection_ids() == 0 {
            die("the server issued no connection ID to move to");
        }
    }
    let socket = net::connect_udp(opts.peer);
    let new = socket.local_addr().ok();
    link.replace_socket(socket);
    if conn.spare_connection_ids() > 0 {
        let _ = conn.use_spare_connection_id();
    }
    if !opts.quiet {
        let show =
            |a: Option<std::net::SocketAddr>| a.map_or_else(|| "?".to_string(), |a| a.to_string());
        eprintln!("rebind: {} -> {}", show(old), show(new));
    }
}

fn drive_udp_data(conn: &mut Connection, link: &mut Link, clock: &Clock, opts: &UdpOpts) {
    let mut buf = vec![0u8; opts.mtu.max(1500) + 256];
    // This side is done with the handshake; the server may not be. A DTLS
    // 1.3 client completes when it has *sent* its Finished, and if that
    // datagram is lost the server is still in its handshake, where it
    // discards application data and fails on a close_notify. Keep the
    // retransmission going until the server has acknowledged the Finished
    // (RFC 9147 §5.8.1, §7), bounded, before saying anything. A resumed
    // DTLS 1.2 client holds the final flight too (its CCS + Finished, RFC
    // 6347 §4.2.4), but nothing acknowledges it short of the server's own
    // application data — which an echo server only sends once it has heard
    // from us — so it speaks at once and answers a retransmitted server
    // Finished from the data loop below.
    if opts.version == ProtocolVersion::Dtls13 {
        dtls_io::settle(conn, link, clock, &mut buf, print_data);
    }
    // The data phase gets its own budget, on the connection's clock.
    let deadline = clock.now() + Duration::from_secs(30);

    // `-key_update`: rekey before the first byte of application data
    // (RFC 9147 §8); the request asks the server to rekey too.
    if opts.key_update {
        conn.set_now(clock.now());
        conn.request_key_update()
            .unwrap_or_else(|e| die(format!("KeyUpdate refused: {e:?}")));
        dtls_io::flush(conn, link);
    }
    // RFC 8446 §4.2.10: early data the server rejected was never delivered
    // — re-send it under the 1-RTT keys so the exchange still carries it.
    if let Some(ed) = opts.early_data.as_deref()
        && !conn.early_data_accepted()
    {
        send_input(conn, link, ed, opts.mtu);
    }
    let input = if std::io::stdin().is_terminal() {
        Vec::new()
    } else {
        crate::util::read_stdin_once()
    };
    if !input.is_empty() {
        send_input(conn, link, &input, opts.mtu);
    }
    // `-resend`: application data is not retransmitted by DTLS, so an
    // application that needs an answer asks again.
    let mut resends = if input.is_empty() { 0 } else { opts.resend };
    loop {
        let seen = pump_udp(conn, link, clock, &mut buf, opts.read_timeout, deadline);
        if seen.data || seen.gone || resends == 0 || conn.received_close_notify() {
            break;
        }
        if clock.now() >= deadline {
            break;
        }
        resends -= 1;
        send_input(conn, link, &input, opts.mtu);
    }
    // `-rebind`: the same exchange once more from a new local port.
    if opts.rebind && !conn.received_close_notify() {
        rebind(conn, link, clock, &mut buf, opts);
        if !input.is_empty() {
            send_input(conn, link, &input, opts.mtu);
        }
        let mut resends = if input.is_empty() { 0 } else { opts.resend };
        loop {
            let seen = pump_udp(conn, link, clock, &mut buf, opts.read_timeout, deadline);
            if seen.data || seen.gone || resends == 0 || conn.received_close_notify() {
                break;
            }
            if clock.now() >= deadline {
                break;
            }
            resends -= 1;
            send_input(conn, link, &input, opts.mtu);
        }
    }
    // Say goodbye (RFC 8446 §6.1, in a protected record) rather than just
    // going silent, then wait — bounded by the read timeout — for the peer's
    // own close_notify, so a peer that shuts down cleanly is told apart from
    // one that merely stopped talking.
    if !conn.received_close_notify() && conn.close().is_ok() {
        dtls_io::flush(conn, link);
        // A close_notify the engine is holding back for an unacknowledged
        // Finished (a KeyUpdate in the air counts too) goes out when the
        // ACK arrives.
        dtls_io::settle(conn, link, clock, &mut buf, print_data);
        dtls_io::flush(conn, link);
        let deadline = clock.now() + opts.read_timeout + Duration::from_secs(1);
        pump_udp(conn, link, clock, &mut buf, opts.read_timeout, deadline);
    }
    if !opts.quiet {
        tlsinfo::report_session_end(conn);
    }
}

#[cfg(test)]
mod tests {
    use super::{StreamEnd, classify_stream_end};
    use std::io::{Error, ErrorKind};

    /// A TCP reset mid-stream used to hit `Err(_) => break` and end the
    /// session as if it were clean (exit 0), while an EOF without
    /// close_notify warned and failed. Both are a cut stream.
    #[test]
    fn a_reset_before_close_notify_is_a_truncation() {
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::UnexpectedEof,
            ErrorKind::Other,
        ] {
            let read = Err(Error::from(kind));
            assert!(
                matches!(
                    classify_stream_end(&read, false),
                    Some(StreamEnd::Cut(what)) if what.contains("without close_notify")
                ),
                "{kind:?} before close_notify must be reported as a cut"
            );
            // After the peer's close_notify the session is over either way.
            assert_eq!(classify_stream_end(&read, true), Some(StreamEnd::Clean));
        }
        assert!(matches!(
            classify_stream_end(&Ok(0), false),
            Some(StreamEnd::Cut(_))
        ));
        assert_eq!(classify_stream_end(&Ok(0), true), Some(StreamEnd::Clean));
    }

    #[test]
    fn timeouts_and_data_are_not_a_truncation() {
        for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
            for seen in [false, true] {
                assert_eq!(
                    classify_stream_end(&Err(Error::from(kind)), seen),
                    Some(StreamEnd::Idle)
                );
            }
        }
        for seen in [false, true] {
            assert_eq!(classify_stream_end(&Ok(17), seen), None);
            assert_eq!(
                classify_stream_end(&Err(Error::from(ErrorKind::Interrupted)), seen),
                None
            );
        }
    }
}
