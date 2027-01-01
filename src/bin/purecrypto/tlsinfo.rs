//! Shared `s_client` / `s_server` pieces: the negotiated-parameter report
//! both print after a handshake (one `key: value` line per parameter, so a
//! harness can grep a single line per fact), and the parsers for the flags
//! both accept (`-groups`, `-ciphersuites`, `-rpk_peer_key`, `-psk*`).

use crate::util::{Args, die, zero_buf};
use purecrypto::tls::{
    ConfigBuilder, Connection, ExternalPsk, HashAlg, NamedGroup, ProtocolVersion,
    PskKeyExchangeMode,
};

/// Which end of the connection is reporting; a few lines differ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Client,
    Server,
}

/// Prints the negotiated parameters of a completed TLS handshake to stderr:
///
/// ```text
/// cipher suite: TLS_AES_128_GCM_SHA256
/// key exchange: X25519MLKEM768
/// HelloRetryRequest: no
/// resumed: no
/// PSK mode: none
/// external PSK: none
/// early data: none
/// peer certificate: X.509 (2)
/// peer signature: ed25519
/// peer certificate compression: none
/// own certificate: raw public key
/// own certificate compression: zlib
/// OCSP staple: no
/// record_size_limit: not negotiated
/// ```
///
/// The `own certificate` line is printed only where this side sent one
/// (always on a server; on a client only under mTLS). `peer signature` is
/// the IANA `SignatureScheme` name of the peer's handshake signature (the
/// server's CertificateVerify or ServerKeyExchange; the client's
/// CertificateVerify under mTLS), `none` on a resumed session or when the
/// peer did not sign.
pub(crate) fn report_handshake(conn: &Connection, role: Role) {
    let version = conn.negotiated_version();
    // DTLS 1.3 shares the TLS 1.3 handshake (HelloRetryRequest, 0-RTT slots).
    let is13 = matches!(
        version,
        Some(ProtocolVersion::TLSv1_3) | Some(ProtocolVersion::DTLSv1_3)
    );
    eprintln!(
        "cipher suite: {}",
        conn.negotiated_cipher_suite_name().unwrap_or("unknown")
    );
    eprintln!(
        "key exchange: {}",
        conn.negotiated_group()
            .map(NamedGroup::name)
            .unwrap_or("none")
    );
    if is13 {
        eprintln!(
            "HelloRetryRequest: {}",
            yes_no(conn.hello_retry_request_used())
        );
    }
    eprintln!("resumed: {}", yes_no(conn.resumed()));
    if is13 {
        // RFC 8446 §4.2.9 / §4.2.11: how the PSK (a ticket or an external
        // key) was combined with the key exchange, and which external
        // identity authenticated the handshake, if one did.
        eprintln!(
            "PSK mode: {}",
            conn.psk_key_exchange_mode()
                .map(PskKeyExchangeMode::name)
                .unwrap_or("none")
        );
        eprintln!(
            "external PSK: {}",
            conn.external_psk_identity()
                .map(|id| crate::util::terminal_safe(&String::from_utf8_lossy(id)))
                .unwrap_or_else(|| "none".to_string())
        );
        let early = if conn.early_data_accepted() {
            "accepted"
        } else if conn.early_data_offered() {
            "rejected"
        } else {
            "none"
        };
        eprintln!("early data: {early}");
    }
    let peer_certs = conn.peer_certificates().len();
    if conn.peer_raw_public_key() {
        eprintln!("peer certificate: raw public key");
    } else if peer_certs > 0 {
        eprintln!("peer certificate: X.509 ({peer_certs})");
    } else {
        eprintln!("peer certificate: none");
    }
    eprintln!(
        "peer signature: {}",
        conn.peer_signature_scheme()
            .map(signature_scheme_name)
            .unwrap_or_else(|| "none".to_string())
    );
    // RFC 8879, both directions: the server's certificate (client side:
    // peer, server side: own) and the client's mTLS certificate (client
    // side: own, server side: peer).
    #[cfg(feature = "cert-compression")]
    eprintln!(
        "peer certificate compression: {}",
        compression_name(conn.peer_cert_compression())
    );
    if role == Role::Server || conn.own_raw_public_key() {
        eprintln!(
            "own certificate: {}",
            if conn.own_raw_public_key() {
                "raw public key"
            } else {
                "X.509"
            }
        );
    }
    #[cfg(feature = "cert-compression")]
    eprintln!(
        "own certificate compression: {}",
        compression_name(conn.own_cert_compression())
    );
    if role == Role::Client && version == Some(ProtocolVersion::TLSv1_3) {
        eprintln!(
            "OCSP staple: {}",
            yes_no(conn.peer_ocsp_response().is_some())
        );
    }
    if matches!(
        version,
        Some(ProtocolVersion::DTLSv1_2) | Some(ProtocolVersion::DTLSv1_3)
    ) {
        // RFC 9146 connection IDs: `rx` is the one the peer puts in its
        // records to us, `tx` the one we put in ours; `empty` is a
        // negotiated zero-length CID (that direction carries none).
        match (conn.local_connection_id(), conn.peer_connection_id()) {
            (Some(rx), Some(tx)) => {
                eprintln!("connection id: rx={} tx={}", cid_hex(rx), cid_hex(tx));
            }
            _ => eprintln!("connection id: none"),
        }
    }
    if version == Some(ProtocolVersion::TLSv1_3) {
        eprintln!(
            "record_size_limit: {}",
            if conn.record_size_limit_negotiated() {
                "negotiated"
            } else {
                "not negotiated"
            }
        );
    }
}

/// Prints, once the data phase is over, the post-handshake `KeyUpdate`
/// tally (RFC 8446 §4.6.3) and whether the peer ended the session with a
/// `close_notify` (§6.1) rather than a bare TCP close:
///
/// ```text
/// KeyUpdate: sent 1, received 1
/// close_notify: received
/// ```
pub(crate) fn report_session_end(conn: &Connection) {
    if matches!(
        conn.negotiated_version(),
        Some(ProtocolVersion::TLSv1_3) | Some(ProtocolVersion::DTLSv1_3)
    ) {
        eprintln!(
            "KeyUpdate: sent {}, received {}",
            conn.sent_key_updates(),
            conn.peer_key_updates()
        );
    }
    eprintln!(
        "close_notify: {}",
        if conn.received_close_notify() {
            "received"
        } else {
            "not received"
        }
    );
}

/// The IANA `SignatureScheme` name for a code point (RFC 8446 §4.2.3, RFC
/// 8734, draft-ietf-tls-mldsa), or its hex value.
fn signature_scheme_name(scheme: u16) -> String {
    match scheme {
        0x0401 => "rsa_pkcs1_sha256",
        0x0501 => "rsa_pkcs1_sha384",
        0x0601 => "rsa_pkcs1_sha512",
        0x0403 => "ecdsa_secp256r1_sha256",
        0x0503 => "ecdsa_secp384r1_sha384",
        0x0603 => "ecdsa_secp521r1_sha512",
        0x0804 => "rsa_pss_rsae_sha256",
        0x0805 => "rsa_pss_rsae_sha384",
        0x0806 => "rsa_pss_rsae_sha512",
        0x0807 => "ed25519",
        0x0808 => "ed448",
        0x0809 => "rsa_pss_pss_sha256",
        0x080a => "rsa_pss_pss_sha384",
        0x080b => "rsa_pss_pss_sha512",
        0x081a => "ecdsa_brainpoolP256r1tls13_sha256",
        0x081b => "ecdsa_brainpoolP384r1tls13_sha384",
        0x081c => "ecdsa_brainpoolP512r1tls13_sha512",
        0x0904 => "mldsa44",
        0x0905 => "mldsa65",
        0x0906 => "mldsa87",
        other => return format!("0x{other:04x}"),
    }
    .to_string()
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// A connection ID for the report: hex, or `empty` for a zero-length one.
fn cid_hex(cid: &[u8]) -> String {
    if cid.is_empty() {
        "empty".to_string()
    } else {
        purecrypto::hex::encode(cid)
    }
}

#[cfg(feature = "cert-compression")]
fn compression_name(alg: Option<u16>) -> &'static str {
    match alg {
        None => "none",
        Some(a) => purecrypto::tls::cert_compression::algorithm_name(a).unwrap_or("unknown"),
    }
}

/// `-cert_comp zlib,zstd` / `-cert_comp_own brotli`: RFC 8879 algorithm
/// lists by registry name (`zlib`, `brotli`, `zstd`) or codepoint,
/// comma- or colon-separated, in preference order. `none` is the empty
/// list.
#[cfg(feature = "cert-compression")]
pub(crate) fn parse_cert_compression(list: &str, flag: &str) -> Vec<u16> {
    if list == "none" {
        return Vec::new();
    }
    let algs: Vec<u16> = list
        .split([':', ','])
        .filter(|a| !a.is_empty())
        .map(|a| {
            purecrypto::tls::cert_compression::algorithm_from_name(a)
                .or_else(|| a.parse().ok())
                .unwrap_or_else(|| {
                    die(format!(
                        "{flag}: '{a}' is not zlib, brotli, zstd or a number"
                    ))
                })
        })
        .collect();
    if algs.is_empty() {
        die(format!("{flag}: expects at least one algorithm, or none"));
    }
    for a in &algs {
        if !purecrypto::tls::cert_compression::supports(*a) {
            die(format!(
                "{flag}: this build does not implement certificate compression algorithm {a}"
            ));
        }
    }
    algs
}

/// The RFC 8879 knobs shared by `s_client` and `s_server`: `-no_cert_comp`
/// turns the feature off in both directions; `-cert_comp LIST` sets the
/// algorithms accepted for the peer's certificate (and, unless
/// `-cert_comp_own LIST` says otherwise, the ones this side compresses
/// its own certificate with).
#[cfg(feature = "cert-compression")]
pub(crate) fn apply_cert_compression(
    args: &Args,
    mut builder: purecrypto::tls::ConfigBuilder,
) -> purecrypto::tls::ConfigBuilder {
    if args.flag("-no_cert_comp") || args.flag("--no_cert_comp") {
        if args.value("-cert_comp").is_some() || args.value("-cert_comp_own").is_some() {
            die("-no_cert_comp cannot be combined with -cert_comp / -cert_comp_own");
        }
        return builder.cert_compression_algorithms(Vec::new());
    }
    if let Some(list) = args.value("-cert_comp") {
        builder = builder.cert_compression_algorithms(parse_cert_compression(list, "-cert_comp"));
    }
    if let Some(list) = args.value("-cert_comp_own") {
        builder =
            builder.own_cert_compression_algorithms(parse_cert_compression(list, "-cert_comp_own"));
    }
    builder
}

/// Refuses the options only the *other* driver of `s_client` / `s_server`
/// implements. Both commands declare the TLS / DTLS and the QUIC options
/// together (argv must be classified before `-quic` can pick the driver), so
/// each driver is handed options it never reads. Dropping them silently
/// would serve unauthenticated clients under `-Verify`, forget a raw-key pin
/// or send the name `-ech-config-list` was to hide in the clear.
pub(crate) fn refuse_foreign_options(args: &Args, quic: bool, foreign: &[&str]) {
    let Some(flag) = args.first_given(foreign) else {
        return;
    };
    let (this, other) = if quic {
        ("QUIC", "TLS / DTLS")
    } else {
        ("TLS / DTLS", "QUIC")
    };
    // Two options exist on both sides, one character apart.
    let name = flag.trim_start_matches('-');
    let hint = match name {
        "early_data" | "key_update" => format!(" (over QUIC: -{})", name.replace('_', "-")),
        "early-data" | "key-update" => format!(" (over TLS / DTLS: -{})", name.replace('-', "_")),
        _ => String::new(),
    };
    die(format!(
        "{flag} is a {other} option: it is not implemented over {this}, and is refused rather \
         than ignored{hint}"
    ))
}

/// `-groups x25519:secp256r1` (colon- or comma-separated, as `openssl
/// -groups` takes it), in preference order.
pub(crate) fn parse_groups(list: &str, flag: &str) -> Vec<NamedGroup> {
    let groups: Vec<NamedGroup> = list
        .split([':', ','])
        .filter(|g| !g.is_empty())
        .map(|g| crate::util::parse_group(g, flag))
        .collect();
    if groups.is_empty() {
        die(format!("{flag}: expects at least one group"));
    }
    groups
}

/// `-ciphersuites TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256`
/// (colon- or comma-separated IANA names, as `openssl -ciphersuites` takes
/// them), in preference order, as wire identifiers.
pub(crate) fn parse_ciphersuites(list: &str, flag: &str) -> Vec<u16> {
    let suites: Vec<u16> = list
        .split([':', ','])
        .filter(|s| !s.is_empty())
        .map(|s| match s.to_ascii_uppercase().as_str() {
            "TLS_AES_128_GCM_SHA256" => 0x1301,
            "TLS_AES_256_GCM_SHA384" => 0x1302,
            "TLS_CHACHA20_POLY1305_SHA256" => 0x1303,
            _ => die(format!(
                "{flag}: unknown TLS 1.3 cipher suite '{s}' (TLS_AES_128_GCM_SHA256, \
                 TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256)"
            )),
        })
        .collect();
    if suites.is_empty() {
        die(format!("{flag}: expects at least one cipher suite"));
    }
    suites
}

/// Loads a `-rpk_peer_key` file: one or more `PUBLIC KEY` PEM blocks (as
/// `pkey -pubout` / `openssl pkey -pubout` write), returned as DER
/// `SubjectPublicKeyInfo`s for the RFC 7250 allowlist.
pub(crate) fn load_spki_pems(path: &str, flag: &str) -> Vec<Vec<u8>> {
    let pem = std::fs::read_to_string(path)
        .unwrap_or_else(|e| die(format!("{flag}: cannot read {path}: {e}")));
    let mut out = Vec::new();
    let mut rest = pem.as_str();
    while let Some(start) = rest.find("-----BEGIN PUBLIC KEY-----") {
        let block = &rest[start..];
        let end = block
            .find("-----END PUBLIC KEY-----")
            .map(|i| i + "-----END PUBLIC KEY-----".len())
            .unwrap_or_else(|| die(format!("{flag}: unterminated PEM block in {path}")));
        let der = purecrypto::der::pem_decode(&block[..end], "PUBLIC KEY")
            .unwrap_or_else(|e| die(format!("{flag}: {path}: {e:?}")));
        out.push(der);
        rest = &block[end..];
    }
    if out.is_empty() {
        die(format!("{flag}: no PUBLIC KEY PEM block in {path}"));
    }
    out
}

/// The `-psk*` flags both commands accept, with a value:
pub(crate) const PSK_VALUE_FLAGS: [&str; 6] = [
    "-psk_modes",
    "-psk_identity",
    "-psk",
    "-psk_file",
    "-psk_hash",
    "-psk_context",
];

/// Whether an external PSK was given (`-psk HEX` or `-psk_file FILE`).
pub(crate) fn has_psk(args: &Args) -> bool {
    args.value("-psk").is_some() || args.value("-psk_file").is_some()
}

/// Applies the `-psk*` flags to `builder`:
///
/// * `-psk_modes psk_dhe_ke:psk_ke` — the RFC 8446 §4.2.9 modes allowed
///   (advertised by the client; the server's preference order). The
///   default is `psk_dhe_ke` only: `psk_ke` gives up forward secrecy.
/// * `-psk_identity NAME -psk HEX` — an external PSK (RFC 8446 §4.2.11),
///   as `openssl s_client` / `s_server` take them, or `-psk_file FILE`
///   (the hex, or the raw bytes) to keep it off the world-readable
///   command line; `-psk_hash sha384` pairs it with the SHA-384 suite
///   instead of SHA-256. `-psk_import`
///   (optionally `-psk_context STR`) runs the pair through the RFC 9258
///   importer instead of using the key as given, as `bssl` does.
///
/// `tls13` says whether the connection is TLS 1.3 over TCP, the only one
/// these apply to.
pub(crate) fn apply_psk_flags(
    args: &Args,
    mut builder: ConfigBuilder,
    tls13: bool,
) -> ConfigBuilder {
    let import = args.flag("-psk_import") || args.flag("--psk_import");
    let any = import || PSK_VALUE_FLAGS.iter().any(|f| args.value(f).is_some());
    if any && !tls13 {
        die("-psk_modes / -psk_identity / -psk are TLS 1.3 (over TCP) options");
    }
    if let Some(list) = args.value("-psk_modes") {
        let modes: Vec<PskKeyExchangeMode> = list
            .split([':', ','])
            .filter(|m| !m.is_empty())
            .map(|m| match m {
                "psk_ke" => PskKeyExchangeMode::PskKe,
                "psk_dhe_ke" => PskKeyExchangeMode::PskDheKe,
                _ => die(format!(
                    "-psk_modes: unknown mode '{m}' (psk_dhe_ke, psk_ke)"
                )),
            })
            .collect();
        builder = builder.psk_modes(&modes);
    }
    // The key: `-psk HEX` (warned about — argv is public) or `-psk_file`.
    let secret = match (args.value("-psk"), args.value("-psk_file")) {
        (Some(_), Some(_)) => die("-psk and -psk_file are alternatives; give one"),
        (Some(hex), None) => {
            crate::util::warn_argv_secret("-psk HEX", "the PSK", "-psk_file FILE");
            Some(crate::util::parse_hex_flag(hex, "-psk"))
        }
        (None, Some(path)) => Some(crate::util::read_secret_file_hex_or_raw(path, "-psk_file")),
        (None, None) => None,
    };
    match (args.value("-psk_identity"), secret) {
        (Some(identity), Some(mut secret)) => {
            let hash = match args.value("-psk_hash").unwrap_or("sha256") {
                "sha256" | "SHA256" => HashAlg::Sha256,
                "sha384" | "SHA384" => HashAlg::Sha384,
                other => die(format!("-psk_hash: '{other}' is not sha256 or sha384")),
            };
            let psk = if import {
                let context = args.value("-psk_context").unwrap_or("");
                ExternalPsk::import(
                    identity.as_bytes().to_vec(),
                    context.as_bytes(),
                    secret.clone(),
                    hash,
                )
            } else {
                ExternalPsk::new(identity.as_bytes().to_vec(), secret.clone())
                    .map(|p| p.with_hash(hash))
            }
            .unwrap_or_else(|_| {
                die("-psk: the key must be 16..=512 bytes (32+ hex digits) and -psk_identity / -psk_context 1..=1024 bytes")
            });
            zero_buf(&mut secret);
            builder = builder.external_psk(psk);
        }
        (None, None) if !import && args.value("-psk_context").is_none() => {}
        _ => die(
            "-psk_identity and -psk / -psk_file go together (-psk_import / -psk_context need both)",
        ),
    }
    builder
}

/// `-record_size_limit N` (RFC 8449: 64..=16385).
pub(crate) fn parse_record_size_limit(args: &Args) -> Option<u16> {
    args.value("-record_size_limit").map(|v| {
        let n: u16 = v
            .parse()
            .unwrap_or_else(|_| die("-record_size_limit expects a number"));
        if !(64..=16385).contains(&n) {
            die("-record_size_limit: RFC 8449 allows 64..=16385");
        }
        n
    })
}
