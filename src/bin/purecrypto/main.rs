//! The `purecrypto` command-line tool: hashing, key generation, CA management,
//! and a TLS test client (`s_client`), built entirely on the `purecrypto`
//! library.

mod ca;
mod codec;
mod crl;
mod dtls_io;
mod ech;
mod ecn_socket;
mod enc;
mod genpkey;
mod hash;
mod kdf;
mod kem;
mod kex;
mod mac;
mod net;
mod pkcs12;
mod pkey;
mod pkeyutl;
mod pki;
mod q_client;
mod q_server;
mod quic_cli;
mod rand;
mod req;
mod s_client;
mod s_dtls_client;
mod s_dtls_server;
mod s_server;
mod sum;
mod template;
mod tlsinfo;
mod toml;
mod util;
mod verify;
mod x509;

use util::{Args, die};

const USAGE: &str = "\
purecrypto — pure-Rust cryptography toolkit

USAGE:
    purecrypto <command> [options]

COMMANDS:
    base64               Stream Base64 or Base64url, encode or decode
    hex                  Stream hexadecimal, encode or decode
    hash <alg> [file]    Stream a digest or XOF over a file or stdin (-list)
    sum <alg> [files]    Create or check a checksum file (-check)
    mac                  Compute or verify a MAC (HMAC, CMAC, GMAC, KMAC, …)
    kdf <subcmd>         HKDF / PBKDF2 / scrypt / Argon2 key derivation
    enc                  AEAD encrypt/decrypt + AES-KW/KWP wrap/unwrap
    kem <subcmd>         ML-KEM keygen / encaps / decaps
    kex                  X25519 / X448 / ECDH key exchange (shared secret)
    pkeyutl <subcmd>     Generic asymmetric encrypt/decrypt/sign/verify
    rand <nbytes>        Emit cryptographically secure random bytes
    genpkey              Generate RSA, EC, EdDSA, X25519, X448 or post-quantum keys
    pkey                 Inspect, convert or export a key (-pubout, -rawout, -pkcs8)
    pkcs12               Build or unpack a PKCS#12 (.p12) key + certificate archive
    req                  Create or inspect a PKCS#10 certificate request
    x509                 Inspect, self-sign, or CA-sign a certificate
    verify               Verify a TLS server or client certificate chain offline
    ca                   Manage a development CA and its certificate templates
    crl                  Inspect or verify a CRL (-text, -CAfile -verify, -is-revoked)
    generate-ech         Generate an ECH key and ECHConfig (ech feature)
    s_client             Open a TLS 1.2 or 1.3 connection and report the result
    s_server             Run a TLS 1.2 or 1.3 echo/-www server
    s_dtls_client        Open a DTLS 1.2 or 1.3 connection over UDP
    s_dtls_server        Run a DTLS 1.2 or 1.3 echo server over UDP
    q_client             Open a QUIC v1 or v2 connection over UDP
    q_server             Run a one-shot QUIC v1 or v2 echo/-www server over UDP
    version              Print the package version
    help [command]       Show this help or the options for one command

Use purecrypto <command> --help to see its options.";

fn main() {
    // `std::env::args` panics on an argument that is not valid UTF-8; refuse
    // it with a clean error instead.
    let argv: Vec<String> = std::env::args_os()
        .enumerate()
        .map(|(i, a)| {
            a.into_string().unwrap_or_else(|a| {
                die(format!(
                    "argument {i} is not valid UTF-8: {}",
                    util::terminal_safe(&a.to_string_lossy())
                ))
            })
        })
        .collect();
    let (cmd, rest) = match argv.get(1).map(String::as_str) {
        Some("help") if argv.len() == 3 => {
            (Some(argv[2].as_str()), Args::new(vec!["--help".into()]))
        }
        Some("help") if argv.len() > 3 => die("usage: purecrypto help [command]"),
        cmd => (cmd, Args::new(argv.get(2..).unwrap_or(&[]).to_vec())),
    };

    match cmd {
        Some(name @ ("base64" | "hex")) => codec::run(rest, name),
        Some("hash") | Some("dgst") => hash::run(rest),
        Some("sum") => sum::run(rest),
        Some("mac") => mac::run(rest),
        Some("kdf") => kdf::run(rest),
        Some("enc") => enc::run(rest),
        Some("kem") => kem::run(rest),
        Some("kex") => kex::run(rest),
        Some("pkeyutl") => pkeyutl::run(rest),
        Some("crl") => crl::run(rest),
        Some("rand") => rand::run(rest),
        Some("genpkey") => genpkey::run(rest),
        Some("pkey") => pkey::run(rest),
        Some("pkcs12") => pkcs12::run(rest),
        Some("req") => req::run(rest),
        Some("x509") => x509::run(rest),
        Some("verify") => verify::run(rest),
        Some("ca") => ca::run(rest),
        Some("generate-ech") => ech::run_generate(rest),
        Some("s_client") => s_client::run(rest),
        Some("s_server") => s_server::run(rest),
        Some("s_dtls_client") => s_dtls_client::run(rest),
        Some("s_dtls_server") => s_dtls_server::run(rest),
        Some("q_client") => q_client::run(rest),
        Some("q_server") => q_server::run(rest),
        Some("version" | "--version" | "-V") => util::write_output(
            None,
            concat!("purecrypto ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
        ),
        Some("help" | "-h" | "--help") | None => {
            util::write_output(None, format!("{USAGE}\n").as_bytes())
        }
        Some(other) => die(format!("unknown command '{other}' (try 'purecrypto help')")),
    }
}
