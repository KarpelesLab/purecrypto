//! Offline TLS chain verification with the same path checks as a handshake.

use crate::util::{
    Args, die, load_roots_file, set_error_exit_status, terminal_safe, visit_certs, write_output,
};
use purecrypto::{tls::RootCertStore, x509::Time};

const USAGE: &str = "\
usage: purecrypto verify (-CAfile ROOTS | -embedded-roots) [-untrusted FILE]
          [-attime UNIX_SECONDS] [-purpose sslserver] (-verify_hostname NAME | -verify_ip IP) CHAIN
       purecrypto verify (-CAfile ROOTS | -embedded-roots) [-untrusted FILE]
          [-attime UNIX_SECONDS] -purpose sslclient CHAIN

Supply the leaf first, then each issuer in order. Use - for stdin.
Checks chain, time and purpose offline. Does not check revocation.";

fn verification_time(args: &Args) -> Time {
    let seconds = match args.value("-attime") {
        Some(s) => s
            .parse::<u64>()
            .unwrap_or_else(|_| die("-attime requires nonnegative Unix seconds")),
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|_| die("system clock is before the Unix epoch"))
            .as_secs(),
    };
    let now = Time::from_unix(seconds);
    if now.to_unix_checked() != Some(seconds) {
        die("verification time is outside the supported range");
    }
    now
}

pub(crate) fn run(args: Args) {
    set_error_exit_status(2);
    const SINGLE: &[&str] = &[
        "-CAfile",
        "-verify_hostname",
        "-verify_ip",
        "-purpose",
        "-attime",
    ];
    let args = args.declare(
        &[SINGLE, &["-untrusted"]].concat(),
        &["-embedded-roots"],
        USAGE,
    );
    for name in SINGLE {
        if args.values(name).len() > 1 {
            die(format!("specify {name} only once"));
        }
    }
    let paths = args.positionals();
    let [path] = paths.as_slice() else { die(USAGE) };
    let host = match (
        args.value("-purpose").unwrap_or("sslserver"),
        args.value("-verify_hostname"),
        args.value("-verify_ip"),
    ) {
        ("sslclient", None, None) => None,
        ("sslclient", _, _) => die("client verification takes no reference name or IP"),
        ("sslserver", Some(name), None) if !name.is_empty() => Some(name),
        ("sslserver", None, Some(ip)) => {
            ip.parse::<std::net::IpAddr>()
                .unwrap_or_else(|_| die("-verify_ip requires an IPv4 or IPv6 address"));
            Some(ip)
        }
        ("sslserver", _, _) => {
            die("server verification requires one -verify_hostname NAME or -verify_ip IP")
        }
        _ => die("-purpose requires sslserver or sslclient"),
    };
    let now = verification_time(&args);
    let roots = match (args.value("-CAfile"), args.flag("-embedded-roots")) {
        (Some(ca), false) => load_roots_file(ca),
        (None, true) => RootCertStore::with_embedded_roots(),
        _ => die("choose exactly one of -CAfile ROOTS and -embedded-roots"),
    };

    let mut chain = Vec::new();
    for file in core::iter::once(*path).chain(args.values("-untrusted")) {
        visit_certs(file, |_, cert| chain.push(cert));
    }
    let result = match host {
        Some(name) => roots.verify_server_chain(&chain, name, &now),
        None => roots.verify_client_chain(&chain, &now),
    };
    let label = terminal_safe(path);
    if let Err(e) = result {
        set_error_exit_status(1);
        die(format!("{label}: verification failed: {e}"));
    }
    write_output(None, format!("{label}: OK\n").as_bytes());
}
