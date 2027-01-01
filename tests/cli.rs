//! Integration tests that drive the built `purecrypto` binary.
#![cfg(feature = "cli")]

use std::io::{Read, Write};
use std::process::{Command, Stdio};

/// /dev/full accepts open but rejects the actual write. An empty message
/// has a short SHA-256 digest with no newline, so stdout buffers it.
#[cfg(target_os = "linux")]
#[test]
fn stdout_failure_is_reported() {
    let check = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_purecrypto"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/full")
                    .unwrap(),
            )
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("cannot write stdout"), "{args:?}: {stderr}");
    };
    check(&["hash", "sha256", "-binary"]);
    check(&["hash", "sha256"]);
    check(&["sum", "sha256"]);
    let dir = std::env::temp_dir().join(format!("pc_full_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    for (server, client) in [("s_server", "s_client"), ("q_server", "q_client")] {
        let mut peer = spawn_server_wait_listening(&[
            server, "-accept", "0", "-cert", &cert, "-key", &key, "-alpn", "h3", "-www",
        ]);
        check(&[
            client,
            "-connect",
            &format!("127.0.0.1:{}", peer.port),
            "-insecure",
            "-alpn",
            "h3",
        ]);
        // A client exiting on I/O failure cannot finish the QUIC close exchange.
        let _ = peer.child.kill();
        peer.finish();
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Runs the CLI with `args`, feeding `stdin`, returning `(stdout, success)`.
fn run(args: &[&str], stdin: &[u8]) -> (String, bool) {
    let (out, _err, ok) = run_capture(args, stdin);
    (out, ok)
}

/// Like [`run`] but also returns stderr.
///
/// A Rust panic exits with status 101, which is a failure like any other
/// to `status.success()`. Every "must be refused" assertion in this file
/// is written as `assert!(!ok)`, so without this guard a subcommand that
/// crashed instead of diagnosing its input would pass those tests. The
/// binary must never panic on any input, so 101 fails the test outright,
/// with stderr (the panic message) attached.
fn run_capture(args: &[&str], stdin: &[u8]) -> (String, String, bool) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_purecrypto"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn purecrypto");
    let write = child.stdin.take().unwrap().write_all(stdin);
    let out = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_ne!(
        out.status.code(),
        Some(101),
        "purecrypto {args:?} panicked (exit 101); stderr: {stderr}"
    );
    // Argument validation can reject the command and close stdin before
    // the parent gets scheduled to write. Still check the diagnostic below.
    if let Err(err) = write {
        assert!(
            err.kind() == std::io::ErrorKind::BrokenPipe && out.status.code() == Some(1),
            "writing stdin for {args:?}: {err} ({}), stderr: {stderr}",
            out.status
        );
    }
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr,
        out.status.success(),
    )
}

/// A spawned `purecrypto` server subcommand, already listening.
///
/// `port` is the port the server actually bound, parsed from its
/// `listening on <addr>` banner: the tests pass `-accept 0` and let the
/// kernel pick, so two test runs (or any other process) can never collide on
/// a port that was probed and released before the server bound it.
struct ServerProc {
    child: std::process::Child,
    port: u16,
    /// The thread draining the server's stderr after the banner. It returns
    /// everything it read once the pipe reaches EOF, which happens exactly
    /// when the server process (the only holder of the write end) exits.
    stderr: std::thread::JoinHandle<String>,
}

impl ServerProc {
    /// Longest a single-shot server is allowed to keep running after the
    /// client side of a test has finished. The servers exit on their own
    /// (one exchange, then a bounded idle/accept deadline), so this only
    /// fires when something is genuinely stuck.
    const EXIT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

    /// Waits for the server to exit on its own, killing it and failing the
    /// test with its captured stderr if it has not within
    /// [`EXIT_DEADLINE`](Self::EXIT_DEADLINE) — so a client failure can never
    /// leave the test blocked forever in `wait()`.
    fn finish(self) {
        let _ = self.finish_with_stderr();
    }

    /// Like [`finish`](Self::finish), returning everything the server wrote
    /// to stderr after its banner.
    ///
    /// The text comes from joining the drain thread, never from a snapshot
    /// taken some fixed time after the exit was observed: the thread only
    /// has the full text once `read_to_string` returns at EOF, and on a
    /// loaded runner it can be descheduled for longer than any grace sleep
    /// between the process exit and that return. An earlier version slept
    /// 50 ms and read a shared buffer, and once handed back an empty string
    /// on CI although the server had written every line before exiting.
    fn finish_with_stderr(self) -> String {
        let ServerProc {
            mut child, stderr, ..
        } = self;
        let start = std::time::Instant::now();
        let timed_out = loop {
            match child.try_wait().expect("poll server") {
                Some(_) => break false,
                None if start.elapsed() > Self::EXIT_DEADLINE => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break true;
                }
                None => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        };
        // The process is gone either way, so the pipe's write end is closed
        // and the drain thread is at (or about to reach) EOF: joining it
        // cannot block indefinitely and yields the complete text.
        let stderr = stderr.join().expect("server stderr drain thread panicked");
        assert!(
            !timed_out,
            "server still running {:?} after the client finished; killed it. \
             Server stderr:\n{stderr}",
            Self::EXIT_DEADLINE,
        );
        stderr
    }
}

/// Spawns a `purecrypto` server subcommand and blocks until it reports
/// `listening on …` on stderr, so the client is never started before the
/// socket is bound. A fixed sleep is not enough: on a loaded machine a debug
/// build can take longer than the sleep to load and cross-check the identity,
/// and a UDP ClientHello sent to a still-unbound port comes back as
/// `Connection refused`, which the client rightly treats as fatal.
///
/// Pass `-accept 0` (or `127.0.0.1:0`) and read the kernel-chosen port back
/// from the returned [`ServerProc::port`]. The server must NOT be given
/// `-quiet` (that suppresses the banner). Its stderr is drained on a helper
/// thread for the process's lifetime so a later `eprintln!` in the server can
/// never block or hit a closed pipe; the drained text is returned by
/// [`ServerProc::finish_with_stderr`] and shown in [`ServerProc::finish`]'s
/// failure report.
fn spawn_server_wait_listening(args: &[&str]) -> ServerProc {
    use std::io::BufRead;
    let mut child = Command::new(env!("CARGO_BIN_EXE_purecrypto"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn purecrypto server");
    let mut stderr = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    let mut before_banner = String::new();
    let port = loop {
        line.clear();
        let n = stderr.read_line(&mut line).expect("read server stderr");
        assert!(
            n > 0,
            "server exited before reporting `listening on`; stderr:\n{before_banner}"
        );
        if let Some(rest) = line.trim_start().strip_prefix("listening on ") {
            // `listening on 127.0.0.1:PORT` / `[::1]:PORT`, optionally
            // followed by ` (DTLS / UDP)` or ` (QUIC / UDP)`.
            let addr = rest.split_whitespace().next().unwrap_or("");
            let port = addr
                .rsplit(':')
                .next()
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or_else(|| panic!("cannot parse a port from the banner {line:?}"));
            assert!(port != 0, "server reported port 0 in its banner: {line:?}");
            break port;
        }
        before_banner.push_str(&line);
    };
    let stderr = std::thread::spawn(move || {
        let mut rest = String::new();
        let _ = stderr.read_to_string(&mut rest);
        rest
    });
    ServerProc {
        child,
        port,
        stderr,
    }
}

#[test]
fn verify_checks_ordered_chains_names_dates_and_purposes() {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
    use purecrypto::rng::OsRng;
    use purecrypto::x509::extension::{GeneralName, extended_key_usage, subject_alt_name};
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity, oid};
    let dir = std::env::temp_dir().join(format!("pc_verify_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |s: &str| dir.join(s).to_str().unwrap().to_string();
    let make_key = || BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut OsRng);
    let (root, issuer, leaf) = (make_key(), make_key(), make_key());
    let root = CertSigner::Ecdsa(&root);
    let issuer = CertSigner::Ecdsa(&issuer);
    let leaf = CertSigner::Ecdsa(&leaf).public_key();
    let root_dn = DistinguishedName::common_name("Root");
    let issuer_dn = DistinguishedName::common_name("Issuer");
    let valid = Validity::new(
        Time::from_unix(1_600_000_000),
        Time::from_unix(1_800_000_000),
    );
    let ca = Certificate::self_signed_general(&root, &root_dn, &valid, 1, true, &[]).unwrap();
    let intermediate = Certificate::issue_general(
        &root,
        &root_dn,
        &issuer_dn,
        &issuer.public_key(),
        &valid,
        2,
        true,
        &[],
    )
    .unwrap();
    let issue = |serial, eku| {
        Certificate::issue_with_extensions(
            &issuer,
            &issuer_dn,
            &DistinguishedName::common_name("Leaf"),
            &leaf,
            &valid,
            serial,
            &[
                extended_key_usage(&[eku]),
                subject_alt_name(&[
                    GeneralName::Dns("leaf.example".into()),
                    GeneralName::IpV4([192, 0, 2, 1]),
                ]),
            ],
        )
        .unwrap()
    };
    let server = issue(3, oid::ID_KP_SERVER_AUTH);
    let client = issue(4, oid::ID_KP_CLIENT_AUTH);
    let (ca_path, int_path, server_path, client_path) =
        (p("ca.pem"), p("int.pem"), p("server.der"), p("client.pem"));
    std::fs::write(&ca_path, ca.to_pem()).unwrap();
    std::fs::write(&int_path, intermediate.to_pem()).unwrap();
    std::fs::write(&server_path, server.to_der()).unwrap();
    std::fs::write(&client_path, client.to_pem()).unwrap();

    let check = |path: &str, at: &str, flags: &[&str], code| {
        let mut args = vec![
            "verify",
            "-CAfile",
            &ca_path,
            "-attime",
            at,
            "-untrusted",
            &int_path,
            path,
        ];
        args.extend_from_slice(flags);
        let (out, err, status) = run_status(&args);
        assert_eq!(status, Some(code), "{args:?}: {out} {err}");
        assert_eq!(out.ends_with(": OK\n"), code == 0);
        if code == 1 {
            assert!(err.contains("verification failed"), "{err}");
        }
    };
    let when = "1700000000";
    let name = &["-verify_hostname", "leaf.example"];
    let mtls = &["-purpose", "sslclient"];
    check(&server_path, when, name, 0);
    check(&server_path, when, &["-verify_ip", "192.0.2.1"], 0);
    check(
        &server_path,
        when,
        &["-verify_hostname", "wrong.example"],
        1,
    );
    check(&server_path, when, &["-verify_ip", "192.0.2.2"], 1);
    check(&server_path, "0", name, 1);
    check(&server_path, "1800000001", name, 1);
    check(&server_path, when, mtls, 1);
    check(&client_path, when, mtls, 0);
    check(&client_path, when, name, 1);
    check(&server_path, "18446744073709551615", name, 2);
    check(&server_path, when, &[], 2);
    check(&server_path, when, &["-verify_ip", "leaf.example"], 2);
    check(
        &server_path,
        when,
        &["-verify_hostname", "leaf.example", "-purpose", "sslclient"],
        2,
    );

    let from_stdin = |roots: &str, pem: &str| {
        run_capture(
            &[
                "verify",
                "-CAfile",
                roots,
                "-attime",
                when,
                "-verify_hostname",
                "leaf.example",
                "-",
            ],
            pem.as_bytes(),
        )
    };
    let full = server.to_pem() + &intermediate.to_pem();
    assert!(from_stdin(&ca_path, &full).2);
    let reversed = intermediate.to_pem() + &server.to_pem();
    assert!(!from_stdin(&ca_path, &reversed).2);
    assert!(!from_stdin(&ca_path, &server.to_pem()).2);
    assert!(!from_stdin(&client_path, &full).2);
    assert!(!from_stdin("-", &full).2);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verify_requires_explicit_inputs_and_trust_source() {
    for args in [
        &["verify", "-verify_hostname", "example.com", "-"][..],
        &[
            "verify",
            "-embedded-roots",
            "-CAfile",
            "-",
            "-verify_ip",
            "::1",
            "-",
        ],
        &["verify", "-CAfile", "ca.pem", "-purpose", "other", "-"],
        &[
            "verify",
            "-embedded-roots",
            "-verify_hostname",
            "host",
            "-verify_ip",
            "::1",
            "-",
        ],
        &[
            "verify",
            "-embedded-roots",
            "-purpose",
            "sslclient",
            "-attime",
            "0",
            "-attime",
            "1",
            "-",
        ],
    ] {
        let (out, err, code) = run_status(args);
        assert_eq!(code, Some(2), "{args:?}: {out} {err}");
        assert!(out.is_empty() && !err.contains("cannot read"), "{err}");
    }
}

#[test]
fn x509_converts_exact_der_and_reports_certificate_fields() {
    use purecrypto::hash::{Digest, Sha256};
    use purecrypto::x509::Certificate;
    let dir = std::env::temp_dir().join(format!("pc_fields_{}", std::process::id()));
    let (_, key) = write_dtls_identity(&dir);
    let der_path = dir.join("leaf.der");
    let der_path = der_path.to_str().unwrap();
    let (out, err, ok) = run_capture(
        &[
            "x509",
            "-new",
            "-subj",
            "/CN=example.test",
            "-key",
            &key,
            "-set_serial",
            "128",
            "-days",
            "10",
            "-san",
            "example.test,127.0.0.1,::1",
            "-outform",
            "der",
            "-out",
            der_path,
        ],
        b"",
    );
    assert!(ok && out.is_empty(), "{err}");
    let der = std::fs::read(der_path).unwrap();
    let leaf = Certificate::from_der(der.clone()).unwrap();
    assert_eq!(leaf.serial_bytes().unwrap(), &[0, 128]);
    assert_eq!(
        run(&["x509", "-in", "-", "-outform", "pem"], &der),
        (leaf.to_pem(), true)
    );
    assert_eq!(
        run(
            &[
                "x509", "-in", der_path, "-inform", "DER", "-pubkey", "-noout"
            ],
            b""
        ),
        (
            purecrypto::der::pem_encode("PUBLIC KEY", leaf.spki_der().unwrap()),
            true
        )
    );
    let spki = dir.join("public.der");
    assert!(
        run(
            &[
                "x509",
                "-in",
                "-",
                "-inform",
                "PEM",
                "-pubkey",
                "-outform",
                "DER",
                "-out",
                spki.to_str().unwrap()
            ],
            leaf.to_pem().as_bytes()
        )
        .1
    );
    assert_eq!(std::fs::read(spki).unwrap(), leaf.spki_der().unwrap());

    let (out, err, ok) = run_capture(
        &[
            "x509",
            "-in",
            der_path,
            "-subject",
            "-issuer",
            "-serial",
            "-dates",
            "-fingerprint",
            "-pin",
            "-noout",
        ],
        b"",
    );
    assert!(ok && err.is_empty(), "{out} {err}");
    let fingerprint = Sha256::digest(&der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let pin = purecrypto::der::base64_encode(&Sha256::digest(leaf.spki_der().unwrap()));
    for field in [
        "subject=",
        "issuer=",
        "serial=80\n",
        "notBefore=",
        "notAfter=",
        &format!("sha256 Fingerprint={fingerprint}"),
        &format!("sha256//{pin}"),
    ] {
        assert!(out.contains(field), "missing {field} in {out}");
    }
    assert!(!out.contains("Certificate:"));
    let summary = dir.join("summary");
    assert_eq!(
        run(
            &[
                "x509",
                "-in",
                der_path,
                "-text",
                "-ext",
                "-out",
                summary.to_str().unwrap()
            ],
            b""
        ),
        (String::new(), true)
    );
    assert!(
        std::fs::read_to_string(summary)
            .unwrap()
            .contains("Subject Alternative Names:")
    );

    let check = |opts: &[&str]| {
        let mut args = vec!["x509", "-in", der_path];
        args.extend(opts);
        run_status(&args)
    };
    let (out, err, status) = check(&[
        "-checkhost",
        "example.test",
        "-checkhost",
        "::1",
        "-checkhost",
        "127.0.0.1",
        "-checkend",
        "3600",
    ]);
    assert!(
        status == Some(0)
            && out.matches(" matches").count() == 3
            && out.contains("will not expire"),
        "{out} {err}"
    );
    let (out, err, status) = check(&[
        "-checkhost",
        "wrong.test",
        "-checkhost",
        "::1",
        "-checkend",
        "9999999",
    ]);
    assert!(
        status == Some(1)
            && out.contains("does not match")
            && out.contains("::1 matches")
            && out.contains("will expire"),
        "{out} {err}"
    );
    for interval in ["-1", "bad", "18446744073709551615"] {
        assert_eq!(check(&["-checkend", interval]).2, Some(2));
    }
    for args in [
        &["-outform", "bad"][..],
        &["-inform", "pem"],
        &["-pubkey", "-text"],
        &["-pin", "-outform", "DER"],
        &["-outform", "pem", "-outform", "der"],
        &["-checkend", "1", "-checkend", "0"],
        &["-checkhost", ""],
    ] {
        assert_ne!(check(args).2, Some(0), "{args:?}");
    }
    assert!(!run(&["x509", "-in", "-", "-fingerprint"], &[0x30, 0]).1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn codecs_stream_files_and_refuse_partial_conversions() {
    use purecrypto::der::Base64;
    use std::fs;
    let dir = std::env::temp_dir().join(format!("pc_codec_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let file = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let (src, encoded, decoded) = (file("data"), file("encoded"), file("decoded"));
    let bytes: Vec<_> = (0..196_609).map(|n| n as u8).collect();
    fs::write(&src, &bytes).unwrap();
    let expected = Base64::Standard.encode(&bytes);
    let wrapped: Vec<_> = expected
        .as_bytes()
        .chunks(64)
        .flat_map(|chunk| chunk.iter().copied().chain(std::iter::once(b'\n')))
        .collect();
    for (cmd, extra, expected) in [
        ("base64", &[][..], wrapped),
        ("base64", &["-A"][..], expected.into_bytes()),
        (
            "base64",
            &["-url"][..],
            Base64::UrlSafe.encode(&bytes).into_bytes(),
        ),
        (
            "hex",
            &["-upper", "-A"][..],
            bytes
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>()
                .into_bytes(),
        ),
    ] {
        let mut args = vec![cmd, "-in", &src, "-out", &encoded];
        args.extend(extra);
        let (out, err, ok) = run_capture(&args, b"");
        assert!(ok && out.is_empty(), "{args:?}: {err}");
        assert_eq!(fs::read(&encoded).unwrap(), expected);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&encoded).unwrap().permissions().mode() & 0o077,
                0
            );
        }
        let mut args = vec![cmd, "-d", &encoded, "-out", &decoded];
        if extra.contains(&"-url") {
            args.push("-url");
        }
        let (out, err, ok) = run_capture(&args, b"");
        assert!(ok && out.is_empty(), "{args:?}: {err}");
        assert_eq!(fs::read(&decoded).unwrap(), bytes);
        fs::remove_file(&encoded).unwrap();
        fs::remove_file(&decoded).unwrap();
    }
    assert!(!run(&["base64", &src, "-out", &src], b"").1);
    assert_eq!(fs::read(&src).unwrap(), bytes);
    for cmd in ["base64", "hex"] {
        let mut invalid = vec![b'A'; 192 * 1024];
        invalid.push(b'!');
        fs::write(&encoded, &invalid).unwrap();
        let (_, err, ok) = run_capture(&[cmd, "-d", &encoded, "-out", &decoded], b"");
        assert!(!ok && !std::path::Path::new(&decoded).exists(), "{err}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn codecs_handle_streams_and_validate_options() {
    assert_eq!(run(&["base64"], b""), (String::new(), true));
    assert_eq!(run(&["hex"], b""), ("\n".into(), true));
    assert_eq!(run(&["hex"], &[0, 0xab, 0xff]), ("00abff\n".into(), true));
    assert_eq!(run(&["hex", "-d", "-"], b"61 62\n63"), ("abc".into(), true));
    assert_eq!(run(&["base64", "-e"], b"ab"), ("YWI=\n".into(), true));
    assert_eq!(
        run(&["base64", "-d", "-in", "-"], b"Y W\r\nI ="),
        ("ab".into(), true)
    );
    assert_eq!(run(&["base64", "-url"], &[251, 255]), ("-_8".into(), true));
    assert_eq!(run(&["base64", "-url", "-d"], b"YWI"), ("ab".into(), true));
    for args in [
        &["base64", "-e", "-d"][..],
        &["base64", "-in", "-", "-"],
        &["base64", "-url", "-d"],
        &["hex", "-d", "-upper"],
        &["hex", "-d", "-out", "-", "-out", "-"],
    ] {
        assert!(!run(args, b"YWI=").1, "{args:?}");
    }
    for bad in ["YWI", "AB==", "YQ= =A", "Zg==AAAA", "Zg== A", "-_8="] {
        assert!(!run(&["base64", "-d"], bad.as_bytes()).1, "{bad}");
    }
    for bad in ["xy", "f", "0x00", "ab:cd"] {
        assert!(!run(&["hex", "-d"], bad.as_bytes()).1, "{bad}");
    }
}

#[test]
fn hash_sha256_stdin() {
    let (out, ok) = run(&["hash", "sha256"], b"abc");
    assert!(ok);
    assert_eq!(
        out.trim(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sum_streams_checks_and_reports_each_file() {
    let dir = std::env::temp_dir().join(format!("pc_sum_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("large file α");
    let b = dir.join("empty");
    let manifest = dir.join("manifest");
    let (a, b, manifest) = (
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        manifest.to_str().unwrap(),
    );
    std::fs::write(a, vec![42; 131073]).unwrap();
    std::fs::write(b, b"").unwrap();

    for zero in [false, true] {
        let mut make = vec!["sum", "sha256", "-out", manifest, a, b];
        let mut verify = vec!["sum", "SHA-256", "-c", manifest];
        if zero {
            make.extend(["-z", "-b"]);
            verify.push("-zero");
        }
        assert_eq!(run(&make, b""), (String::new(), true));
        let (out, err, ok) = run_capture(&verify, b"");
        assert!(ok && out.matches(": OK").count() == 2, "{out} {err}");
        verify.push("-quiet");
        assert_eq!(run(&verify, b""), (String::new(), true));
    }
    assert!(!run(&["sum", "sha256", a, "-out", a], b"").1);
    assert_eq!(std::fs::metadata(a).unwrap().len(), 131073);
    std::fs::write(a, b"changed").unwrap();
    std::fs::remove_file(b).unwrap();
    let (out, err, ok) = run_capture(&["sum", "sha256", "-cz", manifest], b"");
    assert!(!ok && out.is_empty() && err.contains("unknown option"));
    let (out, err, ok) = run_capture(&["sum", "sha256", "-check", "-z", manifest, "-quiet"], b"");
    assert!(
        !ok && out.matches(": FAILED").count() == 2 && err.contains("2 of 2"),
        "{out} {err}"
    );
    let saved = std::fs::read(manifest).unwrap();
    assert!(!run(&["sum", "sha256", a, b, "-out", manifest], b"").1);
    assert_eq!(std::fs::read(manifest).unwrap(), saved);

    let (sum, ok) = run(&["sum", "sha256", "-binary"], b"abc");
    assert!(ok);
    assert_eq!(
        sum,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad *-\n"
    );
    std::fs::write(
        manifest,
        format!("# comment\r\n\r\n{}\r\n", sum.trim_end().to_uppercase()),
    )
    .unwrap();
    assert_eq!(
        run(&["sum", "sha256", "-check", manifest], b"abc"),
        ("-: OK\n".into(), true)
    );
    // The manifest and a listed file cannot both be read from stdin.
    assert!(!run(&["sum", "sha256", "-check"], sum.as_bytes()).1);
    assert!(!run(&["sum", "sha256", "-", "-"], b"abc").1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sum_tagged_base64_and_partial_manifests() {
    let dir = std::env::temp_dir().join(format!("pc_tagged_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("file) = (α)");
    let b = dir.join("missing");
    let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
    std::fs::write(a, b"abc").unwrap();
    std::fs::write(b, b"def").unwrap();
    let (text, err, ok) = run_capture(&["sum", "sha-256", "-tag", "-base64", a, b], b"");
    assert!(ok, "{err}");
    assert!(text.starts_with(if a.contains('\\') {
        "\\SHA256 ("
    } else {
        "SHA256 ("
    }));
    assert!(text.contains(") = ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=\n"));
    let check = ["sum", "sha256", "-c", "--ignore-missing", "--status"];
    assert_eq!(
        run_capture(&check, text.as_bytes()),
        (String::new(), String::new(), true)
    );
    std::fs::remove_file(b).unwrap();
    assert!(!run(&["sum", "sha256", "-c"], text.as_bytes()).1);
    assert!(run(&check, text.as_bytes()).1);
    let (out, err, ok) = run_capture(&["sum", "sha256", "-c", "-ignore-missing"], text.as_bytes());
    assert!(ok && out.ends_with(": OK\n") && out.lines().count() == 1 && err.is_empty());
    for bad in [
        text.replace("SHA256", "SHA3-256"),
        text.replace("ungW", "ππ"),
        text.replace("Fa0=", "F==="),
        text.replace("Fa0=", "Fa0"),
        text.replace(") = ", ") "),
    ] {
        assert!(!run(&check, bad.as_bytes()).1, "{bad:?}");
    }
    std::fs::write(a, b"wrong").unwrap();
    assert_eq!(
        run_capture(&check, text.as_bytes()),
        (String::new(), String::new(), false)
    );
    std::fs::remove_file(a).unwrap();
    assert!(!run(&check, text.as_bytes()).1, "all files are missing");
    std::fs::create_dir(a).unwrap();
    assert!(
        !run(&check, text.as_bytes()).1,
        "directories must not be skipped"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sum_rejects_malformed_records_and_invalid_modes() {
    let digest = "0".repeat(64);
    for bad in [
        String::new(),
        "# no records\n".into(),
        "1234  file".into(),
        format!("{digest}  "),
        format!("{digest} xfile"),
        format!("{digest}  a\0b"),
        format!("\\{digest}  illegal\\q"),
        format!("{}é  a", "0".repeat(63)),
        format!("{}  a", "z".repeat(64)),
        "x".repeat(1024 * 1024 + 1),
    ] {
        let (out, err, ok) = run_capture(&["sum", "sha256", "-c"], bad.as_bytes());
        assert!(!ok && out.is_empty() && err.contains("checksum"), "{err}");
    }
    for args in [
        &["sum", "shake128"][..],
        &["sum", "sha256", "-quiet"],
        &["sum", "sha256", "-status"],
        &["sum", "sha256", "-ignore-missing"],
        &["sum", "sha256", "-tag", "-binary"],
        &["sum", "sha256", "-c", "-tag"],
        &["sum", "sha256", "-c", "-base64"],
        &["sum", "sha256", "-c", "-quiet", "-status"],
        &["sum", "sha256", "-check", "-binary"],
        &["sum", "sha256", "-check", "-", "-"],
        &["sum", "sha256", "-check", "-out", "-"],
    ] {
        assert!(!run(args, b"").1);
    }
}

#[cfg(unix)]
#[test]
fn sum_handles_escaped_paths_and_unterminated_lines() {
    let path = std::env::temp_dir().join(format!("pc_sum_{}_\n\r\\_end ", std::process::id()));
    let file = path.to_str().unwrap();
    std::fs::write(file, b"abc").unwrap();
    let (sum, ok) = run(&["sum", "blake3", file], b"");
    assert!(ok && sum.starts_with('\\') && sum.contains("\\n\\r\\\\_end "));
    let (out, err, ok) = run_capture(
        &["sum", "blake3", "-check", "-"],
        sum.trim_end_matches('\n').as_bytes(),
    );
    assert!(
        ok && out.lines().count() == 1 && out.ends_with(": OK\n"),
        "{out} {err}"
    );
    let (raw, ok) = run(&["sum", "blake3", "-zero", file], b"");
    assert!(ok && raw.ends_with(&format!("  {file}\0")));
    assert!(run(&["sum", "blake3", "-check", "-zero"], raw.as_bytes()).1);
    std::fs::remove_file(file).unwrap();
}

#[test]
fn hash_multiple_digests_once_and_verify() {
    use purecrypto::hash::HashAlgorithm;
    let input = vec![33; 150_000];
    let (out, err, ok) = run_capture(&["dgst", "SHA-256,blake3,sha3-512", "-"], &input);
    assert!(ok, "{err}");
    let mut lines = out.lines();
    for name in ["sha256", "blake3", "sha3-512"] {
        let digest = HashAlgorithm::from_name(name).unwrap().digest(&input);
        assert_eq!(lines.next().unwrap(), format!("{name}  {digest}"));
        assert_eq!(
            run(
                &["hash", name, "-verify", &digest.to_string().to_uppercase()],
                &input
            ),
            ("OK\n".into(), true)
        );
    }
    assert_eq!(lines.next(), None);
    for args in [
        &["hash", "sha256,sha-256"][..],
        &["hash", "sha256,", "-"],
        &["hash", "sha256,shake128"],
        &["hash", "sha256,blake3", "-binary"],
        &["hash", "sha256,blake3", "-len", "32"],
        &["hash", "sha256,blake3", "-verify", "00"],
        &["hash", "sha256", "-verify", "00", "-binary"],
        &["hash", "sha256", "-verify", "00", "-out", "-"],
        &["hash", "sha256", "-verify", "00", "-verify", "00"],
        &["hash", "sha256", "-verify", "00"],
        &["hash", "sha256", "-verify", "invalid"],
        &["hash", "shake256", "-len", "0", "-verify", ""],
        &["hash", "shake256", "-len", "1073741824", "-verify", "00"],
    ] {
        let (out, err, ok) = run_capture(args, b"");
        assert!(!ok && out.is_empty() && !err.is_empty(), "{args:?}");
    }
    for name in ["shake128", "k12", "blake3", "ascon-xof128"] {
        let (digest, ok) = run(&["hash", name, "-len", "85"], b"abc");
        assert!(ok);
        let args = ["hash", name, "-len", "85", "-verify", digest.trim()];
        assert_eq!(run(&args, b"abc"), ("OK\n".into(), true));
        assert!(!run(&args, b"abd").1);
    }
}

#[test]
fn hash_and_mac_preserve_inputs_and_key_files() {
    let dir = std::env::temp_dir().join(format!("pc_cli_preserve_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let message = dir.join("message");
    let key = dir.join("key");
    let alias = dir.join("key-copy");
    let (msg, key, alias) = (
        message.to_str().unwrap(),
        key.to_str().unwrap(),
        alias.to_str().unwrap(),
    );
    std::fs::write(msg, b"message").unwrap();
    std::fs::write(key, b"secret").unwrap();
    std::fs::hard_link(key, alias).unwrap();
    for args in [
        &["hash", "sha256", msg, "-out", msg][..],
        &["hash", "sha256,blake3", msg, "-out", msg],
        &["hash", "shake128", msg, "-len", "33", "-out", msg],
        &[
            "mac",
            "-alg",
            "hmac-sha256",
            "-keyfile",
            key,
            msg,
            "-out",
            msg,
        ],
        &["mac", "-alg", "hmac-sha256", "-keyfile", key, "-out", key],
        &["mac", "-alg", "hmac-sha256", "-keyfile", key, "-out", alias],
    ] {
        let (out, err, ok) = run_capture(args, b"");
        assert!(
            !ok && out.is_empty() && err.contains("same file"),
            "{args:?}: {err}"
        );
        assert_eq!(std::fs::read(msg).unwrap(), b"message");
        assert_eq!(std::fs::read(key).unwrap(), b"secret");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hash_and_mac_verify_streamed_files_and_stdin() {
    let dir = std::env::temp_dir().join(format!("pc_verify_file_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let message = dir.join("input");
    let output = dir.join("expected");
    let message = message.to_str().unwrap();
    let output = output.to_str().unwrap();
    std::fs::write(message, b"message").unwrap();
    let key = "1234567890abcdef".repeat(4);
    for base in [
        vec!["hash", "sha256"],
        vec!["hash", "shake256", "-len", "150013"],
        vec!["hash", "blake3", "-len", "98305"],
        vec!["mac", "-alg", "hmac-sha256", "-key", &key],
        vec!["mac", "-alg", "kmac128", "-len", "65536", "-key", &key],
    ] {
        for mode in [None, Some("-binary"), Some("-base64"), Some("-base64url")] {
            let mut args = base.clone();
            args.extend(mode);
            let mut generate = args.clone();
            generate.extend([message, "-out", output]);
            let (_, err, ok) = run_capture(&generate, b"");
            assert!(ok, "{generate:?}: {err}");
            let bytes = std::fs::read(output).unwrap();
            std::fs::remove_file(output).unwrap();

            let mut check = args.clone();
            check.extend([message, "-verify-file", "-"]);
            assert_eq!(run(&check, &bytes), ("OK\n".into(), true), "{check:?}");

            args.extend(["-verify-file", output]);
            let mut from_file = bytes.clone();
            if mode != Some("-binary") {
                from_file.splice(1..1, *b" \r\n\t");
            }
            std::fs::write(output, from_file).unwrap();
            assert_eq!(run(&args, b"message"), ("OK\n".into(), true), "{args:?}");
            assert!(!run(&args, b"changed").1, "{args:?}");
            std::fs::remove_file(output).unwrap();
            let mut changed = bytes;
            let i = changed.len() / 2;
            changed[i] = if changed[i] == b'1' { b'2' } else { b'1' };
            assert!(!run(&check, &changed).1);
        }
    }
    let raw = purecrypto::hash::HashAlgorithm::Sha256.digest(b"message");
    let check = ["hash", "sha256", message, "-binary", "-verify-file", "-"];
    assert!(!run(&check, &raw.as_slice()[..31]).1);
    assert!(!run(&check, &[raw.as_slice(), b"x"].concat()).1);
    for args in [
        &["hash", "sha256", "-verify-file", "-"][..],
        &["hash", "sha256", message, "-verify-file", output],
        &[
            "hash",
            "sha256",
            message,
            "-verify-file",
            "-",
            "-verify",
            "00",
        ],
        &[
            "hash",
            "sha256",
            message,
            "-verify-file",
            "-",
            "-verify-file",
            "-",
        ],
        &[
            "hash",
            "sha256",
            message,
            "-verify-file",
            "-",
            "-out",
            output,
        ],
        &["hash", "sha256,blake3", message, "-verify-file", "-"],
        &[
            "hash",
            "shake256",
            message,
            "-len",
            "0",
            "-verify-file",
            "-",
        ],
        &[
            "mac",
            "-alg",
            "sha256",
            "-keyfile",
            "-",
            message,
            "-verify-file",
            "-",
        ],
    ] {
        let (out, err, ok) = run_capture(args, b"");
        assert!(!ok && out.is_empty() && !err.is_empty(), "{args:?}");
    }
    assert!(!std::path::Path::new(output).exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn result_formats_cover_stream_boundaries_and_verification() {
    use purecrypto::der::Base64;
    use purecrypto::hash::{ExtendableOutput, HashAlgorithm, Shake256};
    let msg = b"abc";
    for (flag, mode) in [
        ("-base64", Base64::Standard),
        ("-base64url", Base64::UrlSafe),
    ] {
        let sha = mode.encode(&HashAlgorithm::Sha256.digest(msg));
        let b3 = mode.encode(&HashAlgorithm::Blake3.digest(msg));
        assert_eq!(
            run(&["hash", "sha256", flag], msg),
            (format!("{sha}\n"), true)
        );
        assert_eq!(
            run(&["hash", "sha256,blake3", flag], msg),
            (format!("sha256  {sha}\nblake3  {b3}\n"), true)
        );
        for n in [0, 1, 2, 48 * 1024 - 1, 48 * 1024, 48 * 1024 + 1, 98_306] {
            let mut expected = vec![0; n];
            Shake256::xof(msg, &mut expected);
            let len = n.to_string();
            let (output, ok) = run(&["hash", "shake256", flag, "-len", &len], msg);
            assert!(
                ok && output == format!("{}\n", mode.encode(&expected)),
                "{flag} {n}"
            );
            let (random, ok) = run(&["rand", &len, flag], b"");
            assert!(ok);
            let data = mode
                .decode(random.strip_suffix('\n').unwrap().as_bytes())
                .unwrap();
            assert_eq!(data.len(), n);
        }
        for mut args in [
            vec!["hash", "sha256", flag],
            vec!["hash", "shake256", flag, "-len", "71"],
            vec!["mac", "-alg", "hmac-sha256", "-key", "001122", flag],
        ] {
            let (text, ok) = run(&args, msg);
            assert!(ok);
            args.extend(["-verify", text.trim()]);
            assert_eq!(run(&args, msg), ("OK\n".into(), true));
            assert!(!run(&args, b"abd").1);
            *args.last_mut().unwrap() = "abcd=?";
            assert!(!run(&args, msg).1);
        }
        let hkdf = ["kdf", "hkdf", "-ikmfile", "-", "-len", "32"];
        let (hex, ok) = run(&hkdf, msg);
        assert!(ok);
        let (text, ok) = run(&[&hkdf[..], &[flag]].concat(), msg);
        let data = mode.decode(text.trim().as_bytes()).unwrap();
        assert!(ok && run(&["hex"], &data) == (hex, true));
    }
    for args in [
        &["hash", "sha256", "-base64", "-base64url"][..],
        &["hash", "sha256", "-base64url", "-verify", "YQ=="],
        &[
            "mac",
            "-alg",
            "hmac-sha256",
            "-key",
            "00",
            "-verify",
            "00",
            "-verify",
            "11",
        ],
        &[
            "mac",
            "-alg",
            "hmac-sha256",
            "-key",
            "00",
            "-binary",
            "-base64",
        ],
        &["rand", "1", "-binary", "-base64url"],
        &[
            "kdf", "hkdf", "-ikmfile", "-", "-len", "32", "-binary", "-base64",
        ],
    ] {
        assert!(!run(args, msg).1, "{args:?}");
    }
}

#[test]
fn hash_streams_across_input_and_output_boundaries() {
    use purecrypto::hash::{self, ExtendableOutput};
    let dir = std::env::temp_dir().join(format!("pc_stream_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("message");
    let dest = dir.join("digest");
    let input: Vec<u8> = (0..(2 * 65536 + 13)).map(|i| i as u8).collect();
    std::fs::write(&file, &input).unwrap();
    let file = file.to_str().unwrap();
    let dest = dest.to_str().unwrap();
    let hex = |data: &[u8]| data.iter().map(|b| format!("{b:02x}")).collect::<String>();
    for name in [
        "sha256",
        "blake3",
        "sha3-512",
        "ascon-hash256",
        "k12",
        "m14",
    ] {
        let (out, err, ok) = run_capture(&["hash", name, file], b"");
        assert!(ok, "{name}: {err}");
        assert_eq!(run(&["dgst", name, "-"], &input), (out.clone(), true));
        let expected = match name {
            "m14" => hex(&hash::m14(&input)),
            "k12" => hex(&hash::k12(&input)),
            "ascon-hash256" => {
                use purecrypto::hash::Digest;
                hex(&purecrypto::ascon::AsconHash256::digest(&input))
            }
            _ => hex(hash::HashAlgorithm::from_name(name)
                .unwrap()
                .digest(&input)
                .as_slice()),
        };
        assert_eq!(out.trim(), expected);
    }
    let mut expected = vec![0; 65539];
    hash::Shake256::xof(&input, &mut expected);
    let (_, err, ok) = run_capture(
        &[
            "hash", "shake256", file, "-len", "65539", "-binary", "-out", dest,
        ],
        b"",
    );
    assert!(ok, "{err}");
    assert_eq!(std::fs::read(dest).unwrap(), expected);
    let (out, ok) = run(&["hash", "cshake256", "-len", "65539"], &input);
    assert!(ok && out == format!("{}\n", hex(&expected)));
    assert_eq!(
        run(&["hash", "shake128", "-len=0"], b""),
        ("\n".into(), true)
    );
    for args in [
        &["sha256", "-len", "4"][..],
        &["shake128"],
        &["shake256", "-len", "1073741825"],
        &["shake128", "-len", "32", "-custom", "abcd"],
    ] {
        let mut cmd = vec!["hash"];
        cmd.extend(args);
        assert!(!run(&cmd, b"").1);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mac_streams_and_checks_the_full_configured_tag() {
    // NIST KMAC128 sample 1 and keyed BLAKE2s from Python hashlib.
    let key = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    for (alg, expected) in [
        (
            "kmac128",
            "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e",
        ),
        (
            "blake2s-mac",
            "e5c8b57518ca2ec5b7414065d8b8f3205920bd3948dc1761337a23788c8f2a80",
        ),
    ] {
        let mut cmd = vec!["mac", "-alg", alg, "-key", key];
        let msg = [0, 1, 2, 3];
        assert_eq!(run(&cmd, &msg), (format!("{expected}\n"), true));
        cmd.extend(["-verify", expected]);
        assert_eq!(run(&cmd, &msg), ("OK\n".into(), true));
        assert!(!run(&cmd, b"changed").1);
        *cmd.last_mut().unwrap() = &expected[..32];
        assert!(!run(&cmd, &msg).1);
    }
    let payload = vec![42; 131079];
    for alg in ["hmac-sha256", "cmac", "gmac", "blake2b-mac", "kmac256"] {
        let mut cmd = vec!["mac", "-alg", alg, "-key", key];
        if alg == "gmac" {
            cmd.extend(["-nonce", "000102030405060708090a0b"]);
        }
        let (out, err, ok) = run_capture(&cmd, &payload);
        assert!(ok, "{alg}: {err}");
        cmd.extend(["-verify", out.trim()]);
        assert_eq!(run(&cmd, &payload), ("OK\n".into(), true));
    }
    for alg in ["blake2b-mac", "blake2s-mac", "kmac128", "kmac256"] {
        assert!(!run(&["mac", "-alg", alg, "-key", key, "-len", "1"], b"").1);
    }
    let (hashes, ok) = run(&["hash", "-list"], b"");
    assert!(ok && hashes.contains("m14") && hashes.contains("shake128"));
    let (macs, ok) = run(&["mac", "-list"], b"");
    assert!(ok && macs.contains("hmac-sha256") && !macs.contains("hmac-m14"));
}

#[test]
fn hash_unknown_algorithm_fails() {
    let (out, err, ok) = run_capture(&["hash", "nope"], b"x");
    assert!(!ok);
    assert!(out.is_empty(), "nothing may be emitted: {out:?}");
    assert!(err.contains("unknown hash algorithm: nope"), "got: {err}");
}

/// CLI-8: a non-UTF-8 argument used to panic inside `std::env::args`; it
/// must be refused with a clean error instead.
#[cfg(unix)]
#[test]
fn non_utf8_argument_is_a_clean_error() {
    use std::os::unix::ffi::OsStrExt;
    let out = Command::new(env!("CARGO_BIN_EXE_purecrypto"))
        .arg("hash")
        .arg(std::ffi::OsStr::from_bytes(b"sha\xff256"))
        .stdin(Stdio::null())
        .output()
        .expect("spawn purecrypto");
    assert_ne!(out.status.code(), Some(101), "the CLI panicked: {out:?}");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("not valid UTF-8"), "{err}");
}

/// `docs/cli.md` promises `-flag` and `--flag` are interchangeable. Several
/// subcommands looked up only the single-dash spelling, so an optional
/// `--salt` / `--info` was silently dropped (a *different* key derived with
/// exit 0) and `rand … --out FILE` printed the bytes to stdout instead of
/// writing the file. The equivalence now lives in the shared `Args`.
#[test]
fn double_dash_flags_are_equivalent_to_single_dash() {
    let single = run(
        &[
            "kdf", "hkdf", "-ikm", "0b0b", "-salt", "0001", "-info", "f0f1", "-len", "16",
        ],
        b"",
    );
    let double = run(
        &[
            "kdf", "hkdf", "--ikm", "0b0b", "--salt", "0001", "--info", "f0f1", "--len", "16",
        ],
        b"",
    );
    let none = run(&["kdf", "hkdf", "-ikm", "0b0b", "-len", "16"], b"");
    assert!(single.1 && double.1 && none.1);
    assert_eq!(single.0, double.0, "--salt/--info must not be ignored");
    assert_ne!(single.0, none.0);

    let dir = std::env::temp_dir().join(format!("pc_ddash_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("seed.bin");
    let (stdout, ok) = run(&["rand", "8", "--out", out.to_str().unwrap()], b"");
    assert!(ok);
    assert!(
        stdout.is_empty(),
        "--out must not fall back to stdout: {stdout:?}"
    );
    // `rand -out` writes the hex encoding (16 chars + newline) unless
    // `-binary` is given.
    let written = std::fs::read_to_string(&out).unwrap();
    assert_eq!(written.trim().len(), 16, "got: {written:?}");
    assert!(written.trim().bytes().all(|b| b.is_ascii_hexdigit()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A value-taking flag given as the last token has no value; it must be a
/// usage error, not a silent fall-back to the default (`enc … -out` used to
/// write the ciphertext to stdout, `x509 … -days` minted a 365-day cert).
#[test]
fn trailing_value_flag_without_value_is_an_error() {
    let (out, err, ok) = run_capture(&["rand", "4", "-out"], b"");
    assert!(!ok);
    assert!(out.is_empty(), "nothing may be emitted: {out:?}");
    assert!(err.contains("missing value for -out"), "got: {err}");
    let (_out, err, ok) = run_capture(&["hash", "sha256", "--out"], b"abc");
    assert!(!ok);
    assert!(err.contains("missing value for --out"), "got: {err}");
}

/// `-iter 0` reached `pbkdf2::<D>`, whose `assert!` on a zero iteration
/// count turned it into a panic (exit 101, password left unscrubbed).
#[test]
fn kdf_pbkdf2_zero_iterations_dies_cleanly() {
    let (_o, err, ok) = run_capture(
        &[
            "kdf",
            "pbkdf2",
            "-password",
            "x",
            "-salt",
            "00",
            "-iter",
            "0",
            "-len",
            "16",
        ],
        b"",
    );
    assert!(!ok);
    // The fallible KDF reports the zero count; the CLI names the flag.
    assert!(
        err.contains("-iter 0: PBKDF2 requires at least one iteration"),
        "got: {err}"
    );
    assert!(!err.contains("panicked"), "got: {err}");
}

#[test]
fn rand_emits_hex() {
    let (out, ok) = run(&["rand", "16"], b"");
    assert!(ok);
    assert_eq!(out.trim().len(), 32); // 16 bytes -> 32 hex chars
    assert!(out.trim().bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn enc_kwp_short_ciphertext_dies_cleanly() {
    // RFC 5649 AES-KWP ciphertext is at least 16 bytes; a shorter input must be
    // rejected with a clean error rather than triggering a usize underflow on
    // `ciphertext.len() - 8` (debug panic / release capacity-overflow abort).
    let key = "00112233445566778899aabbccddeeff"; // 16-byte AES-128 KEK (hex).
    for alg in ["AES-128-KWP", "AES-256-KWP"] {
        let kek = if alg == "AES-256-KWP" {
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        } else {
            key
        };
        // 8-byte ciphertext (< 16): must fail without a panic/abort.
        let (_out, err, ok) = run_capture(&["enc", "-alg", alg, "-d", "-key", kek], &[0u8; 8]);
        assert!(!ok, "{alg}: short KWP ciphertext should fail");
        assert!(
            err.contains("AES-KWP ciphertext too short"),
            "{alg}: expected too-short diagnostic, got stderr: {err}"
        );
    }
}

#[test]
fn enc_ccm_bad_nonce_dies_cleanly() {
    // AES-CCM accepts only a 7..=13-byte nonce (RFC 3610); the CLI goes
    // through `Ccm::try_encrypt`, so a wrong-length nonce must be rejected
    // with a clean, range-naming error rather than a panic with a backtrace.
    let bad_nonce = "00112233445566778899aabbccddeeff"; // 16 bytes (hex), out of range.
    for alg in ["AES-128-CCM", "AES-256-CCM", "AES-128-CCM8", "AES-256-CCM8"] {
        let key = if alg.starts_with("AES-256") {
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        } else {
            "00112233445566778899aabbccddeeff"
        };
        let (_out, err, ok) = run_capture(
            &["enc", "-alg", alg, "-key", key, "-nonce", bad_nonce],
            b"hello",
        );
        assert!(!ok, "{alg}: out-of-range CCM nonce should fail");
        assert!(
            err.contains("AES-CCM nonce must be 7..=13 bytes"),
            "{alg}: expected CCM nonce diagnostic, got stderr: {err}"
        );
    }
}

#[test]
fn ca_workflow_genpkey_req_sign() {
    // Unique scratch dir for this test process.
    let dir = std::env::temp_dir().join(format!("pc_cli_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    // CA key + self-signed CA cert.
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("ca_key.pem")
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "x509",
                "-new",
                "--ca",
                "-key",
                &p("ca_key.pem"),
                "-subj",
                "/CN=Test CA",
                "-out",
                &p("ca.pem")
            ],
            b"",
        )
        .1
    );

    // Leaf key + CSR.
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf_key.pem")
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "req",
                "-key",
                &p("leaf_key.pem"),
                "-subj",
                "/CN=leaf.test",
                "-addext",
                "subjectAltName=DNS:leaf.test",
                "-out",
                &p("leaf.csr"),
            ],
            b"",
        )
        .1
    );

    // CSR self-signature verifies.
    let (vout, ok) = run(&["req", "-in", &p("leaf.csr"), "-verify"], b"");
    assert!(ok && vout.contains("verify OK"));

    // CA signs the CSR. The SAN is named explicitly: a CSR's *requested*
    // subjectAltName is no longer certified without `-copy-csr-san` (see
    // `x509_req_ignores_csr_sans_without_opt_in`).
    assert!(
        run(
            &[
                "x509",
                "-req",
                "-in",
                &p("leaf.csr"),
                "-CA",
                &p("ca.pem"),
                "-CAkey",
                &p("ca_key.pem"),
                "-san",
                "leaf.test",
                "-out",
                &p("leaf.pem")
            ],
            b"",
        )
        .1
    );

    // The issued cert carries the requested subject, the CA issuer, and the SAN.
    let (text, ok) = run(&["x509", "-in", &p("leaf.pem"), "-text"], b"");
    assert!(ok, "x509 -text failed: {text}");
    assert!(text.contains("CN=leaf.test"), "{text}");
    assert!(
        text.contains("Issuer:") && text.contains("CN=Test CA"),
        "{text}"
    );
    assert!(
        text.contains("Subject Alternative Names: leaf.test"),
        "{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// I-8: any CLI tool that reads a private-key file should warn on stderr
/// when that file's Unix mode is group- or world-readable. Tested through
/// `req -key X -subj /CN=foo` because `req` calls `pki::load_key` (which
/// goes through the new `warn_if_world_readable_key` guard).
#[cfg(unix)]
#[test]
fn req_warns_on_world_readable_key() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pc_cli_warn_perm_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    // Mint a key (lands at 0o600); chmod it to 0o644 to trigger the warning.
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("loose.key"),
            ],
            b"",
        )
        .1,
        "genpkey failed"
    );
    let mut perms = std::fs::metadata(p("loose.key")).unwrap().permissions();
    perms.set_mode(0o644);
    std::fs::set_permissions(p("loose.key"), perms).unwrap();

    // Build a CSR with the loose key — the operation succeeds but stderr
    // carries the permission warning.
    let (_, err, ok) = run_capture(
        &[
            "req",
            "-key",
            &p("loose.key"),
            "-subj",
            "/CN=test",
            "-out",
            &p("test.csr"),
        ],
        b"",
    );
    assert!(ok, "req should still succeed despite the warning");
    assert!(
        err.contains("group/other-readable"),
        "missing permission warning in stderr: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// I-7: `purecrypto pkey -in priv -out out` re-emits a private key. The
/// output file must land at mode 0o600 (matching `genpkey` / `kex` / `kem` /
/// `ca init`) so a default umask doesn't leave a world-readable private key.
#[cfg(unix)]
#[test]
fn pkey_writes_private_key_with_0600_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pc_cli_pkey_mode_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    // Mint a key first.
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("priv.key"),
            ],
            b"",
        )
        .1,
        "genpkey failed"
    );

    // Re-emit through `pkey` (no -pubout / -text — the private-key branch).
    assert!(
        run(
            &["pkey", "-in", &p("priv.key"), "-out", &p("priv2.key")],
            b"",
        )
        .1,
        "pkey re-emit failed"
    );
    let mode = std::fs::metadata(p("priv2.key"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "expected 0o600, got {mode:o}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// I-5: a `/CN=...` subject containing a control character (here `\n`) must
/// be rejected at parse time so the issued.jsonl/revoked.jsonl ledgers
/// cannot be corrupted by attacker-supplied DN fields. Exercised via
/// `req -subj`, which routes through `parse_subject`.
#[test]
fn req_rejects_subject_with_newline() {
    let dir = std::env::temp_dir().join(format!("pc_cli_subj_nl_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    // Mint any private key so the early -key check passes.
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("k.pem"),
            ],
            b"",
        )
        .1,
        "genpkey failed"
    );

    let (_o, err, ok) = run_capture(
        &[
            "req",
            "-key",
            &p("k.pem"),
            "-subj",
            "/CN=evil\nbob",
            "-out",
            &p("evil.csr"),
        ],
        b"",
    );
    assert!(!ok, "req should fail on subject with control char");
    assert!(
        err.contains("subject attribute CN contains a control character"),
        "got: {err}"
    );
    assert!(!dir.join("evil.csr").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Pulls the serial out of a `ca issue` / `ca sign-csr` stderr note
/// ("issued serial 12345678901234567890 (0x…), index 1"). Serials are random
/// 64-bit CSPRNG draws now (CA/Browser Forum BR 7.1), so a test cannot assume
/// the old sequential 1, 2, 3, …
fn issued_serial(stderr: &str) -> u64 {
    let tail = stderr
        .split("issued serial ")
        .nth(1)
        .unwrap_or_else(|| panic!("no `issued serial` note in stderr: {stderr}"));
    let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
    digits
        .parse()
        .unwrap_or_else(|e| panic!("unparsable serial {digits:?}: {e}"))
}

/// The serial as the minimal big-endian magnitude a CRL entry carries.
fn serial_be(serial: u64) -> Vec<u8> {
    let b = serial.to_be_bytes();
    let first = b.iter().position(|x| *x != 0).unwrap_or(b.len() - 1);
    b[first..].to_vec()
}

/// End-to-end exercise of `purecrypto ca`: init → genpkey leaf → ca issue →
/// x509 inspect → ca revoke → ca crl → verify the CRL revokes the leaf.
#[test]
fn ca_subcommand_full_flow() {
    use purecrypto::x509::{Certificate, CertificateRevocationList};

    let dir = std::env::temp_dir().join(format!("pc_cli_ca_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    // CA init.
    assert!(
        run(
            &[
                "ca",
                "init",
                "-dir",
                dir.to_str().unwrap(),
                "-cn",
                "Test CLI CA"
            ],
            b""
        )
        .1,
        "ca init failed"
    );

    // Leaf key + extracted public key.
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key"),
            ],
            b""
        )
        .1,
        "genpkey failed"
    );
    let (pubkey_pem, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok, "pkey -pubout failed");
    std::fs::write(dir.join("leaf.pub"), pubkey_pem).unwrap();

    // CA issues a leaf.
    let (_out, issue_err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            dir.to_str().unwrap(),
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "host.example",
            "-sans",
            "host.example",
            "-out",
            &p("leaf.crt"),
        ],
        b"",
    );
    assert!(ok, "ca issue failed: {issue_err}");
    let leaf_serial = issued_serial(&issue_err);

    // x509 inspect: the issued cert has the right subject + issuer.
    let (text, ok) = run(&["x509", "-in", &p("leaf.crt"), "-text"], b"");
    assert!(ok, "x509 inspect failed: {text}");
    assert!(text.contains("CN=host.example"), "subject missing: {text}");
    assert!(text.contains("CN=Test CLI CA"), "issuer missing: {text}");

    // The leaf is signed by the CA: verify via the library.
    let root_pem = std::fs::read_to_string(dir.join("root.crt")).unwrap();
    let leaf_pem = std::fs::read_to_string(dir.join("leaf.crt")).unwrap();
    let root = Certificate::from_pem(&root_pem).unwrap();
    let leaf = Certificate::from_pem(&leaf_pem).unwrap();
    let root_key = root.subject_public_key().unwrap();
    leaf.verify_signature_with(&root_key)
        .expect("leaf should verify under the CA key");

    // Revoke the leaf by the serial `ca issue` reported.
    let serial_arg = leaf_serial.to_string();
    assert!(
        run(
            &[
                "ca",
                "revoke",
                "-dir",
                dir.to_str().unwrap(),
                "-serial",
                &serial_arg,
                "-reason",
                "key-compromise",
            ],
            b""
        )
        .1,
        "ca revoke failed"
    );

    // A serial this CA never issued is refused (it would sit on the CRL
    // forever), and revoking the same serial twice is a no-op rather than a
    // duplicate CRL entry.
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "revoke",
            "-dir",
            dir.to_str().unwrap(),
            "-serial",
            "999999",
        ],
        b"",
    );
    assert!(!ok, "revoking a never-issued serial should fail");
    assert!(err.contains("never issued"), "got: {err}");
    let (dup_out, _e, ok) = run_capture(
        &[
            "ca",
            "revoke",
            "-dir",
            dir.to_str().unwrap(),
            "-serial",
            &serial_arg,
        ],
        b"",
    );
    assert!(ok);
    assert!(
        dup_out.contains("already revoked"),
        "duplicate revoke output: {dup_out}"
    );

    // Refresh the CRL.
    assert!(
        run(
            &[
                "ca",
                "crl",
                "-dir",
                dir.to_str().unwrap(),
                "-out",
                &p("crl.pem"),
            ],
            b""
        )
        .1,
        "ca crl failed"
    );

    // Load the CRL and verify it revokes the leaf serial, and that its
    // signature is valid under the CA key.
    let crl_pem = std::fs::read_to_string(dir.join("crl.pem")).unwrap();
    let crl = CertificateRevocationList::from_pem(&crl_pem).unwrap();
    assert!(
        crl.is_revoked(&serial_be(leaf_serial)).unwrap(),
        "CRL should list serial {leaf_serial} as revoked"
    );
    assert_eq!(
        crl.entries().unwrap().len(),
        1,
        "the double revocation must not produce two CRL entries"
    );
    crl.verify_signature_with(&root_key)
        .expect("CRL signature should verify under the CA key");
    crl.check_signature_algid_consistent()
        .expect("CRL inner/outer algid should agree");

    // RFC 5280 §5.2.3: the CRL carries the persisted `crlnumber` counter
    // (`ca init` seeds it at 1) and it increases on every `ca crl`.
    assert_eq!(
        crl.crl_number().unwrap(),
        Some(vec![1u8]),
        "first CRL must carry cRLNumber 1"
    );
    let second_out = p("crl2.pem");
    assert!(
        run(
            &[
                "ca",
                "crl",
                "-dir",
                dir.to_str().unwrap(),
                "-out",
                &second_out,
            ],
            b""
        )
        .1,
        "second ca crl failed"
    );
    let crl2 = CertificateRevocationList::from_pem(&std::fs::read_to_string(&second_out).unwrap())
        .unwrap();
    assert_eq!(
        crl2.crl_number().unwrap(),
        Some(vec![2u8]),
        "cRLNumber must increase across invocations"
    );
    assert!(crl2.is_revoked(&serial_be(leaf_serial)).unwrap());
    let (text, ok) = run(&["crl", "-in", &second_out, "-text"], b"");
    assert!(ok, "crl -text failed");
    assert!(
        text.contains("CRL Number:  0x02"),
        "crl -text output: {text}"
    );

    // `ca show` produces a usable summary.
    let (show, ok) = run(&["ca", "show", "-dir", dir.to_str().unwrap()], b"");
    assert!(ok, "ca show failed");
    assert!(show.contains("CN=Test CLI CA"), "show output: {show}");
    assert!(show.contains("Revoked:    1"), "show output: {show}");
    assert!(show.contains("CRL:        present"), "show output: {show}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Sets up a scratch CA plus a leaf key and its CSR. Returns the directory
/// and a path helper. The CSR requests `DNS:www.google.com` — a name the
/// requester plainly does not control — so the SAN-policy tests can check
/// that it is not certified.
fn ca_with_impersonating_csr(tag: &str) -> (std::path::PathBuf, impl Fn(&str) -> String) {
    let dir = std::env::temp_dir().join(format!("pc_cli_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let dir2 = dir.clone();
    let p = move |name: &str| dir2.join(name).to_str().unwrap().to_string();

    assert!(
        run(
            &["ca", "init", "-dir", dir.to_str().unwrap(), "-cn", "SAN CA"],
            b""
        )
        .1,
        "ca init failed"
    );
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key"),
            ],
            b"",
        )
        .1,
        "genpkey failed"
    );
    assert!(
        run(
            &[
                "req",
                "-key",
                &p("leaf.key"),
                "-subj",
                "/CN=attacker.example",
                "-addext",
                "subjectAltName=DNS:www.google.com",
                "-out",
                &p("evil.csr"),
            ],
            b"",
        )
        .1,
        "req failed"
    );
    // Sanity: the request really does ask for the name.
    let (csr_text, ok) = run(&["req", "-in", &p("evil.csr")], b"");
    assert!(ok && csr_text.contains("www.google.com"), "{csr_text}");
    (dir, p)
}

#[test]
fn req_round_trips_der_exports_spki_and_verifies_before_writing() {
    use purecrypto::x509::{Certificate, CertificationRequest};
    use std::fs;
    let (dir, p) = ca_with_impersonating_csr("csr_der");
    let csr_path = p("request.der");
    let (out, err, ok) = run_capture(
        &[
            "req",
            "-key",
            &p("leaf.key"),
            "-subj",
            "/CN=leaf.example",
            "-san",
            "leaf.example,::1",
            "-outform",
            "DER",
            "-out",
            &csr_path,
        ],
        b"",
    );
    assert!(ok && out.is_empty(), "{err}");
    let mut der = fs::read(&csr_path).unwrap();
    let csr = CertificationRequest::from_der(der.clone()).unwrap();
    csr.verify_self_signed().unwrap();
    assert_eq!(
        run(&["req", "-in", "-", "-outform", "PEM", "-verify"], &der),
        (csr.to_pem(), true)
    );
    let pubkey = purecrypto::der::pem_encode("PUBLIC KEY", csr.spki_der().unwrap());
    assert_eq!(run(&["req", "-in", "-", "-pubkey"], &der), (pubkey, true));
    let output = p("request.out");
    for (flags, expected) in [
        (&["-pubkey"][..], csr.spki_der().unwrap()),
        (&[][..], csr.to_der()),
    ] {
        let mut args = vec![
            "req", "-in", "-", "-inform", "pem", "-outform", "der", "-verify", "-out", &output,
        ];
        args.extend_from_slice(flags);
        let (out, err, ok) = run_capture(&args, csr.to_pem().as_bytes());
        assert!(ok && out.is_empty(), "{err}");
        assert_eq!(fs::read(&output).unwrap(), expected);
    }
    assert_eq!(
        run(
            &["req", "-in", "-", "-text", "-verify", "-out", &output],
            &der
        ),
        (String::new(), true)
    );
    let report = fs::read_to_string(&output).unwrap();
    assert!(
        report.contains("leaf.example") && report.contains("::1") && report.contains("verify OK")
    );
    *der.last_mut().unwrap() ^= 1;
    let (out, err, ok) = run_capture(
        &["req", "-in", "-", "-verify", "-pubkey", "-out", &output],
        &der,
    );
    assert!(!ok && out.is_empty() && err.contains("INVALID"), "{err}");
    assert_eq!(fs::read_to_string(&output).unwrap(), report);
    for flags in [
        &["-inform", "PEM"][..],
        &["-inform", "RAW"],
        &["-outform", "DER", "-text"],
        &["-in", "other"],
        &["-key", "key.pem"],
    ] {
        let mut args = vec!["req", "-in", "-"];
        args.extend_from_slice(flags);
        assert!(!run(&args, csr.to_der()).1, "{args:?}");
    }
    let ca = Certificate::from_pem(&fs::read_to_string(p("root.crt")).unwrap()).unwrap();
    fs::write(p("root.der"), ca.to_der()).unwrap();
    for cmd in [
        vec!["ca", "sign-csr", "-dir", dir.to_str().unwrap()],
        vec![
            "x509",
            "-req",
            "-inform",
            "DER",
            "-CA",
            &p("root.der"),
            "-CAkey",
            &p("root.key"),
        ],
    ] {
        let mut args = cmd;
        args.extend(["-in", "-", "-copy-csr-san"]);
        let (pem, err, ok) = run_capture(&args, csr.to_der());
        assert!(ok, "{args:?}: {err}");
        let leaf = Certificate::from_pem(&pem).unwrap();
        assert_eq!(leaf.spki_der().unwrap(), csr.spki_der().unwrap());
        leaf.verify_signature_with(&ca.subject_public_key().unwrap())
            .unwrap();
        assert!(purecrypto::tls::verify_hostname(&leaf, "::1").is_ok());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mixed_subject_alt_names_survive_explicit_copy() {
    use purecrypto::x509::{Certificate, CertificationRequest, extension::GeneralName};
    let (dir, p) = ca_with_impersonating_csr("typed_sans");
    let (csr, key, ca, ca_key) = (p("mixed.csr"), p("leaf.key"), p("root.crt"), p("root.key"));
    let (_, err, ok) = run_capture(
        &[
            "req",
            "-key",
            &key,
            "-subj",
            "/CN=leaf.example",
            "-addext",
            "subjectAltName=DNS:leaf.example,IP:192.0.2.1,IP:::1,email:me@example.com,URI:https://leaf.example/",
            "-out",
            &csr,
        ],
        b"",
    );
    assert!(ok, "{err}");
    let want = [
        GeneralName::Dns("leaf.example".into()),
        GeneralName::IpV4([192, 0, 2, 1]),
        GeneralName::IpV6(std::net::Ipv6Addr::LOCALHOST.octets()),
        GeneralName::Email("me@example.com".into()),
        GeneralName::Uri("https://leaf.example/".into()),
    ];
    let request = CertificationRequest::from_pem(&std::fs::read_to_string(&csr).unwrap()).unwrap();
    assert_eq!(request.subject_alt_general_names().unwrap(), want);
    let (text, ok) = run(&["req", "-in", &csr], b"");
    assert!(ok && text.contains("IP:192.0.2.1, IP:::1"), "{text}");
    for (i, mut args) in [
        vec!["ca", "sign-csr", "-dir", dir.to_str().unwrap()],
        vec![
            "ca",
            "sign-csr",
            "-dir",
            dir.to_str().unwrap(),
            "-template",
            "tls-server",
        ],
        vec!["x509", "-req", "-CA", &ca, "-CAkey", &ca_key],
    ]
    .into_iter()
    .enumerate()
    {
        let path = p(&format!("issued-{i}.crt"));
        args.extend(["-copy-csr-san", "-in", &csr, "-out", &path]);
        let (_, err, ok) = run_capture(&args, b"");
        assert!(
            ok && err.contains("5 subjectAltName") && err.contains("IP:::1"),
            "{err}"
        );
        let cert = Certificate::from_pem(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(cert.subject_alt_general_names().unwrap(), want);
        let (text, ok) = run(&["x509", "-in", &path, "-text"], b"");
        assert!(
            ok && text.contains("email:me@example.com") && text.contains("IP:::1"),
            "{text}"
        );
    }
    let ledger = std::fs::read_to_string(p("issued.jsonl")).unwrap();
    assert!(
        ledger.contains("192.0.2.1") && ledger.contains("::1"),
        "{ledger}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// C-2: a CSR-requested `subjectAltName` must NOT be certified. Signing a
/// request for `DNS:www.google.com` used to hand back a chain-valid
/// certificate for that name on all three paths (bare `ca sign-csr`, the
/// templated one, and `x509 -req`).
#[test]
fn ca_sign_csr_ignores_csr_sans_without_opt_in() {
    let (dir, p) = ca_with_impersonating_csr("sanpolicy");

    let csr = p("evil.csr");
    for (tag, extra) in [("bare", vec![]), ("tmpl", vec!["-template", "tls-server"])] {
        let out = p(&format!("{tag}.crt"));
        let mut args = vec![
            "ca",
            "sign-csr",
            "-dir",
            dir.to_str().unwrap(),
            "-in",
            &csr,
            // The CSR's own `CN=attacker.example` is host-shaped and the
            // issuance names no SAN, so the commonName screen
            // (`ca_sign_csr_refuses_host_shaped_csr_cn`) would refuse it.
            // This test is about the SAN policy, so opt past that one.
            "-allow-cn-hostname",
            "-out",
            &out,
        ];
        args.extend(extra);
        let (_o, err, ok) = run_capture(&args, b"");
        assert!(ok, "{tag}: ca sign-csr failed: {err}");
        assert!(
            err.contains("ignoring"),
            "{tag}: expected a note about the dropped SAN, got: {err}"
        );
        let (text, ok) = run(&["x509", "-in", &out, "-text", "-ext"], b"");
        assert!(ok, "{tag}: {text}");
        assert!(
            !text.contains("www.google.com"),
            "{tag}: the CA certified a SAN the CSR merely asked for:\n{text}"
        );
    }

    // ...and the explicit opt-in still works, with a loud warning.
    let out = p("optin.crt");
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "sign-csr",
            "-dir",
            dir.to_str().unwrap(),
            "-in",
            &p("evil.csr"),
            "-copy-csr-san",
            "-out",
            &out,
        ],
        b"",
    );
    assert!(ok, "opt-in sign failed: {err}");
    assert!(err.contains("WARNING"), "expected a warning, got: {err}");
    let (text, ok) = run(&["x509", "-in", &out, "-text"], b"");
    assert!(ok && text.contains("www.google.com"), "{text}");

    // An operator-supplied `-san` is certified without any opt-in: those
    // names are the CA's own assertion, not the requester's claim.
    let out = p("explicit.crt");
    assert!(
        run(
            &[
                "ca",
                "sign-csr",
                "-dir",
                dir.to_str().unwrap(),
                "-in",
                &p("evil.csr"),
                "-san",
                "vetted.example",
                "-out",
                &out,
            ],
            b"",
        )
        .1
    );
    let (text, ok) = run(&["x509", "-in", &out, "-text"], b"");
    assert!(ok, "{text}");
    assert!(text.contains("vetted.example"), "{text}");
    assert!(!text.contains("www.google.com"), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// The CSR's *subject commonName* is the requester's claim just as much as
/// its subjectAltName is. Dropping the requested SANs is not enough on its
/// own: with no SAN extension at all, RFC 6125 §6.4.4 hostname verification
/// falls back to the commonName, so `CN=*.bank.example` in a CSR used to come
/// back as a chain-valid certificate for `*.bank.example`. Both signing paths
/// must refuse that, and must keep issuing once a name is actually vetted.
#[test]
fn ca_sign_csr_refuses_host_shaped_csr_cn() {
    let dir = std::env::temp_dir().join(format!("pc_cli_cnpolicy_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap().to_string();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    assert!(run(&["ca", "init", "-dir", &d, "-cn", "CN Policy CA"], b"").1);
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key")
            ],
            b""
        )
        .1
    );
    // No -addext: the request carries a host-shaped CN and nothing else.
    assert!(
        run(
            &[
                "req",
                "-key",
                &p("leaf.key"),
                "-subj",
                "/CN=*.bank.example",
                "-out",
                &p("wild.csr"),
            ],
            b"",
        )
        .1
    );

    // 1. `ca sign-csr` refuses, and does not consume an audit index.
    let serial_before = std::fs::read_to_string(dir.join("serial")).unwrap();
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "sign-csr",
            "-dir",
            &d,
            "-in",
            &p("wild.csr"),
            "-out",
            &p("wild.crt"),
        ],
        b"",
    );
    assert!(!ok, "ca sign-csr certified a requester-chosen commonName");
    assert!(
        err.contains("commonName") && err.contains("*.bank.example"),
        "expected a commonName diagnostic, got: {err}"
    );
    assert!(!dir.join("wild.crt").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("serial")).unwrap(),
        serial_before,
        "a refused request must not consume an audit index"
    );

    // 2. `x509 -req` applies the same policy.
    let (_o, err, ok) = run_capture(
        &[
            "x509",
            "-req",
            "-in",
            &p("wild.csr"),
            "-CA",
            &p("root.crt"),
            "-CAkey",
            &p("root.key"),
            "-out",
            &p("wild2.crt"),
        ],
        b"",
    );
    assert!(!ok, "x509 -req certified a requester-chosen commonName");
    assert!(err.contains("commonName"), "{err}");

    // 3. A vetted `-san` makes the CN inert (the SAN is what gets matched),
    //    so issuance proceeds.
    assert!(
        run(
            &[
                "ca",
                "sign-csr",
                "-dir",
                &d,
                "-in",
                &p("wild.csr"),
                "-san",
                "vetted.example",
                "-out",
                &p("ok1.crt"),
            ],
            b"",
        )
        .1,
        "an operator-vetted -san must still issue"
    );

    // 4. `-subj` replaces the requester's subject with the operator's.
    assert!(
        run(
            &[
                "ca",
                "sign-csr",
                "-dir",
                &d,
                "-in",
                &p("wild.csr"),
                "-subj",
                "/CN=vetted.example",
                "-out",
                &p("ok2.crt"),
            ],
            b"",
        )
        .1,
        "-subj must override the request's subject"
    );
    let (text, ok) = run(&["x509", "-in", &p("ok2.crt"), "-text"], b"");
    assert!(ok, "{text}");
    assert!(text.contains("CN=vetted.example"), "{text}");
    assert!(!text.contains("bank.example"), "{text}");

    // 5. ...and the explicit override still issues, with a loud warning.
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "sign-csr",
            "-dir",
            &d,
            "-in",
            &p("wild.csr"),
            "-allow-cn-hostname",
            "-out",
            &p("ok3.crt"),
        ],
        b"",
    );
    assert!(ok, "-allow-cn-hostname must still issue: {err}");
    assert!(err.contains("WARNING"), "expected a warning, got: {err}");

    // 6. An organizational CN is not host-shaped and needs no opt-in — the
    //    screen must not break client/e-mail issuance.
    assert!(
        run(
            &[
                "req",
                "-key",
                &p("leaf.key"),
                "-subj",
                "/CN=Alice Smith/O=Acme",
                "-out",
                &p("person.csr"),
            ],
            b"",
        )
        .1
    );
    assert!(
        run(
            &[
                "ca",
                "sign-csr",
                "-dir",
                &d,
                "-in",
                &p("person.csr"),
                "-out",
                &p("person.crt"),
            ],
            b"",
        )
        .1,
        "a non-host commonName must issue without any opt-in"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `die()` exits through `std::process::exit`, which skips every destructor —
/// including the `SentinelLock` guard around the CA issuance counter. A
/// failure *while holding* the lock (here: a corrupt `serial` file) used to
/// leave `DIR/serial.lock` behind, so every later `ca` run burned the full
/// 30 s retry budget and then failed on a lock nobody held.
#[test]
fn ca_failure_under_lock_does_not_leak_the_sentinel() {
    let dir = std::env::temp_dir().join(format!("pc_cli_lockleak_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap().to_string();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    assert!(run(&["ca", "init", "-dir", &d, "-cn", "Lock CA"], b"").1);
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key")
            ],
            b""
        )
        .1
    );
    let (pubkey_pem, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(p("leaf.pub"), pubkey_pem).unwrap();

    // Corrupt the counter: `allocate_index` dies with the lock held.
    std::fs::write(dir.join("serial"), "not-a-number\n").unwrap();
    let started = std::time::Instant::now();
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "Lock Test",
            "-out",
            &p("x.crt"),
        ],
        b"",
    );
    assert!(!ok, "a corrupt serial file must fail the issuance");
    assert!(err.contains("bad serial"), "{err}");
    assert!(
        !dir.join("serial.lock").exists(),
        "the sentinel lock survived a die() while it was held"
    );

    // A second run must fail the same way *immediately*, not after the 30 s
    // stale-lock retry budget.
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "Lock Test",
            "-out",
            &p("y.crt"),
        ],
        b"",
    );
    assert!(!ok);
    assert!(err.contains("bad serial"), "expected the same error: {err}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "the second run waited on a leaked lock"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// C-2, third path: `x509 -req` has the same policy.
#[test]
fn x509_req_ignores_csr_sans_without_opt_in() {
    let (dir, p) = ca_with_impersonating_csr("sanpolicy_x509");

    let out = p("leaf.crt");
    let (_o, err, ok) = run_capture(
        &[
            "x509",
            "-req",
            "-in",
            &p("evil.csr"),
            "-CA",
            &p("root.crt"),
            "-CAkey",
            &p("root.key"),
            // See the note in `ca_sign_csr_ignores_csr_sans_without_opt_in`:
            // the host-shaped CSR commonName is screened separately.
            "-allow-cn-hostname",
            "-out",
            &out,
        ],
        b"",
    );
    assert!(ok, "x509 -req failed: {err}");
    let (text, ok) = run(&["x509", "-in", &out, "-text", "-ext"], b"");
    assert!(ok, "{text}");
    assert!(
        !text.contains("www.google.com"),
        "x509 -req certified a CSR-requested SAN:\n{text}"
    );

    let out = p("optin.crt");
    let (_o, _err, ok) = run_capture(
        &[
            "x509",
            "-req",
            "-in",
            &p("evil.csr"),
            "-CA",
            &p("root.crt"),
            "-CAkey",
            &p("root.key"),
            "-copy-csr-san",
            "-out",
            &out,
        ],
        b"",
    );
    assert!(ok);
    let (text, ok) = run(&["x509", "-in", &out, "-text"], b"");
    assert!(ok && text.contains("www.google.com"), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// `x509 -req -CA leaf.crt -CAkey leaf.key`: the issuer must be a CA
/// certificate (basicConstraints CA:TRUE + keyCertSign). A leaf used as the
/// issuer is refused with a message saying why; `-force` (the CLI's existing
/// override convention) signs anyway with a warning.
#[test]
fn x509_req_rejects_non_ca_issuer() {
    let (dir, p) = ca_with_impersonating_csr("nonca");

    // A self-signed LEAF (CA:false, no keyCertSign) for leaf.key.
    assert!(
        run(
            &[
                "x509",
                "-new",
                "-key",
                &p("leaf.key"),
                "-subj",
                "/CN=not-a-ca",
                "-out",
                &p("leaf.crt"),
            ],
            b"",
        )
        .1,
        "x509 -new failed"
    );
    let args = [
        "x509",
        "-req",
        "-in",
        &p("evil.csr"),
        "-CA",
        &p("leaf.crt"),
        "-CAkey",
        &p("leaf.key"),
        "-san",
        "a.example",
        "-out",
        &p("signed.crt"),
    ];
    let (_out, err, ok) = run_capture(&args, b"");
    assert!(!ok, "x509 -req must refuse a non-CA issuer");
    assert!(
        err.contains("is not a CA certificate") && err.contains("CA:FALSE"),
        "expected a not-a-CA diagnostic, got stderr: {err}"
    );
    assert!(!dir.join("signed.crt").exists());

    let mut forced = args.to_vec();
    forced.push("-force");
    let (_out, err, ok) = run_capture(&forced, b"");
    assert!(ok, "-force should sign anyway: {err}");
    assert!(err.contains("warning") && err.contains("not a CA"), "{err}");
    assert!(dir.join("signed.crt").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

/// `x509 -req -CA root.crt -CAkey other.key`: a key that is not the CA
/// certificate's own is refused (never overridable — the resulting
/// signature could not verify under root.crt).
#[test]
fn x509_req_rejects_cakey_from_a_different_pair() {
    let (dir, p) = ca_with_impersonating_csr("cakeymismatch");

    let (csr, ca, cakey, out) = (p("evil.csr"), p("root.crt"), p("leaf.key"), p("signed.crt"));
    for force in [false, true] {
        let mut args = vec![
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            &ca,
            "-CAkey",
            &cakey,
            "-san",
            "a.example",
            "-out",
            &out,
        ];
        if force {
            args.push("-force");
        }
        let (_out, err, ok) = run_capture(&args, b"");
        assert!(
            !ok,
            "x509 -req must refuse a -CAkey from a different pair (force={force})"
        );
        assert!(
            err.contains("does not match"),
            "expected a key/cert mismatch diagnostic, got stderr: {err}"
        );
        assert!(!dir.join("signed.crt").exists());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// `ca sign-csr` / `ca issue` with a `root.key` that is not `root.crt`'s
/// key (a swapped or restored-from-the-wrong-backup key file) must refuse
/// rather than mint certificates whose signatures never verify.
#[test]
fn ca_sign_csr_rejects_swapped_root_key() {
    let (dir, p) = ca_with_impersonating_csr("swappedkey");
    // Sanity: the untouched CA signs fine.
    assert!(
        run(
            &[
                "ca",
                "sign-csr",
                "-dir",
                dir.to_str().unwrap(),
                "-in",
                &p("evil.csr"),
                "-san",
                "a.example",
                "-out",
                &p("ok.crt"),
            ],
            b"",
        )
        .1,
        "ca sign-csr failed on the intact CA"
    );

    // Swap root.key for a key from another pair.
    std::fs::copy(p("leaf.key"), p("root.key")).unwrap();
    let (_out, err, ok) = run_capture(
        &[
            "ca",
            "sign-csr",
            "-dir",
            dir.to_str().unwrap(),
            "-in",
            &p("evil.csr"),
            "-san",
            "a.example",
            "-out",
            &p("bad.crt"),
        ],
        b"",
    );
    assert!(
        !ok,
        "ca sign-csr must refuse a root.key that is not root.crt's"
    );
    assert!(
        err.contains("does not match"),
        "expected a key/cert mismatch diagnostic, got stderr: {err}"
    );
    assert!(!dir.join("bad.crt").exists());

    let (pubkey_pem, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(p("leaf.pub"), pubkey_pem).unwrap();
    let (_out, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            dir.to_str().unwrap(),
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "issued.example",
            "-out",
            &p("bad2.crt"),
        ],
        b"",
    );
    assert!(
        !ok,
        "ca issue must refuse a root.key that is not root.crt's"
    );
    assert!(err.contains("does not match"), "{err}");
    assert!(!dir.join("bad2.crt").exists());

    // `ca crl` signs with the same key: a CRL under the wrong key verifies
    // nowhere, which relying parties read as "no revocations" — refuse too.
    let (_out, err, ok) = run_capture(
        &[
            "ca",
            "crl",
            "-dir",
            dir.to_str().unwrap(),
            "-out",
            &p("bad.crl"),
        ],
        b"",
    );
    assert!(!ok, "ca crl must refuse a root.key that is not root.crt's");
    assert!(err.contains("does not match"), "{err}");
    assert!(!dir.join("bad.crl").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

/// C-3: `x509 -req -ca` used to emit `basicConstraints{CA:true}` and nothing
/// else — an unconstrained sub-CA that could sign further CAs for any name,
/// with no keyUsage to stop it being used for anything at all.
#[test]
fn x509_req_ca_emits_constrained_sub_ca() {
    let (dir, p) = ca_with_impersonating_csr("subca");

    let out = p("sub.crt");
    assert!(
        run(
            &[
                "x509",
                "-req",
                "-ca",
                "-in",
                &p("evil.csr"),
                "-CA",
                &p("root.crt"),
                "-CAkey",
                &p("root.key"),
                "-out",
                &out,
            ],
            b"",
        )
        .1,
        "x509 -req -ca failed"
    );
    let (text, ok) = run(&["x509", "-in", &out, "-text", "-ext"], b"");
    assert!(ok, "{text}");
    assert!(text.contains("CA: true"), "not a CA cert:\n{text}");
    assert!(
        text.contains("pathLen present"),
        "sub-CA has no pathLenConstraint:\n{text}"
    );
    assert!(
        text.contains("keyCertSign") && text.contains("cRLSign"),
        "sub-CA has no keyUsage:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// C-1: certificate serials must be unpredictable, not a sequential counter
/// (CA/Browser Forum BR 7.1 wants >= 64 bits of CSPRNG output). Two
/// issuances from the same CA must differ and must be large — the exact
/// 64-bit range is asserted rigorously by `pki::tests::
/// random_serial_has_full_64_bits_of_entropy`, which can sample the
/// generator directly.
#[test]
fn ca_serials_are_random_not_sequential() {
    let dir = std::env::temp_dir().join(format!("pc_cli_serial_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "ca",
                "init",
                "-dir",
                dir.to_str().unwrap(),
                "-cn",
                "Serial CA"
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key"),
            ],
            b"",
        )
        .1
    );
    let (pubkey_pem, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("leaf.pub"), pubkey_pem).unwrap();

    let mut serials = Vec::new();
    for i in 0..4 {
        let out = p(&format!("leaf{i}.crt"));
        let (_o, err, ok) = run_capture(
            &[
                "ca",
                "issue",
                "-dir",
                dir.to_str().unwrap(),
                "-pubkey",
                &p("leaf.pub"),
                "-cn",
                "host.example",
                "-out",
                &out,
            ],
            b"",
        );
        assert!(ok, "ca issue failed: {err}");
        serials.push(issued_serial(&err));
    }

    // Distinct, and nothing like the old 01 02 03 04.
    for (i, s) in serials.iter().enumerate() {
        assert!(
            !serials[..i].contains(s),
            "duplicate serial {s} in {serials:?}"
        );
        // A 40-bit floor: a uniform 64-bit draw lands below this with
        // probability 2^-24, so this is not a flaky assertion, and a
        // sequential counter fails it every time.
        assert!(
            *s > 1 << 40,
            "serial {s} is far too small to be 64 random bits: {serials:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// C-4: an undersized RSA key in a submitted CSR must be refused before
/// anything is signed. `verify_self_signed` deliberately applies no
/// key-size or digest-strength policy, so the CLI has to.
#[test]
fn ca_sign_csr_rejects_undersized_rsa_key() {
    use purecrypto::rsa::BoxedRsaPrivateKey;
    use purecrypto::x509::{CertSigner, CertificationRequest, DistinguishedName, PssHash};
    let dir = std::env::temp_dir().join(format!("pc_cli_weakrsa_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "ca",
                "init",
                "-dir",
                dir.to_str().unwrap(),
                "-cn",
                "Policy CA"
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-bits",
                "1024",
                "--allow-weak",
                "-out",
                &p("weak.key"),
            ],
            b"",
        )
        .1,
        "genpkey RSA-1024 failed"
    );
    assert!(
        run(
            &[
                "req",
                "-key",
                &p("weak.key"),
                "-subj",
                "/CN=weak.example",
                "-out",
                &p("weak.csr"),
            ],
            b"",
        )
        .1,
        "req failed"
    );

    let weak_csr = p("weak.csr");
    let weak_crt = p("weak.crt");
    for extra in [vec![], vec!["-template", "tls-server"]] {
        let mut args = vec![
            "ca",
            "sign-csr",
            "-dir",
            dir.to_str().unwrap(),
            "-in",
            &weak_csr,
            "-out",
            &weak_crt,
        ];
        args.extend(extra);
        let (_o, err, ok) = run_capture(&args, b"");
        assert!(!ok, "a 1024-bit RSA CSR must be rejected");
        assert!(
            err.contains("1024-bit RSA") && err.contains("2048"),
            "expected a key-size diagnostic, got: {err}"
        );
        assert!(!std::path::Path::new(&p("weak.crt")).exists());
    }

    // `x509 -req` shares the policy.
    let (_o, err, ok) = run_capture(
        &[
            "x509",
            "-req",
            "-in",
            &p("weak.csr"),
            "-CA",
            &p("root.crt"),
            "-CAkey",
            &p("root.key"),
            "-out",
            &p("weak2.crt"),
        ],
        b"",
    );
    assert!(!ok, "x509 -req must apply the same key-size policy");
    assert!(err.contains("1024-bit RSA"), "{err}");

    // An `id-RSASSA-PSS` SPKI is no way around it, and neither is
    // `ca issue -pubkey` with either kind of RSA key.
    let key = BoxedRsaPrivateKey::from_pkcs1_pem(&std::fs::read_to_string(p("weak.key")).unwrap())
        .unwrap();
    let pss = CertSigner::RsaPss(&key, PssHash::Sha256);
    let csr = CertificationRequest::create(&pss, &DistinguishedName::common_name("Weak"), &[]);
    let (pss_csr, pss_pub, rsa_pub) = (p("pss.csr"), p("pss.pub"), p("rsa.pub"));
    std::fs::write(&pss_csr, csr.unwrap().to_pem()).unwrap();
    std::fs::write(&pss_pub, pss.public_key().to_spki_pem()).unwrap();
    let rsa = CertSigner::Rsa(&key).public_key();
    std::fs::write(&rsa_pub, rsa.to_spki_pem()).unwrap();
    let (d, root, root_key) = (dir.to_str().unwrap(), p("root.crt"), p("root.key"));
    for argv in [
        vec!["ca", "sign-csr", "-dir", d, "-in", &pss_csr],
        vec![
            "x509", "-req", "-in", &pss_csr, "-CA", &root, "-CAkey", &root_key,
        ],
        vec!["ca", "issue", "-dir", d, "-cn", "Weak", "-pubkey", &pss_pub],
        vec!["ca", "issue", "-dir", d, "-cn", "Weak", "-pubkey", &rsa_pub],
    ] {
        let (out, err, ok) = run_capture(&argv, b"");
        assert!(!ok && out.is_empty(), "{argv:?} certified a 1024-bit key");
        assert!(err.contains("1024-bit RSA"), "{argv:?}: {err}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// C-5: a template file that is nothing but `[` characters must produce a
/// clean parse error, not a stack-overflow abort (exit 134). The parser
/// itself is regression-tested in-process by
/// `toml::tests::deeply_nested_arrays_error_instead_of_overflowing`; this
/// checks the whole binary survives the same input.
#[test]
fn deeply_nested_template_file_does_not_crash_the_cli() {
    let dir = std::env::temp_dir().join(format!("pc_cli_deeptmpl_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    let bomb = format!("name = \"x\"\nbogus = {}\n", "[".repeat(20_000));
    std::fs::write(p("bomb.toml"), bomb).unwrap();
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("k.pem"),
            ],
            b"",
        )
        .1
    );

    let (_o, err, ok) = run_capture(
        &[
            "req",
            "-key",
            &p("k.pem"),
            "-subj",
            "/CN=x",
            "-template-file",
            &p("bomb.toml"),
            "-out",
            &p("x.csr"),
        ],
        b"",
    );
    assert!(!ok, "the bomb template should be rejected");
    assert!(
        err.contains("TOML error"),
        "expected a parse error, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn rand_and_kdf_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pc_cli_randmode_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    for (name, args) in [
        ("hex.key", vec!["rand", "32"]),
        ("bin.key", vec!["rand", "32", "--binary"]),
        ("base64.key", vec!["rand", "32", "-base64"]),
        ("url.key", vec!["rand", "32", "-base64url"]),
        (
            "hkdf.key",
            vec!["kdf", "hkdf", "-ikm", "12", "-len", "33", "-base64"],
        ),
    ] {
        let out = p(name);
        let mut argv = args.clone();
        argv.push("-out");
        argv.push(&out);
        assert!(run(&argv, b"").1, "{name} -out failed");
        assert!(!run(&argv, b"").1, "{name} overwritten");
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{name}: expected 0o600, got {mode:o}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// C-6: the CA state files must not be written through a pre-planted
/// symlink. `ca init` creates each one with `create_new`, which the kernel
/// refuses when a link (dangling or not) already sits at the path.
#[cfg(unix)]
#[test]
fn ca_init_refuses_to_write_through_a_symlink() {
    let dir = std::env::temp_dir().join(format!("pc_cli_symlink_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("victim.txt");
    std::fs::write(&target, "important\n").unwrap();

    let ca = dir.join("ca");
    std::fs::create_dir_all(&ca).unwrap();
    std::os::unix::fs::symlink(&target, ca.join("serial")).unwrap();

    let (_o, err, ok) = run_capture(&["ca", "init", "-dir", ca.to_str().unwrap()], b"");
    assert!(!ok, "ca init should refuse the pre-planted symlink: {err}");
    // Refused either as a symlink or, by the create_new path, as an existing
    // file — never overwritten.
    assert!(
        err.contains("symbolic link") || err.contains("refusing to overwrite existing file"),
        "got: {err}"
    );
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "important\n",
        "ca init overwrote the symlink target"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s_client_loopback() {
    use purecrypto::rsa::{BoxedRsaPrivateKey, RsaPrivateKey};
    use purecrypto::tls::{Config, Connection, HandshakeStatus, SigningKey};
    use purecrypto::x509::{Certificate, DistinguishedName, Time, Validity};
    use std::net::TcpListener;

    const KEY: &str = include_str!("../testdata/rsa2048_test_a.pem");

    // A local TLS server that completes one handshake, echoes a reply, and exits.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let signing = RsaPrivateKey::<32>::from_pkcs1_pem(KEY).unwrap();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(
            &signing,
            &DistinguishedName::common_name("127.0.0.1"),
            &validity,
            1,
            false,
        )
        .unwrap();
        let key = BoxedRsaPrivateKey::from_pkcs1_pem(KEY).unwrap();
        let cfg = Config::builder()
            .tls_only()
            .rng(std::sync::Arc::new(purecrypto::rng::OsRng))
            .identity(vec![cert.to_der().to_vec()], SigningKey::Rsa(key))
            .build();
        let mut conn = Connection::server(&cfg).expect("server config");
        // Drive handshake.
        let mut read_buf = [0u8; 8192];
        loop {
            let out = conn.pop().unwrap_or_default();
            if !out.is_empty() {
                sock.write_all(&out).unwrap();
            }
            match conn.handshake().unwrap() {
                HandshakeStatus::Complete => break,
                HandshakeStatus::WantWrite => continue,
                HandshakeStatus::WantRead => {
                    let n = sock.read(&mut read_buf).expect("read");
                    if n == 0 {
                        panic!("peer closed during handshake");
                    }
                    conn.feed(&read_buf[..n]).expect("feed");
                }
            }
        }
        // Read the PING. It may already be buffered if the client's
        // ClientFinished + first app-data record arrived in one TCP
        // segment (Nagle coalescing — common on macOS loopback).
        let mut got = conn.recv().unwrap_or_default();
        while got.is_empty() {
            let n = sock.read(&mut read_buf).unwrap();
            if n == 0 {
                break;
            }
            conn.feed(&read_buf[..n]).unwrap();
            got = conn.recv().unwrap_or_default();
        }
        // Reply with PONG, then cleanly close so the client sees EOF.
        conn.send(b"PONG").unwrap();
        let _ = conn.close();
        let out = conn.pop().unwrap_or_default();
        sock.write_all(&out).unwrap();
        sock.flush().unwrap();
        let _ = sock.shutdown(std::net::Shutdown::Write);
    });

    // The CLI connects (insecure: self-signed), sends PING, prints the reply.
    // `-quiet` MUST NOT suppress the "certificate NOT verified" warning —
    // it's security-relevant and goes to stderr regardless.
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-quiet",
        ],
        b"PING",
    );
    server.join().unwrap();
    assert!(ok, "s_client exited with failure");
    assert!(
        out.contains("PONG"),
        "expected PONG in stdout, got: {out:?}"
    );
    assert!(
        err.contains("certificate NOT verified"),
        "expected -insecure warning on stderr, got: {err:?}"
    );
}

/// `s_client` must end its session with a close_notify (RFC 8446 §6.1)
/// instead of just dropping the socket: a server that reads on sees a bare
/// FIN otherwise, which is exactly the truncation signal the client itself
/// warns about. Here the server replies without closing, so the only way it
/// can observe a close_notify is if the client sent one on exit.
#[test]
fn s_client_sends_close_notify_on_exit() {
    use purecrypto::rsa::{BoxedRsaPrivateKey, RsaPrivateKey};
    use purecrypto::tls::{Config, Connection, HandshakeStatus, SigningKey};
    use purecrypto::x509::{Certificate, DistinguishedName, Time, Validity};
    use std::net::TcpListener;

    const KEY: &str = include_str!("../testdata/rsa2048_test_a.pem");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let signing = RsaPrivateKey::<32>::from_pkcs1_pem(KEY).unwrap();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(
            &signing,
            &DistinguishedName::common_name("127.0.0.1"),
            &validity,
            1,
            false,
        )
        .unwrap();
        let key = BoxedRsaPrivateKey::from_pkcs1_pem(KEY).unwrap();
        let cfg = Config::builder()
            .tls_only()
            .rng(std::sync::Arc::new(purecrypto::rng::OsRng))
            .identity(vec![cert.to_der().to_vec()], SigningKey::Rsa(key))
            .build();
        let mut conn = Connection::server(&cfg).expect("server config");
        let mut read_buf = [0u8; 8192];
        loop {
            let out = conn.pop().unwrap_or_default();
            if !out.is_empty() {
                sock.write_all(&out).unwrap();
            }
            match conn.handshake().unwrap() {
                HandshakeStatus::Complete => break,
                HandshakeStatus::WantWrite => continue,
                HandshakeStatus::WantRead => {
                    let n = sock.read(&mut read_buf).expect("read");
                    assert!(n != 0, "peer closed during handshake");
                    conn.feed(&read_buf[..n]).expect("feed");
                }
            }
        }
        let mut got = conn.recv().unwrap_or_default();
        while got.is_empty() {
            let n = sock.read(&mut read_buf).unwrap();
            assert!(n != 0, "client closed before sending PING");
            conn.feed(&read_buf[..n]).unwrap();
            got = conn.recv().unwrap_or_default();
        }
        // Reply, but do NOT close: whatever closure alert arrives next is
        // the client's.
        conn.send(b"PONG").unwrap();
        let out = conn.pop().unwrap_or_default();
        sock.write_all(&out).unwrap();
        sock.flush().unwrap();
        loop {
            let n = sock.read(&mut read_buf).unwrap();
            if n == 0 {
                break;
            }
            let _ = conn.feed(&read_buf[..n]);
            if conn.received_close_notify() {
                break;
            }
        }
        conn.received_close_notify()
    });

    let (out, ok) = run(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-quiet",
        ],
        b"PING",
    );
    let saw_close_notify = server.join().unwrap();
    assert!(ok, "s_client exited with failure");
    assert!(
        out.contains("PONG"),
        "expected PONG in stdout, got: {out:?}"
    );
    assert!(
        saw_close_notify,
        "s_client dropped the connection without sending close_notify"
    );
}

/// The echo-mode `s_server` (no `-www`) must likewise end its session with a
/// close_notify, so a client reading to EOF can tell a clean end of stream
/// from a truncated one. A library client sends one line, reads the echo,
/// then reads on until the TCP EOF and checks the closure alert arrived.
#[test]
fn s_server_echo_sends_close_notify_on_exit() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::tls::{Config, Connection, HandshakeStatus};
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_s_server_close_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");
    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_pkcs8_pem()).unwrap();

    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-accept",
        "0",
    ]);
    let port = server_proc.port;

    let cfg = Config::builder()
        .tls_only()
        .rng(std::sync::Arc::new(OsRng))
        .verify_certificates(false)
        .server_name("127.0.0.1")
        .build();
    let mut conn = Connection::client(&cfg).expect("client config");
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut read_buf = [0u8; 8192];
    loop {
        let out = conn.pop().unwrap_or_default();
        if !out.is_empty() {
            sock.write_all(&out).unwrap();
        }
        match conn.handshake().unwrap() {
            HandshakeStatus::Complete => break,
            HandshakeStatus::WantWrite => continue,
            HandshakeStatus::WantRead => {
                let n = sock.read(&mut read_buf).expect("read");
                assert!(n != 0, "server closed during handshake");
                conn.feed(&read_buf[..n]).expect("feed");
            }
        }
    }
    conn.send(b"PING\n").unwrap();
    let out = conn.pop().unwrap_or_default();
    sock.write_all(&out).unwrap();
    sock.flush().unwrap();
    // Read the echo, then keep reading until the server ends the session.
    let mut echoed = Vec::new();
    loop {
        let n = sock.read(&mut read_buf).unwrap();
        if n == 0 {
            break;
        }
        conn.feed(&read_buf[..n]).unwrap();
        echoed.extend(conn.recv().unwrap_or_default());
        if conn.received_close_notify() {
            break;
        }
    }
    server_proc.finish();
    assert_eq!(echoed, b"PING\n");
    assert!(
        conn.received_close_notify(),
        "s_server ended the session without a close_notify"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// CLI-2: the client-chosen SNI is printed by `s_server`; the library only
/// checks it is UTF-8, so an ESC (or a newline forging a log line) in it
/// must come out escaped, not raw.
#[test]
fn s_server_escapes_client_sni() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::tls::{Config, Connection};
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_s_server_sni_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");
    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_pkcs8_pem()).unwrap();

    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-accept",
        "0",
    ]);
    let port = server_proc.port;

    // Build a real ClientHello for a placeholder name, then splice control
    // characters into the SNI bytes (same length, so every length prefix
    // stays valid).
    let cfg = Config::builder()
        .tls_only()
        .rng(std::sync::Arc::new(OsRng))
        .verify_certificates(false)
        .server_name("zzzzsnimarkerzzzz.example")
        .build();
    let mut conn = Connection::client(&cfg).expect("client config");
    let _ = conn.handshake();
    let mut hello = conn.pop().unwrap_or_default();
    let marker = b"zzzzsnimarkerzzzz";
    let at = hello
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("SNI in ClientHello");
    hello[at..at + marker.len()].copy_from_slice(b"zzzz\x1b[31mINJ\nfake");
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    sock.write_all(&hello).unwrap();
    // Wait for the server's first flight (so the ClientHello was processed),
    // then abort with a fatal handshake_failure alert.
    let mut buf = [0u8; 8192];
    let _ = sock.read(&mut buf);
    let _ = sock.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
    let _ = sock.flush();
    while matches!(sock.read(&mut buf), Ok(n) if n > 0) {}
    drop(sock);
    let stderr = server_proc.finish_with_stderr();
    assert!(stderr.contains("SNI: "), "SNI not reported: {stderr}");
    assert!(
        !stderr.contains('\x1b'),
        "raw ESC from the SNI reached the terminal: {stderr:?}"
    );
    assert!(
        !stderr.lines().any(|l| l.starts_with("fake")),
        "SNI newline forged a log line: {stderr:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// FC-3: a server that drops the TCP connection *without* sending
/// close_notify has truncated the stream (or an on-path attacker has). The
/// data received so far is still printed, but s_client must warn and exit
/// non-zero instead of reporting success.
#[test]
fn s_client_reports_truncation_without_close_notify() {
    use purecrypto::rsa::{BoxedRsaPrivateKey, RsaPrivateKey};
    use purecrypto::tls::{Config, Connection, HandshakeStatus, SigningKey};
    use purecrypto::x509::{Certificate, DistinguishedName, Time, Validity};
    use std::net::TcpListener;

    const KEY: &str = include_str!("../testdata/rsa2048_test_a.pem");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let signing = RsaPrivateKey::<32>::from_pkcs1_pem(KEY).unwrap();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(
            &signing,
            &DistinguishedName::common_name("127.0.0.1"),
            &validity,
            1,
            false,
        )
        .unwrap();
        let key = BoxedRsaPrivateKey::from_pkcs1_pem(KEY).unwrap();
        let cfg = Config::builder()
            .tls_only()
            .rng(std::sync::Arc::new(purecrypto::rng::OsRng))
            .identity(vec![cert.to_der().to_vec()], SigningKey::Rsa(key))
            .build();
        let mut conn = Connection::server(&cfg).expect("server config");
        let mut read_buf = [0u8; 8192];
        loop {
            let out = conn.pop().unwrap_or_default();
            if !out.is_empty() {
                sock.write_all(&out).unwrap();
            }
            match conn.handshake().unwrap() {
                HandshakeStatus::Complete => break,
                HandshakeStatus::WantWrite => continue,
                HandshakeStatus::WantRead => {
                    let n = sock.read(&mut read_buf).expect("read");
                    if n == 0 {
                        panic!("peer closed during handshake");
                    }
                    conn.feed(&read_buf[..n]).expect("feed");
                }
            }
        }
        let mut got = conn.recv().unwrap_or_default();
        while got.is_empty() {
            let n = sock.read(&mut read_buf).unwrap();
            if n == 0 {
                break;
            }
            conn.feed(&read_buf[..n]).unwrap();
            got = conn.recv().unwrap_or_default();
        }
        // Reply, then cut the TCP stream WITHOUT close_notify — the
        // truncation an attacker who can inject a FIN produces.
        conn.send(b"PONG-TRUNCATED").unwrap();
        let out = conn.pop().unwrap_or_default();
        sock.write_all(&out).unwrap();
        sock.flush().unwrap();
        let _ = sock.shutdown(std::net::Shutdown::Write);
    });

    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-quiet",
        ],
        b"PING",
    );
    server.join().unwrap();
    assert!(!ok, "s_client must exit non-zero on a truncated stream");
    assert!(
        out.contains("PONG-TRUNCATED"),
        "data received before the cut is still printed, got: {out:?}"
    );
    assert!(
        err.contains("closed without close_notify"),
        "expected truncation warning on stderr, got: {err:?}"
    );
}

/// A server's close_notify ends its data whether or not the server also
/// closes the connection (RFC 8446 §6.1). With `-read_timeout 0`, "read
/// until the server ends the stream", `s_client` used to go on waiting for
/// the FIN — as long as the server cared to keep it there.
#[test]
fn s_client_ends_at_the_servers_close_notify() {
    use purecrypto::tls::{Config, Connection, HandshakeStatus, SigningKey};
    use std::time::{Duration, Instant};

    let dir = std::env::temp_dir().join(format!("pc_cli_close_first_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let cert =
        purecrypto::x509::Certificate::from_pem(&std::fs::read_to_string(cert).unwrap()).unwrap();
    let key =
        purecrypto::ec::BoxedEcdsaPrivateKey::from_sec1_pem(&std::fs::read_to_string(key).unwrap())
            .unwrap();
    let cfg = Config::builder()
        .tls_only()
        .rng(std::sync::Arc::new(purecrypto::rng::OsRng))
        .identity(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key))
        .build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let hold = Duration::from_secs(30);
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut conn = Connection::server(&cfg).expect("server config");
        let mut buf = [0u8; 8192];
        loop {
            let out = conn.pop().unwrap_or_default();
            sock.write_all(&out).unwrap();
            match conn.handshake().unwrap() {
                HandshakeStatus::Complete => break,
                HandshakeStatus::WantWrite => continue,
                HandshakeStatus::WantRead => {
                    let n = sock.read(&mut buf).expect("read");
                    assert_ne!(n, 0, "peer closed during handshake");
                    conn.feed(&buf[..n]).expect("feed");
                }
            }
        }
        conn.send(b"THE-END").unwrap();
        conn.close().unwrap();
        sock.write_all(&conn.pop().unwrap()).unwrap();
        // ... and no FIN until the client is gone, or for `hold`.
        sock.set_read_timeout(Some(hold)).unwrap();
        while let Ok(n @ 1..) = sock.read(&mut buf) {
            conn.feed(&buf[..n]).expect("feed");
        }
        conn.received_close_notify()
    });

    let start = Instant::now();
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-read_timeout",
            "0",
        ],
        b"",
    );
    let elapsed = start.elapsed();
    let answered = server.join().unwrap();
    assert!(ok, "{err}");
    assert!(out.contains("THE-END"), "{out:?}\n{err}");
    assert!(err.contains("close_notify: received"), "{err}");
    assert!(elapsed < hold, "s_client waited {elapsed:?} for the FIN");
    assert!(answered, "the server's close_notify was not answered");
    let _ = std::fs::remove_dir_all(&dir);
}

/// FC-5: `-keylogfile` receives every traffic secret, so a pre-existing
/// group/world-readable file is refused rather than appended to (the
/// `0600` mode only governs creation). The keylog is opened before the
/// TCP connect, so the unreachable port is never touched.
#[cfg(unix)]
#[test]
fn s_client_refuses_world_readable_keylog() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pc_cli_keylog_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("keys.log");
    std::fs::write(&log, "").unwrap();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();

    let (_o, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            "127.0.0.1:1",
            "-insecure",
            "-keylogfile",
            log.to_str().unwrap(),
        ],
        b"",
    );
    assert!(!ok, "s_client must refuse a permissive keylog: {err}");
    assert!(
        err.contains("group/other-accessible"),
        "expected the keylog permission refusal, got: {err:?}"
    );

    // A symlink at the keylog path is refused too (O_NOFOLLOW).
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.join("link.log");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let (_o, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            "127.0.0.1:1",
            "-insecure",
            "-keylogfile",
            link.to_str().unwrap(),
        ],
        b"",
    );
    assert!(!ok, "s_client must refuse a symlinked keylog: {err}");
    assert!(
        err.contains("symbolic link") || err.contains("cannot open keylog"),
        "expected the symlink refusal, got: {err:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A keylog path that already exists under a second name hands the secrets
/// to whoever holds the other one. The CLI checked neither that nor the
/// file's owner; it now opens the file through the library's `file_keylog`,
/// which does both (the owner check needs root to exercise, so it is tested
/// there).
#[cfg(unix)]
#[test]
fn keylog_with_a_second_hard_link_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pc_cli_keylog_link_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("keys.log").to_str().unwrap().to_string();
    std::fs::write(&log, "kept\n").unwrap();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
    let client = |command: &str| {
        let args = [command, "-connect", "127.0.0.1:1", "-insecure"];
        let args = [&args[..], &["-alpn", "h3", "-keylogfile", &log]].concat();
        let (_out, err, ok) = run_capture(&args, b"");
        assert!(!ok, "nothing listens there: {err}");
        err
    };
    // Our own single-link file is fine: the connection is attempted.
    let err = client("s_client");
    assert!(err.contains("TCP connect"), "{err}");

    std::fs::hard_link(&log, dir.join("second-name.log")).unwrap();
    for command in ["s_client", "q_client"] {
        let err = client(command);
        assert!(
            err.contains("cannot open keylog") && err.contains("hard link"),
            "{command}: {err}"
        );
    }
    assert_eq!(std::fs::read(&log).unwrap(), b"kept\n");
    let _ = std::fs::remove_dir_all(&dir);
}

/// FC-4: the `issued.jsonl` ledger is opened in append mode, the one open
/// that follows symlinks. A link planted at the path after `ca init` must
/// be refused (kernel `O_NOFOLLOW` + regular-file check on the opened
/// descriptor), and the link target left untouched.
#[cfg(unix)]
#[test]
fn ca_issue_refuses_symlinked_ledger() {
    let dir = std::env::temp_dir().join(format!("pc_cli_ledger_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ca = dir.join("ca");
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "ca",
                "init",
                "-dir",
                ca.to_str().unwrap(),
                "-cn",
                "Ledger CA"
            ],
            b""
        )
        .1,
        "ca init failed"
    );
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key"),
            ],
            b""
        )
        .1,
        "genpkey failed"
    );
    let (pubkey_pem, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok, "pkey -pubout failed");
    std::fs::write(dir.join("leaf.pub"), pubkey_pem).unwrap();

    // Swap the ledger for a symlink to a file the CA must not touch.
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "important\n").unwrap();
    let ledger = ca.join("issued.jsonl");
    let _ = std::fs::remove_file(&ledger);
    std::os::unix::fs::symlink(&victim, &ledger).unwrap();

    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            ca.to_str().unwrap(),
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "host.example",
            "-out",
            &p("leaf.crt"),
        ],
        b"",
    );
    assert!(!ok, "ca issue must refuse the symlinked ledger: {err}");
    assert!(err.contains("symbolic link"), "got: {err}");
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "important\n",
        "ca issue wrote through the symlink"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// s_client and s_server round-trip over a local TCP port, exercising
/// ALPN negotiation and `-keylogfile` capture (NSS `SSLKEYLOGFILE`
/// format).
#[test]
fn s_client_s_server_roundtrip_alpn_keylog() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_s_server_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");
    let log_path = dir.join("keylog.txt");

    // Self-signed Ed25519 cert for 127.0.0.1.
    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_pkcs8_pem()).unwrap();

    // Spawn s_server in a background process (single-shot, `-www`) on a
    // kernel-chosen port, and wait for its banner rather than sleeping.
    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-accept",
        "0",
        "-alpn",
        "h2,http/1.1",
        "-www",
    ]);
    let port = server_proc.port;

    // s_client connects, negotiates ALPN, dumps secrets to keylogfile.
    let (out, ok) = run(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-alpn",
            "http/1.1",
            "-keylogfile",
            log_path.to_str().unwrap(),
            "-quiet",
        ],
        b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n",
    );

    server_proc.finish();

    assert!(ok, "s_client failed");
    assert!(
        out.contains("hello from purecrypto s_server"),
        "expected -www body in client stdout, got: {out:?}"
    );

    // The keylogfile must contain the expected TLS 1.3 secret labels.
    let log = std::fs::read_to_string(&log_path).expect("read keylog");
    for label in [
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
        "EXPORTER_SECRET",
    ] {
        assert!(log.contains(label), "missing {label} in keylog:\n{log}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// A `-san 127.0.0.1` / `-san ::1` entry must be emitted as an `iPAddress`
/// GeneralName, not a `dNSName` holding the literal: RFC 5280 §4.2.1.6 puts
/// IPs in the binary form, and this crate's own TLS clients reject a leaf
/// whose dNSName looks like an IP before the trust check runs (even with
/// `-insecure`). The CLI used to wrap every SAN as a dNSName, so the
/// documented `x509 -req … -san 127.0.0.1` → `s_server` → `s_client -CAfile`
/// cookbook flow could never complete a handshake.
#[test]
fn cli_ip_san_cert_is_well_formed_and_verifies_over_tls() {
    use purecrypto::x509::{Certificate, CertificationRequest, SanIp};

    let dir = std::env::temp_dir().join(format!("pc_ipsan_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &["genpkey", "-algorithm", "ED25519", "-out", &p("ca.key")],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "x509",
                "-new",
                "-ca",
                "-key",
                &p("ca.key"),
                "-subj",
                "/CN=IP SAN test CA",
                "-out",
                &p("ca.crt"),
            ],
            b"",
        )
        .1
    );
    assert!(
        run(
            &["genpkey", "-algorithm", "ED25519", "-out", &p("srv.key")],
            b""
        )
        .1
    );
    // The CSR path (both the plain and the `-addext` spelling) routes IPs too.
    assert!(
        run(
            &[
                "req",
                "-key",
                &p("srv.key"),
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:localhost,IP:::1",
                "-out",
                &p("srv.csr"),
            ],
            b"",
        )
        .1
    );
    let csr =
        CertificationRequest::from_pem(&std::fs::read_to_string(p("srv.csr")).unwrap()).unwrap();
    let csr_der = csr.to_der().to_vec();
    // [7] iPAddress (4-byte and 16-byte forms) must be present, and no [2]
    // dNSName may carry the literal (the subject CN legitimately does).
    assert!(csr_der.windows(6).any(|w| w == [0x87, 4, 127, 0, 0, 1]));
    let v6 = [&[0x87u8, 16][..], &std::net::Ipv6Addr::LOCALHOST.octets()].concat();
    assert!(csr_der.windows(v6.len()).any(|w| w == v6));
    let dns_literal = [&[0x82u8, 9][..], b"127.0.0.1"].concat();
    assert!(!csr_der.windows(dns_literal.len()).any(|w| w == dns_literal));
    assert_eq!(
        csr.subject_alt_names().unwrap(),
        vec!["localhost".to_string()]
    );

    assert!(
        run(
            &[
                "x509",
                "-req",
                "-in",
                &p("srv.csr"),
                "-CA",
                &p("ca.crt"),
                "-CAkey",
                &p("ca.key"),
                "-san",
                "127.0.0.1,::1",
                "-out",
                &p("srv.crt"),
            ],
            b"",
        )
        .1
    );
    let leaf = Certificate::from_pem(&std::fs::read_to_string(p("srv.crt")).unwrap()).unwrap();
    leaf.check_well_formed()
        .expect("an IP SAN must be an iPAddress, not a dNSName");
    assert_eq!(
        leaf.subject_alt_ips().unwrap(),
        vec![
            SanIp::V4([127, 0, 0, 1]),
            SanIp::V6(std::net::Ipv6Addr::LOCALHOST.octets())
        ]
    );
    assert!(leaf.subject_alt_names().unwrap().is_empty());

    // End to end, on the verified path (no `-insecure`): the cookbook flow.
    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-cert",
        &p("srv.crt"),
        "-key",
        &p("srv.key"),
        "-accept",
        "0",
        "-www",
    ]);
    let port = server_proc.port;
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-CAfile",
            &p("ca.crt"),
            "-quiet",
        ],
        b"GET / HTTP/1.0\r\n\r\n",
    );
    server_proc.finish();
    assert!(
        ok,
        "verified s_client against a CLI-minted IP-SAN cert failed: {err}"
    );
    assert!(
        out.contains("hello from purecrypto s_server"),
        "expected -www body, got: {out:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `s_server -cert X -key Y` where Y is a (valid) key from a different pair
/// than X's leaf must exit up front with a message naming the mismatch,
/// rather than start serving and fail every client's handshake.
#[test]
fn s_server_rejects_key_from_a_different_pair() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_s_server_mismatch_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let wrong_key_path = dir.join("other.key");

    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let other = Ed25519PrivateKey::generate(&mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&wrong_key_path, other.to_pkcs8_pem()).unwrap();

    let (_out, err, ok) = run_capture(
        &[
            "s_server",
            "-cert",
            cert_path.to_str().unwrap(),
            "-key",
            wrong_key_path.to_str().unwrap(),
            "-accept",
            "1",
            "-www",
            "-quiet",
        ],
        b"",
    );
    assert!(
        !ok,
        "s_server must refuse a key that is not the certificate's"
    );
    assert!(
        err.contains("does not match the certificate"),
        "expected a key/cert mismatch diagnostic, got stderr: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Client certificates over DTLS: `s_server -dtls1_2 / -dtls1_3 -Verify`
/// requests and verifies one, `s_client -cert/-key` presents it, and the
/// server's negotiated-parameter report names the verified chain. (`-Verify`
/// used to be refused with DTLS, when the DTLS engines could not honour it.)
#[test]
fn s_client_s_server_dtls_mutual_authentication() {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_dtls_mtls_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    // Server and client identities, each self-signed; the client's is a CA
    // so that it can be the server's `-Verify` trust anchor.
    let mut paths = Vec::new();
    for (name, is_ca) in [("server", false), ("client", true)] {
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut OsRng);
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("127.0.0.1"),
            &validity,
            1,
            is_ca,
            &["127.0.0.1"],
        )
        .unwrap();
        let cert_path = dir.join(format!("{name}.pem"));
        let key_path = dir.join(format!("{name}.key"));
        std::fs::write(&cert_path, cert.to_pem()).unwrap();
        std::fs::write(&key_path, key.to_sec1_pem()).unwrap();
        paths.push((cert_path, key_path));
    }
    let (server_cert, server_key) = &paths[0];
    let (client_cert, client_key) = &paths[1];

    for version in ["-dtls1_2", "-dtls1_3"] {
        let server_proc = spawn_server_wait_listening(&[
            "s_server",
            version,
            "-cert",
            server_cert.to_str().unwrap(),
            "-key",
            server_key.to_str().unwrap(),
            "-Verify",
            client_cert.to_str().unwrap(),
            "-accept",
            "0",
            "-no_cookie",
        ]);
        let port = server_proc.port;
        let (out, _ok) = run(
            &[
                "s_client",
                version,
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-insecure",
                "-cert",
                client_cert.to_str().unwrap(),
                "-key",
                client_key.to_str().unwrap(),
                "-quiet",
            ],
            b"hello\n",
        );
        let err = server_proc.finish_with_stderr();
        assert!(out.contains("hello"), "{version}: client stdout {out:?}");
        assert!(
            err.contains("peer certificate: X.509 (1)"),
            "{version}: server stderr {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "requires network access"]
fn s_client_live_cloudflare() {
    let (_out, ok) = run(
        &["s_client", "-connect", "cloudflare.com:443"],
        b"GET / HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n",
    );
    assert!(ok);
}

/// s_client and s_server round-trip over a local TCP port speaking TLS 1.2.
#[test]
fn s_client_s_server_tls12_roundtrip() {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_s_server_tls12_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");

    let mut rng = OsRng;
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_sec1_pem()).unwrap();

    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-tls1_2",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-accept",
        "0",
        "-www",
    ]);
    let port = server_proc.port;

    let (out, ok) = run(
        &[
            "s_client",
            "-tls1_2",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-quiet",
        ],
        b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n",
    );

    server_proc.finish();

    assert!(ok, "s_client -tls1_2 failed");
    assert!(
        out.contains("hello from purecrypto s_server"),
        "expected -www body in client stdout, got: {out:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The interop harness drives `-reconnect` / `-early_data` / `-key_update` /
/// `-groups` / `-naccept` and reads both sides' negotiated-parameter report
/// (one `key: value` line per fact). A full handshake, then a resumed one
/// carrying 0-RTT, with a KeyUpdate from each side, pinned to P-256.
#[test]
fn s_client_s_server_reconnect_early_data_key_update_report() {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_s_reconnect_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");
    let early_path = dir.join("early.txt");
    std::fs::write(&early_path, b"0-rtt line\n").unwrap();

    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_sec1_pem()).unwrap();

    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-accept",
        "0",
        "-naccept",
        "2",
        "-early_data",
        "-groups",
        "secp256r1",
        "-key_update",
    ]);
    let port = server_proc.port;

    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-groups",
            "secp256r1:x25519",
            "-ciphersuites",
            "TLS_CHACHA20_POLY1305_SHA256",
            "-reconnect",
            "-early_data",
            early_path.to_str().unwrap(),
            "-key_update",
            "-read_timeout",
            "2",
        ],
        b"1-rtt line\n",
    );
    let server_err = server_proc.finish_with_stderr();

    assert!(ok, "s_client failed: {err}");
    // Both the 0-RTT line and the ordinary one came back from the echo.
    assert!(out.contains("0-rtt line"), "no early-data echo: {out:?}");
    assert!(out.contains("1-rtt line"), "no 1-RTT echo: {out:?}");
    // The client's report, second connection.
    let second = err
        .split("=== connection 2")
        .nth(1)
        .unwrap_or_else(|| panic!("no second connection in {err}"));
    for line in [
        "connected: TLSv1.3",
        "cipher suite: TLS_CHACHA20_POLY1305_SHA256",
        "key exchange: secp256r1",
        "HelloRetryRequest: no",
        "resumed: yes",
        "early data: accepted",
        "peer certificate: none",
        "KeyUpdate: sent 2, received 2",
        "close_notify: received",
    ] {
        assert!(
            second.contains(line),
            "missing {line:?} in client report:\n{second}"
        );
    }
    assert!(err.contains("session ticket received"), "{err}");
    // The server's report, second connection.
    let second = server_err
        .split("=== connection 2")
        .nth(1)
        .unwrap_or_else(|| panic!("no second connection in {server_err}"));
    for line in [
        "handshake complete: TLSv1.3",
        "cipher suite: TLS_CHACHA20_POLY1305_SHA256",
        "key exchange: secp256r1",
        "resumed: yes",
        "early data: accepted",
        "own certificate: X.509",
        "KeyUpdate: sent 2, received 2",
        "close_notify: received",
    ] {
        assert!(
            second.contains(line),
            "missing {line:?} in server report:\n{second}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "requires network access"]
fn s_client_live_cloudflare_tls12() {
    let (_out, ok) = run(
        &["s_client", "-tls1_2", "-connect", "cloudflare.com:443"],
        b"GET / HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n",
    );
    assert!(ok);
}

/// `s_dtls_client` and `s_dtls_server` round-trip over a local UDP port,
/// exercising the DTLS 1.2 handshake (with HelloVerifyRequest cookie)
/// and an app-data echo.
#[test]
fn s_dtls_client_s_dtls_server_roundtrip() {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_s_dtls_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");

    // Self-signed P-256 ECDSA cert for 127.0.0.1. The DTLS 1.2 server we
    // wrap is ECDSA-only.
    let mut rng = OsRng;
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_sec1_pem()).unwrap();

    // Spawn s_dtls_server in a background process. Disable the cookie
    // exchange to keep the round-trip path short — the cookie path is
    // exercised by the DTLS unit tests.
    let server_proc = spawn_server_wait_listening(&[
        "s_dtls_server",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-accept",
        "127.0.0.1:0",
        "-no_cookie",
    ]);
    let port = server_proc.port;

    // s_dtls_client connects, sends one line, and expects the echo back.
    // `-insecure` skips peer-cert validation (the test fixture's cert isn't
    // anchored to a trusted root); since the audit fix the DTLS client
    // refuses to start without either `-CAfile` or this explicit opt-in.
    let (out, _ok) = run(
        &[
            "s_dtls_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-quiet",
        ],
        b"hello\n",
    );

    server_proc.finish();

    // The CLI exits when the data-phase idle deadline fires; we don't
    // assert on the exit code (which is non-deterministic across CI
    // schedulers) — only that the echo round-tripped.
    assert!(
        out.contains("hello"),
        "expected 'hello' in client stdout, got: {out:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Same DTLS 1.2 roundtrip as above, but exercising the unified binaries
/// `s_client -dtls1_2` ↔ `s_server -dtls1_2`. This proves that the
/// version-flag dispatch in `s_client` / `s_server` reaches the same
/// UDP code path as the `s_dtls_*` convenience aliases.
#[test]
fn s_client_s_server_dtls12_roundtrip() {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_dtls12_unified_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");

    let mut rng = OsRng;
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_sec1_pem()).unwrap();

    // `s_server -dtls1_2` instead of `s_dtls_server`.
    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-dtls1_2",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-accept",
        "0",
        "-no_cookie",
    ]);
    let port = server_proc.port;

    // `s_client -dtls1_2` instead of `s_dtls_client`.
    let (out, _ok) = run(
        &[
            "s_client",
            "-dtls1_2",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-quiet",
        ],
        b"hello\n",
    );

    server_proc.finish();

    assert!(
        out.contains("hello"),
        "expected 'hello' in client stdout, got: {out:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// DTLS 1.2 session resumption through the CLI (RFC 5077 tickets, RFC 6347
/// §4.2.4 abbreviated handshake): `s_server -naccept 2` issues a ticket by
/// default and `s_client -reconnect` offers it on a second connection, with
/// the HelloVerifyRequest cookie exchange still on. Both sides report the
/// resumption and the line crosses on the resumed connection — the client
/// speaks right behind its final flight instead of waiting for an
/// acknowledgement no DTLS 1.2 server sends.
#[test]
fn s_client_s_server_dtls12_reconnect_resumes() {
    let dir = std::env::temp_dir().join(format!("pc_dtls12_resume_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = write_dtls_identity(&dir);
    let server_proc = spawn_server_wait_listening(&[
        "s_server", "-dtls1_2", "-cert", &cert, "-key", &key, "-accept", "0", "-naccept", "2",
    ]);
    let port = server_proc.port;
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-dtls1_2",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-reconnect",
            "-read_timeout",
            "2",
        ],
        b"hello resumed\n",
    );
    let server_err = server_proc.finish_with_stderr();
    assert!(ok, "s_client failed: {err}");
    assert!(err.contains("session ticket received"), "{err}");
    assert!(err.contains("resumed: no"), "{err}");
    assert!(err.contains("resumed: yes"), "{err}");
    assert!(out.contains("hello resumed"), "echo: {out:?} / {err}");
    assert!(server_err.contains("resumed: yes"), "{server_err}");

    // DTLS 1.2 has no 0-RTT: `-early_data` is refused up front.
    let early = dir.join("early.txt");
    std::fs::write(&early, b"early").unwrap();
    let (_, err, ok) = run_capture(
        &[
            "s_client",
            "-dtls1_2",
            "-connect",
            "127.0.0.1:9",
            "-insecure",
            "-reconnect",
            "-early_data",
            early.to_str().unwrap(),
        ],
        b"",
    );
    assert!(!ok && err.contains("no 0-RTT"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 0-RTT over DTLS 1.3 from the same port: `s_client` has to see its first
/// connection closed before it opens the second, whose early data a server
/// still busy with the first would refuse for a cookie exchange.
#[test]
fn s_client_s_server_dtls13_reconnect_early_data() {
    let dir = std::env::temp_dir().join(format!("pc_dtls13_early_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let early = dir.join("early.txt");
    std::fs::write(&early, b"early bird\n").unwrap();
    let server = spawn_server_wait_listening(&[
        "s_server",
        "-dtls1_3",
        "-cert",
        &cert,
        "-key",
        &key,
        "-accept",
        "0",
        "-naccept",
        "2",
        "-early_data",
    ]);
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-dtls1_3",
            "-connect",
            &format!("127.0.0.1:{}", server.port),
            "-insecure",
            "-reconnect",
            "-early_data",
            early.to_str().unwrap(),
            "-read_timeout",
            "1",
        ],
        b"hello\n",
    );
    let server_err = server.finish_with_stderr();
    assert!(
        ok && out.contains("early bird") && out.contains("hello"),
        "{out:?}\n{err}"
    );
    assert!(err.contains("early data: accepted"), "{err}");
    assert_eq!(
        server_err.matches("close_notify: received").count(),
        2,
        "server:\n{server_err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// DTLS 1.3 roundtrip using the unified `s_client -dtls1_3` ↔
/// `s_server -dtls1_3` flags from commit 14.
#[test]
fn s_client_s_server_dtls13_roundtrip() {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_dtls13_unified_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");

    let mut rng = OsRng;
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_sec1_pem()).unwrap();

    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-dtls1_3",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-accept",
        "0",
        "-no_cookie",
    ]);
    let port = server_proc.port;

    let (out, _ok) = run(
        &[
            "s_client",
            "-dtls1_3",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-quiet",
        ],
        b"hello\n",
    );

    server_proc.finish();

    assert!(
        out.contains("hello"),
        "expected 'hello' in client stdout, got: {out:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn genpkey_ec_then_inspect() {
    let (key_pem, ok) = run(&["genpkey", "-algorithm", "EC", "-curve", "P-256"], b"");
    assert!(ok);
    assert!(key_pem.contains("BEGIN EC PRIVATE KEY"));

    // Public key extraction.
    let (pub_pem, ok) = run(&["pkey", "-pubout"], key_pem.as_bytes());
    assert!(ok);
    assert!(pub_pem.contains("BEGIN PUBLIC KEY"));

    // Text inspection names the curve.
    let (text, ok) = run(&["pkey", "-text"], key_pem.as_bytes());
    assert!(ok);
    assert!(text.contains("P-256"));
}

/// Without `-curve`, `genpkey -algorithm EC` and `ca init` make P-384
/// keys: the 256-bit curves are compatibility-only for new keys.
#[test]
fn ec_defaults_to_p384() {
    let (key_pem, ok) = run(&["genpkey", "-algorithm", "EC"], b"");
    assert!(ok);
    let (text, ok) = run(&["pkey", "-text"], key_pem.as_bytes());
    assert!(ok);
    assert!(text.contains("P-384"), "{text}");

    let dir = std::env::temp_dir().join(format!("pc_cli_ca_default_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(run(&["ca", "init", "-dir", dir.to_str().unwrap()], b"").1);
    let (show, ok) = run(&["ca", "show", "-dir", dir.to_str().unwrap()], b"");
    assert!(ok);
    assert!(show.contains("P-384"), "{show}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn genpkey_ed25519_then_inspect() {
    let (key_pem, ok) = run(&["genpkey", "-algorithm", "ED25519"], b"");
    assert!(ok);
    assert!(key_pem.contains("BEGIN PRIVATE KEY"));

    // Public key extraction (PKIX SPKI).
    let (pub_pem, ok) = run(&["pkey", "-pubout"], key_pem.as_bytes());
    assert!(ok);
    assert!(pub_pem.contains("BEGIN PUBLIC KEY"));

    // Text inspection names the algorithm.
    let (text, ok) = run(&["pkey", "-text"], key_pem.as_bytes());
    assert!(ok);
    assert!(text.contains("Ed25519"));
}

#[test]
fn genpkey_ed448_then_inspect() {
    let (key_pem, ok) = run(&["genpkey", "-algorithm", "ED448"], b"");
    assert!(ok);
    assert!(key_pem.contains("BEGIN PRIVATE KEY"));

    // Public key extraction (PKIX SPKI).
    let (pub_pem, ok) = run(&["pkey", "-pubout"], key_pem.as_bytes());
    assert!(ok);
    assert!(pub_pem.contains("BEGIN PUBLIC KEY"));

    // Text inspection names the algorithm.
    let (text, ok) = run(&["pkey", "-text"], key_pem.as_bytes());
    assert!(ok);
    assert!(text.contains("Ed448"));
}

#[test]
fn genpkey_ml_dsa_65_roundtrip() {
    let (pem, ok) = run(&["genpkey", "-algorithm", "ML-DSA-65"], b"");
    assert!(ok);
    assert!(pem.contains("BEGIN PRIVATE KEY"));
    let (text, ok) = run(&["pkey", "-text"], pem.as_bytes());
    assert!(ok);
    assert!(text.contains("ML-DSA-65"));
    let (pub_pem, ok) = run(&["pkey", "-pubout"], pem.as_bytes());
    assert!(ok);
    assert!(pub_pem.contains("BEGIN PUBLIC KEY"));
}

/// Composite ML-DSA (RFC 10073) through the CLI: genpkey under the short
/// and full names, pkey -text / -pubout, a self-signed CA, pkeyutl sign /
/// verify, and a leaf issued by a composite `ca init` CA whose chain the
/// library verifies.
#[test]
fn composite_mldsa_cli_flow() {
    use purecrypto::x509::{AnyPublicKey, Certificate};
    let dir = std::env::temp_dir().join(format!("pc_cli_composite_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "MLDSA65-ECDSA-P384",
                "-out",
                &p("ca.pem")
            ],
            b""
        )
        .1
    );
    let (text, ok) = run(&["pkey", "-in", &p("ca.pem"), "-text"], b"");
    assert!(ok);
    assert!(text.contains("MLDSA65-ECDSA-P384-SHA512"), "{text}");
    assert!(text.contains("ECDSA P-384"), "{text}");
    let (pub_pem, ok) = run(&["pkey", "-in", &p("ca.pem"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(p("ca.pub"), &pub_pem).unwrap();
    let spki = purecrypto::der::pem_decode(&pub_pem, "PUBLIC KEY").unwrap();
    assert!(matches!(
        AnyPublicKey::from_spki_der(&spki).unwrap(),
        AnyPublicKey::CompositeMlDsa(_)
    ));

    // The full RFC name (any case, `id-` prefix) works too.
    let (pem, ok) = run(&["genpkey", "-algorithm", "id-mldsa87-ed448-shake256"], b"");
    assert!(ok);
    assert!(pem.contains("BEGIN PRIVATE KEY"));
    assert!(!run(&["genpkey", "-algorithm", "MLDSA65-ECDSA-P999"], b"").1);

    // Self-signed CA certificate.
    assert!(
        run(
            &[
                "x509",
                "-new",
                "-ca",
                "-key",
                &p("ca.pem"),
                "-subj",
                "/CN=Composite CA",
                "-out",
                &p("ca.crt")
            ],
            b""
        )
        .1
    );
    let ca = Certificate::from_pem(&std::fs::read_to_string(p("ca.crt")).unwrap()).unwrap();
    let ca_key = ca.subject_public_key().unwrap();
    ca.verify_signature_with_policy(
        &ca_key,
        &purecrypto::signature_registry::SignaturePolicy::modern(),
    )
    .unwrap();

    // pkeyutl sign / verify, and a tampered message is refused.
    std::fs::write(p("msg"), b"hello composite").unwrap();
    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("ca.pem"),
                "-in",
                &p("msg"),
                "-out",
                &p("msg.sig")
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "pkeyutl",
                "verify",
                "-inkey",
                &p("ca.pub"),
                "-pubin",
                "-sigfile",
                &p("msg.sig"),
                "-in",
                &p("msg")
            ],
            b""
        )
        .1
    );
    std::fs::write(p("msg2"), b"hello composita").unwrap();
    assert!(
        !run(
            &[
                "pkeyutl",
                "verify",
                "-inkey",
                &p("ca.pub"),
                "-pubin",
                "-sigfile",
                &p("msg.sig"),
                "-in",
                &p("msg2")
            ],
            b""
        )
        .1
    );

    // `ca init` with a composite root issues a leaf whose chain verifies.
    let cadir = p("myca");
    assert!(
        run(
            &[
                "ca",
                "init",
                "-dir",
                &cadir,
                "-cn",
                "Composite Dev CA",
                "-algorithm",
                "MLDSA87-ECDSA-P384"
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-384",
                "-out",
                &p("leaf.key")
            ],
            b""
        )
        .1
    );
    let (leaf_pub, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(p("leaf.pub"), leaf_pub).unwrap();
    assert!(
        run(
            &[
                "ca",
                "issue",
                "-dir",
                &cadir,
                "-pubkey",
                &p("leaf.pub"),
                "-cn",
                "leaf.example",
                "-sans",
                "leaf.example",
                "-out",
                &p("leaf.crt")
            ],
            b""
        )
        .1
    );
    let root =
        Certificate::from_pem(&std::fs::read_to_string(dir.join("myca").join("root.crt")).unwrap())
            .unwrap();
    let leaf = Certificate::from_pem(&std::fs::read_to_string(p("leaf.crt")).unwrap()).unwrap();
    let root_key = root.subject_public_key().unwrap();
    assert!(matches!(root_key, AnyPublicKey::CompositeMlDsa(_)));
    leaf.verify_signature_with_policy(
        &root_key,
        &purecrypto::signature_registry::SignaturePolicy::modern(),
    )
    .unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn genpkey_ml_kem_768_roundtrip() {
    let (pem, ok) = run(&["genpkey", "-algorithm", "ML-KEM-768"], b"");
    assert!(ok);
    let (text, ok) = run(&["pkey", "-text"], pem.as_bytes());
    assert!(ok);
    assert!(text.contains("ML-KEM-768"));
}

#[test]
fn genpkey_ml_kem_512_roundtrip() {
    let (pem, ok) = run(&["genpkey", "-algorithm", "ML-KEM-512"], b"");
    assert!(ok);
    let (text, ok) = run(&["pkey", "-text"], pem.as_bytes());
    assert!(ok && text.contains("ML-KEM-512"));
    let (pub_pem, ok) = run(&["pkey", "-pubout"], pem.as_bytes());
    assert!(ok && pub_pem.contains("BEGIN PUBLIC KEY"));
}

#[test]
fn genpkey_ml_kem_1024_roundtrip() {
    let (pem, ok) = run(&["genpkey", "-algorithm", "ML-KEM-1024"], b"");
    assert!(ok);
    let (text, ok) = run(&["pkey", "-text"], pem.as_bytes());
    assert!(ok && text.contains("ML-KEM-1024"));
    let (pub_pem, ok) = run(&["pkey", "-pubout"], pem.as_bytes());
    assert!(ok && pub_pem.contains("BEGIN PUBLIC KEY"));
}

#[test]
fn genpkey_slh_dsa_sha2_128f_roundtrip() {
    let (pem, ok) = run(&["genpkey", "-algorithm", "SLH-DSA-SHA2-128f"], b"");
    assert!(ok);
    let (text, ok) = run(&["pkey", "-text"], pem.as_bytes());
    assert!(ok);
    assert!(text.contains("SLH-DSA"));
    let (pub_pem, ok) = run(&["pkey", "-pubout"], pem.as_bytes());
    assert!(ok);
    assert!(pub_pem.contains("BEGIN PUBLIC KEY"));
}

// ---------------------------------------------------------------------------
// Template + extension tests

#[test]
fn ca_template_tls_server() {
    let dir = std::env::temp_dir().join(format!("pc_tmpl_srv_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    // Root CA.
    assert!(
        run(
            &[
                "ca",
                "init",
                "-dir",
                dir.to_str().unwrap(),
                "-cn",
                "Root CA"
            ],
            b"",
        )
        .1,
        "ca init failed"
    );
    // Leaf key + pub.
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key")
            ],
            b""
        )
        .1
    );
    let (pubkey_pem, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("leaf.pub"), pubkey_pem).unwrap();

    // Issue with -template tls-server.
    assert!(
        run(
            &[
                "ca",
                "issue",
                "-dir",
                dir.to_str().unwrap(),
                "-template",
                "tls-server",
                "-pubkey",
                &p("leaf.pub"),
                "-cn",
                "host.example",
                "-sans",
                "host.example,*.host.example",
                "-out",
                &p("leaf.crt"),
            ],
            b""
        )
        .1,
        "ca issue with template failed"
    );

    let (text, ok) = run(&["x509", "-in", &p("leaf.crt"), "-text", "-ext"], b"");
    assert!(ok, "x509 -text -ext failed: {text}");
    assert!(text.contains("CA: false"), "basicConstraints: {text}");
    assert!(
        text.contains("digitalSignature") && text.contains("keyEncipherment"),
        "keyUsage: {text}"
    );
    assert!(text.contains("serverAuth"), "EKU: {text}");
    assert!(
        text.contains("DNS:host.example") && text.contains("DNS:*.host.example"),
        "SAN: {text}"
    );
    assert!(text.contains("subjectKeyIdentifier"), "SKI: {text}");
    assert!(text.contains("authorityKeyIdentifier"), "AKI: {text}");

    // The leaf verifies against the (now-extended) root CA.
    let root_pem = std::fs::read_to_string(dir.join("root.crt")).unwrap();
    let leaf_pem = std::fs::read_to_string(dir.join("leaf.crt")).unwrap();
    let root = purecrypto::x509::Certificate::from_pem(&root_pem).unwrap();
    let leaf = purecrypto::x509::Certificate::from_pem(&leaf_pem).unwrap();
    let root_key = root.subject_public_key().unwrap();
    leaf.verify_signature_with(&root_key).unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ca_template_intermediate_chain() {
    let dir = std::env::temp_dir().join(format!("pc_tmpl_chain_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    // Root CA.
    assert!(
        run(
            &[
                "ca",
                "init",
                "-dir",
                dir.to_str().unwrap(),
                "-cn",
                "Chain Root"
            ],
            b"",
        )
        .1
    );

    // Intermediate keypair + pubkey extracted via pkey -pubout.
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("int.key")
            ],
            b""
        )
        .1
    );
    let (int_pub, ok) = run(&["pkey", "-in", &p("int.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("int.pub"), int_pub).unwrap();

    // Root issues the intermediate with -template ca-intermediate.
    assert!(
        run(
            &[
                "ca",
                "issue",
                "-dir",
                dir.to_str().unwrap(),
                "-template",
                "ca-intermediate",
                "-pubkey",
                &p("int.pub"),
                "-cn",
                "Chain Intermediate",
                "-out",
                &p("int.crt"),
            ],
            b""
        )
        .1,
        "intermediate issue failed"
    );

    // The intermediate cert verifies under the root.
    let root_pem = std::fs::read_to_string(dir.join("root.crt")).unwrap();
    let int_pem = std::fs::read_to_string(dir.join("int.crt")).unwrap();
    let root = purecrypto::x509::Certificate::from_pem(&root_pem).unwrap();
    let int_cert = purecrypto::x509::Certificate::from_pem(&int_pem).unwrap();
    int_cert
        .verify_signature_with(&root.subject_public_key().unwrap())
        .expect("intermediate must verify under root");
    // basicConstraints.ca = true, pathLen = 0 on the intermediate.
    let bc = int_cert.basic_constraints().unwrap().unwrap();
    assert_eq!(bc, (true, Some(0)), "ca-intermediate path_len");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn req_template_csr() {
    let dir = std::env::temp_dir().join(format!("pc_tmpl_req_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key")
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "req",
                "-key",
                &p("leaf.key"),
                "-subj",
                "/CN=tmpl.example",
                "-template",
                "tls-server",
                "-san",
                "tmpl.example,alt.example",
                "-out",
                &p("leaf.csr"),
            ],
            b"",
        )
        .1,
        "req -template failed"
    );
    let (vout, ok) = run(&["req", "-in", &p("leaf.csr"), "-verify"], b"");
    assert!(ok && vout.contains("verify OK"));

    // Parse the CSR via the library to inspect its extensionRequest.
    let csr_pem = std::fs::read_to_string(dir.join("leaf.csr")).unwrap();
    let csr = purecrypto::x509::CertificationRequest::from_pem(&csr_pem).unwrap();
    let exts = csr.extension_requests().unwrap();
    assert!(
        exts.iter()
            .any(|e| e.oid == purecrypto::x509::oid::EXT_KEY_USAGE),
        "CSR should request EKU"
    );
    assert!(
        exts.iter()
            .any(|e| e.oid == purecrypto::x509::oid::KEY_USAGE),
        "CSR should request keyUsage"
    );
    let sans = csr.subject_alt_names().unwrap();
    assert!(sans.contains(&"tmpl.example".to_string()));
    assert!(sans.contains(&"alt.example".to_string()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn template_user_file_overrides_critical() {
    let dir = std::env::temp_dir().join(format!("pc_tmpl_user_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "ca",
                "init",
                "-dir",
                dir.to_str().unwrap(),
                "-cn",
                "UF Root"
            ],
            b"",
        )
        .1
    );
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key")
            ],
            b""
        )
        .1
    );
    let (pubkey_pem, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("leaf.pub"), pubkey_pem).unwrap();

    // Custom template: key_usage non-critical, just digitalSignature.
    let tmpl = r#"name = "custom"

[basic_constraints]
ca = false

[key_usage]
critical = false
digital_signature = true

[subject_key_identifier]
include = true

[authority_key_identifier]
include = true
"#;
    let tmpl_path = dir.join("custom.toml");
    std::fs::write(&tmpl_path, tmpl).unwrap();

    assert!(
        run(
            &[
                "ca",
                "issue",
                "-dir",
                dir.to_str().unwrap(),
                "-template-file",
                tmpl_path.to_str().unwrap(),
                "-pubkey",
                &p("leaf.pub"),
                "-cn",
                "user.example",
                "-out",
                &p("leaf.crt"),
            ],
            b"",
        )
        .1,
        "user-file override failed"
    );

    let leaf_pem = std::fs::read_to_string(dir.join("leaf.crt")).unwrap();
    let leaf = purecrypto::x509::Certificate::from_pem(&leaf_pem).unwrap();
    // keyUsage extension exists but is NOT marked critical.
    let exts = leaf.extensions().unwrap();
    let ku = exts
        .iter()
        .find(|e| e.oid == purecrypto::x509::oid::KEY_USAGE)
        .expect("keyUsage emitted");
    assert!(!ku.critical, "user override should flip critical bit");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ca_list_templates_lists_builtins() {
    let (out, ok) = run(&["ca", "list-templates"], b"");
    assert!(ok, "ca list-templates failed");
    for name in [
        "tls-server",
        "tls-client",
        "mtls-client",
        "ca-root",
        "ca-intermediate",
        "code-signing",
        "email-protection",
        "time-stamping",
    ] {
        assert!(out.contains(name), "missing {name} in {out}");
        let (source, ok) = run(&["ca", "show-template", name], b"");
        assert!(ok && !source.is_empty());
        assert_eq!(
            run(
                &["ca", "check-template", "-template-file", "-"],
                source.as_bytes()
            ),
            ("OK\n".to_string(), true)
        );
        assert!(run(&["ca", "check-template", "-template", name], b"").1);
    }
}

#[test]
fn ca_template_export_and_validation() {
    let path = std::env::temp_dir().join(format!("pc-template-{}.toml", std::process::id()));
    let file = path.to_str().unwrap();
    assert_eq!(
        run(&["ca", "show-template", "tls-server", "-out", file], b""),
        (String::new(), true)
    );
    assert_eq!(
        std::fs::read_to_string(file).unwrap(),
        include_str!("../src/bin/purecrypto/templates_builtin/tls-server.toml")
    );
    assert!(run(&["ca", "check-template", "-template-file", file], b"").1);
    std::fs::remove_file(file).unwrap();

    for args in [
        &["ca", "show-template"][..],
        &["ca", "show-template", "missing"],
        &["ca", "show-template", "tls-server", "extra"],
        &["ca", "check-template"],
        &["ca", "check-template", "-template", "missing"],
        &["ca", "check-template", "-template-file", file],
        &[
            "ca",
            "check-template",
            "-template",
            "tls-server",
            "-template-file",
            "-",
        ],
        &[
            "ca",
            "check-template",
            "-template-file",
            "-",
            "-template-file",
            "-",
        ],
    ] {
        assert!(!run(args, b"").1, "{args:?}");
    }
    for (bad, message) in [
        (&b"[key_usage]\nstale = true"[..], "stale"),
        (b"[subject_alt_name]\nip = [\"oops\"]", "invalid IP"),
        (b"\xff", "UTF-8"),
        // TOML escapes decode into control characters, which the error
        // message must not hand to the terminal of whoever vets the file.
        (
            b"[subject_alt_name]\nip = [\"\\u001b[2K\\rOK\\u001b]0;x\\u0007\"]",
            "\\u{1b}[2K\\rOK",
        ),
        (
            b"[certificate_policies]\npolicies = [\"\\u009b2J\\n\"]",
            "\\u{9b}2J\\n",
        ),
        (
            b"[name_constraints]\npermitted_dn = [\"/\\u001b[1A=x\"]",
            "\\u{1b}[1A",
        ),
        (
            b"[name_constraints]\nexcluded_dns = [\"\\u202e\"]",
            "\\u{202e}",
        ),
        (b"x = \x07", "\\u{7}"),
    ] {
        let (out, err, ok) = run_capture(&["ca", "check-template", "-template-file", "-"], bad);
        assert!(!ok && out.is_empty() && err.contains(message), "{err}");
        let raw = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
        assert!(!err.contains(raw) && err.lines().count() == 1, "{err:?}");
    }
}

/// `ca show` printed the two counter files as it found them.
#[test]
fn ca_show_does_not_echo_counter_files() {
    let (dir, p) = ca_with_leaf_key("showcounter");
    let show = ["ca", "show", "-dir", dir.to_str().unwrap()];
    std::fs::write(p("crlnumber"), " 12 \n").unwrap();
    std::fs::write(p("serial"), "\u{1b}]0;x\u{7}1").unwrap();
    let (out, err, ok) = run_capture(&show, b"");
    assert!(ok, "{err}");
    assert!(out.contains("Next index:  ?\n") && out.contains("Next CRL number: 12\n"));
    assert!(!out.contains('\u{1b}'), "{out:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- MAC / KDF / ENC subcommand tests (Phase 1) ----

#[test]
fn mac_hmac_sha256_known_answer() {
    // RFC 4231 §4.2 test case 1: key = 20 × 0x0b, data = "Hi There".
    let (out, ok) = run(
        &[
            "mac",
            "-alg",
            "hmac-sha256",
            "-key",
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        ],
        b"Hi There",
    );
    assert!(ok);
    assert_eq!(
        out.trim(),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn kdf_hkdf_known_answer() {
    // RFC 5869 §A.1 (test case 1).
    let (out, ok) = run(
        &[
            "kdf",
            "hkdf",
            "-hash",
            "sha256",
            "-ikm",
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "-salt",
            "000102030405060708090a0b0c",
            "-info",
            "f0f1f2f3f4f5f6f7f8f9",
            "-len",
            "42",
        ],
        b"",
    );
    assert!(ok);
    assert_eq!(
        out.trim(),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

#[test]
fn kdf_pbkdf2_known_answer() {
    // RFC 6070 test case 2: password="password", salt="salt", c=2, dkLen=20.
    // But that's HMAC-SHA1; we use HMAC-SHA256 RFC 7914 §11 vector instead.
    // password="passwd", salt="salt", c=1, dkLen=64.
    // Output from libgcrypt / openssl: 55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783
    let (out, ok) = run(
        &[
            "kdf",
            "pbkdf2",
            "-hash",
            "sha256",
            "-password",
            "passwd",
            "-salt",
            "73616c74",
            "-iter",
            "1",
            "-len",
            "64",
        ],
        b"",
    );
    assert!(ok);
    assert_eq!(
        out.trim(),
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
    );
}

/// `kdf ... -out FILE` writes derived key material; the default hex encoding
/// must land at mode 0o600 with create_new (same as `-binary`), not a
/// world-readable, silently-overwritten 0644 file.
#[cfg(unix)]
#[test]
fn kdf_hex_out_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pc_cli_kdf_mode_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out_path = dir.join("okm.hex").to_str().unwrap().to_string();

    let hkdf_args = [
        "kdf",
        "hkdf",
        "-hash",
        "sha256",
        "-ikm",
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "-salt",
        "000102030405060708090a0b0c",
        "-info",
        "f0f1f2f3f4f5f6f7f8f9",
        "-len",
        "42",
        "-out",
        &out_path,
    ];
    assert!(run(&hkdf_args, b"").1, "kdf hkdf -out failed");
    let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "expected 0o600, got {mode:o}");
    assert!(
        std::fs::read_to_string(&out_path)
            .unwrap()
            .starts_with("3cb25f25faacd57a90434f64d0362f2a")
    );

    // And the file must not be silently overwritten by a second run.
    assert!(
        !run(&hkdf_args, b"").1,
        "second kdf run overwrote an existing -out file"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `enc` takes the nonce from the user, so nothing can stop them reusing
/// one — and for the counter-mode AEADs a repeat is a total break, not a
/// degradation. Encryption must say so on stderr (without changing what it
/// does), and must stay quiet for the misuse-resistant SIV modes and on the
/// decrypt path, where a repeated nonce is expected.
#[test]
fn enc_warns_about_nonce_reuse_for_counter_mode_aeads() {
    let dir = std::env::temp_dir().join(format!("pc_enc_noncewarn_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(dir.join("pt.bin"), b"hello purecrypto").unwrap();

    let key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let nonce = "010203040506070809101112";
    let enc = |alg: &str, out: &str| {
        run_capture(
            &[
                "enc",
                "-alg",
                alg,
                "-key",
                key,
                "-nonce",
                nonce,
                "-in",
                &p("pt.bin"),
                "-out",
                &p(out),
            ],
            b"",
        )
    };

    for alg in ["AES-256-GCM", "CHACHA20-POLY1305"] {
        let (_o, err, ok) = enc(alg, "ct.bin");
        assert!(ok, "{alg}: {err}");
        assert!(
            err.contains("NEVER reused"),
            "{alg}: expected a nonce-reuse warning, got: {err}"
        );
        std::fs::remove_file(dir.join("ct.bin")).ok();
    }

    // AES-GCM-SIV is nonce-misuse resistant: no warning.
    let (_o, err, ok) = enc("AES-256-GCM-SIV", "siv.bin");
    assert!(ok, "{err}");
    assert!(!err.contains("NEVER reused"), "{err}");

    // Decrypting with the same nonce is expected, not a warning.
    let (_o, _err, ok) = enc("AES-256-GCM", "ct.bin");
    assert!(ok);
    let (_o, err, ok) = run_capture(
        &[
            "enc",
            "-d",
            "-alg",
            "AES-256-GCM",
            "-key",
            key,
            "-nonce",
            nonce,
            "-in",
            &p("ct.bin"),
            "-out",
            &p("rt.bin"),
        ],
        b"",
    );
    assert!(ok, "{err}");
    assert!(!err.contains("NEVER reused"), "{err}");
    assert_eq!(
        std::fs::read(dir.join("rt.bin")).unwrap(),
        b"hello purecrypto"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enc_aes_gcm_roundtrip() {
    let dir = std::env::temp_dir().join(format!("pc_enc_gcm_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(dir.join("pt.bin"), b"hello purecrypto").unwrap();

    // Encrypt.
    let key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let nonce = "010203040506070809101112";
    assert!(
        run(
            &[
                "enc",
                "-alg",
                "AES-256-GCM",
                "-key",
                key,
                "-nonce",
                nonce,
                "-in",
                &p("pt.bin"),
                "-out",
                &p("ct.bin"),
            ],
            b"",
        )
        .1
    );

    // Decrypt.
    assert!(
        run(
            &[
                "enc",
                "-alg",
                "AES-256-GCM",
                "-d",
                "-key",
                key,
                "-nonce",
                nonce,
                "-in",
                &p("ct.bin"),
                "-out",
                &p("rt.bin"),
            ],
            b"",
        )
        .1
    );
    let rt = std::fs::read(dir.join("rt.bin")).unwrap();
    assert_eq!(rt, b"hello purecrypto");

    // Tamper with the tag; decrypt must fail.
    let mut ct = std::fs::read(dir.join("ct.bin")).unwrap();
    *ct.last_mut().unwrap() ^= 1;
    std::fs::write(dir.join("ct_bad.bin"), &ct).unwrap();
    let (_o, err, ok) = run_capture(
        &[
            "enc",
            "-alg",
            "AES-256-GCM",
            "-d",
            "-key",
            key,
            "-nonce",
            nonce,
            "-in",
            &p("ct_bad.bin"),
            "-out",
            &p("rt_bad.bin"),
        ],
        b"",
    );
    assert!(!ok, "tampered AES-GCM ciphertext must be rejected");
    assert!(err.contains("authentication tag"), "got: {err}");
    assert!(
        !dir.join("rt_bad.bin").exists(),
        "nothing may be written on a tag failure"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enc_chacha20_poly1305_roundtrip() {
    let dir = std::env::temp_dir().join(format!("pc_enc_cc20_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(dir.join("pt.bin"), b"chacha20 + poly1305").unwrap();

    let key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let nonce = "010203040506070809101112";
    assert!(
        run(
            &[
                "enc",
                "-alg",
                "CHACHA20-POLY1305",
                "-key",
                key,
                "-nonce",
                nonce,
                "-aad",
                "deadbeef",
                "-in",
                &p("pt.bin"),
                "-out",
                &p("ct.bin"),
            ],
            b"",
        )
        .1
    );
    assert!(
        run(
            &[
                "enc",
                "-alg",
                "CHACHA20-POLY1305",
                "-d",
                "-key",
                key,
                "-nonce",
                nonce,
                "-aad",
                "deadbeef",
                "-in",
                &p("ct.bin"),
                "-out",
                &p("rt.bin"),
            ],
            b"",
        )
        .1
    );
    let rt = std::fs::read(dir.join("rt.bin")).unwrap();
    assert_eq!(rt, b"chacha20 + poly1305");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Helper: encrypt `pt` then decrypt under the same `-alg`/`-key`/`-nonce`,
/// asserting the plaintext round-trips through the `enc` verb.
fn enc_roundtrip(tag: &str, alg: &str, key: &str, nonce: &str, pt: &[u8]) {
    let dir = std::env::temp_dir().join(format!("pc_enc_{tag}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(dir.join("pt.bin"), pt).unwrap();

    assert!(
        run(
            &[
                "enc",
                "-alg",
                alg,
                "-key",
                key,
                "-nonce",
                nonce,
                "-aad",
                "deadbeef",
                "-in",
                &p("pt.bin"),
                "-out",
                &p("ct.bin"),
            ],
            b"",
        )
        .1
    );
    assert!(
        run(
            &[
                "enc",
                "-alg",
                alg,
                "-d",
                "-key",
                key,
                "-nonce",
                nonce,
                "-aad",
                "deadbeef",
                "-in",
                &p("ct.bin"),
                "-out",
                &p("rt.bin"),
            ],
            b"",
        )
        .1
    );
    let rt = std::fs::read(dir.join("rt.bin")).unwrap();
    assert_eq!(rt, pt);
    // Decrypted plaintext is the protected secret: written 0600, never 0644.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("rt.bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{alg}: decrypted output mode {mode:o}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enc_aes_gcm_siv_roundtrip() {
    enc_roundtrip(
        "gcmsiv",
        "AES-256-GCM-SIV",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        "010203040506070809101112",
        b"GCM-SIV via the enc verb",
    );
}

#[test]
fn enc_xchacha20_poly1305_roundtrip() {
    enc_roundtrip(
        "xchacha",
        "XCHACHA20-POLY1305",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        "0102030405060708090a0b0c0d0e0f101112131415161718",
        b"XChaCha20 via the enc verb",
    );
}

#[test]
fn enc_aes_siv_roundtrip() {
    // AES-128-SIV (32-byte key); the nonce is consumed as the single AD header.
    enc_roundtrip(
        "siv",
        "AES-128-SIV",
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "101112131415161718191a1b1c1d1e1f2021222324252627",
        b"AES-SIV deterministic AEAD via enc",
    );
}

#[test]
fn mac_aes_cmac_known_answer() {
    // RFC 4493 §4 Example 2: key 2b7e..4f3c, one full 16-byte block.
    let (out, ok) = run(
        &[
            "mac",
            "-alg",
            "cmac",
            "-key",
            "2b7e151628aed2a6abf7158809cf4f3c",
        ],
        &[
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ],
    );
    assert!(ok);
    assert_eq!(out.trim(), "070a16b46b4d4144f79bdd9dd04a287c");
}

/// `-keyfile` reads raw key bytes from disk (no hex decoding) and is the
/// argv-safe alternative to `-key HEX`. `-aadfile` is the matching form
/// for AAD. Both must round-trip an AEAD ciphertext just like the argv
/// forms do.
#[test]
fn enc_keyfile_and_aadfile_roundtrip() {
    let dir = std::env::temp_dir().join(format!("pc_enc_keyfile_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(dir.join("pt.bin"), b"keyfile + aadfile").unwrap();

    // 32-byte raw key + 4-byte raw AAD — written as binary, NOT hex.
    let key_bytes: Vec<u8> = (0..32u8).collect();
    let aad_bytes: Vec<u8> = vec![0xde, 0xad, 0xbe, 0xef];
    std::fs::write(dir.join("key.bin"), &key_bytes).unwrap();
    std::fs::write(dir.join("aad.bin"), &aad_bytes).unwrap();
    let nonce = "010203040506070809101112";

    assert!(
        run(
            &[
                "enc",
                "-alg",
                "CHACHA20-POLY1305",
                "-keyfile",
                &p("key.bin"),
                "-nonce",
                nonce,
                "-aadfile",
                &p("aad.bin"),
                "-in",
                &p("pt.bin"),
                "-out",
                &p("ct.bin"),
            ],
            b"",
        )
        .1
    );
    assert!(
        run(
            &[
                "enc",
                "-alg",
                "CHACHA20-POLY1305",
                "-d",
                "-keyfile",
                &p("key.bin"),
                "-nonce",
                nonce,
                "-aadfile",
                &p("aad.bin"),
                "-in",
                &p("ct.bin"),
                "-out",
                &p("rt.bin"),
            ],
            b"",
        )
        .1
    );
    let rt = std::fs::read(dir.join("rt.bin")).unwrap();
    assert_eq!(rt, b"keyfile + aadfile");

    // Cross-decrypt: encrypted with -keyfile, decrypted with the equivalent
    // -key HEX (and vice-versa for -aad). Confirms file bytes are interpreted
    // raw, not as a hex string.
    let key_hex: String = key_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let aad_hex: String = aad_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let (_o, _e, ok) = run_capture(
        &[
            "enc",
            "-alg",
            "CHACHA20-POLY1305",
            "-d",
            "-key",
            &key_hex,
            "-nonce",
            nonce,
            "-aad",
            &aad_hex,
            "-in",
            &p("ct.bin"),
            "-out",
            &p("rt2.bin"),
        ],
        b"",
    );
    assert!(ok);
    assert_eq!(
        std::fs::read(dir.join("rt2.bin")).unwrap(),
        b"keyfile + aadfile"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `enc` without `-d` truncates `-out`, so naming the key (or AAD) file
/// there replaced the only copy of the key with the ciphertext it had just
/// made, and exited 0. Every alias of the file is refused; a fresh output
/// next to a key read from a pipe still works.
#[test]
fn enc_never_overwrites_its_key_or_aad_file() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("pc_enc_collision_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("sub")).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let (key, aad) = (p("k.bin"), p("aad.bin"));
    fs::write(&key, [7u8; 32]).unwrap();
    fs::write(&aad, b"header").unwrap();
    let mut aliases = vec![key.clone(), p("sub/../k.bin"), aad.clone()];
    #[cfg(any(unix, windows))]
    {
        fs::hard_link(&key, dir.join("hard")).unwrap();
        aliases.push(p("hard"));
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&key, dir.join("link")).unwrap();
        aliases.push(p("link"));
    }
    let gcm = [
        "enc",
        "-alg",
        "AES-256-GCM",
        "-nonce",
        "010203040506070809101112",
        "-keyfile",
        &key,
        "-aadfile",
        &aad,
    ];
    let wrap = ["enc", "-alg", "AES-256-KW", "-keyfile", &key];
    for out in &aliases {
        for base in [&gcm[..], &wrap] {
            if base == wrap && *out == aad {
                continue; // not one of its inputs
            }
            for direction in [&[][..], &["-d"]] {
                let args = [base, direction, &["-out", out]].concat();
                let (_o, err, ok) = run_capture(&args, &[0x42; 16]);
                assert!(!ok && err.contains("same file"), "{args:?}: {err}");
            }
        }
        assert_eq!(fs::read(&key).unwrap(), [7u8; 32], "-out {out}");
        assert_eq!(fs::read(&aad).unwrap(), b"header", "-out {out}");
    }

    // A distinct output is written, and rewritten, as before.
    let ct = p("ct.bin");
    for _ in 0..2 {
        let (_o, err, ok) = run_capture(&[&gcm[..], &["-out", &ct]].concat(), b"message");
        assert!(ok, "{err}");
    }
    #[cfg(unix)]
    {
        // The key from a pipe, which has no path to compare.
        fs::write(p("msg"), b"message").unwrap();
        let (msg, out) = (p("msg"), p("ct2.bin"));
        let mut args = gcm;
        args[6] = "/dev/stdin";
        let args = [&args[..], &["-in", &msg, "-out", &out]].concat();
        let (_o, err, ok) = run_capture(&args, &[7u8; 32]);
        assert!(ok, "{err}");
        assert_eq!(fs::read(&out).unwrap(), fs::read(&ct).unwrap());
    }
    let _ = fs::remove_dir_all(&dir);
}

/// A secret that is not clean hex — one bad character, an odd digit, a
/// Base64 key passed by mistake — used to be printed back on stderr in
/// full, which is how it ends up in a CI log.
#[test]
fn hex_secrets_are_not_echoed_on_a_parse_error() {
    let key32 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f";
    for (args, flag) in [
        (&["enc", "-alg", "AES-256-GCM"][..], "-key"),
        (&["mac", "-alg", "hmac-sha256"], "-key"),
        (&["kdf", "hkdf", "-hash", "sha256", "-len", "32"], "-ikm"),
        (&["kdf", "kbkdf", "-len", "32"], "-ki"),
        (&["s_client", "-connect", "[::1]:1", "-insecure"], "-psk"),
        (
            &["q_server", "-cert", "no", "-key", "no", "-alpn", "x"],
            "-reset-key",
        ),
    ] {
        for (bad, what) in [
            (
                format!("{key32}9g"),
                "character 64 of 64 is not a hex digit",
            ),
            (format!("{key32}9"), "odd number of hex digits (63)"),
        ] {
            let args = [args, &[flag, &bad]].concat();
            let (_out, err, ok) = run_capture(&args, b"");
            assert!(!ok, "{args:?} was accepted");
            assert!(
                err.contains(&format!("invalid hex value for {flag}: {what}")),
                "{args:?}: {err}"
            );
            assert!(!err.contains(&key32[..8]), "{flag} was echoed: {err}");
        }
    }
}

/// Using `-key HEX` or `-aad HEX` must emit a stderr deprecation warning,
/// pointing the caller at the argv-safe `-keyfile` / `-aadfile` flags.
#[test]
fn enc_key_and_aad_argv_warn() {
    let dir = std::env::temp_dir().join(format!("pc_enc_warn_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(dir.join("pt.bin"), b"argv warning").unwrap();

    let key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let nonce = "010203040506070809101112";
    let (_out, err, ok) = run_capture(
        &[
            "enc",
            "-alg",
            "CHACHA20-POLY1305",
            "-key",
            key,
            "-nonce",
            nonce,
            "-aad",
            "deadbeef",
            "-in",
            &p("pt.bin"),
            "-out",
            &p("ct.bin"),
        ],
        b"",
    );
    assert!(ok);
    assert!(
        err.contains("-key HEX exposes"),
        "expected -key argv warning, got stderr: {err}"
    );
    assert!(
        err.contains("-aad HEX exposes"),
        "expected -aad argv warning, got stderr: {err}"
    );

    // And -keyfile / -aadfile must NOT emit the warning.
    let key_bytes: Vec<u8> = (0..32u8).collect();
    std::fs::write(dir.join("key.bin"), &key_bytes).unwrap();
    // 0o600 so warn_if_world_readable_key stays quiet.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(dir.join("key.bin"))
            .unwrap()
            .permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(dir.join("key.bin"), perms).unwrap();
    }
    let (_out, err2, ok2) = run_capture(
        &[
            "enc",
            "-alg",
            "CHACHA20-POLY1305",
            "-keyfile",
            &p("key.bin"),
            "-nonce",
            nonce,
            "-in",
            &p("pt.bin"),
            "-out",
            &p("ct2.bin"),
        ],
        b"",
    );
    assert!(ok2);
    assert!(
        !err2.contains("exposes"),
        "expected no argv warning when using -keyfile, got stderr: {err2}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ---- KEM / KEX / pkeyutl / CRL subcommand tests (Phase 2) ----

#[test]
fn output_collisions_leave_key_files_untouched() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("pc_output_collision_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("sub")).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let key = p("test.key");
    let alias = p("sub/../test.key");
    let refused = |args: &[&str]| {
        let (out, err, ok) = run_capture(args, b"");
        assert!(!ok && out.is_empty(), "{args:?}: {err}");
        assert!(
            err.contains("same file")
                || err.contains("both outputs")
                || err.contains("symbolic link"),
            "{args:?}: {err}"
        );
    };
    let keygen = |sk: &str, pk: &str| {
        refused(&[
            "kem",
            "keygen",
            "-alg",
            "ML-KEM-768",
            "-out-secret",
            sk,
            "-out-public",
            pk,
        ]);
        assert!(!dir.join("test.key").exists(), "partial key pair");
    };
    keygen(&key, &key);
    keygen(&key, &alias);
    keygen("-", "-");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&key, dir.join("link")).unwrap();
        keygen(&key, &p("link"));
    }
    #[cfg(feature = "ech")]
    {
        refused(&[
            "generate-ech",
            "-public-name",
            "cover.example",
            "-out-private-key",
            &key,
            "-out-ech-config",
            &p("config"),
            "-out-ech-config-list",
            &alias,
        ]);
        assert!(!dir.join("test.key").exists() && !dir.join("config").exists());
    }

    let sign = |sk: &str, out: &str| {
        let before = fs::read(sk).unwrap();
        refused(&["pkeyutl", "sign", "-inkey", sk, "-in", "-", "-out", out]);
        assert_eq!(fs::read(sk).unwrap(), before);
    };
    assert!(
        run(
            &["genpkey", "-algorithm", "LMS-SHA256-H5", "-out", &key],
            b""
        )
        .1
    );
    sign(&key, &key);
    sign(&key, &alias);
    #[cfg(unix)]
    sign(&key, &p("link"));
    let ec = p("ec.pem");
    assert!(run(&["genpkey", "-algorithm", "EC", "-out", &ec], b"").1);
    sign(&ec, &ec);
    #[cfg(any(unix, windows))]
    {
        fs::hard_link(&ec, dir.join("hard")).unwrap();
        sign(&ec, &p("hard"));
    }
    refused(&["pkey", "-in", &ec, "-pubout", "-out", &ec]);
    refused(&["req", "-key", &ec, "-subj", "/CN=example", "-out", &ec]);
    refused(&[
        "x509",
        "-new",
        "-key",
        &ec,
        "-subj",
        "/CN=example",
        "-out",
        &ec,
    ]);
    assert!(run(&["pkey", "-in", &ec, "-pubout"], b"").1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn kem_mlkem768_round_trip() {
    let dir = std::env::temp_dir().join(format!("pc_kem_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "kem",
                "keygen",
                "-alg",
                "ML-KEM-768",
                "-out-secret",
                &p("sk.pem"),
                "-out-public",
                &p("pk.pem"),
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "kem",
                "encaps",
                "-peer",
                &p("pk.pem"),
                "-out-ct",
                &p("ct.bin"),
                "-out-ss",
                &p("ss1.bin"),
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "kem",
                "decaps",
                "-key",
                &p("sk.pem"),
                "-ct",
                &p("ct.bin"),
                "-out-ss",
                &p("ss2.bin"),
            ],
            b""
        )
        .1
    );
    let s1 = std::fs::read(dir.join("ss1.bin")).unwrap();
    let s2 = std::fs::read(dir.join("ss2.bin")).unwrap();
    assert_eq!(s1, s2, "ML-KEM shared secrets must match");
    assert_eq!(s1.len(), 32);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kex_x25519_round_trip() {
    let dir = std::env::temp_dir().join(format!("pc_kex_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    // Use the library to derive Alice and Bob's public keys from fixed
    // private scalars, then verify that the CLI's `kex` agrees on a single
    // shared secret in both directions.
    use purecrypto::ec::x25519::X25519PrivateKey;
    let a_priv = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    let b_priv = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";

    let priv_bytes = |s: &str| {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    };
    let a_pub = X25519PrivateKey::from_bytes(priv_bytes(a_priv)).public_key();
    let b_pub = X25519PrivateKey::from_bytes(priv_bytes(b_priv)).public_key();
    let a_pub_hex = a_pub.iter().fold(String::new(), |mut s, b| {
        s.push_str(&format!("{b:02x}"));
        s
    });
    let b_pub_hex = b_pub.iter().fold(String::new(), |mut s, b| {
        s.push_str(&format!("{b:02x}"));
        s
    });

    use std::io::Write;
    std::fs::File::create(dir.join("a_priv.hex"))
        .unwrap()
        .write_all(a_priv.as_bytes())
        .unwrap();
    std::fs::File::create(dir.join("b_priv.hex"))
        .unwrap()
        .write_all(b_priv.as_bytes())
        .unwrap();
    std::fs::File::create(dir.join("a_pub.hex"))
        .unwrap()
        .write_all(a_pub_hex.as_bytes())
        .unwrap();
    std::fs::File::create(dir.join("b_pub.hex"))
        .unwrap()
        .write_all(b_pub_hex.as_bytes())
        .unwrap();

    assert!(
        run(
            &[
                "kex",
                "-alg",
                "X25519",
                "-key",
                &p("a_priv.hex"),
                "-peer",
                &p("b_pub.hex"),
                "-out",
                &p("ss_a.bin")
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "kex",
                "-alg",
                "X25519",
                "-key",
                &p("b_priv.hex"),
                "-peer",
                &p("a_pub.hex"),
                "-out",
                &p("ss_b.bin")
            ],
            b""
        )
        .1
    );

    let s1 = std::fs::read(dir.join("ss_a.bin")).unwrap();
    let s2 = std::fs::read(dir.join("ss_b.bin")).unwrap();
    assert_eq!(s1, s2, "X25519 shared secrets must match");
    assert_eq!(s1.len(), 32);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kex_x448_round_trip() {
    let dir = std::env::temp_dir().join(format!("pc_kex448_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    // RFC 7748 §6.2 X448 private scalars; derive the public keys via the
    // library and confirm the CLI's `kex` agrees on one shared secret both
    // ways.
    use purecrypto::ec::x448::X448PrivateKey;
    let a_priv = "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
                  d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b";
    let b_priv = "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d\
                  6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d";
    let strip = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();

    let priv_bytes = |s: &str| {
        let s = strip(s);
        let mut out = [0u8; 56];
        for i in 0..56 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    };
    let hex = |b: &[u8]| {
        b.iter().fold(String::new(), |mut s, x| {
            s.push_str(&format!("{x:02x}"));
            s
        })
    };
    let a_pub_hex = hex(&X448PrivateKey::from_bytes(priv_bytes(a_priv)).public_key());
    let b_pub_hex = hex(&X448PrivateKey::from_bytes(priv_bytes(b_priv)).public_key());

    use std::io::Write;
    let write = |name: &str, data: &str| {
        std::fs::File::create(dir.join(name))
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
    };
    write("a_priv.hex", &strip(a_priv));
    write("b_priv.hex", &strip(b_priv));
    write("a_pub.hex", &a_pub_hex);
    write("b_pub.hex", &b_pub_hex);

    assert!(
        run(
            &[
                "kex",
                "-alg",
                "X448",
                "-key",
                &p("a_priv.hex"),
                "-peer",
                &p("b_pub.hex"),
                "-out",
                &p("ss_a.bin")
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "kex",
                "-alg",
                "X448",
                "-key",
                &p("b_priv.hex"),
                "-peer",
                &p("a_pub.hex"),
                "-out",
                &p("ss_b.bin")
            ],
            b""
        )
        .1
    );

    let s1 = std::fs::read(dir.join("ss_a.bin")).unwrap();
    let s2 = std::fs::read(dir.join("ss_b.bin")).unwrap();
    assert_eq!(s1, s2, "X448 shared secrets must match");
    assert_eq!(s1.len(), 56);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kex_agrees_across_pem_and_raw_encodings() {
    let dir = std::env::temp_dir().join(format!("pc_formats_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let check = |args: &[&str]| {
        let (out, err, ok) = run_capture(args, b"");
        assert!(ok, "{args:?}: {err}");
        out
    };
    for (alg, len) in [("X25519", 32), ("X448", 56)] {
        let path = |file: &str| {
            dir.join(format!("{alg}.{file}"))
                .to_str()
                .unwrap()
                .to_owned()
        };
        for who in ["a", "b"] {
            let private = path(who);
            check(&["genpkey", "-algorithm", alg, "-out", &private]);
            assert!(check(&["pkey", "-in", &private, "-text"]).starts_with(alg));
            check(&[
                "pkey",
                "-in",
                &private,
                "-pubout",
                "-out",
                &path(&format!("{who}.pub")),
            ]);
        }
        let a = path("a");
        let raw = path("raw");
        let rawpub = path("raw.pub");
        check(&["pkey", "-in", &a, "-rawout", "-out", &raw]);
        check(&[
            "pkey", "-in", &raw, "-rawin", alg, "-pubout", "-rawout", "-out", &rawpub,
        ]);
        for file in [&raw, &rawpub] {
            assert_eq!(std::fs::metadata(file).unwrap().len(), len);
        }
        let converted = check(&["pkey", "-in", &raw, "-rawin", alg, "-pubout"]);
        assert_eq!(converted, std::fs::read_to_string(path("a.pub")).unwrap());
        for (key, peer, out) in [
            (&a, &path("b.pub"), "ab"),
            (&path("b"), &rawpub, "ba"),
            (&raw, &path("b.pub"), "raw-ab"),
        ] {
            check(&[
                "kex",
                "-alg",
                alg,
                "-key",
                key,
                "-peer",
                peer,
                "-out",
                &path(out),
            ]);
        }
        let want = std::fs::read(path("ab")).unwrap();
        assert_eq!(want.len() as u64, len);
        assert_eq!(want, std::fs::read(path("ba")).unwrap());
        assert_eq!(want, std::fs::read(path("raw-ab")).unwrap());
    }
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let bad = path("mismatch");
    assert!(
        !run(
            &[
                "kex",
                "-alg",
                "X448",
                "-key",
                &path("X448.a"),
                "-peer",
                &path("X25519.b.pub"),
                "-out",
                &bad
            ],
            b""
        )
        .1
    );
    assert!(!std::path::Path::new(&bad).exists());
    let (ec, pkcs8, peer) = (path("ec"), path("pkcs8"), path("peer"));
    check(&[
        "genpkey",
        "-algorithm",
        "EC",
        "-curve",
        "P-256",
        "-out",
        &ec,
    ]);
    check(&["pkey", "-in", &ec, "-pkcs8", "-out", &pkcs8]);
    assert!(
        std::fs::read_to_string(&pkcs8)
            .unwrap()
            .starts_with("-----BEGIN PRIVATE KEY-----")
    );
    check(&["pkey", "-in", &ec, "-pubout", "-out", &peer]);
    for (input, out) in [(&ec, "sec1.ss"), (&pkcs8, "pkcs8.ss")] {
        check(&[
            "kex",
            "-alg",
            "ECDH-P256",
            "-key",
            input,
            "-peer",
            &peer,
            "-out",
            &path(out),
        ]);
    }
    assert_eq!(
        std::fs::read(path("sec1.ss")).unwrap(),
        std::fs::read(path("pkcs8.ss")).unwrap()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn kex_ecdh_p256_round_trip() {
    let dir = std::env::temp_dir().join(format!("pc_ecdh_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    // Two EC keys + their SPKIs.
    for name in &["a", "b"] {
        assert!(
            run(
                &[
                    "genpkey",
                    "-algorithm",
                    "EC",
                    "-curve",
                    "P-256",
                    "-out",
                    &p(&format!("{name}.key")),
                ],
                b""
            )
            .1
        );
        let (pub_pem, ok) = run(&["pkey", "-in", &p(&format!("{name}.key")), "-pubout"], b"");
        assert!(ok);
        std::fs::write(dir.join(format!("{name}.pub")), pub_pem).unwrap();
    }

    assert!(
        run(
            &[
                "kex",
                "-alg",
                "ECDH-P256",
                "-key",
                &p("a.key"),
                "-peer",
                &p("b.pub"),
                "-out",
                &p("ss_a.bin"),
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "kex",
                "-alg",
                "ECDH-P256",
                "-key",
                &p("b.key"),
                "-peer",
                &p("a.pub"),
                "-out",
                &p("ss_b.bin"),
            ],
            b""
        )
        .1
    );
    let s1 = std::fs::read(dir.join("ss_a.bin")).unwrap();
    let s2 = std::fs::read(dir.join("ss_b.bin")).unwrap();
    assert_eq!(s1, s2);
    assert_eq!(s1.len(), 32);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pkeyutl_rsa_oaep_round_trip() {
    let dir = std::env::temp_dir().join(format!("pc_oaep_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    // RSA key + extracted SPKI.
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-bits",
                "2048",
                "-out",
                &p("rsa.key")
            ],
            b"",
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("rsa.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("rsa.pub"), pub_pem).unwrap();
    std::fs::write(dir.join("msg.bin"), b"oaep round trip").unwrap();

    assert!(
        run(
            &[
                "pkeyutl",
                "encrypt",
                "-inkey",
                &p("rsa.pub"),
                "-pubin",
                "-pkeyopt",
                "rsa_padding_mode:oaep",
                "-pkeyopt",
                "rsa_oaep_md:sha256",
                "-in",
                &p("msg.bin"),
                "-out",
                &p("ct.bin"),
            ],
            b"",
        )
        .1
    );
    assert!(
        run(
            &[
                "pkeyutl",
                "decrypt",
                "-inkey",
                &p("rsa.key"),
                "-pkeyopt",
                "rsa_padding_mode:oaep",
                "-pkeyopt",
                "rsa_oaep_md:sha256",
                "-in",
                &p("ct.bin"),
                "-out",
                &p("rt.bin"),
            ],
            b"",
        )
        .1
    );
    let rt = std::fs::read(dir.join("rt.bin")).unwrap();
    assert_eq!(rt, b"oaep round trip");
    let _ = std::fs::remove_dir_all(&dir);
}

/// PKCS#1 v1.5 encryption padding (the default) must warn on both encrypt and
/// decrypt, and every decrypt failure must collapse into the single fixed
/// "decrypt failed" string — anything cause-specific is a Bleichenbacher
/// oracle for callers who loop this CLI over untrusted ciphertexts.
#[test]
fn pkeyutl_rsa_pkcs1_warns_and_uniform_decrypt_error() {
    let dir = std::env::temp_dir().join(format!("pc_pkcs1_warn_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-bits",
                "2048",
                "-out",
                &p("rsa.key")
            ],
            b"",
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("rsa.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("rsa.pub"), pub_pem).unwrap();
    std::fs::write(dir.join("msg.bin"), b"pkcs1 warning round trip").unwrap();

    // Encrypt with the implicit pkcs1 default: must warn, must still succeed.
    let (_out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "encrypt",
            "-inkey",
            &p("rsa.pub"),
            "-pubin",
            "-in",
            &p("msg.bin"),
            "-out",
            &p("ct.bin"),
        ],
        b"",
    );
    assert!(ok, "pkcs1 encrypt failed: {err}");
    assert!(
        err.contains("rsa_padding_mode:pkcs1") && err.contains("rsa_padding_mode:oaep"),
        "expected pkcs1 encrypt warning, got stderr: {err}"
    );

    // Decrypt likewise warns (with the oracle caveat) and round-trips.
    let (_out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "decrypt",
            "-inkey",
            &p("rsa.key"),
            "-in",
            &p("ct.bin"),
            "-out",
            &p("rt.bin"),
        ],
        b"",
    );
    assert!(ok, "pkcs1 decrypt failed: {err}");
    assert!(
        err.contains("implicit rejection") && err.contains("pseudo-random plaintext"),
        "expected pkcs1 decrypt implicit-rejection warning, got stderr: {err}"
    );
    assert_eq!(
        std::fs::read(dir.join("rt.bin")).unwrap(),
        b"pkcs1 warning round trip"
    );

    // Failure 1: bit-flipped ciphertext (padding failure inside the modulus).
    // With implicit rejection (RFC 8017 §7.2.2) there is no failure to report:
    // the command succeeds and hands back a deterministic pseudo-random
    // message. That is the point — no padding oracle is exposed at all, at the
    // cost of not being able to tell "bad padding" from "wrong key".
    let mut bad = std::fs::read(dir.join("ct.bin")).unwrap();
    bad[40] ^= 0x55;
    std::fs::write(dir.join("bad.bin"), &bad).unwrap();
    let (_out, err_pad, ok) = run_capture(
        &[
            "pkeyutl",
            "decrypt",
            "-inkey",
            &p("rsa.key"),
            "-in",
            &p("bad.bin"),
            "-out",
            &p("rt2.bin"),
        ],
        b"",
    );
    assert!(
        ok,
        "implicit rejection must not surface a decrypt failure: {err_pad}"
    );
    assert!(
        !err_pad.contains("decrypt failed"),
        "padding failure leaked a decrypt error: {err_pad}"
    );
    let implicit = std::fs::read(dir.join("rt2.bin")).unwrap();
    assert_ne!(
        implicit, b"pkcs1 warning round trip",
        "a corrupted ciphertext must not recover the plaintext"
    );
    // Deterministic: the same bad ciphertext yields the same pseudo-random
    // message, so retrying is not an oracle either.
    let (_out, _err, ok) = run_capture(
        &[
            "pkeyutl",
            "decrypt",
            "-inkey",
            &p("rsa.key"),
            "-in",
            &p("bad.bin"),
            "-out",
            &p("rt2b.bin"),
        ],
        b"",
    );
    assert!(ok);
    assert_eq!(implicit, std::fs::read(dir.join("rt2b.bin")).unwrap());

    // Failure 2: wrong-length garbage. A ciphertext that is not exactly
    // `modulus_len` bytes is a structural error the caller made, not an
    // oracle, and it still reports the single fixed string.
    std::fs::write(dir.join("short.bin"), b"way too short").unwrap();
    let (_out, err_len, ok) = run_capture(
        &[
            "pkeyutl",
            "decrypt",
            "-inkey",
            &p("rsa.key"),
            "-in",
            &p("short.bin"),
            "-out",
            &p("rt3.bin"),
        ],
        b"",
    );
    assert!(!ok);
    assert!(
        err_len.contains("purecrypto: decrypt failed"),
        "expected uniform decrypt error, got stderr: {err_len}"
    );
    assert!(
        !err_len.contains("PKCS1 decrypt failed"),
        "cause-specific decrypt error leaked: {err_len}"
    );

    // OAEP must NOT trigger the pkcs1 warning, and its failures collapse into
    // the same fixed string.
    let (_out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "encrypt",
            "-inkey",
            &p("rsa.pub"),
            "-pubin",
            "-pkeyopt",
            "rsa_padding_mode:oaep",
            "-in",
            &p("msg.bin"),
            "-out",
            &p("ct_oaep.bin"),
        ],
        b"",
    );
    assert!(ok);
    assert!(
        !err.contains("warning"),
        "OAEP encrypt should not warn, got stderr: {err}"
    );
    let mut bad = std::fs::read(dir.join("ct_oaep.bin")).unwrap();
    bad[40] ^= 0x55;
    std::fs::write(dir.join("bad_oaep.bin"), &bad).unwrap();
    let (_out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "decrypt",
            "-inkey",
            &p("rsa.key"),
            "-pkeyopt",
            "rsa_padding_mode:oaep",
            "-in",
            &p("bad_oaep.bin"),
            "-out",
            &p("rt4.bin"),
        ],
        b"",
    );
    assert!(!ok);
    assert!(
        err.contains("purecrypto: decrypt failed") && !err.contains("OAEP decrypt failed"),
        "expected uniform OAEP decrypt error, got stderr: {err}"
    );
    assert!(
        !err.contains("warning"),
        "OAEP decrypt should not warn, got stderr: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `digest:sha1` must warn when SIGNING (new SHA-1 signatures), but verifying
/// a legacy SHA-1 signature stays silent.
#[test]
fn pkeyutl_rsa_sha1_sign_warns_verify_silent() {
    let dir = std::env::temp_dir().join(format!("pc_sha1_warn_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-bits",
                "2048",
                "-out",
                &p("rsa.key")
            ],
            b"",
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("rsa.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("rsa.pub"), pub_pem).unwrap();
    std::fs::write(dir.join("msg.bin"), b"sha1 legacy message").unwrap();

    let (_out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "sign",
            "-inkey",
            &p("rsa.key"),
            "-pkeyopt",
            "digest:sha1",
            "-in",
            &p("msg.bin"),
            "-out",
            &p("sig.bin"),
        ],
        b"",
    );
    assert!(ok, "sha1 sign failed: {err}");
    assert!(
        err.contains("digest:sha1 is collision-broken"),
        "expected sha1 signing warning, got stderr: {err}"
    );

    // Verification of the legacy signature succeeds with no warning.
    let (vout, err, ok) = run_capture(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("rsa.pub"),
            "-pkeyopt",
            "digest:sha1",
            "-sigfile",
            &p("sig.bin"),
            "-in",
            &p("msg.bin"),
        ],
        b"",
    );
    assert!(ok, "{vout}");
    assert!(
        !err.contains("collision-broken"),
        "verify must stay silent for sha1, got stderr: {err}"
    );

    // And the default (sha256) signing path stays warning-free.
    let (_out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "sign",
            "-inkey",
            &p("rsa.key"),
            "-in",
            &p("msg.bin"),
            "-out",
            &p("sig256.bin"),
        ],
        b"",
    );
    assert!(ok);
    assert!(
        !err.contains("warning"),
        "sha256 signing should not warn, got stderr: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pkeyutl_ecdsa_honors_explicit_digest() {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, BoxedEcdsaSignature};
    use purecrypto::hash::{Sha256, Sha384};

    let dir = std::env::temp_dir().join(format!("pc_digest_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let msg = b"signature digest";
    std::fs::write(p("msg"), msg).unwrap();
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-384",
                "-out",
                &p("key")
            ],
            b""
        )
        .1
    );
    let sign = |opt: &str| {
        run_capture(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("key"),
                "-in",
                &p("msg"),
                "-out",
                &p("sig"),
                "-pkeyopt",
                opt,
            ],
            b"",
        )
    };
    for opt in [
        "digest:unknown",
        "rsa_padding_mode:pss",
        "rsa_oaep_md:sha256",
    ] {
        let (_, err, ok) = sign(opt);
        assert!(!ok && !dir.join("sig").exists(), "{opt}: {err}");
    }
    let (_, err, ok) = sign("digest:sha256");
    assert!(ok, "{err}");
    // Verify with an explicit hash outside the CLI's sign/verify dispatch.
    let key = BoxedEcdsaPrivateKey::from_sec1_pem(&std::fs::read_to_string(p("key")).unwrap())
        .unwrap()
        .public_key();
    let sig = BoxedEcdsaSignature::from_der(&std::fs::read(p("sig")).unwrap()).unwrap();
    key.verify::<Sha256>(msg, &sig).unwrap();
    assert!(key.verify::<Sha384>(msg, &sig).is_err());
    let verify = |opt: &str| {
        run_capture(
            &[
                "pkeyutl",
                "verify",
                "-inkey",
                &p("key"),
                "-in",
                &p("msg"),
                "-sigfile",
                &p("sig"),
                "-pkeyopt",
                opt,
            ],
            b"",
        )
    };
    assert!(verify("digest:sha256").2);
    assert!(!verify("digest:sha512").2);
    assert!(!verify("digest:unknown").2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pkeyutl_rsa_pss_sign_verify() {
    let dir = std::env::temp_dir().join(format!("pc_pss_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-bits",
                "2048",
                "-out",
                &p("rsa.key")
            ],
            b"",
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("rsa.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("rsa.pub"), pub_pem).unwrap();
    std::fs::write(dir.join("msg.bin"), b"pss message").unwrap();
    for opt in [
        "rsa_padding_mode:oaep",
        "rsa_padding_mode:unknown",
        "rsa_oaep_label:AB",
    ] {
        let (_, err, ok) = run_capture(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("rsa.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("bad.sig"),
                "-pkeyopt",
                opt,
            ],
            b"",
        );
        assert!(!ok && !dir.join("bad.sig").exists(), "{opt}: {err}");
    }

    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("rsa.key"),
                "-pkeyopt",
                "rsa_padding_mode:pss",
                "-pkeyopt",
                "digest:sha256",
                "-in",
                &p("msg.bin"),
                "-out",
                &p("sig.bin"),
            ],
            b"",
        )
        .1
    );
    let (vout, ok) = run(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("rsa.pub"),
            "-pkeyopt",
            "rsa_padding_mode:pss",
            "-pkeyopt",
            "digest:sha256",
            "-sigfile",
            &p("sig.bin"),
            "-in",
            &p("msg.bin"),
        ],
        b"",
    );
    assert!(ok, "{vout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pkeyutl_ed25519_sign_verify() {
    let dir = std::env::temp_dir().join(format!("pc_ed_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &["genpkey", "-algorithm", "ED25519", "-out", &p("ed.key")],
            b"",
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("ed.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("ed.pub"), pub_pem).unwrap();
    std::fs::write(dir.join("msg.bin"), b"ed25519 message").unwrap();

    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("ed.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("sig.bin"),
            ],
            b"",
        )
        .1
    );
    let (_vout, ok) = run(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("ed.pub"),
            "-sigfile",
            &p("sig.bin"),
            "-in",
            &p("msg.bin"),
        ],
        b"",
    );
    assert!(ok);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pkeyutl_ed448_sign_verify() {
    let dir = std::env::temp_dir().join(format!("pc_ed448_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &["genpkey", "-algorithm", "ED448", "-out", &p("ed.key")],
            b"",
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("ed.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("ed.pub"), pub_pem).unwrap();
    std::fs::write(dir.join("msg.bin"), b"ed448 message").unwrap();

    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("ed.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("sig.bin"),
            ],
            b"",
        )
        .1
    );
    let (_vout, ok) = run(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("ed.pub"),
            "-sigfile",
            &p("sig.bin"),
            "-in",
            &p("msg.bin"),
        ],
        b"",
    );
    assert!(ok);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pkeyutl_mldsa65_sign_verify() {
    let dir = std::env::temp_dir().join(format!("pc_mldsa_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "ML-DSA-65",
                "-out",
                &p("mldsa.key")
            ],
            b"",
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("mldsa.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("mldsa.pub"), pub_pem).unwrap();
    std::fs::write(dir.join("msg.bin"), b"hello ml-dsa").unwrap();

    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("mldsa.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("sig.bin"),
            ],
            b"",
        )
        .1
    );
    let (_vout, ok) = run(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("mldsa.pub"),
            "-sigfile",
            &p("sig.bin"),
            "-in",
            &p("msg.bin"),
        ],
        b"",
    );
    assert!(ok);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn crl_inspect_verify_serial() {
    let dir = std::env::temp_dir().join(format!("pc_crl_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    // Init CA, issue a leaf, revoke it.
    assert!(
        run(
            &[
                "ca",
                "init",
                "-dir",
                dir.to_str().unwrap(),
                "-cn",
                "Test CRL CA"
            ],
            b""
        )
        .1
    );
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key")
            ],
            b"",
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("leaf.pub"), pub_pem).unwrap();
    let (_out, issue_err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            dir.to_str().unwrap(),
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "leaf.test",
            "-out",
            &p("leaf.crt"),
        ],
        b"",
    );
    assert!(ok, "ca issue failed: {issue_err}");
    let leaf_serial = issued_serial(&issue_err).to_string();
    assert!(
        run(
            &[
                "ca",
                "revoke",
                "-dir",
                dir.to_str().unwrap(),
                "-serial",
                &leaf_serial,
                "-reason",
                "key-compromise",
            ],
            b"",
        )
        .1
    );
    assert!(
        run(
            &[
                "ca",
                "crl",
                "-dir",
                dir.to_str().unwrap(),
                "-out",
                &p("ca.crl")
            ],
            b"",
        )
        .1
    );

    // -text
    let (text, ok) = run(&["crl", "-in", &p("ca.crl"), "-text"], b"");
    assert!(ok);
    assert!(text.contains("Test CRL CA"), "{text}");
    assert!(text.contains("Revoked entries"), "{text}");

    // -verify
    let (vout, ok) = run(
        &[
            "crl",
            "-in",
            &p("ca.crl"),
            "-CAfile",
            &p("root.crt"),
            "-verify",
        ],
        b"",
    );
    assert!(ok, "{vout}");
    assert!(vout.contains("verify OK"), "{vout}");

    // -is-revoked: the issued serial → revoked, serial 999 → not.
    let (_o, ok) = run(
        &[
            "crl",
            "-in",
            &p("ca.crl"),
            "-serial",
            &leaf_serial,
            "-is-revoked",
        ],
        b"",
    );
    assert!(ok);
    let (out, ok) = run(
        &["crl", "-in", &p("ca.crl"), "-serial", "999", "-is-revoked"],
        b"",
    );
    assert!(!ok);
    assert!(out.contains("not revoked"), "got: {out:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// `s_client` / `s_server` declare the options of the TLS / DTLS driver and
/// of the QUIC one together. The QUIC driver used to drop every TLS-only one
/// without a word: `q_server -Verify ca.pem` served unauthenticated clients
/// and `q_client -ech-config-list` sent the name it was to hide as a
/// cleartext SNI. Each driver now refuses what only the other implements,
/// before it reads a file or opens a socket (the files here do not exist).
#[test]
fn q_and_s_commands_refuse_each_others_options() {
    let quic_server = &[
        "q_server", "-cert", "no.pem", "-key", "no.pem", "-alpn", "x",
    ][..];
    let quic_client = &["q_client", "-connect", "[::1]:1", "-CAfile", "no.pem"][..];
    let tls_server = &["s_server", "-cert", "no.pem", "-key", "no.pem"][..];
    let tls_client = &["s_client", "-connect", "[::1]:1", "-CAfile", "no.pem"][..];
    let psk: &[&[&str]] = &[
        &["-psk_modes", "psk_ke"],
        &["-psk_identity", "id"],
        &["-psk", "00"],
        &["-psk_file", "no.psk"],
        &["-psk_hash", "sha384"],
        &["-psk_context", "ctx"],
        &["-psk_import"],
    ];
    let cases: [(&[&str], &[&[&str]]); 4] = [
        (
            quic_server,
            &[
                &["-Verify", "no.pem"],
                &["--Verify=no.pem"],
                &["-enable_client_rpk"],
                &["-enable_server_rpk"],
                &["-rpk_peer_key", "no.pub"],
                &["-ech-key", "no.key"],
                &["-ech-config", "no.cfg"],
                &["-no_ticket"],
                &["-no_cookie"],
                &["-early_data"],
                &["-max_early_data", "1"],
                &["-key_update"],
                &["-min_protocol", "TLSv1.3"],
                &["-prefer-group", "x25519"],
                &["-status_file", "no.der"],
                &["-record_size_limit", "512"],
                &["-cid", "01"],
                &["-cid_len", "4"],
                &["-mtu", "1200"],
                &["-no_cert_comp"],
                &["-cert_comp", "zlib"],
                &["-cert_comp_own", "zlib"],
            ],
        ),
        (
            quic_client,
            &[
                &["-ech-config-list", "no.list"],
                &["-ech-grease"],
                &["-ech-retry-configs-out", "no.out"],
                &["-enable_server_rpk"],
                &["-enable_client_rpk"],
                &["-rpk_peer_key", "no.pub"],
                &["-cert", "no.crt"],
                &["-key", "no.key"],
                &["-early_data", "no.txt"],
                &["-key_update"],
                &["-min_protocol", "TLSv1.3"],
                &["-record_size_limit", "512"],
                &["-read_timeout", "1"],
                &["-resend", "1"],
                &["-cid", "01"],
                &["-cid_len", "4"],
                &["-rebind"],
                &["-showcerts"],
                &["-mtu", "1200"],
                &["-no_cert_comp"],
                &["-cert_comp", "zlib"],
                &["-cert_comp_own", "zlib"],
            ],
        ),
        (
            tls_server,
            &[
                &["-early-data"],
                &["-key-update"],
                &["-retry"],
                &["-switch-cid"],
                &["-rotate-cids"],
                &["-idle-timeout", "1"],
                &["-quic_versions", "v1"],
                &["-timeout", "1"],
                &["-reset-key", "00"],
                &["-reset-key-file", "no.key"],
            ],
        ),
        (
            tls_client,
            &[
                &["-early-data"],
                &["-key-update"],
                &["-datagram"],
                &["-uni"],
                &["-migrate"],
                &["-switch-cid"],
                &["-rotate-cids"],
                &["-close-code", "1"],
                &["-close-reason", "x"],
                &["-idle-timeout", "1"],
                &["-linger", "1"],
                &["-exchanges", "2"],
                &["-pause", "1"],
                &["-timeout", "1"],
                &["-quic_versions", "v1"],
            ],
        ),
    ];
    let refused = |base: &[&str], extra: &[&str]| {
        let args = [base, extra].concat();
        let (out, err, ok) = run_capture(&args, b"");
        assert!(!ok && out.is_empty(), "{args:?} was accepted: {err}");
        let over = if base[0].starts_with('q') {
            "QUIC"
        } else {
            "TLS / DTLS"
        };
        let flag = extra[0].split('=').next().unwrap();
        assert!(
            err.contains(&format!("purecrypto: {flag} is a "))
                && err.contains(&format!("not implemented over {over}, ")),
            "{args:?}: {err}"
        );
    };
    for (base, options) in cases {
        for extra in options {
            refused(base, extra);
        }
        if base[0].starts_with('q') {
            for extra in psk {
                refused(base, extra);
            }
        }
    }
    // `-quic` on the unified commands is the same driver, and DTLS the same
    // side as TLS.
    for (args, flag) in [
        (&["s_server", "-quic", "-Verify", "no.pem"][..], "-Verify"),
        (&["s_client", "-quic", "-ech-grease"], "-ech-grease"),
        (&["s_server", "-dtls1_3", "-retry"], "-retry"),
        (&["s_dtls_client", "-migrate"], "-migrate"),
    ] {
        let (_out, err, ok) = run_capture(args, b"");
        assert!(!ok, "{args:?} was accepted");
        assert!(err.contains(&format!("{flag} is a ")), "{args:?}: {err}");
    }
    // The last protocol flag picks the driver, so this is a TLS server and
    // gets as far as its missing certificate.
    let args = [quic_server, &["-tls1_3", "-Verify", "no.pem"]].concat();
    let (_out, err, ok) = run_capture(&args, b"");
    assert!(!ok && err.contains("cannot read no.pem"), "{err}");
}

/// QUIC v1 (RFC 9000) round-trip: `q_server -www` sends a canned
/// payload over the peer-initiated bidi stream; `q_client` reads it and
/// prints it to stdout. End-to-end exercise of the UDP loopback,
/// Initial / Handshake / 1-RTT key derivation, stream open + write +
/// finish + close.
///
/// This is the first time the QUIC engine runs over a real `UdpSocket`
/// (Phase 1-8 used an in-process loopback in `connection.rs` tests).
#[test]
fn q_client_q_server_roundtrip() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    // Self-signed Ed25519 cert for 127.0.0.1.
    let dir = std::env::temp_dir().join(format!("pc_quic_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let mut rng = OsRng;
    let key = Ed25519PrivateKey::generate(&mut rng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_pkcs8_pem()).unwrap();

    let server_proc = spawn_server_wait_listening(&[
        "q_server",
        "-accept",
        "127.0.0.1:0",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-alpn",
        "h3",
        "-www",
    ]);
    let port = server_proc.port;

    // The banner wait above guarantees the UDP socket is bound before the
    // client's first Initial, so the old race (an ICMP port-unreachable on a
    // slow host, which the client treats as fatal) is gone. A couple of
    // retries remain as insurance against a lost loopback datagram: a run
    // that yields no body means no handshake completed, so the one-shot
    // server (up ~30 s) is still listening and can be asked again.
    let mut out = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let (o, _ok) = run(
            &[
                "q_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-insecure",
                "-alpn",
                "h3",
                "-quiet",
            ],
            b"",
        );
        if o.contains("hello from purecrypto q_server") {
            out = o;
            break;
        }
        out = o;
    }

    server_proc.finish();

    assert!(
        out.contains("hello from purecrypto q_server"),
        "expected -www body in q_client stdout, got: {out:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quic_version_banners_match_the_handshake() {
    let dir = std::env::temp_dir().join(format!("pc_quic_version_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    for version in ["v1", "v2"] {
        let server = spawn_server_wait_listening(&[
            "q_server",
            "-accept",
            "127.0.0.1:0",
            "-cert",
            &cert,
            "-key",
            &key,
            "-alpn",
            "h3",
            "-www",
            "-quic_versions",
            version,
        ]);
        let (body, log, ok) = run_capture(
            &[
                "q_client",
                "-connect",
                &format!("127.0.0.1:{}", server.port),
                "-insecure",
                "-alpn",
                "h3",
                "-quic_versions",
                version,
            ],
            b"",
        );
        server.finish();
        assert!(
            ok && body.contains("hello from purecrypto q_server"),
            "{log}"
        );
        assert!(log.contains(&format!("version={version} ")), "{log}");
        assert!(
            log.contains(&format!("connected: QUIC {version} / TLSv1.3")),
            "{log}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// CLI-3: the CONNECTION_CLOSE reason phrase is peer-supplied (decoded
/// UTF-8-lossy, which keeps control characters) and `q_server` logs it; it
/// must be escaped, not written raw to the operator's terminal.
#[test]
fn q_server_escapes_peer_close_reason() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_quic_reason_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_pkcs8_pem()).unwrap();

    let server_proc = spawn_server_wait_listening(&[
        "q_server",
        "-accept",
        "127.0.0.1:0",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-alpn",
        "h3",
        "-www",
    ]);
    let port = server_proc.port;
    let mut out = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let (o, _ok) = run(
            &[
                "q_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-insecure",
                "-alpn",
                "h3",
                "-quiet",
                "-close-code",
                "7",
                "-close-reason",
                "bye\x1b[31m\nfake line",
            ],
            b"",
        );
        out = o;
        if out.contains("hello from purecrypto q_server") {
            break;
        }
    }
    let stderr = server_proc.finish_with_stderr();
    assert!(
        out.contains("hello from purecrypto q_server"),
        "no -www body: {out:?}"
    );
    assert!(
        stderr.contains("closed: application error 0x7"),
        "peer close not reported: {stderr}"
    );
    assert!(
        !stderr.contains('\x1b'),
        "raw ESC reached the terminal: {stderr:?}"
    );
    assert!(
        !stderr.lines().any(|l| l.starts_with("fake line")),
        "close reason forged a log line: {stderr:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `q_server` reads its certificate and key once, before it listens. It
/// used to read and parse both again for every Initial, which anyone can
/// send, and to exit if that failed.
#[test]
fn q_server_reads_its_identity_once() {
    let dir = std::env::temp_dir().join(format!("pc_quic_key_once_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let server = spawn_server_wait_listening(&[
        "q_server", "-accept", "0", "-cert", &cert, "-key", &key, "-alpn", "t",
    ]);
    std::fs::remove_dir_all(&dir).unwrap();
    let connect = format!("127.0.0.1:{}", server.port);
    let (out, err, ok) = run_capture(
        &["q_client", "-connect", &connect, "-insecure", "-alpn", "t"],
        b"hello\n",
    );
    let server_err = server.finish_with_stderr();
    assert!(
        ok && out.contains("hello"),
        "{out:?}\n{err}\nserver:\n{server_err}"
    );
}

/// The QUIC demo protocol beyond the single bidi echo, over a real UDP
/// loopback: unidirectional streams, DATAGRAM frames, a client-initiated key
/// update and connection-ID switch, and a second connection resuming the
/// first one's ticket with 0-RTT — the same flags the interop matrix
/// (`tools/quic-interop/run.sh`) drives against quic-go and OpenSSL.
#[test]
fn q_client_q_server_streams_datagrams_and_resumption() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_quic_features_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let mut rng = OsRng;
    let key = Ed25519PrivateKey::generate(&mut rng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_pkcs8_pem()).unwrap();

    // Six connections: bidi, uni, datagram, one pinned to an RFC 10024
    // hybrid, and the two of `-reconnect`.
    let server_proc = spawn_server_wait_listening(&[
        "q_server",
        "-accept",
        "127.0.0.1:0",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-alpn",
        "pc-echo",
        "-early-data",
        "-naccept",
        "6",
        "-timeout",
        "80",
    ]);
    let connect = format!("127.0.0.1:{}", server_proc.port);
    let base = [
        "q_client",
        "-connect",
        &connect,
        "-insecure",
        "-alpn",
        "pc-echo",
    ];
    let client = |extra: &[&str], stdin: &[u8]| {
        let mut args: Vec<&str> = base.to_vec();
        args.extend_from_slice(extra);
        run_capture(&args, stdin)
    };

    let (out, err, ok) = client(&["-key-update", "-switch-cid"], b"bidi echo\n");
    assert!(ok, "bidi: {err}");
    assert_eq!(out, "bidi echo\n");
    assert!(err.contains("negotiated: alpn=pc-echo suite="), "{err}");
    // The default offer shares X25519MLKEM768 first and the server takes it.
    assert!(err.contains(" group=X25519MLKEM768 hrr=no"), "{err}");
    assert!(err.contains("key update confirmed: phase 1"), "{err}");
    assert!(
        err.contains("switched to a new destination connection id"),
        "{err}"
    );

    // `-groups` pins the offer (and its one share) to the RFC 10024 hybrid;
    // the 1665-byte shares each way cross in two Initial datagrams.
    let (out, err, ok) = client(&["-groups", "SecP384r1MLKEM1024"], b"hybrid echo\n");
    assert!(ok, "hybrid: {err}");
    assert_eq!(out, "hybrid echo\n");
    assert!(err.contains(" group=SecP384r1MLKEM1024 hrr=no"), "{err}");

    let (out, err, ok) = client(&["-uni"], b"uni echo\n");
    assert!(ok, "uni: {err}");
    assert_eq!(out, "uni echo\n");
    assert!(err.contains("exchange 1: uni 9 bytes sent"), "{err}");

    let (out, err, ok) = client(&["-datagram"], b"one\ntwo\n");
    assert!(ok, "datagram: {err}");
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, ["one", "two"], "{err}");

    let (out, err, ok) = client(&["-reconnect", "-early-data"], b"resumed\n");
    assert!(ok, "reconnect: {err}");
    assert_eq!(out, "resumed\nresumed\n");
    assert!(
        err.contains("session ticket received (0-RTT permitted)"),
        "{err}"
    );
    assert!(err.contains("resumed=yes early_data=accepted"), "{err}");

    let server_err = server_proc.finish_with_stderr();
    assert!(
        server_err.contains("resumed=yes early_data=accepted"),
        "server must report the accepted 0-RTT: {server_err}"
    );
    assert!(
        server_err.contains("answering on uni"),
        "server must answer the uni stream: {server_err}"
    );
    assert_eq!(
        server_err.matches("echoed datagram").count(),
        2,
        "{server_err}"
    );
    assert!(
        server_err.contains(" group=SecP384r1MLKEM1024 hrr=no"),
        "{server_err}"
    );
    assert!(
        server_err.contains("served 6 connection(s)"),
        "{server_err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_rejects_unknown_options_and_reports_help_before_io() {
    for args in [
        &["hash", "sha256", "--binarry"][..],
        &["hash", "sha256", "-binary=false"],
        &["mac", "--export"],
        &["ca", "init", "-unknown"],
        &["s_client", "-connect", "127.0.0.1:0", "-insecur"],
        &["q_server", "-unkn0wn"],
        &["pkey", "-pubuot"],
    ] {
        let (out, err, ok) = run_capture(args, b"");
        assert!(
            !ok && out.is_empty()
                && (err.contains("unknown option") || err.contains("takes no value")),
            "{args:?}: {out} {err}"
        );
    }
    for command in [
        "base64",
        "hex",
        "hash",
        "dgst",
        "sum",
        "mac",
        "kdf",
        "enc",
        "kem",
        "kex",
        "pkeyutl",
        "crl",
        "rand",
        "genpkey",
        "pkey",
        "pkcs12",
        "req",
        "x509",
        "verify",
        "ca",
        "generate-ech",
        "s_client",
        "s_server",
        "s_dtls_client",
        "s_dtls_server",
        "q_client",
        "q_server",
    ] {
        let (help, err, ok) = run_capture(&[command, "--help"], b"");
        assert!(
            ok && help.contains("Options taking a value"),
            "{command}: {help} {err}"
        );
        assert_eq!(run(&["help", command], b""), (help, true));
    }
    let (out, ok) = run(&["--version"], b"");
    assert!(ok && out.trim() == concat!("purecrypto ", env!("CARGO_PKG_VERSION")));
    let (_, err, ok) = run_capture(&["hash", "sha256", "--", "--binarry"], b"");
    assert!(!ok && err.contains("cannot read"), "{err}");
    let (_, err, ok) = run_capture(&["hash", "sha256", "-out", "--help", "--typo"], b"");
    assert!(!ok && err.contains("--typo"), "{err}");
}

#[test]
fn cli_subcommand_table_help() {
    // Every CLI subcommand should print a recognizable usage hint and exit
    // non-zero when invoked with no arguments — locking the public CLI
    // surface so a rename or accidental removal is caught here.
    // base64 and hex accept empty stdin without options.
    for sub in [
        "hash",
        "sum",
        "mac",
        "kdf",
        "enc",
        "kem",
        "kex",
        "pkeyutl",
        "crl",
        "rand",
        "genpkey",
        "pkey",
        "req",
        "x509",
        "verify",
        "ca",
        "s_client",
        "s_server",
        "s_dtls_client",
        "s_dtls_server",
        "q_client",
        "q_server",
    ] {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_purecrypto"))
            .arg(sub)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdin.take()); // EOF
        let out = child.wait_with_output().unwrap();
        // With no arguments a subcommand either dies with a clean
        // `purecrypto: …` diagnostic (non-zero exit) or prints a usage text
        // naming itself (`ca` lists its verbs and exits 0). Either way it
        // must never panic. (The previous assertion accepted any non-empty
        // output, so a backtrace passed.)
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            !stderr.contains("panicked"),
            "subcommand `{sub}` panicked: {stderr}"
        );
        let clean_error = !out.status.success() && stderr.contains("purecrypto:");
        let usage_text = (stdout + &stderr).contains(sub);
        assert!(
            clean_error || usage_text,
            "subcommand `{sub}` must print a clean diagnostic or usage, got: {stderr}"
        );
    }
}

/// `-set_serial 0` must be refused: RFC 5280 §4.1.2.2 requires a positive
/// serial (the random default already excludes zero).
#[test]
fn x509_set_serial_zero_is_refused() {
    let dir = std::env::temp_dir().join(format!("pc_serial0_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("k.pem").to_str().unwrap().to_string();
    assert!(run(&["genpkey", "-algorithm", "ED25519", "-out", &key], b"").1);
    let (_o, err, ok) = run_capture(
        &[
            "x509",
            "-new",
            "-key",
            &key,
            "-subj",
            "/CN=a",
            "-set_serial",
            "0",
        ],
        b"",
    );
    assert!(!ok);
    assert!(err.contains("positive integer"), "got: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `ca crl -days 0` would publish a CRL whose nextUpdate equals thisUpdate.
/// A subjectAltName entry carrying a control character is refused too.
#[test]
fn ca_crl_zero_days_and_control_char_sans_are_refused() {
    let dir = std::env::temp_dir().join(format!("pc_ca_crl0_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let d = dir.to_str().unwrap().to_string();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    assert!(run(&["ca", "init", "-dir", &d, "-cn", "CRL CA"], b"").1);
    let (_o, err, ok) = run_capture(&["ca", "crl", "-dir", &d, "-days", "0"], b"");
    assert!(!ok);
    assert!(err.contains("-days must be at least 1"), "got: {err}");
    assert!(run(&["ca", "crl", "-dir", &d, "-days", "1"], b"").1);

    assert!(
        run(
            &["genpkey", "-algorithm", "EC", "-out", &p("leaf.key")],
            b""
        )
        .1
    );
    let (pubk, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(p("leaf.pub"), pubk).unwrap();
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "x",
            "-sans",
            "a.example\nb.example",
            "-out",
            &p("x.crt"),
        ],
        b"",
    );
    assert!(!ok);
    assert!(err.contains("control character"), "got: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// CLI-1: `ca crl` used to read `revoked.jsonl` with
/// `read_to_string(..).unwrap_or_default()`, so a deleted, unreadable or
/// non-UTF-8 ledger signed a valid, newer CRL with zero entries — silently
/// un-revoking everything. It must fail closed instead.
#[test]
fn ca_crl_refuses_lost_or_corrupt_revocation_ledger() {
    let dir = std::env::temp_dir().join(format!("pc_ca_ledger_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let d = dir.to_str().unwrap().to_string();
    let ledger = dir.join("revoked.jsonl");
    assert!(run(&["ca", "init", "-dir", &d, "-cn", "Ledger CA"], b"").1);

    // A CA that never published a CRL may lack the ledger (older layout).
    std::fs::remove_file(&ledger).unwrap();
    let (_o, err, ok) = run_capture(&["ca", "crl", "-dir", &d], b"");
    assert!(ok, "fresh CA without a ledger must still sign: {err}");

    let (_o, err, ok) = run_capture(&["ca", "revoke", "-dir", &d, "-serial", "5", "-force"], b"");
    assert!(
        !ok,
        "revoke recreated a lost ledger after a CRL was published"
    );
    assert!(err.contains("missing"), "got: {err}");

    std::fs::write(
        &ledger,
        "{\"serial\":5,\"revoked_at\":1,\"reason\":\"KeyCompromise\"}\n",
    )
    .unwrap();
    let (out, err, ok) = run_capture(&["ca", "crl", "-dir", &d], b"");
    assert!(ok, "{err}");
    assert!(out.contains("1 revocations"), "got: {out}");

    // Ledger gone after a CRL was published: refuse, don't sign an empty CRL.
    std::fs::remove_file(&ledger).unwrap();
    let (_o, err, ok) = run_capture(&["ca", "crl", "-dir", &d], b"");
    assert!(!ok, "signed a CRL from a missing ledger");
    assert!(err.contains("missing"), "got: {err}");

    // Non-UTF-8 ledger.
    std::fs::write(&ledger, b"\xff\xfe{}\n").unwrap();
    let (_o, err, ok) = run_capture(&["ca", "crl", "-dir", &d], b"");
    assert!(!ok, "signed a CRL from a non-UTF-8 ledger");
    assert!(err.contains("UTF-8"), "got: {err}");

    // Unreadable ledger (a directory in its place).
    std::fs::remove_file(&ledger).unwrap();
    std::fs::create_dir(&ledger).unwrap();
    let (_o, _err, ok) = run_capture(&["ca", "crl", "-dir", &d], b"");
    assert!(!ok, "signed a CRL from an unreadable ledger");
    std::fs::remove_dir(&ledger).unwrap();

    // Malformed row.
    std::fs::write(
        &ledger,
        "{\"serial\":5,\"serial\":6,\"revoked_at\":1,\"reason\":\"Unspecified\"}\n",
    )
    .unwrap();
    let (_o, err, ok) = run_capture(&["ca", "crl", "-dir", &d], b"");
    assert!(!ok, "signed a CRL from a malformed ledger");
    assert!(err.contains("bad revoked.jsonl row"), "got: {err}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// CLI-4: concurrent `ca revoke` runs must leave one well-formed ledger
/// row per distinct serial. `revoke` used to take no lock, so two runs for
/// the same serial could both pass the duplicate check, and `writeln!`'s two
/// writes could interleave rows from different processes.
#[test]
fn ca_concurrent_revokes_keep_the_ledger_consistent() {
    let dir = std::env::temp_dir().join(format!("pc_ca_conc_revoke_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let d = dir.to_str().unwrap().to_string();
    assert!(run(&["ca", "init", "-dir", &d, "-cn", "Concurrent CA"], b"").1);

    // Serials 1..=6 each requested twice, all at once.
    let mut children = Vec::new();
    for _ in 0..2 {
        for serial in 1..=6u32 {
            children.push(
                Command::new(env!("CARGO_BIN_EXE_purecrypto"))
                    .args([
                        "ca",
                        "revoke",
                        "-dir",
                        &d,
                        "-serial",
                        &serial.to_string(),
                        "-force",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn purecrypto"),
            );
        }
    }
    for c in children {
        let out = c.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "revoke failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let ledger = std::fs::read_to_string(dir.join("revoked.jsonl")).unwrap();
    let mut serials: Vec<u32> = ledger
        .lines()
        .map(|l| {
            assert!(
                l.starts_with("{\"serial\":")
                    && l.ends_with('}')
                    && l.matches("serial").count() == 1,
                "torn ledger row: {l:?}"
            );
            l["{\"serial\":".len()..]
                .split(',')
                .next()
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    serials.sort_unstable();
    assert_eq!(serials, vec![1, 2, 3, 4, 5, 6], "ledger: {ledger}");
    assert!(!dir.join("serial.lock").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Ed448 keys come out of `genpkey` and `ca init -algorithm ED448`, and the
/// library's `CertSigner` signs with them, but the CLI's key loader only knew
/// RSA / EC / Ed25519, so `req`, `x509 -new` and `x509 -req -CAkey` refused
/// them with "cannot parse key". PKCS#8-wrapped RSA/EC keys are accepted now
/// as well.
#[test]
fn req_and_x509_accept_ed448_keys() {
    let dir = std::env::temp_dir().join(format!("pc_ed448_pki_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    assert!(
        run(
            &["genpkey", "-algorithm", "ED448", "-out", &p("ca.key")],
            b""
        )
        .1
    );
    let (_o, err, ok) = run_capture(
        &[
            "x509",
            "-new",
            "-ca",
            "-key",
            &p("ca.key"),
            "-subj",
            "/CN=Ed448 CA",
            "-out",
            &p("ca.crt"),
        ],
        b"",
    );
    assert!(ok, "x509 -new with an Ed448 key failed: {err}");
    assert!(
        run(
            &["genpkey", "-algorithm", "ED448", "-out", &p("leaf.key")],
            b""
        )
        .1
    );
    let (_o, err, ok) = run_capture(
        &[
            "req",
            "-key",
            &p("leaf.key"),
            "-subj",
            // Not host-shaped: a single-label CN like `leaf` would now be
            // refused by the requester-chosen-CN screen without a SAN.
            "/CN=Ed448 leaf",
            "-out",
            &p("leaf.csr"),
        ],
        b"",
    );
    assert!(ok, "req with an Ed448 key failed: {err}");
    let (_o, err, ok) = run_capture(
        &[
            "x509",
            "-req",
            "-in",
            &p("leaf.csr"),
            "-CA",
            &p("ca.crt"),
            "-CAkey",
            &p("ca.key"),
            "-out",
            &p("leaf.crt"),
        ],
        b"",
    );
    assert!(ok, "x509 -req with an Ed448 CA key failed: {err}");
    let leaf =
        purecrypto::x509::Certificate::from_pem(&std::fs::read_to_string(p("leaf.crt")).unwrap())
            .unwrap();
    let ca =
        purecrypto::x509::Certificate::from_pem(&std::fs::read_to_string(p("ca.crt")).unwrap())
            .unwrap();
    leaf.verify_signature_with(&ca.subject_public_key().unwrap())
        .expect("leaf must verify under the Ed448 CA");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An EC key in the PKCS#8 envelope (`openssl genpkey -algorithm EC`'s
/// default output) must be accepted by `s_server -key` (and by `pkey`): the
/// server's loader only knew the SEC1 form and refused it as "server key
/// must be RSA (PKCS#1), ECDSA (SEC1), or Ed25519 (PKCS#8)".
#[test]
fn s_server_and_pkey_accept_pkcs8_ec_key() {
    use purecrypto::ec::BoxedEcdsaPrivateKey;

    let dir = std::env::temp_dir().join(format!("pc_pkcs8ec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    assert!(
        run(
            &["genpkey", "-algorithm", "EC", "-out", &p("sec1.key")],
            b""
        )
        .1
    );
    let pkcs8 =
        BoxedEcdsaPrivateKey::from_sec1_pem(&std::fs::read_to_string(p("sec1.key")).unwrap())
            .unwrap()
            .to_pkcs8_pem();
    assert!(pkcs8.starts_with("-----BEGIN PRIVATE KEY-----"));
    std::fs::write(p("pkcs8.key"), &pkcs8).unwrap();
    assert!(
        run(
            &[
                "x509",
                "-new",
                "-key",
                &p("pkcs8.key"),
                "-subj",
                "/CN=127.0.0.1",
                "-san",
                "127.0.0.1",
                "-out",
                &p("srv.crt"),
            ],
            b"",
        )
        .1
    );
    let (out, ok) = run(&["pkey", "-in", &p("pkcs8.key"), "-pubout"], b"");
    assert!(
        ok && out.contains("BEGIN PUBLIC KEY"),
        "pkey -pubout: {out}"
    );

    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-cert",
        &p("srv.crt"),
        "-key",
        &p("pkcs8.key"),
        "-accept",
        "0",
        "-www",
    ]);
    let port = server_proc.port;
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-quiet",
        ],
        b"GET / HTTP/1.0\r\n\r\n",
    );
    server_proc.finish();
    assert!(ok, "s_client failed: {err}");
    assert!(out.contains("hello from purecrypto s_server"), "{out:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `s_server -tls1_2` / `-dtls1_2` with an ML-DSA key — which nothing
/// specifies for TLS 1.2 — used to start listening and fail only after
/// `accept()` with a bare `UnsupportedVersion`; it must be refused up front
/// with a message naming the limitation. (An Ed25519 key used to be refused
/// the same way; RFC 8422 puts EdDSA under the ECDHE_ECDSA suites and it is
/// accepted now — see `s_client_s_server_tls12_ed25519_roundtrip`.)
#[cfg(feature = "mldsa")]
#[test]
fn s_server_tls12_refuses_mldsa_key_up_front() {
    use purecrypto::mldsa::MlDsa65PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_tls12_mldsa_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");
    let (key, _) = MlDsa65PrivateKey::generate(&mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::MlDsa65(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_pkcs8_pem()).unwrap();
    for version in ["-tls1_2", "-dtls1_2"] {
        let (_out, err, ok) = run_capture(
            &[
                "s_server",
                version,
                "-cert",
                cert_path.to_str().unwrap(),
                "-key",
                key_path.to_str().unwrap(),
                "-accept",
                "1",
                "-www",
            ],
            b"",
        );
        assert!(!ok);
        assert!(err.contains("not specified for TLS 1.2"), "got: {err}");
        assert!(!err.contains("UnsupportedVersion"), "got: {err}");
        assert!(
            !err.contains("listening"),
            "must be refused before listening: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `s_client -tls1_2` ↔ `s_server -tls1_2` with an Ed25519 server
/// certificate (RFC 8422: EdDSA authenticates the ECDHE_ECDSA suites, the
/// ServerKeyExchange signed `ed25519`): the client's report names the
/// scheme it verified the server under.
#[test]
fn s_client_s_server_tls12_ed25519_roundtrip() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_tls12_ed_rt_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");
    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_pkcs8_pem()).unwrap();

    let server_proc = spawn_server_wait_listening(&[
        "s_server",
        "-tls1_2",
        "-cert",
        cert_path.to_str().unwrap(),
        "-key",
        key_path.to_str().unwrap(),
        "-accept",
        "0",
        "-www",
    ]);
    let port = server_proc.port;
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-tls1_2",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-CAfile",
            cert_path.to_str().unwrap(),
        ],
        b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n",
    );
    server_proc.finish();
    assert!(ok, "s_client -tls1_2 failed: {err}");
    assert!(out.contains("hello from purecrypto s_server"), "{out:?}");
    assert!(err.contains("connected: TLSv1.2"), "{err}");
    assert!(err.contains("cipher suite: TLS_ECDHE_ECDSA_WITH_"), "{err}");
    assert!(err.contains("peer signature: ed25519"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The QUIC server must refuse a key from a different pair before it
/// starts listening (it used to validate the identity only when the first
/// Initial arrived, hanging ~30 s here).
#[test]
fn q_server_refuses_mismatched_key_up_front() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_quic_mismatch_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.pem");
    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    let other = Ed25519PrivateKey::generate(&mut OsRng);
    let other_path = dir.join("other.key");
    std::fs::write(&other_path, other.to_pkcs8_pem()).unwrap();
    let (_out, err, ok) = run_capture(
        &[
            "q_server",
            "-cert",
            cert_path.to_str().unwrap(),
            "-key",
            other_path.to_str().unwrap(),
            "-alpn",
            "h3",
            "-accept",
            "127.0.0.1:1",
        ],
        b"",
    );
    assert!(!ok);
    assert!(err.contains("does not match"), "got: {err}");
    assert!(
        !err.contains("listening"),
        "must be refused before listening: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// New-primitive CLI tests: AEGIS / Ascon-AEAD enc, GMAC, KBKDF, Ascon-Hash256,
// SM2 (genpkey+sign+verify+encrypt+decrypt), and stateful LMS / XMSS.
// ---------------------------------------------------------------------------

#[test]
fn enc_aegis128l_roundtrip() {
    enc_roundtrip(
        "aegis128l",
        "AEGIS-128L",
        "000102030405060708090a0b0c0d0e0f",
        "0f0e0d0c0b0a09080706050403020100", // 16-byte nonce
        b"AEGIS-128L via the enc verb",
    );
}

#[test]
fn enc_aegis256_roundtrip() {
    enc_roundtrip(
        "aegis256",
        "AEGIS-256",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", // 32-byte nonce
        b"AEGIS-256 via the enc verb",
    );
}

#[test]
fn enc_ascon_aead128_roundtrip() {
    enc_roundtrip(
        "ascon",
        "ASCON-AEAD128",
        "000102030405060708090a0b0c0d0e0f",
        "0f0e0d0c0b0a09080706050403020100", // 16-byte nonce
        b"Ascon-AEAD128 via the enc verb",
    );
}

#[test]
fn mac_gmac_roundtrip() {
    // GMAC (AES-128) is deterministic for a fixed (key, nonce, data); assert it
    // is stable and that changing the nonce changes the tag.
    let key = "00112233445566778899aabbccddeeff";
    let nonce = "0102030405060708090a0b0c";
    let (t1, ok) = run(
        &["mac", "-alg", "gmac", "-key", key, "-nonce", nonce],
        b"GMAC message",
    );
    assert!(ok);
    let tag = t1.trim();
    assert_eq!(tag.len(), 32); // 16-byte tag -> 32 hex chars
    assert!(tag.bytes().all(|b| b.is_ascii_hexdigit()));
    // Deterministic: same inputs -> same tag.
    let (t2, ok) = run(
        &["mac", "-alg", "gmac", "-key", key, "-nonce", nonce],
        b"GMAC message",
    );
    assert!(ok);
    assert_eq!(t1, t2);
    // Different nonce -> different tag.
    let (t3, ok) = run(
        &[
            "mac",
            "-alg",
            "gmac",
            "-key",
            key,
            "-nonce",
            "0c0b0a090807060504030201",
        ],
        b"GMAC message",
    );
    assert!(ok);
    assert_ne!(t1, t3);
}

#[test]
fn kdf_kbkdf_counter_deterministic() {
    // SP 800-108 counter mode is deterministic; assert stability and that the
    // label is bound into the derivation.
    let args = |label: &str| {
        vec![
            "kdf".to_string(),
            "kbkdf".to_string(),
            "-mode".to_string(),
            "counter".to_string(),
            "-prf".to_string(),
            "hmac-sha256".to_string(),
            "-ki".to_string(),
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".to_string(),
            "-label".to_string(),
            label.to_string(),
            "-context".to_string(),
            "cafe".to_string(),
            "-len".to_string(),
            "32".to_string(),
        ]
    };
    fn to_refs(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    let a = args("6c6162656c");
    let (o1, ok) = run(&to_refs(&a), b"");
    assert!(ok);
    assert_eq!(o1.trim().len(), 64);
    let (o2, ok) = run(&to_refs(&a), b"");
    assert!(ok);
    assert_eq!(o1, o2);
    let b = args("6c6162656d"); // different label
    let (o3, ok) = run(&to_refs(&b), b"");
    assert!(ok);
    assert_ne!(o1, o3);
}

#[test]
fn hash_ascon_hash256_known_answer() {
    // Ascon-Hash256 of the empty message (NIST SP 800-232 reference value;
    // matches the `hash256_kat` Count-1 vector in src/ascon/hash.rs).
    let (out, ok) = run(&["hash", "ascon-hash256"], b"");
    assert!(ok);
    assert_eq!(
        out.trim(),
        "0b3be5850f2f6b98caf29f8fdea89b64a1fa70aa249b8f839bd53baa304d92b2"
    );
}

#[test]
fn sm2_genpkey_sign_verify_encrypt_decrypt() {
    let dir = std::env::temp_dir().join(format!("pc_sm2_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    // Generate an SM2 private key (SEC1 PEM).
    assert!(
        run(
            &["genpkey", "-algorithm", "SM2", "-out", &p("sm2.key")],
            b""
        )
        .1
    );
    let key = std::fs::read_to_string(dir.join("sm2.key")).unwrap();
    assert!(key.contains("BEGIN EC PRIVATE KEY"));

    std::fs::write(dir.join("msg.bin"), b"SM2 message over the pkeyutl verb").unwrap();

    // Sign (SM2-DSA, default id) with the private key.
    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("sm2.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("sig.bin"),
            ],
            b"",
        )
        .1
    );
    let sig = std::fs::read(dir.join("sig.bin")).unwrap();
    assert!(!sig.is_empty() && sig[0] == 0x30); // DER Ecdsa-Sig-Value SEQUENCE

    // Verify: the pkeyutl verify path derives the SM2 public key from the SEC1
    // private key file (deriving the public point reveals no secret).
    let (vout, ok) = run(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("sm2.key"),
            "-in",
            &p("msg.bin"),
            "-sigfile",
            &p("sig.bin"),
        ],
        b"",
    );
    assert!(ok, "SM2 verify failed: {vout}");
    assert!(vout.contains("verified"));

    // A tampered message must fail to verify.
    std::fs::write(dir.join("bad.bin"), b"SM2 message over the pkeyutl verB").unwrap();
    let (_, bad_ok) = run(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("sm2.key"),
            "-in",
            &p("bad.bin"),
            "-sigfile",
            &p("sig.bin"),
        ],
        b"",
    );
    assert!(!bad_ok, "SM2 verify should reject a tampered message");

    // Explicit public-key input must never derive a public key from SEC1.
    let (_, err, ok) = run_capture(
        &[
            "pkeyutl",
            "encrypt",
            "-pubin",
            "-inkey",
            &p("sm2.key"),
            "-in",
            &p("msg.bin"),
            "-out",
            &p("ct.bin"),
        ],
        b"",
    );
    assert!(!ok && err.contains("-pubin requires"), "{err}");
    assert!(!dir.join("ct.bin").exists());

    // Encrypt to the SM2 public key (derived from the private key file) and
    // decrypt back.
    assert!(
        run(
            &[
                "pkeyutl",
                "encrypt",
                "-inkey",
                &p("sm2.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("ct.bin"),
            ],
            b"",
        )
        .1
    );
    assert!(
        run(
            &[
                "pkeyutl",
                "decrypt",
                "-inkey",
                &p("sm2.key"),
                "-in",
                &p("ct.bin"),
                "-out",
                &p("rt.bin"),
            ],
            b"",
        )
        .1
    );
    let rt = std::fs::read(dir.join("rt.bin")).unwrap();
    assert_eq!(rt, b"SM2 message over the pkeyutl verb");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lms_genpkey_sign_verify_advances_key() {
    let dir = std::env::temp_dir().join(format!("pc_lms_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "LMS-SHA256-H5",
                "-out",
                &p("lms.key")
            ],
            b"",
        )
        .1
    );
    let before = std::fs::read(dir.join("lms.key")).unwrap();
    std::fs::write(dir.join("msg.bin"), b"LMS stateful message").unwrap();

    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("lms.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("sig.bin"),
            ],
            b"",
        )
        .1
    );
    // The stateful key file MUST have advanced (index incremented).
    let after = std::fs::read(dir.join("lms.key")).unwrap();
    assert_eq!(before.len(), after.len());
    assert_ne!(before, after, "LMS key file did not advance after signing");

    // Verify against the (now-advanced) key file: the public key is unchanged,
    // so verification still succeeds.
    let (out, ok) = run(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("lms.key"),
            "-in",
            &p("msg.bin"),
            "-sigfile",
            &p("sig.bin"),
        ],
        b"",
    );
    assert!(ok, "LMS verify failed: {out}");
    assert!(out.contains("verified"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A stateful key reached through a *second name* forks its one-time-signature
/// state, which is a total break of the key:
///
///   * through a **symlink**, the read follows the link but the atomic rewrite
///     renames over the link's own directory entry — the advanced key becomes
///     a new regular file and the link's old target is left sitting at the
///     index just consumed, ready to reuse it;
///   * through a **hard link**, the two names take two different
///     `{path}.lock` sentinels, so the lock no longer serializes concurrent
///     signers.
///
/// Both must be refused outright, and the real key must be untouched.
#[cfg(unix)]
#[test]
fn stateful_key_refuses_symlink_and_hard_link() {
    let dir = std::env::temp_dir().join(format!("pc_lms_alias_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "LMS-SHA256-H5",
                "-out",
                &p("real.key")
            ],
            b"",
        )
        .1
    );
    std::fs::write(dir.join("msg.bin"), b"alias probe").unwrap();
    let pristine = std::fs::read(dir.join("real.key")).unwrap();

    std::os::unix::fs::symlink(dir.join("real.key"), dir.join("link.key")).unwrap();
    let (_o, err, ok) = run_capture(
        &[
            "pkeyutl",
            "sign",
            "-inkey",
            &p("link.key"),
            "-in",
            &p("msg.bin"),
            "-out",
            &p("sig1.bin"),
        ],
        b"",
    );
    assert!(!ok, "signing through a symlinked stateful key must fail");
    assert!(err.contains("symbolic link"), "{err}");
    assert!(!dir.join("sig1.bin").exists());
    assert_eq!(
        std::fs::read(dir.join("real.key")).unwrap(),
        pristine,
        "the refused run must not advance the key"
    );

    std::fs::hard_link(dir.join("real.key"), dir.join("hard.key")).unwrap();
    for name in ["hard.key", "real.key"] {
        let (_o, err, ok) = run_capture(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p(name),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("sig2.bin"),
            ],
            b"",
        );
        assert!(!ok, "signing a hard-linked stateful key ({name}) must fail");
        assert!(err.contains("hard link"), "{err}");
        assert!(!dir.join("sig2.bin").exists());
    }
    assert_eq!(std::fs::read(dir.join("real.key")).unwrap(), pristine);

    // Once the alias is gone the key signs normally again.
    std::fs::remove_file(dir.join("hard.key")).unwrap();
    std::fs::remove_file(dir.join("link.key")).unwrap();
    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("real.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("sig3.bin"),
            ],
            b"",
        )
        .1,
        "an unaliased stateful key must still sign"
    );
    assert_ne!(std::fs::read(dir.join("real.key")).unwrap(), pristine);
    // The lock file is derived from the canonical path and must be released.
    assert!(!dir.join("real.key.lock").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

/// A legacy LMS/HSS key file whose trees are too tall to re-derive on load is
/// a good key, not an unrecognized one: `sign` and `verify` must say what it
/// is and how to convert it, not "unrecognized private key".
#[test]
fn pkeyutl_explains_a_too_tall_legacy_lms_key() {
    let dir = std::env::temp_dir().join(format!("pc_lms_tall_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(dir.join("msg.bin"), b"tall legacy key").unwrap();
    std::fs::write(dir.join("sig.bin"), b"not a signature").unwrap();

    // typecode(LMS, H20) || typecode(LM-OTS, W8) || I || seed || q = 0, the
    // form written before the tree root was stored.
    let mut lms = 8u32.to_be_bytes().to_vec();
    lms.extend_from_slice(&4u32.to_be_bytes());
    lms.extend_from_slice(&[0x11; 16 + 32]);
    lms.extend_from_slice(&0u32.to_be_bytes());
    // The HSS file of the same age: u32(L) || the LMS blocks.
    let hss = [&1u32.to_be_bytes()[..], &lms].concat();

    for (name, key, want) in [
        ("hss.key", &hss, "HssPrivateKey::from_bytes_migrate_legacy"),
        (
            "lms.key",
            &lms,
            "LMS private key is in the legacy file format",
        ),
    ] {
        std::fs::write(dir.join(name), key).unwrap();
        let (key_path, msg, out, sig) = (p(name), p("msg.bin"), p("out.bin"), p("sig.bin"));
        for args in [["sign", "-out", &out], ["verify", "-sigfile", &sig]] {
            let args = [&["pkeyutl"], &args[..], &["-inkey", &key_path, "-in", &msg]].concat();
            let (_o, err, ok) = run_capture(&args, b"");
            assert!(!ok, "{args:?}");
            assert!(err.contains(want), "{args:?}: {err}");
            assert!(!err.contains("unrecognized"), "{args:?}: {err}");
        }
        assert!(!dir.join("out.bin").exists());
        assert_eq!(&std::fs::read(dir.join(name)).unwrap(), key);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A stateful signature consumes a one-time index irreversibly, so every
/// argument it needs must be validated first: a missing `-out` used to burn
/// an index and then exit with "missing -out FILE", leaving nothing behind.
#[test]
fn stateful_sign_validates_out_before_advancing() {
    let dir = std::env::temp_dir().join(format!("pc_lms_out_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "LMS-SHA256-H5",
                "-out",
                &p("lms.key")
            ],
            b"",
        )
        .1
    );
    std::fs::write(dir.join("msg.bin"), b"no -out here").unwrap();
    let before = std::fs::read(dir.join("lms.key")).unwrap();

    let (_o, err, ok) = run_capture(
        &[
            "pkeyutl",
            "sign",
            "-inkey",
            &p("lms.key"),
            "-in",
            &p("msg.bin"),
        ],
        b"",
    );
    assert!(!ok);
    assert!(err.contains("-out"), "{err}");
    let (_, err, ok) = run_capture(
        &[
            "pkeyutl",
            "sign",
            "-inkey",
            "-",
            "-in",
            &p("msg.bin"),
            "-out",
            &p("msg.sig"),
        ],
        &before,
    );
    assert!(!ok && err.contains("stateful signing"), "{err}");
    let (_, err, ok) = run_capture(
        &[
            "pkeyutl",
            "sign",
            "-inkey",
            &p("lms.key"),
            "-in",
            &p("msg.bin"),
            "-out",
            &p("msg.sig"),
            "-pkeyopt",
            "digest:sha256",
        ],
        b"",
    );
    assert!(!ok && err.contains("-pkeyopt"), "{err}");
    assert!(!dir.join("msg.sig").exists());
    assert_eq!(
        std::fs::read(dir.join("lms.key")).unwrap(),
        before,
        "a run that could not emit a signature must not advance the key"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn xmss_genpkey_sign_verify_advances_key() {
    let dir = std::env::temp_dir().join(format!("pc_xmss_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "XMSS-SHA2_10_256",
                "-out",
                &p("xmss.key"),
            ],
            b"",
        )
        .1
    );
    let before = std::fs::read(dir.join("xmss.key")).unwrap();
    std::fs::write(dir.join("msg.bin"), b"XMSS stateful message").unwrap();

    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("xmss.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("sig.bin"),
            ],
            b"",
        )
        .1
    );
    let after = std::fs::read(dir.join("xmss.key")).unwrap();
    assert_eq!(before.len(), after.len());
    assert_ne!(before, after, "XMSS key file did not advance after signing");

    let (out, ok) = run(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("xmss.key"),
            "-in",
            &p("msg.bin"),
            "-sigfile",
            &p("sig.bin"),
        ],
        b"",
    );
    assert!(ok, "XMSS verify failed: {out}");
    assert!(out.contains("verified"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The DTLS handshake driver must hand the engine the real monotonic clock,
/// not the deadline it just asked for: `on_timeout(deadline)` claims every
/// 500 ms socket poll is late, so the ClientHello was resent every 500 ms
/// instead of at 1 s / 2 s / 4 s (RFC 6347 §4.2.4.1) and the retransmit
/// budget was exhausted after ~3 s. Observed against a silent UDP sink.
#[test]
fn dtls_client_retransmits_with_exponential_backoff() {
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sink.local_addr().unwrap().port();
    sink.set_read_timeout(Some(std::time::Duration::from_millis(200)))
        .unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_purecrypto"))
        .args([
            "s_client",
            "-dtls1_2",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-insecure",
            "-quiet",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let t0 = std::time::Instant::now();
    let mut arrivals = Vec::new();
    let mut buf = [0u8; 2048];
    while t0.elapsed() < std::time::Duration::from_secs(8) {
        if sink.recv(&mut buf).is_ok() {
            arrivals.push(t0.elapsed());
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        arrivals.len() >= 3,
        "expected ClientHello retransmits, got {arrivals:?}"
    );
    // 1 s, then doubling: the second copy no earlier than ~1 s after the
    // first, the third no earlier than ~3 s, and never more than five copies
    // (0, 1, 3, 7 s, plus slack) inside the 8 s window.
    let gap = |i: usize| (arrivals[i] - arrivals[0]).as_secs_f64();
    assert!(gap(1) >= 0.9, "2nd ClientHello too early: {arrivals:?}");
    assert!(gap(2) >= 2.7, "3rd ClientHello too early: {arrivals:?}");
    assert!(
        arrivals.len() <= 5,
        "too many retransmits in 8 s: {arrivals:?}"
    );
}

/// A `ca issue` that fails must leave the CA state untouched: a refused
/// `-days` used to consume an audit index (the `serial` counter advanced
/// with no ledger row), and an unwritable `-out` used to append the ledger
/// row — recording, and later letting `ca revoke` accept, a certificate
/// nobody ever received.
#[test]
fn ca_issue_failure_does_not_consume_index_or_ledger_row() {
    let dir = std::env::temp_dir().join(format!("pc_ca_fail_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let d = dir.to_str().unwrap().to_string();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    assert!(run(&["ca", "init", "-dir", &d, "-cn", "Fail CA"], b"").1);
    assert!(
        run(
            &["genpkey", "-algorithm", "EC", "-out", &p("leaf.key")],
            b""
        )
        .1
    );
    let (pubk, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(p("leaf.pub"), pubk).unwrap();
    let serial_before = std::fs::read_to_string(dir.join("serial")).unwrap();
    let ledger_before = std::fs::read_to_string(dir.join("issued.jsonl")).unwrap_or_default();

    // Refused validity.
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "x",
            "-days",
            "0",
            "-out",
            &p("a.crt"),
        ],
        b"",
    );
    assert!(!ok, "-days 0 must be refused");
    assert!(err.contains("-days must be at least 1"), "got: {err}");
    // Unwritable output path.
    let bad_out = dir.join("no-such-dir").join("b.crt");
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "y",
            "-out",
            bad_out.to_str().unwrap(),
        ],
        b"",
    );
    assert!(!ok, "an unwritable -out must fail");
    assert!(
        err.contains("cannot") && err.contains("no-such-dir"),
        "got: {err}"
    );

    assert_eq!(
        std::fs::read_to_string(dir.join("serial")).unwrap(),
        serial_before,
        "a failed issuance consumed an audit index"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("issued.jsonl")).unwrap_or_default(),
        ledger_before,
        "a failed issuance left a ledger row for a certificate that was never delivered"
    );
    // A good issuance afterwards still works and records exactly one row.
    assert!(
        run(
            &[
                "ca",
                "issue",
                "-dir",
                &d,
                "-pubkey",
                &p("leaf.pub"),
                "-cn",
                "z",
                "-out",
                &p("c.crt")
            ],
            b"",
        )
        .1
    );
    let ledger = std::fs::read_to_string(dir.join("issued.jsonl")).unwrap();
    assert_eq!(ledger.lines().count(), ledger_before.lines().count() + 1);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Argument handling: stray positionals, `-` for stdin, non-secret inputs,
// `pkeyutl verify -pubin`
// ---------------------------------------------------------------------------

/// Extra positional arguments used to be silently ignored, so
/// `hash sha256 a b` hashed `a` alone with exit 0 and a flag value that
/// lost its flag simply vanished. Every subcommand now refuses them.
#[test]
fn extra_positional_arguments_are_refused() {
    let dir = std::env::temp_dir().join(format!("pc_extra_pos_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(dir.join("a.txt"), b"alpha").unwrap();
    std::fs::write(dir.join("k.bin"), [7u8; 32]).unwrap();

    let refused = |args: &[&str]| {
        let (out, err, ok) = run_capture(args, b"");
        assert!(!ok, "{args:?} must be refused");
        assert!(
            err.contains("unexpected argument(s): stray"),
            "{args:?}: expected the stray-argument diagnostic, got stderr: {err}"
        );
        assert!(
            out.is_empty(),
            "{args:?}: nothing may be emitted, got {out:?}"
        );
    };
    refused(&[
        "genpkey",
        "-algorithm",
        "ED448",
        "-out",
        &p("new.key"),
        "stray",
    ]);
    assert!(!dir.join("new.key").exists());
    for cmd in ["pkey", "req", "pkcs12", "x509"] {
        refused(&[cmd, "stray"]);
    }
    refused(&["hash", "sha256", &p("a.txt"), "stray"]);
    refused(&["rand", "4", "stray"]);
    refused(&[
        "mac",
        "-alg",
        "hmac-sha256",
        "-keyfile",
        &p("k.bin"),
        &p("a.txt"),
        "stray",
    ]);
    // With `-in` the message is already named: any positional is extra.
    refused(&[
        "mac",
        "-alg",
        "hmac-sha256",
        "-keyfile",
        &p("k.bin"),
        "-in",
        &p("a.txt"),
        "stray",
    ]);
    refused(&[
        "enc",
        "-alg",
        "AES-256-GCM",
        "-keyfile",
        &p("k.bin"),
        "-nonce",
        "010203040506070809101112",
        "-in",
        &p("a.txt"),
        "stray",
    ]);
    refused(&[
        "kdf",
        "hkdf",
        "stray",
        "-hash",
        "sha256",
        "-ikmfile",
        &p("k.bin"),
        "-len",
        "16",
    ]);
    refused(&["kem", "keygen", "stray"]);
    refused(&[
        "pkeyutl",
        "sign",
        "stray",
        "-inkey",
        &p("k.bin"),
        "-in",
        &p("a.txt"),
    ]);
    refused(&[
        "kex",
        "-alg",
        "X25519",
        "-key",
        &p("k.bin"),
        "-peer",
        &p("k.bin"),
        "stray",
    ]);
    refused(&["ca", "init", "stray", "-dir", &p("ca")]);

    // The legitimate forms still work.
    let (out, ok) = run(&["hash", "sha256", &p("a.txt")], b"");
    assert!(ok);
    assert_eq!(out.trim().len(), 64);
    let (out, ok) = run(&["hash", "sha256"], b"alpha");
    assert!(ok);
    assert_eq!(out.trim().len(), 64);

    let _ = std::fs::remove_dir_all(&dir);
}

/// `-` names stdin for every input flag, and there is only one stdin: a
/// second input resolving to it is refused instead of silently reading empty.
#[test]
fn dash_reads_stdin_for_file_flags() {
    let dir = std::env::temp_dir().join(format!("pc_dash_stdin_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let key = [0x42u8; 32];
    std::fs::write(dir.join("k.bin"), key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("k.bin"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    std::fs::write(dir.join("msg.txt"), b"the message").unwrap();

    // `-keyfile -`: the key arrives on stdin, the message from the file.
    let (from_file, ok) = run(
        &[
            "mac",
            "-alg",
            "hmac-sha256",
            "-keyfile",
            &p("k.bin"),
            "-in",
            &p("msg.txt"),
        ],
        b"",
    );
    assert!(ok);
    let (from_stdin, err, ok) = run_capture(
        &[
            "mac",
            "-alg",
            "hmac-sha256",
            "-keyfile",
            "-",
            "-in",
            &p("msg.txt"),
        ],
        &key,
    );
    assert!(ok, "{err}");
    assert_eq!(
        from_stdin, from_file,
        "the key read from stdin must be the same key"
    );
    assert!(
        !err.contains("group/other-readable"),
        "stdin has no permissions to warn about: {err}"
    );

    // `-keyfile -` with the message left to default to stdin: two inputs on
    // one stdin. Refused by name, nothing emitted.
    let (out, err, ok) = run_capture(&["mac", "-alg", "hmac-sha256", "-keyfile", "-"], &key);
    assert!(!ok);
    assert!(out.is_empty(), "got {out:?}");
    assert!(
        err.contains("only one input per invocation can come from stdin"),
        "got: {err}"
    );
    // Same for two explicit dashes.
    let (_out, err, ok) = run_capture(
        &["mac", "-alg", "hmac-sha256", "-keyfile", "-", "-in", "-"],
        &key,
    );
    assert!(!ok);
    assert!(err.contains("only one input per invocation"), "got: {err}");

    // `pkeyutl sign -in -` / `verify -sigfile -`: a signature round trip
    // with the message, then the signature, piped in.
    let (key_pem, ok) = run(&["genpkey", "-algorithm", "ED25519"], b"");
    assert!(ok);
    std::fs::write(dir.join("ed.key"), &key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("ed.key"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let (_o, err, ok) = run_capture(
        &[
            "pkeyutl",
            "sign",
            "-inkey",
            &p("ed.key"),
            "-in",
            "-",
            "-out",
            &p("msg.sig"),
        ],
        b"the message",
    );
    assert!(ok, "{err}");
    let sig = std::fs::read(dir.join("msg.sig")).unwrap();
    let (pub_pem, ok) = run(&["pkey", "-in", &p("ed.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("ed.pub"), pub_pem).unwrap();
    let (out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("ed.pub"),
            "-pubin",
            "-sigfile",
            "-",
            "-in",
            &p("msg.txt"),
        ],
        &sig,
    );
    assert!(ok, "{err}");
    assert!(out.contains("Signature verified"), "got {out:?}");

    // `enc -aadfile -`: AAD from stdin round-trips.
    let nonce = "010203040506070809101112";
    let (_o, err, ok) = run_capture(
        &[
            "enc",
            "-alg",
            "AES-256-GCM",
            "-keyfile",
            &p("k.bin"),
            "-nonce",
            nonce,
            "-aadfile",
            "-",
            "-in",
            &p("msg.txt"),
            "-out",
            &p("ct.bin"),
        ],
        b"header",
    );
    assert!(ok, "{err}");
    std::fs::write(dir.join("aad.bin"), b"header").unwrap();
    let (pt, err, ok) = run_capture(
        &[
            "enc",
            "-alg",
            "AES-256-GCM",
            "-keyfile",
            &p("k.bin"),
            "-nonce",
            nonce,
            "-d",
            "-aadfile",
            &p("aad.bin"),
            "-in",
            &p("ct.bin"),
        ],
        b"",
    );
    assert!(ok, "{err}");
    assert_eq!(pt, "the message");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Associated data is authenticated, not secret: a world-readable
/// `-aadfile` must not draw the private-key permission warning (the key
/// file still does).
#[cfg(unix)]
#[test]
fn aadfile_permissions_are_not_warned_about() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pc_aad_perms_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(dir.join("k.bin"), [9u8; 32]).unwrap();
    std::fs::set_permissions(dir.join("k.bin"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(dir.join("aad.bin"), b"public header").unwrap();
    std::fs::set_permissions(dir.join("aad.bin"), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(dir.join("pt.bin"), b"plain").unwrap();

    let args = [
        "enc",
        "-alg",
        "AES-256-GCM",
        "-keyfile",
        &p("k.bin"),
        "-nonce",
        "010203040506070809101112",
        "-aadfile",
        &p("aad.bin"),
        "-in",
        &p("pt.bin"),
        "-out",
        &p("ct.bin"),
    ];
    let (_out, err, ok) = run_capture(&args, b"");
    assert!(ok, "{err}");
    assert!(
        !err.contains("group/other-readable"),
        "a 0644 AAD file is not a secret, got stderr: {err}"
    );

    // The key file is still screened.
    std::fs::set_permissions(dir.join("k.bin"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let _ = std::fs::remove_file(dir.join("ct.bin"));
    let (_out, err, ok) = run_capture(&args, b"");
    assert!(ok, "{err}");
    assert!(
        err.contains("k.bin is group/other-readable"),
        "the key file warning must remain, got stderr: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pkeyutl_sign_from_stdin_and_verify_with_private_key() {
    let dir = std::env::temp_dir().join(format!("pc_sign_stdin_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(p("msg"), b"message").unwrap();
    for alg in ["EC", "ED25519"] {
        let (pem, ok) = run(&["genpkey", "-algorithm", alg, "-out", "-"], b"");
        assert!(ok);
        let (_, err, ok) = run_capture(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                "-",
                "-in",
                &p("msg"),
                "-out",
                &p("sig"),
            ],
            pem.as_bytes(),
        );
        assert!(ok, "{alg}: {err}");
        let (_, err, ok) = run_capture(
            &[
                "pkeyutl",
                "verify",
                "-inkey",
                "-",
                "-in",
                &p("msg"),
                "-sigfile",
                &p("sig"),
            ],
            pem.as_bytes(),
        );
        assert!(ok, "{alg}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `pkeyutl verify -pubin` was accepted and ignored: `-inkey` was
/// auto-detected regardless, so a private key slipped through under a flag
/// that promised a public one. The flag now means what it says.
#[test]
fn pkeyutl_verify_pubin_requires_a_public_key() {
    let dir = std::env::temp_dir().join(format!("pc_verify_pubin_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(
        run(
            &["genpkey", "-algorithm", "ED25519", "-out", &p("ed.key")],
            b""
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("ed.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("ed.pub"), pub_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // World-readable on purpose: public material must not be warned about.
        std::fs::set_permissions(dir.join("ed.pub"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
    }
    std::fs::write(dir.join("msg.bin"), b"sign me").unwrap();
    assert!(
        run(
            &[
                "pkeyutl",
                "sign",
                "-inkey",
                &p("ed.key"),
                "-in",
                &p("msg.bin"),
                "-out",
                &p("msg.sig")
            ],
            b"",
        )
        .1
    );

    // SPKI under -pubin: verifies, and no permission warning for public material.
    let (out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("ed.pub"),
            "-pubin",
            "-sigfile",
            &p("msg.sig"),
            "-in",
            &p("msg.bin"),
        ],
        b"",
    );
    assert!(ok, "{err}");
    assert!(out.contains("Signature verified"), "got {out:?}");
    assert!(!err.contains("group/other-readable"), "got: {err}");

    // A private key under -pubin is refused by name.
    let (out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("ed.key"),
            "-pubin",
            "-sigfile",
            &p("msg.sig"),
            "-in",
            &p("msg.bin"),
        ],
        b"",
    );
    assert!(!ok);
    assert!(out.is_empty(), "got {out:?}");
    assert!(err.contains("-pubin requires"), "got: {err}");

    // Without the flag the SPKI is still auto-detected, as before.
    let (out, err, ok) = run_capture(
        &[
            "pkeyutl",
            "verify",
            "-inkey",
            &p("ed.pub"),
            "-sigfile",
            &p("msg.sig"),
            "-in",
            &p("msg.bin"),
        ],
        b"",
    );
    assert!(ok, "{err}");
    assert!(out.contains("Signature verified"), "got {out:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A template's `[name_constraints]` section can scope a sub-CA by
/// rfc822Name, URI and directoryName subtrees, not just dNSName: the issued
/// certificate's extension parses back with exactly those subtrees.
#[test]
fn template_name_constraints_email_and_dn_subtrees() {
    use purecrypto::der::Reader;
    let dir = std::env::temp_dir().join(format!("pc_nc_forms_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap().to_string();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    assert!(run(&["ca", "init", "-dir", &d, "-cn", "Forms Root"], b"").1);
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("sub.key")
            ],
            b"",
        )
        .1
    );
    let (pub_pem, ok) = run(&["pkey", "-in", &p("sub.key"), "-pubout"], b"");
    assert!(ok);
    std::fs::write(dir.join("sub.pub"), pub_pem).unwrap();

    let tmpl = r#"name = "scoped-sub-ca"

[basic_constraints]
ca = true
path_len = 0

[key_usage]
critical = true
key_cert_sign = true
crl_sign = true

[name_constraints]
permitted_dns = [".corp.example"]
permitted_email = [".corp.example", "ops@corp.example"]
permitted_dn = ["/O=Example Corp/C=US"]
excluded_uri = [".evil.example"]
excluded_dn = ["/OU=Contractors"]
"#;
    std::fs::write(dir.join("scoped.toml"), tmpl).unwrap();
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-ca",
            "-template-file",
            &p("scoped.toml"),
            "-pubkey",
            &p("sub.pub"),
            "-cn",
            "Scoped Sub CA",
            "-out",
            &p("sub.crt"),
        ],
        b"",
    );
    assert!(ok, "issuing the scoped sub-CA failed: {err}");

    let pem = std::fs::read_to_string(dir.join("sub.crt")).unwrap();
    let cert = purecrypto::x509::Certificate::from_pem(&pem).unwrap();
    let nc = cert
        .name_constraints()
        .expect("extension parses")
        .expect("extension present");
    assert_eq!(nc.permitted.dns, [".corp.example"]);
    assert_eq!(nc.permitted.email, [".corp.example", "ops@corp.example"]);
    assert!(nc.permitted.uri.is_empty());
    assert!(nc.excluded.dns.is_empty());
    assert!(nc.excluded.email.is_empty());
    assert_eq!(nc.excluded.uri, [".evil.example"]);
    assert_eq!(nc.permitted.directory.len(), 1);
    assert_eq!(nc.excluded.directory.len(), 1);

    // Decode a directoryName subtree (`Name ::= SEQUENCE OF SET OF
    // AttributeTypeAndValue`) into (attribute OID, value) pairs.
    let rdns = |name_der: &[u8]| -> Vec<(Vec<u8>, String)> {
        let mut out = Vec::new();
        let mut r = Reader::new(name_der);
        let mut seq = r.read_sequence().unwrap();
        while !seq.is_empty() {
            let set = seq.read_tlv(0x31).unwrap();
            let mut set_r = Reader::new(set);
            let mut atv = set_r.read_sequence().unwrap();
            let oid = atv.read_oid().unwrap().to_vec();
            let (_tag, value) = atv.read_any().unwrap();
            out.push((oid, String::from_utf8(value.to_vec()).unwrap()));
        }
        out
    };
    // countryName 2.5.4.6, organizationName 2.5.4.10, organizationalUnitName
    // 2.5.4.11 — the library encodes a DN's RDNs in C, O, OU, CN order
    // whatever order `-subj` listed them in.
    assert_eq!(
        rdns(&nc.permitted.directory[0]),
        [
            (vec![0x55, 0x04, 0x06], "US".to_string()),
            (vec![0x55, 0x04, 0x0a], "Example Corp".to_string()),
        ]
    );
    assert_eq!(
        rdns(&nc.excluded.directory[0]),
        [(vec![0x55, 0x04, 0x0b], "Contractors".to_string())]
    );

    // A malformed DN entry is refused before anything is issued.
    std::fs::write(
        dir.join("bad.toml"),
        "name = \"bad\"\n\n[basic_constraints]\nca = true\n\n[name_constraints]\npermitted_dn = [\"/X=1\"]\n",
    )
    .unwrap();
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-ca",
            "-template-file",
            &p("bad.toml"),
            "-pubkey",
            &p("sub.pub"),
            "-cn",
            "Bad Sub CA",
            "-out",
            &p("bad.crt"),
        ],
        b"",
    );
    assert!(!ok);
    assert!(
        err.contains("name_constraints.permitted_dn")
            && err.contains("unsupported subject attribute"),
        "got: {err}"
    );
    assert!(!dir.join("bad.crt").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

/// A CA plus a leaf for `public.example` + `secret.example` (the ECHConfig
/// public_name and the hidden name), built with the CLI itself. Returns
/// `(dir, path-joiner)`.
#[cfg(feature = "ech")]
fn ech_test_pki(tag: &str) -> (std::path::PathBuf, impl Fn(&str) -> String) {
    let dir = std::env::temp_dir().join(format!("pc_ech_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.clone();
    let p = move |f: &str| d.join(f).to_str().unwrap().to_string();
    let steps: [Vec<String>; 5] = [
        vec![
            "genpkey",
            "-algorithm",
            "EC",
            "-curve",
            "P-256",
            "-out",
            &p("ca.key"),
        ],
        vec![
            "x509",
            "-new",
            "-ca",
            "-key",
            &p("ca.key"),
            "-subj",
            "/CN=ECH test CA",
            "-out",
            &p("ca.crt"),
        ],
        vec![
            "genpkey",
            "-algorithm",
            "EC",
            "-curve",
            "P-256",
            "-out",
            &p("leaf.key"),
        ],
        vec![
            "req",
            "-key",
            &p("leaf.key"),
            "-subj",
            "/CN=public.example",
            "-out",
            &p("leaf.csr"),
        ],
        vec![
            "x509",
            "-req",
            "-in",
            &p("leaf.csr"),
            "-CA",
            &p("ca.crt"),
            "-CAkey",
            &p("ca.key"),
            "-san",
            "public.example,secret.example",
            "-out",
            &p("leaf.crt"),
        ],
    ]
    .map(|v| v.into_iter().map(str::to_string).collect());
    for args in &steps {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (_, err, ok) = run_capture(&args, b"");
        assert!(ok, "{args:?} failed: {err}");
    }
    (dir, p)
}

#[cfg(feature = "ech")]
fn ech_generate(p: &impl Fn(&str) -> String, prefix: &str, config_id: &str) {
    let (_, err, ok) = run_capture(
        &[
            "generate-ech",
            "-public-name",
            "public.example",
            "-config-id",
            config_id,
            "-out-ech-config-list",
            &p(&format!("{prefix}.list")),
            "-out-ech-config",
            &p(&format!("{prefix}.cfg")),
            "-out-private-key",
            &p(&format!("{prefix}.key")),
        ],
        b"",
    );
    assert!(ok, "generate-ech failed: {err}");
}

/// `generate-ech` + `s_server -ech-key/-ech-config` + `s_client
/// -ech-config-list`: the hidden name reaches the server and data flows;
/// with a stale config the server rejects, the client authenticates
/// `public.example`, reports ECH as rejected, saves `retry_configs` (the
/// server's own list) and fails. External interop with BoringSSL is
/// `tools/ech-interop/run.sh`; this is the CLI's own loopback.
#[cfg(feature = "ech")]
#[test]
fn s_client_s_server_ech_accept_and_reject() {
    let (dir, p) = ech_test_pki("accept_reject");
    ech_generate(&p, "live", "7");
    ech_generate(&p, "stale", "7");
    let (cert, key, ech_key, ech_cfg) =
        (p("leaf.crt"), p("leaf.key"), p("live.key"), p("live.cfg"));
    let server_args = [
        "s_server",
        "-cert",
        &cert,
        "-key",
        &key,
        "-accept",
        "0",
        "-www",
        "-ech-key",
        &ech_key,
        "-ech-config",
        &ech_cfg,
    ];

    // Accepted. The server is single-shot: it serves this one connection,
    // exits on its own, and `finish_with_stderr` hands back everything it
    // logged only once the process is gone and its stderr has hit EOF.
    let server = spawn_server_wait_listening(&server_args);
    let port = server.port;
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-CAfile",
            &p("ca.crt"),
            "-servername",
            "secret.example",
            "-ech-config-list",
            &p("live.list"),
        ],
        b"GET / HTTP/1.0\r\n\r\n",
    );
    let server_err = server.finish_with_stderr();
    assert!(ok, "s_client failed: {err}");
    assert!(err.contains("ECH: accepted"), "client stderr: {err}");
    assert!(
        out.contains("hello from purecrypto s_server"),
        "client stdout: {out}"
    );
    assert!(
        server_err.contains("SNI: secret.example"),
        "server stderr: {server_err}"
    );
    assert!(
        server_err.contains("ECH: accepted"),
        "server stderr: {server_err}"
    );

    // Rejected: same public_name and config_id, a key the server lacks.
    let server = spawn_server_wait_listening(&server_args);
    let port = server.port;
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-CAfile",
            &p("ca.crt"),
            "-servername",
            "secret.example",
            "-ech-config-list",
            &p("stale.list"),
            "-ech-retry-configs-out",
            &p("retry.bin"),
        ],
        b"GET / HTTP/1.0\r\n\r\n",
    );
    let server_err = server.finish_with_stderr();
    assert!(!ok, "a rejected ECH connection must fail");
    assert!(err.contains("ECH: rejected"), "client stderr: {err}");
    assert!(
        !out.contains("hello from purecrypto s_server"),
        "client stdout: {out}"
    );
    assert_eq!(
        std::fs::read(p("retry.bin")).unwrap(),
        std::fs::read(p("live.list")).unwrap(),
        "retry_configs must be the server's ECHConfigList"
    );
    assert!(
        server_err.contains("SNI: public.example"),
        "server stderr: {server_err}"
    );
    assert!(
        server_err.contains("ECH: not accepted"),
        "server stderr: {server_err}"
    );
    assert!(
        !server_err.contains("secret.example"),
        "server stderr: {server_err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The `retry_configs` a server sends are written wherever
/// `-ech-retry-configs-out` points: not over the client's own key or
/// certificate. Refused up front, not once the server has answered.
#[test]
fn s_client_ech_retry_configs_never_overwrite_the_identity() {
    let dir = std::env::temp_dir().join(format!("pc_ech_collision_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    for target in [&key, &cert] {
        let before = std::fs::read(target).unwrap();
        let (_out, err, ok) = run_capture(
            &[
                "s_client",
                "-connect",
                "[::1]:1",
                "-insecure",
                "-cert",
                &cert,
                "-key",
                &key,
                "-ech-config-list",
                "no.list",
                "-ech-retry-configs-out",
                target,
            ],
            b"",
        );
        assert!(!ok && err.contains("same file"), "{target}: {err}");
        assert_eq!(std::fs::read(target).unwrap(), before);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Without the `ech` feature the ECH flags are refused — never ignored,
/// which would send the hidden name in the clear.
#[cfg(not(feature = "ech"))]
#[test]
fn ech_flags_are_refused_without_the_feature() {
    for args in [
        &["s_client", "-connect", "127.0.0.1:9", "-ech-grease"][..],
        &[
            "s_client",
            "-connect",
            "127.0.0.1:9",
            "-ech-config-list",
            "missing.bin",
        ][..],
    ] {
        let (_, err, ok) = run_capture(args, b"");
        assert!(!ok, "{args:?} must fail");
        assert!(err.contains("--features ech"), "{args:?}: {err}");
    }
}

#[test]
fn certificate_bundles_reject_partial_chains() {
    let dir = std::env::temp_dir().join(format!("pc_bundle_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let pem = std::fs::read_to_string(&cert).unwrap();
    let partial = format!("{pem}\n-----BEGIN CERTIFICATE-----\n");
    for args in [
        &[
            "pkcs12",
            "-export",
            "-inkey",
            &key,
            "-in",
            "-",
            "-passout",
            "pass:test",
        ][..],
        &["s_client", "-connect", "127.0.0.1:9", "-CAfile", "-"],
    ] {
        let (out, err, ok) = run_capture(args, partial.as_bytes());
        assert!(
            !ok && out.is_empty() && err.contains("certificate #2"),
            "{args:?}: {out} {err}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// `pkcs12 -export` bundles a key with its chain into an archive that
/// `pkcs12 -in` unpacks again (MAC-checked: a wrong password is refused),
/// and refuses a key that does not belong to the leaf.
#[test]
fn pkcs12_export_and_unpack_round_trip() {
    let dir = std::env::temp_dir().join(format!("pc_cli_p12_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    let ok = |args: &[&str]| run(args, b"").1;
    assert!(ok(&[
        "genpkey",
        "-algorithm",
        "EC",
        "-curve",
        "P-256",
        "-out",
        &p("ca.key")
    ]));
    assert!(ok(&[
        "x509",
        "-new",
        "-ca",
        "-key",
        &p("ca.key"),
        "-subj",
        "/CN=p12 CA",
        "-out",
        &p("ca.crt")
    ]));
    // The leaf key in PKCS#8 form (as `openssl genpkey` writes) and an RSA
    // PKCS#1 key that does not match the leaf.
    assert!(ok(&[
        "genpkey",
        "-algorithm",
        "ED25519",
        "-out",
        &p("leaf.key")
    ]));
    assert!(ok(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-bits",
        "2048",
        "-out",
        &p("other.key")
    ]));
    assert!(ok(&[
        "req",
        "-key",
        &p("leaf.key"),
        "-subj",
        "/CN=localhost",
        "-out",
        &p("leaf.csr")
    ]));
    assert!(ok(&[
        "x509",
        "-req",
        "-in",
        &p("leaf.csr"),
        "-CA",
        &p("ca.crt"),
        "-CAkey",
        &p("ca.key"),
        "-san",
        "localhost",
        "-out",
        &p("leaf.crt")
    ]));

    let export = |key: &str, out: &str| {
        run(
            &[
                "pkcs12",
                "-export",
                "-inkey",
                &p(key),
                "-in",
                &p("leaf.crt"),
                "-certfile",
                &p("ca.crt"),
                "-name",
                "round trip",
                "-passout",
                "pass:secret",
                "-out",
                &p(out),
            ],
            b"",
        )
    };
    let (_, _, ok_mismatch) = run_capture(
        &[
            "pkcs12",
            "-export",
            "-inkey",
            &p("other.key"),
            "-in",
            &p("leaf.crt"),
            "-passout",
            "pass:secret",
            "-out",
            &p("bad.p12"),
        ],
        b"",
    );
    assert!(
        !ok_mismatch,
        "a key that does not match the leaf must be refused"
    );
    assert!(!dir.join("bad.p12").exists());
    for input in ["leaf.key", "leaf.crt", "ca.crt"] {
        let path = |name: &str| {
            if name == input {
                "-".to_owned()
            } else {
                p(name)
            }
        };
        let (_, err, success) = run_capture(
            &[
                "pkcs12",
                "-export",
                "-inkey",
                &path("leaf.key"),
                "-in",
                &path("leaf.crt"),
                "-certfile",
                &path("ca.crt"),
                "-passout",
                "pass:secret",
                "-out",
                &p(&format!("stdin-{input}.p12")),
            ],
            &std::fs::read(p(input)).unwrap(),
        );
        assert!(success, "stdin for {input}: {err}");
    }
    assert!(export("leaf.key", "id.p12").1);
    let (_, ok_twice) = export("leaf.key", "id.p12");
    assert!(!ok_twice, "an existing archive must not be overwritten");

    let (info, ok_info) = run(
        &[
            "pkcs12",
            "-in",
            &p("id.p12"),
            "-passin",
            "pass:secret",
            "-info",
        ],
        b"",
    );
    assert!(ok_info, "{info}");
    assert!(
        info.contains("1 private key(s), 2 certificate(s)"),
        "{info}"
    );
    assert!(
        info.contains("certificate 0: subject CN=localhost"),
        "{info}"
    );
    assert!(info.contains("certificate 1: subject CN=p12 CA"), "{info}");
    assert!(info.contains("friendly name: round trip"), "{info}");

    let (_, _, ok_wrong) = run_capture(
        &[
            "pkcs12",
            "-in",
            &p("id.p12"),
            "-passin",
            "pass:wrong",
            "-info",
        ],
        b"",
    );
    assert!(!ok_wrong, "a wrong password must fail the MAC check");

    // The unpacked PEM: the key first, then the chain, and the key still
    // signs (it is the same key the CSR was made with).
    let (certs, ok_certs) = run(
        &[
            "pkcs12",
            "-in",
            &p("id.p12"),
            "-passin",
            "pass:secret",
            "-nokeys",
        ],
        b"",
    );
    assert!(ok_certs);
    assert_eq!(certs.matches("-----BEGIN CERTIFICATE-----").count(), 2);
    assert!(!certs.contains("PRIVATE KEY"));
    assert!(ok(&[
        "pkcs12",
        "-in",
        &p("id.p12"),
        "-passin",
        "pass:secret",
        "-nocerts",
        "-out",
        &p("back.key")
    ]));
    let back = std::fs::read_to_string(p("back.key")).unwrap();
    assert!(back.starts_with("-----BEGIN PRIVATE KEY-----"), "{back}");
    let orig = std::fs::read_to_string(p("leaf.key")).unwrap();
    assert_eq!(
        back.trim(),
        orig.trim(),
        "the PKCS#8 key must round-trip byte for byte"
    );
}

/// A UDP relay in front of the server on `target` that forwards everything
/// between it and the one client that talks to the relay, except the
/// datagrams `drop` claims: it is called with the direction (`true` =
/// client to server) and the datagram. Returns the relay's port; the
/// thread ends with the test process.
fn spawn_udp_relay(target: u16, drop: impl FnMut(bool, &[u8]) -> bool + Send + 'static) -> u16 {
    let back = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    spawn_udp_relay_through(back, target, drop)
}

/// [`spawn_udp_relay`] with the socket the server sees as the client's: a
/// clone of it lets a test inject datagrams that appear to come from there.
fn spawn_udp_relay_through(
    back: std::net::UdpSocket,
    target: u16,
    mut drop: impl FnMut(bool, &[u8]) -> bool + Send + 'static,
) -> u16 {
    let front = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = front.local_addr().unwrap().port();
    back.connect(("127.0.0.1", target)).unwrap();
    let poll = Some(std::time::Duration::from_millis(5));
    front.set_read_timeout(poll).unwrap();
    back.set_read_timeout(poll).unwrap();
    std::thread::spawn(move || {
        let mut client = None;
        let mut buf = [0u8; 4096];
        loop {
            if let Ok((n, from)) = front.recv_from(&mut buf) {
                client = Some(from);
                if !drop(true, &buf[..n]) {
                    let _ = back.send(&buf[..n]);
                }
            }
            if let Ok(n) = back.recv(&mut buf)
                && let Some(to) = client
                && !drop(false, &buf[..n])
            {
                let _ = front.send_to(&buf[..n], to);
            }
        }
    });
    port
}

/// Writes a self-signed P-256 identity for 127.0.0.1 into `dir`; returns
/// the certificate and key paths.
fn write_dtls_identity(dir: &std::path::Path) -> (String, String) {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    std::fs::create_dir_all(dir).unwrap();
    let mut rng = OsRng;
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("127.0.0.1"),
        &validity,
        1,
        false,
        &["127.0.0.1"],
    )
    .unwrap();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");
    std::fs::write(&cert_path, cert.to_pem()).unwrap();
    std::fs::write(&key_path, key.to_sec1_pem()).unwrap();
    (
        cert_path.to_str().unwrap().to_string(),
        key_path.to_str().unwrap().to_string(),
    )
}

#[test]
fn ipv6_loopback_and_last_protocol_flag() {
    // IPv6 may be disabled in a container or on the CI runner.
    if std::net::TcpListener::bind("[::1]:0").is_err()
        || std::net::UdpSocket::bind("[::1]:0").is_err()
    {
        return;
    }
    let dir = std::env::temp_dir().join(format!("pc_ipv6_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    for (protocol, server_opts, client_opts, report, replies) in [
        (
            "--tls1_3",
            &[][..],
            &["-read_timeout", "1"][..],
            "connected: TLSv1.3",
            1,
        ),
        (
            "-dtls1_3",
            &["-cid_len", "4"][..],
            &["-cid_len", "4", "-rebind", "-read_timeout", "1"][..],
            "rebind: [::1]:",
            2,
        ),
        (
            "-quic",
            &[][..],
            &["-exchanges", "2", "-migrate"][..],
            "migrated: now sending from [::1]:",
            2,
        ),
    ] {
        let mut server = vec![
            "s_server", "-tls1_2", protocol, "-accept", "[::1]:0", "-cert", &cert, "-key", &key,
            "-alpn", "h3",
        ];
        server.extend(server_opts);
        let peer = spawn_server_wait_listening(&server);
        let target = format!("[::1]:{}", peer.port);
        let mut client = vec![
            "s_client",
            "-tls1_2",
            protocol,
            "-connect",
            &target,
            "-alpn",
            "h3",
            "-insecure",
        ];
        client.extend(client_opts);
        let (out, err, ok) = run_capture(&client, b"ping\n");
        let server_log = peer.finish_with_stderr();
        assert!(
            ok && err.contains(report),
            "{protocol}: {err}\n{server_log}"
        );
        assert_eq!(
            out,
            "ping\n".repeat(replies),
            "{protocol}: {err}\n{server_log}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// RFC 8879 in both directions over the CLI: with mTLS (`-Verify`), the
/// server compresses its certificate for the client and the client its
/// certificate for the server, each with the first of its own algorithms
/// the other side listed; `-cert_comp` pins the algorithm, `-cert_comp_own`
/// sets the send side alone and `-no_cert_comp` turns both directions off.
/// The `… certificate compression:` report lines on both sides are what
/// the interop harness reads.
#[cfg(feature = "cert-compression")]
#[test]
fn s_client_s_server_compress_both_certificates() {
    let dir = std::env::temp_dir().join(format!("pc_certcomp_{}", std::process::id()));
    let (server_cert, server_key) = write_dtls_identity(&dir.join("server"));
    let (client_cert, client_key) = write_dtls_identity(&dir.join("client"));
    // (server flags, client flags, server's own, client's own)
    let cases: [(&[&str], &[&str], &str, &str); 5] = [
        // Both sides advertise the default list, zstd first.
        (&[], &[], "zstd", "zstd"),
        (
            &["-cert_comp", "zstd"],
            &["-cert_comp", "zstd"],
            "zstd",
            "zstd",
        ),
        // The client accepts everything but sends plain; the server's
        // send list is brotli alone.
        (
            &["-cert_comp", "brotli"],
            &["-cert_comp_own", "none"],
            "brotli",
            "none",
        ),
        // The server accepts zlib only but sends with zstd; the client
        // prefers zstd for its own and accepts the defaults.
        (
            &["-cert_comp", "zlib", "-cert_comp_own", "zstd"],
            &["-cert_comp_own", "zstd,zlib"],
            "zstd",
            "zlib",
        ),
        (&["-no_cert_comp"], &[], "none", "none"),
    ];
    for (server_flags, client_flags, server_own, client_own) in cases {
        let mut server_args = vec![
            "s_server",
            "-cert",
            &server_cert,
            "-key",
            &server_key,
            "-accept",
            "0",
            "-Verify",
            &client_cert,
        ];
        server_args.extend_from_slice(server_flags);
        let server = spawn_server_wait_listening(&server_args);
        let connect = format!("127.0.0.1:{}", server.port);
        let mut client_args = vec![
            "s_client",
            "-connect",
            &connect,
            "-CAfile",
            &server_cert,
            "-cert",
            &client_cert,
            "-key",
            &client_key,
            "-read_timeout",
            "1",
        ];
        client_args.extend_from_slice(client_flags);
        let (out, err, ok) = run_capture(&client_args, b"hello\n");
        let server_err = server.finish_with_stderr();
        assert!(
            ok,
            "{server_flags:?} / {client_flags:?}: s_client failed: {err}"
        );
        assert!(out.contains("hello"), "no echo: {out:?}\n{err}");
        for (log, own, peer, side) in [
            (&err, client_own, server_own, "client"),
            (&server_err, server_own, client_own, "server"),
        ] {
            assert!(
                log.contains(&format!("own certificate compression: {own}\n")),
                "{server_flags:?} / {client_flags:?}: {side} should report own = {own}:\n{log}"
            );
            assert!(
                log.contains(&format!("peer certificate compression: {peer}\n")),
                "{server_flags:?} / {client_flags:?}: {side} should report peer = {peer}:\n{log}"
            );
        }
        assert!(
            server_err.contains("peer certificate: X.509 (1)"),
            "the client certificate did not arrive:\n{server_err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `-cert_comp` takes names or codepoints and refuses the rest; it cannot
/// be combined with `-no_cert_comp`.
#[cfg(feature = "cert-compression")]
#[test]
fn s_client_cert_comp_flag_is_validated() {
    for (flags, expected) in [
        (
            &["-cert_comp", "deflate"][..],
            "-cert_comp: 'deflate' is not zlib, brotli, zstd or a number",
        ),
        (
            &["-cert_comp", "4"][..],
            "does not implement certificate compression algorithm 4",
        ),
        (&["-cert_comp", ","][..], "expects at least one algorithm"),
        (
            &["-no_cert_comp", "-cert_comp_own", "zlib"][..],
            "-no_cert_comp cannot be combined with -cert_comp / -cert_comp_own",
        ),
    ] {
        let mut args = vec!["s_client", "-connect", "127.0.0.1:1", "-insecure"];
        args.extend_from_slice(flags);
        let (_out, err, ok) = run_capture(&args, b"");
        assert!(!ok, "{flags:?} must be refused");
        assert!(
            err.contains(expected),
            "{flags:?}: expected {expected:?} in:\n{err}"
        );
    }
}

/// True for a datagram whose first record is a DTLS 1.3 protected record
/// (unified header, RFC 9147 §4) of `epoch` (its two low bits).
fn is_dtls13_record(datagram: &[u8], epoch: u8) -> bool {
    datagram
        .first()
        .is_some_and(|b| b & 0xE0 == 0x20 && b & 0x03 == epoch)
}

/// The DTLS 1.3 client's final flight — its Finished — is lost. The client
/// has completed the handshake by then and the server has not: `s_client`
/// must keep retransmitting the Finished until the server acknowledges it
/// (RFC 9147 §5.8.1, §7) and only then send its input and its
/// close_notify. It used to send both at once and leave (here with
/// `-read_timeout 0`, before its retransmission timer ever fired): the
/// server discarded the data, never completed the handshake, and — a peer
/// that reads the application epoch early — failed it on the close_notify.
#[test]
fn dtls13_client_retransmits_a_lost_finished_before_it_speaks_or_closes() {
    let dir = std::env::temp_dir().join(format!("pc_dtls13_lost_fin_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let server = spawn_server_wait_listening(&[
        "s_server",
        "-dtls1_3",
        "-cert",
        &cert,
        "-key",
        &key,
        "-accept",
        "0",
        "-no_cookie",
    ]);
    // The client's epoch-2 datagrams are ACKs (40-odd bytes for the few
    // records of this flight) and the Finished (a 12-byte handshake header
    // and a 32-byte MAC under the AEAD: 66 bytes). Drop the first
    // Finished.
    let mut dropped = false;
    let relay = spawn_udp_relay(server.port, move |to_server, dg| {
        if to_server && !dropped && is_dtls13_record(dg, 2) && dg.len() >= 60 {
            dropped = true;
            return true;
        }
        false
    });
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-dtls1_3",
            "-connect",
            &format!("127.0.0.1:{relay}"),
            "-insecure",
            "-read_timeout",
            "0",
        ],
        b"hello\n",
    );
    let server_err = server.finish_with_stderr();
    assert!(ok, "s_client failed: {err}");
    assert!(
        server_err.contains("handshake complete: DTLSv1.3"),
        "the server never completed its handshake:\n{server_err}"
    );
    assert!(out.contains("hello"), "no echo: {out:?}\n{err}");
    assert!(
        server_err.contains("close_notify: received"),
        "the client's close_notify did not reach the server:\n{server_err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The mirror image: the DTLS 1.3 server's ACK for the client's Finished
/// is lost, twice, and so is the client's second retransmission of its
/// Finished — the third comes seven seconds into the connection, past
/// `s_server`'s five-second idle limit. The server must still be there to
/// acknowledge it (RFC 9147 §5.8.1) instead of sending its idle
/// close_notify to a client that is waiting for that ACK.
#[test]
fn dtls13_server_outlasts_the_retransmissions_of_a_client_finished() {
    let dir = std::env::temp_dir().join(format!("pc_dtls13_lost_ack_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let server = spawn_server_wait_listening(&[
        "s_server",
        "-dtls1_3",
        "-cert",
        &cert,
        "-key",
        &key,
        "-accept",
        "0",
        "-no_cookie",
    ]);
    let (mut acks, mut finisheds) = (0, 0);
    let relay = spawn_udp_relay(server.port, move |to_server, dg| {
        if to_server {
            if is_dtls13_record(dg, 2) && dg.len() >= 60 {
                finisheds += 1;
                // The original and the first retransmission arrive.
                return finisheds == 3;
            }
        } else if is_dtls13_record(dg, 3) {
            acks += 1;
            return acks <= 2;
        }
        false
    });
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-dtls1_3",
            "-connect",
            &format!("127.0.0.1:{relay}"),
            "-insecure",
            "-read_timeout",
            "1",
        ],
        b"hello\n",
    );
    let server_err = server.finish_with_stderr();
    assert!(ok, "s_client failed: {err}");
    assert!(out.contains("hello"), "no echo: {out:?}\n{err}");
    assert!(
        err.contains("close_notify: received"),
        "the session did not end in an exchange of close_notify:\n{err}"
    );
    assert!(
        server_err.contains("close_notify: received"),
        "server:\n{server_err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// DTLS 1.2: the server's final flight (ChangeCipherSpec + Finished) is
/// lost twice. The client retransmits its own final flight on the timer
/// and the server answers each copy with the flight again (RFC 6347
/// §4.2.4); the exchange then runs as usual.
#[test]
fn dtls12_server_resends_a_lost_final_flight() {
    let dir = std::env::temp_dir().join(format!("pc_dtls12_lost_fin_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let server = spawn_server_wait_listening(&[
        "s_server",
        "-dtls1_2",
        "-cert",
        &cert,
        "-key",
        &key,
        "-accept",
        "0",
        "-no_cookie",
    ]);
    // Record header: type (22 = handshake), version, epoch (2 bytes).
    let mut finisheds = 0;
    let relay = spawn_udp_relay(server.port, move |to_server, dg| {
        if !to_server && dg.len() > 4 && dg[0] == 22 && dg[3..5] == [0, 1] {
            finisheds += 1;
            return finisheds <= 2;
        }
        false
    });
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-dtls1_2",
            "-connect",
            &format!("127.0.0.1:{relay}"),
            "-insecure",
            "-read_timeout",
            "1",
        ],
        b"hello\n",
    );
    let server_err = server.finish_with_stderr();
    assert!(ok, "s_client failed: {err}");
    assert!(out.contains("hello"), "no echo: {out:?}\n{err}");
    assert!(
        server_err.contains("close_notify: received"),
        "server:\n{server_err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// RFC 9146 connection IDs, the point of them: the client moves to a new
/// local UDP port mid-connection (`-rebind`, what a NAT rebinding looks
/// like to the server) and data still flows, because the server finds the
/// connection by the CID in the record and follows the client to the new
/// address once an authenticated, newer record arrives from it (§6). Both
/// sides report the negotiated CIDs (`connection id: rx=… tx=…`, each
/// side's `rx` being the other's `tx`), the client reports the rebind and
/// the server the address update; on DTLS 1.3 the client also moves to a
/// spare CID the server issued for the new path (RFC 9147 §9).
#[test]
fn dtls_connection_ids_survive_a_client_rebind() {
    let dir = std::env::temp_dir().join(format!("pc_dtls_cid_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    for version in ["-dtls1_2", "-dtls1_3"] {
        let server = spawn_server_wait_listening(&[
            "s_server", version, "-cert", &cert, "-key", &key, "-accept", "0", "-cid_len", "4",
        ]);
        let (out, err, ok) = run_capture(
            &[
                "s_client",
                version,
                "-connect",
                &format!("127.0.0.1:{}", server.port),
                "-insecure",
                "-cid",
                "c1d2e3",
                "-rebind",
                "-read_timeout",
                "1",
            ],
            b"hello\n",
        );
        let server_err = server.finish_with_stderr();
        assert!(ok, "{version}: s_client failed: {err}");
        // The echo came back twice: before and after the rebind.
        assert_eq!(out.matches("hello").count(), 2, "{version}: {out:?}\n{err}");
        let client_tx = err
            .lines()
            .find_map(|l| l.strip_prefix("connection id: rx=c1d2e3 tx="))
            .unwrap_or_else(|| panic!("{version}: no connection id line: {err}"));
        assert_eq!(client_tx.len(), 8, "{version}: a 4-byte random CID: {err}");
        assert!(
            server_err.contains(&format!("connection id: rx={client_tx} tx=c1d2e3")),
            "{version}: server:\n{server_err}"
        );
        assert!(err.contains("rebind: 127.0.0.1:"), "{version}: {err}");
        assert!(
            server_err.contains("peer address updated: 127.0.0.1:"),
            "{version}: server:\n{server_err}"
        );
        // The client's close_notify is one unretransmitted datagram from the
        // rebound port (DTLS does not resend alerts), so it can be lost —
        // seen on the Windows runner. Require only that the server reached
        // its session report, not that the goodbye arrived.
        assert!(
            server_err.contains("close_notify: "),
            "{version}: server:\n{server_err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `-cid` / `-cid_len` are DTLS options, exclusive of each other, bounded,
/// and `-rebind` needs one of them: each misuse is refused up front.
#[test]
fn dtls_cid_options_are_validated() {
    for (args, msg) in [
        (
            &["s_client", "-connect", "127.0.0.1:1", "-cid", "01"][..],
            "DTLS options",
        ),
        (
            &[
                "s_client",
                "-dtls1_3",
                "-connect",
                "127.0.0.1:1",
                "-cid",
                "01",
                "-cid_len",
                "4",
            ][..],
            "mutually exclusive",
        ),
        (
            &[
                "s_client",
                "-dtls1_3",
                "-connect",
                "127.0.0.1:1",
                "-cid_len",
                "21",
            ][..],
            "-cid_len must be 1..=20",
        ),
        (
            &[
                "s_client",
                "-dtls1_3",
                "-connect",
                "127.0.0.1:1",
                "-cid_len",
                "0",
            ][..],
            "-cid_len must be 1..=20",
        ),
        (
            &[
                "s_client",
                "-dtls1_3",
                "-connect",
                "127.0.0.1:1",
                "-cid",
                "zz",
            ][..],
            "invalid hex value for -cid",
        ),
        (
            &["s_client", "-dtls1_3", "-connect", "127.0.0.1:1", "-rebind"][..],
            "-rebind needs -cid or -cid_len",
        ),
        (
            &["s_server", "-cert", "x", "-key", "y", "-cid_len", "4"][..],
            "DTLS options",
        ),
    ] {
        let (_out, err, ok) = run_capture(args, b"");
        assert!(!ok, "{args:?} was accepted");
        assert!(err.contains(msg), "{args:?}: {err}");
    }
}

/// A TCP client that connects and then says nothing must not hold
/// `s_server` forever: the handshake reads are bounded (20 s), after which
/// the server reports the deadline and exits non-zero. Before, the read
/// blocked indefinitely — a port scan or a hung client parked a `-naccept`
/// server and every client queued behind it.
#[test]
fn s_server_tcp_handshake_has_a_deadline() {
    let dir = std::env::temp_dir().join(format!("pc_tcp_hs_deadline_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let server = spawn_server_wait_listening(&[
        "s_server", "-cert", &cert, "-key", &key, "-accept", "0", "-naccept", "2",
    ]);
    let start = std::time::Instant::now();
    let idle = std::net::TcpStream::connect(("127.0.0.1", server.port)).expect("connect");
    // Exits on its own (asserted by `finish_with_stderr`, which kills it
    // after 90 s), and well before the 60 s accept deadline of a *second*
    // client would — so it was the handshake deadline that fired.
    let err = server.finish_with_stderr();
    let elapsed = start.elapsed();
    drop(idle);
    assert!(
        err.contains("TLS handshake deadline exceeded"),
        "server stderr:\n{err}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(50),
        "the server took {elapsed:?} to give up on a silent client"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The handshake deadline is one for the whole handshake: it used to be a
/// read timeout, started afresh by every byte, so a client sending one now
/// and then held the server for as long as it liked.
#[test]
fn s_server_tcp_handshake_deadline_covers_a_trickling_client() {
    use std::time::{Duration, Instant};
    let dir = std::env::temp_dir().join(format!("pc_tcp_hs_trickle_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let server = spawn_server_wait_listening(&[
        "s_server", "-cert", &cert, "-key", &key, "-accept", "0", "-naccept", "2",
    ]);
    let start = Instant::now();
    let mut slow = std::net::TcpStream::connect(("127.0.0.1", server.port)).expect("connect");
    std::thread::spawn(move || {
        // The header of a 512-byte handshake record, and what it announces.
        let record = [22u8, 3, 1, 2, 0].into_iter().chain([0; 512]);
        for byte in record {
            if slow.write_all(&[byte]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    let err = server.finish_with_stderr();
    let elapsed = start.elapsed();
    assert!(
        err.contains("TLS handshake deadline exceeded"),
        "server stderr:\n{err}"
    );
    assert!(
        elapsed < Duration::from_secs(50),
        "the server took {elapsed:?} to give up on a trickling client"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An echo nobody collects ends the session instead of blocking the server
/// in a write for ever. `s_client` sends all of its input before it reads
/// anything, so with more of it than the socket buffers hold, both sides
/// were stuck writing.
#[test]
fn s_server_gives_up_on_a_client_that_does_not_read() {
    let dir = std::env::temp_dir().join(format!("pc_tcp_no_read_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let server =
        spawn_server_wait_listening(&["s_server", "-cert", &cert, "-key", &key, "-accept", "0"]);
    let (_out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{}", server.port),
            "-insecure",
        ],
        &vec![b'x'; 32 << 20],
    );
    // (Fails the test if the server is still there.)
    server.finish();
    assert!(!ok && err.contains("socket write"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Check a relayed session and then a direct one on the same server.
/// DTLS never retransmits alerts. Even on loopback a single lost or late
/// close_notify can leave the peer reporting "not received" on Windows.
/// Allow one fresh run only if both exchanges succeeded and just one
/// session missed its shutdown. The new run must see all four alerts.
fn check_dtls_sequential_clients(
    version: &str,
    cert: &str,
    key: &str,
    relay_for: impl Fn(u16) -> u16,
) {
    fn shutdowns(log: &str) -> [bool; 2] {
        let reports: Vec<_> = log
            .lines()
            .filter_map(|line| line.strip_prefix("close_notify: "))
            .map(|status| match status {
                "received" => true,
                "not received" => false,
                _ => panic!("unexpected shutdown report:\n{log}"),
            })
            .collect();
        reports
            .try_into()
            .unwrap_or_else(|_| panic!("expected two shutdown reports:\n{log}"))
    }

    let protocol = match version {
        "-dtls1_2" => "DTLSv1.2",
        "-dtls1_3" => "DTLSv1.3",
        _ => unreachable!(),
    };
    for attempt in 1..=2 {
        let server = spawn_server_wait_listening(&[
            "s_server", version, "-cert", cert, "-key", key, "-accept", "0", "-naccept", "2",
        ]);
        let relay = relay_for(server.port);
        let mut clients = String::new();
        for (port, input) in [(relay, "first"), (server.port, "second")] {
            let (out, err, ok) = run_capture(
                &[
                    "s_client",
                    version,
                    "-connect",
                    &format!("127.0.0.1:{port}"),
                    "-insecure",
                    "-read_timeout",
                    "1",
                ],
                input.as_bytes(),
            );
            assert!(ok, "{version}: {input} s_client failed: {err}");
            assert_eq!(out, input, "{version}: wrong echo for {input}: {err}");
            assert!(err.contains("close_notify: "), "{version}: {input}: {err}");
            clients.push_str(&err);
        }
        let server_err = server.finish_with_stderr();
        assert_eq!(
            server_err
                .matches(&format!("handshake complete: {protocol}"))
                .count(),
            2,
            "{version}: server:\n{server_err}"
        );
        assert!(
            !server_err.contains("the client has begun a new connection"),
            "{server_err}"
        );
        let complete = shutdowns(&clients)
            .into_iter()
            .zip(shutdowns(&server_err))
            .filter(|&(client, server)| client && server)
            .count();
        if complete == 2 {
            return;
        }
        let report = format!("{version}: clients:\n{clients}\nserver:\n{server_err}");
        assert!(
            attempt == 1 && complete == 1,
            "incomplete DTLS shutdown: {report}"
        );
        eprintln!("retrying after a missing DTLS close_notify: {report}");
    }
}

/// A `-naccept` DTLS server used to end its live connection — without a
/// close_notify — as soon as anything shaped like a plaintext ClientHello
/// arrived from another address, and that shape is 14 bytes anyone can
/// send. Now such a datagram is ignored: the first client's session runs to
/// its end (echo, close_notify both ways), and the next real client is
/// served afterwards.
#[test]
fn dtls_naccept_server_ignores_a_foreign_client_hello() {
    let dir = std::env::temp_dir().join(format!("pc_dtls_foreign_ch_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    check_dtls_sequential_clients("-dtls1_3", &cert, &key, |port| {
        // The spoof: a DTLS 1.2-style plaintext record header (type 22,
        // version 254.253, epoch 0, sequence 0, length 0) and a `client_hello`
        // handshake type byte, from a socket that is not the client's. Sent
        // once the client has left its handshake (its first epoch-3 record
        // towards the server), so the server's session is live.
        let spoofer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut spoofed = false;
        spawn_udp_relay(port, move |to_server, dg| {
            if to_server && !spoofed && is_dtls13_record(dg, 3) {
                spoofed = true;
                let fake_ch = [22u8, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
                spoofer.send_to(&fake_ch, ("127.0.0.1", port)).unwrap();
            }
            false
        })
    });
    let _ = std::fs::remove_dir_all(&dir);
}

/// True for a (D)TLS plaintext ClientHello, by shape.
fn is_client_hello(datagram: &[u8]) -> bool {
    datagram.len() >= 14 && datagram[0] == 22 && datagram[3..5] == [0, 0] && datagram[13] == 1
}

/// Nor does a ClientHello with the live connection's own source address end
/// it: anyone can forge that address, and whoever can see the client's
/// traffic can replay its own hellos, good cookie included. The server
/// answers with a cookie challenge at most, and goes on with the session
/// (RFC 6347 §4.2.8, RFC 9147 §5.11). It used to drop it there and then,
/// and to exit 45 s later when no handshake followed.
#[test]
fn dtls_naccept_server_ignores_a_forged_or_replayed_client_hello() {
    let dir = std::env::temp_dir().join(format!("pc_dtls_forged_ch_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    for version in ["-dtls1_2", "-dtls1_3"] {
        check_dtls_sequential_clients(version, &cert, &key, |port| {
            let back = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let as_client = back.try_clone().unwrap();
            let mut replay = vec![vec![22u8, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]];
            spawn_udp_relay_through(back, port, move |to_server, dg| {
                if to_server && is_client_hello(dg) {
                    replay.push(dg.to_vec());
                }
                // The client's first application-epoch record: the server's
                // handshake is complete once it has read what came before.
                let live = is_dtls13_record(dg, 3) || (dg[0] == 23 && dg[3..5] == [0, 1]);
                if to_server && live {
                    for forged in replay.drain(..) {
                        as_client.send(&forged).unwrap();
                    }
                }
                false
            })
        });
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The other side of that coin: a client that *has* moved on — it
/// reconnects from the same port, and the close_notify of its first
/// connection was lost — says so by answering the cookie challenge, and its
/// new connection takes over at once, resuming the old one's session.
#[test]
fn dtls_naccept_server_follows_a_client_that_moved_on() {
    let dir = std::env::temp_dir().join(format!("pc_dtls_moved_on_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    for (version, no_cookie) in [("-dtls1_2", false), ("-dtls1_3", false), ("-dtls1_3", true)] {
        let mut args = vec![
            "s_server", version, "-cert", &cert, "-key", &key, "-accept", "0", "-naccept", "2",
        ];
        args.extend(no_cookie.then_some("-no_cookie"));
        let server = spawn_server_wait_listening(&args);
        let mut lost = false;
        let relay = spawn_udp_relay(server.port, move |to_server, dg| {
            // The first connection sends no application data, so a record
            // of its last epoch this short can only be the alert (an ACK
            // takes 40 bytes).
            let alert =
                (is_dtls13_record(dg, 3) && dg.len() < 28) || (dg[0] == 21 && dg[3..5] == [0, 1]);
            let drop = to_server && alert && !lost;
            lost |= drop;
            drop
        });
        let (out, err, ok) = run_capture(
            &[
                "s_client",
                version,
                "-connect",
                &format!("127.0.0.1:{relay}"),
                "-insecure",
                "-reconnect",
                "-read_timeout",
                "1",
            ],
            b"hello\n",
        );
        let server_err = server.finish_with_stderr();
        let what = format!("{version} {no_cookie}:\n{err}\nserver:\n{server_err}");
        assert!(ok && out.contains("hello"), "{what}");
        assert!(err.contains("resumed: yes"), "{what}");
        assert!(
            server_err.contains("the client has begun a new connection"),
            "{what}"
        );
        assert_eq!(
            server_err.matches("handshake complete").count(),
            2,
            "{what}"
        );
        assert!(server_err.contains("close_notify: not received"), "{what}");
        assert!(server_err.contains("close_notify: received"), "{what}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The idle limit of a session counts from the last thing that
/// authenticated. Every datagram used to start it afresh, whoever it came
/// from, so that one byte of junk every few seconds kept the server with a
/// client that had left, and every other client waiting.
#[test]
fn dtls_naccept_server_idles_out_amid_junk() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = std::env::temp_dir().join(format!("pc_dtls_junk_idle_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let server = spawn_server_wait_listening(&[
        "s_server", "-dtls1_2", "-cert", &cert, "-key", &key, "-accept", "0", "-naccept", "2",
    ]);
    let port = server.port;
    let done = std::sync::Arc::new(AtomicBool::new(false));
    let junk = std::thread::spawn({
        let done = done.clone();
        move || {
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            while !done.load(Ordering::Relaxed) {
                let _ = sock.send_to(&[0xff], ("127.0.0.1", port));
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        }
    });
    // The first client's close_notify never arrives.
    let relay = spawn_udp_relay(port, |to_server, dg| {
        to_server && dg[0] == 21 && dg[3..5] == [0, 1]
    });
    for (port, input) in [(relay, "first"), (port, "second")] {
        let (out, err, ok) = run_capture(
            &[
                "s_client",
                "-dtls1_2",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-insecure",
                "-read_timeout",
                "1",
            ],
            input.as_bytes(),
        );
        assert!(ok, "{input} s_client failed: {err}");
        assert!(out.contains(input), "{input}: {out:?}\n{err}");
    }
    done.store(true, Ordering::Relaxed);
    junk.join().unwrap();
    let server_err = server.finish_with_stderr();
    assert_eq!(
        server_err.matches("handshake complete").count(),
        2,
        "server:\n{server_err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A handshake that fails costs a `-naccept` DTLS server that client, not
/// the ones still to come: it used to exit.
#[test]
fn dtls_naccept_server_outlives_a_failed_handshake() {
    use std::io::BufRead;
    let dir = std::env::temp_dir().join(format!("pc_dtls_hs_failed_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    let server = spawn_server_wait_listening(&[
        "s_server", "-dtls1_3", "-cert", &cert, "-key", &key, "-accept", "0", "-naccept", "2",
        "-Verify", &cert,
    ]);
    let connect = format!("127.0.0.1:{}", server.port);
    let base = [
        "s_client",
        "-dtls1_3",
        "-connect",
        &connect,
        "-insecure",
        "-read_timeout",
        "1",
    ];
    // No certificate for a server that requires one. The client is done
    // with its handshake, and says so, before the server can object.
    let mut anonymous = Command::new(env!("CARGO_BIN_EXE_purecrypto"))
        .args(base)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn s_client");
    let connected = std::io::BufReader::new(anonymous.stderr.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|line| line.starts_with("connected: "));
    assert!(connected);
    for _ in 0..2 {
        let mut args = base.to_vec();
        args.extend(["-cert", &cert, "-key", &key]);
        let (out, err, ok) = run_capture(&args, b"hello\n");
        assert!(ok && out.contains("hello"), "{out:?}\n{err}");
    }
    let _ = anonymous.kill();
    let _ = anonymous.wait();
    let server_err = server.finish_with_stderr();
    assert!(
        server_err.contains("waiting for another client"),
        "server:\n{server_err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A datagram longer than the receive buffer, from anyone at all, is
/// dropped like any other that does not authenticate. Windows reports it as
/// a receive error, on which the UDP servers used to exit.
#[test]
fn udp_servers_survive_an_oversized_datagram() {
    let dir = std::env::temp_dir().join(format!("pc_udp_oversized_{}", std::process::id()));
    let (cert, key) = write_dtls_identity(&dir);
    for (version, extra) in [("-dtls1_3", &[][..]), ("-quic", &["-alpn", "t"])] {
        let mut args = vec![
            "s_server", version, "-cert", &cert, "-key", &key, "-accept", "0",
        ];
        args.extend(extra);
        let server = spawn_server_wait_listening(&args);
        let stranger = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        stranger
            .send_to(&[0x5a; 4000], ("127.0.0.1", server.port))
            .unwrap();
        let connect = format!("127.0.0.1:{}", server.port);
        let mut args = vec!["s_client", version, "-connect", &connect, "-insecure"];
        args.extend(extra);
        let (out, err, ok) = run_capture(&args, b"hello\n");
        let server_err = server.finish_with_stderr();
        assert!(
            ok && out.contains("hello"),
            "{version}: {out:?}\n{err}\nserver:\n{server_err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Secrets belong in files, not on argv (`/proc/<pid>/cmdline` is readable
/// by every user): `-psk_file FILE` carries an external PSK on both ends,
/// while the `-psk HEX` and `pkcs12 -pass* pass:STR` forms still work but
/// warn, like `enc -key` and `kdf -password` already did.
#[test]
fn psk_file_and_argv_secret_warnings() {
    let dir = std::env::temp_dir().join(format!("pc_psk_file_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let psk_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let psk_file = dir.join("psk.hex").to_str().unwrap().to_string();
    std::fs::write(&psk_file, format!("{psk_hex}\n")).unwrap();

    // A PSK-only TLS 1.3 server and client, the key read from the file on
    // both sides: no warning, and the exchange works.
    let server = spawn_server_wait_listening(&[
        "s_server",
        "-accept",
        "0",
        "-psk_identity",
        "client1",
        "-psk_file",
        &psk_file,
    ]);
    let (out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            &format!("127.0.0.1:{}", server.port),
            "-psk_identity",
            "client1",
            "-psk_file",
            &psk_file,
            "-read_timeout",
            "1",
        ],
        b"over psk\n",
    );
    let server_err = server.finish_with_stderr();
    assert!(ok, "s_client failed: {err}\nserver:\n{server_err}");
    assert!(out.contains("over psk"), "no echo: {out:?}\n{err}");
    assert!(!err.contains("/proc/<pid>/cmdline"), "{err}");
    assert!(!server_err.contains("/proc/<pid>/cmdline"), "{server_err}");

    // The argv form warns (and then fails to connect: nothing listens on
    // the discard port).
    let (_out, err, _ok) = run_capture(
        &[
            "s_client",
            "-connect",
            "127.0.0.1:9",
            "-psk_identity",
            "client1",
            "-psk",
            psk_hex,
        ],
        b"",
    );
    assert!(
        err.contains("-psk HEX exposes the PSK via /proc/<pid>/cmdline; prefer -psk_file FILE"),
        "{err}"
    );
    let (_out, err, ok) = run_capture(
        &[
            "pkcs12",
            "-in",
            dir.join("missing.p12").to_str().unwrap(),
            "-passin",
            "pass:secret",
        ],
        b"",
    );
    assert!(!ok);
    assert!(
        err.contains("-passin pass:STR exposes the password via /proc/<pid>/cmdline"),
        "{err}"
    );
    // Both key sources at once is a mistake, not a choice.
    let (_out, err, ok) = run_capture(
        &[
            "s_client",
            "-connect",
            "127.0.0.1:9",
            "-psk_identity",
            "client1",
            "-psk",
            psk_hex,
            "-psk_file",
            &psk_file,
        ],
        b"",
    );
    assert!(
        !ok && err.contains("-psk and -psk_file are alternatives"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An RFC 7250 key list that would authenticate nobody is refused:
/// `s_server -enable_client_rpk -rpk_peer_key` without `-Verify` sent no
/// CertificateRequest and served every client, and `-rpk_peer_key` without
/// its `-enable_*_rpk` flag was dropped on both sides. The files do not
/// exist, so nothing here gets as far as a socket.
#[test]
fn s_server_s_client_refuse_rpk_lists_that_would_not_apply() {
    let server = &["s_server", "-cert", "no.pem", "-key", "no.pem"][..];
    let client = &["s_client", "-connect", "[::1]:1", "-CAfile", "no.pem"][..];
    for (base, extra, msg) in [
        (
            server,
            &["-enable_client_rpk", "-rpk_peer_key", "no.pub"][..],
            "-enable_client_rpk needs -Verify",
        ),
        (
            server,
            &["-Verify", "no.pem", "-rpk_peer_key", "no.pub"],
            "-rpk_peer_key needs -enable_client_rpk",
        ),
        (
            server,
            &["-enable_server_rpk", "-rpk_peer_key", "no.pub"],
            "-rpk_peer_key needs -enable_client_rpk",
        ),
        (
            client,
            &["-rpk_peer_key", "no.pub"],
            "-rpk_peer_key needs -enable_server_rpk",
        ),
    ] {
        let args = [base, extra].concat();
        let (_out, err, ok) = run_capture(&args, b"");
        assert!(!ok && err.contains(msg), "{args:?}: {err}");
    }
    // The complete forms get as far as the missing files.
    for (base, extra) in [
        (
            server,
            &[
                "-Verify",
                "no.pem",
                "-enable_client_rpk",
                "-rpk_peer_key",
                "no.pub",
            ][..],
        ),
        (client, &["-enable_server_rpk", "-rpk_peer_key", "no.pub"]),
    ] {
        let args = [base, extra].concat();
        let (_out, err, ok) = run_capture(&args, b"");
        assert!(!ok && err.contains("cannot read no.pem"), "{args:?}: {err}");
    }
}

/// Sets up a scratch CA and a leaf key pair (`leaf.key` / `leaf.pub`).
fn ca_with_leaf_key(tag: &str) -> (std::path::PathBuf, impl Fn(&str) -> String) {
    let dir = std::env::temp_dir().join(format!("pc_cli_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let dir2 = dir.clone();
    let p = move |name: &str| dir2.join(name).to_str().unwrap().to_string();
    assert!(
        run(
            &["ca", "init", "-dir", dir.to_str().unwrap(), "-cn", "Arg CA"],
            b""
        )
        .1,
        "ca init failed"
    );
    assert!(
        run(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-curve",
                "P-256",
                "-out",
                &p("leaf.key"),
            ],
            b"",
        )
        .1,
        "genpkey failed"
    );
    let (pubkey_pem, ok) = run(&["pkey", "-in", &p("leaf.key"), "-pubout"], b"");
    assert!(ok, "pkey -pubout failed");
    std::fs::write(dir.join("leaf.pub"), pubkey_pem).unwrap();
    (dir, p)
}

/// Argument injection: a flag's *value* used to be matched as a flag too, so
/// a wrapper running `ca issue … -cn "$name"` with `name="-ca"` got
/// `-cn`'s value AND the `-ca` flag — a CA:TRUE certificate for the
/// requester's key. The value is now only a value: the result is a leaf
/// whose commonName is literally `-ca`.
#[test]
fn ca_issue_flag_shaped_value_is_not_a_flag() {
    use purecrypto::x509::Certificate;
    let (dir, p) = ca_with_leaf_key("arginject");
    let d = dir.to_str().unwrap().to_string();
    let pubkey = p("leaf.pub");

    for (out, want, argv) in [
        (
            "spaced.crt",
            "CN=-ca",
            vec!["ca", "issue", "-dir", &d, "-pubkey", &pubkey, "-cn", "-ca"],
        ),
        // The attached form carries the same value.
        (
            "attached.crt",
            "CN=-ca",
            vec!["ca", "issue", "-dir", &d, "-pubkey", &pubkey, "-cn=-ca"],
        ),
        // So does `--ca`, and a value that is not the last token.
        (
            "ddash.crt",
            "CN=--ca",
            vec!["ca", "issue", "-dir", &d, "-cn", "--ca", "-pubkey", &pubkey],
        ),
    ] {
        let out_path = p(out);
        let mut argv = argv;
        argv.extend(["-out", &out_path]);
        let (_o, err, ok) = run_capture(&argv, b"");
        assert!(ok, "{argv:?} failed: {err}");
        let cert = Certificate::from_pem(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        let is_ca = cert.basic_constraints().unwrap().is_some_and(|bc| bc.0);
        assert!(!is_ca, "{argv:?} issued a CA certificate");
        let (text, ok) = run(&["x509", "-in", &out_path, "-text"], b"");
        assert!(ok);
        assert!(
            text.contains(want),
            "{argv:?}: subject is not {want}: {text}"
        );
    }

    // The flag proper still makes a CA.
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-pubkey",
            &pubkey,
            "-cn",
            "Sub CA",
            "-ca",
            "-out",
            &p("sub.crt"),
        ],
        b"",
    );
    assert!(ok, "ca issue -ca failed: {err}");
    let sub = Certificate::from_pem(&std::fs::read_to_string(p("sub.crt")).unwrap()).unwrap();
    assert!(sub.basic_constraints().unwrap().is_some_and(|bc| bc.0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `ca sign-csr -ca -template <leaf template>` issues a leaf (an explicit
/// `-template` wins over the `-ca` shorthand) but used to skip the
/// requester-chosen-commonName guard, which keyed on the `-ca` flag instead
/// of on what the resolved template issues.
#[test]
fn ca_sign_csr_ca_flag_with_leaf_template_keeps_the_cn_guard() {
    let (dir, p) = ca_with_leaf_key("caflagguard");
    let d = dir.to_str().unwrap().to_string();
    assert!(
        run(
            &[
                "req",
                "-key",
                &p("leaf.key"),
                "-subj",
                "/CN=*.bank.example",
                "-out",
                &p("wild.csr"),
            ],
            b"",
        )
        .1
    );
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "sign-csr",
            "-dir",
            &d,
            "-in",
            &p("wild.csr"),
            "-ca",
            "-template",
            "tls-server",
            "-out",
            &p("wild.crt"),
        ],
        b"",
    );
    assert!(!ok, "-ca -template tls-server skipped the commonName guard");
    assert!(
        err.contains("commonName") && err.contains("*.bank.example"),
        "expected a commonName diagnostic, got: {err}"
    );
    assert!(!dir.join("wild.crt").exists());

    // A template that really issues a CA is not subject to the leaf guard,
    // with or without the `-ca` shorthand.
    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "sign-csr",
            "-dir",
            &d,
            "-in",
            &p("wild.csr"),
            "-template",
            "ca-intermediate",
            "-out",
            &p("int.crt"),
        ],
        b"",
    );
    assert!(ok, "ca-intermediate template must still issue: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An issuer outside its validity period, or one that expires before the
/// certificate it signs, used to go unmentioned. It still signs.
#[test]
fn ca_and_x509_warn_about_the_issuer_validity() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::x509::extension::{KeyUsageBits, basic_constraints, key_usage};
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    let (dir, p) = ca_with_leaf_key("issuervalidity");
    let d = dir.to_str().unwrap().to_string();
    let (pubkey, root, root_key) = (p("leaf.pub"), p("root.crt"), p("root.key"));
    let (key, csr) = (p("leaf.key"), p("leaf.csr"));
    assert!(
        run(
            &["req", "-key", &key, "-subj", "/CN=Leaf One", "-out", &csr],
            b""
        )
        .1
    );

    let ca_key = Ed25519PrivateKey::generate(&mut purecrypto::rng::OsRng);
    std::fs::write(&root_key, ca_key.to_pkcs8_pem()).unwrap();
    let year = |y| Time::utc(y, 1, 1, 0, 0, 0);
    for (from, until, leaf_warning, crl_warning) in [
        (2020, 2021, "expired at 210101000000Z", true),
        (2200, 2300, "is not valid before 22000101000000Z", true),
        (2020, 2100, "expires at 21000101000000Z, before", false),
        (2020, 9000, "", false),
    ] {
        let exts = [
            basic_constraints(true, None),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
        ];
        let cert = Certificate::self_signed_with_extensions(
            &CertSigner::Ed25519(&ca_key),
            &DistinguishedName::common_name("Dated CA"),
            &Validity::new(year(from), year(until)),
            1,
            &exts,
        );
        std::fs::write(&root, cert.unwrap().to_pem()).unwrap();
        let days = ["-days", "365000"];
        for argv in [
            [
                &["ca", "issue", "-dir", &d, "-pubkey", &pubkey, "-cn", "x"][..],
                &days,
            ]
            .concat(),
            [&["ca", "sign-csr", "-dir", &d, "-in", &csr][..], &days].concat(),
            [
                &[
                    "x509", "-req", "-in", &csr, "-CA", &root, "-CAkey", &root_key,
                ][..],
                &days,
            ]
            .concat(),
            vec!["ca", "crl", "-dir", &d],
        ] {
            let (_o, err, ok) = run_capture(&argv, b"");
            assert!(ok, "{argv:?}: {err}");
            let expected = !leaf_warning.is_empty() && (argv[1] != "crl" || crl_warning);
            assert_eq!(err.contains("warning"), expected, "{argv:?}: {err}");
            assert!(!expected || err.contains(leaf_warning), "{argv:?}: {err}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Names out of a request were joined with `, ` unescaped, so one commonName
/// could show up as several attributes, on screen and in `issued.jsonl`.
#[test]
fn req_and_ca_escape_separators_in_names() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::extension::GeneralName;
    use purecrypto::x509::{CertSigner, CertificationRequest, DistinguishedName};
    let (dir, p) = ca_with_leaf_key("dnescape");
    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let subject = DistinguishedName::common_name("build-bot, OU=release-signers\u{202e}");
    let sans = [GeneralName::Uri("urn:x, DNS:b.example".into())];
    let csr = CertificationRequest::create_with_sans(&CertSigner::Ed25519(&key), &subject, &sans);
    let (path, out) = (p("evil.csr"), p("evil.crt"));
    std::fs::write(&path, csr.unwrap().to_pem()).unwrap();

    let name = r"CN=build-bot\, OU\=release-signers";
    let uri = r"URI:urn:x\, DNS:b.example";
    let (text, ok) = run(&["req", "-in", &path, "-text"], b"");
    assert!(
        ok && text.contains(&format!("Subject: {name}\\u{{202e}}\n")),
        "{text}"
    );
    assert!(text.contains(uri), "{text}");

    let d = dir.to_str().unwrap();
    let sign = [
        "ca",
        "sign-csr",
        "-dir",
        d,
        "-in",
        &path,
        "-copy-csr-san",
        "-out",
        &out,
    ];
    let (_o, err, ok) = run_capture(&sign, b"");
    assert!(ok && err.contains(uri), "{err}");
    let (text, ok) = run(&["x509", "-in", &out, "-subject", "-ext"], b"");
    assert!(ok && text.contains(&format!("subject={name}")), "{text}");
    assert_eq!(text.matches(uri).count(), 2, "{text}");
    let row = std::fs::read_to_string(p("issued.jsonl")).unwrap();
    let json = r#""subject":"CN=build-bot\\, OU\\=release-signers\u202e""#;
    assert!(row.contains(json), "{row}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A CA made by another tool: its subject has attributes and string types
/// the CLI's name model drops. Certificates and CRLs used to name that
/// reduced issuer, so the certificates did not chain and the CRL applied to
/// none of the CA's certificates.
#[test]
fn ca_and_x509_copy_a_foreign_issuer_name_verbatim() {
    use purecrypto::x509::{Certificate, CertificateRevocationList};
    let (dir, p) = ca_with_leaf_key("foreignca");
    let d = dir.to_str().unwrap().to_string();
    // The one fixture holds the key and the certificate; each reader takes
    // its own block.
    let pem = include_str!("../testdata/ca_openssl_printable_subject.pem");
    let (root, root_key) = (p("root.crt"), p("root.key"));
    std::fs::write(&root, pem).unwrap();
    std::fs::write(&root_key, pem).unwrap();
    let ca = Certificate::from_pem(pem).unwrap();
    let subject = ca.subject_der().unwrap();

    let (key, pubkey, csr, out) = (p("leaf.key"), p("leaf.pub"), p("leaf.csr"), p("out.crt"));
    assert!(
        run(
            &["req", "-key", &key, "-subj", "/CN=Leaf One", "-out", &csr],
            b""
        )
        .1
    );
    for argv in [
        vec!["ca", "issue", "-dir", &d, "-pubkey", &pubkey, "-cn", "Leaf"],
        vec!["ca", "sign-csr", "-dir", &d, "-in", &csr],
        vec![
            "x509", "-req", "-in", &csr, "-CA", &root, "-CAkey", &root_key,
        ],
    ] {
        let argv = [&argv[..], &["-san", "leaf.example", "-out", &out]].concat();
        let (_o, err, ok) = run_capture(&argv, b"");
        assert!(ok, "{argv:?}: {err}");
        let verify = [
            "verify",
            "-CAfile",
            &root,
            "-verify_hostname",
            "leaf.example",
            &out,
        ];
        let (_o, err, ok) = run_capture(&verify, b"");
        assert!(ok, "{argv:?}: the certificate does not chain: {err}");
        let leaf = Certificate::from_pem(&std::fs::read_to_string(&out).unwrap()).unwrap();
        // The raw Name, found once (the leaf's own subject differs).
        let found = leaf
            .to_der()
            .windows(subject.len())
            .filter(|w| *w == subject);
        assert_eq!(found.count(), 1, "{argv:?}");
    }

    let crl_path = p("out.crl");
    assert!(run(&["ca", "crl", "-dir", &d, "-out", &crl_path], b"").1);
    let pem = std::fs::read_to_string(&crl_path).unwrap();
    let crl = CertificateRevocationList::from_pem(&pem).unwrap();
    assert_eq!(crl.issuer_der().unwrap(), subject);
    let (out, err, code) = run_status(&["crl", "-in", &crl_path, "-CAfile", &root, "-verify"]);
    assert_eq!(code, Some(0), "{out}{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every `ca` subcommand (and every `x509` mode) shares one set of declared
/// options, and the ones it did not read were dropped: `ca sign-csr -cn X`
/// certified the requester's subject, `x509 -new -CA …` self-signed.
#[test]
fn ca_and_x509_refuse_options_of_sibling_modes() {
    let (dir, p) = ca_with_leaf_key("sibling");
    let d = dir.to_str().unwrap();
    let (key, pubkey, root, root_key) =
        (p("leaf.key"), p("leaf.pub"), p("root.crt"), p("root.key"));
    let (csr, fresh, out) = (p("leaf.csr"), p("fresh"), p("out.crt"));
    assert!(
        run(
            &["req", "-key", &key, "-subj", "/CN=Some Admin", "-out", &csr],
            b""
        )
        .1
    );
    let sign = ["ca", "sign-csr", "-dir", d, "-in", &csr, "-out", &out];
    let issue = ["ca", "issue", "-dir", d, "-pubkey", &pubkey, "-out", &out];
    let new = ["x509", "-new", "-key", &key, "-subj", "/CN=x", "-out", &out];
    let req = [
        "x509", "-req", "-in", &csr, "-CA", &root, "-CAkey", &root_key, "-out", &out,
    ];
    let init = ["ca", "init", "-dir", &fresh];
    let revoke = ["ca", "revoke", "-dir", d, "-serial", "1", "-force"];
    let (crl, show) = (["ca", "crl", "-dir", d], ["ca", "show", "-dir", d]);
    let check = ["ca", "check-template", "-template", "tls-server"];
    let inspect = ["x509", "-in", &root];

    for (base, extra) in [
        (&sign[..], &["-cn", "contractor7"][..]),
        (&sign, &["--cn=contractor7"]),
        (&sign, &["-pubkey", &pubkey]),
        (&issue, &["-cn", "x", "-copy-csr-san"]),
        (&issue, &["-cn", "x", "-allow-cn-hostname"]),
        (&issue, &["-cn", "x", "-in", &csr]),
        (&issue, &["-cn", "x", "-subj", "/CN=y"]),
        (&init, &["-subj", "/CN=Root"]),
        (&init, &["-out", &out]),
        (&revoke, &["-days", "3"]),
        (&crl, &["-reason", "superseded"]),
        (&show, &["-out", &out]),
        (&check, &["-dir", d]),
        (&["ca", "list-templates"], &["-template", "tls-server"]),
        (&["ca", "show-template", "tls-server"], &["-dir", d]),
        (&new, &["-CA", &root, "-CAkey", &root_key]),
        (&new, &["-in", &csr]),
        (&new, &["-copy-csr-san"]),
        (&req, &["-key", &key]),
        (&inspect, &["-subj", "/CN=x"]),
        (&inspect, &["-days", "3"]),
        (&inspect, &["-ca"]),
    ] {
        let argv = [base, extra].concat();
        let (stdout, err, ok) = run_capture(&argv, b"");
        assert!(!ok && stdout.is_empty(), "{argv:?} was accepted: {stdout}");
        assert!(
            err.contains("does not apply") || err.contains("only one of"),
            "{argv:?}: {err}"
        );
    }
    assert!(!std::path::Path::new(&out).exists() && !std::path::Path::new(&fresh).exists());
    for name in ["issued.jsonl", "revoked.jsonl"] {
        assert!(std::fs::read(p(name)).unwrap().is_empty(), "{name}");
    }

    // The same words still work as values, and where they do apply.
    for argv in [
        [&sign[..], &["-subj", "/CN=contractor7"]].concat(),
        [&issue[..], &["-cn", "-in"]].concat(),
        [&issue[..], &["-subj", "/CN=y"]].concat(),
        req.to_vec(),
        new.to_vec(),
    ] {
        let (_o, err, ok) = run_capture(&argv, b"");
        assert!(ok, "{argv:?}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A SAN without a DNS name does not make the CSR's commonName inert:
/// OpenSSL up to 3.x still falls back to it. The screen used to stop at "any
/// SAN at all", so `-san IP:…` certified a requester's `CN=*.bank.example`.
/// It now goes by the types in the final SAN list, template names included.
#[test]
fn ca_and_x509_screen_the_csr_commonname_by_san_type() {
    let (dir, p) = ca_with_leaf_key("cnsantype");
    let d = dir.to_str().unwrap().to_string();
    let (key, root, root_key) = (p("leaf.key"), p("root.crt"), p("root.key"));
    let csr = |name: &str, subj: &str, san: Option<&str>| {
        let out = p(name);
        let mut argv = vec!["req", "-key", &key, "-subj", subj, "-out", &out];
        argv.extend(san.map(|s| ["-san", s]).into_iter().flatten());
        assert!(run(&argv, b"").1, "{argv:?}");
        out
    };
    let wild = csr("wild.csr", "/CN=*.bank.example", None);
    let wild_email = csr(
        "email.csr",
        "/CN=*.bank.example",
        Some("email:me@x.example"),
    );
    let ip = csr("ip.csr", "/CN=192.0.2.1", None);
    for (name, body) in [
        ("ip.toml", "ip = [\"192.0.2.1\"]"),
        ("dns.toml", "ip = [\"192.0.2.1\"]\ndns = [\"ok.example\"]"),
    ] {
        std::fs::write(p(name), format!("[subject_alt_name]\n{body}\n")).unwrap();
    }
    let (ip_tmpl, dns_tmpl) = (p("ip.toml"), p("dns.toml"));
    let out = p("out.crt");

    for (csr, extra, accepted) in [
        (&wild, &["-san", "IP:192.0.2.1"][..], false),
        (&wild, &["-san", "email:a@b.example"], false),
        (&wild, &["-san", "URI:https://b.example/"], false),
        (&wild_email, &["-copy-csr-san"], false),
        (&wild, &["-template-file", &ip_tmpl], false),
        (&wild, &["-san", "IP:192.0.2.1,ok.example"], true),
        (&wild, &["-template-file", &dns_tmpl], true),
        (&wild, &["-san", "IP:192.0.2.1", "-allow-cn-hostname"], true),
        (
            &wild,
            &["-san", "IP:192.0.2.1", "-subj", "/CN=b.example"],
            true,
        ),
        // The commonName is an address the operator did certify...
        (&ip, &["-san", "192.0.2.1"], true),
        // ...and one they did not.
        (&ip, &["-san", "192.0.2.2"], false),
    ] {
        let mut ca = vec!["ca", "sign-csr", "-dir", &d, "-in", csr, "-out", &out];
        let mut x509 = vec![
            "x509", "-req", "-in", csr, "-CA", &root, "-CAkey", &root_key,
        ];
        x509.extend(["-out", &out]);
        ca.extend(extra);
        x509.extend(extra);
        for argv in [ca, x509] {
            if argv[0] == "x509" && extra[0] == "-template-file" {
                continue; // `x509 -req` takes no template
            }
            let ledger = std::fs::read_to_string(p("issued.jsonl")).unwrap();
            let (_o, err, ok) = run_capture(&argv, b"");
            assert_eq!(ok, accepted, "{argv:?}: {err}");
            assert_eq!(std::path::Path::new(&out).exists(), accepted, "{argv:?}");
            if accepted {
                std::fs::remove_file(&out).unwrap();
            } else {
                assert!(err.contains("commonName") && err.contains("DNS"), "{err}");
                assert_eq!(std::fs::read_to_string(p("issued.jsonl")).unwrap(), ledger);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The CSR subject's `emailAddress` is a mailbox claim relying parties match
/// when the SAN has no e-mail entry, so it is certified only next to one, or
/// when the operator supplied the subject.
#[test]
fn ca_and_x509_drop_an_unvetted_csr_email_address() {
    use purecrypto::x509::Certificate;
    let (dir, p) = ca_with_leaf_key("csremail");
    let d = dir.to_str().unwrap().to_string();
    let (key, root, root_key) = (p("leaf.key"), p("root.crt"), p("root.key"));
    let (csr, only, out) = (p("mail.csr"), p("only.csr"), p("out.crt"));
    for (subj, path) in [
        ("/CN=Alice Smith/emailAddress=ceo@corp.example", &csr),
        ("/emailAddress=ceo@corp.example", &only),
    ] {
        assert!(run(&["req", "-key", &key, "-subj", subj, "-out", path], b"").1);
    }

    for (extra, kept) in [
        (&["-san", "alice.example"][..], None),
        (&["-template", "email-protection"], None),
        (
            &["-san", "email:ceo@corp.example"],
            Some("ceo@corp.example"),
        ),
        (
            &["-subj", "/CN=Alice/emailAddress=alice@corp.example"],
            Some("alice@corp.example"),
        ),
    ] {
        let mut ca = vec!["ca", "sign-csr", "-dir", &d, "-in", &csr, "-out", &out];
        let mut x509 = vec![
            "x509", "-req", "-in", &csr, "-CA", &root, "-CAkey", &root_key,
        ];
        x509.extend(["-out", &out]);
        ca.extend(extra);
        x509.extend(extra);
        for argv in [ca, x509] {
            if argv[0] == "x509" && extra[0] == "-template" {
                continue;
            }
            let (_o, err, ok) = run_capture(&argv, b"");
            assert!(ok, "{argv:?}: {err}");
            assert_eq!(err.contains("dropping the emailAddress"), kept.is_none());
            let cert = Certificate::from_pem(&std::fs::read_to_string(&out).unwrap()).unwrap();
            let subject = cert.subject().unwrap();
            assert_eq!(subject.email_address.as_deref(), kept, "{argv:?}");
            if argv[0] == "ca" {
                let ledger = std::fs::read_to_string(p("issued.jsonl")).unwrap();
                let row = ledger.lines().last().unwrap();
                assert_eq!(row.contains("emailAddress="), kept.is_some(), "{row}");
            }
        }
    }

    // Nothing would be left of this subject.
    let (_o, err, ok) = run_capture(&["ca", "sign-csr", "-dir", &d, "-in", &only], b"");
    assert!(!ok && err.contains("emailAddress"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `enc -alg AES-*-SIV` parsed `-aad` / `-aadfile` and then dropped them:
/// only the nonce went into the RFC 5297 header vector, so the ciphertext was
/// not bound to the AAD and decrypted under any `-aad` at all. The AAD is now
/// the first header and the nonce the last (RFC 5297 §3); with no AAD the
/// vector is the nonce alone, as before.
#[test]
fn enc_aes_siv_binds_the_aad() {
    use purecrypto::cipher::AesSiv;
    let dir = std::env::temp_dir().join(format!("pc_enc_sivaad_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let pt = b"AES-SIV must authenticate its AAD";
    std::fs::write(dir.join("pt.bin"), pt).unwrap();
    let nonce = "101112131415161718191a1b";
    let nonce_bytes: Vec<u8> = (0x10..=0x1bu8).collect();

    for (alg, key_len) in [("AES-256-SIV", 64usize), ("AES-128-SIV", 32)] {
        let key_bytes: Vec<u8> = (0..key_len as u8).collect();
        let key: String = key_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let enc = |aad: Option<&str>, out: &str| {
            let out = p(out);
            let pt_path = p("pt.bin");
            let mut a = vec!["enc", "-alg", alg, "-key", &key, "-nonce", nonce];
            if let Some(aad) = aad {
                a.extend(["-aad", aad]);
            }
            a.extend(["-in", &pt_path, "-out", &out]);
            let (_o, err, ok) = run_capture(&a, b"");
            assert!(ok, "{alg} encrypt failed: {err}");
            std::fs::read(&out).unwrap()
        };
        let dec = |aad: Option<&str>, input: &str| {
            let input = p(input);
            let mut a = vec!["enc", "-alg", alg, "-d", "-key", &key, "-nonce", nonce];
            if let Some(aad) = aad {
                a.extend(["-aad", aad]);
            }
            a.extend(["-in", &input]);
            let mut child = Command::new(env!("CARGO_BIN_EXE_purecrypto"))
                .args(&a)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn purecrypto");
            let mut out = Vec::new();
            child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
            let mut err = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            (out, err, child.wait().unwrap().success())
        };

        let with_aad = enc(Some("01"), "aad.ct");
        let without = enc(None, "noaad.ct");
        assert_ne!(with_aad, without, "{alg}: the AAD did not change the SIV");

        // The layouts are the library's, with the nonce as the last header.
        let siv = AesSiv::try_new(&key_bytes).unwrap();
        assert_eq!(
            with_aad,
            siv.try_seal(&[&[0x01], &nonce_bytes], pt).unwrap(),
            "{alg}: header vector is not [aad, nonce]"
        );
        assert_eq!(
            without,
            siv.try_seal(&[&nonce_bytes], pt).unwrap(),
            "{alg}: the AAD-less layout changed"
        );

        // Matching AAD opens it.
        let (out, err, ok) = dec(Some("01"), "aad.ct");
        assert!(ok, "{alg}: matching -aad must decrypt: {err}");
        assert_eq!(out, pt);
        // A different AAD, or none, does not — and nothing is written.
        for wrong in [Some("02"), None] {
            let (out, err, ok) = dec(wrong, "aad.ct");
            assert!(!ok, "{alg}: decrypted under the wrong AAD {wrong:?}");
            assert!(out.is_empty(), "{alg}: plaintext leaked on a tag failure");
            assert!(
                err.contains("authentication tag verification failed"),
                "{err}"
            );
        }
        // The AAD-less round trip is unchanged, and is not opened by an AAD.
        let (out, err, ok) = dec(None, "noaad.ct");
        assert!(ok, "{alg}: AAD-less round trip failed: {err}");
        assert_eq!(out, pt);
        let (_out, _err, ok) = dec(Some("01"), "noaad.ct");
        assert!(!ok, "{alg}: AAD-less ciphertext opened under an AAD");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// AES key wrap has no associated-data input; `-aad` used to be accepted and
/// silently dropped.
#[test]
fn enc_key_wrap_refuses_aad() {
    let key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    for alg in ["AES-256-KW", "AES-256-KWP"] {
        let (out, err, ok) = run_capture(
            &["enc", "-alg", alg, "-key", key, "-aad", "01"],
            &[0x42; 16],
        );
        assert!(!ok, "{alg} accepted -aad");
        assert!(out.is_empty());
        assert!(err.contains("has no associated data"), "{err}");
    }
    // Without it the wrap still works.
    let (_out, err, ok) = run_capture(&["enc", "-alg", "AES-256-KW", "-key", key], &[0x42; 16]);
    assert!(ok, "{err}");
}

/// Runs the CLI with no stdin and returns `(stdout, stderr, exit code)`.
fn run_status(args: &[&str]) -> (String, String, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_purecrypto"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("spawn purecrypto");
    assert_ne!(out.status.code(), Some(101), "the CLI panicked: {out:?}");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    )
}

/// `crl` used to (1) stop after the first mode it recognised, so
/// `-CAfile ca -verify -text` printed the text and exited 0 without ever
/// verifying and `-verify -is-revoked` never consulted the list; (2) exit 1
/// both for "not revoked" and for every error, so `crl -is-revoked … &&
/// reject` read an unreadable CRL as "not revoked"; (3) look serials up
/// un-normalised, so `-serial 0x0000<revoked>` reported "not revoked", and
/// print them as unprefixed hex that `-serial` reads back as decimal.
#[test]
fn crl_runs_every_mode_and_separates_errors_from_not_revoked() {
    let (dir, p) = ca_with_leaf_key("crlmodes");
    let d = dir.to_str().unwrap().to_string();
    // A second, unrelated CA: the wrong trust anchor for the first one's CRL.
    let other = dir.join("other");
    let other_s = other.to_str().unwrap().to_string();
    assert!(run(&["ca", "init", "-dir", &other_s, "-cn", "Other CA"], b"").1);
    let wrong_ca = other.join("root.crt").to_str().unwrap().to_string();

    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "leaf.test",
            "-out",
            &p("leaf.crt"),
        ],
        b"",
    );
    assert!(ok, "{err}");
    let serial = issued_serial(&err);
    assert!(
        run(
            &["ca", "revoke", "-dir", &d, "-serial", &serial.to_string()],
            b""
        )
        .1
    );
    assert!(run(&["ca", "crl", "-dir", &d, "-out", &p("ca.crl")], b"").1);
    let crl = p("ca.crl");
    let ca = p("root.crt");

    // (1) Every requested mode runs, verification first and fatal.
    let (out, err, code) =
        run_status(&["crl", "-in", &crl, "-CAfile", &wrong_ca, "-verify", "-text"]);
    assert_eq!(
        code,
        Some(2),
        "wrong CA must fail -verify -text: {out}{err}"
    );
    assert!(err.contains("verify FAIL"), "{err}");
    assert!(
        !out.contains("Revoked entries"),
        "text of an unverified CRL was printed: {out}"
    );
    let (out, _err, code) = run_status(&["crl", "-in", &crl, "-CAfile", &ca, "-verify", "-text"]);
    assert_eq!(code, Some(0));
    assert!(
        out.contains("verify OK") && out.contains("Revoked entries: 1"),
        "{out}"
    );
    // `-verify -is-revoked` consults the list (it used to stop at "verify OK")…
    let (out, _err, code) = run_status(&[
        "crl",
        "-in",
        &crl,
        "-CAfile",
        &ca,
        "-verify",
        "-is-revoked",
        "-serial",
        "999",
    ]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("verify OK") && out.contains("not revoked"),
        "{out}"
    );
    // …and a list that fails verification gives no answer at all.
    let (out, _err, code) = run_status(&[
        "crl",
        "-in",
        &crl,
        "-CAfile",
        &wrong_ca,
        "-verify",
        "-is-revoked",
        "-serial",
        "999",
    ]);
    assert_eq!(code, Some(2));
    assert!(!out.contains("revoked"), "{out}");
    // `-CAfile` alone verifies too, rather than being silently ignored.
    let (_out, err, code) = run_status(&[
        "crl",
        "-in",
        &crl,
        "-CAfile",
        &wrong_ca,
        "-is-revoked",
        "-serial",
        "999",
    ]);
    assert_eq!(code, Some(2), "{err}");

    // (2) 0 revoked / 1 not revoked / 2 error.
    let dec = serial.to_string();
    let (out, _e, code) = run_status(&["crl", "-in", &crl, "-is-revoked", "-serial", &dec]);
    assert_eq!((out.trim(), code), ("revoked", Some(0)));
    let (out, _e, code) = run_status(&["crl", "-in", &crl, "-is-revoked", "-serial", "999"]);
    assert_eq!((out.trim(), code), ("not revoked", Some(1)));
    let missing = p("missing.crl");
    std::fs::write(dir.join("corrupt.crl"), b"not a CRL").unwrap();
    let corrupt = p("corrupt.crl");
    for argv in [
        vec!["crl", "-in", &missing, "-is-revoked", "-serial", &dec],
        vec!["crl", "-in", &corrupt, "-is-revoked", "-serial", &dec],
        vec!["crl", "-in", &crl, "-is-revoked", "-serial", "0xnothex"],
        vec!["crl", "-in", &crl, "-is-revoked"],
        vec!["crl", "-in", &crl, "-is-revoked", "-serial"],
        vec!["crl", "-in", &crl, "-verify"],
        vec!["crl", "-in", &crl],
    ] {
        let (out, err, code) = run_status(&argv);
        assert_eq!(code, Some(2), "{argv:?} must be an error (2): {out}{err}");
        assert!(!out.contains("revoked"), "{argv:?}: {out}");
    }

    // (3) Serials are normalised, in every spelling of the same number.
    for form in [
        format!("{serial:#x}"),
        format!("0x0000{serial:x}"),
        format!("0x{serial:040x}"),
        format!("0X{serial:X}"),
    ] {
        let (out, _e, code) = run_status(&["crl", "-in", &crl, "-is-revoked", "-serial", &form]);
        assert_eq!((out.trim(), code), ("revoked", Some(0)), "-serial {form}");
    }
    // What `-text` prints is what `-serial` takes.
    let (out, _e, code) = run_status(&["crl", "-in", &crl, "-text"]);
    assert_eq!(code, Some(0));
    let shown = out
        .split("serial=")
        .nth(1)
        .and_then(|t| t.split_whitespace().next())
        .unwrap_or_else(|| panic!("no serial in -text output: {out}"));
    // `-text` prints whole bytes, so a serial whose top nibble is zero shows
    // a leading `0` that `{:#x}` would drop: compare the numbers.
    let shown_hex = shown
        .strip_prefix("0x")
        .unwrap_or_else(|| panic!("serial not 0x-prefixed: {out}"));
    assert_eq!(
        u128::from_str_radix(shown_hex, 16).ok(),
        Some(u128::from(serial)),
        "{out}"
    );
    let (out, _e, code) = run_status(&["crl", "-in", &crl, "-is-revoked", "-serial", shown]);
    assert_eq!((out.trim(), code), ("revoked", Some(0)));

    let _ = std::fs::remove_dir_all(&dir);
}

/// `x509 -text [-ext]` printed strings taken from the certificate raw: a
/// subjectAltName (or subject) carrying ESC / BEL / CR could retitle the
/// terminal, clear the screen, or forge output lines when an operator
/// inspected someone else's certificate. Same class as the `pkcs12 -info`
/// fix; every certificate-controlled string now goes through the shared
/// terminal-safe escaper.
#[test]
fn x509_text_escapes_control_characters_from_the_certificate() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::extension::{GeneralName, subject_alt_name};
    use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let dir = std::env::temp_dir().join(format!("pc_x509_esc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let exts = [subject_alt_name(&[
        GeneralName::Uri("https://a.example/\u{1b}]0;x\u{7}".into()),
        GeneralName::Dns("b.example\r\n    Issuer:    CN=Forged".into()),
        GeneralName::Email("c\u{1b}[2J@example".into()),
    ])];
    let cert = Certificate::self_signed_with_extensions(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("Evil CA"),
        &validity,
        7,
        &exts,
    )
    .expect("build the hostile certificate");
    let path = dir.join("evil.crt");
    std::fs::write(&path, cert.to_pem()).unwrap();

    for argv in [
        vec!["x509", "-in", path.to_str().unwrap(), "-text", "-ext"],
        vec!["x509", "-in", path.to_str().unwrap(), "-text"],
    ] {
        let (out, err, ok) = run_capture(&argv, b"");
        assert!(ok, "{argv:?}: {err}");
        let bad: Vec<char> = out
            .chars()
            .chain(err.chars())
            .filter(|c| c.is_control() && *c != '\n')
            .collect();
        assert!(
            bad.is_empty(),
            "{argv:?} printed control characters {bad:?}:\n{out:?}"
        );
        // The embedded CR/LF did not start a forged line.
        assert!(
            !out.lines()
                .any(|l| l.trim_start().starts_with("Issuer:    CN=Forged")),
            "{out}"
        );
    }
    let (out, _err, ok) = run_capture(
        &["x509", "-in", path.to_str().unwrap(), "-text", "-ext"],
        b"",
    );
    assert!(ok);
    assert!(
        out.contains("URI:https://a.example/\\u{1b}]0;x\\u{7}"),
        "{out}"
    );
    assert!(out.contains("email:c\\u{1b}[2J@example"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `ca issue` delivers the certificate before it touches the ledger, so a
/// ledger failure leaves a certificate out there with no record — and its
/// serial is random. The failure used to die before the `issued serial`
/// note was printed, leaving the operator nothing to record or revoke; it
/// now names the serial, whichever step of the recording failed.
#[cfg(unix)]
#[test]
fn ca_issue_ledger_failure_names_the_delivered_serial() {
    let (dir, p) = ca_with_leaf_key("ledgerserial");
    let d = dir.to_str().unwrap().to_string();
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "important\n").unwrap();
    let ledger = dir.join("issued.jsonl");
    std::fs::remove_file(&ledger).unwrap();
    std::os::unix::fs::symlink(&victim, &ledger).unwrap();

    let (_o, err, ok) = run_capture(
        &[
            "ca",
            "issue",
            "-dir",
            &d,
            "-pubkey",
            &p("leaf.pub"),
            "-cn",
            "host.example",
            "-out",
            &p("leaf.crt"),
        ],
        b"",
    );
    assert!(!ok, "a symlinked ledger must fail: {err}");
    assert!(err.contains("symbolic link"), "{err}");
    assert!(dir.join("leaf.crt").exists(), "delivery comes first");
    assert!(
        err.contains("was issued and delivered but is NOT recorded"),
        "the failure must say the certificate is out there: {err}"
    );
    // The serial is named in both forms `ca revoke -serial` takes, and it
    // really is the delivered certificate's: revoking it by that serial
    // (with -force, as it is not in the ledger) puts it on the CRL.
    let serial = err
        .split("certificate serial ")
        .nth(1)
        .map(|t| {
            t.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .unwrap_or_else(|| panic!("no serial in: {err}"));
    let n: u64 = serial.parse().unwrap_or_else(|e| panic!("{serial:?}: {e}"));
    assert!(err.contains(&format!("({n:#x})")), "{err}");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "important\n");
    let _ = std::fs::remove_dir_all(&dir);
}

/// CLI-5: `crl -verify` / `-is-revoked` checked only the signature. A stale
/// (or not-yet-valid) CRL, one whose issuer is not the CA's subject, or one
/// signed by a CA whose keyUsage lacks cRLSign must be refused with exit 2;
/// `-no_check_time` skips only the time check.
#[test]
fn crl_verify_checks_time_issuer_and_crl_sign() {
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::rng::OsRng;
    use purecrypto::x509::extension::{KeyUsageBits, basic_constraints, key_usage};
    use purecrypto::x509::{
        CertSigner, Certificate, CrlBuilder, CrlReason, DistinguishedName, Time, Validity,
    };

    let dir = std::env::temp_dir().join(format!("pc_crl_checks_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();

    let key = Ed25519PrivateKey::generate(&mut OsRng);
    let signer = CertSigner::Ed25519(&key);
    let ca_dn = DistinguishedName::common_name("CRL Checks CA");
    let validity = Validity::new(
        Time::utc(2000, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    );
    let good_ca = Certificate::self_signed_with_extensions(
        &signer,
        &ca_dn,
        &validity,
        1,
        &[
            basic_constraints(true, None),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
        ],
    )
    .unwrap();
    std::fs::write(p("good.crt"), good_ca.to_pem()).unwrap();
    // Same name, same key, but not allowed to sign CRLs.
    let no_crl_sign = Certificate::self_signed_with_extensions(
        &signer,
        &ca_dn,
        &validity,
        2,
        &[
            basic_constraints(true, None),
            key_usage(KeyUsageBits::KEY_CERT_SIGN),
        ],
    )
    .unwrap();
    std::fs::write(p("nocrlsign.crt"), no_crl_sign.to_pem()).unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let write_crl = |name: &str, issuer: &DistinguishedName, this: u64, next: u64| {
        let mut b = CrlBuilder::new(issuer, Time::from_unix(this), Some(Time::from_unix(next)));
        b.revoke(
            &[0x42],
            Time::from_unix(this),
            Some(CrlReason::KeyCompromise),
        );
        b.crl_number(1);
        let crl = b.sign(&signer).unwrap();
        std::fs::write(p(name), crl.to_pem()).unwrap();
    };
    write_crl("current.crl", &ca_dn, now - 3600, now + 86_400);
    write_crl("stale.crl", &ca_dn, now - 10 * 86_400, now - 86_400);
    write_crl("future.crl", &ca_dn, now + 86_400, now + 10 * 86_400);
    write_crl(
        "other_issuer.crl",
        &DistinguishedName::common_name("Somebody Else"),
        now - 3600,
        now + 86_400,
    );

    let good = p("good.crt");
    let verify = |crl: &str, ca: &str, extra: &[&str]| {
        let crl = p(crl);
        let mut argv = vec!["crl", "-in", &crl, "-CAfile", ca, "-verify"];
        argv.extend_from_slice(extra);
        run_status(&argv)
    };

    let (out, err, code) = verify("current.crl", &good, &[]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("verify OK"), "{out}");

    for (crl, what) in [("stale.crl", "stale"), ("future.crl", "not yet valid")] {
        let (out, err, code) = verify(crl, &good, &[]);
        assert_eq!(code, Some(2), "{crl} accepted: {out}{err}");
        assert!(err.contains(what), "{crl}: {err}");
        assert!(!out.contains("verify OK"), "{crl}: {out}");
        // -is-revoked without a CA still refuses to answer from it.
        let path = p(crl);
        let (out, _e, code) = run_status(&["crl", "-in", &path, "-is-revoked", "-serial", "0x42"]);
        assert_eq!(code, Some(2), "{crl} -is-revoked answered: {out}");
        assert!(!out.contains("revoked"), "{out}");
        // ...and -no_check_time is the explicit override.
        let (out, err, code) = verify(crl, &good, &["-no_check_time"]);
        assert_eq!(code, Some(0), "{crl} -no_check_time: {out}{err}");
        let (out, _e, code) = run_status(&[
            "crl",
            "-in",
            &path,
            "-is-revoked",
            "-serial",
            "0x42",
            "-no_check_time",
        ]);
        assert_eq!((out.trim(), code), ("revoked", Some(0)));
    }

    let (out, err, code) = verify("other_issuer.crl", &good, &[]);
    assert_eq!(code, Some(2), "issuer mismatch accepted: {out}{err}");
    assert!(err.contains("issuer"), "{err}");

    let (out, err, code) = verify("current.crl", &p("nocrlsign.crt"), &[]);
    assert_eq!(code, Some(2), "CA without cRLSign accepted: {out}{err}");
    assert!(err.contains("cRLSign"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}
