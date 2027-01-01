//! End-to-end tests for CA issuance and its on-disk records.
#![cfg(feature = "cli")]

use purecrypto::ec::Ed25519PrivateKey;
use purecrypto::rng::OsRng;
use purecrypto::x509::{CertSigner, Certificate, CertificationRequest, DistinguishedName};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

struct Ca(PathBuf);

impl Ca {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pc_ca_ledger_{tag}_{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let ca = Self(dir);
        ca.run(&["init", "-algorithm", "ED25519"], "");

        let key = Ed25519PrivateKey::generate(&mut OsRng);
        let signer = CertSigner::Ed25519(&key);
        let subject = DistinguishedName::common_name("test.example");
        let csr = CertificationRequest::create(&signer, &subject, &["requested.example"]).unwrap();
        fs::write(ca.0.join("leaf.csr"), csr.to_pem()).unwrap();
        fs::write(ca.0.join("leaf.pub"), signer.public_key().to_spki_pem()).unwrap();
        ca
    }

    fn output(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_purecrypto"))
            .current_dir(&self.0)
            .args(["ca", "-dir", "."])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn run(&self, args: &[&str], stdin: &str) -> String {
        let out = self.output(args, stdin);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }
}

impl Drop for Ca {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn ca_reads_one_input_from_stdin() {
    let ca = Ca::new("stdin");
    let template = "[subject_alt_name]\ndns = [\"host.example\"]";
    for (args, input) in [
        (
            &["sign-csr", "-in", "-", "-san", "host.example"][..],
            ca.read("leaf.csr"),
        ),
        (
            &[
                "issue",
                "-pubkey",
                "-",
                "-cn",
                "Test",
                "-san",
                "host.example",
            ][..],
            ca.read("leaf.pub"),
        ),
        (
            &["sign-csr", "-in", "leaf.csr", "-template-file", "-"][..],
            template.into(),
        ),
    ] {
        let cert = Certificate::from_pem(&ca.run(args, &input)).unwrap();
        assert_eq!(cert.subject_alt_names().unwrap(), ["host.example"]);
    }
    let before = ca.read("issued.jsonl");
    let out = ca.output(&["sign-csr", "-in", "-", "-template-file", "-"], template);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("only one input"));
    assert_eq!(ca.read("issued.jsonl"), before);
}

#[test]
fn both_issuance_paths_log_the_final_sans_in_certificate_order() {
    use purecrypto::x509::SanIp;

    let ca = Ca::new("sans");
    fs::write(
        ca.0.join("profile.toml"),
        r#"[subject_alt_name]
dns = ["common.example", "extra.example"]
email = ["mail@example.org"]
uri = ["https://example.org/path"]
ip = ["192.0.2.1", "2001:db8::1"]
"#,
    )
    .unwrap();

    for mode in [
        &["issue", "-pubkey", "leaf.pub", "-cn", "test.example"][..],
        &["sign-csr", "-in", "leaf.csr"][..],
    ] {
        for additional in [false, true] {
            let mut args = mode.to_vec();
            args.extend(["-template-file", "profile.toml"]);
            // The common DNS name and IPv4 address appear just once in the
            // merged list. Never include the CSR's unapproved requested name.
            let (dns, expected) = if additional {
                args.extend(["-san", "first.example,IP:192.0.2.1,common.example"]);
                (
                    vec!["first.example", "common.example", "extra.example"],
                    r#""first.example","192.0.2.1","common.example","extra.example","mail@example.org","https://example.org/path","2001:db8::1""#,
                )
            } else {
                (
                    vec!["common.example", "extra.example"],
                    r#""common.example","extra.example","mail@example.org","https://example.org/path","192.0.2.1","2001:db8::1""#,
                )
            };
            let cert = Certificate::from_pem(&ca.run(&args, "")).unwrap();
            assert_eq!(cert.subject_alt_names().unwrap(), dns);
            assert_eq!(cert.subject_alt_emails().unwrap(), ["mail@example.org"]);
            assert_eq!(
                cert.subject_alt_uris().unwrap(),
                ["https://example.org/path"]
            );
            assert_eq!(
                cert.subject_alt_ips().unwrap(),
                [
                    SanIp::V4([192, 0, 2, 1]),
                    SanIp::V6(
                        "2001:db8::1"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap()
                            .octets()
                    ),
                ]
            );
            let ledger = ca.read("issued.jsonl");
            let row = ledger.lines().last().unwrap();
            assert!(
                row.contains(&format!(r#""sans":[{expected}]"#)),
                "{args:?}: {row}"
            );
        }
    }
    assert_eq!(ca.read("issued.jsonl").lines().count(), 4);
}

#[test]
fn public_outputs_cannot_overwrite_the_ca_files() {
    let ca = Ca::new("collision");
    ca.run(&["revoke", "-serial", "5", "-force"], "");
    ca.run(&["crl"], "");
    let files = [
        "root.key",
        "root.crt",
        "serial",
        "crlnumber",
        "issued.jsonl",
        "revoked.jsonl",
        "crl.pem",
    ];
    let before = files.map(|name| ca.read(name));
    fs::create_dir(ca.0.join("sub")).unwrap();
    for mode in [
        &["issue", "-pubkey", "leaf.pub", "-cn", "Test"][..],
        &["sign-csr", "-in", "leaf.csr", "-san", "test.example"][..],
        &["crl"][..],
    ] {
        for target in files.iter().chain(&["serial.lock"]) {
            if (mode, *target) == (&["crl"][..], "crl.pem") {
                continue; // where the CRL goes anyway
            }
            let alias = ca.0.join("sub/..").join(target);
            let direct = ca.0.join(target);
            for path in [target, direct.to_str().unwrap(), alias.to_str().unwrap()] {
                let mut args = mode.to_vec();
                args.extend(["-out", path]);
                let out = ca.output(&args, "");
                assert!(!out.status.success(), "{args:?}");
                let err = String::from_utf8_lossy(&out.stderr);
                assert!(err.contains("same file"), "{args:?}: {err}");
                assert_eq!(files.map(|name| ca.read(name)), before, "{args:?}");
                assert!(!ca.0.join("serial.lock").exists());
            }
        }
    }
    ca.run(&["crl", "-out", "crl.pem"], "");
    assert_ne!(ca.read("crl.pem"), before[6]);
}

/// A row cut short by a crash used to swallow the next one: the append landed
/// on the same line, where no reader looks for a second serial. Issuance must
/// notice before it delivers a certificate.
#[test]
fn a_torn_ledger_row_stops_the_next_record() {
    let ca = Ca::new("torn");
    let issue = &[
        "issue", "-pubkey", "leaf.pub", "-cn", "Test", "-out", "a.crt",
    ][..];
    let sign = &[
        "sign-csr",
        "-in",
        "leaf.csr",
        "-san",
        "a.example",
        "-out",
        "a.crt",
    ][..];
    ca.run(issue, "");
    fs::remove_file(ca.0.join("a.crt")).unwrap();
    let (good, index) = (ca.read("issued.jsonl"), ca.read("serial"));
    let torn = format!("{good}{}", &good[..good.len() / 2]);
    fs::write(ca.0.join("issued.jsonl"), &torn).unwrap();
    for args in [issue, sign] {
        let out = ca.output(args, "");
        assert!(!out.status.success(), "{args:?} recorded onto a torn row");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("issued.jsonl is incomplete"), "{err}");
        assert!(!err.contains("was issued and delivered"), "{err}");
        assert!(!ca.0.join("a.crt").exists() && !ca.0.join("serial.lock").exists());
        assert_eq!(
            (ca.read("issued.jsonl"), ca.read("serial")),
            (torn.clone(), index.clone())
        );
    }
    fs::write(ca.0.join("issued.jsonl"), &good).unwrap();
    ca.run(issue, "");
    assert_eq!(ca.read("issued.jsonl").lines().count(), 2);

    // Complete but for its newline: still one row, and not to be extended.
    let row = r#"{"serial":5,"revoked_at":1,"reason":"Superseded"}"#;
    fs::write(ca.0.join("revoked.jsonl"), row).unwrap();
    let out = ca.output(&["revoke", "-serial", "6", "-force"], "");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("revoked.jsonl is incomplete"));
    assert_eq!(ca.read("revoked.jsonl"), row);
}

#[test]
fn crl_reports_its_next_update() {
    use purecrypto::x509::CertificateRevocationList;
    let ca = Ca::new("nextupdate");
    for args in [&["crl", "-days", "7"][..], &["crl", "-out", "-"]] {
        let out = ca.output(args, "");
        assert!(out.status.success());
        let (stdout, stderr) = (out.stdout, out.stderr);
        let crl = CertificateRevocationList::from_pem(&ca.read("crl.pem")).unwrap();
        // With `-out -` stdout carries the PEM and nothing else.
        let report = if args.contains(&"-out") {
            assert_eq!(stdout, crl.to_pem().as_bytes());
            stderr
        } else {
            stdout
        };
        let next = crl.next_update().unwrap().unwrap();
        let want = format!("0 revocations, nextUpdate {})", next.as_str());
        assert!(String::from_utf8(report).unwrap().contains(&want), "{want}");
    }
}

/// A truncated ledger, or one restored from an old backup, is still
/// well-formed. Signing from it would publish a newer CRL that un-revokes
/// what the previous one revoked.
#[test]
fn crl_never_drops_a_published_revocation() {
    let ca = Ca::new("superset");
    // The second serial needs a DER sign octet.
    for serial in ["5", "0xfedcba9876543210"] {
        ca.run(&["revoke", "-serial", serial, "-force"], "");
    }
    ca.run(&["crl"], "");
    let (ledger, crl, number) = (
        ca.read("revoked.jsonl"),
        ca.read("crl.pem"),
        ca.read("crlnumber"),
    );
    let first = format!("{}\n", ledger.lines().next().unwrap());
    for (damaged, lost) in [
        ("", "0x05, 0xfedcba9876543210,"),
        (&first, "0xfedcba9876543210,"),
    ] {
        fs::write(ca.0.join("revoked.jsonl"), damaged).unwrap();
        let out = ca.output(&["crl"], "");
        assert!(!out.status.success(), "signed a CRL without {lost}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(&format!("no longer lists {lost}")), "{err}");
        assert_eq!(
            (ca.read("crl.pem"), ca.read("crlnumber")),
            (crl.clone(), number.clone())
        );
    }
    ca.run(&["revoke", "-serial", "0xfedcba9876543210", "-force"], "");
    assert!(ca.run(&["crl"], "").contains("2 revocations"));

    fs::write(ca.0.join("crl.pem"), "not a CRL").unwrap();
    let out = ca.output(&["crl"], "");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot parse"));
}

/// `ca init` creates `revoked.jsonl`, so once certificates exist a missing
/// one was lost, whether or not a CRL has been published yet.
#[test]
fn a_ca_with_certificates_needs_its_revocation_ledger() {
    let ca = Ca::new("lost");
    ca.run(&["issue", "-pubkey", "leaf.pub", "-cn", "Test"], "");
    fs::remove_file(ca.0.join("revoked.jsonl")).unwrap();
    for args in [&["crl"][..], &["revoke", "-serial", "5", "-force"]] {
        let out = ca.output(args, "");
        assert!(!out.status.success(), "{args:?} ignored the lost ledger");
        assert!(String::from_utf8_lossy(&out.stderr).contains("revoked.jsonl is missing"));
        assert!(!ca.0.join("crl.pem").exists() && !ca.0.join("revoked.jsonl").exists());
    }
    fs::write(ca.0.join("revoked.jsonl"), "").unwrap();
    assert!(ca.run(&["crl"], "").contains("0 revocations"));
}
