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
