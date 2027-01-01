//! `purecrypto req` — create or inspect a PKCS#10 certificate request.

use crate::pki::{describe_key, display_dn, load_key, parse_sans, parse_subject};
use crate::template::CertTemplate;
use crate::util::{Args, die, read_input, write_output};
use purecrypto::x509::CertificationRequest;
use purecrypto::x509::extension::{Extension, GeneralName, subject_alt_name};

fn sans_from_args(args: &Args) -> Vec<GeneralName> {
    if let Some(ext) = args.value("-addext").or_else(|| args.value("--addext")) {
        parse_sans(ext)
    } else if let Some(list) = args.value("-san").or_else(|| args.value("--san")) {
        parse_sans(list)
    } else {
        Vec::new()
    }
}

pub(crate) fn run(args: Args) {
    let args = args.declare(&[
        "-addext",
        "-san",
        "-in",
        "-key",
        "-subj",
        "-template",
        "-template-file",
        "-out",
    ], &["-verify", "-text"], "usage: purecrypto req -key FILE -subj /CN=NAME [-san NAMES] [-out FILE]\n       purecrypto req -in FILE [-text | -verify]");
    crate::util::reject_extra_positionals(&args.positionals(), 0);
    // Inspect mode: -in <csr>.
    if let Some(path) = args.value("-in").or_else(|| args.value("--in")) {
        let raw = read_input(Some(path));
        let pem = core::str::from_utf8(&raw).unwrap_or_else(|_| die("CSR is not PEM"));
        let csr = CertificationRequest::from_pem(pem)
            .unwrap_or_else(|e| die(format!("cannot parse CSR: {e}")));

        if args.flag("-verify") || args.flag("--verify") {
            match csr.verify_self_signed() {
                Ok(()) => println!("certificate request self-signature verify OK"),
                Err(_) => die("certificate request signature is INVALID"),
            }
            return;
        }

        let subject = csr
            .subject()
            .unwrap_or_else(|e| die(format!("bad subject: {e}")));
        let key = csr
            .public_key()
            .unwrap_or_else(|e| die(format!("bad key: {e}")));
        let sans = csr
            .subject_alt_general_names()
            .unwrap_or_else(|e| die(format!("cannot display requested subjectAltName: {e}")));
        println!("Certificate Request:");
        println!("    Subject: {}", display_dn(&subject));
        println!("    Public Key: {}", describe_key(&key));
        if !sans.is_empty() {
            println!(
                "    Subject Alternative Names: {}",
                crate::pki::display_sans(&sans)
            );
        }
        return;
    }

    // Create mode: -key + -subj.
    let key_path = args
        .value("-key")
        .or_else(|| args.value("--key"))
        .unwrap_or_else(|| die("usage: purecrypto req -key <key.pem> -subj \"/CN=...\" [-addext subjectAltName=DNS:...] [-template tls-server] [-template-file path.toml] [-out csr.pem]"));
    let subj = args
        .value("-subj")
        .or_else(|| args.value("--subj"))
        .unwrap_or_else(|| die("missing -subj"));

    crate::util::protect_key_file(key_path.as_ref(), args.value("-out"));
    let key = load_key(key_path);
    let subject = parse_subject(subj);
    let sans = sans_from_args(&args);

    let template = CertTemplate::resolve(args.value("-template"), args.value("-template-file"))
        .unwrap_or_else(|e| die(format!("template error: {e}")));

    let csr = if let Some(tmpl) = template {
        // The template owns the extension policy; argv SANs are merged in.
        // These names come from the caller's own `-san` / `-addext` flags —
        // this is the *requester* stating what it wants, so `allowing_csr_sans`
        // is right here even though no built-in profile copies SANs off a
        // submitted CSR at signing time (see `CertTemplate::allowing_csr_sans`).
        let tmpl = tmpl.allowing_csr_sans();
        // For a CSR there's no issuer SKI / subject SPKI binding needed yet:
        // the template's extensions() builder will skip SKI/AKI when those
        // inputs are empty.
        let exts: Vec<Extension> = tmpl.extensions(Some(&sans), &[], &[]);
        CertificationRequest::create_with_extensions(&key.signer(), &subject, &exts)
            .unwrap_or_else(|e| die(format!("cannot create CSR: {e}")))
    } else {
        // Route IP literals to iPAddress (`CertificationRequest::create`
        // would wrap every entry as a dNSName).
        let exts: Vec<Extension> = if sans.is_empty() {
            Vec::new()
        } else {
            vec![subject_alt_name(&sans)]
        };
        CertificationRequest::create_with_extensions(&key.signer(), &subject, &exts)
            .unwrap_or_else(|e| die(format!("cannot create CSR: {e}")))
    };
    write_output(args.value("-out"), csr.to_pem().as_bytes());
}
