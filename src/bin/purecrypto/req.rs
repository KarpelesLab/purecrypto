//! `purecrypto req` — create or inspect a PKCS#10 certificate request.

use std::fmt::Write;

use crate::pki::{
    Form, describe_key, display_dn, form, load_csr, load_key, parse_sans, parse_subject,
    write_der_or_pem,
};
use crate::template::CertTemplate;
use crate::util::{Args, die, write_output};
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

const USAGE: &str = "\
usage: purecrypto req -key FILE -subj /CN=NAME [-san NAMES] [-outform PEM|DER] [-out FILE]
       purecrypto req -in FILE [-inform PEM|DER] [-text] [-verify] [-noout] [-out FILE]
       purecrypto req -in FILE [-inform PEM|DER] [-verify] [-pubkey] -outform PEM|DER [-out FILE]

Inspection defaults to a text summary. -pubkey defaults to PEM.
-verify checks the request signature before writing any output.";

fn inspect(args: &Args, csr: &CertificationRequest, out_form: Option<Form>) {
    let export = out_form.is_some() || args.flag("-pubkey");
    if export && (args.flag("-text") || (args.flag("-noout") && !args.flag("-pubkey"))) {
        die("choose either encoded output or a text report");
    }
    let verify = args.flag("-verify");
    if verify && csr.verify_self_signed().is_err() {
        die("certificate request signature is INVALID");
    }
    let key = csr
        .public_key()
        .unwrap_or_else(|e| die(format!("bad key: {e}")));
    if args.flag("-pubkey") {
        let spki = csr
            .spki_der()
            .unwrap_or_else(|e| die(format!("bad public key: {e}")));
        return write_der_or_pem(args, out_form, "PUBLIC KEY", spki);
    }
    if export {
        return write_der_or_pem(args, out_form, "CERTIFICATE REQUEST", csr.to_der());
    }

    let mut text = String::new();
    if args.flag("-text") || (!verify && !args.flag("-noout")) {
        let subject = csr
            .subject()
            .unwrap_or_else(|e| die(format!("bad subject: {e}")));
        let sans = csr
            .subject_alt_general_names()
            .unwrap_or_else(|e| die(format!("cannot display requested subjectAltName: {e}")));
        writeln!(text, "Certificate Request:").unwrap();
        writeln!(text, "    Subject: {}", display_dn(&subject)).unwrap();
        writeln!(text, "    Public Key: {}", describe_key(&key)).unwrap();
        if !sans.is_empty() {
            writeln!(
                text,
                "    Subject Alternative Names: {}",
                crate::pki::display_sans(&sans)
            )
            .unwrap();
        }
    }
    if verify {
        text.push_str("certificate request self-signature verify OK\n");
    }
    if !text.is_empty() {
        write_output(args.value("-out"), text.as_bytes());
    }
}

pub(crate) fn run(args: Args) {
    const CREATION: &[&str] = &[
        "-addext",
        "-san",
        "-key",
        "-subj",
        "-template",
        "-template-file",
    ];
    const INSPECTION: &[&str] = &["-verify", "-text", "-noout", "-pubkey"];
    let args = args.declare(
        &[CREATION, &["-in", "-out", "-inform", "-outform"]].concat(),
        INSPECTION,
        USAGE,
    );
    crate::util::reject_extra_positionals(&args.positionals(), 0);
    for flag in ["-in", "-inform", "-outform"] {
        if args.values(flag).len() > 1 {
            die(format!("specify {flag} only once"));
        }
    }
    let in_form = form(&args, "-inform");
    let out_form = form(&args, "-outform");
    if let Some(path) = args.value("-in") {
        if CREATION.iter().any(|f| args.value(f).is_some()) {
            die("inspect a CSR separately from creating one");
        }
        return inspect(&args, &load_csr(path, in_form), out_form);
    }
    if in_form.is_some() || INSPECTION.iter().any(|f| args.flag(f)) {
        die("CSR inspection requires -in FILE");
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
    write_der_or_pem(&args, out_form, "CERTIFICATE REQUEST", csr.to_der());
}
