//! `purecrypto x509` — inspect, self-sign, or CA-sign certificates.

use std::fmt::Write;

use crate::pki::{
    Form, Profile, default_extensions, describe_key, display_dn, display_list_item, form,
    input_form, load_csr, load_key, parse_sans, parse_subject, random_serial, reject_inapplicable,
    require_ca_issuer, require_key_matches_cert, screen_requester_subject, validity_days,
    verify_and_screen_csr, warn_issuer_validity, write_der_or_pem,
};
use crate::util::{Args, die, read_input, terminal_safe, write_output};
use purecrypto::x509::extension::{Extension, GeneralName};
use purecrypto::x509::{Certificate, oid};

fn days(args: &Args) -> u64 {
    args.value("-days")
        .or_else(|| args.value("--days"))
        .map(|d| d.parse().unwrap_or_else(|_| die("invalid -days")))
        .unwrap_or(365)
}

fn serial(args: &Args) -> u64 {
    args.value("-set_serial")
        .map(|s| match s.parse::<u64>() {
            // RFC 5280 §4.1.2.2: the serial MUST be a positive integer
            // (`random_serial` already excludes zero).
            Ok(0) | Err(_) => die("-set_serial must be a positive integer"),
            Ok(n) => n,
        })
        .unwrap_or_else(random_serial)
}

fn sans_from_args(args: &Args) -> Vec<GeneralName> {
    args.value("-addext")
        .or_else(|| args.value("--addext"))
        .or_else(|| args.value("-san"))
        .map(parse_sans)
        .unwrap_or_default()
}

/// Prints a human-readable certificate summary. When `with_ext` is true,
/// every v3 extension is dumped (oid + critical bit + a short decoded
/// summary for the well-known kinds, raw hex for unknown ones).
fn dump(text: &mut String, cert: &Certificate, with_ext: bool) {
    let subject = cert
        .subject()
        .unwrap_or_else(|e| die(format!("bad subject: {e}")));
    let issuer = cert
        .issuer()
        .unwrap_or_else(|e| die(format!("bad issuer: {e}")));
    let validity = cert
        .validity()
        .unwrap_or_else(|e| die(format!("bad validity: {e}")));
    let key = cert
        .subject_public_key()
        .unwrap_or_else(|e| die(format!("bad key: {e}")));
    let sans = cert.subject_alt_general_names().unwrap_or_else(|e| {
        eprintln!("purecrypto: cannot display subjectAltName: {e}");
        Vec::new()
    });
    writeln!(text, "Certificate:").unwrap();
    // Everything below is read out of the certificate: attacker-controlled
    // when the file is someone else's, so it is printed terminal-safe.
    writeln!(text, "    Subject:   {}", display_dn(&subject)).unwrap();
    writeln!(text, "    Issuer:    {}", display_dn(&issuer)).unwrap();
    writeln!(
        text,
        "    Not Before: {}",
        terminal_safe(validity.not_before.as_str())
    )
    .unwrap();
    writeln!(
        text,
        "    Not After:  {}",
        terminal_safe(validity.not_after.as_str())
    )
    .unwrap();
    writeln!(text, "    Public Key: {}", describe_key(&key)).unwrap();
    if !sans.is_empty() {
        writeln!(
            text,
            "    Subject Alternative Names: {}",
            crate::pki::display_sans(&sans)
        )
        .unwrap();
    }
    if with_ext {
        match cert.extensions() {
            Ok(exts) => print_extensions(text, &exts),
            Err(e) => writeln!(text, "    (could not read extensions: {e})").unwrap(),
        }
    }
}

fn print_extensions(text: &mut String, exts: &[Extension]) {
    if exts.is_empty() {
        return;
    }
    writeln!(text, "    X509v3 extensions:").unwrap();
    for e in exts {
        let oid_str = e
            .oid
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(".");
        let label = friendly_oid(&e.oid);
        let crit = if e.critical { ", critical" } else { "" };
        match decode_known_extension(e) {
            Some(body) => {
                writeln!(text, "        {label} ({oid_str}{crit}):").unwrap();
                for line in body.lines() {
                    writeln!(text, "            {line}").unwrap();
                }
            }
            None => {
                writeln!(text, "        {label} ({oid_str}{crit}):").unwrap();
                writeln!(text, "            {}", hex(&e.value)).unwrap();
            }
        }
    }
}

fn friendly_oid(arcs: &[u64]) -> String {
    match arcs {
        a if a == oid::BASIC_CONSTRAINTS => "basicConstraints".into(),
        a if a == oid::KEY_USAGE => "keyUsage".into(),
        a if a == oid::EXT_KEY_USAGE => "extendedKeyUsage".into(),
        a if a == oid::SUBJECT_ALT_NAME => "subjectAltName".into(),
        a if a == oid::SUBJECT_KEY_IDENTIFIER => "subjectKeyIdentifier".into(),
        a if a == oid::AUTHORITY_KEY_IDENTIFIER => "authorityKeyIdentifier".into(),
        a if a == oid::NAME_CONSTRAINTS => "nameConstraints".into(),
        a if a == oid::CERTIFICATE_POLICIES => "certificatePolicies".into(),
        a if a == oid::CRL_DISTRIBUTION_POINTS => "cRLDistributionPoints".into(),
        _ => "extension".into(),
    }
}

fn decode_known_extension(e: &Extension) -> Option<String> {
    use purecrypto::der::{Reader, parse_oid, tag};
    if e.oid == oid::BASIC_CONSTRAINTS {
        let mut r = Reader::new(&e.value);
        let mut seq = r.read_sequence().ok()?;
        let is_ca = if seq.peek_tag() == Some(tag::BOOLEAN) {
            seq.read_boolean().ok()?
        } else {
            false
        };
        let mut s = format!("CA: {is_ca}");
        if !seq.is_empty() {
            let _ = seq.read_unsigned_integer_bytes(); // pathLen — best effort
            s.push_str(" (pathLen present)");
        }
        return Some(s);
    }
    if e.oid == oid::KEY_USAGE {
        let mut r = Reader::new(&e.value);
        let raw = r.read_tlv(tag::BIT_STRING).ok()?;
        if raw.is_empty() {
            return None;
        }
        let bytes = &raw[1..];
        let mut mask: u16 = 0;
        if let Some(b) = bytes.first() {
            mask |= *b as u16;
        }
        if let Some(b) = bytes.get(1) {
            mask |= (*b as u16) << 8;
        }
        let pairs: &[(u16, &str)] = &[
            (0x80, "digitalSignature"),
            (0x40, "nonRepudiation"),
            (0x20, "keyEncipherment"),
            (0x10, "dataEncipherment"),
            (0x08, "keyAgreement"),
            (0x04, "keyCertSign"),
            (0x02, "cRLSign"),
            (0x01, "encipherOnly"),
            (0x80_00, "decipherOnly"),
        ];
        let names: Vec<&str> = pairs
            .iter()
            .filter_map(|(b, n)| if mask & b != 0 { Some(*n) } else { None })
            .collect();
        return Some(names.join(", "));
    }
    if e.oid == oid::EXT_KEY_USAGE {
        let mut r = Reader::new(&e.value);
        let mut seq = r.read_sequence().ok()?;
        let mut names: Vec<String> = Vec::new();
        while !seq.is_empty() {
            let raw = seq.read_oid().ok()?;
            let arcs = parse_oid(raw).ok()?;
            names.push(match arcs.as_slice() {
                a if a == oid::ID_KP_SERVER_AUTH => "serverAuth".into(),
                a if a == oid::ID_KP_CLIENT_AUTH => "clientAuth".into(),
                a if a == oid::ID_KP_CODE_SIGNING => "codeSigning".into(),
                a if a == oid::ID_KP_EMAIL_PROTECTION => "emailProtection".into(),
                a if a == oid::ID_KP_TIME_STAMPING => "timeStamping".into(),
                a if a == oid::ID_KP_OCSP_SIGNING => "ocspSigning".into(),
                _ => arcs
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join("."),
            });
        }
        return Some(names.join(", "));
    }
    if e.oid == oid::SUBJECT_ALT_NAME {
        let mut r = Reader::new(&e.value);
        let mut seq = r.read_sequence().ok()?;
        let mut parts = Vec::new();
        while !seq.is_empty() {
            let (t, v) = seq.read_any().ok()?;
            match t {
                // IA5String bodies straight out of the certificate: never
                // printed raw (an ESC here would drive the terminal).
                0x82 => parts.push(format!("DNS:{}", lossy_list_item(v))),
                0x81 => parts.push(format!("email:{}", lossy_list_item(v))),
                0x86 => parts.push(format!("URI:{}", lossy_list_item(v))),
                0x87 => parts.push(format!("IP:{}", hex(v))),
                _ => parts.push(format!("tag-{t:#x}")),
            }
        }
        return Some(parts.join(", "));
    }
    if e.oid == oid::SUBJECT_KEY_IDENTIFIER {
        let mut r = Reader::new(&e.value);
        let ki = r.read_octet_string().ok()?;
        return Some(hex(ki));
    }
    if e.oid == oid::AUTHORITY_KEY_IDENTIFIER {
        let mut r = Reader::new(&e.value);
        let mut seq = r.read_sequence().ok()?;
        // First entry, if present, is [0] IMPLICIT OCTET STRING.
        if seq.peek_tag() == Some(0x80) {
            let ki = seq.read_tlv(0x80).ok()?;
            return Some(format!("keyid: {}", hex(ki)));
        }
        return Some("(empty)".into());
    }
    None
}

/// Attacker-controlled string bytes, decoded lossily and made safe to print
/// as one entry of a list.
fn lossy_list_item(bytes: &[u8]) -> String {
    display_list_item(&String::from_utf8_lossy(bytes))
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let hi = b >> 4;
        let lo = b & 0xf;
        s.push(hex_digit(hi));
        s.push(hex_digit(lo));
    }
    s
}

fn hex_digit(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + n - 10) as char,
        _ => '?',
    }
}

const USAGE: &str = "\
usage: purecrypto x509 -in FILE [-inform PEM|DER] [-out FILE]
          [-text] [-ext] [-subject] [-issuer] [-serial] [-dates] [-fingerprint]
          [-pin] [-checkend SECONDS] [-checkhost NAME] [-noout]
       purecrypto x509 -in FILE [-inform PEM|DER] [-pubkey] -outform PEM|DER [-out FILE]
       purecrypto x509 -new -key FILE -subj /CN=NAME [-san NAMES] [-outform PEM|DER]
       purecrypto x509 -req -in FILE [-inform PEM|DER] -CA FILE -CAkey FILE [-san NAMES] [-outform PEM|DER]

Inspection defaults to a text summary. -pubkey defaults to PEM.
-checkhost checks a DNS name or IP address only. -checkend checks expiration.
Neither checks the trust chain.";

fn load_certificate(raw: Vec<u8>, form: Option<Form>) -> Certificate {
    let form = input_form(&raw, form);
    let cert = match form {
        Form::Pem => Certificate::from_pem(
            core::str::from_utf8(&raw).unwrap_or_else(|_| die("cert is not PEM")),
        ),
        Form::Der => Certificate::from_der(raw),
    }
    .unwrap_or_else(|e| die(format!("cannot parse certificate: {e}")));
    // from_der initially checks only the outer SEQUENCE. Make sure the
    // certificate fields exist even for a format conversion or fingerprint.
    cert.spki_der()
        .unwrap_or_else(|e| die(format!("bad certificate: {e}")));
    cert
}

fn inspect(args: &Args, cert: &Certificate, out_form: Option<Form>, fields: bool) {
    use purecrypto::hash::{Digest, Sha256};
    if args.flag("-pubkey") || out_form.is_some() {
        if fields || (args.flag("-noout") && !args.flag("-pubkey")) {
            die("certificate or public-key output cannot be combined with text fields or checks");
        }
        if args.flag("-pubkey") {
            let spki = cert
                .spki_der()
                .unwrap_or_else(|e| die(format!("bad public key: {e}")));
            return write_der_or_pem(args, out_form, "PUBLIC KEY", spki);
        }
        return write_der_or_pem(args, out_form, "CERTIFICATE", cert.to_der());
    }

    let mut text = String::new();
    if args.flag("-text") || args.flag("-ext") || (!fields && !args.flag("-noout")) {
        dump(&mut text, cert, args.flag("-ext"));
    }
    if args.flag("-subject") {
        let name = cert
            .subject()
            .unwrap_or_else(|e| die(format!("bad subject: {e}")));
        writeln!(text, "subject={}", display_dn(&name)).unwrap();
    }
    if args.flag("-issuer") {
        let name = cert
            .issuer()
            .unwrap_or_else(|e| die(format!("bad issuer: {e}")));
        writeln!(text, "issuer={}", display_dn(&name)).unwrap();
    }
    if args.flag("-serial") {
        let serial = cert
            .serial_bytes()
            .unwrap_or_else(|e| die(format!("bad serial: {e}")));
        let magnitude = match serial {
            [0, rest @ ..] if !rest.is_empty() => rest,
            _ => serial,
        };
        writeln!(text, "serial={}", purecrypto::hex::encode_upper(magnitude)).unwrap();
    }
    if args.flag("-dates") {
        let validity = cert
            .validity()
            .unwrap_or_else(|e| die(format!("bad validity: {e}")));
        writeln!(
            text,
            "notBefore={}",
            terminal_safe(validity.not_before.as_str())
        )
        .unwrap();
        writeln!(
            text,
            "notAfter={}",
            terminal_safe(validity.not_after.as_str())
        )
        .unwrap();
    }
    if args.flag("-fingerprint") {
        let fingerprint = hex(&Sha256::digest(cert.to_der())).to_ascii_uppercase();
        writeln!(text, "sha256 Fingerprint={fingerprint}").unwrap();
    }
    if args.flag("-pin") {
        let spki = cert
            .spki_der()
            .unwrap_or_else(|e| die(format!("bad public key: {e}")));
        let digest = purecrypto::der::base64_encode(&Sha256::digest(spki));
        writeln!(text, "sha256//{digest}").unwrap();
    }
    let mut passed = true;
    for host in args.values("-checkhost") {
        if host.is_empty() {
            die("-checkhost requires a DNS name or IP address");
        }
        let matches = purecrypto::tls::verify_hostname(cert, host).is_ok();
        passed &= matches;
        let result = if matches { "matches" } else { "does not match" };
        writeln!(text, "{} {result}", terminal_safe(host)).unwrap();
    }
    if let Some(seconds) = args.value("-checkend") {
        let interval: u64 = seconds
            .parse()
            .unwrap_or_else(|_| die("-checkend requires nonnegative seconds"));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|_| die("system clock is before the Unix epoch"))
            .as_secs();
        let end = now
            .checked_add(interval)
            .unwrap_or_else(|| die("-checkend interval is too large"));
        let validity = cert
            .validity()
            .unwrap_or_else(|e| die(format!("bad validity: {e}")));
        let valid = validity
            .not_after
            .to_unix_checked()
            .is_some_and(|t| t > end);
        passed &= valid;
        text.push_str(if valid {
            "Certificate will not expire\n"
        } else {
            "Certificate will expire\n"
        });
    }
    if !text.is_empty() {
        write_output(args.value("-out"), text.as_bytes());
    }
    if !passed {
        std::process::exit(1);
    }
}

pub(crate) fn run(args: Args) {
    const FIELDS: &[&str] = &[
        "-text",
        "-ext",
        "-subject",
        "-issuer",
        "-serial",
        "-dates",
        "-fingerprint",
        "-pin",
    ];
    const VALUE_FLAGS: &[&str] = &[
        "-days",
        "-set_serial",
        "-addext",
        "-san",
        "-in",
        "-CA",
        "-CAkey",
        "-subj",
        "-out",
        "-key",
        "-inform",
        "-outform",
        "-checkend",
        "-checkhost",
    ];
    // What each mode reads. The inspection fields and checks are refused
    // with their own message below when a certificate is being issued.
    const NEW: &[&str] = &[
        "-new",
        "-key",
        "-subj",
        "-addext",
        "-san",
        "-days",
        "-set_serial",
        "-ca",
        "-out",
        "-outform",
    ];
    const REQ: &[&str] = &[
        "-req",
        "-in",
        "-inform",
        "-CA",
        "-CAkey",
        "-force",
        "-subj",
        "-addext",
        "-san",
        "-copy-csr-san",
        "-allow-csr-san",
        "-allow-cn-hostname",
        "-days",
        "-set_serial",
        "-ca",
        "-out",
        "-outform",
    ];
    const INSPECT: &[&str] = &[
        "-in",
        "-inform",
        "-out",
        "-outform",
        "-pubkey",
        "-noout",
        "-checkend",
        "-checkhost",
    ];
    let mut switches = vec![
        "-allow-cn-hostname",
        "-ca",
        "-force",
        "-new",
        "-req",
        "-copy-csr-san",
        "-allow-csr-san",
        "-pubkey",
        "-noout",
    ];
    switches.extend_from_slice(FIELDS);
    let args = args.declare(VALUE_FLAGS, &switches, USAGE);
    crate::util::reject_extra_positionals(&args.positionals(), 0);
    if args.value("-checkend").is_some() || args.value("-checkhost").is_some() {
        crate::util::set_error_exit_status(2);
    }
    for flag in ["-checkend", "-inform", "-outform"] {
        if args.values(flag).len() > 1 {
            die(format!("specify {flag} only once"));
        }
    }
    let in_form = form(&args, "-inform");
    let out_form = form(&args, "-outform");
    let fields = FIELDS.iter().any(|f| args.flag(f))
        || args.value("-checkend").is_some()
        || args.value("-checkhost").is_some();
    if args.flag("-new") && args.flag("-req") {
        die("choose only one of -new and -req");
    }
    if (args.flag("-new") || args.flag("-req"))
        && (fields || args.flag("-pubkey") || args.flag("-noout"))
    {
        die("inspect an existing certificate separately from -new or -req");
    }
    if args.flag("-new") && in_form.is_some() {
        die("-inform requires a certificate or CSR input");
    }
    let (applicable, mode) = if args.flag("-new") {
        (NEW.to_vec(), "`x509 -new`")
    } else if args.flag("-req") {
        (REQ.to_vec(), "`x509 -req`")
    } else {
        let mode = "certificate inspection without `-new` or `-req`";
        ([INSPECT, FIELDS].concat(), mode)
    };
    reject_inapplicable(&args, VALUE_FLAGS, &switches, &applicable, mode);
    let is_ca = args.flag("-ca");

    // CA-sign a CSR: -req -in csr -CA cert -CAkey key.
    if args.flag("-req") {
        let csr_path = args
            .value("-in")
            .unwrap_or_else(|| die("missing -in <csr.pem>"));
        let ca_path = args
            .value("-CA")
            .unwrap_or_else(|| die("missing -CA <ca.pem>"));
        let cakey_path = args
            .value("-CAkey")
            .unwrap_or_else(|| die("missing -CAkey <cakey.pem>"));

        let csr = load_csr(csr_path, in_form);
        let ca = load_certificate(read_input(Some(ca_path)), None);
        // Byte for byte: the certificate must name exactly this CA.
        let issuer = ca
            .subject_der()
            .unwrap_or_else(|e| die(format!("bad CA subject: {e}")));

        // The issuer must actually be a CA (basicConstraints CA:TRUE +
        // keyCertSign) and `-CAkey` must be ITS key; either mistake otherwise
        // produces a certificate that no relying party will accept.
        let force = args.flag("-force") || args.flag("--force");
        require_ca_issuer(&ca, &format!("-CA {ca_path}"), force);
        crate::util::protect_key_file(cakey_path.as_ref(), args.value("-out"));
        let cakey = load_key(cakey_path);
        require_key_matches_cert(
            &ca,
            &cakey.public_key(),
            &format!("-CAkey {cakey_path}"),
            &format!("-CA {ca_path}"),
        );

        // Verify the request's self-signature and screen it against the same
        // policy `ca sign-csr` applies (no SHA-1/MD5 signature, RSA >= 2048).
        verify_and_screen_csr(&csr);
        let csr_subject = csr
            .subject()
            .unwrap_or_else(|e| die(format!("bad CSR subject: {e}")));
        // An operator `-subj /CN=.../O=...` replaces the request's whole
        // subject DN: the names then come from the CA, not the requester.
        let subject_override = args.value("-subj").map(parse_subject);
        let subject_is_operators = subject_override.is_some();
        let mut subject = subject_override.unwrap_or(csr_subject);
        let subject_key = csr
            .public_key()
            .unwrap_or_else(|e| die(format!("bad CSR key: {e}")));

        // `Certificate::issue_from_csr` would certify the request's own
        // subjectAltName list verbatim and, under `-ca`, emit nothing but
        // `basicConstraints{CA:true}` — an unconstrained sub-CA with no
        // pathLen and no keyUsage. Build the extensions here instead:
        //   * SANs come from the operator's `-san`/`-addext`, or from the
        //     request only behind `-copy-csr-san` (with a stderr warning);
        //   * `default_extensions` pins pathLen 0 + keyCertSign/cRLSign for
        //     `-ca`, and keyUsage + EKU for a leaf.
        let sans = crate::pki::resolve_csr_sans(&args, &csr, sans_from_args(&args));
        let profile = if is_ca { Profile::SubCa } else { Profile::Leaf };
        // `sans` is the leaf's whole subjectAltName. Without a DNS name in it
        // hostname verification falls back to the subject commonName (RFC
        // 6125 §6.4.4), and without an e-mail one to the subject's
        // emailAddress: certifying the request's own values there would let
        // the requester pick the name.
        if !is_ca && !subject_is_operators {
            subject = screen_requester_subject(
                subject,
                &sans,
                args.flag("-allow-cn-hostname") || args.flag("--allow-cn-hostname"),
                "x509 -req",
            );
        }
        let exts = default_extensions(profile, &sans);
        let validity = validity_days(days(&args));
        warn_issuer_validity(&ca, &format!("-CA {ca_path}"), Some(&validity));
        let cert = Certificate::issue_with_issuer_der(
            &cakey.signer(),
            issuer,
            &subject,
            &subject_key,
            &validity,
            serial(&args),
            &exts,
        )
        .unwrap_or_else(|e| die(format!("cannot issue certificate: {e}")));
        write_der_or_pem(&args, out_form, "CERTIFICATE", cert.to_der());
        return;
    }

    // Self-sign a new certificate: -new -key key -subj "/CN=...".
    if args.flag("-new") {
        let key_path = args
            .value("-key")
            .unwrap_or_else(|| die("missing -key <key.pem>"));
        let subj = args.value("-subj").unwrap_or_else(|| die("missing -subj"));
        crate::util::protect_key_file(key_path.as_ref(), args.value("-out"));
        let key = load_key(key_path);
        let subject = parse_subject(subj);
        let sans = sans_from_args(&args);
        // Same constrained default profile as the CA paths: an absent
        // keyUsage means "any purpose" under RFC 5280 §4.2.1.3. A self-signed
        // `-ca` is a root, so it keeps keyCertSign/cRLSign but takes no
        // pathLen bound (it must be able to sign intermediates).
        let profile = if is_ca {
            Profile::RootCa
        } else {
            Profile::Leaf
        };
        let exts = default_extensions(profile, &sans);
        let cert = Certificate::self_signed_with_extensions(
            &key.signer(),
            &subject,
            &validity_days(days(&args)),
            serial(&args),
            &exts,
        )
        .unwrap_or_else(|e| die(format!("cannot self-sign: {e}")));
        write_der_or_pem(&args, out_form, "CERTIFICATE", cert.to_der());
        return;
    }

    // Inspect: -in cert.
    let path = args.value("-in").unwrap_or_else(|| {
        die(
            "usage:\n  \
             purecrypto x509 -in <cert.pem> -text [-ext]\n  \
             purecrypto x509 -new -key <key.pem> -subj /CN=... [-san a,b] [-days N] [-ca] [-out f]\n  \
             purecrypto x509 -req -in <csr.pem> -CA <ca.pem> -CAkey <cakey.pem> [-san a,b] \
             [-copy-csr-san] [-subj /CN=...] [-allow-cn-hostname] [-days N] [-ca] [-force] \
             [-out f]\n\n\
             A CSR's requested subjectAltName is NOT certified unless -copy-csr-san is given; \
             name the SANs with -san instead. A leaf with no vetted DNS SAN whose CSR commonName \
             looks like a host name is refused (the CN fallback would certify it): pass -san, \
             -copy-csr-san, -subj to supply your own subject, or -allow-cn-hostname. \
             -ca emits a pathLen:0 sub-CA with \
             keyUsage=keyCertSign,cRLSign. -CA must be a CA certificate (basicConstraints CA:TRUE, \
             keyUsage keyCertSign) and -CAkey must be its key; -force signs under a non-CA anyway.",
        )
    });
    let cert = load_certificate(read_input(Some(path)), in_form);
    inspect(&args, &cert, out_form, fields);
}
