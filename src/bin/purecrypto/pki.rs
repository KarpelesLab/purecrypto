//! Shared X.509 / key helpers for the CLI tools.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::util::{Args, die, read_input, write_output};
use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId, Ed448PrivateKey, Ed25519PrivateKey};
use purecrypto::mldsa::composite::{CompositeAlgorithm, CompositePrivateKey};
use purecrypto::mldsa::{MlDsa44PrivateKey, MlDsa65PrivateKey, MlDsa87PrivateKey};
use purecrypto::rng::{OsRng, RngCore};
use purecrypto::rsa::BoxedRsaPrivateKey;
use purecrypto::x509::extension::{
    Extension, GeneralName, KeyUsageBits, basic_constraints, extended_key_usage, key_usage,
    subject_alt_name,
};
use purecrypto::x509::{
    AnyPublicKey, CertSigner, Certificate, CertificationRequest, DistinguishedName, Time, Validity,
    oid,
};

#[derive(Clone, Copy)]
pub(crate) enum Form {
    Pem,
    Der,
}

pub(crate) fn form(args: &Args, flag: &str) -> Option<Form> {
    args.value(flag)
        .map(|name| match name.to_ascii_uppercase().as_str() {
            "PEM" => Form::Pem,
            "DER" => Form::Der,
            _ => die(format!("{flag} requires PEM or DER")),
        })
}

/// Dies on an option that `command` declares for a sibling mode but does not
/// read itself. Several modes share one [`Args::declare`], so without this
/// `ca sign-csr … -cn alice` would certify the requester's own subject and
/// `x509 -new … -CA ca.crt` would self-sign, both without a word.
pub(crate) fn reject_inapplicable(
    args: &Args,
    value_flags: &[&str],
    switches: &[&str],
    applicable: &[&str],
    command: &str,
) {
    let given = value_flags
        .iter()
        .filter(|f| !args.values(f).is_empty())
        .chain(switches.iter().filter(|f| args.flag(f)))
        .find(|f| !applicable.contains(f));
    if let Some(flag) = given {
        die(format!("{flag} does not apply to {command} (try --help)"));
    }
}

pub(crate) fn write_der_or_pem(args: &Args, form: Option<Form>, label: &str, bytes: &[u8]) {
    let out = args.value("-out");
    match form.unwrap_or(Form::Pem) {
        Form::Der => write_output(out, bytes),
        Form::Pem => write_output(out, purecrypto::der::pem_encode(label, bytes).as_bytes()),
    }
}

pub(crate) fn input_form(raw: &[u8], form: Option<Form>) -> Form {
    form.unwrap_or(if raw.first() == Some(&0x30) {
        Form::Der
    } else {
        Form::Pem
    })
}

pub(crate) fn load_csr(path: &str, form: Option<Form>) -> CertificationRequest {
    let raw = read_input(Some(path));
    match input_form(&raw, form) {
        Form::Pem => CertificationRequest::from_pem(
            core::str::from_utf8(&raw).unwrap_or_else(|_| die("CSR is not PEM")),
        ),
        Form::Der => CertificationRequest::from_der(raw),
    }
    .unwrap_or_else(|e| die(format!("cannot parse CSR: {e}")))
}

/// A loaded private key (the owner; borrow a [`CertSigner`] from it). One
/// instance per CLI invocation, so variant-size disparity is irrelevant.
#[allow(clippy::large_enum_variant)]
pub(crate) enum PrivateKey {
    Rsa(BoxedRsaPrivateKey),
    Ec(BoxedEcdsaPrivateKey),
    Ed25519(Ed25519PrivateKey),
    Ed448(Ed448PrivateKey),
    MlDsa44(MlDsa44PrivateKey),
    MlDsa65(MlDsa65PrivateKey),
    MlDsa87(MlDsa87PrivateKey),
    Composite(CompositePrivateKey),
}

/// Resolves a composite ML-DSA algorithm name as typed on the command line:
/// the RFC 10073 name (`MLDSA65-ECDSA-P384-SHA512`, any case, optional
/// `id-` prefix), or the same name without its pre-hash suffix
/// (`MLDSA65-ECDSA-P384`), which is unambiguous for every supported pair.
pub(crate) fn composite_from_cli_name(name: &str) -> Option<CompositeAlgorithm> {
    if let Some(alg) = CompositeAlgorithm::from_name(name) {
        return Some(alg);
    }
    let bare = name
        .get(..3)
        .filter(|p| p.eq_ignore_ascii_case("id-"))
        .map_or(name, |_| &name[3..]);
    CompositeAlgorithm::ALL.into_iter().find(|a| {
        a.name()
            .rsplit_once('-')
            .is_some_and(|(stem, _)| stem.eq_ignore_ascii_case(bare))
    })
}

/// The `genpkey` / `ca init` spellings of the supported composites, for
/// usage messages.
pub(crate) const COMPOSITE_NAMES: &str = "MLDSA65-ECDSA-P384 | MLDSA87-ECDSA-P384 | \
     MLDSA87-ECDSA-P521 | MLDSA87-Ed448 | MLDSA65-Ed25519 | MLDSA65-ECDSA-P256 | \
     MLDSA65-ECDSA-brainpoolP256r1 | MLDSA87-ECDSA-brainpoolP384r1 | MLDSA44-Ed25519 | \
     MLDSA44-ECDSA-P256";

impl PrivateKey {
    /// Loads an RSA (PKCS#1 or PKCS#8), EC (SEC1 or PKCS#8), Ed25519, Ed448
    /// or ML-DSA (PKCS#8) private-key PEM — every key `genpkey` can produce
    /// that `CertSigner` can sign with.
    pub(crate) fn from_pem(pem: &str) -> Option<Self> {
        if let Ok(k) = CompositePrivateKey::from_pkcs8_pem(pem) {
            return Some(PrivateKey::Composite(k));
        }
        if let Ok(k) = MlDsa44PrivateKey::from_pkcs8_pem(pem) {
            return Some(PrivateKey::MlDsa44(k));
        }
        if let Ok(k) = MlDsa65PrivateKey::from_pkcs8_pem(pem) {
            return Some(PrivateKey::MlDsa65(k));
        }
        if let Ok(k) = MlDsa87PrivateKey::from_pkcs8_pem(pem) {
            return Some(PrivateKey::MlDsa87(k));
        }
        if let Ok(k) = BoxedRsaPrivateKey::from_pkcs1_pem(pem) {
            return Some(PrivateKey::Rsa(k));
        }
        if let Ok(k) = BoxedRsaPrivateKey::from_pkcs8_pem(pem) {
            return Some(PrivateKey::Rsa(k));
        }
        if let Ok(k) = BoxedEcdsaPrivateKey::from_sec1_pem(pem) {
            return Some(PrivateKey::Ec(k));
        }
        if let Ok(k) = BoxedEcdsaPrivateKey::from_pkcs8_pem(pem) {
            return Some(PrivateKey::Ec(k));
        }
        if let Ok(k) = Ed25519PrivateKey::from_pkcs8_pem(pem) {
            return Some(PrivateKey::Ed25519(k));
        }
        Ed448PrivateKey::from_pkcs8_pem(pem)
            .ok()
            .map(PrivateKey::Ed448)
    }

    /// Borrows a certificate/CSR signer.
    pub(crate) fn signer(&self) -> CertSigner<'_> {
        match self {
            PrivateKey::Rsa(k) => CertSigner::Rsa(k),
            PrivateKey::Ec(k) => CertSigner::Ecdsa(k),
            PrivateKey::Ed25519(k) => CertSigner::Ed25519(k),
            PrivateKey::Ed448(k) => CertSigner::Ed448(k),
            PrivateKey::MlDsa44(k) => CertSigner::MlDsa44(k),
            PrivateKey::MlDsa65(k) => CertSigner::MlDsa65(k),
            PrivateKey::MlDsa87(k) => CertSigner::MlDsa87(k),
            PrivateKey::Composite(k) => CertSigner::CompositeMlDsa(k),
        }
    }

    /// The public half, for [`require_key_matches_cert`].
    pub(crate) fn public_key(&self) -> AnyPublicKey {
        match self {
            PrivateKey::Rsa(k) => AnyPublicKey::Rsa(k.public_key()),
            PrivateKey::Ec(k) => AnyPublicKey::Ecdsa(k.public_key()),
            PrivateKey::Ed25519(k) => AnyPublicKey::Ed25519(k.public_key()),
            PrivateKey::Ed448(k) => AnyPublicKey::Ed448(k.public_key()),
            PrivateKey::MlDsa44(k) => AnyPublicKey::MlDsa44(k.public_key()),
            PrivateKey::MlDsa65(k) => AnyPublicKey::MlDsa65(k.public_key()),
            PrivateKey::MlDsa87(k) => AnyPublicKey::MlDsa87(k.public_key()),
            PrivateKey::Composite(k) => AnyPublicKey::CompositeMlDsa(k.public_key()),
        }
    }
}

/// Refuses to issue under `cert` unless it is a CA certificate: RFC 5280
/// §4.2.1.9 requires `basicConstraints{cA:TRUE}` on every certificate that
/// signs other certificates, and §4.2.1.3 requires the `keyCertSign` bit
/// whenever a `keyUsage` extension is present (an absent `keyUsage` places no
/// restriction and is accepted). A certificate that fails either test would
/// sign a chain no RFC 5280 path validator accepts — the failure only shows
/// up later, at the relying party. `force` (the CLI's existing `-force`
/// convention) downgrades the refusal to a stderr warning for deliberate
/// experiments; the key/certificate match is never overridable.
pub(crate) fn require_ca_issuer(cert: &Certificate, label: &str, force: bool) {
    let problem = match cert.basic_constraints() {
        Err(e) => die(format!("{label}: bad basicConstraints: {e}")),
        Ok(Some((true, _))) => match cert.key_usage() {
            Err(e) => die(format!("{label}: bad keyUsage: {e}")),
            Ok(Some(bits)) if bits & KeyUsageBits::KEY_CERT_SIGN.0 == 0 => {
                Some("its keyUsage lacks keyCertSign")
            }
            Ok(_) => None,
        },
        Ok(Some((false, _))) => Some("its basicConstraints say CA:FALSE"),
        Ok(None) => Some("it has no basicConstraints{CA:TRUE} extension"),
    };
    if let Some(why) = problem {
        if force {
            eprintln!(
                "purecrypto: warning: {label} is not a CA certificate ({why}); \
                 signing anyway because -force was given"
            );
        } else {
            die(format!(
                "{label} is not a CA certificate ({why}); certificates it signs will not \
                 validate. Issue from a certificate with basicConstraints CA:TRUE and \
                 keyUsage keyCertSign, or pass -force to sign anyway"
            ));
        }
    }
}

/// Dies unless `key` is the public key `cert` certifies (canonical-SPKI
/// comparison, see [`Certificate::subject_public_key_matches`]). A CA key
/// from a different pair would otherwise produce certificates whose
/// signatures never verify under the CA certificate — silently, until a
/// relying party rejects them.
pub(crate) fn require_key_matches_cert(
    cert: &Certificate,
    key: &AnyPublicKey,
    key_label: &str,
    cert_label: &str,
) {
    match cert.subject_public_key_matches(key) {
        Ok(true) => {}
        Ok(false) => die(format!(
            "{key_label} does not match {cert_label} (its public key differs from the \
             certificate's SubjectPublicKeyInfo)"
        )),
        Err(e) => die(format!("{cert_label}: bad SubjectPublicKeyInfo: {e}")),
    }
}

/// Warns on stderr when `issuer` cannot vouch for what it is about to sign
/// over the whole of `leaf`'s validity: relying parties reject anything
/// signed by a certificate outside its own validity period. Only a warning,
/// because an operator may be renewing that very certificate with the same
/// key. `leaf` is `None` for a CRL.
pub(crate) fn warn_issuer_validity(issuer: &Certificate, label: &str, leaf: Option<&Validity>) {
    let period = issuer
        .validity()
        .unwrap_or_else(|e| die(format!("{label}: bad validity: {e}")));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Some(problem) = issuer_validity_problem(&period, now, leaf) {
        eprintln!("purecrypto: warning: {label} {problem}");
    }
}

fn issuer_validity_problem(issuer: &Validity, now: u64, leaf: Option<&Validity>) -> Option<String> {
    let shown = |t: &Time| crate::util::terminal_safe(t.as_str());
    let (Some(from), Some(until)) = (
        issuer.not_before.to_unix_checked(),
        issuer.not_after.to_unix_checked(),
    ) else {
        return Some("has an unreadable validity period".into());
    };
    if now > until {
        return Some(format!(
            "expired at {}; what it signs now will not validate",
            shown(&issuer.not_after)
        ));
    }
    if now < from {
        return Some(format!(
            "is not valid before {}; what it signs will not validate until then",
            shown(&issuer.not_before)
        ));
    }
    let leaf = &leaf?.not_after;
    (leaf.to_unix_checked()? > until).then(|| {
        format!(
            "expires at {}, before the certificate it is signing ({}), which will stop \
             validating with it",
            shown(&issuer.not_after),
            shown(leaf)
        )
    })
}

/// Loads a private key from `path` (`-` for stdin), dying on any error.
pub(crate) fn load_key(path: &str) -> PrivateKey {
    // Plaintext private key: wiped when it goes out of scope.
    let raw = purecrypto::zeroize::Zeroizing::new(crate::util::read_secret_file(path));
    let pem = core::str::from_utf8(&raw).unwrap_or_else(|_| die(format!("{path} is not PEM")));
    PrivateKey::from_pem(pem).unwrap_or_else(|| die(format!("cannot parse key in {path}")))
}

/// Parses an OpenSSL-style subject string such as `/CN=example.com/O=Acme`.
///
/// Each attribute value is screened for ASCII control characters (`< 0x20`)
/// and rejected if any are present. The CA records issued/revoked rows as
/// one JSON object per line in `issued.jsonl` / `revoked.jsonl`; a stray
/// `\n` in a CN would corrupt subsequent records, and `parse_revoked_rows`
/// can be tricked into reading the wrong field if `\\"` appears unescaped.
pub(crate) fn parse_subject(subj: &str) -> DistinguishedName {
    try_parse_subject(subj).unwrap_or_else(|e| die(e))
}

/// [`parse_subject`] returning the diagnostic instead of exiting, for callers
/// that report it in their own error (the certificate-template loader's
/// `[name_constraints]` `permitted_dn` / `excluded_dn` entries use the same
/// `/CN=.../O=...` syntax). Attributes: `CN`, `O`, `OU`, `C`, and the PKCS#9
/// `emailAddress` (also spelled `E`), case-insensitively.
pub(crate) fn try_parse_subject(subj: &str) -> Result<DistinguishedName, String> {
    let mut dn = DistinguishedName::new();
    for part in subj.split('/').filter(|s| !s.is_empty()) {
        let Some((k, v)) = part.split_once('=') else {
            return Err(format!("malformed subject component: {part}"));
        };
        if v.bytes().any(|b| b < 0x20) {
            return Err(format!(
                "subject attribute {} contains a control character",
                k.trim()
            ));
        }
        match k.trim().to_ascii_uppercase().as_str() {
            "CN" => dn.common_name = Some(v.into()),
            "O" => dn.organization = Some(v.into()),
            "OU" => dn.organizational_unit = Some(v.into()),
            "C" => dn.country = Some(v.into()),
            "EMAILADDRESS" | "E" => dn.email_address = Some(v.into()),
            other => return Err(format!("unsupported subject attribute: {other}")),
        }
    }
    Ok(dn)
}

/// Escapes `s` for safe embedding inside a JSON string literal (used by the
/// `issued.jsonl` / `revoked.jsonl` ledgers). Handles the short escapes called
/// out in RFC 8259 §7, plus the generic `\uXXXX` form for the remaining control
/// characters and for everything else [`terminal_safe`](crate::util::terminal_safe)
/// would not print as it is: a ledger gets read with `cat`, where a
/// bidirectional override out of a CSR would reorder the row. Other text
/// passes through verbatim, and a JSON parser sees the same string either way.
pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if c != '\'' && c.escape_debug().len() > 1 => {
                use core::fmt::Write;
                for unit in c.encode_utf16(&mut [0; 2]) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Renders a distinguished name like `CN=example.com, O=Acme`, with the
/// characters that delimit attributes backslash-escaped inside values (RFC
/// 4514 §2.4). Without that, `CN=a, O=b` may be two attributes or a commonName
/// somebody chose to look like two.
///
/// For the CA ledger, which has its own JSON escaping; see [`display_dn`] for
/// the terminal.
pub(crate) fn format_dn(dn: &DistinguishedName) -> String {
    render_dn(dn, |value| value.replace('\\', "\\\\"))
}

/// [`format_dn`] for the terminal: the name comes out of a certificate, CSR
/// or CRL, so its values go through [`terminal_safe`](crate::util::terminal_safe).
pub(crate) fn display_dn(dn: &DistinguishedName) -> String {
    render_dn(dn, crate::util::terminal_safe)
}

/// The rendering behind [`format_dn`] and [`display_dn`]. `escape` must double
/// the backslashes of a value, so that those added here stand out.
fn render_dn(dn: &DistinguishedName, escape: impl Fn(&str) -> String) -> String {
    let attributes = [
        ("C", &dn.country),
        ("O", &dn.organization),
        ("OU", &dn.organizational_unit),
        ("CN", &dn.common_name),
        ("emailAddress", &dn.email_address),
    ];
    let mut out = String::new();
    for (name, value) in attributes {
        let Some(value) = value else { continue };
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(name);
        out.push('=');
        let value = escape(value);
        for (i, c) in value.char_indices() {
            let edge_space = c == ' ' && (i == 0 || i + 1 == value.len());
            if matches!(c, ',' | '+' | '"' | '<' | '>' | ';' | '=')
                || edge_space
                || (c == '#' && i == 0)
            {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out
}

/// A human label for a public key's algorithm and size/curve.
pub(crate) fn describe_key(key: &AnyPublicKey) -> String {
    match key {
        AnyPublicKey::Rsa(k) => format!("RSA, {} bits", k.modulus().bit_len()),
        AnyPublicKey::RsaPss(k, restriction) => format!(
            "RSA-PSS, {} bits{}",
            k.modulus().bit_len(),
            match restriction.hash() {
                Some(h) => format!(", restricted to {:?}", h),
                None => String::new(),
            }
        ),
        AnyPublicKey::Ecdsa(k) => format!(
            "ECDSA, {}",
            match k.curve() {
                CurveId::P256 => "P-256",
                CurveId::P384 => "P-384",
                CurveId::P521 => "P-521",
                CurveId::Secp256k1 => "secp256k1",
                CurveId::Sm2p256v1 => "sm2p256v1",
                _ => "unknown",
            }
        ),
        AnyPublicKey::Ed25519(_) => "Ed25519".to_string(),
        AnyPublicKey::Ed448(_) => "Ed448".to_string(),
        AnyPublicKey::MlDsa44(_) => "ML-DSA-44".to_string(),
        AnyPublicKey::MlDsa65(_) => "ML-DSA-65".to_string(),
        AnyPublicKey::MlDsa87(_) => "ML-DSA-87".to_string(),
        AnyPublicKey::SlhDsa(k) => format!("SLH-DSA ({:?})", k.parameter_set()),
        AnyPublicKey::CompositeMlDsa(k) => format!("composite {}", k.algorithm()),
        _ => "unknown".to_string(),
    }
}

/// The last instant an X.509 `Time` can represent without wrapping:
/// 9999-12-31T23:59:59Z. `Time::utc` reduces the year modulo 10000, so a
/// notAfter (or a CRL nextUpdate) past this point silently comes back as a
/// *different* — and much earlier — date. We reject instead.
pub(crate) const MAX_X509_UNIX_TIME: u64 = 253_402_300_799;

/// The notAfter timestamp `now + days * 86_400`, or `None` if the
/// user-supplied `-days` value would wrap the u64 (same guard as the
/// `ca crl` next-update arithmetic) or would land past the last year an
/// X.509 time can encode ([`MAX_X509_UNIX_TIME`]).
fn validity_end(now: u64, days: u64) -> Option<u64> {
    let end = days.checked_mul(86_400).and_then(|d| now.checked_add(d))?;
    (end <= MAX_X509_UNIX_TIME).then_some(end)
}

/// A validity window of `days` starting now. `days` is user-supplied
/// (`-days N` on `x509 -new`/`-req` and `ca issue`/`sign-csr`); dies with a
/// clear message instead of silently wrapping on a pathologically large value
/// or emitting a year that has wrapped modulo 10000.
pub(crate) fn validity_days(days: u64) -> Validity {
    if days == 0 {
        die("-days must be at least 1 (notBefore == notAfter is not a usable validity window)");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let end = validity_end(now, days).unwrap_or_else(|| {
        die(format!(
            "-days {days} puts notAfter past the last representable X.509 date \
             (9999-12-31T23:59:59Z); pick a smaller value"
        ))
    });
    Validity::new(Time::from_unix(now), Time::from_unix(end))
}

/// A serial number carrying a full 64 bits of CSPRNG output, as CA/Browser
/// Forum Baseline Requirements §7.1 demands (">= 64 bits of output from a
/// CSPRNG", and greater than zero).
///
/// All 64 bits come from [`OsRng`]; none are masked off. DER positivity is
/// *not* our problem here: `der::encode_integer` prepends the `0x00` sign pad
/// whenever the top bit is set, so a high-bit-set draw encodes as a positive
/// 9-byte INTEGER rather than a negative one. The only value excluded is
/// zero (BR: the serial must be greater than zero), which costs no meaningful
/// entropy at a 2^-64 rejection rate.
pub(crate) fn random_serial() -> u64 {
    loop {
        let mut b = [0u8; 8];
        OsRng.fill_bytes(&mut b);
        let n = u64::from_be_bytes(b);
        if n != 0 {
            return n;
        }
    }
}

/// Minimum RSA modulus size accepted for a subject key. NIST SP 800-57 and
/// the CA/B Forum Baseline Requirements both put 1024-bit RSA below the
/// acceptable floor.
pub(crate) const MIN_RSA_BITS: usize = 2048;

/// Signature algorithms we refuse to certify: every OID whose message digest
/// is SHA-1, MD5, MD4, or MD2. All four are collision-broken, and a CSR is a
/// signed statement we are about to countersign.
const WEAK_CSR_SIGNATURE_ALGS: &[(&[u64], &str)] = &[
    (&[1, 2, 840, 113549, 1, 1, 2], "md2WithRSAEncryption"),
    (&[1, 2, 840, 113549, 1, 1, 3], "md4WithRSAEncryption"),
    (&[1, 2, 840, 113549, 1, 1, 4], "md5WithRSAEncryption"),
    (&[1, 2, 840, 113549, 1, 1, 5], "sha1WithRSAEncryption"),
    (&[1, 2, 840, 10040, 4, 3], "dsa-with-sha1"),
    (&[1, 2, 840, 10045, 4, 1], "ecdsa-with-SHA1"),
    (&[1, 3, 14, 3, 2, 3], "md5WithRSA (OIW)"),
    (&[1, 3, 14, 3, 2, 26], "id-sha1 (OIW)"),
    (&[1, 3, 14, 3, 2, 27], "dsaWithSHA1 (OIW)"),
    (&[1, 3, 14, 3, 2, 29], "sha1WithRSA (OIW)"),
];

/// The arcs of the CSR's `signatureAlgorithm` field, or `None` if the DER
/// cannot be walked (the caller treats that as a policy failure).
fn csr_signature_algorithm(csr: &CertificationRequest) -> Option<Vec<u64>> {
    csr.signature_algorithm_oid().ok()
}

/// Verifies a submitted CSR's self-signature **and** screens it against the
/// issuance policy every CA path shares:
///
///   * the self-signature must verify (nothing else may be trusted first);
///   * the signature algorithm must not use a broken digest (SHA-1 / MD*) —
///     `verify_self_signed` deliberately applies no strength policy of its
///     own, so this is the only place that check happens;
///   * the subject key must pass [`screen_subject_key`].
///
/// Dies with a clear diagnostic on any failure.
pub(crate) fn verify_and_screen_csr(csr: &CertificationRequest) {
    csr.verify_self_signed()
        .unwrap_or_else(|e| die(format!("CSR signature invalid: {e}")));

    match csr_signature_algorithm(csr) {
        None => die("cannot read the CSR's signatureAlgorithm"),
        Some(arcs) => {
            if let Some((_, name)) = WEAK_CSR_SIGNATURE_ALGS
                .iter()
                .find(|(oid, _)| *oid == arcs.as_slice())
            {
                die(format!(
                    "refusing to certify a CSR signed with {name}: SHA-1/MD5-class \
                     digests are collision-broken; re-issue the request with SHA-256 or better"
                ));
            }
        }
    }

    let key = csr
        .public_key()
        .unwrap_or_else(|e| die(format!("bad CSR key: {e}")));
    screen_subject_key(&key);
}

/// Refuses to certify an undersized key, whichever issuance path it came in
/// by: an RSA modulus must have at least [`MIN_RSA_BITS`] bits, under either
/// of its SPKI algorithms (`rsaEncryption` or `id-RSASSA-PSS`).
pub(crate) fn screen_subject_key(key: &AnyPublicKey) {
    if let AnyPublicKey::Rsa(k) | AnyPublicKey::RsaPss(k, _) = key {
        let bits = k.modulus().bit_len();
        if bits < MIN_RSA_BITS {
            die(format!(
                "refusing to certify a {bits}-bit RSA key: the minimum is {MIN_RSA_BITS} bits"
            ));
        }
    }
}

/// Which profile [`default_extensions`] should build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Profile {
    /// An end-entity certificate.
    Leaf,
    /// A CA certificate signed by another CA (`-ca` on `ca issue` /
    /// `ca sign-csr` / `x509 -req`). Bounded to `pathLen:0`.
    SubCa,
    /// A self-signed root (`x509 -new -ca`). No `pathLenConstraint` — a root
    /// is the top of its own hierarchy and may sign intermediates.
    RootCa,
}

/// The v3 extension set for an issuance that names no template.
///
/// RFC 5280 §4.2.1.3: an absent `keyUsage` places **no** restriction on what
/// the key may be used for, so a bare `x509 -req` / `x509 -new` / `ca issue`
/// used to mint certificates good for any purpose, and a `-ca` one used to
/// mint an *unconstrained* CA — `basicConstraints{CA:true}` and nothing else,
/// free to sign further CAs for any name. These defaults pin the common cases:
///
///   * [`Profile::Leaf`]: `basicConstraints{CA:false}` +
///     `keyUsage{digitalSignature, keyEncipherment}` +
///     `extendedKeyUsage{serverAuth, clientAuth}`;
///   * [`Profile::SubCa`]: `basicConstraints{CA:true, pathLen:0}` (may sign
///     leaves, not further CAs) + `keyUsage{keyCertSign, cRLSign}`;
///   * [`Profile::RootCa`]: the same without the `pathLen` bound.
///
/// Operators wanting a different profile use `-template NAME` /
/// `-template-file PATH`.
pub(crate) fn default_extensions(profile: Profile, sans: &[GeneralName]) -> Vec<Extension> {
    let mut out = Vec::new();
    match profile {
        Profile::Leaf => {
            out.push(basic_constraints(false, None));
            out.push(key_usage(
                KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_ENCIPHERMENT,
            ));
            out.push(extended_key_usage(&[
                oid::ID_KP_SERVER_AUTH,
                oid::ID_KP_CLIENT_AUTH,
            ]));
        }
        Profile::SubCa | Profile::RootCa => {
            let path_len = (profile == Profile::SubCa).then_some(0);
            out.push(basic_constraints(true, path_len));
            out.push(key_usage(
                KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN,
            ));
        }
    }
    if !sans.is_empty() {
        out.push(subject_alt_name(sans));
    }
    out
}

/// Display the names in wire order, escaping each for the terminal.
pub(crate) fn display_sans(names: &[GeneralName]) -> String {
    names
        .iter()
        .map(|name| match name {
            GeneralName::Dns(s) => display_list_item(s),
            GeneralName::IpV4(ip) => format!("IP:{}", std::net::Ipv4Addr::from(*ip)),
            GeneralName::IpV6(ip) => format!("IP:{}", std::net::Ipv6Addr::from(*ip)),
            GeneralName::Email(s) => format!("email:{}", display_list_item(s)),
            GeneralName::Uri(s) => format!("URI:{}", display_list_item(s)),
            GeneralName::DirectoryName(dn) => format!("dirName:{}", display_dn(dn)),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// One name of a comma-separated list: [`terminal_safe`](crate::util::terminal_safe)
/// with its own commas escaped, so that it cannot pass for several names.
pub(crate) fn display_list_item(s: &str) -> String {
    crate::util::terminal_safe(s).replace(',', "\\,")
}

/// Operator-provided names always win. The requester cannot authorize
/// their own names, so both issuance commands require an explicit opt-in.
pub(crate) fn resolve_csr_sans(
    args: &crate::util::Args,
    csr: &CertificationRequest,
    explicit: Vec<GeneralName>,
) -> Vec<GeneralName> {
    if !explicit.is_empty() {
        return explicit;
    }
    let copy =
        args.flag("-copy-csr-san") || args.flag("--copy-csr-san") || args.flag("-allow-csr-san");
    let requested = match csr.subject_alt_general_names() {
        Ok(names) if names.is_empty() => return names,
        Ok(names) => names,
        Err(e) if copy => die(format!("cannot copy CSR subjectAltName: {e}")),
        Err(e) => {
            eprintln!("purecrypto: ignoring unreadable subjectAltName in CSR: {e}");
            return Vec::new();
        }
    };
    if copy {
        eprintln!(
            "purecrypto: WARNING: -copy-csr-san given — certifying {} subjectAltName(s) \
             claimed by the request without any verification: {}",
            requested.len(),
            display_sans(&requested)
        );
        return requested;
    }
    eprintln!(
        "purecrypto: note: ignoring {} subjectAltName(s) requested by the CSR ({}); \
         pass -san NAME[,NAME] to certify names you have verified, or -copy-csr-san \
         to take the request's list as-is",
        requested.len(),
        display_sans(&requested)
    );
    Vec::new()
}

/// Extracts the `BIT STRING` *contents* of an `AnyPublicKey`'s SPKI — the
/// raw key-bits payload, without the outer `SubjectPublicKeyInfo` SEQUENCE
/// or the BIT STRING's unused-bits prefix byte. This is the input to method
/// 1 of RFC 5280 §4.2.1.2 for computing a subjectKeyIdentifier.
pub(crate) fn spki_bit_string_contents(key: &AnyPublicKey) -> Vec<u8> {
    let der = key.to_spki_der();
    // SPKI ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }.
    // Walk the outer SEQUENCE → AlgorithmIdentifier → BIT STRING.
    use purecrypto::der::Reader;
    let mut r = Reader::new(&der);
    let mut spki = r.read_sequence().expect("SPKI: outer SEQUENCE");
    spki.read_sequence().expect("SPKI: AlgorithmIdentifier");
    spki.read_bit_string().expect("SPKI: BIT STRING").to_vec()
}

/// Returns the issuer's subjectKeyIdentifier bytes (the keyIdentifier
/// OCTET STRING inside the SKI extension), or an empty vec if the
/// certificate has no SKI extension. Used by templates that emit an
/// authorityKeyIdentifier on the issued leaf.
pub(crate) fn issuer_ski_bytes(cert: &Certificate) -> Vec<u8> {
    let exts = cert.extensions().unwrap_or_default();
    for e in exts {
        if e.oid == oid::SUBJECT_KEY_IDENTIFIER {
            // Value is OCTET STRING { keyIdentifier }.
            use purecrypto::der::Reader;
            let mut r = Reader::new(&e.value);
            if let Ok(ki) = r.read_octet_string() {
                return ki.to_vec();
            }
        }
    }
    Vec::new()
}

/// Parse a comma list of SANs. Bare IP literals use the binary iPAddress
/// form. Preserve the existing shorthand for unprefixed hostnames.
pub(crate) fn parse_sans(spec: &str) -> Vec<GeneralName> {
    let list = spec.strip_prefix("subjectAltName=").unwrap_or(spec);
    list.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|entry| {
            entry
                .parse::<GeneralName>()
                .unwrap_or_else(|e| die(e.to_string()))
        })
        .collect()
}

/// Whether `cn` reads as a *host identifier* — a dNSName, a `*.` wildcard
/// pattern, or an IP literal — rather than a human-facing organizational
/// name ("Acme Inc", "Test CA", "Alice Smith"). Single-label names
/// (`vault`, `intranet`, `R3`) count as host identifiers: the CN fallback
/// matches them like any other host name.
///
/// This is the shape that RFC 6125 §6.4.4's deprecated commonName fallback
/// still matches: a relying party that finds no dNSName in the
/// subjectAltName (this crate's own `tls::pki::verify`: no subjectAltName at
/// all) falls back to the subject CN, so a CN of this shape in such a
/// certificate authenticates that name.
pub(crate) fn cn_is_host_identifier(cn: &str) -> bool {
    let cn = cn.trim();
    if cn.is_empty() {
        return false;
    }
    if cn_ip_literal(cn).is_some() {
        return true;
    }
    // dNSName shape: one or more LDH(+underscore) labels separated by dots,
    // optionally with a wildcard in the leftmost label and an absolute
    // trailing dot. A *single* label counts too: the CN fallback in
    // `tls::pki::verify` (and in other relying parties) matches dotless
    // intranet names such as `vault`, `intranet` or `wpad` exactly like
    // multi-label ones, so `CN=vault` in a SAN-less certificate
    // authenticates `https://vault`. Human-facing names ("Test CA",
    // "Acme Inc.", "Alice Smith") contain a space or other non-LDH
    // character and are therefore not affected.
    let host = cn.strip_suffix('.').unwrap_or(cn);
    host.split('.').enumerate().all(|(i, l)| {
        !l.is_empty()
            && l.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || (i == 0 && b == b'*')
            })
    })
}

/// The address a commonName spells, bare or in the `[::1]` bracketed form.
fn cn_ip_literal(cn: &str) -> Option<core::net::IpAddr> {
    let cn = cn.trim();
    cn.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(cn)
        .parse()
        .ok()
}

/// Screens the subject a CSR supplied before it goes into an end-entity
/// certificate, and returns the subject to certify.
///
/// The request's DN is the requester's claim, and two of its attributes are
/// still read as *identities* by relying parties when the subjectAltName
/// holds no name of the matching type: the commonName as a host name and
/// `emailAddress` as a mailbox. `sans` must therefore be the **final** SAN
/// list of the certificate — operator, copied and template names merged —
/// and it is judged by name type, not by whether it is empty.
///
/// * commonName: see [`guard_requester_chosen_cn`] (dies, unless `allow_cn`).
/// * `emailAddress`: dropped with a note on stderr unless `sans` has an
///   rfc822Name, the way a requested subjectAltName is ignored without an
///   opt-in. OpenSSL's `X509_check_email` matches the DN attribute whenever
///   the SAN has no e-mail entry.
///
/// Not for a subject the operator gave with `-subj`.
pub(crate) fn screen_requester_subject(
    mut subject: DistinguishedName,
    sans: &[GeneralName],
    allow_cn: bool,
    label: &str,
) -> DistinguishedName {
    guard_requester_chosen_cn(&subject, sans, allow_cn, label);
    if sans.iter().any(|n| matches!(n, GeneralName::Email(_))) {
        return subject;
    }
    if let Some(email) = subject.email_address.take() {
        let email = crate::util::terminal_safe(&email);
        if subject == DistinguishedName::new() {
            die(format!(
                "refusing to certify the CSR's own emailAddress `{email}`: it is the whole \
                 subject, and no e-mail subjectAltName vouches for it. Name the mailbox you \
                 verified with `-san email:ADDRESS`, or replace the subject with \
                 `-subj /CN=...` ({label})"
            ));
        }
        eprintln!(
            "purecrypto: note: dropping the emailAddress `{email}` from the CSR's subject; \
             pass -san email:ADDRESS to certify a mailbox you have verified, or -subj to \
             supply the whole subject yourself"
        );
    }
    subject
}

/// Whether `cn` cannot widen what a certificate carrying `sans`
/// authenticates: a dNSName stops the commonName fallback, and a CN that
/// spells one of the certified IP addresses adds no name to it.
fn cn_is_covered(cn: &str, sans: &[GeneralName]) -> bool {
    use core::net::IpAddr;
    let ip = cn_ip_literal(cn);
    sans.iter().any(|name| match name {
        GeneralName::Dns(_) => true,
        GeneralName::IpV4(v4) => ip == Some(IpAddr::from(*v4)),
        GeneralName::IpV6(v6) => ip == Some(IpAddr::from(*v6)),
        _ => false,
    })
}

/// Refuses to certify a **requester-chosen** `commonName` as a hostname.
///
/// A CSR's subject DN is copied into the certificate it is signed into, and
/// hostname verification falls back to the CN (RFC 6125 §6.4.4) when that
/// certificate carries no *dNSName* subjectAltName — not merely when it
/// carries no SAN at all: OpenSSL up to 3.x, among others, still consults the
/// CN of a certificate whose SAN lists only IP addresses, mailboxes or URIs.
/// A request for `CN=*.bank.example` signed with `-san IP:10.0.0.5` would
/// therefore come back as a chain-valid certificate for `*.bank.example` that
/// the operator never vetted.
///
/// `sans` is the final SAN list (see [`screen_requester_subject`]). `allow`
/// is the explicit `-allow-cn-hostname` override. `label` names the flags the
/// caller offers.
fn guard_requester_chosen_cn(
    subject: &DistinguishedName,
    sans: &[GeneralName],
    allow: bool,
    label: &str,
) {
    let Some(cn) = subject.common_name.as_deref() else {
        return;
    };
    if !cn_is_host_identifier(cn) || cn_is_covered(cn, sans) {
        return;
    }
    // From here on the name is only printed, and it is the requester's.
    let cn = &crate::util::terminal_safe(cn);
    if allow {
        eprintln!(
            "purecrypto: WARNING: -allow-cn-hostname given — certifying the request's own \
             commonName `{cn}` in a certificate with no DNS subjectAltName. Relying parties that \
             still honour the RFC 6125 §6.4.4 commonName fallback will accept this \
             certificate for the host `{cn}`."
        );
        return;
    }
    die(format!(
        "refusing to certify the CSR's own commonName `{cn}` as a host name: it looks like a \
         DNS name / IP literal, the certificate would carry no DNS subjectAltName, and hostname \
         verification then falls back to the commonName — so the requester, not you, would \
         have chosen the name this certificate authenticates. Name the DNS SANs you verified \
         with `-san NAME[,NAME]`, take the request's list with `-copy-csr-san`, replace the \
         subject with `-subj /CN=...`, or pass `-allow-cn-hostname` to certify it anyway \
         ({label})"
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_dn_includes_email_address() {
        let dn =
            DistinguishedName::common_name("Alice Smith").with_email_address("alice@example.com");
        assert_eq!(
            format_dn(&dn),
            "CN=Alice Smith, emailAddress=alice@example.com"
        );
    }

    /// A value must not read as several attributes, on the terminal or in
    /// the ledger, whose JSON also escapes what a terminal would act on.
    #[test]
    fn dn_values_cannot_forge_attributes() {
        for (cn, want) in [
            ("build-bot, OU=release", "CN=build-bot\\, OU\\=release"),
            (r"a\, O=b", r"CN=a\\\, O\=b"),
            ("a+b<c>d;e\"f", r#"CN=a\+b\<c\>d\;e\"f"#),
            (" #x ", r"CN=\ #x\ "),
            ("#1 O'Hara", r"CN=\#1 O'Hara"),
            (" ", r"CN=\ "),
            ("Zoë 日本", "CN=Zoë 日本"),
        ] {
            let dn = DistinguishedName::common_name(cn);
            assert_eq!(format_dn(&dn), want);
            assert_eq!(display_dn(&dn), want);
        }
        let split = DistinguishedName::common_name("a").with_organization("b");
        let joined = DistinguishedName::new().with_organization("b, CN=a");
        assert_ne!(format_dn(&split), format_dn(&joined));

        let dn = DistinguishedName::common_name("a\u{202e},\u{e0001}");
        assert_eq!(display_dn(&dn), r"CN=a\u{202e}\,\u{e0001}");
        let json = json_escape(&format_dn(&dn));
        assert_eq!(json, r"CN=a\u202e\\,\udb40\udc01");
        assert_eq!(
            json_escape("\0\u{1b}\u{7f}\n\"'é"),
            r#"\u0000\u001b\u007f\n\"'é"#
        );

        let sans = [GeneralName::Dns("a, IP:192.0.2.1".into())];
        assert_eq!(display_sans(&sans), r"a\, IP:192.0.2.1");
    }

    #[test]
    fn issuer_validity_problems() {
        let period = |from, until| Validity::new(Time::from_unix(from), Time::from_unix(until));
        let ca = period(1_000, 5_000);
        let problem = |now, leaf: Option<&Validity>| issuer_validity_problem(&ca, now, leaf);
        for now in [1_000, 3_000, 5_000] {
            assert_eq!(problem(now, None), None);
            assert_eq!(problem(now, Some(&period(now, 5_000))), None);
            let long = problem(now, Some(&period(now, 5_001))).unwrap();
            assert!(
                long.starts_with("expires at 700101012320Z, before"),
                "{long}"
            );
        }
        for leaf in [None, Some(&period(1, 9_000))] {
            assert!(problem(999, leaf).unwrap().contains("is not valid before"));
            assert!(problem(5_001, leaf).unwrap().starts_with("expired at"));
        }
    }

    /// The `validity_days` notAfter arithmetic (`now + days * 86_400`) must
    /// not silently wrap u64 on a user-controlled `-days` value (reached
    /// from `x509 -new`/`-req` and `ca issue`/`sign-csr`). Mirrors the
    /// `ca crl` next-update regression test.
    #[test]
    fn validity_end_uses_checked_arithmetic() {
        // Normal cases work.
        assert_eq!(validity_end(1_000, 30), Some(1_000 + 30 * 86_400));
        assert_eq!(validity_end(0, 1), Some(86_400));
        assert_eq!(validity_end(0, 365), Some(365 * 86_400));
        // Multiplication overflow: 2^64/86400 ≈ 2.135e14 days. A u64-max
        // days value must NOT silently wrap to a small notAfter timestamp.
        assert_eq!(validity_end(0, u64::MAX), None);
        // Addition overflow on a near-MAX `now`.
        assert_eq!(validity_end(u64::MAX - 1, 1), None);
        // `now = u64::MAX` no longer wraps, but it is far past the last date
        // an X.509 time can encode, so the range check rejects it anyway.
        assert_eq!(validity_end(u64::MAX, 0), None);
        // Boundary just past the safe zone: almost * 86_400 fits, but one
        // more day overflows.
        let almost = u64::MAX / 86_400;
        assert!(validity_end(0, almost).is_none());
        assert_eq!(validity_end(0, almost + 1), None);
    }

    /// C-8.2: a `-days` value that pushes notAfter past year 9999 must be
    /// refused, not silently reduced modulo 10000 by `Time::utc` (which would
    /// hand back a certificate expiring in, say, 2024 while the operator
    /// believes it runs to 12024).
    #[test]
    fn validity_end_rejects_years_past_9999() {
        // The last representable instant is accepted...
        assert_eq!(
            validity_end(MAX_X509_UNIX_TIME - 86_400, 1),
            Some(MAX_X509_UNIX_TIME)
        );
        // ...one second past it (one more day) is not.
        assert_eq!(validity_end(MAX_X509_UNIX_TIME - 86_400 + 1, 1), None);
        // A ~10000-year request from a present-day `now` must be refused...
        let now = 1_750_000_000; // mid-2025
        let days = 3_650_000; // ≈ 9993 years
        assert_eq!(validity_end(now, days), None);
        // ...because `Time::utc` reduces the year modulo 10000: without the
        // guard the notAfter of a certificate valid to year 12018 encodes as
        // 2018 — seven years in the PAST.
        let encoded = Time::from_unix(now + days * 86_400);
        assert_eq!(
            &encoded.as_str()[..4],
            "2018",
            "expected the year-12018 wrap this guard exists to prevent"
        );
    }

    /// C-1: certificate serials must carry a full 64 bits of CSPRNG output
    /// (CA/Browser Forum BR §7.1). The old implementation masked off the top
    /// bit and forced the low bit, leaving 62 usable bits.
    #[test]
    fn random_serial_has_full_64_bits_of_entropy() {
        const DRAWS: usize = 512;
        let mut seen = std::collections::HashSet::new();
        // `or_all` accumulates every bit that was ever 1, `and_all` every bit
        // that was always 1. After 512 independent draws both must show that
        // all 64 bit positions are free-running: any bit forced to 0 leaves a
        // hole in `or_all`, any bit forced to 1 shows up in `and_all`. The
        // odds of a false failure are 64 * 2^-512.
        let mut or_all: u64 = 0;
        let mut and_all: u64 = u64::MAX;
        for _ in 0..DRAWS {
            let s = random_serial();
            assert_ne!(s, 0, "serial must be greater than zero");
            or_all |= s;
            and_all &= s;
            seen.insert(s);
        }
        assert_eq!(or_all, u64::MAX, "some serial bit is always zero");
        assert_eq!(and_all, 0, "some serial bit is always one");
        // Two consecutive issuances must not collide.
        assert_eq!(seen.len(), DRAWS, "duplicate serial in {DRAWS} draws");
        // The DER encoding must be >= 8 significant bytes (>= 64 bits) for the
        // overwhelming majority of draws — only a zero top byte shortens it,
        // at a rate of 1/256.
        let short = seen.iter().filter(|s| **s < 1 << 56).count();
        assert!(
            short < DRAWS / 16,
            "{short}/{DRAWS} serials encode in under 8 bytes — entropy is being masked"
        );
    }

    /// C-8.3: the no-template issuance profile must constrain what the key can
    /// be used for. An absent keyUsage means "any purpose" (RFC 5280 §4.2.1.3).
    #[test]
    fn default_extensions_constrain_key_usage() {
        let leaf = default_extensions(Profile::Leaf, &[]);
        let ku = leaf
            .iter()
            .find(|e| e.oid == oid::KEY_USAGE)
            .expect("leaf keyUsage");
        assert!(ku.critical);
        assert!(leaf.iter().any(|e| e.oid == oid::EXT_KEY_USAGE));
        assert!(leaf.iter().any(|e| e.oid == oid::BASIC_CONSTRAINTS));

        let ca = default_extensions(Profile::SubCa, &[]);
        assert!(ca.iter().any(|e| e.oid == oid::KEY_USAGE));
        // A sub-CA gets no EKU (it is not a leaf) but must be pathLen-bounded.
        assert!(ca.iter().all(|e| e.oid != oid::EXT_KEY_USAGE));
        let bc = ca
            .iter()
            .find(|e| e.oid == oid::BASIC_CONSTRAINTS)
            .expect("CA basicConstraints");
        // SEQUENCE { BOOLEAN TRUE, INTEGER 0 } — the pathLen must be present.
        assert!(
            bc.value.windows(3).any(|w| w == [0x02, 0x01, 0x00]),
            "sub-CA basicConstraints is missing pathLenConstraint: {:02x?}",
            bc.value
        );

        // A self-signed root is the top of its own hierarchy: CA bit and
        // keyUsage, but no pathLen bound.
        let root = default_extensions(Profile::RootCa, &[]);
        let bc = root
            .iter()
            .find(|e| e.oid == oid::BASIC_CONSTRAINTS)
            .expect("root basicConstraints");
        assert!(!bc.value.windows(3).any(|w| w == [0x02, 0x01, 0x00]));
        assert!(root.iter().any(|e| e.oid == oid::KEY_USAGE));
    }

    /// SANs handed to the default profile land in a subjectAltName extension.
    #[test]
    fn default_extensions_carry_sans() {
        let names = parse_sans("a.example,b.example");
        let exts = default_extensions(Profile::Leaf, &names);
        assert!(exts.iter().any(|e| e.oid == oid::SUBJECT_ALT_NAME));
    }

    /// The commonName screen must catch every CN shape the RFC 6125 §6.4.4
    /// fallback would match, and must not fire on an organizational name (a
    /// false positive there would break legitimate client/e-mail issuance).
    #[test]
    fn cn_host_identifier_classification() {
        for host in [
            "bank.example",
            "*.bank.example",
            "www.google.com",
            "attacker.example",
            "LOGIN.Bank.Example",
            "example.com.",
            "under_score.example",
            "localhost",
            "LocalHost",
            "10.0.0.1",
            "::1",
            "[::1]",
            "2001:db8::1",
            // Dotless intranet names: matched by the CN fallback too.
            "intranet",
            "vault",
            "WPAD",
            "vault.",
            "R3",
            "*",
        ] {
            assert!(cn_is_host_identifier(host), "missed host-shaped CN: {host}");
        }
        for name in [
            "",
            "Test CA",
            "Acme Inc.",
            "John Smith",
            "Example Corp Root CA",
            "Alice Smith",
            "purecrypto development root",
            "Acme, Inc. Issuing CA",
            "CN with space.example",
            "alice@example.com",
            ".",
            "a..b",
            "Acme, Inc.",
        ] {
            assert!(
                !cn_is_host_identifier(name),
                "organizational CN misread as a host: {name}"
            );
        }
    }
}
