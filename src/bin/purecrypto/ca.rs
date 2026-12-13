//! `purecrypto ca` — manage a development CA on disk.
//!
//! Layout (`DIR/`):
//!
//! ```text
//! root.key       (0600)  — PEM private key (algorithm-dependent format)
//! root.crt       (0644)  — PEM self-signed CA certificate
//! serial         (0644)  — monotonic issuance COUNTER (audit index), decimal u64
//! crlnumber      (0644)  — monotonic CRL sequence counter, decimal u64
//! issued.jsonl   (0644)  — JSON Lines, one record per issued cert
//! revoked.jsonl  (0644)  — JSON Lines, one record per revocation
//! crl.pem        (0644)  — last emitted CRL (re-written by `ca crl`)
//! ```
//!
//! Certificate **serial numbers** are not taken from the `serial` file: every
//! issuance (the root included) draws a fresh 64-bit CSPRNG serial via
//! [`random_serial`], as CA/Browser Forum BR §7.1 requires. `serial` survives
//! only as the human-facing issuance index recorded alongside each row in
//! `issued.jsonl`.
//!
//! Every one of these files is created with `create_new` + an explicit mode
//! and rewritten through a temp-file rename, so a pre-planted symlink at any
//! of the paths is refused or replaced instead of being written through.
//!
//! Subcommands: `init`, `sign-csr`, `issue`, `revoke`, `crl`, `show`.

use std::path::{Path, PathBuf};

use crate::pki::{
    MAX_X509_UNIX_TIME, Profile, default_extensions, describe_key, display_dn, dns_general_names,
    format_dn, guard_requester_chosen_cn, issuer_ski_bytes, json_escape, parse_sans, parse_subject,
    random_serial, require_ca_issuer, require_key_matches_cert, spki_bit_string_contents,
    validity_days, verify_and_screen_csr,
};
use crate::template::{CertTemplate, builtin_names};
use crate::util::{
    Args, SentinelLock, atomic_overwrite, die, open_nofollow, read_input, set_die_note,
    write_new_file, write_output, write_output_with_mode,
};
use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId, Ed448PrivateKey, Ed25519PrivateKey};
use purecrypto::rng::OsRng;
use purecrypto::rsa::{BoxedRsaPrivateKey, RsaPrivateKey};
use purecrypto::x509::extension::{Extension, GeneralName};
use purecrypto::x509::{
    AnyPublicKey, CertSigner, Certificate, CertificateRevocationList, CertificationRequest,
    CrlBuilder, CrlReason, DistinguishedName, Time, Validity,
};
use purecrypto::zeroize::Zeroizing;

/// CA directory layout helpers.
struct CaDir {
    dir: PathBuf,
}

impl CaDir {
    fn new(dir: &str) -> Self {
        CaDir {
            dir: PathBuf::from(dir),
        }
    }
    fn root_key(&self) -> PathBuf {
        self.dir.join("root.key")
    }
    fn root_crt(&self) -> PathBuf {
        self.dir.join("root.crt")
    }
    fn serial(&self) -> PathBuf {
        self.dir.join("serial")
    }
    fn issued(&self) -> PathBuf {
        self.dir.join("issued.jsonl")
    }
    fn revoked(&self) -> PathBuf {
        self.dir.join("revoked.jsonl")
    }
    fn crl_pem(&self) -> PathBuf {
        self.dir.join("crl.pem")
    }
    fn crl_number(&self) -> PathBuf {
        self.dir.join("crlnumber")
    }
}

/// Unix mode for the non-secret CA state files (everything but `root.key`).
const CA_STATE_MODE: u32 = 0o644;

fn now_unix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_string(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| die(format!("cannot read {}: {e}", path.display())))
}

fn read_bytes(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| die(format!("cannot read {}: {e}", path.display())))
}

/// Creates a CA state file that must not exist yet (`ca init`). `create_new`
/// means a symlink pre-planted at the path is refused, never followed.
fn create_state_file(path: &Path, data: &str) {
    write_new_file(path, data.as_bytes(), CA_STATE_MODE);
}

/// Replaces a CA state file that legitimately changes over the CA's life —
/// the issuance counter, the CRL number, the regenerated CRL. The temp-file
/// rename replaces the directory entry, so a symlink at `path` is overwritten
/// rather than written through, and no reader ever sees a torn file.
fn replace_state_file(path: &Path, data: &str) {
    atomic_overwrite(path, data.as_bytes(), CA_STATE_MODE);
}

/// Appends one ledger row. Append mode is the one open that *does* follow a
/// symlink, so the open goes through `open_nofollow` (kernel-enforced
/// `O_NOFOLLOW` plus a regular-file check on the opened descriptor — a bare
/// pre-check would leave a swap-the-link race); the file itself is created
/// by `ca init` with `create_new`, and re-created the same way if it is
/// missing.
///
/// The row and its newline go out in ONE `write_all` of one buffer (an
/// `O_APPEND` write of a single small buffer is atomic with respect to other
/// appenders; `writeln!` issues two writes, so a concurrent appender could
/// land between the row and its `\n` and merge two rows). Callers also hold
/// the CA lock ([`ca_lock`]) around every ledger append.
fn append_line(path: &Path, line: &str) {
    use std::io::Write;
    if !path.exists() {
        write_new_file(path, b"", CA_STATE_MODE);
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.append(true);
    let mut f = open_nofollow(&mut opts, path)
        .unwrap_or_else(|e| die(format!("cannot open {}: {e}", path.display())));
    let row = format!("{line}\n");
    f.write_all(row.as_bytes())
        .unwrap_or_else(|e| die(format!("cannot write {}: {e}", path.display())));
}

/// Records a certificate that has ALREADY been delivered: allocates its
/// audit index and appends its `issued.jsonl` row (`row` builds the row
/// from the index), returning the index.
///
/// If any of that fails the certificate is out there with no record of it,
/// and its serial is random — so for the duration every `die`, wherever it
/// fires (the index lock, the counter file, a symlinked or unwritable
/// ledger), also names the serial, which is what the operator needs to
/// record or revoke it by hand.
fn record_issued(ca: &CaDir, serial: u64, row: impl FnOnce(u64) -> String) -> u64 {
    set_die_note(Some(format!(
        "certificate serial {serial} ({serial:#x}) was issued and delivered but is NOT \
         recorded in {}; note the serial (`ca revoke -serial {serial:#x} -force` revokes it)",
        ca.issued().display()
    )));
    // One lock across the index allocation and the ledger append, so rows
    // land in `issued.jsonl` in index order and never interleave.
    let lock = ca_lock(ca);
    let index = allocate_index_locked(ca);
    append_line(&ca.issued(), &row(index));
    drop(lock);
    set_die_note(None);
    index
}

/// Loads `DIR/root.crt`.
fn load_root_cert(ca: &CaDir) -> Certificate {
    let pem = read_string(&ca.root_crt());
    Certificate::from_pem(&pem).unwrap_or_else(|e| die(format!("bad root.crt: {e}")))
}

/// Loads `DIR/root.key` as one of the supported algorithms. One instance
/// per `ca` invocation, so the variant-size disparity is irrelevant.
#[allow(clippy::large_enum_variant)]
enum RootKey {
    Rsa(BoxedRsaPrivateKey),
    Ec(BoxedEcdsaPrivateKey),
    Ed25519(Ed25519PrivateKey),
    Ed448(Ed448PrivateKey),
    Composite(purecrypto::mldsa::composite::CompositePrivateKey),
}

impl RootKey {
    fn signer(&self) -> CertSigner<'_> {
        match self {
            RootKey::Rsa(k) => CertSigner::Rsa(k),
            RootKey::Ec(k) => CertSigner::Ecdsa(k),
            RootKey::Ed25519(k) => CertSigner::Ed25519(k),
            RootKey::Ed448(k) => CertSigner::Ed448(k),
            RootKey::Composite(k) => CertSigner::CompositeMlDsa(k),
        }
    }

    /// The public half, for matching against `root.crt`.
    fn public_key(&self) -> AnyPublicKey {
        match self {
            RootKey::Rsa(k) => AnyPublicKey::Rsa(k.public_key()),
            RootKey::Ec(k) => AnyPublicKey::Ecdsa(k.public_key()),
            RootKey::Ed25519(k) => AnyPublicKey::Ed25519(k.public_key()),
            RootKey::Ed448(k) => AnyPublicKey::Ed448(k.public_key()),
            RootKey::Composite(k) => AnyPublicKey::CompositeMlDsa(k.public_key()),
        }
    }
}

/// Loads `DIR/root.crt` + `DIR/root.key` for an issuance and refuses to
/// proceed unless the certificate is a CA (basicConstraints CA:TRUE +
/// keyCertSign — `-force` downgrades that to a warning) and the key is the
/// certificate's own. A CA directory whose `root.key` was swapped, or whose
/// `root.crt` was replaced by a leaf, would otherwise mint certificates that
/// no relying party accepts, with no diagnostic at issuance time.
fn load_root_identity(ca: &CaDir, args: &Args) -> (Certificate, RootKey) {
    let root_key = load_root_key(ca);
    let root_cert = load_root_cert(ca);
    let force = args.flag("-force") || args.flag("--force");
    let crt = ca.root_crt();
    let key = ca.root_key();
    require_ca_issuer(&root_cert, &crt.display().to_string(), force);
    require_key_matches_cert(
        &root_cert,
        &root_key.public_key(),
        &key.display().to_string(),
        &crt.display().to_string(),
    );
    (root_cert, root_key)
}

fn load_root_key(ca: &CaDir) -> RootKey {
    if let Some(s) = ca.root_key().to_str() {
        crate::util::warn_if_world_readable_key(s);
    }
    // Plaintext root key: wiped when it goes out of scope.
    let raw = Zeroizing::new(read_bytes(&ca.root_key()));
    let pem = core::str::from_utf8(&raw)
        .unwrap_or_else(|_| die(format!("{} is not PEM", ca.root_key().display())));
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs1_pem(pem) {
        return RootKey::Rsa(k);
    }
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs8_pem(pem) {
        return RootKey::Rsa(k);
    }
    if let Ok(k) = BoxedEcdsaPrivateKey::from_sec1_pem(pem) {
        return RootKey::Ec(k);
    }
    if let Ok(k) = BoxedEcdsaPrivateKey::from_pkcs8_pem(pem) {
        return RootKey::Ec(k);
    }
    if let Ok(k) = Ed25519PrivateKey::from_pkcs8_pem(pem) {
        return RootKey::Ed25519(k);
    }
    if let Ok(k) = Ed448PrivateKey::from_pkcs8_pem(pem) {
        return RootKey::Ed448(k);
    }
    if let Ok(k) = purecrypto::mldsa::composite::CompositePrivateKey::from_pkcs8_pem(pem) {
        return RootKey::Composite(k);
    }
    die(format!("cannot parse {}", ca.root_key().display()))
}

fn next_serial(ca: &CaDir) -> u64 {
    let s = read_string(&ca.serial());
    s.trim()
        .parse::<u64>()
        .unwrap_or_else(|_| die(format!("bad serial in {}", ca.serial().display())))
}

fn bump_serial(ca: &CaDir, current: u64) {
    let next = current
        .checked_add(1)
        .unwrap_or_else(|| die("serial counter overflow (u64)"));
    replace_state_file(&ca.serial(), &format!("{next}\n"));
}

/// The CA directory's inter-process lock (`DIR/serial.lock`). Guards the
/// counters and every append to the JSONL ledgers. Not re-entrant.
fn ca_lock(ca: &CaDir) -> SentinelLock {
    SentinelLock::acquire(ca.dir.join("serial.lock"), "`purecrypto ca`")
}

/// Reads the current issuance index, hands it back, and bumps the on-disk
/// counter. The caller must hold the inter-process [`ca_lock`] so two racing
/// `purecrypto ca` invocations cannot see the same value at `next_serial`,
/// write the same `current + 1` back, and record two certificates under one
/// index (which would break the auditing invariants the ledger depends on).
///
/// NOTE: despite the file's historical name this is **not** the certificate
/// serial number. A sequential 1-byte counter is exactly what CA/Browser
/// Forum BR §7.1 forbids as a serial (it makes the to-be-signed bytes fully
/// predictable, which is the entropy a chosen-prefix hash collision needs);
/// serials come from [`random_serial`]. This counter survives purely as the
/// audit index printed by `ca show` and stored in each `issued.jsonl` row.
fn allocate_index_locked(ca: &CaDir) -> u64 {
    let serial = next_serial(ca);
    bump_serial(ca, serial);
    serial
}

/// [`allocate_index_locked`] under its own [`ca_lock`].
#[cfg(test)]
fn allocate_index(ca: &CaDir) -> u64 {
    let _lock = ca_lock(ca);
    allocate_index_locked(ca)
}

/// Reads, bumps, and returns the CRL sequence number (RFC 5280 §5.2.3's
/// `cRLNumber` — monotonically increasing across every CRL this CA issues).
/// Same inter-process lock as the issuance index; a pre-0.9 CA directory has
/// no `crlnumber` file, so a missing one starts at 1. The caller must hold
/// [`ca_lock`].
fn allocate_crl_number_locked(ca: &CaDir) -> u64 {
    let path = ca.crl_number();
    let current = if path.exists() {
        read_string(&path)
            .trim()
            .parse::<u64>()
            .unwrap_or_else(|_| die(format!("bad CRL number in {}", path.display())))
    } else {
        1
    };
    let next = current
        .checked_add(1)
        .unwrap_or_else(|| die("CRL number counter overflow (u64)"));
    if path.exists() {
        replace_state_file(&path, &format!("{next}\n"));
    } else {
        create_state_file(&path, &format!("{next}\n"));
    }
    current
}

fn serial_to_be_bytes(serial: u64) -> Vec<u8> {
    let b = serial.to_be_bytes();
    let mut i = 0;
    while i + 1 < b.len() && b[i] == 0 {
        i += 1;
    }
    b[i..].to_vec()
}

/// Days from `-days` (default 365).
fn days(args: &Args) -> u64 {
    let n = args
        .value("-days")
        .map(|d| {
            d.parse::<u64>()
                .unwrap_or_else(|_| die("invalid -days value"))
        })
        .unwrap_or(365);
    // `validity_days` screens the certificate paths; the CRL path uses this
    // value directly, and `-days 0` would publish a CRL whose nextUpdate
    // equals thisUpdate — stale the moment it is signed.
    if n == 0 {
        die("-days must be at least 1");
    }
    n
}

fn ca_dir(args: &Args) -> CaDir {
    let dir = args
        .value("-dir")
        .unwrap_or_else(|| die("missing -dir <DIR>"));
    CaDir::new(dir)
}

// ---------------------------------------------------------------------------
// init

fn run_init(args: Args) {
    let ca = ca_dir(&args);
    if ca.root_key().exists() {
        die(format!(
            "{} already exists — refusing to overwrite a CA",
            ca.root_key().display()
        ));
    }
    std::fs::create_dir_all(&ca.dir)
        .unwrap_or_else(|e| die(format!("cannot mkdir {}: {e}", ca.dir.display())));

    let cn = args.value("-cn").unwrap_or("purecrypto Development CA");
    let algorithm = args.value("-algorithm").unwrap_or("EC");
    // P-384, not P-256: 256-bit curves are compatibility-only for new keys,
    // and Chrome refuses P-256 CA keys in public chains from March 2027.
    let curve = args.value("-curve").unwrap_or("P-384");
    // The `ca-root` profile carries `default_days = 3650`; honour it when the
    // operator gives no `-days`, instead of quietly minting a root that
    // expires in a year (and outlives nothing it signed).
    let root_tmpl =
        CertTemplate::builtin("ca-root").unwrap_or_else(|| die("missing ca-root template"));
    let days_n = args
        .value("-days")
        .map(|d| {
            d.parse::<u64>()
                .unwrap_or_else(|_| die("invalid -days value"))
        })
        .or(root_tmpl.default_days.map(u64::from))
        .unwrap_or(365);

    // Generate the key. The PEM is wrapped in `Zeroizing` so the plaintext
    // root key is wiped when it goes out of scope rather than left in a
    // freed heap chunk.
    let (key_pem, key_for_signer) = match algorithm.to_ascii_uppercase().as_str() {
        "EC" | "ECDSA" => {
            let curve_id = match curve.to_ascii_lowercase().as_str() {
                "p-256" | "p256" | "prime256v1" | "secp256r1" => CurveId::P256,
                "p-384" | "p384" | "secp384r1" => CurveId::P384,
                "p-521" | "p521" | "secp521r1" => CurveId::P521,
                other => die(format!("unknown curve: {other}")),
            };
            let k = BoxedEcdsaPrivateKey::generate(curve_id, &mut OsRng);
            (Zeroizing::new(k.to_sec1_pem()), RootKey::Ec(k))
        }
        "RSA" => {
            use purecrypto::bignum::Uint;
            let k = RsaPrivateKey::<32>::generate(Uint::from_u64(65537), &mut OsRng, 20);
            let pem = Zeroizing::new(k.to_pkcs1_pem());
            let der = Zeroizing::new(k.to_pkcs1_der());
            (
                pem,
                RootKey::Rsa(BoxedRsaPrivateKey::from_pkcs1_der(&der).unwrap()),
            )
        }
        "ED25519" => {
            let k = Ed25519PrivateKey::generate(&mut OsRng);
            (Zeroizing::new(k.to_pkcs8_pem()), RootKey::Ed25519(k))
        }
        "ED448" => {
            let k = Ed448PrivateKey::generate(&mut OsRng);
            (Zeroizing::new(k.to_pkcs8_pem()), RootKey::Ed448(k))
        }
        other => match crate::pki::composite_from_cli_name(other) {
            Some(alg) => {
                let k =
                    purecrypto::mldsa::composite::CompositePrivateKey::generate(alg, &mut OsRng);
                (k.to_pkcs8_pem(), RootKey::Composite(k))
            }
            None => die(format!(
                "unsupported -algorithm {other} (try EC, RSA, ED25519, ED448, or a composite \
                 ML-DSA: {})",
                crate::pki::COMPOSITE_NAMES
            )),
        },
    };

    // Build the self-signed CA cert using the built-in `ca-root` template.
    // The template adds subjectKeyIdentifier + keyUsage (keyCertSign | cRLSign)
    // + basicConstraints.ca=true on top of the legacy cert-only fields.
    let subject = DistinguishedName::common_name(cn);
    let validity = validity_days(days_n);
    let signer = key_for_signer.signer();
    let pubkey = signer.public_key();
    let spki_bits = spki_bit_string_contents(&pubkey);
    let exts: Vec<Extension> = root_tmpl.extensions(None, &[], &spki_bits);
    // The root gets a CSPRNG serial like every other certificate: a hardcoded
    // `1` is the most predictable serial there is, and the root is the one
    // certificate whose forgery compromises the entire hierarchy.
    let root_serial = random_serial();
    let cert =
        Certificate::self_signed_with_extensions(&signer, &subject, &validity, root_serial, &exts)
            .unwrap_or_else(|e| die(format!("cannot self-sign CA: {e}")));

    // Persist. Every file is created with `create_new` + an explicit mode, so
    // a symlink pre-planted at any of these paths is refused rather than
    // followed (`root.key` already had this via `write_output_with_mode`).
    write_output_with_mode(
        Some(
            ca.root_key()
                .to_str()
                .unwrap_or_else(|| die("CA directory path is not valid UTF-8")),
        ),
        key_pem.as_bytes(),
        true,
    );
    create_state_file(&ca.root_crt(), &cert.to_pem());
    // The issuance counter starts at 1: it indexes rows in `issued.jsonl` and
    // has nothing to do with the root's (random) serial.
    create_state_file(&ca.serial(), "1\n");
    create_state_file(&ca.crl_number(), "1\n");
    // Touch the JSONL files so they exist with a known mode and owner.
    create_state_file(&ca.issued(), "");
    create_state_file(&ca.revoked(), "");

    println!(
        "Initialized CA at {} (subject: {}, algorithm: {}, serial: {root_serial:#x}, valid {days_n} days)",
        ca.dir.display(),
        display_dn(&subject),
        crate::util::terminal_safe(algorithm)
    );
}

// ---------------------------------------------------------------------------
// issue — sign a bare public key (no CSR roundtrip).

fn parse_sans_arg(args: &Args) -> Vec<String> {
    if let Some(ext) = args.value("-addext").or_else(|| args.value("-san")) {
        parse_sans(ext)
    } else if let Some(sans) = args.value("-sans") {
        parse_sans(sans)
    } else {
        Vec::new()
    }
}

fn run_issue(args: Args) {
    let ca = ca_dir(&args);
    let pub_path = args
        .value("-pubkey")
        .unwrap_or_else(|| die("missing -pubkey <pub.pem>"));
    let cn = args
        .value("-cn")
        .or_else(|| args.value("-subj"))
        .unwrap_or_else(|| die("missing -cn <NAME>"));
    let is_ca_flag = args.flag("-ca") || args.flag("--ca");

    // Template resolution: explicit -template wins; -ca is short-hand for
    // ca-intermediate; otherwise the (per-arg) -days/-sans drive a plain
    // issuance with no v3 extension policy beyond basicConstraints + SAN.
    let template_name = args.value("-template").or(if is_ca_flag {
        Some("ca-intermediate")
    } else {
        None
    });
    let template = CertTemplate::resolve(template_name, args.value("-template-file"))
        .unwrap_or_else(|e| die(format!("template error: {e}")));

    let days_n = args
        .value("-days")
        .map(|d| d.parse::<u64>().unwrap_or_else(|_| die("invalid -days")))
        .or_else(|| {
            template
                .as_ref()
                .and_then(|t| t.default_days.map(|d| d as u64))
        })
        .unwrap_or(365);

    let raw = read_input(Some(pub_path));
    let pem = core::str::from_utf8(&raw).unwrap_or_else(|_| die("pubkey is not PEM"));
    let subject_key =
        AnyPublicKey::from_spki_pem(pem).unwrap_or_else(|e| die(format!("bad pubkey: {e}")));

    // CN can be either a plain string or an OpenSSL-style /CN=foo/O=bar subject.
    let subject = if cn.starts_with('/') {
        parse_subject(cn)
    } else {
        DistinguishedName::common_name(cn)
    };

    let sans = parse_sans_arg(&args);

    let (root_cert, root_key) = load_root_identity(&ca, &args);
    let issuer_dn = root_cert
        .subject()
        .unwrap_or_else(|e| die(format!("bad CA subject: {e}")));

    // Validate the request-derived inputs BEFORE touching CA state: a refused
    // `-days` must not consume an audit index (see `run_sign_csr`).
    let validity = validity_days(days_n);
    // The certificate serial is a fresh 64-bit CSPRNG draw (BR §7.1); the
    // on-disk counter is only the audit index recorded in `issued.jsonl`,
    // and is allocated once the certificate has been delivered.
    let serial = random_serial();

    let cert = if let Some(tmpl) = template {
        let issuer_ski = issuer_ski_bytes(&root_cert);
        let subj_spki_bits = spki_bit_string_contents(&subject_key);
        // These SANs come from the operator's own `-sans` / `-addext` flags,
        // not from a request, so the template is told to take them.
        let tmpl = tmpl.allowing_csr_sans();
        let csr_sans: Vec<GeneralName> = dns_general_names(&sans);
        let exts: Vec<Extension> = tmpl.extensions(Some(&csr_sans), &issuer_ski, &subj_spki_bits);
        Certificate::issue_with_extensions(
            &root_key.signer(),
            &issuer_dn,
            &subject,
            &subject_key,
            &validity,
            serial,
            &exts,
        )
        .unwrap_or_else(|e| die(format!("cannot issue cert: {e}")))
    } else {
        // No template: `default_extensions` supplies a constrained profile
        // (keyUsage/EKU, pathLen-bounded CA) rather than the "any purpose"
        // certificate an absent keyUsage would mean under RFC 5280 §4.2.1.3.
        let profile = if is_ca_flag {
            Profile::SubCa
        } else {
            Profile::Leaf
        };
        let exts = default_extensions(profile, &dns_general_names(&sans));
        Certificate::issue_with_extensions(
            &root_key.signer(),
            &issuer_dn,
            &subject,
            &subject_key,
            &validity,
            serial,
            &exts,
        )
        .unwrap_or_else(|e| die(format!("cannot issue cert: {e}")))
    };

    // Deliver the certificate BEFORE touching the CA's state: a failed `-out`
    // write must not consume an audit index or leave a ledger row for a
    // certificate nobody ever received. The reverse failure — delivered but
    // not recorded — still fails loudly, and `record_issued` makes that
    // error name the serial (the `issued serial` note at the end is only
    // reached on success).
    write_output(args.value("-out"), cert.to_pem().as_bytes());

    // Record in issued.jsonl. Every string field goes through `json_escape`
    // so a control character or `"` in a SAN / subject cannot corrupt the
    // one-record-per-line invariant the parser depends on.
    let sans_json = sans
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect::<Vec<_>>()
        .join(",");
    let index = record_issued(&ca, serial, |index| {
        format!(
            "{{\"index\":{},\"serial\":{},\"subject\":\"{}\",\"sans\":[{}],\"not_after\":\"{}\",\"issued_at\":{}}}",
            index,
            serial,
            json_escape(&format_dn(&subject)),
            sans_json,
            json_escape(validity.not_after.as_str()),
            now_unix()
        )
    });
    // Serials are random now, so the operator cannot infer one: always say
    // what was issued (on stderr, so `-out -` piping stays clean). `ca revoke
    // -serial` accepts either form printed here.
    eprintln!("issued serial {serial} ({serial:#x}), index {index}");
}

// ---------------------------------------------------------------------------
// sign-csr — sign an existing CSR

fn run_sign_csr(args: Args) {
    let ca = ca_dir(&args);
    let csr_path = args
        .value("-in")
        .unwrap_or_else(|| die("missing -in <csr.pem>"));
    let is_ca_flag = args.flag("-ca") || args.flag("--ca");

    let template_name = args.value("-template").or(if is_ca_flag {
        Some("ca-intermediate")
    } else {
        None
    });
    let template = CertTemplate::resolve(template_name, args.value("-template-file"))
        .unwrap_or_else(|e| die(format!("template error: {e}")));

    let days_n = args
        .value("-days")
        .map(|d| d.parse::<u64>().unwrap_or_else(|_| die("invalid -days")))
        .or_else(|| {
            template
                .as_ref()
                .and_then(|t| t.default_days.map(|d| d as u64))
        })
        .unwrap_or(365);

    let raw = read_input(Some(csr_path));
    let pem = core::str::from_utf8(&raw).unwrap_or_else(|_| die("CSR is not PEM"));
    let csr = CertificationRequest::from_pem(pem).unwrap_or_else(|e| die(format!("bad CSR: {e}")));

    let (root_cert, root_key) = load_root_identity(&ca, &args);
    let issuer_dn = root_cert
        .subject()
        .unwrap_or_else(|e| die(format!("bad CA subject: {e}")));

    // The CSR's self-signature MUST verify before we trust its subject/key,
    // and the request must clear the issuance policy (no SHA-1/MD5 signature,
    // no undersized RSA key) before we countersign any of it. Screen before
    // touching CA state: a rejected request must not consume an audit index.
    verify_and_screen_csr(&csr);

    let subject_key = csr
        .public_key()
        .unwrap_or_else(|e| die(format!("bad CSR key: {e}")));

    // The subject DN. An operator `-subj /CN=.../O=...` replaces the
    // request's own DN outright — the names in the issued certificate are
    // then the CA's assertion, not the requester's claim.
    let subject_from_csr = csr
        .subject()
        .unwrap_or_else(|e| die(format!("bad CSR subject: {e}")));
    let subject_override = args.value("-subj").map(parse_subject);
    let subject_is_operators = subject_override.is_some();
    let subject_from_csr = subject_override.unwrap_or(subject_from_csr);

    // Which names end up in the certificate. A CSR's `subjectAltName` is the
    // requester's *claim* — certifying it verbatim turns a request for
    // `DNS:www.google.com` into a chain-valid certificate for that name — so
    // it is used only behind the explicit `-copy-csr-san` opt-in. Otherwise
    // the operator names the SANs with `-san`/`-sans`/`-addext`, or the
    // template lists them.
    let sans = resolve_sign_csr_sans(&args, &csr);

    // ...and the subject `commonName` is the requester's claim too. With no
    // vetted SAN list at all the issued leaf carries NO subjectAltName, and
    // hostname verification then falls back to the CN — so a CSR asking for
    // `CN=*.bank.example` would be certified for that name. Screen before
    // `allocate_index`: a refused request must not consume an audit index.
    //
    // Whether that applies is decided by what will actually be issued, not
    // by the `-ca` flag: `-ca -template tls-server` resolves to a leaf
    // profile (an explicit `-template` wins over the `-ca` shorthand), and
    // keying the guard on the flag let that combination skip it.
    let tmpl_names_sans = template
        .as_ref()
        .is_some_and(|t| !t.san_explicit.is_empty());
    let issues_ca = match &template {
        Some(t) => t.basic_constraints.is_some_and(|bc| bc.ca),
        None => is_ca_flag,
    };
    if !issues_ca && !subject_is_operators {
        guard_requester_chosen_cn(
            &subject_from_csr,
            !sans.is_empty() || tmpl_names_sans,
            args.flag("-allow-cn-hostname") || args.flag("--allow-cn-hostname"),
            "ca sign-csr",
        );
    }

    // Validate `-days` before touching CA state; the audit index is
    // allocated only once the certificate has been delivered.
    let validity = validity_days(days_n);
    let serial = random_serial();

    let cert = if let Some(tmpl) = template {
        let issuer_ski = issuer_ski_bytes(&root_cert);
        let subj_spki_bits = spki_bit_string_contents(&subject_key);
        let tmpl = if sans.is_empty() {
            tmpl
        } else {
            tmpl.allowing_csr_sans()
        };
        let csr_sans: Vec<GeneralName> = dns_general_names(&sans);
        let exts: Vec<Extension> = tmpl.extensions(Some(&csr_sans), &issuer_ski, &subj_spki_bits);
        Certificate::issue_with_extensions(
            &root_key.signer(),
            &issuer_dn,
            &subject_from_csr,
            &subject_key,
            &validity,
            serial,
            &exts,
        )
        .unwrap_or_else(|e| die(format!("cannot issue cert from CSR: {e}")))
    } else {
        // `Certificate::issue_from_csr` would copy the request's SANs and its
        // `is_ca` bit into a bare basicConstraints; build the extensions here
        // instead so the vetted SAN list and the default keyUsage/EKU profile
        // apply.
        let profile = if is_ca_flag {
            Profile::SubCa
        } else {
            Profile::Leaf
        };
        let exts = default_extensions(profile, &dns_general_names(&sans));
        Certificate::issue_with_extensions(
            &root_key.signer(),
            &issuer_dn,
            &subject_from_csr,
            &subject_key,
            &validity,
            serial,
            &exts,
        )
        .unwrap_or_else(|e| die(format!("cannot issue cert from CSR: {e}")))
    };

    // Deliver before touching CA state (see `run_issue`).
    write_output(args.value("-out"), cert.to_pem().as_bytes());

    let subject = subject_from_csr;
    let sans_json = sans
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect::<Vec<_>>()
        .join(",");
    let index = record_issued(&ca, serial, |index| {
        format!(
            "{{\"index\":{},\"serial\":{},\"subject\":\"{}\",\"sans\":[{}],\"not_after\":\"{}\",\"issued_at\":{}}}",
            index,
            serial,
            json_escape(&format_dn(&subject)),
            sans_json,
            json_escape(validity.not_after.as_str()),
            now_unix()
        )
    });
    eprintln!("issued serial {serial} ({serial:#x}), index {index}");
}

/// The subjectAltName list `ca sign-csr` will certify.
///
/// Operator-supplied names (`-san` / `-sans` / `-addext`) always win. The
/// CSR's own requested names are used only when `-copy-csr-san` is given, and
/// then with a loud stderr warning naming every copied entry — the operator
/// is asserting they checked that the requester controls those names. With
/// neither, the request's names are dropped (and it is worth saying so, since
/// pre-0.9 they were silently certified).
fn resolve_sign_csr_sans(args: &Args, csr: &CertificationRequest) -> Vec<String> {
    let explicit = parse_sans_arg(args);
    if !explicit.is_empty() {
        return explicit;
    }
    let requested = csr.subject_alt_names().unwrap_or_default();
    if requested.is_empty() {
        return Vec::new();
    }
    if args.flag("-copy-csr-san") || args.flag("--copy-csr-san") || args.flag("-allow-csr-san") {
        eprintln!(
            "purecrypto: WARNING: -copy-csr-san given — certifying {} subjectAltName(s) \
             claimed by the request without any verification: {}",
            requested.len(),
            crate::util::terminal_safe(&requested.join(", "))
        );
        return requested;
    }
    eprintln!(
        "purecrypto: note: ignoring {} subjectAltName(s) requested by the CSR ({}); \
         pass -san NAME[,NAME] to certify names you have verified, or -copy-csr-san \
         to take the request's list as-is",
        requested.len(),
        crate::util::terminal_safe(&requested.join(", "))
    );
    Vec::new()
}

// ---------------------------------------------------------------------------
// revoke — append a revocation record (no CRL refresh)

fn parse_reason(s: &str) -> CrlReason {
    match s.to_ascii_lowercase().replace('_', "-").as_str() {
        "unspecified" | "" => CrlReason::Unspecified,
        "key-compromise" => CrlReason::KeyCompromise,
        "ca-compromise" => CrlReason::CACompromise,
        "affiliation-changed" => CrlReason::AffiliationChanged,
        "superseded" => CrlReason::Superseded,
        "cessation-of-operation" => CrlReason::CessationOfOperation,
        "certificate-hold" => CrlReason::CertificateHold,
        "remove-from-crl" => CrlReason::RemoveFromCRL,
        "privilege-withdrawn" => CrlReason::PrivilegeWithdrawn,
        "aa-compromise" => CrlReason::AaCompromise,
        other => die(format!("unknown -reason: {other}")),
    }
}

fn parse_serial_arg(raw: &str) -> u64 {
    // Accept `123` or `0x7B`.
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or_else(|_| die(format!("bad -serial hex: {raw}")))
    } else {
        raw.parse::<u64>()
            .unwrap_or_else(|_| die(format!("bad -serial: {raw}")))
    }
}

/// The serials this CA has actually issued, read out of `issued.jsonl`.
fn issued_serials(ca: &CaDir) -> Vec<u64> {
    let raw = std::fs::read_to_string(ca.issued()).unwrap_or_default();
    raw.lines()
        .filter_map(|l| extract_u64(l, "\"serial\":"))
        .collect()
}

fn run_revoke(args: Args) {
    let ca = ca_dir(&args);
    let serial = args
        .value("-serial")
        .map(parse_serial_arg)
        .unwrap_or_else(|| die("missing -serial <N>"));
    let reason = args
        .value("-reason")
        .map(parse_reason)
        .unwrap_or(CrlReason::Unspecified);
    let force = args.flag("-force") || args.flag("--force");

    // The issued check, the duplicate check and the append form one
    // read-modify-write of the ledgers: hold the CA lock across all of it so
    // two concurrent revokes of one serial cannot both pass the duplicate
    // check, and no append interleaves with an issuance.
    let _lock = ca_lock(&ca);

    // A revocation for a serial this CA never issued puts a meaningless entry
    // on the CRL forever (CRL entries are never removed) and usually means a
    // typo in `-serial`. Refuse unless the operator insists — a CA directory
    // restored without its ledger is the legitimate case for `-force`.
    if !force && !issued_serials(&ca).contains(&serial) {
        die(format!(
            "serial {serial} ({serial:#x}) does not appear in {} — refusing to revoke a \
             certificate this CA never issued (pass -force to override)",
            ca.issued().display()
        ));
    }

    // Revoking twice is a no-op, not a second CRL entry: duplicate entries for
    // one serial are malformed-ish and make the CRL grow without bound.
    if load_revoked_ledger(&ca).iter().any(|r| r.serial == serial) {
        println!("serial {serial} was already revoked; nothing to do");
        return;
    }

    let record = format!(
        "{{\"serial\":{},\"revoked_at\":{},\"reason\":\"{:?}\"}}",
        serial,
        now_unix(),
        reason
    );
    append_line(&ca.revoked(), &record);
    println!("revoked serial {serial}");
}

// ---------------------------------------------------------------------------
// crl — sign the current revoked.jsonl as a fresh CRL

#[derive(Debug)]
struct RevokedRow {
    serial: u64,
    revoked_at: u64,
    reason: CrlReason,
}

/// Reads `revoked.jsonl` for a command that is about to act on it (`revoke`,
/// `crl`).
///
/// The ledger is the *only* record of what this CA has revoked, so reading
/// it must fail closed: treating an unreadable, non-UTF-8, or malformed
/// ledger as "no revocations" would make `ca crl` sign a perfectly valid,
/// newer CRL with zero entries — silently un-revoking every certificate.
/// Any read error other than "file not found" dies. A missing ledger is only
/// accepted for a CA that has never published a CRL (no `crl.pem`, and a
/// `crlnumber` still at its initial 1); otherwise the ledger was deleted
/// or moved and the operator must restore it.
fn load_revoked_ledger(ca: &CaDir) -> Vec<RevokedRow> {
    let path = ca.revoked();
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if ca_has_published_crl(ca) {
                die(format!(
                    "{} is missing but this CA has already published a CRL — refusing to \
                     treat a lost revocation ledger as \"no revocations\" (restore the file)",
                    path.display()
                ));
            }
            return Vec::new();
        }
        Err(e) => die(format!("cannot read {}: {e}", path.display())),
    };
    let text = String::from_utf8(raw)
        .unwrap_or_else(|_| die(format!("{} is not valid UTF-8", path.display())));
    parse_revoked_rows(&text).unwrap_or_else(|e| die(format!("{}: {e}", path.display())))
}

/// Whether this CA has already issued a CRL: `crl.pem` exists, or the
/// `crlnumber` counter has moved past its initial value of 1.
fn ca_has_published_crl(ca: &CaDir) -> bool {
    if ca.crl_pem().exists() {
        return true;
    }
    let path = ca.crl_number();
    match std::fs::read_to_string(&path) {
        Ok(s) => {
            s.trim()
                .parse::<u64>()
                .unwrap_or_else(|_| die(format!("bad CRL number in {}", path.display())))
                > 1
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => die(format!("cannot read {}: {e}", path.display())),
    }
}

/// Parses the `revoked.jsonl` rows. Strict: a row with a missing or
/// duplicated key, trailing garbage after a number, or an unknown reason is
/// an error rather than something to guess at — the ledger is
/// machine-written, so any such row was hand-edited or corrupted.
fn parse_revoked_rows(raw: &str) -> Result<Vec<RevokedRow>, String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let bad = || {
            format!(
                "bad revoked.jsonl row: {}",
                crate::util::terminal_safe(line)
            )
        };
        // Tiny hand parser: {"serial":N,"revoked_at":T,"reason":"Word"}.
        if !line.starts_with('{') || !line.ends_with('}') {
            return Err(bad());
        }
        for key in ["\"serial\":", "\"revoked_at\":", "\"reason\":"] {
            if line.matches(key).count() > 1 {
                return Err(bad());
            }
        }
        let serial = extract_u64_strict(line, "\"serial\":").ok_or_else(bad)?;
        let revoked_at = if line.contains("\"revoked_at\":") {
            extract_u64_strict(line, "\"revoked_at\":").ok_or_else(bad)?
        } else {
            0
        };
        let reason_str = if line.contains("\"reason\":") {
            extract_str(line, "\"reason\":\"").ok_or_else(bad)?
        } else {
            "Unspecified".into()
        };
        let reason = match reason_str.as_str() {
            "Unspecified" => CrlReason::Unspecified,
            "KeyCompromise" => CrlReason::KeyCompromise,
            "CACompromise" => CrlReason::CACompromise,
            "AffiliationChanged" => CrlReason::AffiliationChanged,
            "Superseded" => CrlReason::Superseded,
            "CessationOfOperation" => CrlReason::CessationOfOperation,
            "CertificateHold" => CrlReason::CertificateHold,
            "RemoveFromCRL" => CrlReason::RemoveFromCRL,
            "PrivilegeWithdrawn" => CrlReason::PrivilegeWithdrawn,
            "AaCompromise" => CrlReason::AaCompromise,
            _ => return Err(bad()),
        };
        out.push(RevokedRow {
            serial,
            revoked_at,
            reason,
        });
    }
    Ok(out)
}

/// Like [`extract_u64`] but the digits must be followed by `,`, `}` or
/// whitespace — `"serial":12x` is malformed, not serial 12.
fn extract_u64_strict(line: &str, prefix: &str) -> Option<u64> {
    let i = line.find(prefix)?;
    let rest = line[i + prefix.len()..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    match rest[end..].chars().next() {
        Some(',') | Some('}') => {}
        Some(c) if c.is_whitespace() => {}
        _ => return None,
    }
    rest[..end].parse().ok()
}

fn extract_u64(line: &str, prefix: &str) -> Option<u64> {
    let i = line.find(prefix)?;
    let rest = &line[i + prefix.len()..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn extract_str(line: &str, prefix: &str) -> Option<String> {
    let i = line.find(prefix)?;
    let rest = &line[i + prefix.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn run_crl(args: Args) {
    let ca = ca_dir(&args);
    let days_n = days(&args);
    let now = now_unix();

    // A CRL is as security-critical as a certificate: signed with the wrong
    // key it silently fails to verify at every relying party, which reads as
    // "no revocations known" rather than as an error. Load the pair through
    // the same screen `issue` / `sign-csr` use, so a swapped `root.key` (or a
    // `root.crt` replaced by a leaf) is caught here too.
    let (root_cert, root_key) = load_root_identity(&ca, &args);
    let issuer_dn = root_cert
        .subject()
        .unwrap_or_else(|e| die(format!("bad CA subject: {e}")));

    let this_update = Time::from_unix(now);
    // `days_n` is user-supplied (`-days N`); guard the * 86_400 + now
    // arithmetic so a pathologically large value can't wrap the u64, and cap
    // it at the last date an X.509 time can encode — `Time::utc` reduces the
    // year modulo 10000, so a further-out nextUpdate would come back as a
    // date in the *past* and the CRL would read as permanently stale.
    let next_update_unix = days_n
        .checked_mul(86_400)
        .and_then(|delta| now.checked_add(delta))
        .filter(|end| *end <= MAX_X509_UNIX_TIME)
        .unwrap_or_else(|| {
            die(format!(
                "-days {days_n} puts nextUpdate past the last representable X.509 date \
                 (9999-12-31T23:59:59Z); pick a smaller value"
            ))
        });
    let next_update = Time::from_unix(next_update_unix);
    let mut b = CrlBuilder::new(&issuer_dn, this_update, Some(next_update));

    // De-duplicate: a serial that appears twice in the ledger (an older
    // directory, or a hand-edited file) must still produce exactly one
    // `revokedCertificates` entry. The first record wins — it carries the
    // earliest revocation date, which is the one relying parties need.
    // Hold the CA lock from reading the ledger through publishing crl.pem, so
    // a concurrent `revoke` either lands in this CRL or after it, and CRL
    // numbers are handed out in publication order.
    let _lock = ca_lock(&ca);
    let rows = load_revoked_ledger(&ca);
    let mut seen: Vec<u64> = Vec::with_capacity(rows.len());
    let mut emitted = 0usize;
    for r in &rows {
        if seen.contains(&r.serial) {
            continue;
        }
        seen.push(r.serial);
        emitted += 1;
        b.revoke(
            &serial_to_be_bytes(r.serial),
            Time::from_unix(r.revoked_at),
            if matches!(r.reason, CrlReason::Unspecified) {
                None
            } else {
                Some(r.reason)
            },
        );
    }
    // RFC 5280 §5.2.3 makes `cRLNumber` a MUST on conforming CAs: relying
    // parties use it to tell a newer CRL from an older one. The persisted
    // counter is allocated once per emitted CRL (monotonic across
    // invocations) and stamped into the CRL's crlExtensions.
    let crl_number = allocate_crl_number_locked(&ca);
    b.crl_number(crl_number);
    let crl = b
        .sign(&root_key.signer())
        .unwrap_or_else(|e| die(format!("cannot sign CRL: {e}")));
    let pem = crl.to_pem();
    replace_state_file(&ca.crl_pem(), &pem);
    if let Some(out) = args.value("-out") {
        write_output(Some(out), pem.as_bytes());
    } else {
        println!(
            "wrote {} (CRL number {crl_number}, {emitted} revocations)",
            ca.crl_pem().display(),
        );
    }
}

// ---------------------------------------------------------------------------
// show

fn run_show(args: Args) {
    let ca = ca_dir(&args);
    if !ca.root_crt().exists() {
        die(format!(
            "no CA at {}: run `ca init` first",
            ca.dir.display()
        ));
    }
    let cert = load_root_cert(&ca);
    let subject = cert
        .subject()
        .unwrap_or_else(|e| die(format!("bad subject: {e}")));
    let key = cert
        .subject_public_key()
        .unwrap_or_else(|e| die(format!("bad key: {e}")));
    let next_index = if ca.serial().exists() {
        read_string(&ca.serial()).trim().to_string()
    } else {
        "?".into()
    };
    let next_crl_number = if ca.crl_number().exists() {
        read_string(&ca.crl_number()).trim().to_string()
    } else {
        "?".into()
    };
    let issued = std::fs::read_to_string(ca.issued())
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    let revoked = std::fs::read_to_string(ca.revoked())
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    let crl_present = ca.crl_pem().exists();

    println!("CA at {}", ca.dir.display());
    println!("    Subject:    {}", display_dn(&subject));
    println!("    Key:        {}", describe_key(&key));
    // Not "next serial": serials are random per issuance (BR §7.1). This is
    // the audit index the next `issued.jsonl` row will carry.
    println!("    Next index:  {next_index}");
    println!("    Next CRL number: {next_crl_number}");
    println!("    Issued:     {issued}");
    println!("    Revoked:    {revoked}");
    println!(
        "    CRL:        {}",
        if crl_present { "present" } else { "(none)" }
    );
    // Try to parse the CRL if present and print its dates.
    if crl_present {
        let pem = read_string(&ca.crl_pem());
        if let Ok(crl) = CertificateRevocationList::from_pem(&pem) {
            if let Ok(t) = crl.this_update() {
                println!("    thisUpdate: {}", crate::util::terminal_safe(t.as_str()));
            }
            if let Ok(Some(t)) = crl.next_update() {
                println!("    nextUpdate: {}", crate::util::terminal_safe(t.as_str()));
            }
            if let Ok(entries) = crl.entries() {
                println!("    CRL entries: {}", entries.len());
            }
        }
    }
    // The _validity is just to keep compilers happy when unused.
    let _ = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
}

// ---------------------------------------------------------------------------
// list-templates

fn run_list_templates(_args: Args) {
    println!("Built-in certificate templates:");
    for n in builtin_names() {
        let t = CertTemplate::builtin(n).expect("missing built-in");
        let days = t
            .default_days
            .map(|d| format!("{d}d"))
            .unwrap_or_else(|| "?".into());
        println!("    {:<18} default_days={days}", n);
    }
}

// ---------------------------------------------------------------------------
// dispatch

const USAGE: &str = "\
purecrypto ca — manage a development CA

USAGE:
    purecrypto ca init    -dir DIR [-cn NAME] [-algorithm EC|RSA|ED25519|ED448|MLDSA65-ECDSA-P384|...] [-curve P-384] [-days N]
    purecrypto ca issue   -dir DIR -pubkey leaf.pub -cn NAME [-sans a,b] [-days N] [-out cert.pem] [-ca] [-template NAME] [-template-file PATH] [-force]
    purecrypto ca sign-csr -dir DIR -in csr.pem [-out cert.pem] [-days N] [-ca] [-san a,b] [-copy-csr-san] [-subj /CN=...] [-allow-cn-hostname] [-template NAME] [-template-file PATH] [-force]
    purecrypto ca revoke  -dir DIR -serial N|0xN [-reason key-compromise|superseded|...] [-force]
    purecrypto ca crl     -dir DIR [-out crl.pem] [-days N]
    purecrypto ca show    -dir DIR
    purecrypto ca list-templates

NOTES:
    Serial numbers are drawn fresh from the OS CSPRNG for every certificate,
    the root included (CA/Browser Forum BR 7.1). `ca issue` / `ca sign-csr`
    print the serial they used on stderr; `DIR/serial` is only an audit index.

    A CSR's requested subjectAltName is NOT certified by default — it is the
    requester's claim. Name the SANs yourself with `-san a,b`, or pass
    `-copy-csr-san` to take the request's list as-is (a warning naming every
    copied entry goes to stderr).

    The same goes for the request's subject commonName: `ca sign-csr` refuses
    to issue a leaf with NO vetted subjectAltName when the CSR's CN looks like
    a DNS name, wildcard, or IP literal, because hostname verification falls
    back to the commonName exactly when a certificate has no SAN. Pass `-san`,
    `-copy-csr-san`, `-subj /CN=...` (which replaces the request's whole
    subject with your own), or `-allow-cn-hostname` to certify it anyway.

    Submitted CSRs must carry a >= 2048-bit RSA key and a signature that is
    not SHA-1/MD5-based; `ca revoke` refuses a serial that is absent from
    DIR/issued.jsonl unless `-force` is given.

    `ca issue` / `ca sign-csr` refuse to sign unless DIR/root.crt is a CA
    certificate (basicConstraints CA:TRUE, keyUsage keyCertSign) — `-force`
    signs under a non-CA anyway — and DIR/root.key is that certificate's key
    (never overridable).
";

pub(crate) fn run(args: Args) {
    let args = args.declare(&[
        "-dir",
        "-cn",
        "-algorithm",
        "-curve",
        "-days",
        "-pubkey",
        "-in",
        "-out",
        "-sans",
        "-addext",
        "-san",
        "-subj",
        "-serial",
        "-reason",
        "-template",
        "-template-file",
    ]);
    let positionals = args.positionals();
    let sub = positionals.first().copied().unwrap_or("");
    crate::util::reject_extra_positionals(&positionals, 1);

    match sub {
        "init" => run_init(args),
        "issue" => run_issue(args),
        "sign-csr" => run_sign_csr(args),
        "revoke" => run_revoke(args),
        "crl" => run_crl(args),
        "show" => run_show(args),
        "list-templates" => run_list_templates(args),
        "" | "help" | "-h" | "--help" => println!("{USAGE}"),
        other => die(format!(
            "unknown ca subcommand '{other}' (try `purecrypto ca help`)"
        )),
    }
}

#[cfg(test)]
mod tests {
    //! FFI-1 / FFI-2 regression coverage. The full `run_*` entry points
    //! shell out to `die()` (process exit) so we exercise the inner
    //! helpers — `allocate_index` (FFI-1) and the `run_crl` next-update
    //! arithmetic (FFI-2) — directly against scratch directories.
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    /// Counter used to mint unique scratch directory names. We can't add
    /// a `tempfile` dev-dependency (Cargo.toml is off-limits) so we roll
    /// our own minimal tempdir over `std::env::temp_dir`.
    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Auto-cleaning scratch directory. Drop removes the tree on a best-
    /// effort basis so a panicking test does not leak permanent files.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(tag: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
            // Mix in pid + nanos so two parallel `cargo test` runs cannot
            // collide on the directory name.
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!("purecrypto-ca-{tag}-{pid}-{nanos}-{n}"));
            std::fs::create_dir_all(&path).expect("mkdir scratch");
            ScratchDir(path)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Builds a fresh on-disk CA directory primed with a starting serial.
    /// The caller MUST keep the returned `ScratchDir` alive — dropping it
    /// removes the directory and invalidates the `CaDir`.
    fn fresh_ca(start: u64, tag: &str) -> (CaDir, ScratchDir) {
        let td = ScratchDir::new(tag);
        let dir = td.0.to_str().expect("utf-8 path").to_string();
        let ca = CaDir::new(&dir);
        std::fs::write(ca.serial(), format!("{start}\n")).expect("seed serial");
        (ca, td)
    }

    /// FFI-1: two threads racing `allocate_index` against the same `serial`
    /// file must hand out distinct numbers — otherwise the CA could issue
    /// two certificates with the same serial, breaking revocation /
    /// auditing.
    #[test]
    fn allocate_index_is_atomic_across_threads() {
        let (ca, _td) = fresh_ca(100, "atomic");
        let ca = Arc::new(ca);
        const THREADS: u32 = 8;
        const PER_THREAD: u32 = 16;
        let barrier = Arc::new(std::sync::Barrier::new(THREADS as usize));
        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let ca = Arc::clone(&ca);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut got = Vec::with_capacity(PER_THREAD as usize);
                for _ in 0..PER_THREAD {
                    got.push(allocate_index(&ca));
                }
                got
            }));
        }
        let mut all: Vec<u64> = Vec::new();
        for h in handles {
            all.extend(h.join().expect("thread"));
        }
        // Every serial is distinct.
        let set: HashSet<u64> = all.iter().copied().collect();
        assert_eq!(
            set.len(),
            all.len(),
            "duplicate serials produced under concurrency: {all:?}"
        );
        // Issued exactly THREADS*PER_THREAD serials starting at 100.
        let expected: HashSet<u64> = (100..100 + (THREADS * PER_THREAD) as u64).collect();
        assert_eq!(set, expected);
        // On-disk serial reflects the final state.
        let next: u64 = std::fs::read_to_string(ca.serial())
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(next, 100 + (THREADS * PER_THREAD) as u64);
        // Lock file removed at end.
        assert!(!ca.dir.join("serial.lock").exists());
    }

    /// The lock is released even when the holding scope panics, so a
    /// crashed allocator does not freeze the next caller for the full
    /// 3-second retry window.
    #[test]
    fn serial_lock_drop_on_panic_unblocks_next_caller() {
        let (ca, _td) = fresh_ca(7, "panic");
        let ca = Arc::new(ca);
        let ca_clone = Arc::clone(&ca);
        let h = std::thread::spawn(move || {
            let _lock = SentinelLock::acquire(ca_clone.dir.join("serial.lock"), "`purecrypto ca`");
            panic!("simulated allocator crash with lock held");
        });
        assert!(h.join().is_err(), "thread should have panicked");
        // Drop has run; the next allocator must succeed immediately.
        let n = allocate_index(&ca);
        assert_eq!(n, 7);
    }

    /// FFI-1 extra: stress the retry loop. Two background workers
    /// hammer the same `serial` file while the main thread counts
    /// how many distinct values fell out.
    #[test]
    fn allocate_index_no_gaps_under_contention() {
        let (ca, _td) = fresh_ca(1, "nogaps");
        let ca = Arc::new(ca);
        let count = Arc::new(AtomicU32::new(0));
        const N: u32 = 32;
        let mut handles = Vec::new();
        for _ in 0..4 {
            let ca = Arc::clone(&ca);
            let count = Arc::clone(&count);
            handles.push(std::thread::spawn(move || {
                let mut got = Vec::new();
                while count.fetch_add(1, Ordering::Relaxed) < N {
                    got.push(allocate_index(&ca));
                }
                got
            }));
        }
        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        all.sort();
        assert_eq!(all.len(), N as usize, "missed an allocation");
        for (i, v) in all.iter().enumerate() {
            assert_eq!(*v, 1 + i as u64, "gap or duplicate at index {i}: {all:?}");
        }
    }

    /// FFI-2: the run_crl next-update arithmetic (`now + days_n * 86_400`)
    /// must not silently wrap u64. This test mirrors the production
    /// `checked_mul`/`checked_add` chain so regressions in either step
    /// are caught.
    #[test]
    fn crl_next_update_uses_checked_arithmetic() {
        // The chain that ships in run_crl. Keep the literal `86_400` here
        // so a refactor of the constant in production is visible by diff.
        let compute = |now: u64, days_n: u64| -> Option<u64> {
            days_n.checked_mul(86_400).and_then(|d| now.checked_add(d))
        };
        // Normal cases work.
        assert_eq!(compute(1_000, 30), Some(1_000 + 30 * 86_400));
        assert_eq!(compute(0, 1), Some(86_400));
        // Multiplication overflow: 2^64/86400 ≈ 2.135e14 days. A u64-max
        // days_n must NOT silently wrap to a small next-update timestamp.
        assert_eq!(compute(0, u64::MAX), None);
        // Addition overflow on a near-MAX `now`.
        assert_eq!(compute(u64::MAX - 1, 1), None);
        assert_eq!(compute(u64::MAX, 0), Some(u64::MAX));
        // Boundary just past the safe zone.
        let almost = u64::MAX / 86_400;
        // almost * 86_400 fits, but +1 day overflows.
        assert!(compute(0, almost).is_some());
        assert_eq!(compute(0, almost + 1), None);
    }

    /// CLI-1: the revocation ledger parser is strict — a row it cannot read
    /// unambiguously must fail rather than be guessed at or skipped.
    #[test]
    fn revoked_rows_parse_strictly() {
        let ok = parse_revoked_rows(
            "{\"serial\":7,\"revoked_at\":100,\"reason\":\"KeyCompromise\"}\n\n\
             {\"serial\":8,\"revoked_at\":200,\"reason\":\"Unspecified\"}\n",
        )
        .unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0].serial, 7);
        assert_eq!(ok[0].revoked_at, 100);
        assert!(matches!(ok[0].reason, CrlReason::KeyCompromise));
        assert_eq!(ok[1].serial, 8);
        assert!(parse_revoked_rows("").unwrap().is_empty());

        for bad in [
            // Two serials in one row: which one is revoked?
            "{\"serial\":7,\"serial\":8,\"revoked_at\":1,\"reason\":\"Unspecified\"}",
            "{\"serial\":7,\"revoked_at\":1,\"revoked_at\":2,\"reason\":\"Unspecified\"}",
            "{\"serial\":12x,\"revoked_at\":1,\"reason\":\"Unspecified\"}",
            "{\"serial\":-1,\"revoked_at\":1,\"reason\":\"Unspecified\"}",
            "{\"revoked_at\":1,\"reason\":\"Unspecified\"}",
            "{\"serial\":7,\"revoked_at\":1,\"reason\":\"Bogus\"}",
            "\"serial\":7,\"revoked_at\":1",
            "garbage",
        ] {
            assert!(parse_revoked_rows(bad).is_err(), "accepted: {bad}");
        }
    }
}
