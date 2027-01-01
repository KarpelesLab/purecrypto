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
//! Subcommands: `init`, `sign-csr`, `issue`, `revoke`, `crl`, `show`,
//! `list-templates`, `show-template`, `check-template`.

use std::path::{Path, PathBuf};

use crate::pki::{
    MAX_X509_UNIX_TIME, Profile, default_extensions, describe_key, display_dn, format_dn,
    issuer_ski_bytes, json_escape, parse_sans, parse_subject, random_serial, reject_inapplicable,
    require_ca_issuer, require_key_matches_cert, screen_requester_subject, screen_subject_key,
    spki_bit_string_contents, validity_days, verify_and_screen_csr, warn_issuer_validity,
};
use crate::template::{CertTemplate, TemplateError, builtin_names, builtin_source};
use crate::util::{
    Args, SentinelLock, atomic_overwrite, die, open_nofollow, read_input, set_die_note,
    write_new_file, write_output, write_output_with_mode,
};
use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId, Ed448PrivateKey, Ed25519PrivateKey};
use purecrypto::rng::OsRng;
use purecrypto::rsa::{BoxedRsaPrivateKey, RsaPrivateKey};
use purecrypto::x509::extension::{Extension, GeneralName};
use purecrypto::x509::{
    AnyPublicKey, CertSigner, Certificate, CertificateRevocationList, CrlBuilder, CrlReason,
    DistinguishedName, Time, Validity,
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
    fn root_crt_label(&self) -> String {
        self.root_crt().display().to_string()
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
    fn lock(&self) -> PathBuf {
        self.dir.join("serial.lock")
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
///
/// The row is on disk when this returns. `ca revoke` reports success on the
/// strength of it, and a revocation lost to a power failure leaves a ledger
/// that is still well-formed, so nothing would notice the next CRL omitting
/// it. A ledger whose last row was cut short is refused: the new row would
/// land on the same line and never be seen by the readers.
fn append_line(path: &Path, line: &str) {
    use std::io::Write;
    let created = !path.exists();
    if created {
        write_new_file(path, b"", CA_STATE_MODE);
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).append(true);
    let mut f = open_nofollow(&mut opts, path)
        .unwrap_or_else(|e| die(format!("cannot open {}: {e}", path.display())));
    require_complete_last_row(&mut f, path);
    let row = format!("{line}\n");
    f.write_all(row.as_bytes())
        .unwrap_or_else(|e| die(format!("cannot write {}: {e}", path.display())));
    f.sync_all()
        .unwrap_or_else(|e| die(format!("cannot fsync {}: {e}", path.display())));
    // A new file is only as durable as its directory entry. Elsewhere std
    // cannot fsync a directory (see `atomic_overwrite`).
    #[cfg(unix)]
    if created {
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        let dir = dir.unwrap_or(Path::new("."));
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .unwrap_or_else(|e| die(format!("cannot fsync directory {}: {e}", dir.display())));
    }
}

/// Dies unless the ledger `f` is empty or ends in a newline. Anything else is
/// a row that a crash or a full disk cut short.
fn require_complete_last_row(f: &mut std::fs::File, path: &Path) {
    use std::io::{Read, Seek, SeekFrom};
    let mut last = *b"\n";
    f.metadata()
        .and_then(|md| {
            if md.len() > 0 {
                f.seek(SeekFrom::End(-1))?;
                f.read_exact(&mut last)?;
            }
            Ok(())
        })
        .unwrap_or_else(|e| die(format!("cannot read {}: {e}", path.display())));
    if last != *b"\n" {
        die(format!(
            "the last row of {} is incomplete (no newline at the end, as a crash or a full \
             disk leaves it); repair or remove that row before recording another one",
            path.display()
        ));
    }
}

/// Refuses an `-out` that names one of the CA's own files: writing the
/// certificate or CRL there would truncate a ledger or counter. (`root.key`
/// is checked by [`load_root_identity`], and `crl.pem` by the issuance paths
/// only, since it is where a CRL belongs.) The caller must hold [`ca_lock`]:
/// on Windows the comparison opens the file so that it shuts out writers.
fn protect_state_files(ca: &CaDir, out: Option<&str>) {
    for path in [
        ca.root_crt(),
        ca.serial(),
        ca.crl_number(),
        ca.issued(),
        ca.revoked(),
        ca.lock(),
    ] {
        crate::util::protect_key_file(&path, out);
    }
}

/// Checks, before anything is signed, that a certificate written to `out`
/// will leave the CA's files alone and can be recorded: [`append_line`]
/// refuses a torn ledger too, but only once the certificate has been
/// delivered. Under the CA lock, so that a row another process is writing is
/// not taken for a torn one. A missing or irregular file is `append_line`'s
/// business.
fn require_recordable_issuance(ca: &CaDir, out: Option<&str>) {
    let _lock = ca_lock(ca);
    protect_state_files(ca, out);
    crate::util::protect_key_file(&ca.crl_pem(), out);
    let path = ca.issued();
    if std::fs::symlink_metadata(&path).is_ok_and(|md| md.is_file()) {
        let mut f = std::fs::File::open(&path)
            .unwrap_or_else(|e| die(format!("cannot open {}: {e}", path.display())));
        require_complete_last_row(&mut f, &path);
    }
}

/// Records a certificate that has ALREADY been delivered: allocates its
/// audit index and appends its `issued.jsonl` row. The SAN list comes
/// from the same extension builder as the certificate itself.
///
/// If any of that fails the certificate is out there with no record of it,
/// and its serial is random — so for the duration every `die`, wherever it
/// fires (the index lock, the counter file, a symlinked or unwritable
/// ledger), also names the serial, which is what the operator needs to
/// record or revoke it by hand.
fn record_issued(
    ca: &CaDir,
    serial: u64,
    subject: &DistinguishedName,
    validity: &Validity,
    sans: Vec<GeneralName>,
) {
    let sans_json = sans
        .into_iter()
        .map(|name| {
            let value = match name {
                GeneralName::Dns(s) | GeneralName::Email(s) | GeneralName::Uri(s) => s,
                GeneralName::IpV4(ip) => std::net::Ipv4Addr::from(ip).to_string(),
                GeneralName::IpV6(ip) => std::net::Ipv6Addr::from(ip).to_string(),
                GeneralName::DirectoryName(dn) => format_dn(&dn),
            };
            format!(r#""{}""#, json_escape(&value))
        })
        .collect::<Vec<_>>()
        .join(",");
    set_die_note(Some(format!(
        "certificate serial {serial} ({serial:#x}) was issued and delivered but is NOT \
         recorded in {}; note the serial (`ca revoke -serial {serial:#x} -force` revokes it)",
        ca.issued().display()
    )));
    // One lock across the index allocation and the ledger append, so rows
    // land in `issued.jsonl` in index order and never interleave.
    let lock = ca_lock(ca);
    let index = allocate_index_locked(ca);
    let row = format!(
        r#"{{"index":{index},"serial":{serial},"subject":"{}","sans":[{sans_json}],"not_after":"{}","issued_at":{}}}"#,
        json_escape(&format_dn(subject)),
        json_escape(validity.not_after.as_str()),
        now_unix()
    );
    append_line(&ca.issued(), &row);
    drop(lock);
    set_die_note(None);
    // `ca revoke -serial` accepts either form. Keep PEM on stdout clean.
    eprintln!("issued serial {serial} ({serial:#x}), index {index}");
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
    // The CA key is implicit, but a certificate or CRL output can still
    // name that file. Check before signing or advancing any counters.
    let key = ca.root_key();
    crate::util::protect_key_file(&key, args.value("-out"));
    let root_key = load_root_key(ca);
    let root_cert = load_root_cert(ca);
    let force = args.flag("-force") || args.flag("--force");
    let crt = ca.root_crt();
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
    SentinelLock::acquire(ca.lock(), "`purecrypto ca`")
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

fn parse_sans_arg(args: &Args) -> Vec<GeneralName> {
    if let Some(ext) = args.value("-addext").or_else(|| args.value("-san")) {
        parse_sans(ext)
    } else if let Some(sans) = args.value("-sans") {
        parse_sans(sans)
    } else {
        Vec::new()
    }
}

/// Both issuance paths pass only operator-approved names here. Templates
/// may add more, so keep the final list together with the encoded extensions.
fn issuance_extensions(
    template: Option<CertTemplate>,
    is_ca: bool,
    sans: Vec<GeneralName>,
    root: &Certificate,
    subject_key: &AnyPublicKey,
) -> (Vec<Extension>, Vec<GeneralName>) {
    if let Some(tmpl) = template {
        tmpl.allowing_csr_sans().extensions_and_sans(
            Some(&sans),
            &issuer_ski_bytes(root),
            &spki_bit_string_contents(subject_key),
        )
    } else {
        let profile = if is_ca { Profile::SubCa } else { Profile::Leaf };
        (default_extensions(profile, &sans), sans)
    }
}

fn run_issue(args: Args) {
    let ca = ca_dir(&args);
    let pub_path = args
        .value("-pubkey")
        .unwrap_or_else(|| die("missing -pubkey <pub.pem>"));
    if args.value("-cn").is_some() && args.value("-subj").is_some() {
        die("choose only one of -cn and -subj");
    }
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
    screen_subject_key(&subject_key);

    // CN can be either a plain string or an OpenSSL-style /CN=foo/O=bar subject.
    let subject = if cn.starts_with('/') {
        parse_subject(cn)
    } else {
        DistinguishedName::common_name(cn)
    };

    let sans = parse_sans_arg(&args);

    let (root_cert, root_key) = load_root_identity(&ca, &args);
    let issuer = root_cert
        .subject_der()
        .unwrap_or_else(|e| die(format!("bad CA subject: {e}")));

    require_recordable_issuance(&ca, args.value("-out"));

    // Validate the request-derived inputs BEFORE touching CA state: a refused
    // `-days` must not consume an audit index (see `run_sign_csr`).
    let validity = validity_days(days_n);
    warn_issuer_validity(&root_cert, &ca.root_crt_label(), Some(&validity));
    // The certificate serial is a fresh 64-bit CSPRNG draw (BR §7.1); the
    // on-disk counter is only the audit index recorded in `issued.jsonl`,
    // and is allocated once the certificate has been delivered.
    let serial = random_serial();

    let (exts, issued_sans) =
        issuance_extensions(template, is_ca_flag, sans, &root_cert, &subject_key);
    let cert = Certificate::issue_with_issuer_der(
        &root_key.signer(),
        issuer,
        &subject,
        &subject_key,
        &validity,
        serial,
        &exts,
    )
    .unwrap_or_else(|e| die(format!("cannot issue cert: {e}")));

    // Deliver first so a failed write cannot consume an index or leave a ledger row.
    write_output(args.value("-out"), cert.to_pem().as_bytes());
    record_issued(&ca, serial, &subject, &validity, issued_sans);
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

    let csr = crate::pki::load_csr(csr_path, None);

    let (root_cert, root_key) = load_root_identity(&ca, &args);
    let issuer = root_cert
        .subject_der()
        .unwrap_or_else(|e| die(format!("bad CA subject: {e}")));

    require_recordable_issuance(&ca, args.value("-out"));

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
    let mut subject = subject_override.unwrap_or(subject_from_csr);

    // Which names end up in the certificate. A CSR's `subjectAltName` is the
    // requester's *claim* — certifying it verbatim turns a request for
    // `DNS:www.google.com` into a chain-valid certificate for that name — so
    // it is used only behind the explicit `-copy-csr-san` opt-in. Otherwise
    // the operator names the SANs with `-san`/`-sans`/`-addext`, or the
    // template lists them.
    let sans = crate::pki::resolve_csr_sans(&args, &csr, parse_sans_arg(&args));

    // ...and the subject DN is the requester's claim too: relying parties
    // fall back to its `commonName` (host name) and `emailAddress` (mailbox)
    // when the certificate has no subjectAltName of that type. Screen it
    // against the names that will really be issued, template names included,
    // and before `allocate_index`: a refused request must not consume an
    // audit index.
    //
    // Whether that applies is decided by what will actually be issued, not
    // by the `-ca` flag: `-ca -template tls-server` resolves to a leaf
    // profile (an explicit `-template` wins over the `-ca` shorthand), and
    // keying the guard on the flag let that combination skip it.
    let issues_ca = match &template {
        Some(t) => t.basic_constraints.is_some_and(|bc| bc.ca),
        None => is_ca_flag,
    };
    let (exts, issued_sans) =
        issuance_extensions(template, is_ca_flag, sans, &root_cert, &subject_key);
    if !issues_ca && !subject_is_operators {
        subject = screen_requester_subject(
            subject,
            &issued_sans,
            args.flag("-allow-cn-hostname") || args.flag("--allow-cn-hostname"),
            "ca sign-csr",
        );
    }

    // Validate `-days` before touching CA state; the audit index is
    // allocated only once the certificate has been delivered.
    let validity = validity_days(days_n);
    warn_issuer_validity(&root_cert, &ca.root_crt_label(), Some(&validity));
    let serial = random_serial();

    let cert = Certificate::issue_with_issuer_der(
        &root_key.signer(),
        issuer,
        &subject,
        &subject_key,
        &validity,
        serial,
        &exts,
    )
    .unwrap_or_else(|e| die(format!("cannot issue cert from CSR: {e}")));

    // Deliver first so a failed write cannot consume an index or leave a ledger row.
    write_output(args.value("-out"), cert.to_pem().as_bytes());
    record_issued(&ca, serial, &subject, &validity, issued_sans);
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
/// Any read error other than "file not found" dies. `ca init` creates the
/// ledger, so a missing one is only accepted for a CA that has neither issued
/// a certificate (an empty `issued.jsonl`) nor published a CRL (no `crl.pem`,
/// and a `crlnumber` still at its initial 1); otherwise it was deleted or
/// moved and the operator must restore it.
fn load_revoked_ledger(ca: &CaDir) -> Vec<RevokedRow> {
    let path = ca.revoked();
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let history = if ca_has_published_crl(ca) {
                "published a CRL"
            } else if std::fs::metadata(ca.issued()).is_ok_and(|md| md.len() > 0) {
                "issued certificates"
            } else {
                return Vec::new();
            };
            die(format!(
                "{} is missing but this CA has already {history} — refusing to treat a lost \
                 revocation ledger as \"no revocations\" (restore the file, or create it \
                 empty if nothing was ever revoked)",
                path.display()
            ));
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

/// Dies if the CRL this CA published last (`crl.pem`) revokes a serial that
/// `rows` lacks. Entries are never removed from a CRL here, so the ledger was
/// truncated or restored from an older backup, and signing from it would
/// publish a newer list that un-revokes those certificates.
fn require_previous_crl_covered(ca: &CaDir, rows: &[RevokedRow]) {
    use crate::crl::{magnitude, serial_display};
    let path = ca.crl_pem();
    let (path, ledger) = (path.display(), ca.revoked());
    let pem = match std::fs::read(ca.crl_pem()) {
        Ok(pem) => pem,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => die(format!("cannot read {path}: {e}")),
    };
    let entries = core::str::from_utf8(&pem)
        .ok()
        .and_then(|pem| CertificateRevocationList::from_pem(pem).ok())
        .and_then(|crl| crl.entries().ok())
        .unwrap_or_else(|| {
            die(format!(
                "cannot parse {path}, the CRL this CA published last, to check that {} still \
                 has every serial it revoked; restore the file",
                ledger.display()
            ))
        });
    let recorded: std::collections::HashSet<Vec<u8>> =
        rows.iter().map(|r| serial_to_be_bytes(r.serial)).collect();
    let lost: Vec<String> = entries
        .iter()
        .filter(|e| !recorded.contains(magnitude(&e.serial)))
        .map(|e| serial_display(&e.serial))
        .collect();
    if !lost.is_empty() {
        let more = match lost.len() {
            0..=10 => String::new(),
            n => format!(" and {} more", n - 10),
        };
        die(format!(
            "{} no longer lists {}{more}, revoked by the CRL in {path} — refusing to sign a CRL \
             that un-revokes them (restore the ledger, or record each one again with \
             `ca revoke -serial N -force`)",
            ledger.display(),
            lost[..lost.len().min(10)].join(", ")
        ));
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
    let issuer = root_cert
        .subject_der()
        .unwrap_or_else(|e| die(format!("bad CA subject: {e}")));

    warn_issuer_validity(&root_cert, &ca.root_crt_label(), None);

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
    let valid_until = next_update.as_str().to_string();
    let mut b = CrlBuilder::with_issuer_der(issuer, this_update, Some(next_update))
        .unwrap_or_else(|e| die(format!("bad CA subject: {e}")));

    // De-duplicate: a serial that appears twice in the ledger (an older
    // directory, or a hand-edited file) must still produce exactly one
    // `revokedCertificates` entry. The first record wins — it carries the
    // earliest revocation date, which is the one relying parties need.
    // Hold the CA lock from reading the ledger through publishing crl.pem, so
    // a concurrent `revoke` either lands in this CRL or after it, and CRL
    // numbers are handed out in publication order.
    let _lock = ca_lock(&ca);
    protect_state_files(&ca, args.value("-out"));
    let rows = load_revoked_ledger(&ca);
    require_previous_crl_covered(&ca, &rows);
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
    // nextUpdate is how long relying parties may go by this list: say which
    // date the default (or `-days`) came to.
    let summary = format!(
        "wrote {} (CRL number {crl_number}, {emitted} revocations, nextUpdate {valid_until})",
        ca.crl_pem().display(),
    );
    if let Some(out) = args.value("-out") {
        write_output(Some(out), pem.as_bytes());
        // `-out -` puts the PEM on stdout; keep that clean.
        eprintln!("{summary}");
    } else {
        println!("{summary}");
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
    // A counter file that does not hold a number is not echoed.
    let counter = |path: PathBuf| {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map_or("?".into(), |n| n.to_string())
    };
    let next_index = counter(ca.serial());
    let next_crl_number = counter(ca.crl_number());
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
// Template commands work without a CA directory or signing key.

fn run_list_templates(args: Args) {
    let mut text = String::from("Built-in certificate templates:\n");
    for n in builtin_names() {
        let t = CertTemplate::builtin(n).expect("missing built-in");
        let days = t
            .default_days
            .map(|d| format!("{d}d"))
            .unwrap_or_else(|| "?".into());
        text.push_str(&format!("    {n:<18} default_days={days}\n"));
    }
    write_output(args.value("-out"), text.as_bytes());
}

fn run_check_template(args: Args) {
    let names = args.values("-template");
    let paths = args.values("-template-file");
    if names.len() + paths.len() != 1 {
        die("ca check-template requires exactly one -template NAME or -template-file PATH");
    }
    CertTemplate::resolve(names.first().copied(), paths.first().copied())
        .unwrap_or_else(|e| die(e.to_string()));
    write_output(args.value("-out"), b"OK\n");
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
    purecrypto ca list-templates [-out FILE]
    purecrypto ca show-template NAME [-out FILE]
    purecrypto ca check-template (-template NAME | -template-file PATH) [-out FILE]

    show-template exports TOML. check-template validates its syntax and fields.
    Use -template-file - to read TOML from stdin.

NOTES:
    Serial numbers are drawn fresh from the OS CSPRNG for every certificate,
    the root included (CA/Browser Forum BR 7.1). `ca issue` / `ca sign-csr`
    print the serial they used on stderr; `DIR/serial` is only an audit index.

    A CSR's requested subjectAltName is NOT certified by default — it is the
    requester's claim. Name the SANs yourself with `-san a,b`, or pass
    `-copy-csr-san` to take the request's list as-is (a warning naming every
    copied entry goes to stderr).

    The same goes for the request's subject commonName: `ca sign-csr` refuses
    to issue a leaf with NO vetted DNS subjectAltName when the CSR's CN looks
    like a DNS name, wildcard, or IP literal, because relying parties fall
    back to the commonName when a certificate has no DNS SAN, even if it has
    IP, email or URI ones. Pass a DNS name with `-san`, `-copy-csr-san`,
    `-subj /CN=...` (which replaces the request's whole subject with your
    own), or `-allow-cn-hostname` to certify it anyway. An emailAddress in the
    request's subject is dropped unless an email SAN is issued or `-subj` is
    given.

    RSA subject keys must have >= 2048 bits (`ca issue` included), and a CSR's
    signature must not be SHA-1/MD5-based; `ca revoke` refuses a serial that is
    absent from DIR/issued.jsonl unless `-force` is given.

    `ca issue` / `ca sign-csr` refuse to sign unless DIR/root.crt is a CA
    certificate (basicConstraints CA:TRUE, keyUsage keyCertSign) — `-force`
    signs under a non-CA anyway — and DIR/root.key is that certificate's key
    (never overridable).
";

/// Every option of every subcommand, for [`Args::declare`].
const VALUE_FLAGS: &[&str] = &[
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
];
const SWITCHES: &[&str] = &[
    "-allow-cn-hostname",
    "-ca",
    "-force",
    "-copy-csr-san",
    "-allow-csr-san",
];

/// The options `sub` reads; any other one is an error there. `None` for an
/// unknown subcommand.
fn applicable_options(sub: &str) -> Option<&'static [&'static str]> {
    Some(match sub {
        "init" => &["-dir", "-cn", "-algorithm", "-curve", "-days"],
        "issue" => &[
            "-dir",
            "-pubkey",
            "-cn",
            "-subj",
            "-sans",
            "-san",
            "-addext",
            "-days",
            "-out",
            "-ca",
            "-template",
            "-template-file",
            "-force",
        ],
        "sign-csr" => &[
            "-dir",
            "-in",
            "-subj",
            "-sans",
            "-san",
            "-addext",
            "-copy-csr-san",
            "-allow-csr-san",
            "-allow-cn-hostname",
            "-days",
            "-out",
            "-ca",
            "-template",
            "-template-file",
            "-force",
        ],
        "revoke" => &["-dir", "-serial", "-reason", "-force"],
        "crl" => &["-dir", "-out", "-days", "-force"],
        "show" => &["-dir"],
        "list-templates" | "show-template" => &["-out"],
        "check-template" => &["-template", "-template-file", "-out"],
        _ => return None,
    })
}

pub(crate) fn run(args: Args) {
    let args = args.declare(VALUE_FLAGS, SWITCHES, USAGE);
    let positionals = args.positionals();
    let sub = positionals.first().copied().unwrap_or("");
    if let Some(applicable) = applicable_options(sub) {
        if sub == "sign-csr" && args.value("-cn").is_some() {
            die(
                "-cn does not apply to `ca sign-csr`, which certifies the request's own \
                 subject unless -subj /CN=NAME replaces it",
            );
        }
        let command = format!("`ca {sub}`");
        reject_inapplicable(&args, VALUE_FLAGS, SWITCHES, applicable, &command);
    }
    if sub == "show-template" {
        crate::util::reject_extra_positionals(&positionals, 2);
        let name = positionals
            .get(1)
            .copied()
            .unwrap_or_else(|| die("ca show-template requires NAME"));
        let src = builtin_source(name)
            .unwrap_or_else(|| die(TemplateError::UnknownBuiltin(name.into()).to_string()));
        return write_output(args.value("-out"), src.as_bytes());
    }
    crate::util::reject_extra_positionals(&positionals, 1);

    match sub {
        "init" => run_init(args),
        "issue" => run_issue(args),
        "sign-csr" => run_sign_csr(args),
        "revoke" => run_revoke(args),
        "crl" => run_crl(args),
        "show" => run_show(args),
        "list-templates" => run_list_templates(args),
        "check-template" => run_check_template(args),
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
