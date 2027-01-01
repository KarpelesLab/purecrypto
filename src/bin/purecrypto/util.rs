//! Shared CLI helpers: argument parsing and file/stdin I/O.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::{LazyLock, Mutex, MutexGuard};

/// Sentinel-lock files this process currently holds.
///
/// [`die`] ends the process with `std::process::exit`, which does **not** run
/// destructors — so a [`SentinelLock`] alive anywhere up the stack (the CA
/// `serial` counter, a stateful LMS/XMSS signing key) would have its sentinel
/// file survive the failure. Every later invocation then spends the full 30 s
/// retry budget waiting on a lock nobody holds and finally fails, which for a
/// stateful key means no signature can be made at all until someone deletes
/// the file by hand. Registering the paths here lets `die` release them.
static HELD_LOCKS: LazyLock<Mutex<Vec<PathBuf>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// The lock registry, ignoring poisoning: a poisoned mutex still holds the
/// paths we must clean up, and we only ever push/remove/drain.
fn held_locks() -> MutexGuard<'static, Vec<PathBuf>> {
    HELD_LOCKS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Unlinks every sentinel lock this process still holds. Best-effort: a lock
/// we cannot remove is no worse than the pre-existing behaviour.
fn release_held_locks() {
    for path in held_locks().drain(..) {
        let _ = std::fs::remove_file(&path);
    }
}

/// The exit status [`die`] uses; see [`set_error_exit_status`].
static ERROR_EXIT_STATUS: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(1);

/// Makes every later [`die`] in this process exit with `status` instead of 1.
///
/// For a subcommand whose exit status carries an answer — `crl -is-revoked`
/// exits 1 for "not revoked" — so that an *error* anywhere underneath it
/// (an unreadable file in [`read_input`], a usage error in [`Args`]) can
/// never be mistaken for that answer. Call it first thing in the subcommand.
pub(crate) fn set_error_exit_status(status: i32) {
    ERROR_EXIT_STATUS.store(status, std::sync::atomic::Ordering::SeqCst);
}

/// A line [`die`] adds after its own message; see [`set_die_note`].
static DIE_NOTE: Mutex<Option<String>> = Mutex::new(None);

/// Sets (or, with `None`, clears) a note that every later [`die`] prints
/// after its own message.
///
/// For a stretch of work during which *any* failure leaves something the
/// operator must be told about, whichever helper happens to notice it:
/// `ca issue` sets it once the certificate has been delivered and clears it
/// once the ledger row is written, so a failure in between — the index lock,
/// the counter, a symlinked ledger, a full disk — always names the serial of
/// the certificate that is now out there unrecorded.
pub(crate) fn set_die_note(note: Option<String>) {
    *DIE_NOTE.lock().unwrap_or_else(|e| e.into_inner()) = note;
}

/// Prints `purecrypto: <msg>` to stderr and exits with status 1 (or the
/// status a subcommand chose with [`set_error_exit_status`]), followed by
/// the [`set_die_note`] line if one is set.
///
/// Releases any held [`SentinelLock`] first: `exit` skips `Drop`, and a
/// leaked sentinel blocks every subsequent run for 30 s before failing.
pub(crate) fn die(msg: impl AsRef<str>) -> ! {
    release_held_locks();
    eprintln!("purecrypto: {}", msg.as_ref());
    if let Some(note) = DIE_NOTE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_deref()
    {
        eprintln!("purecrypto: {note}");
    }
    exit(ERROR_EXIT_STATUS.load(std::sync::atomic::Ordering::SeqCst));
}

/// Renders a string the CLI did not write itself — a certificate, CSR or CRL
/// field, a PKCS#12 `friendlyName`, anything a peer sent — for the terminal.
/// Control characters (ESC, CR, LF, BEL, …), bidirectional overrides and
/// other non-printables come out as Rust escapes (`\u{1b}`, `\r`) and a
/// backslash as `\\`, so crafted input cannot inject terminal escape
/// sequences, forge extra output lines, or reorder what is displayed.
/// Printable text, non-ASCII included, passes through unchanged.
///
/// Every place that prints such a string goes through here (or through
/// [`crate::pki::display_dn`] for a distinguished name).
pub(crate) fn terminal_safe(s: &str) -> String {
    // `escape_debug` also escapes the two quote characters, which are
    // harmless on a terminal and common in names (`O=Bob's Bakery`). Every
    // quote in its output carries exactly one escaping backslash of its own,
    // so dropping that backslash is unambiguous.
    s.escape_debug()
        .to_string()
        .replace("\\'", "'")
        .replace("\\\"", "\"")
}

/// Parses a TLS identity private key from PEM in every form the stack can
/// sign with: PKCS#1 RSA, SEC1 EC, and PKCS#8 (RSA, EC, Ed25519, Ed448,
/// ML-DSA-44/65/87). The PKCS#8 parsers each check the algorithm OID, so
/// the shared `-----BEGIN PRIVATE KEY-----` label is unambiguous. Shared by
/// `s_server`, `s_client -cert/-key` and `q_server`, which used to know
/// only the legacy PKCS#1 / SEC1 forms for RSA / EC — refusing the PKCS#8
/// keys `openssl genpkey` emits by default.
pub(crate) fn signing_key_from_pem(pem: &str) -> Option<purecrypto::tls::SigningKey> {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, Ed448PrivateKey, Ed25519PrivateKey};
    use purecrypto::mldsa::{MlDsa44PrivateKey, MlDsa65PrivateKey, MlDsa87PrivateKey};
    use purecrypto::rsa::BoxedRsaPrivateKey;
    use purecrypto::tls::SigningKey;
    if let Ok(k) = MlDsa44PrivateKey::from_pkcs8_pem(pem) {
        return Some(SigningKey::MlDsa44(k));
    }
    if let Ok(k) = MlDsa65PrivateKey::from_pkcs8_pem(pem) {
        return Some(SigningKey::MlDsa65(k));
    }
    if let Ok(k) = MlDsa87PrivateKey::from_pkcs8_pem(pem) {
        return Some(SigningKey::MlDsa87(k));
    }
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs1_pem(pem) {
        return Some(SigningKey::Rsa(k));
    }
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs8_pem(pem) {
        return Some(SigningKey::Rsa(k));
    }
    if let Ok(k) = BoxedEcdsaPrivateKey::from_sec1_pem(pem) {
        return Some(SigningKey::Ecdsa(k));
    }
    if let Ok(k) = BoxedEcdsaPrivateKey::from_pkcs8_pem(pem) {
        return Some(SigningKey::Ecdsa(k));
    }
    if let Ok(k) = Ed25519PrivateKey::from_pkcs8_pem(pem) {
        return Some(SigningKey::Ed25519(k));
    }
    Ed448PrivateKey::from_pkcs8_pem(pem)
        .ok()
        .map(SigningKey::Ed448)
}

/// What one argv token is. Decided once, left to right, when a subcommand
/// declares its value-taking flags ([`Args::declare`]); every accessor then
/// works off this classification, so a token is exactly one thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A declared boolean flag (`-text`).
    Flag,
    /// A declared value-taking flag; the next token is its [`Kind::Value`].
    ValueFlag,
    /// The value of the preceding [`Kind::ValueFlag`], whatever it looks
    /// like — `-cn -ca` makes `-ca` a value, never a flag.
    Value,
    /// A declared value-taking flag with its value attached (`-cn=NAME`);
    /// the payload is the byte offset of the `=`.
    Inline(usize),
    /// A positional argument.
    Positional,
    /// The `--` end-of-options marker: everything after it is positional.
    Terminator,
}

/// An argument view over the tokens following the subcommand.
///
/// The view is *value-aware*: a subcommand first [`declare`](Args::declare)s
/// its boolean and value-taking flags, and the tokens are classified in a
/// single left-to-right pass. A token consumed as a flag's value is never
/// matched as a flag, a value flag or a positional. Without that, a wrapper
/// running `ca issue … -cn "$name"` with `name="-ca"` got both `-cn`'s value
/// *and* the `-ca` flag (a CA certificate for the requester's key), and
/// `s_client -servername "-insecure"` silently disabled verification.
pub(crate) struct Args {
    tokens: Vec<String>,
    /// One entry per token once declared; empty before.
    kinds: Vec<Kind>,
    /// The declared value-taking flags.
    value_flags: Vec<String>,
    declared: bool,
}

impl Args {
    pub(crate) fn new(tokens: Vec<String>) -> Self {
        Args {
            tokens,
            kinds: Vec::new(),
            value_flags: Vec::new(),
            declared: false,
        }
    }

    /// Builds a fresh [`Args`] by prepending `prefix` tokens. The shim
    /// binaries `s_dtls_client` / `s_dtls_server` use this to inject
    /// `-dtls1_2` ahead of the user's argv before handing off to the
    /// shared `s_client` / `s_server` logic. The result is undeclared.
    pub(crate) fn with_prefix(self, prefix: &[&str]) -> Self {
        let mut out: Vec<String> = prefix.iter().map(|s| s.to_string()).collect();
        out.extend(self.tokens);
        Args::new(out)
    }

    /// Declares the complete set of options of the subcommand
    /// and classifies argv against it. Every subcommand calls this once,
    /// before any accessor: the accessors refuse to work on an undeclared
    /// view, and [`value`](Args::value) refuses a flag that is not in the
    /// set, so a value flag cannot be forgotten here without the command
    /// failing outright (rather than quietly reopening the injection hole).
    ///
    /// Dies when a value-taking flag is the last token: it must not fall
    /// back to its default (`enc … -out` used to write to stdout).
    pub(crate) fn declare(self, value_flags: &[&str], switches: &[&str], usage: &str) -> Self {
        let args =
            Self::classify(self.tokens, value_flags, switches).unwrap_or_else(|msg| die(msg));
        // Inspect the classified tokens so "-cn --help" remains a name.
        // All commands declare before opening files or reading stdin.
        if args.flag("-h") || args.flag("-help") {
            let mut text = format!("{}\n", usage.trim_end());
            for (label, names) in [
                ("Options taking a value", value_flags),
                ("Switches", switches),
            ] {
                if !names.is_empty() {
                    let mut names = names.to_vec();
                    names.sort_unstable();
                    names.dedup();
                    text.push_str(&format!("\n{label}\n    {}\n", names.join(" ")));
                }
            }
            text.push_str(
                "\nUse -name or --name. Use -- before positional arguments beginning with '-'.\n",
            );
            write_output(None, text.as_bytes());
            std::process::exit(0);
        }
        args
    }

    /// The classification pass behind [`declare`](Args::declare).
    fn classify(
        tokens: Vec<String>,
        value_flags: &[&str],
        switches: &[&str],
    ) -> Result<Self, String> {
        let is_switch = |tok: &str| {
            switches
                .iter()
                .chain(&["-h", "-help"])
                .any(|f| Self::is_flag(tok, f))
        };
        let is_value_flag = |tok: &str| value_flags.iter().any(|f| Self::is_flag(tok, f));
        let mut kinds = Vec::with_capacity(tokens.len());
        let mut pending: Option<&str> = None; // a value flag awaiting its value
        let mut terminated = false;
        for t in &tokens {
            let kind = if pending.take().is_some() {
                Kind::Value
            } else if terminated {
                Kind::Positional
            } else if t == "--" {
                terminated = true;
                Kind::Terminator
            } else if !t.starts_with('-') || t == "-" {
                Kind::Positional
            } else if is_value_flag(t) {
                pending = Some(t);
                Kind::ValueFlag
            } else {
                match t.find('=') {
                    Some(eq) if is_value_flag(&t[..eq]) => Kind::Inline(eq),
                    Some(eq) if is_switch(&t[..eq]) => {
                        return Err(format!("{} takes no value", terminal_safe(&t[..eq])));
                    }
                    None if is_switch(t) => Kind::Flag,
                    _ => {
                        return Err(format!(
                            "unknown option '{}' (try --help)",
                            terminal_safe(t.split('=').next().unwrap_or(t))
                        ));
                    }
                }
            };
            kinds.push(kind);
        }
        if let Some(flag) = pending {
            return Err(format!("missing value for {flag}"));
        }
        Ok(Args {
            tokens,
            kinds,
            value_flags: value_flags.iter().map(|f| f.to_string()).collect(),
            declared: true,
        })
    }

    /// Whether argv token `tok` names flag `name`, treating the single- and
    /// double-dash spellings as the same flag (`-out` ≡ `--out`), as
    /// `docs/cli.md` promises for every option. Centralised here so no
    /// subcommand can accept one spelling and silently drop the other — an
    /// ignored `--salt` or `--info` used to derive a *different* key with
    /// exit 0, and `rand … --out FILE` printed the bytes to stdout instead.
    fn is_flag(tok: &str, name: &str) -> bool {
        fn spelling(s: &str) -> Option<&str> {
            let bare = s.strip_prefix("--").or_else(|| s.strip_prefix('-'))?;
            (!bare.is_empty() && !bare.starts_with('-')).then_some(bare)
        }
        spelling(tok).is_some_and(|s| Some(s) == spelling(name))
    }

    /// Whether `name` is one of the declared value-taking flags.
    fn is_declared_value_flag(&self, name: &str) -> bool {
        self.value_flags.iter().any(|f| Self::is_flag(name, f))
    }

    /// The programming errors the accessors refuse, each of which would let
    /// a flag's value be read as a flag again: an accessor used before
    /// [`declare`](Args::declare), a `value()` for a flag that was not
    /// declared value-taking, or a `flag()` for one that was.
    fn misuse(&self, name: &str, wants_value: bool) -> Option<String> {
        if !self.declared {
            return Some(
                "internal error: arguments queried before the value-taking flags were declared"
                    .into(),
            );
        }
        if self.is_declared_value_flag(name) != wants_value {
            return Some(format!(
                "internal error: {name} is {} declared as a value-taking flag",
                if wants_value { "not" } else { "also" }
            ));
        }
        None
    }

    /// Fails closed on a [`misuse`](Args::misuse).
    fn check(&self, name: &str, wants_value: bool) {
        if let Some(msg) = self.misuse(name, wants_value) {
            die(msg);
        }
    }

    /// Every value given for flag `name`, in argv order (`-pkeyopt a:b
    /// -pkeyopt c:d`), in either the `-flag VALUE` or `-flag=VALUE` form.
    pub(crate) fn values(&self, name: &str) -> Vec<&str> {
        self.matching_values(name).collect()
    }

    fn matching_values(&self, name: &str) -> impl Iterator<Item = &str> {
        self.check(name, true);
        self.tokens.iter().enumerate().filter_map(move |(i, t)| {
            match self.kinds[i] {
                // `classify` guarantees a value token follows.
                Kind::ValueFlag if Self::is_flag(t, name) => Some(self.tokens[i + 1].as_str()),
                Kind::Inline(eq) if Self::is_flag(&t[..eq], name) => Some(&t[eq + 1..]),
                _ => None,
            }
        })
    }

    /// The value following flag `name` (e.g. `-in file` → `Some("file")`),
    /// or attached to it (`-in=file`). `None` when the flag is absent; the
    /// first occurrence wins. The value is taken verbatim even when it looks
    /// like a flag: `-cn -ca` yields `Some("-ca")` and does *not* set `-ca`.
    pub(crate) fn value(&self, name: &str) -> Option<&str> {
        self.matching_values(name).next()
    }

    /// Whether the boolean flag `name` is present — as a flag, not as some
    /// other flag's value.
    pub(crate) fn flag(&self, name: &str) -> bool {
        self.last_pos(name).is_some()
    }

    /// Returns the position (argv index, post-subcommand) of the last
    /// occurrence of the boolean flag `name`, if any. Useful for last-wins
    /// flag semantics (e.g. choosing between `-tls1_2` and `-dtls1_3`).
    pub(crate) fn last_pos(&self, name: &str) -> Option<usize> {
        self.check(name, false);
        (0..self.tokens.len())
            .rev()
            .find(|&i| self.kinds[i] == Kind::Flag && Self::is_flag(&self.tokens[i], name))
    }

    /// The first token that names one of `flags`, as spelled in argv and
    /// without an attached value; `flags` may mix boolean and value-taking
    /// ones. For a command that has to refuse a whole group of options.
    pub(crate) fn first_given(&self, flags: &[&str]) -> Option<&str> {
        if !self.declared {
            die("internal error: arguments queried before the value-taking flags were declared");
        }
        self.tokens.iter().zip(&self.kinds).find_map(|(t, kind)| {
            let name = match *kind {
                Kind::Flag | Kind::ValueFlag => t.as_str(),
                Kind::Inline(eq) => &t[..eq],
                Kind::Value | Kind::Positional | Kind::Terminator => return None,
            };
            flags.iter().any(|f| Self::is_flag(name, f)).then_some(name)
        })
    }

    /// Positional arguments — tokens that are neither a flag nor a flag's
    /// value, plus everything after a `--` terminator.
    pub(crate) fn positionals(&self) -> Vec<&str> {
        if !self.declared {
            die("internal error: arguments queried before the value-taking flags were declared");
        }
        self.tokens
            .iter()
            .zip(&self.kinds)
            .filter(|(_, k)| **k == Kind::Positional)
            .map(|(t, _)| t.as_str())
            .collect()
    }
}

/// Inter-process lock around a multi-step read-modify-write of an on-disk
/// resource (the CA `serial` counter, a stateful LMS/HSS/XMSS signing key, …).
///
/// We can't reach for `flock(2)` directly (the crate denies `unsafe_code`
/// outside `src/ffi/`), so we use a pure-`std` sentinel file opened with
/// `create_new(true)`. The kernel guarantees that at most one caller wins
/// the create; everyone else gets `AlreadyExists` and retries with a small
/// sleep. Bounded retry (~3 s) so a stale lock from a crashed peer eventually
/// surfaces a clear error rather than hanging forever. The lock file is
/// removed on `Drop` (including unwind), so a panicking holder unblocks the
/// next caller immediately. A holder that exits through [`die`] has no `Drop`
/// run at all, so the path is also registered in [`HELD_LOCKS`] and released
/// from there.
pub(crate) struct SentinelLock {
    path: PathBuf,
}

impl SentinelLock {
    /// Acquires the lock at `path`. `holder` names the command that would be
    /// holding a stale lock (e.g. "`purecrypto ca`") in the timeout message.
    pub(crate) fn acquire(path: PathBuf, holder: &str) -> Self {
        // 1500 * 20ms = 30s timeout. This bounds recovery from a *stale* lock
        // left by a crashed peer; live contention must never hit it. The budget
        // therefore has to comfortably exceed the wallclock of many serialized
        // peer invocations, each of which holds the lock for a full stateful
        // sign + fsync'd key rewrite — which for a large tree, a slow disk, or a
        // debug build is far from instant. (The earlier 3s budget was already
        // ~85% consumed by a routine 12-signature concurrency test on fast
        // hardware, and tipped over on loaded CI runners.) A crashed peer's lock
        // taking 30s to break is an acceptable price for never spuriously
        // failing a legitimate signature.
        const MAX_RETRIES: u32 = 1500;
        const SLEEP_MS: u64 = 20;
        for attempt in 0..MAX_RETRIES {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_f) => {
                    // Register before handing the guard out: from here on the
                    // file exists, so every exit path — `Drop`, unwind, or
                    // `die`'s `exit` — must be able to find and unlink it.
                    held_locks().push(path.clone());
                    return SentinelLock { path };
                }
                // `AlreadyExists`: another caller currently holds the lock.
                // `PermissionDenied`: on Windows, a lock file that a peer is
                // concurrently unlinking enters a "delete-pending" state in
                // which `create_new` fails with ERROR_ACCESS_DENIED (os error
                // 5) until the last handle closes — a transient race, not a
                // hard error. Treat both as "retry", so a contended lock never
                // spuriously aborts the process.
                Err(e)
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        || e.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    if attempt + 1 == MAX_RETRIES {
                        die(format!(
                            "timed out waiting for lock {} \
                             (stale lock from a crashed {holder}? \
                             delete it manually if so)",
                            path.display()
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(SLEEP_MS));
                }
                Err(e) => die(format!("cannot create lock {}: {e}", path.display())),
            }
        }
        unreachable!()
    }
}

impl Drop for SentinelLock {
    fn drop(&mut self) {
        // Deregister first, so a `die` further up an unwinding stack does not
        // try to unlink a path this guard has already released (which by then
        // may belong to a different holder).
        {
            let mut held = held_locks();
            if let Some(i) = held.iter().rposition(|p| *p == self.path) {
                held.remove(i);
            }
        }
        // Best-effort: if the unlink fails (e.g. another process already
        // raced to remove it), there's nothing useful to recover.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Symmetric read-side counterpart to [`write_output_with_mode(.., private=true)`].
///
/// On Unix, checks that the file at `path` is not group- or world-accessible
/// (any of the lower 6 mode bits set is suspicious for a private key). If so,
/// emits a warning to stderr and proceeds — the warn-only default keeps
/// existing setups working; a future `--strict-key-perms` knob can promote
/// this to a hard refusal. On non-Unix targets the function is a no-op.
///
/// Call this before `std::fs::read` / `read_to_string` on any path that
/// contains private-key bytes (RSA PKCS#1, EC SEC1, Ed25519/ML-DSA/ML-KEM
/// PKCS#8, CA `root.key`, etc.).
pub(crate) fn warn_if_world_readable_key(path: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(md) = std::fs::metadata(path) {
            let mode = md.mode() & 0o777;
            if mode & 0o077 != 0 {
                eprintln!(
                    "purecrypto: warning: {path} is group/other-readable (mode {mode:o}); \
                     run `chmod 600 {path}` to restrict to owner-only"
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Read a single DER certificate or a PEM bundle. Never silently drop a
/// partial final certificate, even when earlier certificates parsed.
pub(crate) fn visit_certs(path: &str, mut visit: impl FnMut(usize, purecrypto::x509::Certificate)) {
    use purecrypto::x509::Certificate;

    let data = read_input(Some(path));
    let label = terminal_safe(path);
    let parse_error = |n: usize, e| die(format!("{label}: certificate #{n} failed to parse: {e}"));
    if data.first() == Some(&0x30) {
        let cert = Certificate::from_der(data).unwrap_or_else(|e| parse_error(1, e));
        visit(1, cert);
        return;
    }
    let pem = core::str::from_utf8(&data).unwrap_or_else(|_| {
        die(format!(
            "{label}: expected PEM certificates or one DER certificate"
        ))
    });
    let mut n = 0;
    for cert in Certificate::pem_iter(pem) {
        n += 1;
        visit(n, cert.unwrap_or_else(|e| parse_error(n, e)));
    }
    if n == 0 {
        die(format!("{label}: no certificates found"));
    }
}

/// Load every certificate as a trust anchor, exclusively from the given file.
pub(crate) fn load_roots_file(path: &str) -> purecrypto::tls::RootCertStore {
    let mut store = purecrypto::tls::RootCertStore::new();
    visit_certs(path, |n, cert| {
        store.add_certificate(cert).unwrap_or_else(|e| {
            die(format!(
                "{}: cannot load trust anchor #{n}: {e}",
                terminal_safe(path)
            ))
        });
    });
    store
}

/// Load an ordered chain for TLS, QUIC, offline verification or PKCS#12.
pub(crate) fn load_cert_chain(path: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    visit_certs(path, |_, cert| out.push(cert.into_der()));
    out
}

/// Whether this invocation has already read stdin as an input; see
/// [`read_stdin_once`].
static STDIN_CONSUMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Reads stdin to EOF, once per invocation. Every input flag accepts `-`
/// for stdin, but there is only one stdin: a second input resolving to it
/// (`-keyfile - -in -`, or `-keyfile -` with the message left to default to
/// stdin) would silently come back empty, so it is refused by name instead.
pub(crate) fn read_stdin_once() -> Vec<u8> {
    claim_stdin();
    let mut buf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut buf)
        .unwrap_or_else(|e| die(format!("cannot read stdin: {e}")));
    buf
}

pub(crate) fn claim_stdin() {
    if STDIN_CONSUMED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        die(
            "stdin (`-`) is already used by another input; only one input per \
             invocation can come from stdin",
        );
    }
}

/// Feed a digest or MAC in bounded chunks without retaining the message.
pub(crate) fn stream_input(path: Option<&str>, update: &mut dyn FnMut(&[u8])) {
    let path = path.unwrap_or("-");
    stream_with_buffer(path, &mut vec![0; STREAM_BUFFER], update).unwrap_or_else(|e| {
        let label = if path == "-" { "stdin" } else { path };
        die(format!("cannot read {}: {e}", terminal_safe(label)))
    });
}

pub(crate) const STREAM_BUFFER: usize = 64 * 1024;

/// Reuse the same buffer across files. The caller decides how to report
/// unreadable files, e.g. when checking a complete checksum manifest.
pub(crate) fn stream_with_buffer(
    path: &str,
    chunk: &mut [u8],
    update: &mut dyn FnMut(&[u8]),
) -> std::io::Result<()> {
    assert!(!chunk.is_empty());
    let mut file;
    let mut stdin;
    let input: &mut dyn Read = if path == "-" {
        claim_stdin();
        stdin = std::io::stdin().lock();
        &mut stdin
    } else {
        file = std::fs::File::open(path)?;
        &mut file
    };
    loop {
        match input.read(chunk) {
            Ok(0) => return Ok(()),
            Ok(n) => update(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Reads all input: from `path` if `Some` and not `"-"`, otherwise from stdin
/// (see [`read_stdin_once`] for the one-stdin rule).
pub(crate) fn read_input(path: Option<&str>) -> Vec<u8> {
    match path {
        Some(p) if p != "-" => {
            std::fs::read(p).unwrap_or_else(|e| die(format!("cannot read {p}: {e}")))
        }
        _ => read_stdin_once(),
    }
}

/// Compare existing files by identity (including hard links on Unix and
/// Windows) and fresh paths by the resolved parent and file name. In particular, a
/// not-yet-created key and `dir/../key` can denote the same destination.
fn same_destination(a: &Path, b: &Path) -> std::io::Result<bool> {
    use std::fs;
    if a == b {
        return Ok(true);
    }
    #[cfg(unix)]
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(left), Ok(right)) => {
            use std::os::unix::fs::MetadataExt;
            return Ok(left.dev() == right.dev() && left.ino() == right.ino());
        }
        // On Linux a pipe (`/dev/stdin`, a shell's `<(…)`) has no path that
        // `resolve` could follow. It is not the file `b` is yet to become.
        (Ok(left), Err(_)) if !left.is_file() => {
            resolve(b)?;
            return Ok(false);
        }
        _ => {}
    }
    fn resolve(path: &Path) -> std::io::Result<PathBuf> {
        match fs::canonicalize(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // A dangling output link could start resolving to the key
                // as soon as key generation creates it.
                reject_symlink(path);
                let name = path.file_name().ok_or(e)?;
                let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
                Ok(fs::canonicalize(parent.unwrap_or(Path::new(".")))?.join(name))
            }
            result => result,
        }
    }
    let a = resolve(a)?;
    let b = resolve(b)?;
    if a == b {
        return Ok(true);
    }
    #[cfg(windows)]
    if a.is_file() && b.is_file() {
        use std::os::windows::fs::OpenOptionsExt;
        // Windows canonical paths do not collapse hard links. Hold a read
        // handle that excludes writers and probe the destination WITHOUT
        // truncation. A conflicting writer cannot safely be used either.
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_DELETE: u32 = 4;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let _key = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .open(a)?;
        if let Err(err) = fs::OpenOptions::new().write(true).open(b) {
            if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                return Err(std::io::Error::new(
                    err.kind(),
                    "same file or conflicting file access",
                ));
            }
            return Err(err);
        }
    }
    Ok(false)
}

/// Check before signing, especially before a stateful key advances. Public
/// outputs may otherwise truncate the key that produced them.
pub(crate) fn protect_key_file(key: &Path, out: Option<&str>) {
    let Some(out) = out.filter(|p| *p != "-") else {
        return;
    };
    if key == Path::new("-") {
        return;
    }
    let same = same_destination(key, Path::new(out))
        .unwrap_or_else(|e| die(format!("cannot compare {} and {out}: {e}", key.display())));
    if same {
        die(format!(
            "refusing to overwrite {} with output {out}: same file",
            key.display()
        ));
    }
}

/// Unlike an input and an output, two output flags cannot both use `-`.
pub(crate) fn require_distinct_outputs(a: &str, b: &str) {
    if a == "-" && b == "-" {
        die("cannot write both outputs to stdout");
    }
    protect_key_file(Path::new(a), Some(b));
}

/// Recheck earlier outputs before a truncating write. A case-insensitive
/// filesystem may treat two fresh names as aliases once one exists.
pub(crate) fn write_paired_output(previous: &[&str], out: &str, data: &[u8]) {
    for path in previous {
        require_distinct_outputs(path, out);
    }
    write_output(Some(out), data);
}

/// Writes `data` to `path` if `Some` and not `"-"`, otherwise to stdout.
pub(crate) fn write_output(path: Option<&str>, data: &[u8]) {
    write_output_with_mode(path, data, /* private = */ false)
}

/// Like [`write_output`] but with explicit secrecy hinting:
///   * `private = true` → on Unix, opens with mode `0o600` and `create_new`
///     so an existing file at `path` is NOT silently overwritten (a typo
///     would otherwise destroy a CA key). Pass `--force` upstream to allow
///     overwrite (the caller deletes the file first).
///   * `private = false` → behaves like `std::fs::write` (mode 0o644 with
///     the usual umask, truncate-on-overwrite).
pub(crate) fn write_output_with_mode(path: Option<&str>, data: &[u8], private: bool) {
    with_output(path, private, |w| w.write_all(data));
}

pub(crate) fn with_output(
    path: Option<&str>,
    private: bool,
    emit: impl FnOnce(&mut dyn Write) -> std::io::Result<()>,
) {
    match path {
        Some(p) if p != "-" => {
            let mut file = if private {
                create_private_file(p)
            } else {
                std::fs::File::create(p).unwrap_or_else(|e| die(format!("cannot write {p}: {e}")))
            };
            emit(&mut file)
                .and_then(|()| file.flush())
                .unwrap_or_else(|e| die(format!("cannot write {p}: {e}")));
        }
        _ => {
            if private && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                die(
                    "refusing to write secret bytes (key material or decrypted plaintext) \
                     to a terminal — pass `-out PATH` \
                     or redirect stdout to a file",
                );
            }
            // Stdout is line-buffered. A short binary write can succeed
            // even when the device rejects the final flush.
            let mut stdout = std::io::stdout().lock();
            emit(&mut stdout)
                .and_then(|()| stdout.flush())
                .unwrap_or_else(|e| die(format!("cannot write stdout: {e}")));
        }
    }
}

/// Opens `path` with `create_new` and Unix mode 0o600.
pub(crate) fn create_private_file(path: &str) -> std::fs::File {
    use std::fs::OpenOptions;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path).unwrap_or_else(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            die(format!(
                "refusing to overwrite existing file {path} (choose a new output path)"
            ));
        }
        die(format!("cannot create {path}: {e}"));
    })
}

/// Creates `path` fresh with the explicit Unix `mode` and writes `data`.
///
/// The open uses `create_new` (`O_CREAT | O_EXCL`), which the kernel refuses
/// when *anything* already exists at the path — including a symbolic link,
/// even a dangling one. That is what stops an attacker who can pre-plant
/// `DIR/serial` (or any other CA state file) as a symlink from redirecting
/// our write into an arbitrary file. Use this for every first-creation of a
/// CA state file; use [`atomic_overwrite`] when a legitimate rewrite of an
/// existing file is needed.
pub(crate) fn write_new_file(path: &std::path::Path, data: &[u8], mode: u32) {
    use std::fs::OpenOptions;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(not(unix))]
    let _ = mode;

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(mode);
    let mut f = opts.open(path).unwrap_or_else(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            die(format!(
                "refusing to overwrite existing file {} (delete it first)",
                path.display()
            ));
        }
        die(format!("cannot create {}: {e}", path.display()));
    });
    f.write_all(data)
        .unwrap_or_else(|e| die(format!("cannot write {}: {e}", path.display())));
}

/// Dies when `path` exists and is a symbolic link.
///
/// `create_new` (see [`write_new_file`]) and the rename in
/// [`atomic_overwrite`] already refuse to *follow* a link, but an append-mode
/// open has no such protection — `OpenOptions::append` follows a symlink and
/// would extend whatever it points at. The append-style ledgers therefore
/// screen the path first.
pub(crate) fn reject_symlink(path: &std::path::Path) {
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() => die(format!(
            "refusing to write through the symbolic link {} — remove it first",
            path.display()
        )),
        _ => {}
    }
}

/// The platform's `O_NOFOLLOW` open flag, or `None` where its value is not
/// known here (the caller then relies on [`reject_symlink`] alone). Kept as
/// literals so the CLI stays free of a `libc` dependency; the values are the
/// kernels' ABI constants, which do not change. Same table as the library's
/// `tls::keylog`, which does not export its own.
///
/// On Linux the value depends on the architecture, and a wrong one is not
/// harmless: where `O_NOFOLLOW` is 0o100000, the 0o400000 of the others is
/// `O_LARGEFILE` or `O_DIRECT`, so the open would quietly follow links.
#[cfg(unix)]
fn o_nofollow() -> Option<i32> {
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    if linux
        && cfg!(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    {
        Some(0o100000)
    } else if linux
        && cfg!(any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "s390x",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "mips32r6",
            target_arch = "mips64r6",
            target_arch = "sparc",
            target_arch = "sparc64",
            target_arch = "csky",
            target_arch = "hexagon"
        ))
        || cfg!(any(target_os = "solaris", target_os = "illumos"))
    {
        Some(0o400000)
    } else if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )) {
        Some(0x0100)
    } else {
        None
    }
}

/// Opens `path` with `opts` while refusing to write through a symbolic link.
///
/// [`reject_symlink`] alone is a check-then-use race: an attacker who can
/// swap the path between the `lstat` and the `open` still gets the write
/// redirected. So on the Unix platforms whose `O_NOFOLLOW` value is known
/// the flag is passed to the kernel (the open itself fails with `ELOOP` on a
/// link), and afterwards the *opened* descriptor is checked to be a regular
/// file — which also catches a FIFO or device planted at the path. The
/// pre-check stays as the portable first line and for clearer diagnostics.
pub(crate) fn open_nofollow(
    opts: &mut std::fs::OpenOptions,
    path: &std::path::Path,
) -> std::io::Result<std::fs::File> {
    reject_symlink(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(flag) = o_nofollow() {
            opts.custom_flags(flag);
        }
    }
    let f = opts.open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(std::io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(f)
}

/// Atomically replaces `path`'s contents with `data` (write a sibling temp
/// file, fsync, rename over the original, then fsync the containing
/// directory). The temp file is created with the explicit Unix `mode`.
///
/// The rename replaces the *directory entry*, so a symbolic link sitting at
/// `path` is overwritten rather than written through, and a reader never
/// observes a half-written file. Dies on any I/O failure — callers use this
/// where a torn or lost write would break a security invariant (an advanced
/// one-time-signature key, a CA serial counter, a regenerated CRL).
pub(crate) fn atomic_overwrite(path: &std::path::Path, data: &[u8], mode: u32) {
    let display = path.display().to_string();
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    {
        use std::fs::OpenOptions;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(not(unix))]
        let _ = mode;
        let mut opts = OpenOptions::new();
        // `create_new` refuses to clobber a pre-existing file or symlink at the
        // temp path (defense in depth). If a stale temp survives a previous
        // crashed run we remove it once and retry, then fail hard.
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(mode);
        let mut f = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::fs::remove_file(&tmp).unwrap_or_else(|e| {
                    die(format!(
                        "cannot remove stale temp file {}: {e}",
                        tmp.display()
                    ))
                });
                opts.open(&tmp)
                    .unwrap_or_else(|e| die(format!("cannot create {}: {e}", tmp.display())))
            }
            Err(e) => die(format!("cannot create temp file {}: {e}", tmp.display())),
        };
        f.write_all(data)
            .unwrap_or_else(|e| die(format!("cannot write {}: {e}", tmp.display())));
        f.sync_all()
            .unwrap_or_else(|e| die(format!("cannot fsync {}: {e}", tmp.display())));
    }
    std::fs::rename(&tmp, path).unwrap_or_else(|e| {
        let _ = std::fs::remove_file(&tmp);
        die(format!("cannot atomically replace {display}: {e}"))
    });
    // rename(2) only becomes durable once the containing directory's entry
    // reaches disk. Without an fsync of the directory, a power loss after the
    // caller has acted on the write (emitted a signature, handed out a serial)
    // can roll the file back to its previous contents.
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    #[cfg(unix)]
    {
        // On Unix a directory can be opened read-only and fsync'd. This must
        // succeed: dying here keeps the "no signature unless the advanced key
        // is durable" contract the stateful-signature path depends on.
        let d = std::fs::File::open(dir).unwrap_or_else(|e| {
            die(format!(
                "cannot open directory {} to fsync rename: {e}",
                dir.display()
            ))
        });
        d.sync_all().unwrap_or_else(|e| {
            die(format!(
                "cannot fsync directory {} after rename: {e}",
                dir.display()
            ))
        });
    }
    #[cfg(not(unix))]
    {
        // Windows cannot fsync a directory through std (opening a directory
        // requires FILE_FLAG_BACKUP_SEMANTICS, and FlushFileBuffers on a
        // directory handle is not supported). Best-effort only; NTFS metadata
        // journaling gives the rename reasonable ordering guarantees.
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

/// Decodes a hex string (any case, ASCII whitespace ignored). Returns `None`
/// on a non-hex character or odd length.
pub(crate) fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.as_bytes().iter().any(u8::is_ascii_whitespace) {
        let digits = purecrypto::zeroize::Zeroizing::new(
            s.bytes()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<Vec<_>>(),
        );
        purecrypto::hex::decode(digits.as_slice()).ok()
    } else {
        purecrypto::hex::decode(s).ok()
    }
}

/// Parses a CLI flag value as hex bytes, exiting with an error message
/// referencing the flag if invalid (see [`hex_flag_error`]).
pub(crate) fn parse_hex_flag(value: &str, flag: &str) -> Vec<u8> {
    from_hex(value).unwrap_or_else(|| die(hex_flag_error(value, flag)))
}

/// Says what is wrong with a `value` that [`from_hex`] refused, without
/// quoting any of it: `flag` may be `-key` or `-psk`, and stderr tends to
/// end up in logs that outlive the process and have more readers.
fn hex_flag_error(value: &str, flag: &str) -> String {
    let bad = value
        .chars()
        .position(|c| !c.is_ascii_hexdigit() && !c.is_ascii_whitespace());
    let what = match bad {
        Some(i) => format!(
            "character {} of {} is not a hex digit",
            i + 1,
            value.chars().count()
        ),
        None => format!(
            "odd number of hex digits ({})",
            value.bytes().filter(u8::is_ascii_hexdigit).count()
        ),
    };
    format!("invalid hex value for {flag}: {what}")
}

/// The `-cid HEX` / `-cid_len N` options of `s_client` / `s_server`
/// (RFC 9146 connection IDs, DTLS only): the connection ID this side wants
/// to receive under, or `None` when neither is given. `-cid ""` asks for a
/// zero-length one (this side sends with the peer's CID but receives none).
pub(crate) fn dtls_cid_option(args: &Args, is_dtls: bool) -> Option<purecrypto::tls::ConnectionId> {
    let cid = args.value("-cid");
    let len = args.value("-cid_len");
    if (cid.is_some() || len.is_some()) && !is_dtls {
        die("-cid / -cid_len are DTLS options (RFC 9146 connection IDs)");
    }
    match (cid, len) {
        (Some(_), Some(_)) => die("-cid and -cid_len are mutually exclusive"),
        (Some(hex), None) => Some(purecrypto::tls::ConnectionId::Fixed(parse_hex_flag(
            hex, "-cid",
        ))),
        (None, Some(n)) => {
            let n = parse_usize_flag(n, "-cid_len");
            if n == 0 || n > purecrypto::dtls::MAX_LOCAL_CID_LEN {
                die(format!(
                    "-cid_len must be 1..={} (use -cid \"\" for a zero-length connection ID)",
                    purecrypto::dtls::MAX_LOCAL_CID_LEN
                ));
            }
            Some(purecrypto::tls::ConnectionId::Random(n))
        }
        (None, None) => None,
    }
}

/// Applies a [`dtls_cid_option`] to a config builder.
pub(crate) fn apply_dtls_cid(
    builder: purecrypto::tls::ConfigBuilder,
    cid: Option<purecrypto::tls::ConnectionId>,
) -> purecrypto::tls::ConfigBuilder {
    match cid {
        Some(purecrypto::tls::ConnectionId::Fixed(v)) => {
            if v.len() > purecrypto::dtls::MAX_LOCAL_CID_LEN {
                die(format!(
                    "-cid is at most {} bytes",
                    purecrypto::dtls::MAX_LOCAL_CID_LEN
                ));
            }
            builder.connection_id(v)
        }
        Some(purecrypto::tls::ConnectionId::Random(n)) => builder.connection_id_len(n),
        _ => builder,
    }
}

/// Overwrites `buf` with zeros through the library's volatile-backed
/// [`purecrypto::zeroize::Zeroize`]. Used after parsing a hex-encoded secret
/// off argv (or out of a file) into a `Vec<u8>` we no longer need — the
/// `Vec`'s heap allocation is dropped immediately after, but at least the
/// bytes are wiped before the allocator can hand the chunk back out.
pub(crate) fn zero_buf(buf: &mut [u8]) {
    purecrypto::zeroize::Zeroize::zeroize(buf);
}

/// The warning every subcommand prints when a secret is taken off argv:
/// the command line of a running process is readable by every other user
/// (`/proc/<pid>/cmdline`, `ps`), and shells keep it in their history.
/// `flag` is the offending flag as typed (`-psk HEX`), `what` the secret
/// (`the PSK`) and `instead` the file/env form to use (`-psk_file FILE`).
pub(crate) fn warn_argv_secret(flag: &str, what: &str, instead: &str) {
    eprintln!(
        "purecrypto: warning: {flag} exposes {what} via /proc/<pid>/cmdline; prefer {instead}"
    );
}

/// Reads a secret that an argv flag took as hex from a file instead: the
/// file holds either the same hex digits (whitespace ignored) or the raw
/// bytes. It is hex when it decodes as such — a raw key whose every byte
/// happens to be an ASCII hex digit (with an even count) is misread, which
/// is astronomically unlikely for a random key and avoidable by writing the
/// key as hex. Same permission warning and `-` (stdin) handling as
/// [`read_secret_file`]; the caller [`zero_buf`]s the result.
pub(crate) fn read_secret_file_hex_or_raw(path: &str, flag: &str) -> Vec<u8> {
    let mut raw = read_secret_file(path);
    let text = core::str::from_utf8(&raw).ok().map(str::trim);
    let decoded = match text {
        Some(t) if !t.is_empty() => from_hex(t),
        _ => None,
    };
    let out = match decoded {
        Some(bytes) => bytes,
        None => raw.clone(),
    };
    zero_buf(&mut raw);
    if out.is_empty() {
        die(format!("{flag}: {path} is empty"));
    }
    out
}

/// Reads raw bytes from `path` (no hex decoding). Use this for `-*file`
/// flags that carry secret material — the caller is responsible for
/// [`zero_buf`]-ing the result once it's no longer needed. `-` reads stdin
/// (see [`read_stdin_once`]).
///
/// Also runs the same group/world-readable warning that
/// [`warn_if_world_readable_key`] does, since key files are exactly the
/// kind of thing that should not be `0o644`. Non-secret inputs (AAD, a
/// peer's public key, a certificate) belong in [`read_input`] instead.
pub(crate) fn read_secret_file(path: &str) -> Vec<u8> {
    if path == "-" {
        return read_stdin_once();
    }
    warn_if_world_readable_key(path);
    std::fs::read(path).unwrap_or_else(|e| die(format!("cannot read {path}: {e}")))
}

/// Refuses positional arguments beyond the `allowed` a subcommand takes.
/// Extra positionals used to be silently ignored, so `hash sha256 a b`
/// hashed `a` alone with exit 0 and a misplaced flag value vanished.
pub(crate) fn reject_extra_positionals(pos: &[&str], allowed: usize) {
    if pos.len() > allowed {
        die(format!(
            "unexpected argument(s): {} (run the command without arguments for its usage)",
            pos[allowed..].join(" ")
        ));
    }
}

/// Largest `-mtu` the (D)TLS tools accept: a UDP datagram cannot exceed
/// 65535 bytes, and the receive buffers are sized from this value
/// (`mtu + 256`), so an absurd one must not overflow or exhaust memory.
pub(crate) const MAX_MTU: usize = 65535;

/// Parses `-mtu N` (default 1200), refusing 0 and anything above
/// [`MAX_MTU`].
pub(crate) fn parse_mtu_flag(args: &Args) -> usize {
    args.value("-mtu")
        .unwrap_or("1200")
        .parse()
        .ok()
        .filter(|n| (1..=MAX_MTU).contains(n))
        .unwrap_or_else(|| die(format!("-mtu expects a number in 1..={MAX_MTU}")))
}

/// Parses a positive integer from a CLI flag.
pub(crate) fn parse_u32_flag(value: &str, flag: &str) -> u32 {
    value
        .parse::<u32>()
        .unwrap_or_else(|_| die(format!("invalid integer for {flag}: {value}")))
}

/// Parses a positive `usize` from a CLI flag.
pub(crate) fn parse_usize_flag(value: &str, flag: &str) -> usize {
    value
        .parse::<usize>()
        .unwrap_or_else(|_| die(format!("invalid integer for {flag}: {value}")))
}

/// Parses a comma-separated `-alpn` value into a list of protocol identifiers.
/// Shared by the TLS and QUIC client/server drivers.
pub(crate) fn parse_alpn(s: &str) -> Vec<Vec<u8>> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| p.as_bytes().to_vec())
        .collect()
}

/// The diagnostic for a `ConfigBuilder::try_identity` failure: names both
/// files and says plainly when the key belongs to a different pair. Shared by
/// `s_server`, `s_client` (mTLS) and the QUIC driver.
pub(crate) fn identity_error(cert_path: &str, key_path: &str, e: purecrypto::tls::Error) -> String {
    match e {
        purecrypto::tls::Error::IdentityKeyMismatch => format!(
            "private key {key_path} does not match the certificate in {cert_path} \
             (its public key differs from the leaf's SubjectPublicKeyInfo)"
        ),
        other => format!("cannot use {cert_path} + {key_path} as an identity: {other}"),
    }
}

/// Opens `path` as the destination for an NSS `SSLKEYLOGFILE` dump. Unix mode
/// `0o600`, append-only — multiple connections in the same process append to
/// the same file. Shared by the TLS and QUIC drivers.
///
/// The file receives every traffic secret of the session, so the opening is
/// left to the library's [`purecrypto::tls::file_keylog`]: no symlink is
/// followed, only a regular file will do, and on Unix a pre-existing one must
/// belong to this user and have no second hard link — whoever owns a planted
/// file can read it whatever its mode. The library then tightens the mode of
/// a group- or world-accessible file; this tool keeps refusing such a file,
/// since somebody may already hold it open.
pub(crate) fn open_keylog(path: &str) -> std::sync::Arc<dyn purecrypto::tls::KeyLog> {
    #[cfg(unix)]
    if let Ok(md) = std::fs::symlink_metadata(path)
        && md.is_file()
    {
        use std::os::unix::fs::MetadataExt;
        let mode = md.mode() & 0o777;
        if mode & 0o077 != 0 {
            die(format!(
                "refusing to write TLS secrets to {path}: it is group/other-accessible \
                 (mode {mode:o}); `chmod 600 {path}` or point -keylogfile at a new file"
            ));
        }
    }
    purecrypto::tls::file_keylog(Path::new(path))
        .unwrap_or_else(|e| die(format!("cannot open keylog {path}: {e}")))
}

/// Parses a TLS named-group name as `-prefer-group` / `-key-shares` take
/// it; `flag` names the option in the error message.
pub(crate) fn parse_group(name: &str, flag: &str) -> purecrypto::tls::NamedGroup {
    use purecrypto::tls::NamedGroup;
    // The IANA names (any case), plus the `P-256` / `p256` / `prime256v1`
    // spellings `openssl -groups` also takes.
    let canonical = match name.to_ascii_lowercase().as_str() {
        "p-256" | "p256" | "prime256v1" => "secp256r1",
        "p-384" | "p384" => "secp384r1",
        "p-521" | "p521" => "secp521r1",
        _ => name,
    };
    NamedGroup::from_name(canonical).unwrap_or_else(|| {
        let known: Vec<&str> = NamedGroup::ALL
            .iter()
            .chain(&NamedGroup::FFDHE)
            .map(|g| g.name())
            .collect();
        die(format!(
            "{flag}: unknown group '{name}' ({})",
            known.join(", ")
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(tokens: &[&str], value_flags: &[&str]) -> Args {
        Args::classify(
            tokens.iter().map(|s| s.to_string()).collect(),
            value_flags,
            &["-binary", "-insecure", "-ca", "-dtls1_2", "-quic", "-text"],
        )
        .unwrap_or_else(|e| panic!("classify failed: {e}"))
    }

    /// The `O_NOFOLLOW` value is the kernel's for this target: on its own,
    /// without the `reject_symlink` pre-check, it makes opening a link fail.
    /// The arm / aarch64 / powerpc Linux builds once used the x86 value,
    /// which opens straight through the link there.
    #[cfg(unix)]
    #[test]
    fn o_nofollow_flag_refuses_links_by_itself() {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        assert!(o_nofollow().is_some());
        let Some(flag) = o_nofollow() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("pc_cli_o_nofollow_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, b"").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let open = |p: &std::path::Path| {
            std::fs::OpenOptions::new()
                .append(true)
                .custom_flags(flag)
                .open(p)
        };
        assert!(open(&target).is_ok(), "a regular file opens");
        assert!(open(&link).is_err(), "O_NOFOLLOW must refuse the link");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A token in a value position is that flag's value and nothing else:
    /// `-cn -ca` must not also set `-ca`, and `-servername -insecure` must
    /// not also disable verification.
    #[test]
    fn a_flags_value_is_never_matched_as_a_flag() {
        let a = args(
            &["-dir", "CA", "-pubkey", "k.pub", "-cn", "-ca"],
            &["-dir", "-pubkey", "-cn"],
        );
        assert_eq!(a.value("-cn"), Some("-ca"));
        assert!(!a.flag("-ca") && !a.flag("--ca"));
        assert_eq!(a.last_pos("-ca"), None);
        assert!(a.positionals().is_empty());

        let a = args(
            &["-connect", "h:443", "-servername", "-insecure"],
            &["-connect", "-servername", "-alpn"],
        );
        assert_eq!(a.value("-servername"), Some("-insecure"));
        assert!(!a.flag("-insecure") && !a.flag("--insecure"));
        let a = args(
            &["-connect", "h:443", "-alpn", "--insecure"],
            &["-connect", "-servername", "-alpn"],
        );
        assert_eq!(a.value("-alpn"), Some("--insecure"));
        assert!(!a.flag("-insecure"));
        // …while the flag proper still works, in either spelling.
        let a = args(
            &["-connect", "h:443", "--insecure"],
            &["-connect", "-servername", "-alpn"],
        );
        assert!(a.flag("-insecure"));
        assert_eq!(a.last_pos("-insecure"), Some(2));
    }

    /// A value that spells another value flag is still a value: it does not
    /// start a second flag and steal the following token.
    #[test]
    fn a_flags_value_is_never_matched_as_a_value_flag() {
        let a = args(&["-cn", "-out", "-out", "x.pem"], &["-cn", "-out"]);
        assert_eq!(a.value("-cn"), Some("-out"));
        assert_eq!(a.value("-out"), Some("x.pem"));
        // The protocol picker must not see a version flag in a value.
        let a = args(&["-dtls1_2", "-servername", "-quic"], &["-servername"]);
        assert_eq!(a.last_pos("-quic"), None);
        assert_eq!(a.last_pos("-dtls1_2"), Some(0));
    }

    #[test]
    fn terminal_safe_escapes_control_characters() {
        assert_eq!(terminal_safe("my key"), "my key");
        assert_eq!(terminal_safe("Bj\u{f6}rn"), "Bj\u{f6}rn");
        // Quotes are harmless and common in names; a backslash is doubled
        // so the escapes stay unambiguous.
        assert_eq!(terminal_safe("O=Bob's \"Bakery\""), "O=Bob's \"Bakery\"");
        assert_eq!(terminal_safe("a\\'b"), "a\\\\'b");
        let hostile = "x\u{1b}]0;pwned\u{7}\r\nfriendly name: forged";
        let out = terminal_safe(hostile);
        assert!(
            !out.chars().any(|c| c.is_control()),
            "control character survived: {out:?}"
        );
        assert_eq!(out, "x\\u{1b}]0;pwned\\u{7}\\r\\nfriendly name: forged");
        // Bidirectional overrides and other invisible format characters too.
        assert_eq!(
            terminal_safe("a\u{202e}b\u{200b}c"),
            "a\\u{202e}b\\u{200b}c"
        );
        assert_eq!(terminal_safe("\u{9b}31m"), "\\u{9b}31m"); // C1 CSI
    }

    /// The message locates the mistake and quotes none of the value.
    #[test]
    fn hex_flag_errors_do_not_quote_the_value() {
        for (value, what) in [
            ("00ffzz11", "character 5 of 8 is not a hex digit"),
            ("q83vEjRWeJA=", "character 1 of 12 is not a hex digit"),
            ("00 ff\u{e9}", "character 6 of 6 is not a hex digit"),
            ("00 ff f", "odd number of hex digits (5)"),
        ] {
            assert!(from_hex(value).is_none(), "{value}");
            assert_eq!(
                hex_flag_error(value, "-key"),
                format!("invalid hex value for -key: {what}")
            );
        }
    }

    #[test]
    fn positionals_skip_flags_and_values() {
        let a = args(&["sha256", "-out", "o", "-binary", "file", "-"], &["-out"]);
        assert_eq!(a.positionals(), ["sha256", "file", "-"]);
        assert!(a.flag("--binary"));
        assert_eq!(a.value("--out"), Some("o"));
    }

    #[test]
    fn double_dash_ends_the_options() {
        let a = args(&["-binary", "--", "-out", "-x"], &["-out"]);
        assert!(a.flag("-binary"));
        assert_eq!(a.value("-out"), None);
        assert!(!a.flag("-x"));
        assert_eq!(a.positionals(), ["-out", "-x"]);
        // As a value, `--` is just a value.
        let a = args(&["-cn", "--", "-ca"], &["-cn"]);
        assert_eq!(a.value("-cn"), Some("--"));
        assert!(a.flag("-ca"));
    }

    #[test]
    fn attached_values() {
        let a = args(
            &["-cn=-ca", "--out=a=b", "-pkeyopt", "x:1", "-pkeyopt=y:2"],
            &["-cn", "-out", "-pkeyopt"],
        );
        assert_eq!(a.value("-cn"), Some("-ca"));
        assert_eq!(a.value("-out"), Some("a=b"));
        assert_eq!(a.values("-pkeyopt"), ["x:1", "y:2"]);
        assert!(!a.flag("-ca"));
        for bad in ["-text=1", "--binarry", "---text"] {
            assert!(Args::classify(vec![bad.into()], &[], &["-text"]).is_err());
        }
        assert!(a.positionals().is_empty());
    }

    /// `first_given` sees a flag in every spelling and form, and never a
    /// flag's value or a positional.
    #[test]
    fn first_given_finds_flags_only() {
        let a = args(
            &["-cn", "-quic", "--out=x", "-text", "--", "-binary"],
            &["-cn", "-out"],
        );
        assert_eq!(a.first_given(&["-quic", "-binary"]), None);
        assert_eq!(a.first_given(&["-text", "-out"]), Some("--out"));
        assert_eq!(a.first_given(&["--text"]), Some("-text"));
        assert_eq!(a.first_given(&["-ca", "-cn"]), Some("-cn"));
        assert_eq!(a.first_given(&[]), None);
    }

    #[test]
    fn missing_value_is_an_error() {
        let r = Args::classify(vec!["4".into(), "--out".into()], &["-out"], &[]);
        assert_eq!(r.err().as_deref(), Some("missing value for --out"));
    }

    /// `-groups` / `-key-shares` take the RFC 7919 FFDHE groups by their
    /// OpenSSL names (any case), as the interop matrix passes them, even
    /// though `NamedGroup::ALL` (the default offer) leaves them out.
    #[test]
    fn parse_group_takes_the_ffdhe_names() {
        use purecrypto::tls::NamedGroup;
        let cases = [
            ("ffdhe2048", NamedGroup::Ffdhe2048),
            ("ffdhe3072", NamedGroup::Ffdhe3072),
            ("ffdhe4096", NamedGroup::Ffdhe4096),
            ("ffdhe6144", NamedGroup::Ffdhe6144),
            ("FFDHE8192", NamedGroup::Ffdhe8192),
        ];
        for (name, group) in cases {
            assert_eq!(parse_group(name, "-groups"), group, "{name}");
        }
        assert_eq!(
            crate::tlsinfo::parse_groups("x25519:ffdhe2048", "-groups"),
            [NamedGroup::X25519, NamedGroup::Ffdhe2048]
        );
    }

    /// The accessors refuse an undeclared view and a flag asked for in the
    /// wrong role, so a subcommand cannot forget to declare a value flag.
    #[test]
    fn undeclared_use_is_refused() {
        let raw = Args::new(vec!["-cn".into(), "x".into()]);
        assert!(raw.misuse("-cn", true).is_some());
        assert!(raw.misuse("-ca", false).is_some());
        let a = args(&["-cn", "x"], &["-cn"]);
        assert!(a.misuse("-cn", true).is_none());
        assert!(a.misuse("--cn", true).is_none());
        assert!(a.misuse("-ca", false).is_none());
        assert!(
            a.misuse("-subj", true).is_some(),
            "value() of an undeclared flag"
        );
        assert!(a.misuse("-cn", false).is_some(), "flag() of a value flag");
        // `with_prefix` hands back an undeclared view.
        assert!(a.with_prefix(&["-quic"]).misuse("-quic", false).is_some());
    }
}
