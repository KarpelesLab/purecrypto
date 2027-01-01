//! `purecrypto pkeyutl` — generic asymmetric encrypt/decrypt/sign/verify.

use crate::util::{
    Args, SentinelLock, die, read_input, read_secret_file, reject_extra_positionals, write_output,
    write_output_with_mode,
};
use purecrypto::dispatch_digest;
use purecrypto::ec::sm2::DEFAULT_ID;
use purecrypto::ec::{BoxedEcdsaPrivateKey, Sm2PrivateKey, Sm2PublicKey};
use purecrypto::hash::HashAlgorithm;
use purecrypto::key::{
    self, Algorithm as KeyAlg, Hash as KeyHash, PrivateKey as KeyPriv, SigEncoding, SignParams,
};
use purecrypto::lms::{Error as LmsError, HssPrivateKey, LmsPrivateKey};
use purecrypto::rng::OsRng;
use purecrypto::rsa::BoxedRsaPrivateKey;
use purecrypto::x509::AnyPublicKey;
use purecrypto::xmss::{XmssMtPrivateKey, XmssPrivateKey};
use purecrypto::zeroize::Zeroizing;

const USAGE: &str = "\
purecrypto pkeyutl <subcommand>

  encrypt -inkey FILE [-pubin] [-pkeyopt OPT] [-in FILE] [-out FILE]
  decrypt -inkey FILE          [-pkeyopt OPT] [-in FILE] [-out FILE]
  sign    -inkey FILE          [-pkeyopt OPT] -in FILE -out FILE
  verify  -inkey FILE [-pubin] [-pkeyopt OPT] -sigfile FILE -in FILE

-inkey - reads stdin, except for stateful signing (LMS/HSS/XMSS) which
must update a key file. -pubin requires a PUBLIC KEY (SPKI) PEM.

-pkeyopt options:
  rsa_padding_mode:oaep        OAEP encrypt/decrypt
  rsa_padding_mode:pkcs1       PKCS#1 v1.5 encrypt/decrypt / signature
  rsa_padding_mode:pss         RSA-PSS signature
  rsa_oaep_md:NAME             OAEP hash, any `purecrypto hash` name (default sha256)
  rsa_oaep_label:HEX           OAEP label (default empty)
  digest:sha224|sha256|sha384|sha512|sha1   RSA/ECDSA only (no SHA-1 with PSS)
  Defaults to sha384 for P-384, sha512 for P-521, sha256 otherwise.

SM2 (GB/T 32918 / RFC 8998): an SM2 key auto-routes to SM2-DSA (sign/verify,
DER Ecdsa-Sig-Value) and SM2-PKE (encrypt/decrypt). Use -id STR to override the
default signer identity (1234567812345678).";

#[derive(Default)]
struct Opts<'a> {
    padding: Option<&'a str>,
    oaep_md: Option<&'a str>,
    oaep_label: Option<Vec<u8>>,
    digest: Option<&'a str>,
    id: Option<&'a str>,
}

fn parse_opts<'a>(args: &'a Args, sub: &str) -> Opts<'a> {
    let mut opts = Opts {
        id: args.value("-id"),
        ..Opts::default()
    };
    for option in args.values("-pkeyopt") {
        let (k, v) = option
            .split_once(':')
            .unwrap_or_else(|| die("expected -pkeyopt key:value"));
        let duplicate = match k {
            "rsa_padding_mode" => opts.padding.replace(v).is_some(),
            "rsa_oaep_md" => opts.oaep_md.replace(v).is_some(),
            "rsa_oaep_label" => {
                let label =
                    crate::util::from_hex(v).unwrap_or_else(|| die("rsa_oaep_label must be hex"));
                opts.oaep_label.replace(label).is_some()
            }
            "digest" => opts.digest.replace(v).is_some(),
            other => die(format!("unknown -pkeyopt key: {other}")),
        };
        if duplicate {
            die(format!("duplicate -pkeyopt key: {k}"));
        }
    }

    let signing = matches!(sub, "sign" | "verify");
    if !signing && (opts.id.is_some() || opts.digest.is_some()) {
        die("digest and -id are only valid for sign and verify");
    }
    if (opts.oaep_md.is_some() || opts.oaep_label.is_some())
        && (signing || opts.padding != Some("oaep"))
    {
        die("rsa_oaep_md and rsa_oaep_label require rsa_padding_mode:oaep for encrypt or decrypt");
    }
    opts
}

impl Opts<'_> {
    // Stateful signatures and SM2 encryption have no tunable options.
    fn require_none(&self, algorithm: &str) {
        if self.padding.is_some() || self.digest.is_some() || self.id.is_some() {
            die(format!("{algorithm} does not accept -pkeyopt or -id"));
        }
    }
}

// The RSA-2048 / -3072 / -4096 variant dominates the enum size, but the value
// is short-lived inside `pkeyutl` — boxing every arm would be ceremony for no
// real benefit. (See the matching pattern in `pkey.rs`.)
//
// `encrypt`/`decrypt` only operate on RSA and SM2 keys (the only schemes with a
// public-key encryption mode), so this loader recognizes just those two. The
// `sign`/`verify` paths load keys through the unified `key::PrivateKey` facade
// instead (see `load_priv_dyn`).
#[allow(clippy::large_enum_variant)]
enum PrivKey {
    Rsa(BoxedRsaPrivateKey),
    Sm2(Sm2PrivateKey),
}

fn load_priv(path: &str) -> PrivKey {
    load_priv_bytes(&Zeroizing::new(read_secret_file(path)))
}

/// [`load_priv`] over key bytes already read (so `-inkey -` is read once).
fn load_priv_bytes(raw: &[u8]) -> PrivKey {
    let pem = core::str::from_utf8(raw).unwrap_or_else(|_| die("key file is not UTF-8 PEM"));
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs1_pem(pem) {
        return PrivKey::Rsa(k);
    }
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs8_pem(pem) {
        return PrivKey::Rsa(k);
    }
    // SM2 keys share the SEC1 `EC PRIVATE KEY` PEM label with ECDSA keys; the
    // SM2 parser rejects every non-SM2 curve, routing SM2 to SM2-PKE.
    if let Ok(k) = Sm2PrivateKey::from_sec1_pem(pem) {
        return PrivKey::Sm2(k);
    }
    die(
        "unrecognized private key for encrypt/decrypt (expected RSA PKCS#1/PKCS#8 or SM2 SEC1 PEM)",
    );
}

/// Loads a private key as a boxed unified [`key::PrivateKey`] trait object for
/// the `sign` path. The format-specific parsers the generic PKCS#8 decoder does
/// not cover are tried first: PKCS#1 (`RSA PRIVATE KEY`), SM2 SEC1 (routed to
/// SM2-DSA rather than ECDSA-over-the-SM2-curve), and plain ECDSA SEC1; the
/// generic decoder then covers Ed25519/Ed448/ML-DSA/SLH-DSA and PKCS#8
/// RSA/ECDSA.
fn load_priv_dyn(raw: &[u8]) -> Box<dyn KeyPriv> {
    let pem = core::str::from_utf8(raw).unwrap_or_else(|_| die("key file is not UTF-8 PEM"));
    if let Ok(k) = BoxedRsaPrivateKey::from_pkcs1_pem(pem) {
        return Box::new(k);
    }
    if let Ok(k) = Sm2PrivateKey::from_sec1_pem(pem) {
        return Box::new(k);
    }
    if let Ok(k) = BoxedEcdsaPrivateKey::from_sec1_pem(pem) {
        return Box::new(k);
    }
    if let Ok(k) = key::private_key_from_pkcs8_pem(pem) {
        return k;
    }
    die("unrecognized private key (expected RSA PKCS#1, EC SEC1, or PKCS#8 PEM)");
}

/// The OAEP digest named by `-pkeyopt rsa_oaep_md:` (default SHA-256),
/// resolved through the shared `hash::HashAlgorithm` name table.
fn oaep_md(opts: &Opts<'_>) -> HashAlgorithm {
    let md = opts.oaep_md.unwrap_or("sha256");
    HashAlgorithm::from_name(md).unwrap_or_else(|| die(format!("unsupported rsa_oaep_md: {md}")))
}

/// The RSA and ECDSA digest choices supported by the key facade.
fn signature_digest(name: &str, pss: bool, warn_sha1: bool) -> KeyHash {
    match KeyHash::from_name(name) {
        Some(h @ (KeyHash::Sha224 | KeyHash::Sha256 | KeyHash::Sha384 | KeyHash::Sha512)) => h,
        Some(KeyHash::Sha1) if !pss => {
            if warn_sha1 {
                eprintln!(
                    "purecrypto: warning: digest:sha1 is collision-broken for \
                     signing; use digest:sha256 or stronger"
                );
            }
            KeyHash::Sha1
        }
        _ if pss => die(format!("unsupported RSA-PSS digest: {name}")),
        _ => die(format!("unsupported signature digest: {name}")),
    }
}

/// Apply the same digest, padding and encoding choices to both operations.
/// Explicit options take precedence over curve defaults.
fn build_params<'a>(alg: KeyAlg, opts: &Opts<'a>, warn_sha1: bool) -> SignParams<'a> {
    if alg != KeyAlg::Rsa && opts.padding.is_some() {
        die("rsa_padding_mode requires an RSA key");
    }
    if alg != KeyAlg::Sm2 && opts.id.is_some() {
        die("-id requires an SM2 key");
    }
    let p = SignParams::new();
    match alg {
        KeyAlg::Rsa => {
            let pss = match opts.padding {
                Some("pss") => true,
                None | Some("pkcs1") => false,
                Some(other) => die(format!(
                    "unsupported rsa_padding_mode for sign/verify: {other}"
                )),
            };
            let hash = signature_digest(opts.digest.unwrap_or("sha256"), pss, warn_sha1);
            let p = p.hash(hash);
            if pss { p } else { p.pkcs1v15() }
        }
        KeyAlg::P256 | KeyAlg::Secp256k1 | KeyAlg::P384 | KeyAlg::P521 => {
            let default = match alg {
                KeyAlg::P384 => "sha384",
                KeyAlg::P521 => "sha512",
                _ => "sha256",
            };
            let hash = signature_digest(opts.digest.unwrap_or(default), false, warn_sha1);
            p.hash(hash).sig_encoding(SigEncoding::Der)
        }
        _ if opts.digest.is_some() => die("digest requires a supported ECDSA or RSA key"),
        KeyAlg::Sm2 => p
            .context(opts.id.map(str::as_bytes).unwrap_or(DEFAULT_ID))
            .sig_encoding(SigEncoding::Der),
        _ => p,
    }
}

// ---------------------------------------------------------------------------
// Stateful hash-based signatures (LMS / HSS / XMSS / XMSS^MT)
//
// These keys carry a one-time-key index that advances on every signature. The
// CLI stores the raw `to_bytes()` serialization (NOT PEM) — for LMS/HSS the
// cached form, `to_bytes_with_cache()`, since every `sign` is a fresh process
// and the plain form would make each one re-derive the whole tree first (a
// full key generation per signature: seconds for H15, minutes for H20). On
// `sign` we:
//   1. load the private key from the FILE (stdin is rejected — we must write
//      the advanced state back to a real path),
//   2. produce the signature (which advances the in-memory index),
//   3. ATOMICALLY rewrite the key file (temp + rename) with the advanced
//      serialization BEFORE emitting the signature, and
//   4. warn loudly on stderr that the key has advanced and the old copy must
//      never be reused.
// `verify` derives the public key from the same raw key file (deriving the
// public key does NOT advance state) and checks the signature.
// ---------------------------------------------------------------------------

/// A loaded stateful signing key, tagged by scheme.
enum StatefulKey {
    Lms(LmsPrivateKey),
    Hss(HssPrivateKey),
    Xmss(XmssPrivateKey),
    XmssMt(XmssMtPrivateKey),
}

/// Attempts to parse `raw` as one of the stateful private-key serializations.
/// The four `from_bytes` parsers are mutually exclusive (distinct magic /
/// length / typecode framing), so order is immaterial.
///
/// `None` means some other kind of key, for the caller to try its own parsers
/// on. A legacy LMS/HSS file that would take too long to load is not that:
/// calling it unrecognized would read as a damaged file to the owner of a
/// good key, so this dies with the actual reason.
fn parse_stateful(raw: &[u8]) -> Option<StatefulKey> {
    let lms_err = match LmsPrivateKey::from_bytes(raw) {
        Ok(k) => return Some(StatefulKey::Lms(k)),
        Err(e) => e,
    };
    let hss_err = match HssPrivateKey::from_bytes(raw) {
        Ok(k) => return Some(StatefulKey::Hss(k)),
        Err(e) => e,
    };
    if hss_err == LmsError::LegacyKeyTooTall {
        die(
            "this HSS private key is in a legacy file format, and its trees are too tall to \
             re-derive on every load. Convert it once with the purecrypto library \
             (HssPrivateKey::from_bytes_migrate_legacy, then to_bytes), use the converted \
             file, and never sign with the old one again",
        );
    }
    if lms_err == LmsError::LegacyKeyTooTall {
        die(
            "this LMS private key is in the legacy file format that does not store the tree \
             root, and its tree is too tall (over H15) to re-derive on load",
        );
    }
    if let Ok(k) = XmssPrivateKey::from_bytes(raw) {
        return Some(StatefulKey::Xmss(k));
    }
    if let Ok(k) = XmssMtPrivateKey::from_bytes(raw) {
        return Some(StatefulKey::XmssMt(k));
    }
    None
}

/// Atomically replaces the private-key file at `path` with `data`, mode 0o600.
/// Thin wrapper over the shared [`crate::util::atomic_overwrite`] helper — the
/// stateful-signature path must never emit a signature unless the advanced key
/// reached the disk durably.
fn atomic_overwrite(path: &std::path::Path, data: &[u8]) {
    crate::util::atomic_overwrite(path, data, 0o600);
}

/// Resolves `key_path` to the one file whose one-time-signature state this
/// invocation is allowed to advance, refusing every *aliasing* shape.
///
/// A stateful key's security rests on "one name, one state, one lock". Two
/// names for the same bytes break all three:
///
///   * a **symbolic link**: the read follows it, but
///     [`crate::util::atomic_overwrite`] renames over the *link's* directory
///     entry — so the advanced key lands in a brand-new regular file while
///     the link's old target keeps the state at the index we just used. The
///     next signature through the target reuses that one-time key, which for
///     LMS/XMSS is a total break of the key.
///   * a **hard link** (`nlink > 1` on Unix): both names are one inode, but
///     the [`SentinelLock`] is `{path}.lock`, so the two names take two
///     different locks and the serialization that stops two concurrent
///     signers from sharing an index disappears.
///   * anything that is not a regular file (a FIFO, a device) can neither
///     hold state nor be atomically replaced.
///
/// What survives the screen is canonicalized, so different spellings of the
/// same file (`./k` vs `/abs/k`, or a symlinked *directory* on the way) agree
/// on both the lock name and the rewrite target.
fn stateful_key_path(key_path: &str) -> std::path::PathBuf {
    let p = std::path::Path::new(key_path);
    let md = std::fs::symlink_metadata(p)
        .unwrap_or_else(|e| die(format!("cannot stat {key_path}: {e}")));
    if md.file_type().is_symlink() {
        die(format!(
            "refusing to sign with the stateful key {key_path}: it is a symbolic link. \
             Advancing the key rewrites the link's own directory entry, leaving the \
             link's target at the one-time index just consumed — the next signature \
             made through the target would REUSE that one-time key. Point -inkey at \
             the real key file"
        ));
    }
    if !md.file_type().is_file() {
        die(format!(
            "refusing to sign with the stateful key {key_path}: it is not a regular file"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if md.nlink() > 1 {
            die(format!(
                "refusing to sign with the stateful key {key_path}: it has {} hard links. \
                 Each name takes its own `<name>.lock`, so two concurrent signers under \
                 two names would both advance from the same one-time index and REUSE it. \
                 Remove the extra link(s) first",
                md.nlink()
            ));
        }
    }
    std::fs::canonicalize(p).unwrap_or_else(|e| die(format!("cannot resolve {key_path}: {e}")))
}

/// Stateful `sign`: load, sign (advancing the index), persist the advanced key
/// back to `key_path` atomically, warn, then return the signature.
///
/// The entire load → sign → persist sequence runs under an inter-process
/// [`SentinelLock`] (`{key_path}.lock`). Without it, two concurrent
/// invocations would both read index `N`, both emit signatures under the
/// same one-time key, and the on-disk state would still end self-consistent
/// — the catastrophic OTS reuse would be invisible after the fact. Both the
/// lock name and the rewrite target come from [`stateful_key_path`], which
/// refuses the link shapes that would fork the state behind the lock's back.
fn stateful_sign(key_path: &str, msg: &[u8]) -> Vec<u8> {
    let key_file = stateful_key_path(key_path);
    let mut lock_path = key_file.clone().into_os_string();
    lock_path.push(".lock");
    let _lock = SentinelLock::acquire(
        std::path::PathBuf::from(lock_path),
        "`purecrypto pkeyutl sign`",
    );
    // Re-screen under the lock: the checks above raced anything that could
    // have relinked the path between the stat and the lock acquisition.
    let key_file = stateful_key_path(
        key_file
            .to_str()
            .unwrap_or_else(|| die("stateful key path is not valid UTF-8")),
    );
    // Both the on-disk state and its advanced re-serialization are the
    // plaintext private key: keep them in `Zeroizing` so they are wiped on
    // drop instead of lingering in freed heap memory.
    let raw = Zeroizing::new(
        std::fs::read(&key_file)
            .unwrap_or_else(|e| die(format!("cannot read {}: {e}", key_file.display()))),
    );
    let key = parse_stateful(&raw)
        .unwrap_or_else(|| die("not a recognized LMS/HSS/XMSS/XMSS^MT private key"));

    // Sign, then capture the ADVANCED serialization to persist before we hand
    // the signature back to the caller.
    let (sig, advanced) = match key {
        // UFCS on the concrete type to reach the inherent stateful `sign`
        // (`&mut self`): the in-scope `key::PrivateKey::sign` (`&self`) would
        // otherwise win method resolution at the shared-ref autoref step.
        StatefulKey::Lms(mut k) => {
            let s = LmsPrivateKey::sign(&mut k, &mut OsRng, msg)
                .unwrap_or_else(|e| die(format!("LMS sign failed: {e:?}")));
            (s, Zeroizing::new(k.to_bytes_with_cache()))
        }
        StatefulKey::Hss(mut k) => {
            let s = HssPrivateKey::sign(&mut k, &mut OsRng, msg)
                .unwrap_or_else(|e| die(format!("HSS sign failed: {e:?}")));
            (s, Zeroizing::new(k.to_bytes_with_cache()))
        }
        StatefulKey::Xmss(mut k) => {
            let s = XmssPrivateKey::sign(&mut k, msg)
                .unwrap_or_else(|e| die(format!("XMSS sign failed: {e:?}")));
            (s, Zeroizing::new(k.to_bytes()))
        }
        StatefulKey::XmssMt(mut k) => {
            let s = XmssMtPrivateKey::sign(&mut k, msg)
                .unwrap_or_else(|e| die(format!("XMSS^MT sign failed: {e:?}")));
            (s, Zeroizing::new(k.to_bytes()))
        }
    };

    // Persist the advanced state BEFORE the signature is emitted. If this fails,
    // `atomic_overwrite` exits non-zero and the signature is never written.
    atomic_overwrite(&key_file, &advanced);
    eprintln!(
        "purecrypto: warning: stateful key {key_path} has ADVANCED to its next \
         one-time index and been rewritten in place. The previous key state is \
         GONE — never restore or reuse an older copy of this file, or signatures \
         will reuse a one-time key (catastrophic)."
    );
    sig
}

/// Stateful `verify`: derive the public key from the raw private-key file and
/// check `sig` over `msg`. Returns `true` if the file is a stateful key (and
/// sets `*ok`); `false` if it is not a stateful key at all.
fn stateful_verify(raw: &[u8], msg: &[u8], sig: &[u8]) -> Option<bool> {
    let key = parse_stateful(raw)?;
    let ok = match key {
        StatefulKey::Lms(k) => k.public_key().verify(msg, sig),
        StatefulKey::Hss(k) => k.public_key().verify(msg, sig),
        StatefulKey::Xmss(k) => k.public_key().verify(msg, sig),
        StatefulKey::XmssMt(k) => k.public_key().verify(msg, sig),
    };
    Some(ok)
}

/// Input to verification or encryption. SM2 has its own SPKI decoder.
/// A private key may be raw stateful key bytes or a PEM document.
#[allow(clippy::large_enum_variant)]
enum KeyInput {
    Public(AnyPublicKey),
    Sm2Public(Sm2PublicKey),
    Private(Zeroizing<Vec<u8>>),
}

/// Read once (possibly from stdin). With `-pubin` no private-key parser
/// should ever see the input, even for algorithms with special handling.
fn read_key_input(path: &str, pubin: bool) -> KeyInput {
    let raw = Zeroizing::new(if pubin {
        read_input(Some(path))
    } else {
        read_secret_file(path)
    });
    if let Ok(pem) = core::str::from_utf8(&raw)
        && let Ok(der) = purecrypto::der::pem_decode(pem, "PUBLIC KEY")
    {
        if let Ok(pk) = Sm2PublicKey::from_spki_der(&der) {
            return KeyInput::Sm2Public(pk);
        }
        return KeyInput::Public(
            AnyPublicKey::from_spki_der(&der)
                .unwrap_or_else(|e| die(format!("cannot parse SPKI: {e}"))),
        );
    }
    if pubin {
        die("-pubin requires a `-----BEGIN PUBLIC KEY-----` (SPKI) PEM in -inkey");
    }
    KeyInput::Private(raw)
}

/// Emits the stderr warning for PKCS#1 v1.5 encryption padding (the
/// OpenSSL-compatible default for `encrypt`/`decrypt`). The padding itself is
/// legacy, and the decrypt failure modes form a Bleichenbacher oracle the
/// moment the command is driven by attacker-supplied ciphertexts, so the
/// decrypt variant spells that risk out.
fn warn_pkcs1_padding(decrypt: bool) {
    if decrypt {
        eprintln!(
            "purecrypto: warning: rsa_padding_mode:pkcs1 (the default) is legacy and \
             historically a Bleichenbacher padding oracle; decryption therefore uses \
             implicit rejection, so a corrupt ciphertext or the wrong key yields \
             pseudo-random plaintext instead of an error — this command cannot tell you \
             a decrypt went wrong. Prefer -pkeyopt rsa_padding_mode:oaep"
        );
    } else {
        eprintln!(
            "purecrypto: warning: rsa_padding_mode:pkcs1 (the default) is legacy; \
             prefer -pkeyopt rsa_padding_mode:oaep"
        );
    }
}

fn run_encrypt(args: &Args, opts: &Opts<'_>) {
    let in_path = args.value("-in").or_else(|| args.value("--in"));
    let pt = read_input(in_path);
    let padding = opts.padding.unwrap_or("pkcs1");
    let inkey = args
        .value("-inkey")
        .or_else(|| args.value("--inkey"))
        .unwrap_or_else(|| die("missing -inkey"));
    let out_path = args.value("-out");
    crate::util::protect_key_file(inkey.as_ref(), out_path);
    let encrypt_sm2 = |pk: Sm2PublicKey| {
        opts.require_none("SM2 encryption");
        let ct = pk
            .encrypt(&pt, &mut OsRng)
            .unwrap_or_else(|e| die(format!("SM2 encrypt failed: {e:?}")));
        write_output(out_path, &ct);
    };
    let rsa = match read_key_input(inkey, args.flag("-pubin")) {
        KeyInput::Sm2Public(pk) => return encrypt_sm2(pk),
        KeyInput::Public(AnyPublicKey::Rsa(k)) => k,
        KeyInput::Public(_) => die("RSA encrypt requires an RSA SPKI"),
        KeyInput::Private(raw) => match load_priv_bytes(&raw) {
            PrivKey::Rsa(k) => k.public_key(),
            PrivKey::Sm2(k) => return encrypt_sm2(k.public_key()),
        },
    };
    if padding == "pkcs1" {
        warn_pkcs1_padding(/* decrypt = */ false);
    }
    let ct = match padding {
        "oaep" => {
            dispatch_digest!(oaep_md(opts), |D| {
                rsa.encrypt_oaep::<D, _>(&pt, opts.oaep_label.as_deref().unwrap_or_default(), &mut OsRng)
                    .unwrap_or_else(|e| die(format!("OAEP encrypt failed: {e}")))
            }, _ => die("unsupported rsa_oaep_md"))
        }
        "pkcs1" => rsa
            .encrypt_pkcs1v15(&pt, &mut OsRng)
            .unwrap_or_else(|e| die(format!("PKCS1 encrypt failed: {e}"))),
        other => die(format!("unsupported rsa_padding_mode for encrypt: {other}")),
    };
    write_output(out_path, &ct);
}

fn run_decrypt(args: &Args, opts: &Opts<'_>) {
    let in_path = args.value("-in").or_else(|| args.value("--in"));
    let ct = read_input(in_path);
    let padding = opts.padding.unwrap_or("pkcs1");
    let inkey = args
        .value("-inkey")
        .or_else(|| args.value("--inkey"))
        .unwrap_or_else(|| die("missing -inkey"));
    let key = load_priv(inkey);
    // SM2 hybrid PKE decrypt routes to the SM2 private key.
    if let PrivKey::Sm2(sk) = &key {
        opts.require_none("SM2 decryption");
        // Fixed failure string (see the RSA paths below): the C3 tag check vs
        // malformed-C1 vs length causes must stay indistinguishable.
        let pt = sk.decrypt(&ct).unwrap_or_else(|_| die("decrypt failed"));
        let pt = Zeroizing::new(pt);
        let out_path = args.value("-out").or_else(|| args.value("--out"));
        // Recovered plaintext is typically a wrapped key: write it like the
        // kem/kex secrets (0600, create_new, refuse a TTY) rather than a
        // world-readable 0644 file (mirrors `enc -d` for AES-KW/KWP).
        write_output_with_mode(out_path, &pt, /* private = */ true);
        return;
    }
    let rsa = match key {
        PrivKey::Rsa(k) => k,
        _ => die("RSA decrypt requires an RSA key"),
    };
    if padding == "pkcs1" {
        warn_pkcs1_padding(/* decrypt = */ true);
    }
    // All decryption failures collapse into one fixed string with no
    // underlying detail: distinguishing bad-padding from bad-length (etc.) is
    // exactly the Bleichenbacher / Manger oracle, and anyone wrapping this
    // one-shot CLI in a network-facing loop would hand it to the attacker.
    //
    // PKCS#1 v1.5 goes further and uses implicit rejection
    // (`decrypt_pkcs1v15_implicit`): a padding failure yields a deterministic
    // pseudo-random message of a pseudo-random length derived from the key and
    // the ciphertext, so there is no failure signal to observe at all. The
    // trade-off — flagged by `warn_pkcs1_padding` above — is that this command
    // can no longer distinguish "bad padding" from "wrong key"; it just hands
    // back plaintext that does not decode. That is the point.
    let pt = match padding {
        "oaep" => {
            dispatch_digest!(oaep_md(opts), |D| {
                rsa.decrypt_oaep::<D>(&ct, opts.oaep_label.as_deref().unwrap_or_default())
                    .unwrap_or_else(|_| die("decrypt failed"))
            }, _ => die("unsupported rsa_oaep_md"))
        }
        "pkcs1" => rsa
            .decrypt_pkcs1v15_implicit(&ct)
            .unwrap_or_else(|_| die("decrypt failed")),
        other => die(format!("unsupported rsa_padding_mode: {other}")),
    };
    let pt = Zeroizing::new(pt);
    let out_path = args.value("-out").or_else(|| args.value("--out"));
    // Same as the SM2 path above: the recovered plaintext is key-grade.
    write_output_with_mode(out_path, &pt, /* private = */ true);
}

fn run_sign(args: &Args, opts: &Opts<'_>) {
    let in_path = args
        .value("-in")
        .or_else(|| args.value("--in"))
        .unwrap_or_else(|| die("missing -in FILE"));
    let msg = read_input(Some(in_path));
    let inkey = args
        .value("-inkey")
        .or_else(|| args.value("--inkey"))
        .unwrap_or_else(|| die("missing -inkey"));
    // Validate the destination before consuming a stateful key index.
    let out_path = args
        .value("-out")
        .unwrap_or_else(|| die("missing -out FILE"));
    crate::util::protect_key_file(inkey.as_ref(), Some(out_path));

    let raw = Zeroizing::new(read_secret_file(inkey));
    if parse_stateful(&raw).is_some() {
        opts.require_none("stateful signatures");
        if inkey == "-" {
            die("stateful signing (LMS/HSS/XMSS) requires -inkey FILE, not stdin");
        }
        // Re-read under the lock to advance the latest on-disk state.
        let sig = stateful_sign(inkey, &msg);
        write_output(Some(out_path), &sig);
        return;
    }

    let key = load_priv_dyn(&raw);
    let params = build_params(key.algorithm(), opts, /* warn_sha1 */ true);
    let sig = key
        .sign(&msg, &params, &mut OsRng)
        .unwrap_or_else(|e| die(format!("sign failed: {e}")));
    write_output(Some(out_path), &sig);
}

fn run_verify(args: &Args, opts: &Opts<'_>) {
    let in_path = args
        .value("-in")
        .or_else(|| args.value("--in"))
        .unwrap_or_else(|| die("missing -in FILE"));
    let msg = read_input(Some(in_path));
    let sig_path = args
        .value("-sigfile")
        .or_else(|| args.value("--sigfile"))
        .unwrap_or_else(|| die("missing -sigfile FILE"));
    let sig = read_input(Some(sig_path));
    let inkey = args
        .value("-inkey")
        .or_else(|| args.value("--inkey"))
        .unwrap_or_else(|| die("missing -inkey"));

    let pub_key: Box<dyn key::PublicKey> = match read_key_input(inkey, args.flag("-pubin")) {
        KeyInput::Public(pk) => pk.into_dyn(),
        KeyInput::Sm2Public(pk) => Box::new(pk),
        KeyInput::Private(raw) => {
            if let Some(ok) = stateful_verify(&raw, &msg, &sig) {
                opts.require_none("stateful signatures");
                report_verify(ok);
                return;
            }
            load_priv_dyn(&raw)
                .public_key()
                .unwrap_or_else(|e| die(format!("cannot derive public key: {e}")))
        }
    };
    let params = build_params(pub_key.algorithm(), opts, /* warn_sha1 */ false);
    let ok = pub_key.verify(&msg, &sig, &params).is_ok();
    report_verify(ok);
}

/// Prints the OpenSSL-style verification result and exits non-zero on failure.
fn report_verify(ok: bool) {
    if ok {
        println!("Signature verified");
    } else {
        println!("Signature verification failure");
        std::process::exit(1);
    }
}

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &["-inkey", "-in", "-out", "-sigfile", "-pkeyopt", "-id"],
        &["-pubin"],
        USAGE,
    );
    let pos = args.positionals();
    let sub = pos.first().copied().unwrap_or("");
    reject_extra_positionals(&pos, 1);
    if matches!(sub, "sign" | "decrypt") && args.flag("-pubin") {
        die("-pubin is only valid for encrypt and verify");
    }
    let opts = parse_opts(&args, sub);
    match sub {
        "encrypt" => run_encrypt(&args, &opts),
        "decrypt" => run_decrypt(&args, &opts),
        "sign" => run_sign(&args, &opts),
        "verify" => run_verify(&args, &opts),
        "" => die(USAGE),
        other => die(format!("unknown pkeyutl subcommand '{other}'\n\n{USAGE}")),
    }
}

#[cfg(test)]
mod tests {
    //! Regression coverage for the stateful-sign inter-process lock: two
    //! concurrent `pkeyutl sign` invocations against the same LMS key file
    //! must never both sign with the same one-time-key index. The `run_*`
    //! entry points shell out to `die()` (process exit), so we exercise
    //! `stateful_sign` directly against a scratch key file.
    use super::*;
    use purecrypto::lms::{LmotsType, LmsType};
    use std::collections::HashSet;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Counter used to mint unique scratch directory names (no `tempfile`
    /// dev-dependency — Cargo.toml is off-limits; same pattern as
    /// `ca::tests`).
    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Auto-cleaning scratch directory. Drop removes the tree on a best-
    /// effort basis so a panicking test does not leak permanent files.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(tag: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let path =
                std::env::temp_dir().join(format!("purecrypto-pkeyutl-{tag}-{pid}-{nanos}-{n}"));
            std::fs::create_dir_all(&path).expect("mkdir scratch");
            ScratchDir(path)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Threads racing `stateful_sign` against the same LMS key file must
    /// each consume a DISTINCT one-time-key index `q` (the first 4 bytes of
    /// an RFC 8554 LMS signature), and the on-disk key must end advanced by
    /// exactly the number of signatures issued. Without the `{key}.lock`
    /// sentinel held across load → sign → persist, two racers both read
    /// index N and emit two signatures under the same OTS key.
    #[test]
    fn concurrent_stateful_sign_never_reuses_an_ots_index() {
        let td = ScratchDir::new("statefulsign");
        let key_path = td.0.join("lms.key");
        let key_path_str = key_path.to_str().expect("utf-8 path").to_string();

        let key = LmsPrivateKey::generate(LmsType::Sha256M32H5, LmotsType::Sha256N32W4, &mut OsRng);
        std::fs::write(&key_path, key.to_bytes()).expect("seed key file");

        const THREADS: u32 = 4;
        const PER_THREAD: u32 = 3;
        let barrier = Arc::new(std::sync::Barrier::new(THREADS as usize));
        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let barrier = Arc::clone(&barrier);
            let path = key_path_str.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut qs = Vec::with_capacity(PER_THREAD as usize);
                for _ in 0..PER_THREAD {
                    let sig = stateful_sign(&path, b"ots reuse regression");
                    // LMS signature = u32(q) || LM-OTS sig || u32(type) || path.
                    let q = u32::from_be_bytes(sig[..4].try_into().unwrap());
                    qs.push(q);
                }
                qs
            }));
        }
        let mut all: Vec<u32> = Vec::new();
        for h in handles {
            all.extend(h.join().expect("signer thread"));
        }

        // Every signature consumed a distinct OTS index, with no gaps.
        let set: HashSet<u32> = all.iter().copied().collect();
        assert_eq!(
            set.len(),
            all.len(),
            "one-time-key index reused under concurrency: {all:?}"
        );
        let expected: HashSet<u32> = (0..THREADS * PER_THREAD).collect();
        assert_eq!(set, expected, "unexpected index set: {all:?}");

        // The persisted key advanced by exactly the number of signatures
        // (H5 = 32 leaves total).
        let advanced = std::fs::read(&key_path).expect("read advanced key");
        let on_disk = LmsPrivateKey::from_bytes(&advanced).expect("parse advanced key");
        assert_eq!(on_disk.remaining(), 32 - (THREADS * PER_THREAD) as u64);

        // The sentinel lock was released.
        assert!(!PathBuf::from(format!("{key_path_str}.lock")).exists());
    }
}
