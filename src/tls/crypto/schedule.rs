//! The TLS 1.3 key schedule (RFC 8446 §7.1).
//!
//! The schedule is a chain of HKDF `Extract` and `Derive-Secret` steps:
//!
//! ```text
//!              0
//!              |
//!   PSK ->  HKDF-Extract = Early Secret
//!              |  +-> Derive-Secret(., "derived", "")
//!              v
//!  (EC)DHE -> HKDF-Extract = Handshake Secret
//!              |  +-> Derive-Secret(., "c hs traffic", CH..SH)
//!              |  +-> Derive-Secret(., "s hs traffic", CH..SH)
//!              |  +-> Derive-Secret(., "derived", "")
//!              v
//!      0 -> HKDF-Extract = Master Secret
//!                 +-> Derive-Secret(., "c ap traffic", CH..server Finished)
//!                 +-> Derive-Secret(., "s ap traffic", CH..server Finished)
//! ```
//!
//! The negotiated cipher suite fixes the hash (SHA-256 or SHA-384), but that is
//! not known until the `ServerHello` is processed. The primitives below are
//! generic over [`Digest`]; the runtime [`KeySchedule`] dispatches to the right
//! monomorphization and stores secrets in a length-tagged [`Secret`] buffer so
//! a single type holds either a 32- or 48-byte secret.

use crate::hash::{Digest, Hmac, Sha256, Sha384};
use crate::kdf::{hkdf_expand, hkdf_extract};
use crate::tls::Error;
use alloc::vec::Vec;

/// The largest secret the schedule holds: the 80-byte concatenated shared
/// secret of the SecP384r1MLKEM1024 hybrid (48 + 32, RFC 10024 §4.3). The
/// other (EC)DHE outputs are shorter — 66 bytes for secp521r1, 64 for the
/// ML-KEM-768 hybrids — and hash outputs and traffic secrets are at most a
/// SHA-384 (48-byte) value.
const MAX_SECRET: usize = 80;

/// A short byte string held inline: a key-schedule secret, a transcript hash,
/// or a (possibly hybrid) (EC)DHE shared secret (≤ 80 bytes). Avoids heap
/// allocation.
///
/// Deliberately NOT `Copy`: the buffer is wiped on drop (the crate's
/// volatile [`zeroize`](crate::zeroize) stores), so
/// long-lived holders — `KeySchedule.secret`, the `Option<Secret>`
/// traffic/exporter/resumption fields on the TLS 1.3 / DTLS 1.3 / QUIC
/// engines — do not retain key material after teardown. (Like every
/// drop-wipe, this scrubs the final resting place; intermediate moves can
/// still leave transient stack copies behind.)
#[derive(Clone)]
pub(crate) struct Secret {
    buf: [u8; MAX_SECRET],
    len: u8,
}

impl Drop for Secret {
    fn drop(&mut self) {
        crate::tls::conn::wipe(&mut self.buf);
    }
}

impl Secret {
    /// Builds a secret from `bytes` (which must be ≤ [`MAX_SECRET`] bytes
    /// long).
    pub(crate) fn new(bytes: &[u8]) -> Self {
        debug_assert!(bytes.len() <= MAX_SECRET);
        let mut buf = [0u8; MAX_SECRET];
        buf[..bytes.len()].copy_from_slice(bytes);
        Secret {
            buf,
            len: bytes.len() as u8,
        }
    }

    /// An all-zero secret of `len` (≤ [`MAX_SECRET`]) bytes. The derivations
    /// below expand straight into one through [`Self::as_mut_slice`], so the
    /// result never sits in a scratch array that nothing wipes.
    fn zeroed(len: usize) -> Self {
        debug_assert!(len <= MAX_SECRET);
        Secret {
            buf: [0u8; MAX_SECRET],
            len: len as u8,
        }
    }

    /// The secret as a byte slice.
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    /// The secret as a mutable byte slice, for a derivation to fill.
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len as usize]
    }
}

/// The hash function fixed by the negotiated cipher suite.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum HashAlg {
    /// SHA-256 (for `TLS_AES_128_GCM_SHA256`).
    Sha256,
    /// SHA-384 (for `TLS_AES_256_GCM_SHA384`).
    Sha384,
}

impl HashAlg {
    /// The digest output length in bytes.
    pub(crate) fn output_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }

    /// `Transcript-Hash(messages)` for the given bytes.
    pub(crate) fn hash(self, messages: &[u8]) -> Secret {
        match self {
            HashAlg::Sha256 => Secret::new(Sha256::digest(messages).as_ref()),
            HashAlg::Sha384 => Secret::new(Sha384::digest(messages).as_ref()),
        }
    }
}

/// The protocol prefix of every `HkdfLabel.label`: `"tls13 "` for TLS 1.3
/// and QUIC (RFC 8446 §7.1, RFC 9001 §5.1), `"dtls13"` for DTLS 1.3 (RFC
/// 9147 §5.9 — no trailing space, so both prefixes are six bytes and the
/// label stays inside one hash block). The prefix separates the two
/// protocols' key hierarchies: a DTLS 1.3 peer deriving from the same
/// handshake secret under the TLS prefix ends up with different traffic
/// keys, and the handshake fails at the first protected record.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum LabelPrefix {
    /// `"tls13 "` — TLS 1.3 and QUIC.
    Tls13,
    /// `"dtls13"` — DTLS 1.3 (only constructed by the DTLS 1.3 engines).
    #[cfg_attr(not(feature = "dtls"), allow(dead_code))]
    Dtls13,
}

impl LabelPrefix {
    fn bytes(self) -> &'static [u8; 6] {
        match self {
            LabelPrefix::Tls13 => b"tls13 ",
            LabelPrefix::Dtls13 => b"dtls13",
        }
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1), generic over the hash.
///
/// ```text
/// struct {
///   uint16 length = out.len();
///   opaque label<7..255> = "tls13 " + Label;   // "dtls13" + Label on DTLS 1.3
///   opaque context<0..255> = Context;
/// } HkdfLabel;
/// ```
fn expand_label<D: Digest>(
    prefix: LabelPrefix,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) {
    // RFC 8446 §7.1: HkdfLabel.length is a u16. Every in-tree caller of
    // `expand_label{,_dyn}` allocates `out` into a buffer bounded by a hash
    // output (≤ 48 bytes) or a fixed array (≤ MAX_SECRET = 64 bytes), so
    // this conversion is structurally infallible. Use a checked conversion
    // so a future caller wiring a longer keystream gets a loud panic at the
    // boundary rather than a silent on-wire length truncation that would
    // produce an HKDF stream disagreeing with the peer's (tag-mismatch
    // failure modes that are very hard to debug).
    let label_length = u16::try_from(out.len())
        .expect("HKDF output length must fit in u16 (RFC 8446 §7.1 HkdfLabel.length)");
    let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
    info.extend_from_slice(&label_length.to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(prefix.bytes());
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    // The schedule's secrets are always exactly one hash output long
    // (`Derive-Secret`/`extract` produce a `Secret` of `D::OUTPUT_LEN`), so
    // this PRK copy is exact. Guard the copy defensively: a `copy_from_slice`
    // panics on any length mismatch, and a future caller passing a shorter or
    // longer `secret` should hit a loud debug assertion rather than a release
    // panic. PRECONDITION: `secret.len() == D::OUTPUT_LEN`.
    debug_assert_eq!(
        secret.len(),
        D::OUTPUT_LEN,
        "HKDF-Expand-Label PRK must be exactly one hash output long"
    );
    let mut prk = D::zeroed_output();
    let prk_buf = prk.as_mut();
    let n = core::cmp::min(secret.len(), prk_buf.len());
    prk_buf[..n].copy_from_slice(&secret[..n]);
    hkdf_expand::<D>(&prk, &info, out);
    // The PRK is a copy of the caller's secret.
    crate::tls::conn::wipe(prk.as_mut());
}

/// Runtime HKDF-Expand-Label dispatched on the negotiated hash, under the
/// TLS 1.3 label prefix. DTLS 1.3 callers use [`expand_label_dyn_with`].
pub(crate) fn expand_label_dyn(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) {
    expand_label_dyn_with(LabelPrefix::Tls13, alg, secret, label, context, out)
}

/// [`expand_label_dyn`] with an explicit label prefix.
pub(crate) fn expand_label_dyn_with(
    prefix: LabelPrefix,
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) {
    match alg {
        HashAlg::Sha256 => expand_label::<Sha256>(prefix, secret, label, context, out),
        HashAlg::Sha384 => expand_label::<Sha384>(prefix, secret, label, context, out),
    }
}

/// `Derive-Secret(secret, label, transcript_hash)` — an HKDF-Expand-Label whose
/// context is the transcript hash and whose output is one hash long.
pub(crate) fn derive_secret_with(
    prefix: LabelPrefix,
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Secret {
    let mut out = Secret::zeroed(alg.output_len());
    expand_label_dyn_with(
        prefix,
        alg,
        secret,
        label,
        transcript_hash,
        out.as_mut_slice(),
    );
    out
}

/// `HKDF-Extract(salt, ikm)` dispatched on the negotiated hash.
pub(crate) fn extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Secret {
    fn run<D: Digest>(salt: &[u8], ikm: &[u8]) -> Secret {
        let mut prk = hkdf_extract::<D>(salt, ikm);
        let secret = Secret::new(prk.as_ref());
        crate::tls::conn::wipe(prk.as_mut());
        secret
    }
    match alg {
        HashAlg::Sha256 => run::<Sha256>(salt, ikm),
        HashAlg::Sha384 => run::<Sha384>(salt, ikm),
    }
}

/// The TLS 1.3 key schedule, carried through the handshake.
///
/// Built at the `ServerHello` boundary (when the suite is known); each method
/// advances the secret chain or derives a leaf secret.
pub(crate) struct KeySchedule {
    alg: HashAlg,
    /// The `HkdfLabel` prefix every derivation uses (RFC 9147 §5.9).
    prefix: LabelPrefix,
    /// The current chaining secret (early → handshake → master).
    secret: Secret,
}

impl KeySchedule {
    /// Starts the schedule at the Early Secret with no PSK
    /// (`HKDF-Extract(0, 0)`).
    pub(crate) fn new(alg: HashAlg) -> Self {
        Self::new_with(LabelPrefix::Tls13, alg)
    }

    /// [`new`](Self::new) with an explicit label prefix (DTLS 1.3 derives
    /// every secret under `"dtls13"`, RFC 9147 §5.9).
    pub(crate) fn new_with(prefix: LabelPrefix, alg: HashAlg) -> Self {
        let zeros = [0u8; MAX_SECRET];
        let n = alg.output_len();
        let early = extract(alg, &[], &zeros[..n]);
        KeySchedule {
            alg,
            prefix,
            secret: early,
        }
    }

    /// Starts the schedule with a pre-shared key (`HKDF-Extract(0, psk)`).
    /// Used by both PSK-only and PSK-with-ECDHE resumption flows.
    pub(crate) fn with_psk(alg: HashAlg, psk: &[u8]) -> Self {
        Self::with_psk_prefixed(LabelPrefix::Tls13, alg, psk)
    }

    /// [`with_psk`](Self::with_psk) with an explicit label prefix: a DTLS
    /// 1.3 resumption derives its binder key and every later secret under
    /// `"dtls13"` (RFC 9147 §5.9), so the same PSK yields different keys
    /// on the two protocols. (The extract itself carries no label.)
    pub(crate) fn with_psk_prefixed(prefix: LabelPrefix, alg: HashAlg, psk: &[u8]) -> Self {
        let early = extract(alg, &[], psk);
        KeySchedule {
            alg,
            prefix,
            secret: early,
        }
    }

    /// The current Early Secret (only meaningful right after `new`).
    #[cfg(test)]
    pub(crate) fn early_secret(&self) -> Secret {
        self.secret.clone()
    }

    /// `binder_key = Derive-Secret(Early Secret, label, "")` (RFC 8446
    /// §4.2.11.2). `label` is `"res binder"` for resumption PSKs and
    /// `"ext binder"` for external PSKs.
    pub(crate) fn binder_key(&self, label: &[u8]) -> Secret {
        let empty_hash = self.alg.hash(&[]);
        derive_secret_with(
            self.prefix,
            self.alg,
            self.secret.as_slice(),
            label,
            empty_hash.as_slice(),
        )
    }

    /// `client_early_traffic_secret` from `Hash(ClientHello)` — used by
    /// 0-RTT writes before ServerHello arrives.
    pub(crate) fn client_early_traffic_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret_with(
            self.prefix,
            self.alg,
            self.secret.as_slice(),
            b"c e traffic",
            transcript,
        )
    }

    /// Advances Early → Handshake Secret with the (EC)DHE shared secret.
    pub(crate) fn enter_handshake(&mut self, ecdhe: &[u8]) {
        let derived = self.derive_for_next();
        self.secret = extract(self.alg, derived.as_slice(), ecdhe);
    }

    /// Advances Early → Handshake Secret for PSK-only key exchange
    /// (`psk_ke`): RFC 8446 §7.1, "if a given secret is not available, then
    /// the 0-value consisting of a string of Hash.length bytes set to zeros
    /// is used" — here the (EC)DHE input. The PSK in the Early Secret is
    /// then the only secret the traffic keys depend on, which is why this
    /// mode has no forward secrecy.
    pub(crate) fn enter_handshake_psk_only(&mut self) {
        let zeros = [0u8; MAX_SECRET];
        let n = self.alg.output_len();
        self.enter_handshake(&zeros[..n]);
    }

    /// Advances Handshake → Master Secret (extract with a zero IKM).
    pub(crate) fn enter_master(&mut self) {
        let derived = self.derive_for_next();
        let zeros = [0u8; MAX_SECRET];
        let n = self.alg.output_len();
        self.secret = extract(self.alg, derived.as_slice(), &zeros[..n]);
    }

    /// `Derive-Secret(current, "derived", "")` — the chaining step between
    /// extracts.
    fn derive_for_next(&self) -> Secret {
        let empty = self.alg.hash(&[]);
        derive_secret_with(
            self.prefix,
            self.alg,
            self.secret.as_slice(),
            b"derived",
            empty.as_slice(),
        )
    }

    /// `client_handshake_traffic_secret` from `Hash(CH..SH)`.
    pub(crate) fn client_handshake_traffic_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret_with(
            self.prefix,
            self.alg,
            self.secret.as_slice(),
            b"c hs traffic",
            transcript,
        )
    }

    /// `server_handshake_traffic_secret` from `Hash(CH..SH)`.
    pub(crate) fn server_handshake_traffic_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret_with(
            self.prefix,
            self.alg,
            self.secret.as_slice(),
            b"s hs traffic",
            transcript,
        )
    }

    /// `client_application_traffic_secret_0` from `Hash(CH..server Finished)`.
    pub(crate) fn client_application_traffic_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret_with(
            self.prefix,
            self.alg,
            self.secret.as_slice(),
            b"c ap traffic",
            transcript,
        )
    }

    /// `server_application_traffic_secret_0` from `Hash(CH..server Finished)`.
    pub(crate) fn server_application_traffic_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret_with(
            self.prefix,
            self.alg,
            self.secret.as_slice(),
            b"s ap traffic",
            transcript,
        )
    }

    /// `exporter_master_secret` from `Hash(CH..server Finished)` — the seed
    /// for the application-layer [`tls_exporter`] (RFC 8446 §7.5).
    pub(crate) fn exporter_master_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret_with(
            self.prefix,
            self.alg,
            self.secret.as_slice(),
            b"exp master",
            transcript,
        )
    }

    /// `resumption_master_secret` from `Hash(CH..client Finished)` — the
    /// seed for future-session PSKs (RFC 8446 §7.1). The actual PSK is
    /// `HKDF-Expand-Label(rms, "resumption", ticket_nonce, Hash.length)`.
    pub(crate) fn resumption_master_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret_with(
            self.prefix,
            self.alg,
            self.secret.as_slice(),
            b"res master",
            transcript,
        )
    }
}

/// Derives a PSK from a `resumption_master_secret` and a per-ticket nonce.
pub(crate) fn psk_from_resumption(alg: HashAlg, rms: &Secret, ticket_nonce: &[u8], out: &mut [u8]) {
    expand_label_dyn(alg, rms.as_slice(), b"resumption", ticket_nonce, out);
}

/// [`psk_from_resumption`] with an explicit label prefix (RFC 9147 §5.9:
/// a DTLS 1.3 ticket's PSK is expanded under `"dtls13"`). Only the DTLS 1.3
/// engine needs the prefix override.
#[cfg(feature = "dtls")]
pub(crate) fn psk_from_resumption_with(
    prefix: LabelPrefix,
    alg: HashAlg,
    rms: &Secret,
    ticket_nonce: &[u8],
    out: &mut [u8],
) {
    expand_label_dyn_with(
        prefix,
        alg,
        rms.as_slice(),
        b"resumption",
        ticket_nonce,
        out,
    );
}

/// Derives the per-binder "finished" key used to MAC the truncated
/// ClientHello: `HKDF-Expand-Label(binder_key, "finished", "", Hash.length)`.
pub(crate) fn binder_finished_key(alg: HashAlg, binder_key: &Secret) -> Secret {
    finished_key_with(LabelPrefix::Tls13, alg, binder_key)
}

/// The PSK binder of a ClientHello (RFC 8446 §4.2.11.2):
/// `HMAC(finished_key(binder_key("res binder")), Transcript-Hash(prefix ‖
/// truncated_ch))`, where `prefix` is empty for a first ClientHello and
/// `message_hash(CH1) ‖ HelloRetryRequest` for the retry hello, and
/// `truncated_ch` is the hello up to (not including) the binders list. The
/// label prefix selects the protocol's key hierarchy (RFC 9147 §5.9): the
/// DTLS 1.3 engines compute binders under `"dtls13"`, so a TLS peer holding
/// the same PSK could never produce (or verify) one. (The TLS engines patch
/// their binders inline; only DTLS 1.3 uses this shared helper.)
#[cfg(feature = "dtls")]
pub(crate) fn psk_binder_with(
    prefix: LabelPrefix,
    alg: HashAlg,
    psk: &[u8],
    transcript_prefix: &[u8],
    truncated_ch: &[u8],
) -> Secret {
    let ks = KeySchedule::with_psk_prefixed(prefix, alg, psk);
    let res_bk = ks.binder_key(b"res binder");
    let fk = finished_key_with(prefix, alg, &res_bk);
    let th = if transcript_prefix.is_empty() {
        alg.hash(truncated_ch)
    } else {
        let mut tbuf = Vec::with_capacity(transcript_prefix.len() + truncated_ch.len());
        tbuf.extend_from_slice(transcript_prefix);
        tbuf.extend_from_slice(truncated_ch);
        alg.hash(&tbuf)
    };
    match alg {
        HashAlg::Sha256 => Secret::new(Hmac::<Sha256>::mac(fk.as_slice(), th.as_slice()).as_ref()),
        HashAlg::Sha384 => Secret::new(Hmac::<Sha384>::mac(fk.as_slice(), th.as_slice()).as_ref()),
    }
}

/// RFC 8446 §7.5 TLS-Exporter: derives application-layer keying material
/// from `exporter_master_secret`. Two-step HKDF: first an intermediate
/// `Secret_export`, then the caller-controlled output.
///
/// `out` and `label` are caller-supplied, so both bounds the wire format
/// imposes are checked here rather than left to the encoder:
///
/// * `out.len()` must fit HKDF-Expand's `255 * HashLen` ceiling and
///   `HkdfLabel.length`'s `u16` (the underlying `hkdf_expand` panics past
///   the first; `expand_label` past the second);
/// * `label.len()` must leave room for the `"tls13 "` prefix inside
///   `HkdfLabel.label`'s `u8` length — a longer label used to be truncated
///   silently by an `as u8` cast, producing a keystream that disagrees with
///   the peer's for no visible reason.
///
/// Either violation returns [`Error::IllegalParameter`] with nothing
/// written.
pub(crate) fn tls_exporter(
    alg: HashAlg,
    exporter_master_secret: &Secret,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    tls_exporter_with(
        LabelPrefix::Tls13,
        alg,
        exporter_master_secret,
        label,
        context,
        out,
    )
}

/// [`tls_exporter`] with an explicit label prefix.
pub(crate) fn tls_exporter_with(
    prefix: LabelPrefix,
    alg: HashAlg,
    exporter_master_secret: &Secret,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if out.len() > 255 * alg.output_len() || out.len() > u16::MAX as usize {
        return Err(Error::IllegalParameter);
    }
    // `HkdfLabel.label` is `opaque label<7..255>` and always carries the
    // 6-byte protocol prefix.
    if label.len() > 255 - 6 {
        return Err(Error::IllegalParameter);
    }
    let empty_hash = alg.hash(&[]);
    // Secret_export = HKDF-Expand-Label(EMS, label, Hash(""), Hash.length)
    let mut export = Secret::zeroed(alg.output_len());
    expand_label_dyn_with(
        prefix,
        alg,
        exporter_master_secret.as_slice(),
        label,
        empty_hash.as_slice(),
        export.as_mut_slice(),
    );
    // Output = HKDF-Expand-Label(Secret_export, "exporter", Hash(context), L)
    let ctx_hash = alg.hash(context);
    expand_label_dyn_with(
        prefix,
        alg,
        export.as_slice(),
        b"exporter",
        ctx_hash.as_slice(),
        out,
    );
    Ok(())
}

/// Derives `application_traffic_secret_{N+1}` from the previous-generation
/// traffic secret (RFC 8446 §7.2): `HKDF-Expand-Label(prev, "traffic upd",
/// "", Hash.length)`. Used by `KeyUpdate` re-keying.
pub(crate) fn next_traffic_secret(alg: HashAlg, prev: &Secret) -> Secret {
    next_traffic_secret_with(LabelPrefix::Tls13, alg, prev)
}

/// [`next_traffic_secret`] with an explicit label prefix.
pub(crate) fn next_traffic_secret_with(prefix: LabelPrefix, alg: HashAlg, prev: &Secret) -> Secret {
    let mut next = Secret::zeroed(alg.output_len());
    expand_label_dyn_with(
        prefix,
        alg,
        prev.as_slice(),
        b"traffic upd",
        &[],
        next.as_mut_slice(),
    );
    next
}

/// Derives the AEAD write key and IV from a traffic secret (RFC 8446 §7.3).
/// (The engines derive through [`traffic_key_iv_with`]; this is the
/// constant-time harness's and the tests' entry point.)
#[cfg(any(test, feature = "__ct-check"))]
pub(crate) fn traffic_key_iv(alg: HashAlg, secret: &Secret, key_len: usize) -> (Vec<u8>, [u8; 12]) {
    traffic_key_iv_with(LabelPrefix::Tls13, alg, secret, key_len)
}

/// [`traffic_key_iv`] with an explicit label prefix.
pub(crate) fn traffic_key_iv_with(
    prefix: LabelPrefix,
    alg: HashAlg,
    secret: &Secret,
    key_len: usize,
) -> (Vec<u8>, [u8; 12]) {
    let mut key = alloc::vec![0u8; key_len];
    expand_label_dyn_with(prefix, alg, secret.as_slice(), b"key", &[], &mut key);
    let mut iv = [0u8; 12];
    expand_label_dyn_with(prefix, alg, secret.as_slice(), b"iv", &[], &mut iv);
    (key, iv)
}

/// The `finished_key` for a traffic secret (RFC 8446 §4.4.4).
pub(crate) fn finished_key_with(prefix: LabelPrefix, alg: HashAlg, secret: &Secret) -> Secret {
    let mut out = Secret::zeroed(alg.output_len());
    expand_label_dyn_with(
        prefix,
        alg,
        secret.as_slice(),
        b"finished",
        &[],
        out.as_mut_slice(),
    );
    out
}

/// The Finished message `verify_data`:
/// `HMAC(finished_key, Transcript-Hash(handshake))` (RFC 8446 §4.4.4).
pub(crate) fn finished_verify_data(
    alg: HashAlg,
    traffic_secret: &Secret,
    transcript_hash: &[u8],
) -> Secret {
    finished_verify_data_with(LabelPrefix::Tls13, alg, traffic_secret, transcript_hash)
}

/// [`finished_verify_data`] with an explicit label prefix.
pub(crate) fn finished_verify_data_with(
    prefix: LabelPrefix,
    alg: HashAlg,
    traffic_secret: &Secret,
    transcript_hash: &[u8],
) -> Secret {
    let fk = finished_key_with(prefix, alg, traffic_secret);
    match alg {
        HashAlg::Sha256 => {
            Secret::new(Hmac::<Sha256>::mac(fk.as_slice(), transcript_hash).as_ref())
        }
        HashAlg::Sha384 => {
            Secret::new(Hmac::<Sha384>::mac(fk.as_slice(), transcript_hash).as_ref())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::from_hex;

    // RFC 8448 §3 "Simple 1-RTT Handshake" key-schedule trace (SHA-256 /
    // TLS_AES_128_GCM_SHA256).
    #[test]
    fn rfc8448_key_schedule() {
        let alg = HashAlg::Sha256;
        let ecdhe =
            from_hex::<32>("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let transcript_ch_sh =
            from_hex::<32>("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");

        let mut ks = KeySchedule::new(alg);

        // Early Secret.
        assert_eq!(
            ks.early_secret().as_slice(),
            &from_hex::<32>("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")[..]
        );

        // Handshake Secret (after the "derived" step + Extract(ECDHE)).
        ks.enter_handshake(&ecdhe);
        assert_eq!(
            ks.secret.as_slice(),
            &from_hex::<32>("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")[..]
        );

        // Handshake traffic secrets.
        let chts = ks.client_handshake_traffic_secret(&transcript_ch_sh);
        let shts = ks.server_handshake_traffic_secret(&transcript_ch_sh);
        assert_eq!(
            chts.as_slice(),
            &from_hex::<32>("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")[..]
        );
        assert_eq!(
            shts.as_slice(),
            &from_hex::<32>("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")[..]
        );

        // Server handshake key/iv (AES-128 → 16-byte key).
        let (skey, siv) = traffic_key_iv(alg, &shts, 16);
        assert_eq!(skey, from_hex::<16>("3fce516009c21727d0f2e4e86ee403bc"));
        assert_eq!(siv, from_hex::<12>("5d313eb2671276ee13000b30"));

        // Client handshake key/iv.
        let (ckey, civ) = traffic_key_iv(alg, &chts, 16);
        assert_eq!(ckey, from_hex::<16>("dbfaa693d1762c5b666af5d950258d01"));
        assert_eq!(civ, from_hex::<12>("5bd3c71b836e0b76bb73265f"));

        // Server finished_key.
        let sfin = finished_key_with(LabelPrefix::Tls13, alg, &shts);
        assert_eq!(
            sfin.as_slice(),
            &from_hex::<32>("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8")[..]
        );

        // Master Secret.
        ks.enter_master();
        assert_eq!(
            ks.secret.as_slice(),
            &from_hex::<32>("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")[..]
        );
    }

    /// PSK / resumption plumbing self-consistency: with a fixed PSK and
    /// transcript, the derived `binder_key`, `client_early_traffic_secret`,
    /// `resumption_master_secret`, and `psk_from_resumption` are all
    /// deterministic and distinct.
    #[test]
    fn psk_resumption_plumbing_self_consistent() {
        let alg = HashAlg::Sha256;
        let psk = [0x42u8; 32];
        let transcript_ch = [0xa1u8; 32];
        let transcript_ch_cf = [0xb2u8; 32];

        let mut ks = KeySchedule::with_psk(alg, &psk);

        // Binder keys differ for resumption vs external PSKs.
        let res_bk = ks.binder_key(b"res binder");
        let ext_bk = ks.binder_key(b"ext binder");
        assert_ne!(res_bk.as_slice(), ext_bk.as_slice());

        // `binder_finished_key` derives a different secret again.
        let bfk = binder_finished_key(alg, &res_bk);
        assert_ne!(bfk.as_slice(), res_bk.as_slice());

        // client_early_traffic_secret over Hash(CH).
        let cets = ks.client_early_traffic_secret(&transcript_ch);
        assert_ne!(cets.as_slice(), res_bk.as_slice());

        // Advance through the normal handshake (ECDHE = zeros for the test).
        ks.enter_handshake(&[0u8; 32]);
        ks.enter_master();

        // resumption_master_secret over Hash(CH..client Finished).
        let rms = ks.resumption_master_secret(&transcript_ch_cf);

        // Derive a per-ticket PSK from RMS with a known nonce.
        let mut psk_out = [0u8; 32];
        psk_from_resumption(alg, &rms, &[1, 2, 3, 4], &mut psk_out);
        // Same nonce -> same PSK; different nonce -> different PSK.
        let mut psk_out2 = [0u8; 32];
        psk_from_resumption(alg, &rms, &[1, 2, 3, 4], &mut psk_out2);
        assert_eq!(psk_out, psk_out2);
        let mut psk_other = [0u8; 32];
        psk_from_resumption(alg, &rms, &[1, 2, 3, 5], &mut psk_other);
        assert_ne!(psk_out, psk_other);
    }

    /// RFC 8446 §7.5: the exporter's `out` and `label` are caller-supplied.
    /// An output past HKDF's `255 * HashLen` ceiling used to panic inside
    /// `hkdf_expand`, and a label longer than 249 bytes was silently
    /// truncated by an `as u8` cast (producing a keystream no peer could
    /// reproduce). Both must be refused instead.
    #[test]
    fn tls_exporter_rejects_out_of_range_output_and_label() {
        let alg = HashAlg::Sha256;
        let ems = Secret::new(&[0x42u8; 32]);
        let hash_len = alg.output_len();

        // Largest legal output still works.
        let mut ok = alloc::vec![0u8; 255 * hash_len];
        assert!(tls_exporter(alg, &ems, b"EXPORTER-test", b"ctx", &mut ok).is_ok());
        assert!(ok.iter().any(|b| *b != 0));

        // One byte past the HKDF ceiling.
        let mut too_long = alloc::vec![0u8; 255 * hash_len + 1];
        assert!(matches!(
            tls_exporter(alg, &ems, b"EXPORTER-test", b"ctx", &mut too_long),
            Err(Error::IllegalParameter)
        ));
        assert!(too_long.iter().all(|b| *b == 0), "nothing may be written");

        // Longest legal label (249 = 255 - len("tls13 ")) still works; one
        // byte more is refused rather than truncated.
        let mut out = [0u8; 32];
        assert!(tls_exporter(alg, &ems, &alloc::vec![b'x'; 249], b"", &mut out).is_ok());
        assert!(matches!(
            tls_exporter(alg, &ems, &alloc::vec![b'x'; 250], b"", &mut out),
            Err(Error::IllegalParameter)
        ));
    }
}
