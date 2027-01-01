//! Transparent pluggable private keys (`std` only).
//!
//! The sans-I/O engine already supports out-of-process signing via the
//! [`SigningKey::External`](super::config::SigningKey::External) primitive plus
//! [`Connection::signature_request`](super::Connection::signature_request) /
//! [`provide_signature`](super::Connection::provide_signature). That primitive
//! is `alloc`-only and fully `no_std`-compatible, but it makes the caller
//! hand-broker each signature.
//!
//! This module layers a *transparent* API on top of it: the caller installs one
//! [`HandshakeSigner`] trait object on the [`Config`](super::Config) via
//! [`ConfigBuilder::private_key`](super::ConfigBuilder::private_key) and then
//! drives the handshake with [`Connection::drive`](super::Connection::drive),
//! never branching on what kind of key it is. An in-process RSA key, a local
//! TPM, and a network HSM all look identical to the caller.
//!
//! The key owns its own device transport. When a device is slow it must not
//! block the engine, so [`SignOp`] is itself a non-blocking state machine:
//! [`resume`](SignOp::resume) advances one step and returns [`SignProgress`],
//! and while it is [`Pending`](SignProgress::Pending) the op exposes an opaque
//! [`Readiness`] token the caller folds into the event loop it already runs —
//! `poll(2)`/epoll for a synchronous loop, or
//! [`AsyncFd`](https://docs.rs/tokio/latest/tokio/io/unix/struct.AsyncFd.html)
//! for an async one. In-process keys never go [`Pending`] and so never block.
//!
//! This whole module is `#[cfg(feature = "std")]`: [`Readiness`] wraps an OS
//! file descriptor, and the crate confines all descriptor use behind `std`
//! (mirroring [`crate::rng`] and [`super::keylog`]) so the `no_std` core keeps
//! building on bare targets.

use alloc::boxed::Box;
use alloc::vec::Vec;

#[cfg(feature = "std")]
use super::config::SigningKey;
use super::error::Error;

/// A TLS handshake-signer plugin for the local endpoint, usable whether the key
/// lives in this process or behind a device (TPM/HSM/PKCS#11) driver crate.
///
/// Install one on a [`Config`](super::Config) with
/// [`ConfigBuilder::private_key`](super::ConfigBuilder::private_key). The engine
/// calls [`start_sign`](Self::start_sign) when the handshake reaches the
/// identity signature (TLS 1.3 / DTLS 1.3 `CertificateVerify`, or DTLS 1.2
/// `ServerKeyExchange`) and pumps the returned [`SignOp`] to completion.
///
/// `&self` (not `&mut self`) so one key can be shared across connections behind
/// an `Arc`; per-signature state lives in the [`SignOp`] returned by
/// `start_sign`. In-process keys can be obtained from a
/// [`SigningKey`](super::config::SigningKey) via
/// [`LocalSigner`].
#[cfg_attr(not(feature = "std"), doc = "", doc = "[`LocalSigner`]: crate#no_std")]
pub trait HandshakeSigner: Send + Sync {
    /// The IANA `SignatureScheme` code points (RFC 8446 §4.2.3) this key can
    /// produce, most-preferred first. Advertised to the peer; the engine
    /// negotiates the concrete scheme against the peer's offer and passes it
    /// back to [`start_sign`](Self::start_sign).
    fn schemes(&self) -> Vec<u16>;

    /// Begin signing `message` under `scheme`. `message` is the exact bytes to
    /// sign (the signer applies the scheme's own hash/padding); the engine has
    /// already framed them. Returns a non-blocking [`SignOp`] driving the work.
    fn start_sign(&self, scheme: u16, message: &[u8]) -> Result<Box<dyn SignOp>, Error>;

    /// The DER `SubjectPublicKeyInfo` of the public half of this key, when the
    /// signer can produce it.
    ///
    /// Used by
    /// [`ConfigBuilder::try_private_key`](super::ConfigBuilder::try_private_key)
    /// to verify up front that the key belongs to the leaf certificate it is
    /// installed with, instead of letting the mismatch surface as an opaque
    /// signature failure on the peer. The default is `None` ("unknown"), which
    /// skips the check — a device driver that can read the public key back
    /// (PKCS#11 `CKA_PUBLIC_KEY_INFO`, a TPM `ReadPublic`) should override it.
    /// [`LocalSigner`] always returns it.
    #[cfg_attr(not(feature = "std"), doc = "", doc = "[`LocalSigner`]: crate#no_std")]
    fn public_key_spki(&self) -> Option<Vec<u8>> {
        None
    }
}

/// Former name of [`HandshakeSigner`].
#[deprecated(since = "0.6.19", note = "renamed to HandshakeSigner")]
pub use HandshakeSigner as PrivateKey;

/// One in-flight signing operation: a non-blocking state machine that owns its
/// device transport.
///
/// The engine calls [`resume`](Self::resume) repeatedly; while it returns
/// [`SignProgress::Pending`] the caller waits on [`readiness`](Self::readiness)
/// before the next call, so a slow device never blocks the engine.
pub trait SignOp: Send {
    /// Advance the operation one non-blocking step.
    fn resume(&mut self) -> Result<SignProgress, Error>;

    /// An opaque readiness token to wait on while the last
    /// [`resume`](Self::resume) returned [`Pending`](SignProgress::Pending).
    /// `None` means "no waitable I/O — just call `resume` again"; in-process
    /// keys return `None` and complete on the first `resume`.
    fn readiness(&self) -> Option<Readiness> {
        None
    }
}

/// The outcome of one [`SignOp::resume`] step.
#[non_exhaustive]
pub enum SignProgress {
    /// The operation is waiting on its device. Wait on
    /// [`SignOp::readiness`] (if any), then call [`SignOp::resume`] again.
    Pending,
    /// The signature is ready: the raw `signatureValue` bytes for the
    /// negotiated scheme (e.g. an ECDSA `Ecdsa-Sig-Value` DER `SEQUENCE`, or
    /// RSA-PSS / EdDSA / ML-DSA raw bytes).
    Done(Vec<u8>),
}

/// An opaque "wait until the device can make progress" token, exposed by
/// [`SignOp::readiness`].
///
/// On unix it wraps a raw file descriptor. Two ways to use it, neither of which
/// reveals what device is behind it:
///
/// - **Synchronous** callers block on it with [`wait`][Self::wait] — no fd ever
///   surfaces.
/// - **Asynchronous** callers register it with their reactor through the std fd
///   traits: `Readiness` implements [`AsFd`][std::os::fd::AsFd] and
///   [`AsRawFd`][std::os::fd::AsRawFd] (unix), so it drops straight into
///   `tokio::io::unix::AsyncFd::new(readiness)` or `mio::unix::SourceFd`. The
///   reactor then signals readability and the caller re-enters
///   [`Connection::drive`](super::Connection::drive).
///
/// The descriptor is owned by the [`SignOp`] and remains valid until the next
/// [`resume`](SignOp::resume); a [`BorrowedFd`][std::os::fd::BorrowedFd]
/// obtained from [`AsFd`][std::os::fd::AsFd] must not outlive that.
#[cfg_attr(
    not(feature = "std"),
    doc = "",
    doc = "[Self::wait]: crate#no_std",
    doc = "[std::os::fd::AsFd]: crate#no_std",
    doc = "[std::os::fd::AsRawFd]: crate#no_std",
    doc = "[std::os::fd::BorrowedFd]: crate#no_std"
)]
#[derive(Clone, Copy)]
pub struct Readiness {
    #[cfg(all(feature = "std", unix))]
    fd: core::ffi::c_int,
}

impl Readiness {
    /// Wrap a raw, borrowed file descriptor. Only available on `std` + unix;
    /// on other targets a [`SignOp`] cannot construct a `Readiness` and must
    /// report no readiness (the caller busy-polls via `resume`).
    ///
    /// # Safety
    ///
    /// `fd` must be a valid, open file descriptor, and it must remain open and
    /// refer to the same underlying file description for as long as the
    /// returned `Readiness` (or any copy of it) is in use — that is, until the
    /// handshake step that received it from [`SignOp::readiness`] has
    /// completed and the next [`resume`](SignOp::resume) has been called. The
    /// connection and the async adapters hand the descriptor to `poll(2)`,
    /// `tokio::io::unix::AsyncFd` or `mio::unix::SourceFd`, which rely on
    /// that guarantee for I/O safety (a closed or recycled descriptor would be
    /// polled, or registered with a reactor, as if it were the device). The
    /// [`SignOp`] therefore must not close the descriptor before that point.
    /// `Readiness` never closes it.
    #[cfg(all(feature = "std", unix))]
    #[allow(unsafe_code)]
    pub unsafe fn from_raw_fd(fd: core::ffi::c_int) -> Self {
        Readiness { fd }
    }

    /// Block until the descriptor is readable (synchronous callers). Retries on
    /// `EINTR`. Async callers should ignore this and drive readiness through
    /// their reactor via the [`AsFd`](std::os::fd::AsFd) /
    /// [`AsRawFd`](std::os::fd::AsRawFd) impls instead.
    ///
    /// `std` only (it blocks on `poll(2)` and returns [`std::io::Result`]). On
    /// non-unix `std` it is a no-op (device keys there report no readiness).
    #[cfg(feature = "std")]
    pub fn wait(&self) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            // Wait for readability OR an error/hangup; the SignOp interprets
            // what actually happened on the next resume().
            let want = sys::POLLIN | sys::POLLPRI | sys::POLLERR | sys::POLLHUP;
            loop {
                let mut pfd = sys::Pollfd {
                    fd: self.fd,
                    events: want,
                    revents: 0,
                };
                // SAFETY: `pfd` is a single valid pollfd; nfds = 1; timeout = -1
                // (block indefinitely). `poll` only writes `revents`.
                #[allow(unsafe_code)]
                let rc = unsafe { sys::poll(&mut pfd as *mut sys::Pollfd, 1, -1) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(());
            }
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    }
}

// The std fd traits are the async integration seam: an `AsyncFd`/`SourceFd`
// takes the `Readiness` token directly, so the caller registers readiness with
// its reactor without ever learning what device is behind the fd. `std` only
// (the module is `#[cfg(feature = "std")]`), unix only (fds).
#[cfg(all(feature = "std", unix))]
impl std::os::fd::AsRawFd for Readiness {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd
    }
}

#[cfg(all(feature = "std", unix))]
impl std::os::fd::AsFd for Readiness {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        // SAFETY: the fd is owned by the SignOp and valid until its next
        // `resume`; the returned borrow is tied to `&self`, and callers are
        // documented not to hold it past that point.
        #[allow(unsafe_code)]
        unsafe {
            std::os::fd::BorrowedFd::borrow_raw(self.fd)
        }
    }
}

#[cfg(all(feature = "std", unix))]
mod sys {
    //! Minimal direct `poll(2)` binding. Declared inline rather than via a
    //! foreign crate, matching the `arc4random_buf` extern in `crate::rng`. The
    //! `#![allow(unsafe_code)]` scope is local — the rest of the module stays
    //! safe.
    #![allow(unsafe_code)]

    use core::ffi::c_int;

    // `nfds_t` is `unsigned long` on the targets listed here and `unsigned
    // int` on the others (Android, the BSDs, Apple, AIX, Cygwin, QNX); match
    // each so the C ABI is correct. Every target was checked against the
    // `libc` crate. Emscripten stays with `c_uint`: its definition moved from
    // `unsigned long` to `unsigned int`, and on wasm32 they are the same.
    #[cfg(any(
        target_os = "linux",
        target_os = "l4re",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "haiku",
        target_os = "hurd",
        target_os = "fuchsia",
        target_os = "redox",
    ))]
    pub(super) type NfdsT = core::ffi::c_ulong;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "l4re",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "haiku",
        target_os = "hurd",
        target_os = "fuchsia",
        target_os = "redox",
    )))]
    pub(super) type NfdsT = core::ffi::c_uint;

    pub(super) const POLLIN: core::ffi::c_short = 0x0001;
    pub(super) const POLLPRI: core::ffi::c_short = 0x0002;
    pub(super) const POLLERR: core::ffi::c_short = 0x0008;
    pub(super) const POLLHUP: core::ffi::c_short = 0x0010;

    #[repr(C)]
    pub(super) struct Pollfd {
        pub(super) fd: c_int,
        pub(super) events: core::ffi::c_short,
        pub(super) revents: core::ffi::c_short,
    }

    unsafe extern "C" {
        pub(super) fn poll(fds: *mut Pollfd, nfds: NfdsT, timeout: c_int) -> c_int;
    }
}

/// A [`HandshakeSigner`] backed by an in-process [`SigningKey`].
///
/// Lets the uniform [`Connection::drive`](super::Connection::drive) loop work
/// for ordinary in-process keys too, so callers need only one code path. Its
/// [`SignOp`] computes the signature eagerly and is [`Done`](SignProgress::Done)
/// on the first [`resume`](SignOp::resume) — it never blocks and exposes no
/// [`Readiness`].
///
/// Note: RSA-PSS / ML-DSA salts here come from the platform
/// [`OsRng`](crate::rng::OsRng), independent of any
/// [`EntropySource`](super::EntropySource) on the `Config`. Callers needing the
/// config RNG for in-process signing should use
/// [`ConfigBuilder::identity`](super::ConfigBuilder::identity) instead.
///
/// `std` only: it draws salts from [`OsRng`](crate::rng::OsRng). A `no_std`
/// caller implements [`HandshakeSigner`] for its own (device or in-process) key
/// directly.
#[cfg(feature = "std")]
pub struct LocalSigner {
    key: SigningKey,
}

#[cfg(feature = "std")]
impl LocalSigner {
    /// Wrap an in-process [`SigningKey`]. Intended for the in-process variants
    /// (`Rsa`/`Ecdsa`/`Ed25519`/`Ed448`/`MlDsa*`); wrapping
    /// [`SigningKey::External`](super::config::SigningKey::External) is a
    /// misuse and fails at sign time.
    pub fn new(key: SigningKey) -> Self {
        LocalSigner { key }
    }
}

#[cfg(feature = "std")]
impl HandshakeSigner for LocalSigner {
    fn schemes(&self) -> Vec<u16> {
        use super::codec::SignatureScheme;
        match &self.key {
            // The signer does not see the leaf certificate, so an RSA key
            // advertises both PSS families; the engine keeps the ones the
            // leaf's SPKI form permits (RFC 8446 §4.2.3 — `rsa_pss_rsae_*`
            // for `rsaEncryption`, `rsa_pss_pss_*` of the restricted digest
            // for `id-RSASSA-PSS`) when the identity is installed.
            SigningKey::Rsa(_) => alloc::vec![
                SignatureScheme::RSA_PSS_RSAE_SHA256.0,
                SignatureScheme::RSA_PSS_PSS_SHA256.0,
                SignatureScheme::RSA_PSS_PSS_SHA384.0,
                SignatureScheme::RSA_PSS_PSS_SHA512.0,
            ],
            // A key with no IANA scheme (ECDSA on secp256k1 / SM2)
            // advertises nothing, so the handshake fails at negotiation
            // rather than producing a signature the peer must reject.
            _ => super::crypto::signature_scheme_for(&self.key.to_server_key_13())
                .map(|s| alloc::vec![s.0])
                .unwrap_or_default(),
        }
    }

    fn start_sign(&self, scheme: u16, message: &[u8]) -> Result<Box<dyn SignOp>, Error> {
        // Sign eagerly; the op is immediately Done.
        let sig = match &self.key {
            // The negotiated scheme picks the PSS digest.
            SigningKey::Rsa(k) => super::crypto::sign::sign_rsa_pss(
                k,
                super::codec::SignatureScheme(scheme),
                message,
                &mut crate::rng::OsRng,
            )?,
            // Every other key fixes its own scheme (already what `schemes()`
            // advertised and what the engine negotiated), so `scheme` is
            // informational.
            _ => {
                let server_key = self.key.to_server_key_13();
                super::crypto::sign_certificate_verify(
                    &server_key,
                    message,
                    &mut crate::rng::OsRng,
                )?
                .1
            }
        };
        Ok(Box::new(ReadySignOp { sig: Some(sig) }))
    }

    fn public_key_spki(&self) -> Option<Vec<u8>> {
        // `None` only for the misuse case of wrapping `SigningKey::External`.
        self.key.public_key().map(|pk| pk.to_spki_der())
    }
}

/// A trivial [`SignOp`] holding an already-computed signature.
#[cfg(feature = "std")]
struct ReadySignOp {
    sig: Option<Vec<u8>>,
}

#[cfg(feature = "std")]
impl SignOp for ReadySignOp {
    fn resume(&mut self) -> Result<SignProgress, Error> {
        match self.sig.take() {
            Some(sig) => Ok(SignProgress::Done(sig)),
            // resume() after Done: the driver clears the op on Done, so this is
            // only reachable on misuse.
            None => Err(Error::InappropriateState),
        }
    }
}
