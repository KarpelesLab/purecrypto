//! Random number generation.
//!
//! [`RngCore`] is the byte-source interface; [`CryptoRng`] marks generators
//! that are cryptographically secure. [`HmacDrbg`] is a deterministic
//! SP 800-90A generator built on our HMAC, and (with `std`) [`OsRng`] draws
//! directly from the operating system's entropy pool. The OS-side source
//! varies by target:
//!
//! * **Apple** (macOS, iOS, tvOS, watchOS, visionOS): `arc4random_buf(3)`
//!   from `libSystem`. Always seeded by the kernel before userspace runs;
//!   no early-boot caveat.
//! * **Windows**: `ProcessPrng` from `bcryptprimitives.dll`.
//! * **Linux with the `linux-getrandom` feature** (part of the crate's
//!   default feature set): `getrandom(2)` via raw syscalls (no `libc` dep).
//!   Blocks until the kernel CSPRNG is seeded — recommended for processes
//!   that may start very early in boot. Supported arches: x86_64, aarch64,
//!   armv7, riscv64; other Linux arches, and kernels without the syscall,
//!   transparently fall through to `/dev/urandom`. Only `ENOSYS` triggers
//!   that fallback: a sandbox (seccomp, gVisor, …) that denies the syscall
//!   with `EPERM` makes [`OsRng`] fail closed — it panics rather than
//!   quietly switching to `/dev/urandom`, since a refused entropy syscall is
//!   indistinguishable from a kernel-level entropy failure. Builds that must
//!   run under such a sandbox can opt out of the feature (e.g.
//!   `--no-default-features` plus the features they need) to get the
//!   `/dev/urandom` path back.
//! * **Linux without that feature**: `/dev/urandom`.
//! * **Other Unix** (FreeBSD, OpenBSD, NetBSD, etc.): `/dev/urandom`.
//!
//! The `/dev/urandom` handle is opened once per process and checked with
//! `fstat(2)` before every read: a host application that closes descriptors
//! it does not own, and so lets the number be reused, gets a fresh handle
//! rather than whatever the number now refers to.
#![cfg_attr(not(feature = "std"), doc = "", doc = "[`OsRng`]: crate#no_std")]

mod hmac_drbg;
#[cfg(all(feature = "linux-getrandom", target_os = "linux"))]
mod linux_getrandom;
// Not used on Apple targets (`arc4random_buf`), but compiled for their tests:
// the logic is the same on every Unix.
#[cfg(all(feature = "std", unix, any(not(target_vendor = "apple"), test)))]
mod urandom;
// NIST PQCgenKAT AES-256 CTR_DRBG, for reproducing official PQC `.rsp` KATs.
#[cfg(all(test, feature = "cipher"))]
pub(crate) mod nist_kat;

// WebAssembly entropy backends. `wasm32` has no ambient OS CSPRNG, so `OsRng`
// routes to the host: an imported function on `wasm32-unknown-unknown`, or
// `wasi_snapshot_preview1::random_get` on `wasm32-wasip1` (feature
// `wasi-getrandom`). The gate matches exactly one available backend so the
// `wasm` module never compiles without one.
#[cfg(all(
    target_arch = "wasm32",
    any(
        target_os = "unknown",
        all(target_os = "wasi", feature = "wasi-getrandom"),
    )
))]
mod wasm;
// Chunked, sentinel-checked filling for the browser/generic-host import
// backend. Pure logic, so it is also compiled natively under `test` to keep
// its fail-closed checks unit-tested with mock hosts — but only where those
// tests exist, i.e. with `alloc` (the mock host needs a `Vec`); otherwise
// nothing on a native target would reference it.
#[cfg(any(
    all(target_arch = "wasm32", target_os = "unknown"),
    all(test, feature = "alloc")
))]
mod host_fill;
#[cfg(all(
    target_arch = "wasm32",
    any(
        target_os = "unknown",
        all(target_os = "wasi", feature = "wasi-getrandom"),
    )
))]
pub use wasm::OsRng;
#[cfg(all(
    target_arch = "wasm32",
    any(
        target_os = "unknown",
        all(target_os = "wasi", feature = "wasi-getrandom"),
    )
))]
use wasm::try_fill;

pub use hmac_drbg::HmacDrbg;

/// A source of random bytes.
pub trait RngCore {
    /// Fills `dest` entirely with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]);

    /// Returns the next random `u32` (little-endian from [`Self::fill_bytes`]).
    #[inline]
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    /// Returns the next random `u64` (little-endian from [`Self::fill_bytes`]).
    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
}

/// Marker for generators that are cryptographically secure — suitable for keys,
/// nonces, and other secret material.
///
/// This is a promise about the implementation, not something the type system
/// can verify; do not implement it for non-CSPRNGs.
pub trait CryptoRng {}

// Forwarding impls so a `&mut R` (and therefore a `&mut dyn RngCore`) can be
// used anywhere an `R: RngCore` is expected by value. Generic primitives in the
// crate take the RNG as a sized `R: RngCore` parameter; these blanket impls are
// what let a trait-object RNG (e.g. the `&mut dyn CryptoRngCore` the [`key`]
// facade hands around) bridge into them.
//
// [`key`]: crate::key
impl<R: RngCore + ?Sized> RngCore for &mut R {
    #[inline]
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        (**self).fill_bytes(dest)
    }
    #[inline]
    fn next_u32(&mut self) -> u32 {
        (**self).next_u32()
    }
    #[inline]
    fn next_u64(&mut self) -> u64 {
        (**self).next_u64()
    }
}

impl<R: CryptoRng + ?Sized> CryptoRng for &mut R {}

/// Object-safe combination of [`RngCore`] and [`CryptoRng`].
///
/// APIs that need a *secure* RNG behind a trait object take
/// `&mut dyn CryptoRngCore` rather than two separate bounds (which `dyn` cannot
/// express). The blanket impl covers every `T: RngCore + CryptoRng`, and the
/// forwarding `RngCore`/`CryptoRng` impls on `&mut R` above make
/// `&mut dyn CryptoRngCore` itself usable wherever a sized `R: RngCore +
/// CryptoRng` is required.
pub trait CryptoRngCore: RngCore + CryptoRng {}

impl<T: RngCore + CryptoRng + ?Sized> CryptoRngCore for T {}

/// Best-effort OS entropy for defence-in-depth paths that must stay
/// infallible (currently the RSA blinding salts).
///
/// Fills `dest` and returns `true` when the target has an [`OsRng`] — `std`
/// on unix / windows / `fullrust`, or one of the wasm host backends — and it
/// delivered. Unlike [`OsRng`], which fails closed by panicking and on Linux
/// blocks until the kernel CSPRNG is seeded, this reports any failure at once
/// as `false`, with `dest` zeroed; so does a bare-metal `no_std` build. The
/// caller must then fall back to its deterministic derivation. Deliberately
/// not a `Result`: these callers cannot be made fallible without a breaking
/// change, and a missing OS CSPRNG must degrade to the previous (still
/// constant-time) behaviour rather than abort an operation.
#[cfg(any(
    all(feature = "std", any(unix, windows, target_os = "fullrust")),
    all(
        target_arch = "wasm32",
        any(
            target_os = "unknown",
            all(target_os = "wasi", feature = "wasi-getrandom"),
        )
    )
))]
#[cfg_attr(not(feature = "rsa"), allow(dead_code))]
pub(crate) fn try_os_entropy(dest: &mut [u8]) -> bool {
    let ok = dest.is_empty() || try_fill(dest);
    if !ok {
        // A failed draw may have written part of the buffer.
        dest.fill(0);
    }
    ok
}

/// No OS CSPRNG on this target (bare-metal `no_std`): the caller keeps its
/// deterministic fallback. See the `cfg`-enabled sibling for the contract.
#[cfg(not(any(
    all(feature = "std", any(unix, windows, target_os = "fullrust")),
    all(
        target_arch = "wasm32",
        any(
            target_os = "unknown",
            all(target_os = "wasi", feature = "wasi-getrandom"),
        )
    )
)))]
#[cfg_attr(not(feature = "rsa"), allow(dead_code))]
pub(crate) fn try_os_entropy(dest: &mut [u8]) -> bool {
    dest.fill(0);
    false
}

/// Operating-system entropy source.
///
/// Reads from `/dev/urandom`. Available on Unix targets with the `std` feature.
#[cfg(all(feature = "std", unix))]
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

/// Operating-system entropy source for the `fullrust` target (libc-free Linux).
///
/// Reads `/dev/urandom` through plain `std::fs`; `File::open` is `O_CLOEXEC` on
/// this target, so the fd is not inherited across `execve(2)` — the same
/// guarantee the unix path pins explicitly with `custom_flags`. `fullrust` is
/// not a member of the `unix` family, so it needs its own `OsRng` here.
#[cfg(all(feature = "std", target_os = "fullrust"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

#[cfg(all(feature = "std", target_os = "fullrust"))]
impl RngCore for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if dest.is_empty() {
            return;
        }
        read_urandom(dest).expect("OsRng: reading /dev/urandom failed");
    }
}

#[cfg(all(feature = "std", target_os = "fullrust"))]
impl CryptoRng for OsRng {}

#[cfg(all(feature = "std", target_os = "fullrust"))]
fn read_urandom(dest: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(dest))
}

/// The backend of [`try_os_entropy`]: `dest` is non-empty, and may be partly
/// written when this returns `false`.
#[cfg(all(feature = "std", target_os = "fullrust"))]
fn try_fill(dest: &mut [u8]) -> bool {
    read_urandom(dest).is_ok()
}

// The process-wide `/dev/urandom` reader. Skipped on Apple targets:
// arc4random_buf is always used there.
#[cfg(all(feature = "std", unix, not(target_vendor = "apple")))]
static URANDOM: urandom::Urandom = urandom::Urandom::new("/dev/urandom");

// Apple platforms (macOS, iOS, tvOS, watchOS, visionOS) expose
// `arc4random_buf(3)` from libSystem, which is always linked. The
// function is documented to always succeed (failure aborts the
// process); the kernel seeds the underlying CSPRNG before any user
// process runs, so there's no early-boot caveat to worry about.
//
// The extern declaration is wrapped in a submodule so the
// `#![allow(unsafe_code)]` scope is local — the rest of mod.rs stays
// under the crate-wide `unsafe_code = "deny"` policy.
#[cfg(all(feature = "std", unix, target_vendor = "apple"))]
mod os_apple {
    #![allow(unsafe_code)]
    unsafe extern "C" {
        pub(super) fn arc4random_buf(buf: *mut core::ffi::c_void, len: usize);
    }
}

#[cfg(all(feature = "std", unix))]
impl RngCore for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if dest.is_empty() {
            return;
        }

        // Apple platforms — always use arc4random_buf. The two
        // mutually-exclusive cfg blocks below ensure each target sees
        // exactly one branch, so there's no `unreachable_code` lint.
        #[cfg(target_vendor = "apple")]
        {
            // SAFETY: arc4random_buf writes exactly `len` bytes into a
            // caller-supplied buffer and has no failure mode (it
            // aborts the process on internal CSPRNG failure).
            #[allow(unsafe_code)]
            unsafe {
                os_apple::arc4random_buf(dest.as_mut_ptr() as *mut core::ffi::c_void, dest.len());
            }
        }

        #[cfg(not(target_vendor = "apple"))]
        {
            // Linux with the `linux-getrandom` feature: try the syscall
            // first; fall back to /dev/urandom on ENOSYS or unsupported
            // arch, panic on any other errno.
            #[cfg(all(feature = "linux-getrandom", target_os = "linux"))]
            match linux_getrandom::try_getrandom(dest) {
                Ok(()) => return,
                Err(linux_getrandom::Error::NotImplemented) => {} // fall through
                Err(linux_getrandom::Error::Other(e)) => {
                    panic!("getrandom(2) failed with errno {e}");
                }
                Err(linux_getrandom::Error::BadCount) => {
                    panic!("getrandom(2) returned an impossible byte count");
                }
            }

            URANDOM
                .fill(dest)
                .expect("failed to read entropy from /dev/urandom");
        }
    }
}

/// The backend of [`try_os_entropy`]: `dest` is non-empty, and may be partly
/// written when this returns `false`. Same sources as [`OsRng`], except that
/// `getrandom(2)` is asked not to block.
#[cfg(all(feature = "std", unix))]
fn try_fill(dest: &mut [u8]) -> bool {
    // `arc4random_buf` neither fails nor blocks.
    #[cfg(target_vendor = "apple")]
    {
        OsRng.fill_bytes(dest);
        true
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        #[cfg(all(feature = "linux-getrandom", target_os = "linux"))]
        match linux_getrandom::try_getrandom_nonblock(dest) {
            Ok(()) => return true,
            Err(linux_getrandom::Error::NotImplemented) => {} // fall through
            Err(_) => return false,
        }
        URANDOM.fill(dest).is_ok()
    }
}

#[cfg(all(feature = "std", unix))]
impl CryptoRng for OsRng {}

/// Operating-system entropy source for Windows, via the Win32 system CSPRNG.
///
/// Unlike Unix's `/dev/urandom`, Windows has no file-based entropy, so this
/// calls `ProcessPrng` (bcryptprimitives.dll) directly — the crate's only use
/// of `unsafe` outside the `ffi` module, confined here behind
/// `#![allow(unsafe_code)]`.
#[cfg(all(feature = "std", windows))]
mod os_windows {
    #![allow(unsafe_code)]
    use super::{CryptoRng, RngCore};

    // `BOOL ProcessPrng(PBYTE pbData, SIZE_T cbData)` — documented to always
    // succeed (it returns TRUE), drawing from the same CSPRNG as BCryptGenRandom.
    // `kind = "raw-dylib"` synthesizes the import from the DLL directly: the
    // Windows SDK ships bcryptprimitives.dll but no import `.lib` for it (this is
    // the approach the `getrandom` crate uses for the same function).
    #[link(name = "bcryptprimitives", kind = "raw-dylib")]
    unsafe extern "system" {
        fn ProcessPrng(data: *mut u8, len: usize) -> i32;
    }

    /// Operating-system entropy source.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct OsRng;

    impl RngCore for OsRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            if dest.is_empty() {
                return;
            }
            assert!(try_fill(dest), "ProcessPrng failed to produce entropy");
        }
    }

    impl CryptoRng for OsRng {}

    /// Draws `dest` from the system CSPRNG, reporting a failure as `false`.
    /// Also the backend of [`try_os_entropy`](super::try_os_entropy).
    pub(super) fn try_fill(dest: &mut [u8]) -> bool {
        // SAFETY: `dest` is a valid, uniquely-borrowed range of `dest.len()`
        // bytes, which is all the callee writes.
        let ok = unsafe { ProcessPrng(dest.as_mut_ptr(), dest.len()) };
        ok != 0
    }
}

#[cfg(all(feature = "std", windows))]
pub use os_windows::OsRng;
#[cfg(all(feature = "std", windows))]
use os_windows::try_fill;

#[cfg(all(test, feature = "std", any(unix, windows)))]
mod tests {
    use super::*;

    #[test]
    fn os_rng_fills_and_varies() {
        let mut rng = OsRng;
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut a);
        rng.fill_bytes(&mut b);
        // Astronomically unlikely to be all-zero or identical.
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn try_os_entropy_fills_and_varies() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        assert!(try_os_entropy(&mut a));
        assert!(try_os_entropy(&mut b));
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
        assert!(try_os_entropy(&mut []));
    }
}
