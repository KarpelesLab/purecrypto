//! `/dev/urandom` through one cached handle per process.
//!
//! Keeping the file open avoids the open/close pair that would otherwise
//! dominate the cost of a small entropy draw. But a descriptor held for the
//! life of the process is only as good as the process's manners: a host that
//! closes descriptors it does not own — the `for fd in 3..max { close(fd) }`
//! or `closefrom(3)` of classic daemonisation code — frees the number, the
//! next `open` / `socket` / `accept` takes it over, and a blind read would
//! then return that object's bytes (a file's contents, whatever a peer sent)
//! as entropy. [`Urandom`] therefore records what the handle refers to when
//! it opens it, compares a fresh `fstat(2)` before every read, and reopens by
//! path when the two differ.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::IntoRawFd;
use std::sync::RwLock;

// O_CLOEXEC ensures the fd is not inherited across `execve(2)`, so a
// child process forked-then-exec'd by the host application cannot end
// up holding a stray fd to /dev/urandom. Stdlib's `File::open` adds
// O_CLOEXEC on modern Rust/Linux, but pinning it here makes the
// property local to this file rather than implicit in the toolchain
// version. The numeric value differs across Unix variants:
//   Linux        — O_CLOEXEC = 0o2_000_000
//   FreeBSD      — O_CLOEXEC = 0x0010_0000
//   OpenBSD      — O_CLOEXEC = 0x0001_0000
//   NetBSD       — O_CLOEXEC = 0x0040_0000
//   illumos/Sol. — O_CLOEXEC = 0x80_0000
// On other Unix targets we leave `custom_flags` at zero and rely on
// the stdlib default (no regression from the previous behaviour).
#[cfg(target_os = "linux")]
const O_CLOEXEC: i32 = 0o2_000_000;
#[cfg(target_os = "freebsd")]
const O_CLOEXEC: i32 = 0x0010_0000;
#[cfg(target_os = "openbsd")]
const O_CLOEXEC: i32 = 0x0001_0000;
#[cfg(target_os = "netbsd")]
const O_CLOEXEC: i32 = 0x0040_0000;
#[cfg(any(target_os = "illumos", target_os = "solaris"))]
const O_CLOEXEC: i32 = 0x80_0000;
#[cfg(not(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "illumos",
    target_os = "solaris",
)))]
const O_CLOEXEC: i32 = 0;

/// Which object an open file refers to, as `fstat(2)` reports it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    dev: u64,
    ino: u64,
    rdev: u64,
    char_device: bool,
}

impl Identity {
    fn of(file: &File) -> io::Result<Self> {
        let m = file.metadata()?;
        Ok(Identity {
            dev: m.dev(),
            ino: m.ino(),
            rdev: m.rdev(),
            char_device: m.file_type().is_char_device(),
        })
    }
}

/// An open handle and what it referred to when it was opened.
struct Handle {
    file: File,
    opened_as: Identity,
}

impl Handle {
    /// Whether the descriptor still refers to the object that was opened.
    fn is_intact(&self) -> bool {
        Identity::of(&self.file).is_ok_and(|now| now == self.opened_as)
    }
}

/// An entropy device read through a cached handle; see the module docs.
///
/// The lock is only ever *tried*. The cache is an optimisation, so a caller
/// that cannot have it at once opens its own handle instead of waiting, and a
/// child forked while another thread held the lock cannot deadlock on it.
pub(super) struct Urandom {
    path: &'static str,
    cached: RwLock<Option<Handle>>,
}

impl Urandom {
    /// A reader for the device at `path`, opened on first use.
    pub(super) const fn new(path: &'static str) -> Self {
        Urandom {
            path,
            cached: RwLock::new(None),
        }
    }

    /// Fills `dest` from the device. On an error `dest` may be partly
    /// written and must not be used.
    pub(super) fn fill(&self, dest: &mut [u8]) -> io::Result<()> {
        if let Ok(cached) = self.cached.try_read()
            && let Some(handle) = cached.as_ref()
            && handle.is_intact()
        {
            return (&handle.file).read_exact(dest);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(O_CLOEXEC)
            .open(self.path)?;
        (&file).read_exact(dest)?;
        self.cache(file);
        Ok(())
    }

    /// Keeps `file` for later calls, unless another thread already cached a
    /// good handle (or is busy doing so); then it is simply closed.
    fn cache(&self, file: File) {
        // Without an identity to compare against the handle must not be
        // reused. That is the case under a sandbox that allows `open` and
        // `read` but refuses `fstat`.
        let Ok(opened_as) = Identity::of(&file) else {
            return;
        };
        let Ok(mut slot) = self.cached.try_write() else {
            return;
        };
        if slot.as_ref().is_some_and(Handle::is_intact) {
            return;
        }
        if let Some(stale) = slot.replace(Handle { file, opened_as }) {
            // The descriptor number belongs to someone else now (or to
            // nobody). Dropping the `File` would close it under them.
            let _ = stale.file.into_raw_fd();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    // The crate has no `libc` dependency, so the few raw descriptor calls
    // these tests need are declared inline.
    #[allow(unsafe_code)]
    mod sys {
        unsafe extern "C" {
            pub(super) fn fcntl(fd: i32, cmd: i32, ...) -> i32;
            pub(super) fn dup2(old: i32, new: i32) -> i32;
        }
    }

    /// `F_GETFD`: the descriptor flags, negative if `fd` is not open.
    #[allow(unsafe_code)]
    fn fd_flags(fd: i32) -> i32 {
        const F_GETFD: i32 = 1;
        // SAFETY: `F_GETFD` takes no further argument and only reads the
        // descriptor table.
        unsafe { sys::fcntl(fd, F_GETFD) }
    }

    fn cached_fd(dev: &Urandom) -> i32 {
        let slot = dev.cached.read().unwrap();
        slot.as_ref().expect("a handle is cached").file.as_raw_fd()
    }

    #[test]
    fn handle_is_cached_and_reused() {
        let dev = Urandom::new("/dev/urandom");
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        dev.fill(&mut a).unwrap();
        let fd = cached_fd(&dev);
        dev.fill(&mut b).unwrap();
        assert_eq!(cached_fd(&dev), fd);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    /// The cached fd must carry `FD_CLOEXEC` so it is not inherited across
    /// `execve(2)`.
    #[test]
    fn handle_is_cloexec() {
        // On targets where we don't set the flag (no known O_CLOEXEC
        // constant) the stdlib usually sets it anyway on modern Rust, but
        // we don't guarantee it here.
        if O_CLOEXEC == 0 {
            return;
        }
        const FD_CLOEXEC: i32 = 1;
        let dev = Urandom::new("/dev/urandom");
        dev.fill(&mut [0u8; 16]).unwrap();
        let flags = fd_flags(cached_fd(&dev));
        assert!(flags >= 0, "fcntl(F_GETFD) failed");
        assert!(
            flags & FD_CLOEXEC != 0,
            "/dev/urandom fd missing FD_CLOEXEC (got flags = {flags:#x})"
        );
    }

    /// A host that closes our descriptor and gets the number back for a file
    /// of its own must not have that file's contents served as entropy — nor
    /// have its file closed by us.
    #[test]
    #[cfg_attr(miri, ignore)] // `dup2` is not available under Miri
    fn hijacked_descriptor_is_not_read() {
        let dev = Urandom::new("/dev/urandom");
        dev.fill(&mut [0u8; 16]).unwrap();
        let fd = cached_fd(&dev);

        // A fixed, endless stream is the worst case: every read succeeds.
        // (`dup2` closes and reuses the number in one step, so no other test
        // thread can take it in between.)
        let zeros = File::open("/dev/zero").unwrap();
        // SAFETY: both descriptors are open; replacing `fd` behind its owner
        // is the situation under test.
        #[allow(unsafe_code)]
        let rc = unsafe { sys::dup2(zeros.as_raw_fd(), fd) };
        assert_eq!(rc, fd);

        let mut out = [0u8; 32];
        dev.fill(&mut out).unwrap();
        assert_ne!(out, [0u8; 32], "read the descriptor's new owner");
        assert_ne!(cached_fd(&dev), fd, "the stale handle was kept");
        assert!(fd_flags(fd) >= 0, "the new owner's descriptor was closed");

        // The replacement is cached in turn.
        let fresh = cached_fd(&dev);
        dev.fill(&mut out).unwrap();
        assert_eq!(cached_fd(&dev), fresh);

        // SAFETY: `fd` is the duplicate made above; nothing else owns it.
        #[allow(unsafe_code)]
        drop(unsafe { File::from_raw_fd(fd) });
    }

    /// Failures are reported, not panicked on: `try_os_entropy` relies on it.
    #[test]
    fn a_missing_or_exhausted_device_is_an_error() {
        let mut out = [0u8; 16];
        assert!(Urandom::new("/dev/no-such-device").fill(&mut out).is_err());
        let empty = Urandom::new("/dev/null");
        assert!(empty.fill(&mut out).is_err());
        assert!(empty.cached.read().unwrap().is_none());
    }

    /// A cache another thread is holding is bypassed, never waited for.
    #[test]
    fn a_busy_cache_does_not_block() {
        let dev = Urandom::new("/dev/urandom");
        let busy = dev.cached.write().unwrap();
        let mut out = [0u8; 32];
        dev.fill(&mut out).unwrap();
        assert_ne!(out, [0u8; 32]);
        drop(busy);
        assert!(dev.cached.read().unwrap().is_none());
    }
}
