//! Chunked, fail-closed filling from a host entropy import that cannot signal
//! failure — the browser / generic-host `purecrypto.random_get` backend in
//! [`wasm`](super::wasm).
//!
//! The import has no return value, so a glue implementation that silently
//! does nothing — a `try`/`catch` swallowing the `SecurityError`
//! `crypto.getRandomValues` raises on a non-secure origin, an early return at
//! the 65536-byte chunk boundary, a Node shim that forgets to write back —
//! would hand back whatever was already in linear memory (zeros, for a fresh
//! allocation) and `OsRng` would report success. Every sibling backend fails
//! closed (Unix panics, WASI asserts on errno, Windows asserts, Apple's
//! `arc4random_buf` aborts internally), so this one must too.
//!
//! The defence is to never ask the host for more than [`MAX_CHUNK`] bytes at
//! once (nor fewer than `TAIL_WINDOW`, so an honest short draw cannot match
//! the sentinel by chance), pre-poison each chunk with a position-dependent
//! sentinel pattern, and verify after the call that the pattern is gone —
//! including from the final bytes of the chunk, so "wrote only a prefix" is
//! caught as well as "wrote nothing". Chunking on this side matters: `crypto.getRandomValues`
//! rejects requests above 65536 bytes, so host glue typically loops over
//! chunks of that size, and glue whose loop stops after the first chunk
//! would otherwise pass a single whole-buffer "did anything change?" check
//! while leaving the tail as the deterministic sentinel.
//!
//! None of this is a randomness test: it cannot detect a weak or repeated
//! stream, only a host that did not write (all of) the bytes it was asked for.
//!
//! The logic is pure so it can be unit-tested natively with mock hosts; the
//! module is compiled on the wasm target that uses it and under `test`.

/// Largest request handed to the host in one call. Equals the per-call cap
/// of `crypto.getRandomValues`, so glue need not chunk on its side.
pub(super) const MAX_CHUNK: usize = 65536;

/// Number of trailing bytes of each chunk that must no longer hold the
/// sentinel. A genuine random draw matches the sentinel there with
/// probability 2^-128, so the check cannot false-positive in practice.
///
/// This is also the smallest request ever handed to the host: a shorter
/// `dest` is served through a `TAIL_WINDOW`-byte scratch buffer and the
/// prefix copied out. Checking a short chunk directly would fail closed on an
/// honest host whenever its output happened to equal the sentinel — for a
/// one-byte draw that is one call in 256.
const TAIL_WINDOW: usize = 16;

/// Byte written at index `i` before calling the host, so that "the host
/// wrote nothing" is distinguishable from a legitimate result. Position-
/// dependent so a host that memsets a constant is caught too.
#[inline]
fn sentinel(i: usize) -> u8 {
    0xA5 ^ (i as u8)
}

/// Overwrites `chunk` with the sentinel pattern ahead of the host call.
pub(super) fn poison(chunk: &mut [u8]) {
    for (i, b) in chunk.iter_mut().enumerate() {
        *b = sentinel(i);
    }
}

/// Verifies, after the host call, that `chunk` (previously [`poison`]ed) was
/// actually written. Returns a description of the failure for the panic
/// message. Not a randomness test.
pub(super) fn check(chunk: &[u8]) -> Result<(), &'static str> {
    if chunk.iter().enumerate().all(|(i, &b)| b == sentinel(i)) {
        return Err("wrote nothing: the entropy buffer still holds the pre-call sentinel pattern");
    }
    if chunk.len() >= TAIL_WINDOW {
        let start = chunk.len() - TAIL_WINDOW;
        if chunk[start..]
            .iter()
            .enumerate()
            .all(|(i, &b)| b == sentinel(start + i))
        {
            return Err(
                "wrote only a prefix of the request: its final bytes still hold the pre-call \
                 sentinel pattern",
            );
        }
        // A host that zeroes the buffer instead of filling it is the other
        // common failure. Only check where a genuine all-zero draw is
        // impossible in practice (2^-128 at 16 bytes); shorter draws would
        // false-positive.
        if chunk.iter().all(|&b| b == 0) {
            return Err("returned all-zero bytes");
        }
    }
    Ok(())
}

/// Fills `dest` through `host`, handing it between [`TAIL_WINDOW`] and
/// [`MAX_CHUNK`] bytes per call and failing closed (panicking) on any chunk
/// the host did not fill.
pub(super) fn fill_chunked(dest: &mut [u8], host: impl FnMut(&mut [u8])) {
    if let Err(what) = try_fill_chunked(dest, host) {
        panic!("purecrypto.random_get host import {what}");
    }
}

/// [`fill_chunked`], returning the description of the failure instead of
/// panicking with it. `dest` then holds no usable entropy.
pub(super) fn try_fill_chunked(
    dest: &mut [u8],
    mut host: impl FnMut(&mut [u8]),
) -> Result<(), &'static str> {
    for chunk in dest.chunks_mut(MAX_CHUNK) {
        if chunk.len() < TAIL_WINDOW {
            // Only the last chunk can be this short. Draw a full window so
            // the sentinel check keeps its 2^-128 false-positive rate, then
            // hand back the prefix. The unused tail is fresh entropy nobody
            // will consume; wipe it rather than leave it on the stack.
            let mut scratch = [0u8; TAIL_WINDOW];
            fill_one(&mut scratch, &mut host)?;
            chunk.copy_from_slice(&scratch[..chunk.len()]);
            crate::zeroize::Zeroize::zeroize(&mut scratch);
        } else {
            fill_one(chunk, &mut host)?;
        }
    }
    Ok(())
}

/// One poisoned, checked host call over `chunk` (`TAIL_WINDOW..=MAX_CHUNK`
/// bytes).
fn fill_one(chunk: &mut [u8], host: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
    debug_assert!((TAIL_WINDOW..=MAX_CHUNK).contains(&chunk.len()));
    poison(chunk);
    host(chunk);
    check(chunk)
}

// The mock host records every request length in a `Vec`, and two of the cases
// need buffers larger than `MAX_CHUNK` (64 KiB) to cross a chunk boundary at
// all, so the tests — not the module under test — need a heap.
#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// A deterministic stand-in for a working host CSPRNG (xorshift32).
    struct MockHost {
        state: u32,
        /// Sizes of every request received, in order.
        requests: Vec<usize>,
    }

    impl MockHost {
        fn new() -> Self {
            MockHost {
                state: 0x1234_5678,
                requests: Vec::new(),
            }
        }
        fn next(&mut self) -> u8 {
            let mut x = self.state;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            self.state = x;
            x as u8
        }
        /// Writes the first `n` bytes of `buf` (the rest is left as-is).
        fn write_prefix(&mut self, buf: &mut [u8], n: usize) {
            for b in buf[..n].iter_mut() {
                *b = self.next();
            }
        }
    }

    fn holds_sentinel(chunk: &[u8]) -> bool {
        chunk.iter().enumerate().all(|(i, &b)| b == sentinel(i))
    }

    #[test]
    fn honest_host_fills_every_chunk() {
        // Three chunks: two full ones and a short tail, so both the chunk
        // boundaries and the final partial request are exercised.
        let len = 2 * MAX_CHUNK + 100;
        let mut dest = vec![0u8; len];
        let mut host = MockHost::new();
        fill_chunked(&mut dest, |chunk| {
            host.requests.push(chunk.len());
            let n = chunk.len();
            host.write_prefix(chunk, n);
        });
        assert_eq!(host.requests, [MAX_CHUNK, MAX_CHUNK, 100]);
        // No chunk still carries the sentinel; in particular the tail of
        // every chunk was written.
        for chunk in dest.chunks(MAX_CHUNK) {
            assert!(!holds_sentinel(chunk));
            assert!(!holds_sentinel(&chunk[chunk.len() - TAIL_WINDOW..]));
        }
    }

    /// A request shorter than the check window is served from one full-window
    /// draw: the host sees `TAIL_WINDOW` bytes, and `dest` gets the prefix of
    /// what it wrote.
    #[test]
    fn short_requests_draw_a_full_window() {
        for len in 1..TAIL_WINDOW {
            let mut dest = vec![0u8; len];
            let mut calls = 0;
            let mut host = MockHost::new();
            let mut expect = MockHost::new();
            fill_chunked(&mut dest, |chunk| {
                calls += 1;
                assert_eq!(chunk.len(), TAIL_WINDOW, "len {len}");
                let n = chunk.len();
                host.write_prefix(chunk, n);
            });
            assert_eq!(calls, 1, "len {len}");
            let mut want = vec![0u8; len];
            expect.write_prefix(&mut want, len);
            assert_eq!(dest, want, "len {len}");
        }
    }

    /// Regression: a one-byte draw whose value happens to equal the sentinel
    /// byte used to be rejected as "wrote nothing" — an honest host tripped it
    /// once in 256 calls. Padding the request to a full window makes such a
    /// coincidence 2^-128 instead.
    #[test]
    fn short_draw_equal_to_the_sentinel_is_accepted() {
        for len in 1..TAIL_WINDOW {
            let mut dest = vec![0u8; len];
            let mut host = MockHost::new();
            fill_chunked(&mut dest, |chunk| {
                // Exactly the bytes `check` would have refused had the request
                // been `len` bytes long, followed by genuine-looking output.
                for (i, b) in chunk[..len].iter_mut().enumerate() {
                    *b = sentinel(i);
                }
                let n = chunk.len();
                host.write_prefix(&mut chunk[len..], n - len);
            });
            assert!(holds_sentinel(&dest), "len {len}");
        }
    }

    /// A trailing chunk shorter than the window (a `dest` just past a chunk
    /// boundary) takes the same padded path as a short request.
    #[test]
    fn trailing_short_chunk_draws_a_full_window() {
        let mut dest = vec![0u8; MAX_CHUNK + 3];
        let mut host = MockHost::new();
        fill_chunked(&mut dest, |chunk| {
            host.requests.push(chunk.len());
            let n = chunk.len();
            host.write_prefix(chunk, n);
        });
        assert_eq!(host.requests, [MAX_CHUNK, TAIL_WINDOW]);
        assert!(!holds_sentinel(&dest[MAX_CHUNK..]));
    }

    /// The regression this module exists for: glue that fills the first
    /// 65536-byte request and then stops used to pass a whole-buffer
    /// "did anything change?" check, leaving the tail as the sentinel.
    #[test]
    #[should_panic(expected = "wrote nothing")]
    fn host_that_stops_after_first_chunk_is_rejected() {
        let mut dest = vec![0u8; MAX_CHUNK + 100];
        let mut host = MockHost::new();
        let mut served = 0usize;
        fill_chunked(&mut dest, |chunk| {
            if served == 0 {
                let n = chunk.len();
                host.write_prefix(chunk, n);
            }
            served += chunk.len();
        });
    }

    /// A host that writes only part of each request (an off-by-one in the
    /// glue's chunk loop, say) is caught by the tail-window check.
    #[test]
    #[should_panic(expected = "wrote only a prefix")]
    fn host_that_writes_a_partial_chunk_is_rejected() {
        let mut dest = vec![0u8; 4096];
        let mut host = MockHost::new();
        fill_chunked(&mut dest, |chunk| {
            let n = chunk.len() / 2;
            host.write_prefix(chunk, n);
        });
    }

    #[test]
    #[should_panic(expected = "wrote nothing")]
    fn host_that_writes_nothing_is_rejected() {
        let mut dest = [0u8; 32];
        fill_chunked(&mut dest, |_| {});
    }

    /// The same failures come back as values from the non-panicking form,
    /// which the best-effort `try_os_entropy` path is built on.
    #[test]
    fn try_fill_reports_instead_of_panicking() {
        let mut dest = vec![0u8; 100];
        let r = try_fill_chunked(&mut dest, |_| {});
        assert!(r.unwrap_err().starts_with("wrote nothing"));
        let r = try_fill_chunked(&mut dest, |chunk| chunk.fill(0));
        assert_eq!(r, Err("returned all-zero bytes"));
        let mut host = MockHost::new();
        let r = try_fill_chunked(&mut dest, |chunk| host.write_prefix(chunk, 50));
        assert!(r.unwrap_err().starts_with("wrote only a prefix"));
        let r = try_fill_chunked(&mut dest, |chunk| host.write_prefix(chunk, 100));
        assert_eq!(r, Ok(()));
    }

    #[test]
    #[should_panic(expected = "returned all-zero bytes")]
    fn host_that_zeroes_is_rejected() {
        let mut dest = [0u8; 32];
        fill_chunked(&mut dest, |chunk| chunk.fill(0));
    }

    /// A short request is padded to the full window before the host call, so
    /// a host that zeroes the buffer is caught there too: an honest 16-byte
    /// draw is all-zero with probability 2^-128.
    #[test]
    #[should_panic(expected = "returned all-zero bytes")]
    fn short_all_zero_draw_is_rejected() {
        let mut dest = [0u8; 8];
        fill_chunked(&mut dest, |chunk| chunk.fill(0));
    }

    #[test]
    fn check_reports_each_failure_class() {
        let mut buf = [0u8; 64];
        poison(&mut buf);
        assert!(check(&buf).unwrap_err().starts_with("wrote nothing"));

        let mut host = MockHost::new();
        host.write_prefix(&mut buf, 40);
        assert!(check(&buf).unwrap_err().starts_with("wrote only a prefix"));

        host.write_prefix(&mut buf, 64);
        assert_eq!(check(&buf), Ok(()));

        buf.fill(0);
        assert_eq!(check(&buf), Err("returned all-zero bytes"));
    }
}
