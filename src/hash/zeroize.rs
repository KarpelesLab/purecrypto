//! Thin wrappers over [`crate::zeroize::Zeroize`] for the hasher states.
//!
//! Kept so the per-algorithm `Digest::zeroize` impls read as
//! `zero_words(&mut self.h); zero_bytes(&mut self.block)`; the wiping itself
//! is the volatile-store one from the public [`zeroize`](crate::zeroize)
//! module.

use crate::zeroize::Zeroize;

/// Message schedule of a portable compression function: the block loaded as
/// words and, for most hashes, expanded from there.
///
/// Under HMAC (and for a keyed BLAKE2) the block is the padded key or one XOR
/// away from it, so the schedule is key-equivalent and must not be left behind
/// in a dead stack frame. Wiping it after every block would slow bulk hashing
/// down, so whoever drives the compression (`update`, `finalize`, the HMAC fast
/// paths) owns one `Schedule`, lends it to every compression it runs, and has
/// it wiped once, when it goes out of scope.
///
/// It starts out empty and is filled by the first portable compression: a call
/// that compresses nothing, or whose blocks all go to a hardware backend,
/// neither initialises nor wipes the array.
pub(super) struct Schedule<T: Zeroize + Copy + Default, const N: usize>(Option<Words<T, N>>);

/// Word-aligned whatever `T` is, so that the wipe is whole-word stores only.
#[repr(align(8))]
struct Words<T, const N: usize>([T; N]);

impl<T: Zeroize + Copy + Default, const N: usize> Schedule<T, N> {
    #[inline]
    pub(super) const fn new() -> Self {
        Schedule(None)
    }

    /// The array, zeroed on first use; afterwards it holds whatever the last
    /// compression left there.
    #[inline]
    pub(super) fn get(&mut self) -> &mut [T; N] {
        &mut self.0.get_or_insert_with(|| Words([T::default(); N])).0
    }

    /// Zeroes the array if it was ever used.
    #[inline]
    fn wipe(&mut self) {
        if let Some(words) = &mut self.0 {
            words.0.zeroize();
        }
    }
}

impl<T: Zeroize + Copy + Default, const N: usize> Drop for Schedule<T, N> {
    #[inline]
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Makes the compiler write a [`Schedule`] array back to memory and reload its
/// words from there.
///
/// In an unrolled compression every schedule index is a constant, so LLVM
/// promotes the whole array to registers for the length of the block — and, as
/// it does not fit, to spill slots in the compression's own frame, where the
/// caller's wipe does not reach. Calling this every few rounds keeps the words
/// in the array instead. It costs next to nothing: the reloads are not on the
/// rounds' critical path.
#[inline(always)]
pub(super) fn settle<T, const N: usize>(w: &mut [T; N]) {
    core::hint::black_box(w);
}

/// Overwrites `bytes` with zeros.
#[inline]
pub(super) fn zero_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// Overwrites a slice of integer words with zeros.
#[inline]
pub(super) fn zero_words<T: Zeroize>(words: &mut [T]) {
    words.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_is_zeroed_kept_and_wiped() {
        let mut w = Schedule::<u32, 16>::new();
        w.wipe(); // Unused: nothing to do.
        assert!(w.0.is_none());
        assert_eq!(*w.get(), [0u32; 16]);
        w.get().fill(0xDEAD_BEEF);
        assert_eq!(*w.get(), [0xDEAD_BEEF; 16]);
        w.wipe();
        assert_eq!(*w.get(), [0u32; 16]);
    }

    #[test]
    fn wipes() {
        let mut bytes = [0xABu8; 16];
        zero_bytes(&mut bytes);
        assert_eq!(bytes, [0u8; 16]);

        let mut words = [0xDEAD_BEEFu32; 8];
        zero_words(&mut words);
        assert_eq!(words, [0u32; 8]);
    }
}
