//! Interior mutability for per-key counters and the boxed key's cache.
//!
//! A target like thumbv6m can load and store aligned words, but lacks
//! atomic read-modify-write operations. Cell makes the entire key !Sync
//! there, including across interrupt handlers. A cache operation can still
//! encounter a busy cache through reentrancy.

#[cfg(not(target_has_atomic = "32"))]
type Storage = core::cell::Cell<u32>;
#[cfg(target_has_atomic = "32")]
use core::sync::atomic::{AtomicU32 as Storage, Ordering};

pub(super) struct Word(Storage);

impl Word {
    pub(super) fn new(value: u32) -> Self {
        Self(Storage::new(value))
    }

    #[inline]
    pub(super) fn get(&self) -> u32 {
        #[cfg(target_has_atomic = "32")]
        return self.0.load(Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "32"))]
        self.0.get()
    }

    #[inline]
    pub(super) fn next(&self) -> u32 {
        #[cfg(target_has_atomic = "32")]
        return self.0.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "32"))]
        {
            let value = self.0.get();
            self.0.set(value.wrapping_add(1));
            value
        }
    }
}

#[cfg(feature = "alloc")]
impl Word {
    #[inline]
    pub(super) fn set(&self, value: u32) {
        #[cfg(target_has_atomic = "32")]
        self.0.store(value, Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "32"))]
        self.0.set(value);
    }

    pub(super) fn get_mut(&mut self) -> &mut u32 {
        self.0.get_mut()
    }

    /// Only the busy flag needs acquire/release ordering. All access to
    /// the other cache words is serialized by this flag.
    pub(super) fn try_lock(&self) -> bool {
        #[cfg(target_has_atomic = "32")]
        return self
            .0
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok();
        #[cfg(not(target_has_atomic = "32"))]
        {
            self.0.replace(1) == 0
        }
    }

    pub(super) fn unlock(&self) {
        #[cfg(target_has_atomic = "32")]
        self.0.store(0, Ordering::Release);
        #[cfg(not(target_has_atomic = "32"))]
        self.0.set(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_returns_previous_value_and_wraps() {
        let counter = Word::new(u32::MAX);
        assert_eq!(counter.next(), u32::MAX);
        assert_eq!(counter.next(), 0);
        assert_eq!(counter.get(), 1);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn busy_cache_can_be_reacquired_after_release() {
        let flag = Word::new(0);
        assert!(flag.try_lock());
        assert!(!flag.try_lock());
        flag.unlock();
        assert!(flag.try_lock());
    }
}
