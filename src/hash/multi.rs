//! Compute several fixed-size digests of the same byte stream.

use super::{HashAlgorithm, HashOutput, Hasher};
use alloc::vec::Vec;

/// Feed the same bytes to several runtime-selected hashers in one pass.
///
/// The `alloc` feature provides this helper. It stores one [`Hasher`] per
/// algorithm and retains no copy of the message. With `std` it also
/// implements `std::io::Write` for use with `std::io::copy`.
///
/// ```
/// use purecrypto::hash::{HashAlgorithm, MultiHasher};
///
/// let algorithms = [HashAlgorithm::Sha256, HashAlgorithm::Blake3];
/// let mut hashes = MultiHasher::new(&algorithms);
/// hashes.update(b"a");
/// hashes.update(b"bc");
/// for (algorithm, digest) in algorithms.into_iter().zip(hashes.finalize()) {
///     assert_eq!(digest, algorithm.digest(b"abc"));
/// }
/// ```
pub struct MultiHasher {
    states: Vec<Hasher>,
}

impl MultiHasher {
    /// Selects the digests, preserving order and duplicates. An empty
    /// selection produces an empty result.
    pub fn new(algorithms: &[HashAlgorithm]) -> Self {
        Self {
            states: algorithms
                .iter()
                .copied()
                .map(HashAlgorithm::hasher)
                .collect(),
        }
    }

    /// Selected algorithms in result order.
    pub fn algorithms(&self) -> impl ExactSizeIterator<Item = HashAlgorithm> + '_ {
        self.states.iter().map(Hasher::algorithm)
    }

    /// Adds a chunk to every digest without allocating.
    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        let data = data.as_ref();
        for state in &mut self.states {
            state.update(data);
        }
    }

    /// Returns the digests in the order passed to [`Self::new`].
    pub fn finalize(self) -> Vec<HashOutput> {
        self.states.into_iter().map(Hasher::finalize).collect()
    }

    /// Returns the digests and reuses the selected hashers for a new message.
    pub fn finalize_reset(&mut self) -> Vec<HashOutput> {
        self.states.iter_mut().map(Hasher::finalize_reset).collect()
    }

    /// Discards the current message and retains the selected algorithms.
    pub fn reset(&mut self) {
        for state in &mut self.states {
            state.reset();
        }
    }
}

impl core::fmt::Write for MultiHasher {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.update(s);
        Ok(())
    }
}

#[cfg(feature = "std")]
impl std::io::Write for MultiHasher {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;

    #[test]
    fn all_digests_preserve_order_and_reset() {
        let mut algorithms = HashAlgorithm::ALL.to_vec();
        algorithms.push(HashAlgorithm::Sha256);
        let mut hashes = MultiHasher::new(&algorithms);
        assert!(hashes.algorithms().eq(algorithms.iter().copied()));
        hashes.update(b"discard");
        hashes.reset();
        hashes.write_str("ab").unwrap();
        hashes.update([]);
        hashes.update(b"c");
        for message in [b"abc".as_slice(), b""] {
            let outputs = hashes.finalize_reset();
            assert_eq!(outputs.len(), algorithms.len());
            for (&alg, digest) in algorithms.iter().zip(outputs) {
                assert_eq!(digest, alg.digest(message), "{alg:?}");
            }
        }
        assert!(MultiHasher::new(&[]).finalize().is_empty());
    }

    #[cfg(feature = "std")]
    #[test]
    fn copy_writes_to_all_hashers() {
        let data = [42u8; 16387];
        let algorithms = [HashAlgorithm::Sha256, HashAlgorithm::Blake3];
        let mut hashes = MultiHasher::new(&algorithms);
        let n = std::io::copy(&mut data.as_slice(), &mut hashes).unwrap();
        assert_eq!(n, data.len() as u64);
        assert_eq!(
            hashes.finalize(),
            algorithms.map(|alg| alg.digest(data.as_slice()))
        );
    }
}
