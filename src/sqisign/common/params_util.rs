//! Compile-time helpers shared by the per-level parameter modules.

/// Little-endian limbs of `c·2^k − 1`.
pub(crate) const fn make_p<const N: usize>(c: u64, k: usize) -> [u64; N] {
    let mut r = [0u64; N];
    // c·2^k
    let w = k / 64;
    let b = k % 64;
    r[w] = c << b;
    if b != 0 && w + 1 < N {
        r[w + 1] = c >> (64 - b);
    }
    // − 1
    let mut i = 0;
    loop {
        let (d, borrow) = r[i].overflowing_sub(1);
        r[i] = d;
        if !borrow {
            break;
        }
        i += 1;
    }
    r
}
