//! Constant-time sorting networks (the portable `djbsort` network used by
//! the reference implementation): the sequence of compare-exchange
//! positions depends only on the length, never on the data.

/// Branch-free compare-exchange: afterwards `a <= b` (signed).
#[inline(always)]
fn minmax_i32(a: &mut i32, b: &mut i32) {
    let ab = *b ^ *a;
    let mut c = b.wrapping_sub(*a);
    c ^= ab & (c ^ *b);
    c >>= 31;
    c &= ab;
    *a ^= c;
    *b ^= c;
}

/// Branch-free compare-exchange: afterwards `a <= b` (unsigned).
///
/// Like the reference, this assumes `|a - b| < 2^63`, which holds for every
/// caller (keys of at most 63 significant bits).
#[inline(always)]
fn minmax_u64(a: &mut u64, b: &mut u64) {
    let mut c = b.wrapping_sub(*a);
    c >>= 63;
    c = 0u64.wrapping_sub(c);
    c &= *a ^ *b;
    *a ^= c;
    *b ^= c;
}

macro_rules! djbsort {
    ($name:ident, $t:ty, $minmax:ident) => {
        pub(crate) fn $name(x: &mut [$t]) {
            let n = x.len();
            if n < 2 {
                return;
            }
            let mut top = 1usize;
            while top < n - top {
                top += top;
            }
            let mut p = top;
            while p > 0 {
                for i in 0..n - p {
                    if i & p == 0 {
                        let (lo, hi) = x.split_at_mut(i + p);
                        $minmax(&mut lo[i], &mut hi[0]);
                    }
                }
                let mut i = 0usize;
                let mut q = top;
                while q > p {
                    while i < n - q {
                        if i & p == 0 {
                            let mut a = x[i + p];
                            let mut r = q;
                            while r > p {
                                $minmax(&mut a, &mut x[i + r]);
                                r >>= 1;
                            }
                            x[i + p] = a;
                        }
                        i += 1;
                    }
                    q >>= 1;
                }
                p >>= 1;
            }
        }
    };
}

djbsort!(int32_sort, i32, minmax_i32);
djbsort!(uint64_sort, u64, minmax_u64);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts() {
        let mut s = 0x1234_5678_9abc_def0u64;
        for n in [0usize, 1, 2, 3, 7, 64, 100, 1000] {
            let mut v32: alloc::vec::Vec<i32> = (0..n)
                .map(|_| {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    s as i32
                })
                .collect();
            let mut v64: alloc::vec::Vec<u64> =
                v32.iter().map(|&v| (v as u32 as u64) << 20).collect();
            let mut e32 = v32.clone();
            e32.sort();
            let mut e64 = v64.clone();
            e64.sort();
            int32_sort(&mut v32);
            uint64_sort(&mut v64);
            assert_eq!(v32, e32);
            assert_eq!(v64, e64);
        }
    }
}
