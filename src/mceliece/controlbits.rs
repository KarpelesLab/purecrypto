//! Beneš-network control bits (the Nassimi–Sahni recursion in the
//! constant-time formulation of Bernstein, "Verified fast formulas for
//! control bits for permutation networks", 2020) and their application.
//!
//! A network for `n = 2^w` positions has `2w - 1` layers of `n/2`
//! conditional swaps; layer `s` (and its mirror) swaps positions
//! `i + j` and `i + j + 2^s`. The control bits of layer after layer are
//! packed little-endian, `n/16` bytes per layer — the secret-key `α`
//! encoding of the specification.

use alloc::vec;

use super::sort::int32_sort;

#[inline(always)]
fn int32_min(x: i32, y: i32) -> i32 {
    let xy = y ^ x;
    let mut z = y.wrapping_sub(x);
    z ^= xy & (z ^ y);
    z >>= 31;
    z &= xy;
    x ^ z
}

/// Computes the control bits for `pi` into `out` (positions `pos`,
/// `pos + step`, ...). `temp` holds `2n` words; `qs` is scratch for the
/// sub-permutations, at least `2n` entries.
#[allow(clippy::too_many_arguments)]
fn cbrecursion(
    out: &mut [u8],
    mut pos: usize,
    step: usize,
    pi: &[i16],
    w: usize,
    n: usize,
    temp: &mut [i32],
    qs: &mut [i16],
) {
    if w == 1 {
        out[pos >> 3] ^= (pi[0] as u8) << (pos & 7);
        return;
    }
    let (a, rest) = temp.split_at_mut(n);
    let b = &mut rest[..n];

    for x in 0..n {
        a[x] = (((pi[x] ^ 1) as i32) << 16) | pi[x ^ 1] as i32;
    }
    int32_sort(a); // A = (id<<16)+pibar

    for x in 0..n {
        let ax = a[x];
        let px = ax & 0xffff;
        let cx = int32_min(px, x as i32);
        b[x] = (px << 16) | cx;
    }
    // B = (p<<16)+c

    for x in 0..n {
        a[x] = (a[x] << 16) | x as i32; // A = (pibar<<16)+id
    }
    int32_sort(a); // A = (id<<16)+pibar^-1

    for x in 0..n {
        a[x] = (a[x] << 16).wrapping_add(b[x] >> 16); // A = (pibar^(-1)<<16)+pibar
    }
    int32_sort(a); // A = (id<<16)+pibar^2

    if w <= 10 {
        for x in 0..n {
            b[x] = ((a[x] & 0xffff) << 10) | (b[x] & 0x3ff);
        }
        for _ in 1..w - 1 {
            // B = (p<<10)+c
            for x in 0..n {
                a[x] = ((b[x] & !0x3ff) << 6) | x as i32; // A = (p<<16)+id
            }
            int32_sort(a); // A = (id<<16)+p^{-1}

            for x in 0..n {
                a[x] = (a[x] << 20) | b[x]; // A = (p^{-1}<<20)+(p<<10)+c
            }
            int32_sort(a); // A = (id<<20)+(pp<<10)+cp

            for x in 0..n {
                let ppcpx = a[x] & 0xfffff;
                let ppcx = (a[x] & 0xffc00) | (b[x] & 0x3ff);
                b[x] = int32_min(ppcx, ppcpx);
            }
        }
        for bx in b.iter_mut() {
            *bx &= 0x3ff;
        }
    } else {
        for x in 0..n {
            b[x] = (a[x] << 16) | (b[x] & 0xffff);
        }
        for i in 1..w - 1 {
            // B = (p<<16)+c
            for x in 0..n {
                a[x] = (b[x] & !0xffff) | x as i32;
            }
            int32_sort(a); // A = (id<<16)+p^(-1)

            for x in 0..n {
                a[x] = (a[x] << 16) | (b[x] & 0xffff);
            }
            // A = p^(-1)<<16+c

            if i < w - 2 {
                for x in 0..n {
                    b[x] = (a[x] & !0xffff) | (b[x] >> 16);
                }
                // B = (p^(-1)<<16)+p
                int32_sort(b); // B = (id<<16)+p^(-2)
                for x in 0..n {
                    b[x] = (b[x] << 16) | (a[x] & 0xffff);
                }
                // B = (p^(-2)<<16)+c
            }

            int32_sort(a);
            // A = id<<16+cp
            for x in 0..n {
                let cpx = (b[x] & !0xffff) | (a[x] & 0xffff);
                b[x] = int32_min(b[x], cpx);
            }
        }
        for bx in b.iter_mut() {
            *bx &= 0xffff;
        }
    }

    for x in 0..n {
        a[x] = ((pi[x] as i32) << 16) + x as i32;
    }
    int32_sort(a); // A = (id<<16)+pi^(-1)

    for j in 0..n / 2 {
        let x = 2 * j;
        let fj = b[x] & 1; // f[j]
        let fx = x as i32 + fj; // F[x]
        let fx1 = fx ^ 1; // F[x+1]

        out[pos >> 3] ^= (fj as u8) << (pos & 7);
        pos += step;

        b[x] = (a[x] << 16) | fx;
        b[x + 1] = (a[x + 1] << 16) | fx1;
    }
    // B = (pi^(-1)<<16)+F

    int32_sort(b); // B = (id<<16)+F(pi)

    pos += (2 * w - 3) * step * (n / 2);

    for k in 0..n / 2 {
        let y = 2 * k;
        let lk = b[y] & 1; // l[k]
        let ly = y as i32 + lk; // L[y]
        let ly1 = ly ^ 1; // L[y+1]

        out[pos >> 3] ^= (lk as u8) << (pos & 7);
        pos += step;

        a[y] = (ly << 16) | (b[y] & 0xffff);
        a[y + 1] = (ly1 << 16) | (b[y + 1] & 0xffff);
    }
    // A = (L<<16)+F(pi)

    int32_sort(a); // A = (id<<16)+F(pi(L)) = (id<<16)+M

    pos -= (2 * w - 2) * step * (n / 2);

    let (q, qrest) = qs.split_at_mut(n);
    for j in 0..n / 2 {
        q[j] = ((a[2 * j] & 0xffff) >> 1) as i16;
        q[j + n / 2] = ((a[2 * j + 1] & 0xffff) >> 1) as i16;
    }

    let (q0, q1) = q.split_at(n / 2);
    cbrecursion(out, pos, step * 2, q0, w - 1, n / 2, temp, qrest);
    cbrecursion(out, pos + step, step * 2, q1, w - 1, n / 2, temp, qrest);
}

/// Applies one layer of conditional swaps (stride `2^s`) to `p`, consuming
/// `p.len() / 2` control bits from `cb`, LSB first.
#[inline]
pub(crate) fn layer(p: &mut [u16], cb: &[u8], s: usize) {
    let n = p.len();
    let stride = 1usize << s;
    let mut index = 0usize;
    let mut i = 0;
    while i < n {
        for j in 0..stride {
            let m = 0u16.wrapping_sub(((cb[index >> 3] >> (index & 7)) & 1) as u16);
            let d = (p[i + j] ^ p[i + j + stride]) & m;
            p[i + j] ^= d;
            p[i + j + stride] ^= d;
            index += 1;
        }
        i += stride * 2;
    }
}

/// Applies the whole network (all `2w - 1` layers) to `p`, `p.len() = 2^w`:
/// afterwards `p[i]` holds the old `p[pi[i]]`.
pub(crate) fn apply_network(p: &mut [u16], cb: &[u8], w: usize) {
    let layer_bytes = p.len() >> 4;
    let mut off = 0;
    for s in 0..w {
        layer(p, &cb[off..], s);
        off += layer_bytes;
    }
    for s in (0..w - 1).rev() {
        layer(p, &cb[off..], s);
        off += layer_bytes;
    }
}

/// Control bits for the permutation `pi` of `{0, ..., 2^w - 1}`, written to
/// `out` (`(2w - 1) 2^(w-1)` bits). Returns `false` — never expected — if
/// the result fails to reproduce `pi`.
pub(crate) fn controlbits_from_permutation(out: &mut [u8], pi: &[i16], w: usize) -> bool {
    let n = 1usize << w;
    let len = ((2 * w - 1) * n / 2).div_ceil(8);
    out[..len].fill(0);
    let mut temp = vec![0i32; 2 * n];
    let mut qs = vec![0i16; 2 * n];
    cbrecursion(out, 0, 1, pi, w, n, &mut temp, &mut qs);

    // Check: the network maps the identity to pi. (This only looks at the
    // permutation, which is secret, so the comparison is constant time and
    // only its verdict is used.)
    let mut test: alloc::vec::Vec<u16> = (0..n as u16).collect();
    apply_network(&mut test, out, w);
    let mut diff = 0u16;
    for i in 0..n {
        diff |= pi[i] as u16 ^ test[i];
    }
    crate::zeroize::Zeroize::zeroize(&mut temp);
    crate::zeroize::Zeroize::zeroize(&mut qs);
    crate::zeroize::Zeroize::zeroize(&mut test);
    crate::ct::ConstantTimeEq::ct_eq(&diff, &0).declassify()
}

/// The inverse network (the layers in reverse order): afterwards
/// `p[pi[i]]` holds the old `p[i]`.
pub(crate) fn apply_network_inverse(p: &mut [u16], cb: &[u8], w: usize) {
    let layer_bytes = p.len() >> 4;
    let mut off = (2 * w - 1) * layer_bytes;
    for s in 0..w - 1 {
        off -= layer_bytes;
        layer(p, &cb[off..], s);
    }
    for s in (0..w).rev() {
        off -= layer_bytes;
        layer(p, &cb[off..], s);
    }
}
