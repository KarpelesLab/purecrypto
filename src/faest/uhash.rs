//! The universal hashes of spec §4.2: `VOLEHash` (the four-output
//! consistency hash over GF(2^λ)) and `ZKHash` (the QuickSilver batching
//! hash), the latter in the degree-7 prover form and the verifier form.

use super::field::{Clmul, Field};
use super::params::D_ZK;

/// `VOLEHash(sd, x)` over `ℓ' + 4` field elements `x` (`ℓ' = ℓ + d_zk − 1`)
/// stored as consecutive `λ/8`-byte rows; `sd` is `8λ/8 + 8` bytes
/// (`r₀..r₃ ‖ s₀..s₃ ‖ t`). Writes the four outputs (`4λ/8` bytes) to `h`.
pub(crate) fn vole_hash<F: Field>(h: &mut [u8], sd: &[u8], x: &[u8], ell: usize, cl: Clmul) {
    let lb = F::BYTES;
    let ell_prime = ell + D_ZK - 1;
    let mut s = [F::default(); 5];
    for (i, si) in s[..4].iter_mut().enumerate() {
        *si = F::load(&sd[(4 + i) * lb..]);
    }
    let mut t = [0u8; 32];
    t[..8].copy_from_slice(&sd[8 * lb..8 * lb + 8]);
    s[4] = F::load(&t);
    let x0 = F::load(x);
    let mut y = [x0; 5];
    for i in 1..ell_prime {
        let xi = F::load(&x[i * lb..]);
        for j in 0..5 {
            y[j] = y[j].mul(&s[j], cl) + xi;
        }
    }
    for i in 0..4 {
        let r = F::load(&sd[i * lb..]);
        let v = r.mul(&y[0], cl) + y[i + 1] + F::load(&x[(ell_prime + i) * lb..]);
        v.store(&mut h[i * lb..]);
    }
}

/// `ZKHash` state for the verifier (degree-1 inputs).
pub(crate) struct ZkHash<F: Field> {
    h0: F,
    h1: F,
    s: F,
    t: u64,
    r0: F,
    r1: F,
}

impl<F: Field> ZkHash<F> {
    /// Keys the hash with `sd = r₀ ‖ r₁ ‖ s ‖ t` (`3λ/8 + 8` bytes).
    pub(crate) fn new(sd: &[u8]) -> Self {
        let lb = F::BYTES;
        ZkHash {
            h0: F::default(),
            h1: F::default(),
            s: F::load(&sd[2 * lb..]),
            t: u64::from_le_bytes(sd[3 * lb..3 * lb + 8].try_into().expect("8 bytes")),
            r0: F::load(sd),
            r1: F::load(&sd[lb..]),
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, v: &F, cl: Clmul) {
        self.h0 = self.h0.mul(&self.s, cl) + *v;
        self.h1 = self.h1.mul_u64(self.t, cl) + *v;
    }

    pub(crate) fn finalize(&self, x1: &F, cl: Clmul) -> F {
        self.r0.mul(&self.h0, cl) + self.r1.mul(&self.h1, cl) + *x1
    }
}

/// `ZKHash` state for the prover: one hash per coefficient of the degree-7
/// constraint polynomials.
pub(crate) struct ZkHash7<F: Field> {
    h0: [F; 7],
    h1: [F; 7],
    s: F,
    t: u64,
    r0: F,
    r1: F,
}

impl<F: Field> ZkHash7<F> {
    pub(crate) fn new(sd: &[u8]) -> Self {
        let lb = F::BYTES;
        ZkHash7 {
            h0: [F::default(); 7],
            h1: [F::default(); 7],
            s: F::load(&sd[2 * lb..]),
            t: u64::from_le_bytes(sd[3 * lb..3 * lb + 8].try_into().expect("8 bytes")),
            r0: F::load(sd),
            r1: F::load(&sd[lb..]),
        }
    }

    /// Feeds the seven coefficients of one degree-7 constraint.
    #[inline]
    pub(crate) fn update(&mut self, v: &[F], cl: Clmul) {
        for d in 0..7 {
            self.h0[d] = self.h0[d].mul(&self.s, cl) + v[d];
            self.h1[d] = self.h1[d].mul_u64(self.t, cl) + v[d];
        }
    }

    /// Feeds a degree-2 constraint raised to degree 7 (multiplied by the
    /// public `X⁵`): only its coefficients of degree 5 (`v1`) and 6 (`v2`)
    /// are non-zero.
    #[inline]
    pub(crate) fn raise_and_update(&mut self, v1: &F, v2: &F, cl: Clmul) {
        for d in 0..7 {
            self.h0[d] = self.h0[d].mul(&self.s, cl);
            self.h1[d] = self.h1[d].mul_u64(self.t, cl);
        }
        self.h0[5] += *v1;
        self.h1[5] += *v1;
        self.h0[6] += *v2;
        self.h1[6] += *v2;
    }

    /// Writes `ã₀` (`λ/8` bytes) and `ã₁..ã₆` (`6λ/8` bytes).
    pub(crate) fn finalize(&self, a0: &mut [u8], a1toi: &mut [u8], x1: &[F; 7], cl: Clmul) {
        let lb = F::BYTES;
        for i in 0..7 {
            let v = self.r0.mul(&self.h0[i], cl) + self.r1.mul(&self.h1[i], cl) + x1[i];
            if i == 0 {
                v.store(a0);
            } else {
                v.store(&mut a1toi[(i - 1) * lb..]);
            }
        }
    }
}

impl<F: Field> Drop for ZkHash7<F> {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.h0);
        crate::zeroize::Zeroize::zeroize(&mut self.h1);
    }
}
