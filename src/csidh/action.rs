//! The constant-time class-group action, public-key validation and private
//! exponent sampling.
//!
//! # The constant-time action
//!
//! The reference `csidh()` is variable time: it skips primes whose exponent
//! is zero and walks each prime exactly `|ei|` times, in the direction given
//! by the sign of `ei`. This implementation follows the two-point
//! dummy-isogeny method of Onuki–Aikawa–Yamazaki–Takagi ("(Short Paper) A
//! Faster Constant-Time Algorithm of CSIDH Keeping Two Points", IWSEC 2019,
//! <https://ia.cr/2019/353>), built on the dummy isogenies of
//! Meyer–Campos–Reith ("On Lions and Elligators", PQCrypto 2019,
//! <https://ia.cr/2018/1198>), which keeps the original key space
//! `[−B, B]^n` and therefore the original public keys:
//!
//! * every prime `ℓi` is visited exactly `B` times (a public counter), and
//!   each visit computes one full `ℓi`-isogeny; a visit is *real* while the
//!   secret remaining count `|ei|` is positive and a *dummy* afterwards, the
//!   result being selected by mask (`A`, the two points);
//! * each round draws one point on the curve (`P+`, kernel source for
//!   `ei > 0`) and one on its twist (`P−`, for `ei < 0`) with Elligator 2,
//!   and the secret sign of `ei` only steers a masked swap of the two;
//! * both points are pushed through every isogeny and multiplied by `ℓi`
//!   afterwards as needed, so their orders shrink in step whatever the
//!   secret.
//!
//! The one data-dependent decision is whether the kernel point `K` of a visit
//! is the point at infinity (the random point had no `ℓi`-component, with
//! probability about `1/ℓi`); the visit is then retried in the next round.
//! That bit depends only on the random point, not on the private exponents,
//! and is declassified explicitly. The round randomness is
//! `SHAKE256("purecrypto CSIDH-<bits> elligator" ‖ e ‖ A)`, so the action is
//! a deterministic function of its inputs (no RNG is needed to derive a
//! public key or a shared secret) whose intermediate points stay secret.
//!
//! The output — the codomain coefficient `A` — is unique, so it is
//! bit-for-bit the value the reference computes for the same exponents.

use super::fp::{Fe, Params, is_zero, limbs_from_le, limbs_to_le, uint_lt, uint_mul_small};
use super::mont::Proj;
use crate::ct::Choice;
use crate::hash::{ExtendableOutput, Shake256, XofReader};
use crate::zeroize::Zeroize;

/// The largest field size in bytes (CSIDH-1024).
const MAX_FE_BYTES: usize = 128;

impl<const N: usize, const L: usize> Params<N, L> {
    /// `∏ ℓj` over the `j` selected by `pick`, times `base`.
    fn prime_product(&self, base: u64, mut pick: impl FnMut(usize) -> bool) -> [u64; N] {
        let mut k = [0u64; N];
        k[0] = base;
        for (j, &l) in self.primes.iter().enumerate() {
            if pick(j) {
                uint_mul_small(&mut k, l as u64);
            }
        }
        k
    }

    /// The affine Montgomery-form coefficient of the curve `(A : C)`.
    fn affine(&self, a: &Proj<N>) -> Fe<N> {
        let mut zinv = self.inv(&a.z);
        let out = self.mul(&a.x, &zinv);
        zinv.zeroize();
        out
    }

    /// Applies the ideal class `∏ ℓi^ei` to the curve with (Montgomery-form,
    /// affine) coefficient `a_in`, in constant time with respect to `e` and to
    /// the curves along the way. `a_in_bytes` is the canonical encoding of the
    /// input curve (a PRG input). Returns the affine Montgomery-form
    /// coefficient of the codomain.
    pub(crate) fn action(&self, a_in: &Fe<N>, a_in_bytes: &[u8], e: &[i8; L], tag: &[u8]) -> Fe<N> {
        // Public visit counters, secret remaining real steps and signs.
        let mut count = [self.max_exponent; L];
        let mut remaining = [0u8; L];
        let mut negative = [Choice::from(0u8); L];
        for i in 0..L {
            let v = e[i] as i16;
            let s = ((v >> 15) & 1) as u8;
            // |v| = (v ^ s) − s with s ∈ {0, −1}.
            let m = -(s as i16);
            remaining[i] = ((v ^ m) - m) as u8;
            negative[i] = Choice::from(s);
        }

        let mut xof = Shake256::new();
        xof.update(b"purecrypto CSIDH elligator");
        xof.update(tag);
        let mut eb = [0u8; L];
        for i in 0..L {
            eb[i] = e[i] as u8;
        }
        xof.update(&eb);
        eb.zeroize();
        xof.update(a_in_bytes);
        let mut prg = xof.finalize_xof();

        let mut a = Proj {
            x: *a_in,
            z: self.one,
        };
        let mut ub = [0u8; MAX_FE_BYTES];
        loop {
            if count.iter().all(|&c| c == 0) {
                break;
            }
            let mut aff = self.affine(&a);
            a = Proj {
                x: aff,
                z: self.one,
            };

            // Elligator 2 (Bernstein–Hamburg–Krasnova–Lange, as in
            // Meyer–Campos–Reith): x1 = A/(u² − 1), x2 = −x1 − A lie on
            // opposite sides (curve / twist) since −1 is a non-square. For
            // A = 0 use x1 = u, x2 = −u.
            prg.read(&mut ub[..8 * N]);
            let mut u = self.to_mont(&limbs_from_le(&ub[..8 * N]));
            let a_is_zero = is_zero(&aff);
            let mut p0 = Proj {
                x: aff,
                z: self.sub(&self.sqr(&u), &self.one),
            };
            p0.cmov(&Proj { x: u, z: self.one }, a_is_zero);
            let mut p1 = Proj {
                x: self.neg(&self.add(&p0.x, &self.mul(&aff, &p0.z))),
                z: p0.z,
            };
            // p0 on the curve, p1 on the twist.
            let p1_on_curve = self.on_curve(&p1, &aff);
            Proj::cswap(&mut p0, &mut p1, p1_on_curve);

            // Clear the factor 4 and every prime already finished.
            let cof = self.prime_product(4, |j| count[j] == 0);
            p0 = self.xmul(&p0, &a, &cof);
            p1 = self.xmul(&p1, &a, &cof);

            for i in (0..L).rev() {
                if count[i] == 0 {
                    continue;
                }
                let l = self.primes[i] as u64;
                // Kernel side first.
                Proj::cswap(&mut p0, &mut p1, negative[i]);
                let k_cof = self.prime_product(1, |j| j < i && count[j] != 0);
                let mut k = self.xmul(&p0, &a, &k_cof);
                // Public by design: whether the random point has an
                // ℓi-component does not depend on the private exponents.
                if k.is_infinity().declassify() {
                    // p0 already has no ℓi-component; strip it from p1.
                    p1 = self.xmul_small(&p1, &a, l);
                    Proj::cswap(&mut p0, &mut p1, negative[i]);
                    k.zeroize();
                    continue;
                }
                let real = Choice::from(((remaining[i] as u16).wrapping_neg() >> 15) as u8);
                let mut pts = [p0, p1];
                let mut a_new = a;
                self.xisog(&mut a_new, &k, l, &mut pts);
                // Real: (φ(p0), [ℓ]φ(p1)); dummy: ([ℓ]p0, [ℓ]p1) on the
                // unchanged curve.
                let mut q0 = self.xmul_small(&p0, &a, l);
                q0.cmov(&pts[0], real);
                let mut q1 = p1;
                q1.cmov(&pts[1], real);
                a.cmov(&a_new, real);
                p1 = self.xmul_small(&q1, &a, l);
                p0 = q0;
                Proj::cswap(&mut p0, &mut p1, negative[i]);
                remaining[i] = remaining[i].wrapping_sub(real.unwrap_u8());
                count[i] -= 1;
                // Secret intermediates of this step (the kernel point, the
                // candidate codomain, the pushed-through points).
                k.zeroize();
                a_new.zeroize();
                pts.zeroize();
                q0.zeroize();
                q1.zeroize();
            }
            aff.zeroize();
            u.zeroize();
            p0.zeroize();
            p1.zeroize();
        }
        remaining.zeroize();
        negative.zeroize();
        ub.zeroize();
        let out = self.affine(&a);
        // The last intermediate curve is the (projective) result itself.
        a.zeroize();
        out
    }

    /// Decodes a canonical little-endian `A` and checks the basic conditions
    /// of the reference's `validate_basic` (`A < p`, `A ≠ ±2`). Public data,
    /// variable time.
    pub(crate) fn decode_a(&self, bytes: &[u8]) -> Option<[u64; N]> {
        let a: [u64; N] = limbs_from_le(bytes);
        if !uint_lt(&a, &self.p) {
            return None;
        }
        let mut two = [0u64; N];
        two[0] = 2;
        let mut minus_two = self.p;
        minus_two[0] -= 2; // p is odd and ≫ 2: no borrow.
        if a == two || a == minus_two {
            return None;
        }
        Some(a)
    }

    /// Whether the curve with affine Montgomery-form coefficient `a` is
    /// supersingular. Public data, variable time.
    ///
    /// Finds a point of order `> 4√p` dividing `p + 1`, which forces
    /// `#E(F_p) = p + 1` by the Hasse bound (CSIDH paper, Algorithm 3; the
    /// divide-and-conquer cofactor tree is the reference's `validate_rec`).
    /// Sample points are the deterministic x = 2, 3, …: any point works with
    /// overwhelming probability, and if 64 in a row are inconclusive the key
    /// is rejected.
    pub(crate) fn is_supersingular(&self, a: &Fe<N>) -> bool {
        let curve = Proj { x: *a, z: self.one };
        for t in 0..64u64 {
            let mut xs = [0u64; N];
            xs[0] = t + 2;
            let p = Proj {
                x: self.to_mont(&xs),
                z: self.one,
            };
            let p = self.xmul_small(&p, &curve, 4);
            let mut order = [0u64; N];
            order[0] = 1;
            let mut verdict = None;
            self.validate_rec(&p, &curve, 0, L, &mut order, &mut verdict);
            if let Some(v) = verdict {
                return v;
            }
        }
        false
    }

    /// Recursion of [`is_supersingular`](Self::is_supersingular): `p` is
    /// `(p + 1)/∏_{lower ≤ i < upper} ℓi` times the sample point.
    fn validate_rec(
        &self,
        p: &Proj<N>,
        a: &Proj<N>,
        lower: usize,
        upper: usize,
        order: &mut [u64; N],
        verdict: &mut Option<bool>,
    ) {
        if verdict.is_some() {
            return;
        }
        if upper - lower == 1 {
            if bool::from(p.is_infinity()) {
                return;
            }
            let q = self.xmul_small(p, a, self.primes[lower] as u64);
            if !bool::from(q.is_infinity()) {
                // The point's order does not divide p + 1.
                *verdict = Some(false);
                return;
            }
            uint_mul_small(order, self.primes[lower] as u64);
            if uint_lt(&self.four_sqrt_p, order) {
                *verdict = Some(true);
            }
            return;
        }
        let mid = lower + (upper - lower).div_ceil(2);
        let cu = self.prime_product(1, |j| (lower..mid).contains(&j));
        let cl = self.prime_product(1, |j| (mid..upper).contains(&j));
        let q = self.xmul(p, a, &cu);
        let r = self.xmul(p, a, &cl);
        // Larger primes first: they prove more order per step.
        self.validate_rec(&q, a, mid, upper, order, verdict);
        self.validate_rec(&r, a, lower, mid, order, verdict);
    }

    /// Canonical little-endian encoding of a Montgomery-form element.
    pub(crate) fn encode(&self, x: &Fe<N>, out: &mut [u8]) {
        let mut plain = self.decode_mont(x);
        limbs_to_le(&plain, out);
        // `x` may be a shared secret: don't leave its plain form behind.
        plain.zeroize();
    }
}

/// Samples a private exponent vector in `[−B, B]^L` exactly as the reference
/// `csidh_private` (csidh-20261201): 64 random bytes per draw, each byte read
/// as two signed 4-bit values (low nibble first), values outside `[−B, B]`
/// rejected.
pub(crate) fn sample_exponents<const L: usize>(
    rng: &mut (impl crate::rng::RngCore + ?Sized),
    bound: u8,
) -> [i8; L] {
    let mut e = [0i8; L];
    let mut i = 0usize;
    let mut buf = [0u8; 64];
    'outer: loop {
        rng.fill_bytes(&mut buf);
        for j in 0..2 * buf.len() {
            let nib = (buf[j / 2] >> (4 * (j % 2))) & 0xf;
            // Sign-extend the nibble.
            let v = ((nib << 4) as i8) >> 4;
            // In range iff v + B ≥ 0 and B − v ≥ 0 (both sign bits clear).
            let lo = v as i16 + bound as i16;
            let hi = bound as i16 - v as i16;
            let ok = Choice::from(((((lo | hi) as u16) >> 15) as u8) ^ 1);
            // Public by design: the accept bit of rejection sampling says
            // nothing about the accepted values.
            if ok.declassify() {
                e[i] = v;
                i += 1;
                if i == L {
                    break 'outer;
                }
            }
        }
    }
    buf.zeroize();
    e
}
