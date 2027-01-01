//! x-only Montgomery-curve arithmetic and odd-degree isogenies, ported from
//! `mont.c` of the reference implementation (csidh-20261201).
//!
//! A curve `y² = x³ + (A/C)x² + x` is held projectively as a [`Proj`]
//! `(A : C)`; points are `(X : Z)`. Unlike the reference, no formula skips
//! work when an input happens to be affine (`Z = 1`), so every function's
//! sequence of field operations depends only on public values (the scalar of
//! [`xmul`], the degree of [`xisog`]). The results are projectively equal to
//! the reference's.

use super::fp::{Fe, Params, cswap, is_zero};
use crate::ct::Choice;
use crate::zeroize::Zeroize;

/// A projective pair `(x : z)`: a point's x-coordinate, or a curve
/// coefficient `(A : C)`.
#[derive(Clone, Copy)]
pub(crate) struct Proj<const N: usize> {
    pub(crate) x: Fe<N>,
    pub(crate) z: Fe<N>,
}

impl<const N: usize> Zeroize for Proj<N> {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.z.zeroize();
    }
}

impl<const N: usize> Proj<N> {
    /// Swaps two pairs when `c`.
    #[inline(always)]
    pub(crate) fn cswap(a: &mut Self, b: &mut Self, c: Choice) {
        cswap(&mut a.x, &mut b.x, c);
        cswap(&mut a.z, &mut b.z, c);
    }

    /// `self ← other` when `c`.
    #[inline(always)]
    pub(crate) fn cmov(&mut self, other: &Self, c: Choice) {
        super::fp::cmov(&mut self.x, &other.x, c);
        super::fp::cmov(&mut self.z, &other.z, c);
    }

    /// Whether this is the point at infinity (`Z = 0`).
    #[inline]
    pub(crate) fn is_infinity(&self) -> Choice {
        is_zero(&self.z)
    }
}

impl<const N: usize, const L: usize> Params<N, L> {
    /// `[2]P` on the curve `(A : C)`.
    pub(crate) fn xdbl(&self, p: &Proj<N>, a: &Proj<N>) -> Proj<N> {
        let mut t0 = self.add(&p.x, &p.z);
        t0 = self.sqr(&t0);
        let mut t1 = self.sub(&p.x, &p.z);
        t1 = self.sqr(&t1);
        let c = self.sub(&t0, &t1);
        t1 = self.add(&t1, &t1);
        t1 = self.add(&t1, &t1);
        t1 = self.mul(&t1, &a.z);
        let x = self.mul(&t0, &t1);
        let mut t0 = self.add(&a.z, &a.z);
        t0 = self.add(&t0, &a.x);
        t0 = self.mul(&t0, &c);
        t0 = self.add(&t0, &t1);
        let z = self.mul(&t0, &c);
        Proj { x, z }
    }

    /// Differential addition: `P + Q` given `P − Q`.
    pub(crate) fn xadd(&self, p: &Proj<N>, q: &Proj<N>, pq: &Proj<N>) -> Proj<N> {
        let a = self.add(&p.x, &p.z);
        let b = self.sub(&p.x, &p.z);
        let c = self.add(&q.x, &q.z);
        let d = self.sub(&q.x, &q.z);
        let a = self.mul(&a, &d);
        let b = self.mul(&b, &c);
        let x = self.sqr(&self.add(&a, &b));
        let z = self.sqr(&self.sub(&a, &b));
        Proj {
            x: self.mul(&x, &pq.z),
            z: self.mul(&z, &pq.x),
        }
    }

    /// Combined ladder step: returns `([2]P, P + Q)` given `P − Q`.
    #[inline]
    fn xdbladd(&self, p: &Proj<N>, q: &Proj<N>, pq: &Proj<N>, a24: &Proj<N>) -> (Proj<N>, Proj<N>) {
        // `a24` holds (A + 2C : 4C) precomputed by the caller.
        let t0 = self.add(&p.x, &p.z);
        let t1 = self.sub(&p.x, &p.z);
        let rx0 = self.sqr(&t0);
        let t2 = self.sub(&q.x, &q.z);
        let sx0 = self.add(&q.x, &q.z);
        let t0 = self.mul(&t0, &t2);
        let rz0 = self.sqr(&t1);
        let t1 = self.mul(&t1, &sx0);
        let t2 = self.sub(&rx0, &rz0);
        let rz1 = self.mul(&rz0, &a24.z);
        let rx = self.mul(&rx0, &rz1);
        let sx1 = self.mul(&a24.x, &t2);
        let sz0 = self.sub(&t0, &t1);
        let rz2 = self.add(&rz1, &sx1);
        let sx2 = self.add(&t0, &t1);
        let rz = self.mul(&rz2, &t2);
        let sz = self.sqr(&sz0);
        let sx = self.sqr(&sx2);
        let sz = self.mul(&sz, &pq.x);
        let sx = self.mul(&sx, &pq.z);
        (Proj { x: rx, z: rz }, Proj { x: sx, z: sz })
    }

    /// `(A + 2C : 4C)` from `(A : C)`.
    #[inline]
    pub(crate) fn a24(&self, a: &Proj<N>) -> Proj<N> {
        let c2 = self.add(&a.z, &a.z);
        Proj {
            x: self.add(&a.x, &c2),
            z: self.add(&c2, &c2),
        }
    }

    /// `[k]P` for a **public** scalar `k` (Montgomery ladder; branches on the
    /// bits of `k` only). The 2-torsion point `(0 : 1)` and the point at
    /// infinity map to `Z = 0` (infinity) for every even `k`, which is all
    /// the callers need of them. The point and curve are secret in the group
    /// action, so the ladder registers are wiped.
    pub(crate) fn xmul(&self, p: &Proj<N>, a: &Proj<N>, k: &[u64; N]) -> Proj<N> {
        let mut a24 = self.a24(a);
        let mut q = Proj {
            x: self.one,
            z: [0u64; N],
        };
        let mut r = *p;
        let mut next = (q, r);
        let bits = super::fp::uint_bits(k);
        for i in (0..bits).rev() {
            let bit = (k[i / 64] >> (i % 64)) & 1 == 1;
            if bit {
                core::mem::swap(&mut q, &mut r);
            }
            next = self.xdbladd(&q, &r, p, &a24);
            (q, r) = next;
            if bit {
                core::mem::swap(&mut q, &mut r);
            }
        }
        let out = q;
        a24.zeroize();
        q.zeroize();
        r.zeroize();
        next.0.zeroize();
        next.1.zeroize();
        out
    }

    /// `[k]P` for a small public `k`.
    #[inline]
    pub(crate) fn xmul_small(&self, p: &Proj<N>, a: &Proj<N>, k: u64) -> Proj<N> {
        let mut s = [0u64; N];
        s[0] = k;
        self.xmul(p, a, &s)
    }

    /// The `ℓ`-isogeny with kernel `<K>` (`K` of order `ℓ`, odd, public):
    /// replaces `a` by the codomain `(A' : C')` and maps every point of
    /// `pts` through it. Evaluation follows Costello–Hisil / Renes, the
    /// codomain Moody–Shumow on the twisted Edwards form, exactly as the
    /// reference's `xISOG`. Everything here is secret in the group action (the
    /// codomain of the last step is the shared secret), so the working values
    /// are wiped before returning.
    pub(crate) fn xisog(&self, a: &mut Proj<N>, k: &Proj<N>, l: u64, pts: &mut [Proj<N>]) {
        debug_assert!(l >= 3 && l % 2 == 1);
        const MAXP: usize = 2;
        debug_assert!(pts.len() <= MAXP);
        let n = pts.len();
        // montisog_eval_init
        let mut q = [Proj {
            x: [0u64; N],
            z: [0u64; N],
        }; MAXP];
        // (P.x − P.z) and (P.x + P.z) are reused by every consume step.
        let mut pm = [[0u64; N]; MAXP];
        let mut pp = [[0u64; N]; MAXP];
        for j in 0..n {
            let p = &pts[j];
            q[j].x = self.sub(&self.mul(&p.x, &k.x), &self.mul(&p.z, &k.z));
            q[j].z = self.sub(&self.mul(&p.x, &k.z), &self.mul(&p.z, &k.x));
            pm[j] = self.sub(&p.x, &p.z);
            pp[j] = self.add(&p.x, &p.z);
        }
        // edwisog_curve_init
        let mut prod = Proj {
            x: self.sub(&k.x, &k.z),
            z: self.add(&k.x, &k.z),
        };
        let mut m = [*k, self.xdbl(k, a), *k];
        let mut mminus = [0u64; N];
        let mut mplus = [0u64; N];
        for i in 1..(l / 2) as usize {
            if i >= 2 {
                m[i % 3] = self.xadd(&m[(i - 1) % 3], k, &m[(i - 2) % 3]);
            }
            let mi = &m[i % 3];
            mminus = self.sub(&mi.x, &mi.z);
            mplus = self.add(&mi.x, &mi.z);
            for j in 0..n {
                // montisog_eval_consume
                let t0 = self.mul(&pm[j], &mplus);
                let t1 = self.mul(&mminus, &pp[j]);
                q[j].x = self.mul(&q[j].x, &self.add(&t0, &t1));
                q[j].z = self.mul(&q[j].z, &self.sub(&t0, &t1));
            }
            // edwisog_curve_consume
            prod.x = self.mul(&prod.x, &mminus);
            prod.z = self.mul(&prod.z, &mplus);
        }
        // montisog_eval_finish
        for j in 0..n {
            pts[j].x = self.mul(&pts[j].x, &self.sqr(&q[j].x));
            pts[j].z = self.mul(&pts[j].z, &self.sqr(&q[j].z));
        }
        // mont2edw: d = (A − 2C : A + 2C)
        let mut c2 = self.add(&a.z, &a.z);
        let mut d = Proj {
            x: self.sub(&a.x, &c2),
            z: self.add(&a.x, &c2),
        };
        // edwisog_curve_finish: d' = d^ℓ · prod^8
        let mut nd = prod;
        for _ in 0..3 {
            nd.x = self.sqr(&nd.x);
            nd.z = self.sqr(&nd.z);
        }
        let mut e = l;
        while e != 0 {
            if e & 1 == 1 {
                nd.x = self.mul(&nd.x, &d.x);
                nd.z = self.mul(&nd.z, &d.z);
            }
            d.x = self.sqr(&d.x);
            d.z = self.sqr(&d.z);
            e >>= 1;
        }
        // edw2mont: A' = 2(1 + d)/(1 − d)
        let mut s = self.add(&nd.z, &nd.x);
        a.x = self.add(&s, &s);
        a.z = self.sub(&nd.z, &nd.x);

        q.zeroize();
        pm.zeroize();
        pp.zeroize();
        prod.zeroize();
        m.zeroize();
        mminus.zeroize();
        mplus.zeroize();
        c2.zeroize();
        d.zeroize();
        nd.zeroize();
        s.zeroize();
    }

    /// Whether `x(P) = X/Z` is the x-coordinate of an `F_p`-rational point
    /// of the affine curve `y² = x³ + Ax² + x` (`a` affine Montgomery-form
    /// `A`) rather than of its quadratic twist: `XZ(X² + AXZ + Z²)` is a
    /// square (a factor `Z⁴` does not change the symbol). `false` when the
    /// right-hand side is zero.
    #[inline]
    pub(crate) fn on_curve(&self, p: &Proj<N>, a: &Fe<N>) -> Choice {
        let xz = self.mul(&p.x, &p.z);
        let mut t = self.mul(a, &xz);
        t = self.add(&t, &self.sqr(&p.x));
        t = self.add(&t, &self.sqr(&p.z));
        t = self.mul(&t, &xz);
        self.is_square(&t)
    }
}
