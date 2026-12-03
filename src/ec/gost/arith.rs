//! The width-generic GOST R 34.10-2012 arithmetic: signing, verification,
//! point validation and the VKO point, over `L`-limb stack integers on the
//! shared short-Weierstrass engine. The public 256- / 512-bit types in the
//! parent module are thin fixed-size wrappers around these functions.

use super::params::GostCurve;
use crate::bignum::Uint;
use crate::ct::{ConditionallySelectable, ConstantTimeLess};
use crate::ec::Error;
use crate::ec::weierstrass::add_mod;
use crate::rng::RngCore;
use crate::zeroize::Zeroize;

/// Upper bound on nonce draws per signature. A degenerate nonce (`r = 0` or
/// `s = 0`) has probability about `2/q`, so hitting the cap means the RNG is
/// broken (stuck), not bad luck.
const MAX_SIGN_ATTEMPTS: usize = 64;

/// `0 < v < q`, without short-circuiting (`v` may be secret: a private key
/// or nonce candidate). The verdict itself is public in every caller.
pub(super) fn in_scalar_range<const L: usize>(v: &Uint<L>, q: &Uint<L>) -> bool {
    (!v.is_zero() & v.ct_lt(q)).declassify()
}

/// The GOST "binary vector to integer" map of a hash code `H`
/// (GOST R 34.10-2012 §5.3 / RFC 7091 §6.1 step 2): the Streebog output
/// bytes read **little-endian**, reduced modulo `q`, with `0` replaced by
/// `1`. `digest` must be exactly `8·L` bytes.
pub(super) fn digest_to_e<const L: usize>(curve: &GostCurve<L>, digest: &[u8]) -> Uint<L> {
    debug_assert_eq!(digest.len(), 8 * L);
    let q = curve.engine.subgroup_order();
    let e = Uint::<L>::from_le_bytes(digest).reduce(q);
    // `conditional_select(a, b, c)` returns `a` when `c` holds.
    Uint::conditional_select(&Uint::ONE, &e, e.is_zero())
}

/// Upper bound on rejection-sampling draws in [`random_scalar`]. Each draw
/// is accepted with probability above 1/2, so this many consecutive
/// rejections happen with probability below `2^-128`: hitting the cap means
/// the RNG is stuck (e.g. all zeros), not bad luck.
const MAX_SCALAR_DRAWS: usize = 128;

/// A uniformly random scalar in `[1, q − 1]` by rejection sampling on
/// `q`'s bit length (each draw is accepted with probability above 1/2).
/// `None` after [`MAX_SCALAR_DRAWS`] rejected draws (a broken RNG).
pub(super) fn random_scalar<const L: usize, R: RngCore + ?Sized>(
    curve: &GostCurve<L>,
    rng: &mut R,
) -> Option<Uint<L>> {
    let q = curve.engine.subgroup_order();
    let bits = q.bit_len();
    let mut buf = [0u8; 64];
    let bytes = &mut buf[..8 * L];
    for _ in 0..MAX_SCALAR_DRAWS {
        rng.fill_bytes(bytes);
        // Clear everything above `bits` (little-endian: the top byte last).
        let full = bits / 8;
        let rem = bits % 8;
        if rem != 0 {
            bytes[full] &= (1u8 << rem) - 1;
            bytes[full + 1..].fill(0);
        } else {
            bytes[full..].fill(0);
        }
        let mut k = Uint::<L>::from_le_bytes(bytes);
        if in_scalar_range(&k, q) {
            bytes.zeroize();
            return Some(k);
        }
        k.zeroize();
    }
    bytes.zeroize();
    None
}

/// One signing attempt with nonce `k ∈ [1, q − 1]` and reduced, non-zero
/// `e` (RFC 7091 §6.1 steps 4–5): `C = [k]P`, `r = x_C mod q`,
/// `s = (r·d + k·e) mod q`. `None` when `r` or `s` is zero (draw another
/// nonce).
pub(super) fn sign_with_nonce<const L: usize>(
    curve: &GostCurve<L>,
    d: &Uint<L>,
    e: &Uint<L>,
    k: &Uint<L>,
) -> Option<(Uint<L>, Uint<L>)> {
    let eng = &curve.engine;
    let q = eng.subgroup_order();
    let mut c = eng.mul_generator(k);
    // `[k]P` is never the identity for `0 < k < q`.
    let (mut xc, mut yc) = eng.to_affine(&c)?;
    c.zeroize();
    yc.zeroize();
    // Bit-serial and constant time; `q` may be below or above `p`.
    let r = xc.reduce(q);
    xc.zeroize();
    // `r` is published as half of the signature, so testing it is fine
    // (declassified: it is computed from the secret nonce).
    if r.is_zero().declassify() {
        return None;
    }
    let mut rd = eng.mul_mod_n(&r, d);
    let mut ke = eng.mul_mod_n(k, e);
    let s = add_mod(&rd, &ke, q);
    rd.zeroize();
    ke.zeroize();
    if s.is_zero().declassify() {
        return None;
    }
    Some((r, s))
}

/// Signs the hash code `digest` (RFC 7091 §6.1) with a fresh random nonce
/// per attempt.
pub(super) fn sign<const L: usize, R: RngCore + ?Sized>(
    curve: &GostCurve<L>,
    d: &Uint<L>,
    digest: &[u8],
    rng: &mut R,
) -> Result<(Uint<L>, Uint<L>), Error> {
    let e = digest_to_e(curve, digest);
    for _ in 0..MAX_SIGN_ATTEMPTS {
        // A stuck RNG fails here instead of spinning forever.
        let mut k = random_scalar(curve, rng).ok_or(Error::InvalidInput)?;
        let sig = sign_with_nonce(curve, d, &e, &k);
        k.zeroize();
        if let Some(sig) = sig {
            return Ok(sig);
        }
    }
    Err(Error::InvalidInput)
}

/// Verifies `(r, s)` over the hash code `digest` against the validated
/// public key `(qx, qy)` (RFC 7091 §6.2). Variable time: every input is
/// public.
pub(super) fn verify<const L: usize>(
    curve: &GostCurve<L>,
    qx: &Uint<L>,
    qy: &Uint<L>,
    digest: &[u8],
    r: &Uint<L>,
    s: &Uint<L>,
) -> bool {
    let eng = &curve.engine;
    let q = eng.subgroup_order();
    // Step 1: 0 < r < q, 0 < s < q.
    if !in_scalar_range(r, q) || !in_scalar_range(s, q) {
        return false;
    }
    // Steps 2–4: e, v = e⁻¹ mod q.
    let e = digest_to_e(curve, digest);
    let v = eng.invert_mod_n(&e);
    // Step 5: z1 = s·v, z2 = −r·v (mod q); r·v ≠ 0 since r, v ∈ [1, q − 1].
    let z1 = eng.mul_mod_n(s, &v);
    let z2 = q.wrapping_sub(&eng.mul_mod_n(r, &v));
    // Steps 6–7: C = [z1]P + [z2]Q, accept iff x_C ≡ r (mod q).
    let c = eng.mul_double_vartime(&z1, &z2, &eng.lift_affine(qx, qy));
    eng.affine_x_eq_mod_n(&c, r)
}

/// Whether the affine `(x, y)` is a valid public key: both coordinates
/// `< p`, on the curve, and (on a cofactor curve) in the order-`q`
/// subgroup. Public inputs; variable time.
pub(super) fn validate_point<const L: usize>(
    curve: &GostCurve<L>,
    x: &Uint<L>,
    y: &Uint<L>,
) -> bool {
    let eng = &curve.engine;
    let p = eng.field_prime();
    if !bool::from(x.ct_lt(p)) || !bool::from(y.ct_lt(p)) {
        return false;
    }
    if !eng.is_on_curve(x, y) {
        return false;
    }
    curve.cofactor == 1 || eng.in_subgroup(x, y)
}

/// `[d]P` as affine coordinates, for `0 < d < q`.
pub(super) fn public_point<const L: usize>(
    curve: &GostCurve<L>,
    d: &Uint<L>,
) -> (Uint<L>, Uint<L>) {
    let eng = &curve.engine;
    let mut pt = eng.mul_generator(d);
    let xy = eng.to_affine(&pt);
    pt.zeroize();
    // Never the identity: `d` is validated to `[1, q − 1]` and `P` has order
    // `q`.
    xy.unwrap_or((Uint::ZERO, Uint::ZERO))
}

/// The VKO point `K = (h·UKM·d mod q)·Q` (RFC 7836 §4.3, RFC 4357 §5.2 for
/// `h = 1`) as affine coordinates, for a validated peer point `Q` and a
/// little-endian `ukm` of `1..=8·L` bytes. `Err` when `K` is the identity
/// (`UKM ≡ 0 mod q`).
pub(super) fn vko_point<const L: usize>(
    curve: &GostCurve<L>,
    d: &Uint<L>,
    qx: &Uint<L>,
    qy: &Uint<L>,
    ukm: &[u8],
) -> Result<(Uint<L>, Uint<L>), Error> {
    if ukm.is_empty() || ukm.len() > 8 * L {
        return Err(Error::InvalidInput);
    }
    let eng = &curve.engine;
    let q = eng.subgroup_order();
    let mut buf = [0u8; 64];
    buf[..ukm.len()].copy_from_slice(ukm);
    // The UKM is public (it travels in the clear); reduce it like a digest.
    let u = Uint::<L>::from_le_bytes(&buf[..8 * L]).reduce(q);
    let h = Uint::<L>::from_u64(curve.cofactor);
    let mut ud = eng.mul_mod_n(&u, d);
    let mut t = eng.mul_mod_n(&ud, &h);
    ud.zeroize();
    let mut k = eng.scalar_mul(&t, &eng.lift_affine(qx, qy));
    t.zeroize();
    let xy = eng.to_affine(&k);
    k.zeroize();
    xy.ok_or(Error::InvalidInput)
}
