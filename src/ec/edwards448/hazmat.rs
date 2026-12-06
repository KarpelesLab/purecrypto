//! Low-level edwards448 group and order-`L` scalar arithmetic.
//!
//! # Hazmat
//!
//! **This module carries no semver-stability guarantee.** Its API may change
//! in any release. It exposes the raw group operations underneath the audited
//! RFC 8032 [`Ed448`](crate::ec::ed448) signing path, so the caller — not
//! purecrypto — owns protocol correctness, domain separation, cofactor
//! handling, and constant-time discipline at the call sites. Use the
//! high-level [`ed448`](crate::ec::ed448) API unless you are implementing a
//! lower-level construction (threshold signatures, VSS, FROST(Ed448,
//! SHAKE256), …) that genuinely needs group access.
//!
//! The arithmetic itself is constant-time (it is the same constant-time
//! `curve448` backend the signing path uses): scalar multiplication is a
//! fixed-schedule windowed ladder with masked table scans, field and scalar
//! operations are branch-free, and scalar inversion is a fixed safegcd
//! divstep schedule. Variable-time helpers are suffixed `_vartime` and
//! documented as such.
//!
//! ## Types
//!
//! - [`Scalar`] — an integer modulo the group order
//!   `L = 2⁴⁴⁶ − 13818066809895115352007386748515426880336692474882178609894547503885`,
//!   with the full field operations (add, sub, mul, negate, invert) a
//!   threshold scheme needs (e.g. Lagrange coefficients). Encoded as 57
//!   little-endian bytes, the RFC 8032 / RFC 9591 scalar width.
//! - [`EdwardsPoint`] — a point on edwards448 in the full group (cofactor 4),
//!   with RFC 8032 57-byte compression, affine / extended coordinate access,
//!   and the RFC 7748 Montgomery (X448) `u` map.
//! - [`FieldElement`] — an element of the base field `GF(p)`,
//!   `p = 2⁴⁴⁸ − 2²²⁴ − 1`, with the minimal arithmetic needed to work with
//!   those coordinates.
//!
//! ## Variable-time operations
//!
//! [`EdwardsPoint::double_scalar_mul_base_vartime`] (`[a]A + [b]B`, the
//! verification combination) branches on and indexes tables by its scalars.
//! It must only see **public** inputs.

use crate::ct::{Choice, ConstantTimeEq, ConstantTimeLess};
use crate::ec::curve448::field::{Fe, Field, ScalarInt, mask_from_bit};
use crate::ec::curve448::point::Point;
use crate::ec::curve448::scalar::{
    scalar_add, scalar_invert, scalar_mul, scalar_negate, scalar_reduce_wide, scalar_sub,
};

/// An integer modulo the edwards448 group order
/// `L = 2⁴⁴⁶ − 13818066809895115352007386748515426880336692474882178609894547503885`.
///
/// Stored as a canonical residue in `[0, L)`. The value is wiped on drop with
/// the crate's volatile [`zeroize`](crate::zeroize) stores.
///
/// Because the value is zeroized on drop, `Scalar` is [`Clone`] but not
/// `Copy`; pass it by reference or clone it explicitly.
#[derive(Clone)]
pub struct Scalar(pub(crate) ScalarInt);

impl crate::zeroize::Zeroize for Scalar {
    /// Wipes the secret limbs with volatile stores the optimizer may not
    /// elide.
    #[inline]
    fn zeroize(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl crate::zeroize::ZeroizeOnDrop for Scalar {}

impl Drop for Scalar {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(self);
    }
}

impl Scalar {
    /// The additive identity `0`.
    pub const ZERO: Scalar = Scalar(ScalarInt::ZERO);
    /// The multiplicative identity `1`.
    pub const ONE: Scalar = Scalar(ScalarInt::ONE);

    /// Decodes a 57-byte little-endian scalar, returning `None` if it is not
    /// canonical (i.e. `>= L`, which includes any nonzero top byte). Only
    /// whether the input was canonical is revealed.
    pub fn from_bytes_canonical(bytes: &[u8; 57]) -> Option<Scalar> {
        let v = ScalarInt::from_le_bytes(&bytes[..56]);
        let ok = v.ct_lt(&Field::new().l) & bytes[56].ct_eq(&0);
        if bool::from(ok) {
            Some(Scalar(v))
        } else {
            None
        }
    }

    /// Reduces a 114-byte little-endian integer modulo `L` (the wide
    /// reduction RFC 8032 Ed448 and RFC 9591 FROST(Ed448, SHAKE256) use for
    /// hash-to-scalar).
    pub fn from_bytes_mod_order(bytes: &[u8; 114]) -> Scalar {
        Scalar(scalar_reduce_wide(bytes))
    }

    /// The 57-byte little-endian canonical encoding (top byte always zero).
    pub fn to_bytes(&self) -> [u8; 57] {
        scalar_bytes(&self.0)
    }

    /// `self + rhs (mod L)`.
    pub fn add(&self, rhs: &Scalar) -> Scalar {
        Scalar(scalar_add(&self.0, &rhs.0, &Field::new().l))
    }

    /// `self - rhs (mod L)`.
    pub fn sub(&self, rhs: &Scalar) -> Scalar {
        Scalar(scalar_sub(&self.0, &rhs.0, &Field::new().l))
    }

    /// `self * rhs (mod L)`.
    pub fn mul(&self, rhs: &Scalar) -> Scalar {
        Scalar(scalar_mul(&self.0, &rhs.0))
    }

    /// `-self (mod L)`.
    pub fn negate(&self) -> Scalar {
        Scalar(scalar_negate(&self.0, &Field::new().l))
    }

    /// The multiplicative inverse `self⁻¹ (mod L)`, constant-time (a fixed
    /// safegcd divstep schedule). The inverse of `0` is `0`.
    pub fn invert(&self) -> Scalar {
        Scalar(scalar_invert(&self.0, &Field::new().l))
    }

    /// Constant-time equality.
    pub fn ct_eq(&self, other: &Scalar) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for Scalar {
    fn eq(&self, other: &Scalar) -> bool {
        bool::from(self.ct_eq(other))
    }
}
impl Eq for Scalar {}

impl core::fmt::Debug for Scalar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Do not leak the value; scalars may be secret.
        f.write_str("Scalar(…)")
    }
}

/// An element of the edwards448 / curve448 base field `GF(p)`,
/// `p = 2⁴⁴⁸ − 2²²⁴ − 1`.
///
/// Internally an unsaturated 8×56-bit limb representation that is not
/// necessarily fully reduced; every observable output
/// ([`to_bytes`](Self::to_bytes), equality, [`is_negative`](Self::is_negative))
/// goes through the canonical residue in `[0, p)`. All operations are
/// constant-time (inversion and square roots are fixed exponentiation
/// chains).
///
/// The type is `Copy` and is **not** wiped on drop; when a field element is
/// secret (e.g. an X448 `u` coordinate derived from a private key), wipe it
/// explicitly with [`Zeroize`](crate::zeroize::Zeroize).
#[derive(Clone, Copy)]
pub struct FieldElement(pub(crate) Fe);

impl FieldElement {
    /// The additive identity `0`.
    pub const ZERO: FieldElement = FieldElement(Fe::ZERO);
    /// The multiplicative identity `1`.
    pub const ONE: FieldElement = FieldElement(Fe::ONE);
    /// The edwards448 curve constant `d = −39081`.
    pub const EDWARDS_D: FieldElement = FieldElement(Fe::D);

    /// Decodes 56 little-endian bytes, accepting non-canonical values in
    /// `[p, 2⁴⁴⁸)`, which are reduced modulo `p` (RFC 7748's handling of
    /// X448 `u` coordinates).
    pub fn from_bytes(bytes: &[u8; 56]) -> FieldElement {
        FieldElement(Fe::from_bytes(bytes))
    }

    /// Decodes 56 little-endian bytes, returning `None` unless they are the
    /// canonical encoding of a residue (`< p`). Only whether the input was
    /// canonical is revealed.
    pub fn from_bytes_canonical(bytes: &[u8; 56]) -> Option<FieldElement> {
        let v = ScalarInt::from_le_bytes(bytes);
        if bool::from(v.ct_lt(&Field::new().p)) {
            Some(FieldElement(Fe::from_bytes(bytes)))
        } else {
            None
        }
    }

    /// The canonical 56-byte little-endian encoding of the residue in
    /// `[0, p)`.
    pub fn to_bytes(&self) -> [u8; 56] {
        self.0.to_bytes()
    }

    /// `self + rhs`.
    pub fn add(&self, rhs: &FieldElement) -> FieldElement {
        FieldElement(self.0.add(&rhs.0))
    }

    /// `self − rhs`.
    pub fn sub(&self, rhs: &FieldElement) -> FieldElement {
        FieldElement(self.0.sub(&rhs.0))
    }

    /// `−self`.
    pub fn negate(&self) -> FieldElement {
        FieldElement(self.0.neg())
    }

    /// `self · rhs`.
    pub fn mul(&self, rhs: &FieldElement) -> FieldElement {
        FieldElement(self.0.mul(&rhs.0))
    }

    /// `self²`.
    pub fn square(&self) -> FieldElement {
        FieldElement(self.0.sq())
    }

    /// The multiplicative inverse `self⁻¹`; the inverse of `0` is `0`.
    pub fn invert(&self) -> FieldElement {
        FieldElement(self.0.invert())
    }

    /// Square root of the ratio `u / v` (`p ≡ 3 (mod 4)`). Returns
    /// `(was_square, r)` where
    ///
    /// - if `v ≠ 0` and `u/v` is a square, `was_square` is true and `r` is
    ///   the non-negative (even canonical encoding) root, `v·r² = u`;
    /// - if `u = 0`, `was_square` is true and `r = 0`;
    /// - otherwise (`u/v` is not a square, or `v = 0` and `u ≠ 0`),
    ///   `was_square` is false and `r = 0`.
    ///
    /// Constant-time in `u` and `v`.
    pub fn sqrt_ratio(u: &FieldElement, v: &FieldElement) -> (Choice, FieldElement) {
        let (was_square, r) = Field::new().sqrt_ratio(u.0, v.0);
        let r = FieldElement(r);
        let r = FieldElement::conditional_select(&r.negate(), &r, r.is_negative());
        let r = FieldElement::conditional_select(&r, &FieldElement::ZERO, was_square);
        (was_square, r)
    }

    /// Whether the canonical residue is odd — the "sign" (negative) bit of
    /// RFC 8032 encodings.
    pub fn is_negative(&self) -> Choice {
        self.0.is_negative()
    }

    /// Whether the element is `0`.
    pub fn is_zero(&self) -> Choice {
        self.0.is_zero()
    }

    /// Constant-time equality (of the residues).
    pub fn ct_eq(&self, other: &FieldElement) -> Choice {
        self.0.ct_eq_fe(&other.0)
    }

    /// `a` if `choice` is set, otherwise `b`, constant-time.
    pub fn conditional_select(a: &FieldElement, b: &FieldElement, choice: Choice) -> FieldElement {
        FieldElement(Fe::select(
            &a.0,
            &b.0,
            mask_from_bit(choice.unwrap_u8() as u64),
        ))
    }
}

impl PartialEq for FieldElement {
    fn eq(&self, other: &FieldElement) -> bool {
        bool::from(self.ct_eq(other))
    }
}
impl Eq for FieldElement {}

impl core::fmt::Debug for FieldElement {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Field elements may be secret; do not print the value.
        f.write_str("FieldElement(…)")
    }
}

impl crate::zeroize::Zeroize for FieldElement {
    /// Wipes the limbs with volatile stores.
    fn zeroize(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// A point on the edwards448 curve (the full group, cofactor 4).
///
/// Compression / decompression follow RFC 8032 §5.2.2–5.2.3 (57 bytes: `y`
/// in the first 56, the sign of `x` in the top bit of the last).
#[derive(Clone, Copy)]
pub struct EdwardsPoint(pub(crate) Point);

impl core::fmt::Debug for EdwardsPoint {
    /// Prints the canonical RFC 8032 encoding rather than the raw projective
    /// `(X:Y:Z:T)` coordinates: those differ between representatives of the
    /// same point and, for a point derived from a secret, can leak more than
    /// the public encoding does.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EdwardsPoint(")?;
        for b in self.compress() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl EdwardsPoint {
    /// The edwards448 basepoint `B` (RFC 8032 §5.2).
    pub fn generator() -> EdwardsPoint {
        EdwardsPoint(Field::new().base())
    }

    /// The neutral element (identity) of the group.
    pub fn identity() -> EdwardsPoint {
        EdwardsPoint(Field::new().identity())
    }

    /// `self + rhs`.
    pub fn add(&self, rhs: &EdwardsPoint) -> EdwardsPoint {
        EdwardsPoint(Field::new().point_add(&self.0, &rhs.0))
    }

    /// `self - rhs`.
    pub fn sub(&self, rhs: &EdwardsPoint) -> EdwardsPoint {
        let f = Field::new();
        EdwardsPoint(f.point_add(&self.0, &f.point_negate(&rhs.0)))
    }

    /// `[2]self`.
    pub fn double(&self) -> EdwardsPoint {
        EdwardsPoint(Field::new().point_double(&self.0))
    }

    /// `-self`.
    pub fn negate(&self) -> EdwardsPoint {
        EdwardsPoint(Field::new().point_negate(&self.0))
    }

    /// `[scalar]·self`, constant-time (fixed 4-bit window, masked table scan).
    pub fn mul(&self, scalar: &Scalar) -> EdwardsPoint {
        let mut bytes = scalar_bytes(&scalar.0);
        let out = EdwardsPoint(Field::new().scalar_mult(&bytes, &self.0));
        crate::zeroize::Zeroize::zeroize(&mut bytes);
        out
    }

    /// `[scalar]·B` (scalar times the basepoint), constant-time (precomputed
    /// fixed-base comb with the `ed448-table` feature, the windowed ladder
    /// without it).
    pub fn mul_base(scalar: &Scalar) -> EdwardsPoint {
        let mut bytes = scalar_bytes(&scalar.0);
        let out = EdwardsPoint(Field::new().mul_base(&bytes));
        crate::zeroize::Zeroize::zeroize(&mut bytes);
        out
    }

    /// `[4]self` — multiply by the curve cofactor.
    pub fn mul_by_cofactor(&self) -> EdwardsPoint {
        let f = Field::new();
        EdwardsPoint(f.point_double(&f.point_double(&self.0)))
    }

    /// Constant-time point equality (compares the projective representatives
    /// by cross-multiplication, so different `(X:Y:Z:T)` for the same point
    /// are equal).
    pub fn ct_eq(&self, other: &EdwardsPoint) -> Choice {
        Field::new().point_ct_eq(&self.0, &other.0)
    }

    /// RFC 8032 57-byte compression.
    pub fn compress(&self) -> [u8; 57] {
        Field::new().encode(&self.0)
    }

    /// RFC 8032 57-byte decompression. Returns `None` if the bytes do not
    /// encode a curve point (non-canonical `y`, nonzero padding bits, no
    /// valid `x`, or the non-canonical "negative zero" `x`).
    pub fn decompress(bytes: &[u8; 57]) -> Option<EdwardsPoint> {
        Field::new().decode(bytes).map(EdwardsPoint)
    }

    /// The affine coordinates `(x, y) = (X/Z, Y/Z)` of this point, each as a
    /// 56-byte little-endian canonical encoding of a field residue in
    /// `[0, p)`. The single field inversion is shared between the two
    /// coordinates.
    pub fn to_affine(&self) -> ([u8; 56], [u8; 56]) {
        let (x, y) = self.to_affine_coordinates();
        (x.to_bytes(), y.to_bytes())
    }

    /// The affine `x` coordinate, as a 56-byte little-endian canonical
    /// encoding. See [`to_affine`](Self::to_affine).
    pub fn x_bytes(&self) -> [u8; 56] {
        self.to_affine().0
    }

    /// The affine `y` coordinate, as a 56-byte little-endian canonical
    /// encoding. See [`to_affine`](Self::to_affine).
    pub fn y_bytes(&self) -> [u8; 56] {
        self.to_affine().1
    }

    /// The affine coordinates `(x, y)` as [`FieldElement`]s. See
    /// [`to_affine`](Self::to_affine) for the byte form.
    pub fn to_affine_coordinates(&self) -> (FieldElement, FieldElement) {
        let f = Field::new();
        let zinv = f.inv(self.0.z);
        (
            FieldElement(f.mul(self.0.x, zinv)),
            FieldElement(f.mul(self.0.y, zinv)),
        )
    }

    /// The extended Edwards coordinates `[X, Y, Z, T]` of this
    /// representative, with `x = X/Z`, `y = Y/Z` and `X·Y = Z·T`.
    ///
    /// These are **not unique**: which representative you get depends on how
    /// the point was computed. Compare points with [`ct_eq`](Self::ct_eq) or
    /// through [`to_affine`](Self::to_affine), never by these coordinates.
    /// For a point derived from a secret, the representative can reveal more
    /// about the computation than the canonical encoding does.
    pub fn to_extended(&self) -> [FieldElement; 4] {
        [
            FieldElement(self.0.x),
            FieldElement(self.0.y),
            FieldElement(self.0.z),
            FieldElement(self.0.t),
        ]
    }

    /// [`to_extended`](Self::to_extended) as canonical 56-byte little-endian
    /// encodings `[X, Y, Z, T]`.
    pub fn to_extended_bytes(&self) -> [[u8; 56]; 4] {
        self.to_extended().map(|c| c.to_bytes())
    }

    /// Builds a point from affine coordinates, returning `None` unless
    /// `x² + y² = 1 + d·x²·y²`. The check is constant-time; only its outcome
    /// is revealed.
    pub fn from_affine(x: &FieldElement, y: &FieldElement) -> Option<EdwardsPoint> {
        let f = Field::new();
        let xx = f.sq(x.0);
        let yy = f.sq(y.0);
        let lhs = f.add(xx, yy);
        let rhs = f.add(f.one, f.mul(f.d, f.mul(xx, yy)));
        if bool::from(f.ct_eq(lhs, rhs)) {
            Some(EdwardsPoint(Point {
                x: x.0,
                y: y.0,
                z: f.one,
                t: f.mul(x.0, y.0),
            }))
        } else {
            None
        }
    }

    /// Builds a point from extended coordinates `[X, Y, Z, T]`, returning
    /// `None` unless `Z ≠ 0`, `X·Y = Z·T`, and the projective curve equation
    /// `(X² + Y²)·Z² = Z⁴ + d·X²·Y²` holds. The checks are constant-time;
    /// only their combined outcome is revealed.
    pub fn from_extended(coords: &[FieldElement; 4]) -> Option<EdwardsPoint> {
        let f = Field::new();
        let [x, y, z, t] = [coords[0].0, coords[1].0, coords[2].0, coords[3].0];
        let xx = f.sq(x);
        let yy = f.sq(y);
        let zz = f.sq(z);
        let on_curve = f.ct_eq(
            f.mul(f.add(xx, yy), zz),
            f.add(f.sq(zz), f.mul(f.d, f.mul(xx, yy))),
        );
        let segre = f.ct_eq(f.mul(x, y), f.mul(z, t));
        let z_ok = !z.is_zero();
        if bool::from(on_curve & segre & z_ok) {
            Some(EdwardsPoint(Point { x, y, z, t }))
        } else {
            None
        }
    }

    /// The Montgomery `u`-coordinate of the image of this point on curve448
    /// under the RFC 7748 §4.2 4-isogeny, `u = y²/x²`, as the canonical
    /// 56-byte encoding X448 uses. Constant-time.
    ///
    /// The map is a group homomorphism and sends the basepoint `B` to the
    /// X448 base point `u = 5`, so `[k]B ↦ X448(k, 5)`: an edwards448 public
    /// point `[k]B` maps to the X448 public key of the same scalar. No
    /// validation is
    /// performed: points with `x = 0` (the identity and the order-2 point
    /// `(0, −1)`) map to `u = 0`.
    pub fn to_montgomery(&self) -> [u8; 56] {
        // y/x = Y/X: the Z denominators cancel.
        let f = Field::new();
        let r = f.mul(self.0.y, f.inv(self.0.x));
        f.sq(r).to_bytes()
    }

    /// **Variable-time** `[a]·A + [b]·B`, with `B` the basepoint — the
    /// Ed448 verification combination, an interleaved (Straus) wNAF ladder
    /// sharing one run of doublings (width 8 against a static basepoint
    /// table with the `ed448-table` feature).
    ///
    /// # Warning: public inputs only
    ///
    /// The branch pattern and table indices depend on both scalars, and the
    /// table contents on `A`. Never pass a secret scalar or a secret point.
    pub fn double_scalar_mul_base_vartime(
        a: &Scalar,
        point_a: &EdwardsPoint,
        b: &Scalar,
    ) -> EdwardsPoint {
        EdwardsPoint(Field::new().double_scalar_mult_base_vartime(
            &a.to_bytes(),
            &point_a.0,
            &b.to_bytes(),
        ))
    }

    /// Whether `self` is a point of small order (in the 4-torsion subgroup):
    /// `[4]self == identity`. Constant-time.
    pub fn is_small_order(&self) -> Choice {
        let f = Field::new();
        f.point_ct_eq(&self.mul_by_cofactor().0, &f.identity())
    }

    /// Whether `self` is torsion-free (in the prime-order subgroup):
    /// `[L]self == identity`. Constant-time in the point (the scalar `L` is a
    /// public constant).
    pub fn is_torsion_free(&self) -> Choice {
        let f = Field::new();
        let lp = f.scalar_mult(&scalar_bytes(&f.l), &self.0);
        f.point_ct_eq(&lp, &f.identity())
    }
}

impl PartialEq for EdwardsPoint {
    fn eq(&self, other: &EdwardsPoint) -> bool {
        bool::from(self.ct_eq(other))
    }
}
impl Eq for EdwardsPoint {}

/// Little-endian 57-byte view of a residue `< 2⁴⁴⁸` (top byte zero), the
/// scalar format of the curve448 ladders and of RFC 8032.
fn scalar_bytes(v: &ScalarInt) -> [u8; 57] {
    let mut b = [0u8; 57];
    v.write_le_bytes(&mut b[..56]);
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zeroize::Zeroize as _;

    fn scalar_u64(k: u64) -> Scalar {
        let mut b = [0u8; 114];
        b[..8].copy_from_slice(&k.to_le_bytes());
        Scalar::from_bytes_mod_order(&b)
    }

    fn hex57(h: &str) -> [u8; 57] {
        let h: [u8; 114] = {
            let mut out = [0u8; 114];
            let mut n = 0;
            for c in h.bytes().filter(|c| c.is_ascii_hexdigit()) {
                out[n] = c;
                n += 1;
            }
            assert_eq!(n, 114);
            out
        };
        let mut out = [0u8; 57];
        for (i, o) in out.iter_mut().enumerate() {
            let s = core::str::from_utf8(&h[2 * i..2 * i + 2]).unwrap();
            *o = u8::from_str_radix(s, 16).unwrap();
        }
        out
    }

    fn fe_u64(k: u64) -> FieldElement {
        let mut b = [0u8; 56];
        b[..8].copy_from_slice(&k.to_le_bytes());
        FieldElement::from_bytes(&b)
    }

    #[test]
    fn zeroize_clears_limbs() {
        let mut s = Scalar::from_bytes_mod_order(&[0xAB; 114]);
        assert!(s.0.as_limbs().iter().any(|&l| l != 0));
        s.zeroize();
        assert!(s.0.as_limbs().iter().all(|&l| l == 0));
    }

    #[test]
    fn generator_matches_rfc8032_encoding() {
        let g = EdwardsPoint::generator();
        assert_eq!(g.compress(), crate::ec::curve448::field::BASE_ENC);
        assert_eq!(EdwardsPoint::mul_base(&Scalar::ONE), g);
        assert_eq!(
            EdwardsPoint::decompress(&crate::ec::curve448::field::BASE_ENC).unwrap(),
            g
        );
    }

    /// The hazmat `mul_base` must agree with the RFC 8032 public key the
    /// audited `ed448` path derives (RFC 8032 §7.4 "Blank" test vector).
    #[test]
    fn mul_base_matches_ed448_public_key() {
        let seed: [u8; 57] = hex57(
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3\
             528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
        );
        let want: [u8; 57] = hex57(
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778\
             edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
        );
        let sk = crate::ec::ed448::Ed448PrivateKey::from_bytes(seed);
        assert_eq!(sk.public_key().to_bytes(), want);
        // s = prune(SHAKE256(seed, 114)[..57]); A = [s]B.
        let mut h = [0u8; 114];
        {
            use crate::hash::{ExtendableOutput, Shake256, XofReader};
            let mut x = Shake256::new();
            x.update(&seed);
            x.finalize_xof().read(&mut h);
        }
        let mut s = [0u8; 57];
        s.copy_from_slice(&h[..57]);
        crate::ec::curve448::scalar::prune(&mut s);
        let mut wide = [0u8; 114];
        wide[..57].copy_from_slice(&s);
        let a = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(&wide));
        assert_eq!(a.compress(), want);
    }

    #[test]
    fn group_law_consistency() {
        let g = EdwardsPoint::generator();
        let two = Scalar::ONE.add(&Scalar::ONE);
        let g2 = g.add(&g);
        assert_eq!(g2, g.double());
        assert_eq!(EdwardsPoint::mul_base(&two), g2);
        assert_eq!(g.mul(&two), g2);
        assert_eq!(g2.sub(&g), g);
        assert_eq!(g.add(&g.negate()), EdwardsPoint::identity());
        for k in 1u64..16 {
            let s = scalar_u64(k);
            assert_eq!(g.mul(&s), EdwardsPoint::mul_base(&s), "[{k}]B");
        }
        // [L−1]B = −B, [a]([b]B) = [ab]B.
        assert_eq!(EdwardsPoint::mul_base(&Scalar::ONE.negate()), g.negate());
        let a = Scalar::from_bytes_mod_order(&[0x3c; 114]);
        let b = Scalar::from_bytes_mod_order(&[0xc5; 114]);
        assert_eq!(
            EdwardsPoint::mul_base(&b).mul(&a),
            EdwardsPoint::mul_base(&a.mul(&b))
        );
        // Lagrange-style: [a]([a⁻¹]P) = P.
        let p = EdwardsPoint::mul_base(&b);
        assert_eq!(p.mul(&a.invert()).mul(&a), p);
    }

    #[test]
    fn scalar_arithmetic_identities() {
        let a = Scalar::from_bytes_mod_order(&[0x17; 114]);
        let b = Scalar::from_bytes_mod_order(&[0xe9; 114]);
        assert_eq!(a.add(&Scalar::ZERO), a);
        assert_eq!(a.mul(&Scalar::ONE), a);
        assert_eq!(a.sub(&a), Scalar::ZERO);
        assert_eq!(a.add(&a.negate()), Scalar::ZERO);
        assert_eq!(a.mul(&a.invert()), Scalar::ONE);
        assert_eq!(Scalar::ZERO.invert(), Scalar::ZERO);
        assert_eq!(a.add(&b).mul(&a), a.mul(&a).add(&b.mul(&a)));
        assert_eq!(a.mul(&b), b.mul(&a));
    }

    #[test]
    fn scalar_encodings() {
        let l = Field::new().l;
        let lb = scalar_bytes(&l);
        assert!(Scalar::from_bytes_canonical(&lb).is_none());
        let lm1 = scalar_bytes(&l.wrapping_sub(&ScalarInt::ONE));
        let s = Scalar::from_bytes_canonical(&lm1).unwrap();
        assert_eq!(s.to_bytes(), lm1);
        assert_eq!(s, Scalar::ONE.negate());
        // A nonzero top byte is never canonical.
        let mut top = [0u8; 57];
        top[56] = 1;
        assert!(Scalar::from_bytes_canonical(&top).is_none());
        // The wide reduction of L is zero, of L + 5 is 5.
        let mut wide = [0u8; 114];
        wide[..57].copy_from_slice(&lb);
        assert_eq!(Scalar::from_bytes_mod_order(&wide), Scalar::ZERO);
        wide[0] = wide[0].wrapping_add(5); // L's low byte 0xf3 + 5 does not carry
        assert_eq!(Scalar::from_bytes_mod_order(&wide), scalar_u64(5));
    }

    #[test]
    fn compress_decompress_roundtrip() {
        for k in 1u64..10 {
            let p = EdwardsPoint::mul_base(&scalar_u64(k));
            let enc = p.compress();
            let dec = EdwardsPoint::decompress(&enc).unwrap();
            assert_eq!(dec, p);
            assert_eq!(dec.compress(), enc);
        }
    }

    #[test]
    fn affine_coords_match_compression() {
        for k in 1u64..12 {
            let p = EdwardsPoint::mul_base(&scalar_u64(k));
            let (x, y) = p.to_affine();
            assert_eq!(p.x_bytes(), x);
            assert_eq!(p.y_bytes(), y);
            let mut rebuilt = [0u8; 57];
            rebuilt[..56].copy_from_slice(&y);
            rebuilt[56] = (x[0] & 1) << 7;
            assert_eq!(rebuilt, p.compress(), "[{k}]B affine vs compress");
        }
        let (x, y) = EdwardsPoint::identity().to_affine();
        assert_eq!(x, [0u8; 56]);
        assert_eq!(FieldElement::from_bytes(&y), FieldElement::ONE);
    }

    #[test]
    fn coordinates_roundtrip() {
        for k in [1u64, 2, 5, 77, 0xdead_beef] {
            let p = EdwardsPoint::generator().mul(&scalar_u64(k));
            let [x, y, z, t] = p.to_extended();
            assert_eq!(x.mul(&y), z.mul(&t), "[{k}]B Segre relation");
            let (ax, ay) = p.to_affine_coordinates();
            let zinv = z.invert();
            assert_eq!(ax, x.mul(&zinv));
            assert_eq!(ay, y.mul(&zinv));
            assert_eq!(
                p.to_extended_bytes(),
                [x.to_bytes(), y.to_bytes(), z.to_bytes(), t.to_bytes()]
            );
            assert_eq!(EdwardsPoint::from_affine(&ax, &ay).unwrap(), p);
            assert_eq!(EdwardsPoint::from_extended(&[x, y, z, t]).unwrap(), p);
            assert!(EdwardsPoint::from_affine(&ax, &ay.add(&FieldElement::ONE)).is_none());
            assert!(EdwardsPoint::from_extended(&[x, y, z, t.add(&FieldElement::ONE)]).is_none());
            assert!(EdwardsPoint::from_extended(&[FieldElement::ZERO; 4]).is_none());
        }
        assert_eq!(
            EdwardsPoint::from_affine(&FieldElement::ZERO, &FieldElement::ONE).unwrap(),
            EdwardsPoint::identity()
        );
    }

    #[test]
    fn torsion_and_small_order() {
        let g = EdwardsPoint::generator();
        assert!(bool::from(g.is_torsion_free()));
        assert!(!bool::from(g.is_small_order()));
        assert!(bool::from(EdwardsPoint::identity().is_small_order()));
        // (0, −1) has order 2: small-order, and B + (0, −1) is not
        // torsion-free.
        let t2 =
            EdwardsPoint::from_affine(&FieldElement::ZERO, &FieldElement::ONE.negate()).unwrap();
        assert!(bool::from(t2.is_small_order()));
        assert!(!bool::from(t2.is_torsion_free()));
        assert!(!bool::from(g.add(&t2).is_torsion_free()));
        assert_eq!(t2.double(), EdwardsPoint::identity());
    }

    #[test]
    fn field_element_arithmetic() {
        let two = fe_u64(2);
        let three = fe_u64(3);
        assert_eq!(two.add(&three), fe_u64(5));
        assert_eq!(two.sub(&three), FieldElement::ONE.negate());
        assert_eq!(two.mul(&three), fe_u64(6));
        assert_eq!(three.square(), fe_u64(9));
        assert_eq!(three.mul(&three.invert()), FieldElement::ONE);
        assert_eq!(FieldElement::ZERO.invert(), FieldElement::ZERO);
        assert!(bool::from(FieldElement::ZERO.is_zero()));
        assert!(bool::from(FieldElement::ONE.is_negative()));
        assert!(!bool::from(two.is_negative()));
        assert_eq!(FieldElement::EDWARDS_D, fe_u64(39081).negate());
        // sqrt_ratio: 9/1 → −3 (the even root; 3 is odd), −1 is a
        // non-square (p ≡ 3 mod 4), 0/v → 0, u/0 → not square.
        let (sq, r) = FieldElement::sqrt_ratio(&fe_u64(9), &FieldElement::ONE);
        assert!(bool::from(sq));
        assert_eq!(r, three.negate());
        let (sq, r) = FieldElement::sqrt_ratio(&fe_u64(4), &fe_u64(9));
        assert!(bool::from(sq));
        assert_eq!(r.square().mul(&fe_u64(9)), fe_u64(4));
        assert!(!bool::from(r.is_negative()));
        let (sq, r) = FieldElement::sqrt_ratio(&FieldElement::ONE.negate(), &FieldElement::ONE);
        assert!(!bool::from(sq));
        assert_eq!(r, FieldElement::ZERO);
        let (sq, r) = FieldElement::sqrt_ratio(&FieldElement::ZERO, &three);
        assert!(bool::from(sq));
        assert_eq!(r, FieldElement::ZERO);
        let (sq, _) = FieldElement::sqrt_ratio(&three, &FieldElement::ZERO);
        assert!(!bool::from(sq));
        assert_eq!(
            FieldElement::conditional_select(&two, &three, Choice::from(1)),
            two
        );
        assert_eq!(
            FieldElement::conditional_select(&two, &three, Choice::from(0)),
            three
        );
    }

    #[test]
    fn field_element_encodings() {
        // p = 2⁴⁴⁸ − 2²²⁴ − 1: bytes 0..28 are 0xff, byte 28 is 0xfe, the
        // rest 0xff. p + 1 decodes leniently to 1; the canonical decoder
        // refuses p and accepts p − 1 = −1.
        let mut p = [0xffu8; 56];
        p[28] = 0xfe;
        let mut p1 = p;
        p1[0] = 0x00;
        p1[1..28].fill(0);
        p1[28] = 0xff;
        // p + 1 = 2⁴⁴⁸ − 2²²⁴: low 28 bytes zero, high 28 bytes 0xff.
        let mut want = [0u8; 56];
        want[28..].fill(0xff);
        assert_eq!(p1, want);
        assert_eq!(FieldElement::from_bytes(&p1), FieldElement::ONE);
        assert!(FieldElement::from_bytes_canonical(&p1).is_none());
        assert!(FieldElement::from_bytes_canonical(&p).is_none());
        let mut pm1 = p;
        pm1[0] = 0xfe;
        let m1 = FieldElement::from_bytes_canonical(&pm1).unwrap();
        assert_eq!(m1, FieldElement::ONE.negate());
        assert_eq!(m1.to_bytes(), pm1);
    }

    #[test]
    fn montgomery_map_is_homomorphism_into_x448() {
        let g = EdwardsPoint::generator();
        let ub = g.to_montgomery();
        assert_eq!(EdwardsPoint::identity().to_montgomery(), [0u8; 56]);
        // [c]B ↦ X448(c, u(B)) for clamped c.
        for seed in [1u8, 0x42, 0xa5, 0xff] {
            let mut c = [seed; 56];
            c[0] &= 252;
            c[55] |= 0x80;
            let mut wide = [0u8; 114];
            wide[..56].copy_from_slice(&c);
            let p = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(&wide));
            assert_eq!(p.to_montgomery(), crate::ec::x448::x448(&c, &ub));
        }
        // The basepoint maps to the X448 base point u = 5, so [c]B maps to
        // the X448 public key of c.
        let mut five = [0u8; 56];
        five[0] = 5;
        assert_eq!(ub, five);
        let x = crate::ec::x448::X448PrivateKey::from_bytes([0x5a; 56]);
        let mut c = [0x5au8; 56];
        c[0] &= 252;
        c[55] |= 0x80;
        let mut wide = [0u8; 114];
        wide[..56].copy_from_slice(&c);
        let p = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(&wide));
        assert_eq!(p.to_montgomery(), x.public_key());
    }

    #[test]
    fn double_scalar_mul_base_vartime_matches_ct() {
        let a_pt = EdwardsPoint::mul_base(&scalar_u64(0x1234_5678));
        let cases = [
            (Scalar::ZERO, Scalar::ZERO),
            (Scalar::ONE, Scalar::ZERO),
            (Scalar::ZERO, Scalar::ONE),
            (scalar_u64(7), scalar_u64(11)),
            (
                Scalar::from_bytes_mod_order(&[0xab; 114]),
                Scalar::from_bytes_mod_order(&[0x5c; 114]),
            ),
            (Scalar::ONE.negate(), Scalar::ONE.negate()),
        ];
        for (a, b) in cases.iter() {
            let want = a_pt.mul(a).add(&EdwardsPoint::mul_base(b));
            assert_eq!(
                EdwardsPoint::double_scalar_mul_base_vartime(a, &a_pt, b),
                want
            );
        }
    }

    #[test]
    fn debug_prints_encoding_and_hides_secrets() {
        use core::fmt::Write;
        struct Sink {
            buf: [u8; 160],
            len: usize,
        }
        impl Write for Sink {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let b = s.as_bytes();
                self.buf[self.len..self.len + b.len()].copy_from_slice(b);
                self.len += b.len();
                Ok(())
            }
        }
        let mut s = Sink {
            buf: [0; 160],
            len: 0,
        };
        let g = EdwardsPoint::generator();
        write!(s, "{g:?}").unwrap();
        assert_eq!(s.len, "EdwardsPoint()".len() + 114);
        assert!(s.buf[..s.len].starts_with(b"EdwardsPoint(14fa30f2"));
        s.len = 0;
        write!(s, "{:?}{:?}", Scalar::ONE, FieldElement::ONE).unwrap();
        assert_eq!(&s.buf[..s.len], "Scalar(…)FieldElement(…)".as_bytes());
    }
}
