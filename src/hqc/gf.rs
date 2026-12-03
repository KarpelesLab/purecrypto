//! Arithmetic in GF(2⁸) = GF(2)[x]/(x⁸ + x⁴ + x³ + x + 1), the field of the
//! shortened Reed–Solomon code (HQC v5.1 switched to this — the AES —
//! polynomial; the primitive element is α = x + 1 = `0x03`).
//!
//! Every routine that may see a secret operand ([`mul`], [`inv`]) is
//! branch-free and table-free. The [`EXP`] table is only ever indexed by
//! public exponents (code positions, syndrome indices).

/// The field's reduction polynomial, `x⁸ + x⁴ + x³ + x + 1`.
const POLY: u16 = 0x11B;

/// The primitive element α used to build the code.
pub(crate) const ALPHA: u8 = 0x03;

/// Order of the multiplicative group, `2⁸ − 1`.
pub(crate) const ORDER: usize = 255;

/// Constant-time field multiplication (also usable in `const` context).
///
/// Carry-less shift-and-add over the eight bits of `b` with masks instead of
/// branches, then a masked reduction of the seven high bits.
#[inline]
pub(crate) const fn mul(a: u8, b: u8) -> u8 {
    let mut r: u16 = 0;
    let a = a as u16;
    let mut i = 0;
    while i < 8 {
        let mask = (((b >> i) & 1) as u16).wrapping_neg();
        r ^= (a << i) & mask;
        i += 1;
    }
    let mut i = 14;
    while i >= 8 {
        let mask = ((r >> i) & 1).wrapping_neg();
        r ^= (POLY << (i - 8)) & mask;
        i -= 1;
    }
    r as u8
}

/// Constant-time inverse `a²⁵⁴` (maps 0 to 0).
#[inline]
pub(crate) fn inv(a: u8) -> u8 {
    let a2 = mul(a, a); // a^2
    let a3 = mul(a2, a); // a^3
    let a4 = mul(a2, a2); // a^4
    let a7 = mul(a4, a3); // a^7
    let a11 = mul(a4, a7); // a^11
    let a15 = mul(a11, a4); // a^15
    let a30 = mul(a15, a15);
    let a60 = mul(a30, a30);
    let a120 = mul(a60, a60);
    let a127 = mul(a120, a7);
    mul(a127, a127) // a^254
}

/// `EXP[i] = αⁱ` for `i` in `0..255`.
pub(crate) const EXP: [u8; ORDER] = {
    let mut t = [0u8; ORDER];
    let mut e = 1u8;
    let mut i = 0;
    while i < ORDER {
        t[i] = e;
        e = mul(e, ALPHA);
        i += 1;
    }
    t
};

/// `α^e` for a **public** exponent `e` (reduced mod 255).
#[inline]
pub(crate) const fn alpha_pow(e: usize) -> u8 {
    EXP[e % ORDER]
}

/// Largest Reed–Solomon generator-polynomial length over the three sets
/// (`2·t + 1` with HQC-5's `t = 29`).
pub(crate) const MAX_G: usize = 59;

/// Coefficients (low degree first) of the Reed–Solomon generator polynomial
/// `g(x) = ∏_{i=1}^{2t} (x − αⁱ)`, computed at compile time.
pub(crate) const fn rs_generator(t: usize) -> [u8; MAX_G] {
    let mut g = [0u8; MAX_G];
    g[0] = 1;
    let mut deg = 0;
    let mut i = 1;
    while i <= 2 * t {
        // g(x) <- g(x) * (x + α^i)
        let root = alpha_pow(i);
        let mut j = deg + 1;
        while j > 0 {
            g[j] = g[j - 1] ^ mul(g[j], root);
            j -= 1;
        }
        g[0] = mul(g[0], root);
        deg += 1;
        i += 1;
    }
    g
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exp_table_matches_reference_prefix() {
        // gf_exp[] of the v5.1 reference implementation.
        assert_eq!(
            &EXP[..12],
            &[1, 3, 5, 15, 17, 51, 85, 255, 26, 46, 114, 150]
        );
        assert_eq!(EXP[254], 246);
    }

    #[test]
    fn inverse_roundtrip() {
        assert_eq!(inv(0), 0);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a = {a}");
        }
    }

    #[test]
    fn generator_polynomials_match_reference() {
        // RS_POLY_COEFS of the v5.1 reference parameters.h files.
        let hqc1: [u8; 31] = [
            74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87,
            113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1,
        ];
        assert_eq!(&rs_generator(15)[..31], &hqc1);
        assert!(rs_generator(15)[31..].iter().all(|&c| c == 0));
        let hqc3: [u8; 33] = [
            56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112, 11,
            231, 1, 144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1,
        ];
        assert_eq!(&rs_generator(16)[..33], &hqc3);
        let hqc5_prefix: [u8; 16] = [
            35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98,
        ];
        assert_eq!(&rs_generator(29)[..16], &hqc5_prefix);
        assert_eq!(rs_generator(29)[58], 1);
    }
}
