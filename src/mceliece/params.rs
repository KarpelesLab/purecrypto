//! The ten Classic McEliece parameter sets, as compile-time constants.
//!
//! Every internal routine is generic over [`Params`]; scratch buffers that
//! must live on the stack are sized for the largest set ([`MAX_N`],
//! [`MAX_T`], [`MAX_Q`]) and sliced down to the set at hand.

/// Largest code length `n` across the parameter sets (mceliece8192128).
pub(crate) const MAX_N: usize = 8192;
/// Largest error weight `t` (mceliece6688128 / mceliece8192128).
pub(crate) const MAX_T: usize = 128;
/// Largest field size `q = 2^m` (every `m = 13` set).
pub(crate) const MAX_Q: usize = 1 << 13;

/// One parameter set: the field degree `m`, code length `n`, error weight
/// `t`, the field polynomial `F(y)` of `GF(2^m)[y]` that defines
/// `GF(2^(mt))`, and whether the set is an `f` (semi-systematic) variant.
pub(crate) trait Params {
    /// `m`: the base field is `GF(2^m)`.
    const M: usize;
    /// `n`: the code length (number of support elements).
    const N: usize;
    /// `t`: the error weight / Goppa polynomial degree.
    const T: usize;
    /// `true` for the `f` variants, which use the semi-systematic form with
    /// `(μ, ν) = (32, 64)`; `false` for `(μ, ν) = (0, 0)`.
    const SEMI: bool;
    /// Exponents `k`, `0 < k < t`, of the non-zero middle terms of
    /// `F(y) = y^t + Σ y^k + F_0`.
    const F_TAPS: &'static [usize];
    /// The constant term `F_0` of `F(y)` as an element of `GF(2^m)`
    /// (`z`, i.e. `2`, for mceliece348864; `1` otherwise).
    const F_CONST: u16;

    /// Number of rows of the parity-check matrix, `mt`.
    const PK_NROWS: usize = Self::M * Self::T;
    /// Number of columns of the public matrix `T`, `n - mt`.
    const PK_NCOLS: usize = Self::N - Self::PK_NROWS;
    /// Bytes per public-key row.
    const PK_ROW_BYTES: usize = Self::PK_NCOLS.div_ceil(8);
    /// Bytes of a syndrome / ciphertext.
    const SYND_BYTES: usize = Self::PK_NROWS.div_ceil(8);
    /// Bytes of the Goppa polynomial in the secret key.
    const IRR_BYTES: usize = Self::T * 2;
    /// Bytes of the Beneš-network control bits in the secret key.
    const COND_BYTES: usize = (1 << (Self::M - 4)) * (2 * Self::M - 1);
    /// Field size `q = 2^m`.
    const Q: usize = 1 << Self::M;
    /// Mask of the low `m` bits.
    const GFMASK: u16 = ((1u32 << Self::M) - 1) as u16;

    /// Public-key size in bytes.
    const PK_BYTES: usize = Self::PK_NROWS * Self::PK_ROW_BYTES;
    /// Secret-key size in bytes: `δ ‖ c ‖ g ‖ α ‖ s`.
    const SK_BYTES: usize = 40 + Self::IRR_BYTES + Self::COND_BYTES + Self::N / 8;
    /// Ciphertext size in bytes.
    const CT_BYTES: usize = Self::SYND_BYTES;
}

macro_rules! params {
    ($name:ident, $m:expr, $n:expr, $t:expr, $semi:expr, $taps:expr, $c:expr) => {
        pub(crate) struct $name;
        impl Params for $name {
            const M: usize = $m;
            const N: usize = $n;
            const T: usize = $t;
            const SEMI: bool = $semi;
            const F_TAPS: &'static [usize] = $taps;
            const F_CONST: u16 = $c;
        }
    };
}

// F(y) = y^64 + y^3 + y + z
params!(P348864, 12, 3488, 64, false, &[3, 1], 2);
params!(P348864f, 12, 3488, 64, true, &[3, 1], 2);
// F(y) = y^96 + y^10 + y^9 + y^6 + 1
params!(P460896, 13, 4608, 96, false, &[10, 9, 6], 1);
params!(P460896f, 13, 4608, 96, true, &[10, 9, 6], 1);
// F(y) = y^128 + y^7 + y^2 + y + 1
params!(P6688128, 13, 6688, 128, false, &[7, 2, 1], 1);
params!(P6688128f, 13, 6688, 128, true, &[7, 2, 1], 1);
// F(y) = y^119 + y^8 + 1
params!(P6960119, 13, 6960, 119, false, &[8], 1);
params!(P6960119f, 13, 6960, 119, true, &[8], 1);
// F(y) = y^128 + y^7 + y^2 + y + 1
params!(P8192128, 13, 8192, 128, false, &[7, 2, 1], 1);
params!(P8192128f, 13, 8192, 128, true, &[7, 2, 1], 1);
