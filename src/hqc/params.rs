//! The three HQC parameter sets (specification v5.1, Table 8) and the sizes
//! derived from them.

use super::gf;

/// One HQC parameter set. Only the first block of constants is chosen per
/// set; everything below it is derived.
pub(crate) trait Params {
    /// Length `n` of the ambient space (a primitive prime).
    const N: usize;
    /// Length `n₁` of the shortened Reed–Solomon code.
    const N1: usize;
    /// Length `n₂` of the duplicated Reed–Muller code (a multiple of 128).
    const N2: usize;
    /// Message size `k/8` in bytes (the Reed–Solomon dimension).
    const K: usize;
    /// Reed–Solomon correction capacity `t`.
    const T: usize;
    /// Weight `ω` of the secret vectors `x`, `y`.
    const OMEGA: usize;
    /// Weight `ω_r` of `r₁`, `r₂`.
    const OMEGA_R: usize;
    /// Weight `ω_e` of `e`.
    const OMEGA_E: usize;
    /// `rejection_threshold_n = ⌊2²⁴ / n⌋ · n` (Table 4).
    const THRESHOLD: u32;

    /// 64-bit words of an `n`-bit vector.
    const W: usize = Self::N.div_ceil(64);
    /// Bytes of an `n`-bit vector.
    const N_BYTES: usize = Self::N.div_ceil(8);
    /// Length `n₁·n₂` of the concatenated code, in bits.
    const N1N2: usize = Self::N1 * Self::N2;
    /// Bytes of a concatenated codeword.
    const N1N2_BYTES: usize = Self::N1N2 / 8;
    /// Copies of each 128-bit Reed–Muller codeword.
    const MULTIPLICITY: usize = Self::N2 / 128;
    /// Mask of the valid bits of the last word of an `n`-bit vector.
    const LAST_WORD_MASK: u64 = (1u64 << (Self::N % 64)) - 1;
    /// `⌊2³² / n⌋`, the Barrett constant for reduction mod `n`.
    const BARRETT_MU: u64 = (1u64 << 32) / Self::N as u64;
    /// Reed–Solomon generator polynomial `g(x)` (low degree first).
    const RS_GEN: [u8; gf::MAX_G] = gf::rs_generator(Self::T);

    /// Encapsulation-key bytes: `seed_ek ‖ s`.
    const EK_BYTES: usize = super::SEED_BYTES + Self::N_BYTES;
    /// Ciphertext bytes: `u ‖ v ‖ salt`.
    const CT_BYTES: usize = Self::N_BYTES + Self::N1N2_BYTES + super::SALT_BYTES;
}

/// Largest `W` (HQC-5: ⌈57 637 / 64⌉).
pub(crate) const MAX_W: usize = 901;
/// Largest `n₁` (HQC-5).
pub(crate) const MAX_N1: usize = 90;
/// Largest `k/8` (HQC-5).
pub(crate) const MAX_K: usize = 32;
/// Largest `t` (HQC-5).
pub(crate) const MAX_T: usize = 29;
/// Largest sampled weight (`ω_r = ω_e` of HQC-5).
pub(crate) const MAX_OMEGA: usize = 150;
/// Largest concatenated codeword, in bytes (HQC-5: 57 600 / 8).
pub(crate) const MAX_N1N2_BYTES: usize = 7200;
/// Largest `n`-bit vector, in bytes (HQC-5).
pub(crate) const MAX_N_BYTES: usize = 7205;

macro_rules! params {
    ($name:ident, n = $n:expr, n1 = $n1:expr, n2 = $n2:expr, k = $k:expr, t = $t:expr,
     omega = $w:expr, omega_r = $wr:expr, omega_e = $we:expr, threshold = $thr:expr) => {
        pub(crate) struct $name;
        impl Params for $name {
            const N: usize = $n;
            const N1: usize = $n1;
            const N2: usize = $n2;
            const K: usize = $k;
            const T: usize = $t;
            const OMEGA: usize = $w;
            const OMEGA_R: usize = $wr;
            const OMEGA_E: usize = $we;
            const THRESHOLD: u32 = $thr;
        }
    };
}

params!(
    Hqc1Params,
    n = 17_669,
    n1 = 46,
    n2 = 384,
    k = 16,
    t = 15,
    omega = 67,
    omega_r = 76,
    omega_e = 76,
    threshold = 16_767_881
);
params!(
    Hqc3Params,
    n = 35_851,
    n1 = 56,
    n2 = 640,
    k = 24,
    t = 16,
    omega = 101,
    omega_r = 114,
    omega_e = 114,
    threshold = 16_742_417
);
params!(
    Hqc5Params,
    n = 57_637,
    n1 = 90,
    n2 = 640,
    k = 32,
    t = 29,
    omega = 132,
    omega_r = 150,
    omega_e = 150,
    threshold = 16_772_367
);

#[cfg(test)]
mod tests {
    use super::*;

    fn check<P: Params>(ek: usize, ct: usize) {
        assert_eq!(P::EK_BYTES, ek);
        assert_eq!(P::CT_BYTES, ct);
        assert!(P::W <= MAX_W && P::N1 <= MAX_N1 && P::K <= MAX_K && P::T <= MAX_T);
        assert!(P::OMEGA <= MAX_OMEGA && P::OMEGA_R <= MAX_OMEGA && P::OMEGA_E <= MAX_OMEGA);
        assert!(P::N1N2_BYTES <= MAX_N1N2_BYTES && P::N_BYTES <= MAX_N_BYTES);
        assert_eq!(P::N1N2 % 64, 0);
        assert_eq!(P::N2 % 128, 0);
        assert_eq!(P::N1 - P::K, 2 * P::T);
        assert!(P::N % 64 != 0);
        assert_eq!(P::THRESHOLD as usize, ((1usize << 24) / P::N) * P::N);
    }

    #[test]
    fn sizes_match_specification() {
        check::<Hqc1Params>(2241, 4433);
        check::<Hqc3Params>(4514, 8978);
        check::<Hqc5Params>(7237, 14421);
    }
}
