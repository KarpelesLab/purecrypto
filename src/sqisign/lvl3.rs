//! NIST level III: `SQIsign_p500_27`, `p = 27·2^500 − 1`.

/// Parameter-set constants (reference `precomp/ref/p500_27/include`).
#[allow(dead_code)]
pub(crate) mod params {
    pub(crate) const NL: usize = 8;
    pub(crate) const P: [u64; NL] = crate::sqisign::params_util::make_p(27, 500);
    pub(crate) const FP_ENCODED_BYTES: usize = 64;
    pub(crate) const FP2_ENCODED_BYTES: usize = 128;
    pub(crate) const NWORDS_ORDER: usize = 8;
    pub(crate) const IBZ_NLIMBS: usize = 40;
    pub(crate) const TORSION_EVEN_POWER: usize = 500;
    pub(crate) const P_COFACTOR_FOR_2F: [u64; 1] = [27];
    pub(crate) const P_COFACTOR_FOR_2F_BITLENGTH: usize = 5;
    pub(crate) const EC_EXTRA_TORSION: usize = 2;
    pub(crate) const HD_EXTRA_TORSION: usize = 2;
    pub(crate) const SECURITY_BITS: usize = 192;
    pub(crate) const CHALLENGE_BITS: usize = 192;
    pub(crate) const CHALLENGE_BYTES: usize = 24;
    pub(crate) const RESPONSE_BITS: usize = 302;
    pub(crate) const RESPONSE_BYTES: usize = 38;
    pub(crate) const PUBLICKEY_BYTES: usize = 129;
    pub(crate) const SECRETKEY_BYTES: usize = 417;
    pub(crate) const SIGNATURE_BYTES: usize = 306;
    pub(crate) const QUAT_PRIMALITY_NUM_ITER: i32 = 96;
    pub(crate) const QUAT_EQUIV_BOUND_COEFF: i32 = 19;
    pub(crate) const QUAT_QLAPOTY_USED_POWER_OF_TWO: i32 = 498;
    pub(crate) const QUAT_DEGREE_NORM_BITS: i32 = 889;
    pub(crate) const QUAT_EQUIV_NORM_BITS: i32 = 267;
    pub(crate) const QUAT_PROD_NORM_BITS: i32 = 534;
    pub(crate) const QUAT_P_BITS: i32 = 505;
    pub(crate) const QUAT_SQRT_P_BITS: i32 = 253;
}

#[path = "common/biext.rs"]
pub(crate) mod biext;
#[path = "common/ec.rs"]
pub(crate) mod ec;
#[path = "common/fp.rs"]
pub(crate) mod fp;
#[path = "common/fp2.rs"]
pub(crate) mod fp2;
#[path = "common/hd.rs"]
pub(crate) mod hd;
#[path = "common/ibz.rs"]
pub(crate) mod ibz;
#[path = "common/id2iso.rs"]
pub(crate) mod id2iso;
#[path = "common/ideal.rs"]
pub(crate) mod ideal;
#[path = "common/lll.rs"]
pub(crate) mod lll;
#[path = "common/qlapoty.rs"]
pub(crate) mod qlapoty;
#[path = "common/quat.rs"]
pub(crate) mod quat;
#[path = "common/sign.rs"]
pub(crate) mod sign;
#[path = "common/verify.rs"]
pub(crate) mod verify;

/// Precomputed tables for this level, generated from the reference
/// implementation's `precomp` sources.
#[path = "data/lvl3.rs"]
#[rustfmt::skip]
pub(crate) mod consts;
