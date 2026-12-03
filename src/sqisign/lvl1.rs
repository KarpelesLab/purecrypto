//! NIST level I: `SQIsign_p324_3`, `p = 3·2^324 − 1`.

/// Parameter-set constants (reference `precomp/ref/p324_3/include`).
#[allow(dead_code)]
pub(crate) mod params {
    pub(crate) const NL: usize = 6;
    pub(crate) const P: [u64; NL] = crate::sqisign::params_util::make_p(3, 324);
    pub(crate) const FP_ENCODED_BYTES: usize = 41;
    pub(crate) const FP2_ENCODED_BYTES: usize = 82;
    pub(crate) const NWORDS_ORDER: usize = 6;
    pub(crate) const IBZ_NLIMBS: usize = 30;
    pub(crate) const TORSION_EVEN_POWER: usize = 324;
    pub(crate) const P_COFACTOR_FOR_2F: [u64; 1] = [3];
    pub(crate) const P_COFACTOR_FOR_2F_BITLENGTH: usize = 2;
    pub(crate) const EC_EXTRA_TORSION: usize = 2;
    pub(crate) const HD_EXTRA_TORSION: usize = 2;
    pub(crate) const SECURITY_BITS: usize = 128;
    pub(crate) const CHALLENGE_BITS: usize = 128;
    pub(crate) const CHALLENGE_BYTES: usize = 16;
    pub(crate) const RESPONSE_BITS: usize = 196;
    pub(crate) const RESPONSE_BYTES: usize = 25;
    pub(crate) const PUBLICKEY_BYTES: usize = 83;
    pub(crate) const SECRETKEY_BYTES: usize = 270;
    pub(crate) const SIGNATURE_BYTES: usize = 200;
    pub(crate) const QUAT_PRIMALITY_NUM_ITER: i32 = 64;
    pub(crate) const QUAT_EQUIV_BOUND_COEFF: i32 = 15;
    pub(crate) const QUAT_QLAPOTY_USED_POWER_OF_TWO: i32 = 322;
    pub(crate) const QUAT_DEGREE_NORM_BITS: i32 = 582;
    pub(crate) const QUAT_EQUIV_NORM_BITS: i32 = 178;
    pub(crate) const QUAT_PROD_NORM_BITS: i32 = 356;
    pub(crate) const QUAT_P_BITS: i32 = 326;
    pub(crate) const QUAT_SQRT_P_BITS: i32 = 163;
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
#[path = "data/lvl1.rs"]
#[rustfmt::skip]
pub(crate) mod consts;
