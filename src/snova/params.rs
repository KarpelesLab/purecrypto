//! The SNOVA v3.1 (Round 3) recommended parameter sets.
//!
//! Every set works over `GF(16)` (`q = 16`) with the rectangular-signature
//! variant of Round 3: `v` vinegar and `o` oil variables, `l × l` matrices
//! over `GF(16)[S]`, signature blocks of `l × r`, and `m₁` public-key
//! matrices from which the `o` equations are derived through `α = l·r + 2r`
//! fixed `(A, B, Q₁, Q₂)` quadruples each.

/// One parameter set (specification Table 4 and `dist/makesnova.py`).
pub(crate) struct Params {
    /// The set's name, e.g. `SNOVA_I_K_AES`.
    pub(crate) name: &'static str,
    /// NIST security category (1, 3 or 5).
    pub(crate) category: u8,
    pub(crate) v: usize,
    pub(crate) o: usize,
    pub(crate) l: usize,
    pub(crate) r: usize,
    pub(crate) m1: usize,
    /// Public-key expansion by AES-128-CTR instead of SHAKE128.
    pub(crate) aes: bool,
}

/// Largest `v`.
pub(crate) const V_MAX: usize = 40;
/// Largest `o`.
pub(crate) const O_MAX: usize = 6;
/// Largest `l`.
pub(crate) const L_MAX: usize = 5;
/// Largest `r`.
pub(crate) const R_MAX: usize = 8;
/// Largest `m₁`.
pub(crate) const M1_MAX: usize = 7;
/// Largest `n = v + o`.
pub(crate) const N_MAX: usize = 46;
/// Largest `l²`.
pub(crate) const L2_MAX: usize = L_MAX * L_MAX;
/// Largest `r²`.
pub(crate) const R2_MAX: usize = R_MAX * R_MAX;
/// Largest `l·r`.
pub(crate) const LR_MAX: usize = 40;
/// Largest `o·α`.
pub(crate) const OA_MAX: usize = 224;
/// Largest `o·l·r`, the dimension of the signing system.
pub(crate) const OLR_MAX: usize = 160;
/// Largest public key.
pub(crate) const PK_MAX: usize = 2716;
/// Largest signature.
pub(crate) const SIG_MAX: usize = 896;

/// `seed_pk` length.
pub(crate) const SEED_PK: usize = 16;
/// `seed_sk` length.
pub(crate) const SEED_SK: usize = 32;
/// Length of the public-key hash carried in the secret key.
pub(crate) const PK_HASH: usize = 48;
/// Secret key: `seed_pk ‖ seed_sk ‖ SHAKE256(pk)[..48]`.
pub(crate) const SK_LEN: usize = SEED_PK + SEED_SK + PK_HASH;
/// Salt length.
pub(crate) const SALT: usize = 16;
/// Message digest length (`SHAKE256(msg, 64)`).
pub(crate) const DIGEST: usize = 64;

impl Params {
    pub(crate) const fn n(&self) -> usize {
        self.v + self.o
    }
    pub(crate) const fn l2(&self) -> usize {
        self.l * self.l
    }
    pub(crate) const fn r2(&self) -> usize {
        self.r * self.r
    }
    pub(crate) const fn lr(&self) -> usize {
        self.l * self.r
    }
    /// `α = l·r + 2r` quadruples per equation.
    pub(crate) const fn alpha(&self) -> usize {
        self.l * self.r + 2 * self.r
    }
    pub(crate) const fn oa(&self) -> usize {
        self.o * self.alpha()
    }
    pub(crate) const fn olr(&self) -> usize {
        self.o * self.lr()
    }
    /// Field elements of `P₂₂` in the public key.
    pub(crate) const fn pk_gf(&self) -> usize {
        self.m1 * self.o * self.o * self.l2()
    }
    pub(crate) const fn pk_len(&self) -> usize {
        SEED_PK + self.pk_gf().div_ceil(2)
    }
    pub(crate) const fn sig_len(&self) -> usize {
        (self.n() * self.lr()).div_ceil(2) + SALT
    }
    /// Bytes of the message hash (`o·l·r` field elements).
    pub(crate) const fn hash_len(&self) -> usize {
        self.olr().div_ceil(2)
    }
    /// Field-element offset of `P₁₂` in the expanded public stream.
    pub(crate) const fn p12_off(&self) -> usize {
        self.m1 * self.v * self.v * self.l2()
    }
    /// Field-element offset of `P₂₁` in the expanded public stream.
    pub(crate) const fn p21_off(&self) -> usize {
        self.p12_off() + self.m1 * self.v * self.o * self.l2()
    }
    const fn check(self) -> Self {
        assert!(self.v <= V_MAX && self.o <= O_MAX && self.l <= L_MAX && self.r <= R_MAX);
        assert!(self.m1 <= M1_MAX && self.n() <= N_MAX && self.lr() <= LR_MAX);
        assert!(self.oa() <= OA_MAX && self.olr() <= OLR_MAX);
        assert!(self.pk_len() <= PK_MAX && self.sig_len() <= SIG_MAX);
        // The packed kernels: `l·r` nibbles in three limbs, `o·l` in two,
        // `r²` in four, and an `l·r`-wide block row never straddles more
        // than two limbs of a system row.
        assert!(self.lr() <= 48 && self.o * self.l <= 32 && self.r2() <= 64);
        assert!(self.r <= 8);
        assert!(self.l == 4 || self.l == 5);
        self
    }
}

macro_rules! set {
    ($name:literal, $cat:literal, $v:literal, $o:literal, $l:literal, $r:literal, $m1:literal, $aes:literal) => {
        Params {
            name: $name,
            category: $cat,
            v: $v,
            o: $o,
            l: $l,
            r: $r,
            m1: $m1,
            aes: $aes,
        }
        .check()
    };
}

/// All 18 sets, in [`ParamSet`](super::ParamSet) order.
pub(crate) const SETS: [Params; 18] = [
    set!("SNOVA_I_K", 1, 29, 3, 4, 8, 5, false),
    set!("SNOVA_I_K_AES", 1, 29, 3, 4, 8, 5, true),
    set!("SNOVA_I_B", 1, 27, 4, 4, 6, 5, false),
    set!("SNOVA_I_B_AES", 1, 27, 4, 4, 6, 5, true),
    set!("SNOVA_I_S", 1, 27, 5, 4, 4, 5, false),
    set!("SNOVA_I_S_AES", 1, 27, 5, 4, 4, 5, true),
    set!("SNOVA_III_K", 3, 38, 4, 4, 8, 7, false),
    set!("SNOVA_III_K_AES", 3, 38, 4, 4, 8, 7, true),
    set!("SNOVA_III_B", 3, 38, 5, 4, 6, 7, false),
    set!("SNOVA_III_B_AES", 3, 38, 5, 4, 6, 7, true),
    set!("SNOVA_III_S", 3, 38, 6, 4, 5, 7, false),
    set!("SNOVA_III_S_AES", 3, 38, 6, 4, 5, 7, true),
    set!("SNOVA_V_K", 5, 40, 4, 5, 8, 6, false),
    set!("SNOVA_V_K_AES", 5, 40, 4, 5, 8, 6, true),
    set!("SNOVA_V_B", 5, 40, 5, 5, 6, 6, false),
    set!("SNOVA_V_B_AES", 5, 40, 5, 5, 6, 6, true),
    set!("SNOVA_V_S", 5, 40, 6, 5, 5, 6, false),
    set!("SNOVA_V_S_AES", 5, 40, 6, 5, 5, 6, true),
];
