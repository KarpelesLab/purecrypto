//! The eighteen MQOM v3 parameter sets (spec §3.3, Tables 7–9) and the
//! sizes derived from them (spec §3.2).

/// Largest security parameter λ in bytes.
pub(crate) const MAX_LDA: usize = 32;
/// Largest number of MQ unknowns `n` (L5, GF(2)).
pub(crate) const MAX_N: usize = 320;
/// Largest τ (L5 gf16-fast-ot).
pub(crate) const MAX_TAU: usize = 36;
/// Largest `m̂` (L5, GF(16) with GF(256) extension).
pub(crate) const MAX_M_HAT: usize = 64;
/// Largest `η` (L5 with GF(256): 256 / 8).
pub(crate) const MAX_ETA: usize = 32;

/// Static description of one parameter set.
pub(crate) struct Params {
    /// The specification's instance label, e.g. `"MQOM3-L1-gf2-shorter-ct"`.
    pub(crate) name: &'static str,
    /// Security parameter λ in bytes (16, 24 or 32).
    pub(crate) lda: usize,
    /// Bits of a base-field element: 1 (GF(2)) or 4 (GF(16)).
    pub(crate) base_bits: usize,
    /// Bits of an extension-field element: 8 (GF(256)) or 16 (GF(2^16)).
    pub(crate) kbits: usize,
    /// Number of MQ unknowns (and equations) `n = m`.
    pub(crate) n: usize,
    /// Number of parallel executions τ.
    pub(crate) tau: usize,
    /// `log2 N`, N being the number of evaluation points per execution.
    pub(crate) log2_nn: usize,
    /// Grinding width `w`.
    pub(crate) w: u32,
    /// One-tree (`-ot`) variant; otherwise correlated trees (`-ct`).
    pub(crate) ot: bool,
    /// Number of revealed GGM nodes `T_open` (one-tree only).
    pub(crate) topen: usize,
}

impl Params {
    /// `N`, the number of leaves per execution.
    #[inline]
    pub(crate) fn nn(&self) -> usize {
        1 << self.log2_nn
    }
    /// Bytes of an extension-field element.
    #[inline]
    pub(crate) fn kbytes(&self) -> usize {
        self.kbits / 8
    }
    /// `μ = log2|K| / log2|F|`.
    #[inline]
    pub(crate) fn mu(&self) -> usize {
        self.kbits / self.base_bits
    }
    /// `m̂ = m / μ`, the number of packed equations.
    #[inline]
    pub(crate) fn m_hat(&self) -> usize {
        self.n / self.mu()
    }
    /// `η = 8λ / log2|K|`.
    #[inline]
    pub(crate) fn eta(&self) -> usize {
        8 * self.lda / self.kbits
    }
    /// Bytes of a serialized vector of `n` base-field elements.
    #[inline]
    pub(crate) fn x_bytes(&self) -> usize {
        self.n * self.base_bits / 8
    }
    /// Bytes of a serialized `η`-vector over K.
    #[inline]
    pub(crate) fn u_bytes(&self) -> usize {
        self.eta() * self.kbytes()
    }
    /// Bytes of a serialized `m̂`-vector over K (the public `ŷ`).
    #[inline]
    pub(crate) fn y_bytes(&self) -> usize {
        self.m_hat() * self.kbytes()
    }
    /// Bytes of the salt tweak (2 for `-ct`, 3 for `-ot`).
    #[inline]
    pub(crate) fn sep_bytes(&self) -> usize {
        if self.ot { 3 } else { 2 }
    }
    /// Public-key size: `mseed_eq ‖ ŷ`.
    pub(crate) fn pk_size(&self) -> usize {
        2 * self.lda + self.y_bytes()
    }
    /// Private-key size: `pk ‖ x`.
    pub(crate) fn sk_size(&self) -> usize {
        self.pk_size() + self.x_bytes()
    }
    /// Size of one execution's opening in the `-ct` variant: the sibling
    /// path, the hidden leaf commitment, `Δx` without its zero first λ bytes,
    /// and `α1[e]`.
    pub(crate) fn ct_rep_open_size(&self) -> usize {
        self.log2_nn * self.lda + 2 * self.lda + (self.x_bytes() - self.lda) + self.u_bytes()
    }
    /// Size of the BLC opening.
    pub(crate) fn opening_size(&self) -> usize {
        if self.ot {
            self.topen * self.lda + self.tau * (2 * self.lda + self.x_bytes() + self.u_bytes())
        } else {
            self.tau * self.ct_rep_open_size()
        }
    }
    /// Signature size: `sig_id ‖ salt ‖ nonce ‖ opening`.
    pub(crate) fn sig_size(&self) -> usize {
        2 * self.lda + self.lda + 4 + self.opening_size()
    }
    /// Height of the one-tree GGM tree: `log2 N + ⌈log2 τ⌉`.
    pub(crate) fn ot_height(&self) -> usize {
        self.log2_nn + (usize::BITS - (self.tau - 1).leading_zeros()) as usize
    }
}

macro_rules! set {
    ($name:literal, $lda:literal, $fb:literal, $kb:literal, $n:literal, $tau:literal,
     $log2n:literal, $w:literal, ct) => {
        Params {
            name: $name,
            lda: $lda,
            base_bits: $fb,
            kbits: $kb,
            n: $n,
            tau: $tau,
            log2_nn: $log2n,
            w: $w,
            ot: false,
            topen: 0,
        }
    };
    ($name:literal, $lda:literal, $fb:literal, $kb:literal, $n:literal, $tau:literal,
     $log2n:literal, $w:literal, ot $topen:literal) => {
        Params {
            name: $name,
            lda: $lda,
            base_bits: $fb,
            kbits: $kb,
            n: $n,
            tau: $tau,
            log2_nn: $log2n,
            w: $w,
            ot: true,
            topen: $topen,
        }
    };
}

/// All sets, in [`ParamSet`](super::ParamSet) order.
pub(crate) static SETS: [Params; 18] = [
    // Category I (λ = 128).
    set!("MQOM3-L1-gf2-shorter-ct", 16, 1, 16, 160, 10, 12, 18, ct),
    set!("MQOM3-L1-gf2-shorter-ot", 16, 1, 16, 160, 10, 13, 8, ot 110),
    set!("MQOM3-L1-gf16-short-ct", 16, 4, 16, 64, 12, 11, 8, ct),
    set!("MQOM3-L1-gf16-short-ot", 16, 4, 16, 64, 12, 11, 8, ot 120),
    set!("MQOM3-L1-gf16-fast-ct", 16, 4, 8, 64, 17, 8, 9, ct),
    set!("MQOM3-L1-gf16-fast-ot", 16, 4, 8, 64, 17, 8, 9, ot 119),
    // Category III (λ = 192).
    set!("MQOM3-L3-gf2-shorter-ct", 24, 1, 16, 240, 16, 12, 16, ct),
    set!("MQOM3-L3-gf2-shorter-ot", 24, 1, 16, 240, 17, 12, 5, ot 170),
    set!("MQOM3-L3-gf16-short-ct", 24, 4, 16, 96, 18, 11, 12, ct),
    set!("MQOM3-L3-gf16-short-ot", 24, 4, 16, 96, 19, 11, 2, ot 175),
    set!("MQOM3-L3-gf16-fast-ct", 24, 4, 8, 96, 26, 8, 10, ct),
    set!("MQOM3-L3-gf16-fast-ot", 24, 4, 8, 96, 26, 8, 10, ot 186),
    // Category V (λ = 256).
    set!("MQOM3-L5-gf2-shorter-ct", 32, 1, 16, 320, 22, 12, 14, ct),
    set!("MQOM3-L5-gf2-shorter-ot", 32, 1, 16, 320, 22, 12, 14, ot 241),
    set!("MQOM3-L5-gf16-short-ct", 32, 4, 16, 128, 25, 11, 6, ct),
    set!("MQOM3-L5-gf16-short-ot", 32, 4, 16, 128, 25, 11, 6, ot 238),
    set!("MQOM3-L5-gf16-fast-ct", 32, 4, 8, 128, 35, 8, 11, ct),
    set!("MQOM3-L5-gf16-fast-ot", 32, 4, 8, 128, 36, 8, 4, ot 235),
];
