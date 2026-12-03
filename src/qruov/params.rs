//! The fifteen QR-UOV parameter sets of the round-3 specification (v3.0,
//! Tables 1-3 and 16) and the sizes derived from them.

/// One QR-UOV parameter set (without the public-seed PRG choice, which is
/// carried by [`ParamSet`](super::ParamSet)).
#[derive(Debug)]
pub(crate) struct Params {
    /// NIST security category (1, 3 or 5).
    pub(crate) cat: u8,
    /// The field size `q = 2^qlog - 1` (7, 31 or 127).
    pub(crate) q: u32,
    /// Bits per packed field element.
    pub(crate) qlog: u32,
    /// Extension degree `ℓ` (3 or 10).
    pub(crate) l: usize,
    /// Vinegar variables `v` (over `F_q`).
    pub(crate) v: usize,
    /// Equations / oil variables `m`.
    pub(crate) m: usize,
    /// `f(x) = x^ℓ - fc·x^fe - fc0`.
    pub(crate) fc: u32,
    pub(crate) fc0: u32,
    pub(crate) fe: usize,
    /// Signing gives up on a vinegar assignment whose linear system has rank
    /// below `m - delta`.
    pub(crate) delta: usize,
    /// Rejection-sampling buffer lengths (bytes drawn for `n1`, `n2`, `v`
    /// and `m` coefficients).
    pub(crate) tau_n1: usize,
    pub(crate) tau_n2: usize,
    pub(crate) tau_v: usize,
    pub(crate) tau_m: usize,
    /// `⌊2^32 / q⌋ + 1`: `x - q·⌊x·B / 2^32⌋` is `x mod q` for `x < 2^32 / q`.
    pub(crate) barrett: u64,
}

pub(crate) const SEED_PK_LEN: usize = 16;
pub(crate) const SEED_SK_LEN: usize = 32;
/// Largest `m` of any set (5q7L10).
pub(crate) const M_MAX: usize = 190;
/// Largest salt (category 5).
pub(crate) const SALT_MAX: usize = 32;

impl Params {
    /// `V = v / ℓ`.
    pub(crate) const fn vv(&self) -> usize {
        self.v / self.l
    }
    /// `M = m / ℓ`.
    pub(crate) const fn mm(&self) -> usize {
        self.m / self.l
    }
    /// Coefficients of one `P1` (packed upper triangle of a `V × V`
    /// matrix over `F_q^ℓ`).
    pub(crate) const fn n1(&self) -> usize {
        self.l * self.vv() * (self.vv() + 1) / 2
    }
    /// Coefficients of one `P2` / of `S` (`V × M` over `F_q^ℓ`).
    pub(crate) const fn n2(&self) -> usize {
        self.l * self.vv() * self.mm()
    }
    /// Coefficients of one `P3` (packed upper triangle, `M × M`).
    pub(crate) const fn p3_eq(&self) -> usize {
        self.l * self.mm() * (self.mm() + 1) / 2
    }
    /// `n = v + m`, the signature's coefficient count.
    pub(crate) const fn n(&self) -> usize {
        self.v + self.m
    }
    pub(crate) const fn salt_len(&self) -> usize {
        match self.cat {
            1 => 16,
            3 => 24,
            _ => 32,
        }
    }
    pub(crate) const fn packed_len(&self, coeffs: usize) -> usize {
        (self.qlog as usize * coeffs).div_ceil(8)
    }
    pub(crate) const fn p3_bytes(&self) -> usize {
        self.packed_len(self.m * self.p3_eq())
    }
    pub(crate) const fn pk_bytes(&self) -> usize {
        SEED_PK_LEN + self.p3_bytes()
    }
    pub(crate) const fn sig_bytes(&self) -> usize {
        self.salt_len() + self.packed_len(self.n())
    }
    /// The coefficient index of a product that the public map keeps:
    /// `perm(0) = fe - 1`.
    pub(crate) const fn perm0(&self) -> usize {
        self.fe - 1
    }
    /// The involution `perm(t)` of the reference implementation: with it,
    /// coefficient `fe - 1` of `a·b mod f` is `Σ_t a[t]·b[perm(t)]`.
    pub(crate) const fn perm(&self, t: usize) -> usize {
        if t < self.fe {
            self.fe - 1 - t
        } else {
            self.l + self.fe - 1 - t
        }
    }

    /// `x mod q` for `x < 2^32 / q` (at least 2^25), branch-free.
    #[inline(always)]
    pub(crate) fn red(&self, x: u32) -> u32 {
        debug_assert!((x as u64) * (self.q as u64) < 1 << 32);
        let quo = ((x as u64 * self.barrett) >> 32) as u32;
        x - quo * self.q
    }

    const fn new(
        cat: u8,
        q: u32,
        l: usize,
        v: usize,
        m: usize,
        f: (u32, u32, usize),
        tau: [usize; 4],
    ) -> Params {
        let qlog = match q {
            7 => 3,
            31 => 5,
            _ => 7,
        };
        let delta = match q {
            127 => 2,
            31 => 3,
            _ => 4,
        };
        let p = Params {
            cat,
            q,
            qlog,
            l,
            v,
            m,
            fc: f.0,
            fc0: f.1,
            fe: f.2,
            delta,
            tau_n1: tau[0],
            tau_n2: tau[1],
            tau_v: tau[2],
            tau_m: tau[3],
            barrett: (1u64 << 32) / q as u64 + 1,
        };
        assert!(q == (1 << qlog) - 1);
        assert!(v.is_multiple_of(l) && m.is_multiple_of(l));
        assert!(m <= M_MAX && p.salt_len() <= SALT_MAX);
        assert!(tau[0] >= p.n1() && tau[1] >= p.n2() && tau[2] >= v && tau[3] >= m);
        assert!(p.fe >= 1 && p.fe < l);
        p
    }
}

// f(x) = x^3 - x - 1 and x^10 - fc·x^3 - 1, (fc, fc0, fe).
const F3: (u32, u32, usize) = (1, 1, 1);
const F10_2: (u32, u32, usize) = (2, 1, 3);
const F10_7: (u32, u32, usize) = (2, 1, 1);
const F10_31: (u32, u32, usize) = (5, 1, 3);

/// Parameter sets, indexed by [`ParamSet::index`](super::ParamSet).
pub(crate) const SETS: [Params; 15] = [
    Params::new(1, 127, 3, 156, 54, F3, [4267, 2916, 192, 82]),
    Params::new(1, 127, 10, 540, 60, F10_2, [15135, 3357, 594, 89]),
    Params::new(1, 31, 3, 165, 60, F3, [4959, 3571, 226, 104]),
    Params::new(1, 31, 10, 600, 70, F10_31, [19242, 4518, 704, 116]),
    Params::new(1, 7, 10, 740, 100, F10_7, [32629, 8947, 1024, 201]),
    Params::new(3, 127, 3, 228, 78, F3, [9020, 6123, 283, 120]),
    Params::new(3, 127, 10, 820, 90, F10_2, [34603, 7600, 902, 134]),
    Params::new(3, 31, 3, 246, 87, F3, [10878, 7655, 338, 154]),
    Params::new(3, 31, 10, 890, 100, F10_31, [41974, 9507, 1046, 169]),
    Params::new(3, 7, 10, 1100, 140, F10_7, [71432, 18461, 1526, 289]),
    Params::new(5, 127, 3, 306, 105, F3, [16144, 11018, 380, 162]),
    Params::new(5, 127, 10, 1040, 110, F10_2, [55473, 11760, 1148, 168]),
    Params::new(5, 31, 3, 324, 114, F3, [18738, 13145, 447, 203]),
    Params::new(5, 31, 10, 1120, 120, F10_31, [66236, 14326, 1324, 210]),
    Params::new(5, 7, 10, 1490, 190, F10_7, [130305, 33694, 2065, 391]),
];
