//! The twelve SDitH v3 parameter sets (spec §4.3, Tables 3–5) and the sizes
//! derived from them.

/// Proof-of-work (grinding) variant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Pow {
    /// Grinding on the SHAKE output (the base sets).
    Shake,
    /// Grinding on AES-128 / Rijndael-256 (the `-cipherpow` sets).
    Cipher,
}

/// One parameter set, with every derived size.
#[derive(Debug)]
pub(crate) struct Params {
    pub(crate) name: &'static str,
    /// λ in bits.
    pub(crate) lambda: usize,
    /// log2 of the number of leaves per repetition (`N = 2^kappa`).
    pub(crate) kappa: usize,
    /// Number of repetitions τ.
    pub(crate) tau: usize,
    /// Maximal number of revealed sibling seeds.
    pub(crate) topen: usize,
    /// Proof-of-work bits.
    pub(crate) w_pow: usize,
    /// RSD code length n.
    pub(crate) n: usize,
    /// RSD weight w (number of blocks).
    pub(crate) w: usize,
    /// MUX tree arities.
    pub(crate) arities: [usize; 4],
    pub(crate) pow: Pow,
    // --- derived ---
    /// Positions per RSD block (`n / w`).
    pub(crate) npw: usize,
    /// Codimension `n − k` (multiple of 8).
    pub(crate) codim: usize,
    /// `ceil(codim / λ)`.
    pub(crate) codim_limbs: usize,
    /// Secret inputs per RSD block (`Σ (arity − 1)`).
    pub(crate) mux_inputs: usize,
    /// PIOP degree `d`.
    pub(crate) degree: usize,
    /// Secret input bits (`w · mux_inputs`).
    pub(crate) n_inputs: usize,
    /// `n_inputs` rounded up to a byte.
    pub(crate) n_inputs_padded: usize,
    /// Consistency-check pairs (`λ + 16`).
    pub(crate) n_cchk: usize,
    /// Total VOLE length in bits, and bytes.
    pub(crate) l_bits: usize,
    pub(crate) l_bytes: usize,
    /// Proof-of-work challenge buffer bytes.
    pub(crate) delta0_bytes: usize,
    /// Seed-tree leaves `τ · 2^kappa`.
    pub(crate) num_leaves: usize,
    pub(crate) sk_bytes: usize,
    pub(crate) pk_bytes: usize,
    pub(crate) sig_bytes: usize,
}

/// Rounds up to a multiple of 8.
const fn round8(x: usize) -> usize {
    (x + 7) & !7
}

impl Params {
    #[allow(clippy::too_many_arguments)]
    const fn new(
        name: &'static str,
        lambda: usize,
        kappa: usize,
        tau: usize,
        topen: usize,
        w_pow: usize,
        n: usize,
        w: usize,
        codim: usize,
        arities: [usize; 4],
        pow: Pow,
    ) -> Self {
        let lb = lambda / 8;
        let npw = n / w;
        let codim_limbs = codim.div_ceil(lambda);
        let mux_inputs = (arities[0] - 1) + (arities[1] - 1) + (arities[2] - 1) + (arities[3] - 1);
        let degree = 4; // max(mux depth, 2)
        let n_inputs = mux_inputs * w;
        let n_inputs_padded = round8(n_inputs);
        let n_cchk = lambda + 16;
        let n_cz = lambda * (degree - 1);
        let l_bits = round8(n_inputs + n_cchk + n_cz);
        let l_bytes = l_bits / 8;
        let delta0_bytes = (kappa * tau + w_pow).div_ceil(8);
        let num_leaves = tau << kappa;
        let codim_bytes = codim / 8;
        let sk_bytes = lb + n_inputs.div_ceil(8) + codim_bytes;
        let pk_bytes = lb + codim_bytes;
        let sig_bytes = lb
            + topen * lb
            + tau * 2 * lb
            + l_bytes * (tau - 1)
            + n_cchk / 8
            + n_inputs.div_ceil(8)
            + (degree - 1) * lb
            + 2 * lb
            + 4;
        Params {
            name,
            lambda,
            kappa,
            tau,
            topen,
            w_pow,
            n,
            w,
            arities,
            pow,
            npw,
            codim,
            codim_limbs,
            mux_inputs,
            degree,
            n_inputs,
            n_inputs_padded,
            n_cchk,
            l_bits,
            l_bytes,
            delta0_bytes,
            num_leaves,
            sk_bytes,
            pk_bytes,
            sig_bytes,
        }
    }

    /// λ in bytes.
    #[inline(always)]
    pub(crate) const fn lb(&self) -> usize {
        self.lambda / 8
    }

    /// Codimension in bytes.
    #[inline(always)]
    pub(crate) const fn codim_bytes(&self) -> usize {
        self.codim / 8
    }

    /// Encoded witness bytes.
    #[inline(always)]
    pub(crate) const fn wit_bytes(&self) -> usize {
        self.n_inputs.div_ceil(8)
    }
}

const A443: [usize; 4] = [4, 4, 4, 3];
const A444: [usize; 4] = [4, 4, 4, 4];

/// In `ParamSet` order.
pub(crate) static SETS: [Params; 12] = [
    Params::new(
        "SDitH3-L1-gf2-short",
        128,
        11,
        11,
        109,
        9,
        10360,
        56,
        432,
        A443,
        Pow::Shake,
    ),
    Params::new(
        "SDitH3-L1-gf2-fast",
        128,
        7,
        18,
        107,
        4,
        10360,
        56,
        432,
        A443,
        Pow::Shake,
    ),
    Params::new(
        "SDitH3-L3-gf2-short",
        192,
        11,
        17,
        169,
        7,
        18396,
        73,
        592,
        A444,
        Pow::Shake,
    ),
    Params::new(
        "SDitH3-L3-gf2-fast",
        192,
        7,
        27,
        161,
        5,
        18396,
        73,
        592,
        A444,
        Pow::Shake,
    ),
    Params::new(
        "SDitH3-L5-gf2-short",
        256,
        11,
        23,
        228,
        5,
        19864,
        104,
        800,
        A443,
        Pow::Shake,
    ),
    Params::new(
        "SDitH3-L5-gf2-fast",
        256,
        7,
        36,
        216,
        6,
        19864,
        104,
        800,
        A443,
        Pow::Shake,
    ),
    Params::new(
        "SDitH3-L1-gf2-short-cipherpow",
        128,
        11,
        11,
        109,
        9,
        10360,
        56,
        432,
        A443,
        Pow::Cipher,
    ),
    Params::new(
        "SDitH3-L1-gf2-fast-cipherpow",
        128,
        7,
        17,
        101,
        11,
        10360,
        56,
        432,
        A443,
        Pow::Cipher,
    ),
    Params::new(
        "SDitH3-L3-gf2-short-cipherpow",
        192,
        11,
        17,
        169,
        7,
        18396,
        73,
        592,
        A444,
        Pow::Cipher,
    ),
    Params::new(
        "SDitH3-L3-gf2-fast-cipherpow",
        192,
        7,
        26,
        155,
        12,
        18396,
        73,
        592,
        A444,
        Pow::Cipher,
    ),
    Params::new(
        "SDitH3-L5-gf2-short-cipherpow",
        256,
        11,
        23,
        228,
        5,
        19864,
        104,
        800,
        A443,
        Pow::Cipher,
    ),
    Params::new(
        "SDitH3-L5-gf2-fast-cipherpow",
        256,
        7,
        36,
        216,
        6,
        19864,
        104,
        800,
        A443,
        Pow::Cipher,
    ),
];
