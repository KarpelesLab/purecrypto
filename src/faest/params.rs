//! The twelve FAEST v3 parameter sets (spec §3.1, Table 3.1) and their
//! precomputed CRT multiplication tables (spec §6.2, Appendix B).

/// Number of field masks produced by the CRT construction (`N_mask`).
pub(crate) const N_MASK: usize = 10;
/// Bytes of one `N_mask`-bit vector.
pub(crate) const N_MASK_BYTES: usize = N_MASK.div_ceil(8);
/// Degree of the QuickSilver constraints (`d_zk`).
pub(crate) const D_ZK: usize = 7;
/// IV / AES block size.
pub(crate) const IV_SIZE: usize = 16;
/// Largest λ in bytes.
pub(crate) const MAX_LAMBDA_BYTES: usize = 32;
/// Largest τ.
pub(crate) const MAX_TAU: usize = 33;
/// Largest key/OWF block in bytes (the OWF input/output, key, …).
pub(crate) const MAX_OWF_BYTES: usize = 32;

/// Static description of one parameter set.
pub(crate) struct Params {
    /// Name, for diagnostics.
    pub(crate) name: &'static str,
    /// Security parameter λ (bits).
    pub(crate) lambda: usize,
    /// Number of small-VOLE repetitions τ.
    pub(crate) tau: usize,
    /// Grinding width `w_grind`.
    pub(crate) w_grind: usize,
    /// Threshold on the number of opened BAVC nodes `T_open`.
    pub(crate) t_open: usize,
    /// Witness length ℓ (bits).
    pub(crate) ell: usize,
    /// AES state words `N_st`.
    pub(crate) nst: usize,
    /// Number of key-schedule S-boxes `S_ke`.
    pub(crate) ske: usize,
    /// Rounds `R`.
    pub(crate) r: usize,
    /// Key-schedule witness bits `L_ke`.
    pub(crate) lke: usize,
    /// Per-block encryption witness bits `L_enc`.
    pub(crate) lenc: usize,
    /// Signature size (bytes).
    pub(crate) sig_size: usize,
    /// OWF input / output sizes (bytes).
    pub(crate) owf_input_size: usize,
    pub(crate) owf_output_size: usize,
    /// Number of AND gates of the CRT multiplication `n_mult`.
    pub(crate) n_mult: usize,
    /// FAEST-EM (Even–Mansour) variant.
    pub(crate) em: bool,
    /// The precomputed tables: `F ‖ G ‖ W_tree ‖ W_gate ‖ W_crt ‖ M_i ‖
    /// M_tree` as little-endian `u64` words.
    tables: &'static [u8],
}

macro_rules! set {
    (
        $name:literal, lambda: $l:literal, tau: $tau:literal, w: $w:literal, t_open: $t:literal,
        ell: $ell:literal, nst: $nst:literal, ske: $ske:literal, r: $r:literal, lke: $lke:literal,
        lenc: $lenc:literal, sig: $sig:literal, inp: $inp:literal, out: $out:literal,
        n_mult: $nm:literal, em: $em:literal, tables: $tbl:literal
    ) => {
        Params {
            name: $name,
            lambda: $l,
            tau: $tau,
            w_grind: $w,
            t_open: $t,
            ell: $ell,
            nst: $nst,
            ske: $ske,
            r: $r,
            lke: $lke,
            lenc: $lenc,
            sig_size: $sig,
            owf_input_size: $inp,
            owf_output_size: $out,
            n_mult: $nm,
            em: $em,
            tables: include_bytes!(concat!("tables/", $tbl, ".bin")),
        }
    };
}

/// Parameter sets, indexed by [`super::ParamSet`] discriminant.
pub(crate) static SETS: [Params; 12] = [
    set!("FAEST-128s", lambda: 128, tau: 11, w: 7, t_open: 102, ell: 960, nst: 4, ske: 40,
        r: 10, lke: 448, lenc: 512, sig: 4066, inp: 16, out: 16, n_mult: 312, em: false,
        tables: "128s"),
    set!("FAEST-128f", lambda: 128, tau: 17, w: 8, t_open: 108, ell: 960, nst: 4, ske: 40,
        r: 10, lke: 448, lenc: 512, sig: 5170, inp: 16, out: 16, n_mult: 312, em: false,
        tables: "128f"),
    set!("FAEST-192s", lambda: 192, tau: 16, w: 12, t_open: 162, ell: 1728, nst: 4, ske: 32,
        r: 12, lke: 448, lenc: 640, sig: 9410, inp: 16, out: 32, n_mult: 504, em: false,
        tables: "192s"),
    set!("FAEST-192f", lambda: 192, tau: 24, w: 8, t_open: 163, ell: 1728, nst: 4, ske: 32,
        r: 12, lke: 448, lenc: 640, sig: 11738, inp: 16, out: 32, n_mult: 504, em: false,
        tables: "192f"),
    set!("FAEST-256s", lambda: 256, tau: 22, w: 6, t_open: 225, ell: 2208, nst: 4, ske: 52,
        r: 14, lke: 672, lenc: 768, sig: 16626, inp: 16, out: 32, n_mult: 696, em: false,
        tables: "256s"),
    set!("FAEST-256f", lambda: 256, tau: 33, w: 8, t_open: 229, ell: 2208, nst: 4, ske: 52,
        r: 14, lke: 672, lenc: 768, sig: 20856, inp: 16, out: 32, n_mult: 704, em: false,
        tables: "256f"),
    set!("FAEST-EM-128s", lambda: 128, tau: 11, w: 7, t_open: 103, ell: 640, nst: 4, ske: 0,
        r: 10, lke: 128, lenc: 512, sig: 3466, inp: 16, out: 16, n_mult: 312, em: true,
        tables: "128s"),
    set!("FAEST-EM-128f", lambda: 128, tau: 17, w: 8, t_open: 105, ell: 640, nst: 4, ske: 0,
        r: 10, lke: 128, lenc: 512, sig: 4170, inp: 16, out: 16, n_mult: 312, em: true,
        tables: "128f"),
    set!("FAEST-EM-192s", lambda: 192, tau: 16, w: 8, t_open: 162, ell: 1152, nst: 6, ske: 0,
        r: 12, lke: 192, lenc: 960, sig: 7874, inp: 24, out: 24, n_mult: 504, em: true,
        tables: "em_192s"),
    set!("FAEST-EM-192f", lambda: 192, tau: 25, w: 8, t_open: 171, ell: 1152, nst: 6, ske: 0,
        r: 12, lke: 192, lenc: 960, sig: 9818, inp: 24, out: 24, n_mult: 504, em: true,
        tables: "em_192f"),
    set!("FAEST-EM-256s", lambda: 256, tau: 22, w: 6, t_open: 218, ell: 1792, nst: 8, ske: 0,
        r: 14, lke: 256, lenc: 1536, sig: 14554, inp: 32, out: 32, n_mult: 696, em: true,
        tables: "256s"),
    set!("FAEST-EM-256f", lambda: 256, tau: 33, w: 8, t_open: 229, ell: 1792, nst: 8, ske: 0,
        r: 14, lke: 256, lenc: 1536, sig: 18084, inp: 32, out: 32, n_mult: 704, em: true,
        tables: "256f"),
];

/// A dense GF(2) matrix stored row-major as little-endian `u64` words.
#[derive(Clone, Copy)]
pub(crate) struct Table {
    bytes: &'static [u8],
    /// `u64` words per row.
    pub(crate) words: usize,
}

impl Table {
    /// Word `w` of row `row`.
    #[inline(always)]
    pub(crate) fn word(&self, row: usize, w: usize) -> u64 {
        let i = 8 * (row * self.words + w);
        u64::from_le_bytes(self.bytes[i..i + 8].try_into().expect("8 bytes"))
    }

    /// Bit `bit` of row `row`.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn bit(&self, row: usize, bit: usize) -> u8 {
        ((self.word(row, bit / 64) >> (bit % 64)) & 1) as u8
    }
}

impl Params {
    /// λ in bytes.
    #[inline]
    pub(crate) fn lambda_bytes(&self) -> usize {
        self.lambda / 8
    }

    /// `n_Δ = λ − w_grind`, the number of challenge bits that are not ground.
    #[inline]
    pub(crate) fn n_delta(&self) -> usize {
        self.lambda - self.w_grind
    }

    /// `k`, the depth of the deeper GGM trees.
    #[inline]
    pub(crate) fn k(&self) -> usize {
        self.n_delta() / self.tau + 1
    }

    /// `τ₁`, the number of trees of depth `k`.
    #[inline]
    pub(crate) fn tau1(&self) -> usize {
        self.n_delta() % self.tau
    }

    /// `L`, the total number of GGM leaves.
    #[inline]
    pub(crate) fn l(&self) -> usize {
        let k = self.k();
        self.tau1() * (1 << k) + (self.tau - self.tau1()) * (1 << (k - 1))
    }

    /// Depth of tree `i`.
    #[inline]
    pub(crate) fn depth(&self, i: usize) -> usize {
        if i < self.tau1() {
            self.k()
        } else {
            self.k() - 1
        }
    }

    /// Number of leaves of tree `i`.
    #[inline]
    pub(crate) fn leaves(&self, i: usize) -> usize {
        1 << self.depth(i)
    }

    /// `ℓ̂ = ℓ + N_mask · depth(0)`, the VOLE length.
    #[inline]
    pub(crate) fn ell_hat(&self) -> usize {
        self.ell + N_MASK * self.depth(0)
    }

    /// Size of one BAVC leaf commitment (bytes).
    #[inline]
    pub(crate) fn com_size(&self) -> usize {
        if self.em {
            2 * self.lambda_bytes()
        } else {
            3 * self.lambda_bytes()
        }
    }

    /// Bytes of one `n_mult`-bit row.
    #[inline]
    pub(crate) fn n_mult_bytes(&self) -> usize {
        self.n_mult.div_ceil(8)
    }

    /// Number of 128-bit AES blocks the OWF evaluates (`β`).
    #[inline]
    pub(crate) fn beta(&self) -> usize {
        self.lambda.div_ceil(32 * self.nst)
    }

    /// The precomputed tables, in the order they are stored.
    fn table_layout(&self) -> [(usize, usize); 7] {
        let f_words = self.lambda / 64;
        let g_words = self.n_delta().div_ceil(64);
        let w_gate_words = self.n_mult.div_ceil(64);
        let m_words = (self.n_delta() + 1).div_ceil(64);
        [
            (self.n_mult, f_words),      // F
            (self.n_mult, g_words),      // G
            (self.lambda, g_words),      // W_tree
            (self.lambda, w_gate_words), // W_gate
            (self.lambda, g_words),      // W_crt
            (self.tau, 1),               // tree moduli
            (1, m_words),                // M_tree
        ]
    }

    fn table(&self, which: usize) -> Table {
        let layout = self.table_layout();
        let start: usize = layout[..which].iter().map(|(r, w)| r * w * 8).sum();
        let (rows, words) = layout[which];
        Table {
            bytes: &self.tables[start..start + rows * words * 8],
            words,
        }
    }

    /// `F`: `n_mult × λ`, the left linear forms of the AND gates.
    pub(crate) fn f(&self) -> Table {
        self.table(0)
    }
    /// `G`: `n_mult × n_Δ`, the right linear forms on the challenge bits.
    pub(crate) fn g(&self) -> Table {
        self.table(1)
    }
    /// `W_tree`: `λ × n_Δ`.
    pub(crate) fn w_tree(&self) -> Table {
        self.table(2)
    }
    /// `W_gate`: `λ × n_mult`.
    pub(crate) fn w_gate(&self) -> Table {
        self.table(3)
    }
    /// `W_crt`: `λ × n_Δ`, the CRT lift.
    pub(crate) fn w_crt(&self) -> Table {
        self.table(4)
    }
    /// Tree modulus `M_i` (coefficient vector, degree `depth(i)`).
    pub(crate) fn tree_modulus(&self, i: usize) -> u64 {
        self.table(5).word(i, 0)
    }
    /// `M_tree = Π M_i` as a coefficient vector of `n_Δ + 1` bits.
    pub(crate) fn m_tree(&self) -> Table {
        self.table(6)
    }

    /// Total table size, for the layout self-check.
    #[cfg(test)]
    pub(crate) fn table_bytes(&self) -> (usize, usize) {
        let need: usize = self.table_layout().iter().map(|(r, w)| r * w * 8).sum();
        (need, self.tables.len())
    }
}
