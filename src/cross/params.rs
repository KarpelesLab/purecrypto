//! The 18 CROSS parameter sets (specification v2.2, Table 4) together with
//! the derived constants of the reference implementation's `parameters.h`:
//! the fixed CSPRNG output lengths of every rejection sampler and the
//! unbalanced seed/Merkle tree layout tables.

/// Which hard problem a parameter set is built on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Problem {
    /// R-SDP: `p = 127`, `z = 7`.
    Rsdp,
    /// R-SDP(G): `p = 509`, `z = 127`, error vectors from a subgroup of
    /// dimension `m`.
    RsdpG,
}

/// Layout of the unbalanced binary trees (balanced / small corners only).
pub(crate) struct Tree {
    /// `TREE_OFFSETS`.
    pub(crate) off: &'static [u16],
    /// `TREE_NODES_PER_LEVEL`.
    pub(crate) npl: &'static [u16],
    /// `TREE_LEAVES_PER_LEVEL`.
    pub(crate) lpl: &'static [u16],
    /// `TREE_LEAVES_START_INDICES`.
    pub(crate) leaves_start: &'static [u16],
    /// `TREE_CONSECUTIVE_LEAVES`.
    pub(crate) cons_leaves: &'static [u16],
    /// `TREE_NODES_TO_STORE`.
    pub(crate) nodes_to_store: usize,
}

/// One CROSS parameter set.
pub(crate) struct Params {
    pub(crate) name: &'static str,
    pub(crate) problem: Problem,
    /// Security parameter λ in bits (128 / 192 / 256).
    pub(crate) lambda: usize,
    pub(crate) n: usize,
    pub(crate) k: usize,
    /// R-SDP(G) subgroup dimension (0 for R-SDP).
    pub(crate) m: usize,
    pub(crate) t: usize,
    pub(crate) w: usize,
    /// `None` for the "fast" corner (`NO_TREES`), the tree layout otherwise.
    pub(crate) tree: Option<&'static Tree>,
    /// `BITS_N_FP_CT_RNG`.
    pub(crate) bits_n_fp: usize,
    /// `BITS_CHALL_1_FPSTAR_CT_RNG`.
    pub(crate) bits_chall_1: usize,
    /// `BITS_V_CT_RNG`.
    pub(crate) bits_v: usize,
    /// `BITS_N_FZ_CT_RNG` (R-SDP) or `BITS_M_FZ_CT_RNG` (R-SDP(G)).
    pub(crate) bits_fz: usize,
    /// `BITS_W_CT_RNG` (R-SDP(G) only, 0 otherwise).
    pub(crate) bits_w: usize,
    /// `BITS_CWSTR_RNG`.
    pub(crate) bits_cwstr: usize,
}

const fn bytes_for_bits(bits: usize) -> usize {
    bits.div_ceil(8)
}

impl Params {
    /// Seed length `λ/8`.
    pub(crate) const fn seed_len(&self) -> usize {
        self.lambda / 8
    }
    /// Digest / salt / key-seed length `2λ/8`.
    pub(crate) const fn hash_len(&self) -> usize {
        self.lambda / 4
    }
    /// Bits per F_p element.
    pub(crate) const fn bits_p(&self) -> usize {
        match self.problem {
            Problem::Rsdp => 7,
            Problem::RsdpG => 9,
        }
    }
    /// Bits per F_z element.
    pub(crate) const fn bits_z(&self) -> usize {
        match self.problem {
            Problem::Rsdp => 3,
            Problem::RsdpG => 7,
        }
    }
    /// Packed syndrome length (`DENSELY_PACKED_FP_SYN_SIZE`).
    pub(crate) const fn syn_len(&self) -> usize {
        bytes_for_bits((self.n - self.k) * self.bits_p())
    }
    /// Packed `y` length (`DENSELY_PACKED_FP_VEC_SIZE`).
    pub(crate) const fn y_len(&self) -> usize {
        bytes_for_bits(self.n * self.bits_p())
    }
    /// Packed `v` (R-SDP) / `v_G` (R-SDP(G)) length.
    pub(crate) const fn v_len(&self) -> usize {
        match self.problem {
            Problem::Rsdp => bytes_for_bits(self.n * self.bits_z()),
            Problem::RsdpG => bytes_for_bits(self.m * self.bits_z()),
        }
    }
    /// Public key: `seed_pk ‖ pack(s)`.
    pub(crate) const fn pk_len(&self) -> usize {
        self.hash_len() + self.syn_len()
    }
    /// Private key: the key-pair seed.
    pub(crate) const fn sk_len(&self) -> usize {
        self.hash_len()
    }
    /// Number of seeds / digests in the path / proof fields.
    pub(crate) const fn stored_nodes(&self) -> usize {
        match self.tree {
            Some(t) => t.nodes_to_store,
            None => self.w,
        }
    }
    /// Byte offset of the path field in a signature.
    pub(crate) const fn off_path(&self) -> usize {
        3 * self.hash_len()
    }
    /// Byte offset of the proof field.
    pub(crate) const fn off_proof(&self) -> usize {
        self.off_path() + self.stored_nodes() * self.seed_len()
    }
    /// Byte offset of `resp_1`.
    pub(crate) const fn off_resp1(&self) -> usize {
        self.off_proof() + self.stored_nodes() * self.hash_len()
    }
    /// Byte offset of `resp_0`.
    pub(crate) const fn off_resp0(&self) -> usize {
        self.off_resp1() + (self.t - self.w) * self.hash_len()
    }
    /// Signature length (`sizeof(CROSS_sig_t)`).
    pub(crate) const fn sig_len(&self) -> usize {
        self.off_resp0() + (self.t - self.w) * (self.y_len() + self.v_len())
    }
    /// Number of nodes of the (possibly truncated) binary trees.
    pub(crate) const fn tree_nodes(&self) -> usize {
        2 * self.t - 1
    }
}

macro_rules! tree {
    ($name:ident, off: $off:expr, npl: $npl:expr, lpl: $lpl:expr, start: $start:expr,
     cons: $cons:expr, store: $store:expr) => {
        static $name: Tree = Tree {
            off: &$off,
            npl: &$npl,
            lpl: &$lpl,
            leaves_start: &$start,
            cons_leaves: &$cons,
            nodes_to_store: $store,
        };
    };
}

tree!(T_RSDP1_B, off: [0, 0, 0, 0, 0, 0, 0, 0, 0],
      npl: [1, 2, 4, 8, 16, 32, 64, 128, 256],
      lpl: [0, 0, 0, 0, 0, 0, 0, 0, 256],
      start: [255], cons: [256], store: 108);
tree!(T_RSDP1_S, off: [0, 0, 0, 0, 0, 16, 16, 16, 16, 16, 16],
      npl: [1, 2, 4, 8, 16, 16, 32, 64, 128, 256, 512],
      lpl: [0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 512],
      start: [527, 23], cons: [512, 8], store: 129);
tree!(T_RSDP3_B, off: [0, 0, 0, 0, 0, 0, 0, 0, 0, 256],
      npl: [1, 2, 4, 8, 16, 32, 64, 128, 256, 256],
      lpl: [0, 0, 0, 0, 0, 0, 0, 0, 128, 256],
      start: [511, 383], cons: [256, 128], store: 165);
tree!(T_RSDP3_S, off: [0, 0, 0, 0, 0, 8, 8, 8, 8, 136, 136],
      npl: [1, 2, 4, 8, 16, 24, 48, 96, 192, 256, 512],
      lpl: [0, 0, 0, 0, 4, 0, 0, 0, 64, 0, 512],
      start: [647, 327, 27], cons: [512, 64, 4], store: 184);
tree!(T_RSDP5_B, off: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      npl: [1, 2, 4, 8, 16, 32, 64, 128, 256, 512],
      lpl: [0, 0, 0, 0, 0, 0, 0, 0, 0, 512],
      start: [511], cons: [512], store: 220);
tree!(T_RSDP5_S, off: [0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 128],
      npl: [1, 2, 4, 8, 16, 32, 64, 128, 256, 384, 768],
      lpl: [0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 768],
      start: [895, 447], cons: [768, 64], store: 251);
tree!(T_RSDPG1_B, off: [0, 0, 0, 0, 0, 0, 0, 0, 0],
      npl: [1, 2, 4, 8, 16, 32, 64, 128, 256],
      lpl: [0, 0, 0, 0, 0, 0, 0, 0, 256],
      start: [255], cons: [256], store: 101);
tree!(T_RSDPG1_S, off: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      npl: [1, 2, 4, 8, 16, 32, 64, 128, 256, 512],
      lpl: [0, 0, 0, 0, 0, 0, 0, 0, 0, 512],
      start: [511], cons: [512], store: 117);
tree!(T_RSDPG3_B, off: [0, 0, 0, 0, 0, 8, 24, 24, 24, 24],
      npl: [1, 2, 4, 8, 16, 24, 32, 64, 128, 256],
      lpl: [0, 0, 0, 0, 4, 8, 0, 0, 0, 256],
      start: [279, 47, 27], cons: [256, 8, 4], store: 138);
tree!(T_RSDPG3_S, off: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      npl: [1, 2, 4, 8, 16, 32, 64, 128, 256, 512],
      lpl: [0, 0, 0, 0, 0, 0, 0, 0, 0, 512],
      start: [511], cons: [512], store: 165);
tree!(T_RSDPG5_B, off: [0, 0, 0, 0, 0, 0, 8, 8, 8, 200],
      npl: [1, 2, 4, 8, 16, 32, 56, 112, 224, 256],
      lpl: [0, 0, 0, 0, 0, 4, 0, 0, 96, 256],
      start: [455, 359, 59], cons: [256, 96, 4], store: 185);
tree!(T_RSDPG5_S, off: [0, 0, 0, 0, 4, 4, 4, 4, 4, 4, 260],
      npl: [1, 2, 4, 8, 12, 24, 48, 96, 192, 384, 512],
      lpl: [0, 0, 0, 2, 0, 0, 0, 0, 0, 128, 512],
      start: [771, 643, 13], cons: [512, 128, 2], store: 220);

#[allow(clippy::too_many_arguments)]
const fn rsdp(
    name: &'static str,
    lambda: usize,
    n: usize,
    k: usize,
    t: usize,
    w: usize,
    tree: Option<&'static Tree>,
    bits: [usize; 5],
) -> Params {
    Params {
        name,
        problem: Problem::Rsdp,
        lambda,
        n,
        k,
        m: 0,
        t,
        w,
        tree,
        bits_n_fp: bits[0],
        bits_chall_1: bits[1],
        bits_v: bits[2],
        bits_fz: bits[3],
        bits_w: 0,
        bits_cwstr: bits[4],
    }
}

#[allow(clippy::too_many_arguments)]
const fn rsdpg(
    name: &'static str,
    lambda: usize,
    n: usize,
    k: usize,
    m: usize,
    t: usize,
    w: usize,
    tree: Option<&'static Tree>,
    bits: [usize; 6],
) -> Params {
    Params {
        name,
        problem: Problem::RsdpG,
        lambda,
        n,
        k,
        m,
        t,
        w,
        tree,
        bits_n_fp: bits[0],
        bits_chall_1: bits[1],
        bits_v: bits[2],
        bits_w: bits[3],
        bits_fz: bits[4],
        bits_cwstr: bits[5],
    }
}

/// Indexed by `ParamSet as usize`.
///
/// `rsdp` bit counts: `[N_FP, CHALL_1, V, N_FZ, CWSTR]`;
/// `rsdpg` bit counts: `[N_FP, CHALL_1, V, W, M_FZ, CWSTR]`.
pub(crate) static SETS: [Params; 18] = [
    rsdp(
        "CROSS-RSDP-128-fast",
        128,
        127,
        76,
        157,
        82,
        None,
        [1127, 1421, 28028, 717, 3656],
    ),
    rsdp(
        "CROSS-RSDP-128-balanced",
        128,
        127,
        76,
        256,
        215,
        Some(&T_RSDP1_B),
        [1127, 2170, 28028, 717, 4776],
    ),
    rsdp(
        "CROSS-RSDP-128-small",
        128,
        127,
        76,
        520,
        488,
        Some(&T_RSDP1_S),
        [1127, 4130, 28028, 717, 10390],
    ),
    rsdp(
        "CROSS-RSDP-192-fast",
        192,
        187,
        111,
        239,
        125,
        None,
        [1673, 2163, 60711, 1065, 5264],
    ),
    rsdp(
        "CROSS-RSDP-192-balanced",
        192,
        187,
        111,
        384,
        321,
        Some(&T_RSDP3_B),
        [1673, 3255, 60711, 1065, 8586],
    ),
    rsdp(
        "CROSS-RSDP-192-small",
        192,
        187,
        111,
        580,
        527,
        Some(&T_RSDP3_S),
        [1673, 4718, 60711, 1065, 12880],
    ),
    rsdp(
        "CROSS-RSDP-256-fast",
        256,
        251,
        150,
        321,
        167,
        None,
        [2247, 2905, 108689, 1431, 8343],
    ),
    rsdp(
        "CROSS-RSDP-256-balanced",
        256,
        251,
        150,
        512,
        427,
        Some(&T_RSDP5_B),
        [2247, 4347, 108689, 1431, 10746],
    ),
    rsdp(
        "CROSS-RSDP-256-small",
        256,
        251,
        150,
        832,
        762,
        Some(&T_RSDP5_S),
        [2247, 6734, 108689, 1431, 18150],
    ),
    rsdpg(
        "CROSS-RSDPG-128-fast",
        128,
        55,
        36,
        25,
        147,
        76,
        None,
        [729, 1647, 6624, 5677, 343, 3472],
    ),
    rsdpg(
        "CROSS-RSDPG-128-balanced",
        128,
        55,
        36,
        25,
        256,
        220,
        Some(&T_RSDPG1_B),
        [729, 2682, 6624, 5677, 343, 4776],
    ),
    rsdpg(
        "CROSS-RSDPG-128-small",
        128,
        55,
        36,
        25,
        512,
        484,
        Some(&T_RSDPG1_S),
        [729, 5085, 6624, 5677, 343, 9153],
    ),
    rsdpg(
        "CROSS-RSDPG-192-fast",
        192,
        79,
        48,
        40,
        224,
        119,
        None,
        [1071, 2502, 14211, 11655, 539, 5128],
    ),
    rsdpg(
        "CROSS-RSDPG-192-balanced",
        192,
        79,
        48,
        40,
        268,
        196,
        Some(&T_RSDPG3_B),
        [1071, 2925, 14211, 11655, 539, 6444],
    ),
    rsdpg(
        "CROSS-RSDPG-192-small",
        192,
        79,
        48,
        40,
        512,
        463,
        Some(&T_RSDPG3_S),
        [1071, 5238, 14211, 11655, 539, 9981],
    ),
    rsdpg(
        "CROSS-RSDPG-256-fast",
        256,
        106,
        69,
        48,
        300,
        153,
        None,
        [1431, 3357, 24192, 20594, 679, 7929],
    ),
    rsdpg(
        "CROSS-RSDPG-256-balanced",
        256,
        106,
        69,
        48,
        356,
        258,
        Some(&T_RSDPG5_B),
        [1431, 3897, 24192, 20594, 679, 8937],
    ),
    rsdpg(
        "CROSS-RSDPG-256-small",
        256,
        106,
        69,
        48,
        642,
        575,
        Some(&T_RSDPG5_S),
        [1431, 6597, 24192, 20594, 679, 15140],
    ),
];

/// Largest `n` over all sets.
pub(crate) const MAX_N: usize = 251;
/// Largest `n - k`.
pub(crate) const MAX_NK: usize = 101;
/// Largest `m`.
pub(crate) const MAX_M: usize = 48;
/// Largest `2λ/8`.
pub(crate) const MAX_HASH: usize = 64;
/// Largest `λ/8`.
pub(crate) const MAX_SEED: usize = 32;
/// Largest public key.
pub(crate) const MAX_PK: usize = 153;
/// Largest packed `y`.
pub(crate) const MAX_Y: usize = 220;
/// Largest packed `v` / `v_G`.
pub(crate) const MAX_V: usize = 95;
/// Largest packed syndrome.
pub(crate) const MAX_SYN: usize = 89;

#[cfg(test)]
mod tests {
    use super::*;

    /// Sizes from specification v2.2 Table 4, plus the derived bounds.
    #[test]
    fn sizes_match_spec_table_4() {
        let expect: [(usize, usize); 18] = [
            (77, 18432),
            (77, 13152),
            (77, 12432),
            (115, 41406),
            (115, 29853),
            (115, 28391),
            (153, 74590),
            (153, 53527),
            (153, 50818),
            (54, 11980),
            (54, 9120),
            (54, 8960),
            (83, 26772),
            (83, 22464),
            (83, 20452),
            (106, 48102),
            (106, 40100),
            (106, 36454),
        ];
        for (p, &(pk, sig)) in SETS.iter().zip(expect.iter()) {
            assert_eq!(p.pk_len(), pk, "{}", p.name);
            assert_eq!(p.sig_len(), sig, "{}", p.name);
            assert!(p.n <= MAX_N && p.n - p.k <= MAX_NK && p.m <= MAX_M);
            assert!(p.hash_len() <= MAX_HASH && p.seed_len() <= MAX_SEED);
            assert!(p.pk_len() <= MAX_PK && p.y_len() <= MAX_Y);
            assert!(p.v_len() <= MAX_V && p.syn_len() <= MAX_SYN);
            if let Some(t) = p.tree {
                let nodes: usize = t.npl.iter().map(|&x| x as usize).sum();
                assert_eq!(nodes, p.tree_nodes(), "{}", p.name);
                let leaves: usize = t.cons_leaves.iter().map(|&x| x as usize).sum();
                assert_eq!(leaves, p.t, "{}", p.name);
                assert_eq!(t.off.len(), t.npl.len());
                assert_eq!(t.lpl.len(), t.npl.len());
            }
        }
        assert_eq!(SETS.iter().map(|p| p.y_len()).max(), Some(MAX_Y));
        assert_eq!(SETS.iter().map(|p| p.v_len()).max(), Some(MAX_V));
        assert_eq!(SETS.iter().map(|p| p.syn_len()).max(), Some(MAX_SYN));
    }
}
