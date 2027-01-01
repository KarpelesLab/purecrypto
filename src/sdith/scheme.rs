//! Key generation, signing and verification (spec §3.1), generic over the
//! field GF(2^(64N)).

use alloc::vec::Vec;

use super::field::Gf;
use super::ggm::{Tree, bits, commit_with, count_topen, hidden_indices, walk};
use super::params::{Params, Pow};
use super::piop::{Poly, prover_mux, verifier_mux};
use super::prg::Bc;
use super::rsd::{ChallH, chall_y, keygen as rsd_keygen};
use super::vole::{
    HASH_AUX, HASH_LINES, HASH_PIOP, Xof, prover_cchk, prover_vole, transpose, verifier_cchk,
    verifier_vole,
};

/// Bytes of the proof-of-work challenge buffer (max over the sets).
const DELTA0_MAX: usize = 40;
const PREFIX_POW_H0: u8 = 5;
const PREFIX_POW_H1: u8 = 6;

/// `KeyGen(seed_pk ‖ seed_sk)`: writes `sk = seed_pk ‖ y ‖ wit` and
/// `pk = seed_pk ‖ y`.
pub(crate) fn keygen(p: &Params, entropy: &[u8], sk: &mut [u8], pk: &mut [u8]) {
    let lb = p.lb();
    let cb = p.codim_bytes();
    let (seed_pk, seed_sk) = (&entropy[..lb], &entropy[lb..2 * lb]);
    sk[..lb].copy_from_slice(seed_pk);
    let (y, wit) = sk[lb..p.sk_bytes].split_at_mut(cb);
    rsd_keygen(p, seed_sk, seed_pk, wit, y);
    pk[..lb].copy_from_slice(seed_pk);
    pk[lb..lb + cb].copy_from_slice(&sk[lb..lb + cb]);
}

/// The seed-tree and VOLE salts derived from the signature salt: the low
/// 24 bits cleared (they carry the tweaks) and the top bits replaced by a
/// family prefix (`1` / `0`, or `01` / `00` for the cipher-PoW sets).
fn tweaked_salts(p: &Params, salt: &[u8]) -> ([u8; 32], [u8; 32]) {
    let lb = p.lb();
    let mut body = [0u8; 32];
    body[..lb].copy_from_slice(&salt[..lb]);
    body[..3].fill(0);
    let (mut g, mut v) = (body, body);
    match p.pow {
        Pow::Shake => {
            g[lb - 1] |= 0x80;
            v[lb - 1] &= 0x7f;
        }
        Pow::Cipher => {
            g[lb - 1] = (g[lb - 1] & 0x3f) | 0x40;
            v[lb - 1] &= 0x3f;
        }
    }
    (g, v)
}

/// The proof-of-work engine for one `h_piop`.
#[allow(clippy::large_enum_variant)] // one per signature / verification
enum Grinder {
    Shake,
    Cipher {
        p0: [u8; 32],
        p1: [u8; 32],
        k0: Bc,
        k1: Bc,
        bs: usize,
    },
}

impl Grinder {
    fn new(p: &Params, h: &[u8]) -> Self {
        match p.pow {
            Pow::Shake => Grinder::Shake,
            Pow::Cipher => {
                let bs = if p.lambda == 128 { 16 } else { 32 };
                let mut x = Xof::new(p);
                x.update(&[PREFIX_POW_H0]);
                x.update(&h[..2 * p.lb()]);
                let mut s = [0u8; 128];
                x.finish_into(&mut s[..4 * bs]);
                let mut p0 = [0u8; 32];
                let mut p1 = [0u8; 32];
                p0[..bs].copy_from_slice(&s[..bs]);
                p1[..bs].copy_from_slice(&s[bs..2 * bs]);
                p0[bs - 1] |= 0x80;
                p1[bs - 1] |= 0x80;
                s[2 * bs] &= 0xfe;
                s[3 * bs] |= 0x01;
                Grinder::Cipher {
                    p0,
                    p1,
                    k0: Bc::with_key(&s[2 * bs..3 * bs]),
                    k1: Bc::with_key(&s[3 * bs..4 * bs]),
                    bs,
                }
            }
        }
    }

    /// Checks counter `ctr`: on success fills `delta0` (`delta0_bytes`).
    fn try_ctr(&mut self, p: &Params, h: &[u8], ctr: u32, delta0: &mut [u8]) -> bool {
        let d0 = &mut delta0[..p.delta0_bytes];
        match self {
            Grinder::Shake => {
                let mut x = Xof::new(p);
                x.update(&h[..2 * p.lb()]);
                x.update(&ctr.to_le_bytes());
                x.finish_into(d0);
                bits(d0, p.kappa * p.tau, p.w_pow) == 0
            }
            Grinder::Cipher { p0, p1, k0, k1, bs } => {
                let bs = *bs;
                p0[..4].copy_from_slice(&ctr.to_le_bytes());
                p1[..4].copy_from_slice(&ctr.to_le_bytes());
                let mut c0 = *p0;
                let mut c1 = *p1;
                k0.encrypt_blocks(&mut c0[..bs]);
                k1.encrypt_blocks(&mut c1[..bs]);
                let x = u64::from_le_bytes(c0[..8].try_into().expect("8 bytes"))
                    ^ u64::from_le_bytes(c1[..8].try_into().expect("8 bytes"));
                if x & ((1u64 << (p.w_pow - 1)) - 1) != 0 {
                    return false;
                }
                let mut xo = Xof::new(p);
                xo.update(&[PREFIX_POW_H1]);
                xo.update(&h[..2 * p.lb()]);
                xo.update(&ctr.to_le_bytes());
                xo.update(&c0[..bs]);
                xo.update(&c1[..bs]);
                xo.finish_into(d0);
                true
            }
        }
    }
}

/// Whether the first `τκ` bits of `delta0` are all zero.
fn delta0_is_zero(p: &Params, d0: &[u8]) -> bool {
    let nb = p.kappa * p.tau;
    let full = nb / 8;
    d0[..full].iter().all(|&b| b == 0)
        && (nb.is_multiple_of(8) || d0[full] & ((1 << (nb % 8)) - 1) == 0)
}

/// `Δ1`: each κ-bit block of `Δ0` Grey-coded.
fn delta1_from_delta0(p: &Params, d0: &[u8]) -> [u8; 32] {
    let mut d1 = [0u8; 32];
    for i in 0..p.tau {
        let pos = bits(d0, i * p.kappa, p.kappa);
        let g = pos ^ (pos >> 1);
        for b in 0..p.kappa {
            let k = i * p.kappa + b;
            d1[k / 8] |= (((g >> b) & 1) as u8) << (k % 8);
        }
    }
    d1
}

/// Serialization offsets of the signature fields.
struct Layout {
    path: usize,
    coms: usize,
    corr: usize,
    cchk: usize,
    inpub: usize,
    alpha: usize,
    hpiop: usize,
    ctr: usize,
}

impl Layout {
    fn new(p: &Params) -> Self {
        let lb = p.lb();
        let path = lb;
        let coms = path + p.topen * lb;
        let corr = coms + p.tau * 2 * lb;
        let cchk = corr + (p.tau - 1) * p.l_bytes;
        let inpub = cchk + p.n_cchk / 8;
        let alpha = inpub + p.wit_bytes();
        let hpiop = alpha + (p.degree - 1) * lb;
        let ctr = hpiop + 2 * lb;
        debug_assert_eq!(ctr + 4, p.sig_bytes);
        Layout {
            path,
            coms,
            corr,
            cchk,
            inpub,
            alpha,
            hpiop,
            ctr,
        }
    }
}

/// The batching challenges `γ` (codim_limbs elements) and `γ'` (w
/// elements) from `h_lines`.
fn challenges<const N: usize>(p: &Params, h_lines: &[u8]) -> (Vec<Gf<N>>, Vec<Gf<N>>) {
    let lb = p.lb();
    let mut x = Xof::new(p);
    x.update(&h_lines[..2 * lb]);
    let mut r = x.finish();
    let mut buf = [0u8; 32];
    let mut ga = Vec::with_capacity(p.codim_limbs);
    for _ in 0..p.codim_limbs {
        r.read(&mut buf[..lb]);
        ga.push(Gf::load(&buf));
    }
    let mut gu = Vec::with_capacity(p.w);
    for _ in 0..p.w {
        r.read(&mut buf[..lb]);
        gu.push(Gf::load(&buf));
    }
    (ga, gu)
}

/// `h_piop = H(4 ‖ seed_pk ‖ y ‖ h_lines ‖ α_1..α_d ‖ msg)`.
fn hash_piop<const N: usize>(
    p: &Params,
    pk: &[u8],
    h_lines: &[u8],
    alpha: &[Gf<N>],
    msg: &[u8],
    out: &mut [u8],
) {
    let lb = p.lb();
    let mut x = Xof::new(p);
    x.update(&[HASH_PIOP]);
    x.update(&pk[..p.pk_bytes]);
    x.update(&h_lines[..2 * lb]);
    let mut b = [0u8; 32];
    for a in alpha {
        a.store(&mut b);
        x.update(&b[..lb]);
    }
    x.update(msg);
    x.finish_into(&mut out[..2 * lb]);
}

/// Cuts the VOLE rows `u` down to the first `ly` bytes (row `u_0`), wiping
/// the others first: `truncate` alone leaves them in the spare capacity, and
/// any `u_e` gives `u_0`, hence the witness, from the public signature.
pub(super) fn keep_first_row(u: &mut Vec<u8>, ly: usize) {
    crate::zeroize::Zeroize::zeroize(&mut u[ly..]);
    u.truncate(ly);
}

/// `Sign(sk, msg)` with `entropy = salt ‖ root_seed` (`2λ/8` bytes).
pub(crate) fn sign<const N: usize>(
    p: &Params,
    sk: &[u8],
    msg: &[u8],
    entropy: &[u8],
    sig: &mut [u8],
) {
    let lb = p.lb();
    let ly = p.l_bytes;
    let cb = p.codim_bytes();
    let lay = Layout::new(p);
    let sig = &mut sig[..p.sig_bytes];
    sig.fill(0);
    let pk = &sk[..lb + cb];
    let pk_seed = &sk[..lb];
    let wit = &sk[lb + cb..p.sk_bytes];
    let (salt, root) = (&entropy[..lb], &entropy[lb..2 * lb]);
    sig[..lb].copy_from_slice(salt);

    // ---- VOLE ----
    let (ggm_salt, vole_salt) = tweaked_salts(p, salt);
    let tree = Tree::expand_full(p, &ggm_salt, root);
    let (mut u, mut v, h_com) = prover_vole(p, &tree, salt, &ggm_salt, &vole_salt);
    {
        let (u0, rest) = u.split_at(ly);
        for (e, ue) in rest.chunks_exact(ly).enumerate() {
            let dst = &mut sig[lay.corr + e * ly..lay.corr + (e + 1) * ly];
            for ((d, a), b) in dst.iter_mut().zip(ue).zip(u0) {
                *d = a ^ b;
            }
        }
    }
    keep_first_row(&mut u, ly);
    let mut u_flat = u;
    let mut v_trans = transpose::<N>(p, &v);
    crate::zeroize::Zeroize::zeroize(&mut v[..]);
    drop(v);

    let mut h_aux = [0u8; 64];
    {
        let mut x = Xof::new(p);
        x.update(&[HASH_AUX]);
        x.update(&h_com[..2 * lb]);
        x.update(&sig[lay.corr..lay.cchk]);
        x.finish_into(&mut h_aux[..2 * lb]);
    }
    // Public by design: the verifier recomputes it from the signature.
    crate::ct::declassify(&h_aux);

    // ---- consistency check ----
    let mut cv = alloc::vec![Gf::<N>::zero(); p.n_cchk];
    prover_cchk(
        p,
        &h_aux,
        &u_flat,
        &v_trans,
        &mut sig[lay.cchk..lay.inpub],
        &mut cv,
    );

    // ---- VOLE → PIOP ----
    let in_byte = p.n_cchk / 8;
    let cz_byte = (p.n_cchk + p.n_inputs_padded) / 8;
    let cz_off = p.n_cchk + p.n_inputs_padded;
    let mut c = [Gf::<N>::zero(); 3];
    let mut l = [Gf::<N>::zero(); 3];
    for i in 0..p.degree - 1 {
        c[i] = Gf::sum_pow2(&v_trans[cz_off + i * p.lambda..cz_off + (i + 1) * p.lambda]);
        l[i] = Gf::load(&u_flat[cz_byte + i * lb..]);
    }
    let mut random = [l[2], c[2].add(&l[1]), c[1].add(&l[0]), c[0]];

    let wb = p.wit_bytes();
    {
        let inpub = &mut sig[lay.inpub..lay.inpub + wb];
        for i in 0..wb {
            inpub[i] = u_flat[in_byte + i] ^ wit[i];
        }
        if !p.n_inputs.is_multiple_of(8) {
            inpub[wb - 1] &= (1u8 << (p.n_inputs % 8)) - 1;
        }
    }
    let mut inputs: Vec<[Gf<N>; 2]> = (0..p.n_inputs)
        .map(|i| [Gf::from_bit(wit[i / 8] >> (i % 8)), v_trans[p.n_cchk + i]])
        .collect();

    let mut h_lines = [0u8; 64];
    {
        let mut x = Xof::new(p);
        x.update(&[HASH_LINES]);
        x.update(&h_aux[..2 * lb]);
        x.update(&sig[lay.cchk..lay.inpub]);
        let mut b = [0u8; 32];
        for e in &cv {
            e.store(&mut b);
            x.update(&b[..lb]);
        }
        x.update(&sig[lay.inpub..lay.inpub + wb]);
        x.finish_into(&mut h_lines[..2 * lb]);
    }

    // ---- PIOP ----
    let (ga, gu) = challenges::<N>(p, &h_lines);
    let mut result: Poly<N> = [Gf::zero(); 5];
    result[0] = chall_y(p, &ga, &pk[lb..]);
    let mut ch = ChallH::new(p, &ga, pk_seed);
    let mut hblock = alloc::vec![Gf::<N>::zero(); p.npw];
    let (mut cur, mut next) = (Vec::with_capacity(p.npw), Vec::with_capacity(p.npw));
    let mi = p.mux_inputs;
    for b in 0..p.w {
        ch.next_block(&mut hblock);
        let mut m = prover_mux(
            p,
            &inputs[b * mi..(b + 1) * mi],
            &hblock,
            &gu[b],
            &mut cur,
            &mut next,
        );
        for j in 0..5 {
            result[j].add_assign(&m[j]);
        }
        crate::zeroize::Zeroize::zeroize(&mut m);
    }
    let mut alpha = [Gf::<N>::zero(); 4];
    for i in 0..4 {
        alpha[i] = random[i].add(&result[i + 1]);
    }
    let mut hp = [0u8; 64];
    hash_piop(p, pk, &h_lines, &alpha, msg, &mut hp);
    crate::ct::declassify(&hp);
    for (i, a) in alpha[1..].iter().enumerate() {
        a.store(&mut sig[lay.alpha + i * lb..]);
    }
    sig[lay.hpiop..lay.hpiop + 2 * lb].copy_from_slice(&hp[..2 * lb]);

    // ---- proof of work and opening ----
    let mut g = Grinder::new(p, &hp);
    let mut delta0 = [0u8; DELTA0_MAX];
    let mut ctr: u32 = 0;
    let hidden = loop {
        if g.try_ctr(p, &hp, ctr, &mut delta0) && !delta0_is_zero(p, &delta0) {
            let hidden = hidden_indices(p, &delta0);
            if count_topen(&hidden) <= p.topen {
                break hidden;
            }
        }
        ctr = ctr.checked_add(1).expect("proof-of-work counter exhausted");
    };
    sig[lay.ctr..lay.ctr + 4].copy_from_slice(&ctr.to_le_bytes());
    let mut k = 0;
    walk(&hidden, |node| {
        sig[lay.path + k * lb..lay.path + (k + 1) * lb].copy_from_slice(tree.seed(node ^ 1));
        k += 1;
    });
    for (i, &node) in hidden.iter().enumerate() {
        let bc = Bc::new(lb, tree.seed(node));
        commit_with(p, &bc, &ggm_salt, node, &mut sig[lay.coms + i * 2 * lb..]);
    }

    // Wipe the secret intermediates. `u_flat`, `cur` and `next` held more
    // elements than they do now: wipe their whole capacity.
    crate::zeroize::Zeroize::zeroize(&mut u_flat);
    crate::zeroize::Zeroize::zeroize(&mut v_trans[..]);
    crate::zeroize::Zeroize::zeroize(&mut inputs[..]);
    crate::zeroize::Zeroize::zeroize(&mut cv[..]);
    crate::zeroize::Zeroize::zeroize(&mut cur);
    crate::zeroize::Zeroize::zeroize(&mut next);
    crate::zeroize::Zeroize::zeroize(&mut result);
    crate::zeroize::Zeroize::zeroize(&mut c);
    crate::zeroize::Zeroize::zeroize(&mut l);
    crate::zeroize::Zeroize::zeroize(&mut random);
}

/// `Verify(pk, msg, sig)`.
pub(crate) fn verify<const N: usize>(p: &Params, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != p.sig_bytes || pk.len() != p.pk_bytes {
        return false;
    }
    let lb = p.lb();
    let lay = Layout::new(p);
    let salt = &sig[..lb];
    let pk_seed = &pk[..lb];
    let wb = p.wit_bytes();
    let inpub = &sig[lay.inpub..lay.inpub + wb];
    if !p.n_inputs.is_multiple_of(8) && inpub[wb - 1] >> (p.n_inputs % 8) != 0 {
        return false;
    }
    let hp = &sig[lay.hpiop..lay.hpiop + 2 * lb];
    let ctr = u32::from_le_bytes(sig[lay.ctr..lay.ctr + 4].try_into().expect("4 bytes"));
    let mut delta0 = [0u8; DELTA0_MAX];
    if !Grinder::new(p, hp).try_ctr(p, hp, ctr, &mut delta0) || delta0_is_zero(p, &delta0) {
        return false;
    }
    let hidden = hidden_indices(p, &delta0);
    let topen = count_topen(&hidden);
    if topen > p.topen || sig[lay.path + topen * lb..lay.coms].iter().any(|&b| b != 0) {
        return false;
    }
    let d1b = delta1_from_delta0(p, &delta0);
    let d1 = Gf::<N>::load(&d1b);
    let d2 = d1.inv();

    // ---- VOLE ----
    let (ggm_salt, vole_salt) = tweaked_salts(p, salt);
    let (tree, known) = Tree::from_path(p, &ggm_salt, &hidden, &sig[lay.path..lay.coms]);
    let Some((q, h_com)) = verifier_vole(
        p,
        &tree,
        &known,
        &hidden,
        &sig[lay.coms..lay.corr],
        &sig[lay.corr..lay.cchk],
        &d1b,
        salt,
        &ggm_salt,
        &vole_salt,
    ) else {
        return false;
    };
    drop(tree);
    let q_trans = transpose::<N>(p, &q);
    drop(q);

    let mut h_aux = [0u8; 64];
    {
        let mut x = Xof::new(p);
        x.update(&[HASH_AUX]);
        x.update(&h_com[..2 * lb]);
        x.update(&sig[lay.corr..lay.cchk]);
        x.finish_into(&mut h_aux[..2 * lb]);
    }
    let cu = &sig[lay.cchk..lay.inpub];
    let mut cq = alloc::vec![Gf::<N>::zero(); p.n_cchk];
    verifier_cchk(p, &h_aux, &q_trans, cu, &d1, &mut cq);
    let mut h_lines = [0u8; 64];
    {
        let mut x = Xof::new(p);
        x.update(&[HASH_LINES]);
        x.update(&h_aux[..2 * lb]);
        x.update(cu);
        let mut b = [0u8; 32];
        for e in &cq {
            e.store(&mut b);
            x.update(&b[..lb]);
        }
        x.update(inpub);
        x.finish_into(&mut h_lines[..2 * lb]);
    }

    // ---- PIOP ----
    let cz_off = p.n_cchk + p.n_inputs_padded;
    let mut qz = [Gf::<N>::zero(); 3];
    for i in 0..p.degree - 1 {
        qz[i] = Gf::sum_pow2(&q_trans[cz_off + i * p.lambda..cz_off + (i + 1) * p.lambda]);
    }
    let cz_value = qz[2]
        .mul(&d1)
        .add(&qz[1])
        .mul(&d1)
        .add(&qz[0])
        .mul(&d2.pow(3));
    let inputs: Vec<Gf<N>> = (0..p.n_inputs)
        .map(|i| {
            q_trans[p.n_cchk + i]
                .mul(&d2)
                .add(&Gf::from_bit(inpub[i / 8] >> (i % 8)))
        })
        .collect();

    let (ga, gu) = challenges::<N>(p, &h_lines);
    let mut result_q = chall_y(p, &ga, &pk[lb..]);
    let mut ch = ChallH::new(p, &ga, pk_seed);
    let mut hblock = alloc::vec![Gf::<N>::zero(); p.npw];
    let (mut cur, mut next) = (Vec::with_capacity(p.npw), Vec::with_capacity(p.npw));
    let mi = p.mux_inputs;
    for b in 0..p.w {
        ch.next_block(&mut hblock);
        let r = verifier_mux(
            p,
            &inputs[b * mi..(b + 1) * mi],
            &hblock,
            &gu[b],
            &mut cur,
            &mut next,
        );
        result_q.add_assign(&r);
    }

    // α_1 from the check-zero relation, then h_piop over α_1..α_d.
    let mut alpha = [Gf::<N>::zero(); 4];
    let mut a1 = cz_value.add(&result_q.mul(&d1));
    let mut pw = d2;
    for i in 0..p.degree - 1 {
        alpha[i + 1] = Gf::load(&sig[lay.alpha + i * lb..]);
        a1.add_assign(&alpha[i + 1].mul(&pw));
        pw = pw.mul(&d2);
    }
    alpha[0] = a1;
    let mut hv = [0u8; 64];
    hash_piop(p, pk, &h_lines, &alpha, msg, &mut hv);
    hv[..2 * lb] == *hp
}
