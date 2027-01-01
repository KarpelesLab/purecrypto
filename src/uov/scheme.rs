//! UOV key generation, signing and verification (specification v3.0,
//! Figure 2), generic over the field `F` and the m-vector word count `W`
//! (`RW` is the word count of one row of the augmented `o × (o+1)` linear
//! system).
//!
//! Matrix layouts are the reference implementation's (`ov_keypair.h`):
//! `P⁽¹⁾` (upper-triangular `v × v`) and `P⁽³⁾` (upper-triangular `o × o`)
//! row-major over their upper triangles, `P⁽²⁾` and `S` row-major `v × o`,
//! every entry one packed m-vector; `O` is stored by columns (`o` packed
//! vectors of `v` elements).
//!
//! Every computation on secrets (`O`, `S`, the vinegar vector, the linear
//! system and its solution) uses the masked arithmetic of [`super::field`]
//! with no secret-dependent branch or index; products are accumulated in
//! bit-plane form ([`Planes`]) so the inner loops are masked XORs. The only
//! secret-derived bits that steer control flow are public by design: the
//! accept / restart decision of the signing loop (the rank of the random
//! system) and `seed_pk`, which is part of the public key.
//! Verification works on public data only and uses the reference's
//! bucket method (entries are XORed into one bucket per coefficient value
//! `sᵢsⱼ`), which indexes memory by signature values.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use super::field::{Gf, Planes, madd, madd_masked, masks, pack, unpack, zero_mask};
use super::{Error, Params, Variant};
use crate::cipher::{Aes128, Ctr};
use crate::hash::{ExtendableOutput, Shake256};
use crate::zeroize::Zeroize;

/// `seed_pk` length.
pub(super) const PK_SEED: usize = 16;
/// `seed_sk` length.
pub(super) const SK_SEED: usize = 32;
/// Salt length.
pub(super) const SALT: usize = 16;
/// Signing attempts before giving up (`MAX_ATTEMPT_VINEGAR`).
const MAX_ATTEMPTS: usize = 256;

/// Number of entries of an upper-triangular `dim × dim` matrix.
#[inline]
pub(super) const fn tri(dim: usize) -> usize {
    dim * (dim + 1) / 2
}

/// Index of `(r, c)`, `r ≤ c`, in a row-major upper-triangular sequence.
#[inline]
const fn tri_index(dim: usize, r: usize, c: usize) -> usize {
    r * (2 * dim + 1 - r) / 2 + (c - r)
}

/// `ExpandP`: AES-128-CTR keyed with `seed_pk`, zero IV, big-endian counter.
fn expand_p(seed_pk: &[u8], out: &mut [u8]) -> Ctr<Aes128> {
    let key: &[u8; 16] = seed_pk.try_into().expect("seed_pk is 16 bytes");
    let mut ctr = Ctr::new(Aes128::new(key), &[0u8; 16]);
    out.fill(0);
    ctr.apply_keystream(out);
    ctr
}

/// `ExpandSK`: `seed_pk ‖ O = SHAKE256(seed_sk)`.
fn expand_sk(p: &Params, seed: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; PK_SEED + p.o_mat_bytes()];
    let mut h = Shake256::new();
    h.update(seed);
    h.finalize_into(&mut buf);
    // `seed_pk` is published in (or expands to) the public key.
    crate::ct::declassify(&buf[..PK_SEED]);
    buf
}

/// `O` as one element per byte, row-major (`o_el[k·o + j] = O[k][j]`).
fn o_elements<F: Gf>(p: &Params, o_bytes: &[u8]) -> Vec<u8> {
    let (v, o, vb) = (p.v(), p.o(), p.v_bytes());
    let mut el = vec![0u8; v * o];
    for j in 0..o {
        let col = &o_bytes[j * vb..(j + 1) * vb];
        for k in 0..v {
            el[k * o + j] = F::get(col, k);
        }
    }
    el
}

/// The masks of every entry of `O`, same order as [`o_elements`].
fn o_masks<F: Gf>(o_el: &[u8]) -> Vec<[u64; 8]> {
    o_el.iter().map(|&e| masks::<F>(e)).collect()
}

/// Loads one packed m-vector.
#[inline(always)]
fn entry<const W: usize>(bytes: &[u8], idx: usize, mb: usize) -> [u64; W] {
    unpack::<W>(&bytes[idx * mb..(idx + 1) * mb])
}

/// `UOV.CompactKeyGen` / `UOV.KeyGen`: returns `(sk, pk)` in the encoding of
/// `variant` (`esk`/`epk`, `esk`/`cpk` or `csk`/`cpk`).
pub(super) fn keygen<F: Gf, const W: usize>(
    p: &Params,
    variant: Variant,
    seed: &[u8; SK_SEED],
) -> (Vec<u8>, Vec<u8>) {
    let (v, o, mb) = (p.v(), p.o(), p.m_bytes());
    let mut sko = expand_sk(p, seed);
    let (seed_pk, o_bytes) = sko.split_at(PK_SEED);
    let mut o_el = o_elements::<F>(p, o_bytes);
    let mut om = o_masks::<F>(&o_el);

    let mut p1p2 = vec![0u8; p.p1_bytes() + p.p2_bytes()];
    expand_p(seed_pk, &mut p1p2);
    let (p1, p2) = p1p2.split_at(p.p1_bytes());

    // S ← P2 + P1·O   (P1 upper-triangular).
    let mut s: Vec<[u64; W]> = (0..v * o).map(|t| entry::<W>(p2, t, mb)).collect();
    let mut acc = vec![Planes::<W>::ZERO; o];
    for i in 0..v {
        for k in i..v {
            let a = entry::<W>(p1, tri_index(v, i, k), mb);
            for (j, pl) in acc.iter_mut().enumerate() {
                pl.add::<F>(&a, &om[k * o + j]);
            }
        }
        for (j, pl) in acc.iter_mut().enumerate() {
            let mut r = pl.finish::<F>();
            for l in 0..W {
                s[i * o + j][l] ^= r[l];
            }
            r.zeroize();
            pl.zeroize();
        }
    }

    // P3 ← Upper(Oᵀ·S), from M = Oᵀ·S row by row.
    let mut mm = vec![[0u64; W]; o * o];
    for a in 0..o {
        for k in 0..v {
            let m = &om[k * o + a];
            for (b, pl) in acc.iter_mut().enumerate() {
                pl.add::<F>(&s[k * o + b], m);
            }
        }
        for (b, pl) in acc.iter_mut().enumerate() {
            mm[a * o + b] = pl.finish::<F>();
            pl.zeroize();
        }
    }
    let mut p3 = vec![0u8; p.p3_bytes()];
    for a in 0..o {
        for b in a..o {
            let mut e = mm[a * o + b];
            if a != b {
                for l in 0..W {
                    e[l] ^= mm[b * o + a][l];
                }
            }
            pack::<W>(&e, &mut p3[tri_index(o, a, b) * mb..][..mb]);
        }
    }
    mm.zeroize();
    // `P3` is the public key.
    crate::ct::declassify(&p3);

    let mut pk = Vec::new();
    match variant {
        Variant::Classic => {
            pk.reserve_exact(p.epk_bytes());
            pk.extend_from_slice(&p1p2);
            pk.extend_from_slice(&p3);
        }
        Variant::Pkc | Variant::PkcSkc => {
            pk.reserve_exact(p.cpk_bytes());
            pk.extend_from_slice(seed_pk);
            pk.extend_from_slice(&p3);
        }
    }

    let sk = match variant {
        Variant::PkcSkc => seed.to_vec(),
        Variant::Classic | Variant::Pkc => {
            // S ← S + P1ᵀ·O.
            for i in 0..v {
                for k in 0..=i {
                    let a = entry::<W>(p1, tri_index(v, k, i), mb);
                    for (j, pl) in acc.iter_mut().enumerate() {
                        pl.add::<F>(&a, &om[k * o + j]);
                    }
                }
                for (j, pl) in acc.iter_mut().enumerate() {
                    let mut r = pl.finish::<F>();
                    for l in 0..W {
                        s[i * o + j][l] ^= r[l];
                    }
                    r.zeroize();
                    pl.zeroize();
                }
            }
            let mut sk = vec![0u8; p.esk_bytes()];
            let (sd, rest) = sk.split_at_mut(SK_SEED);
            sd.copy_from_slice(seed);
            let (ob, rest) = rest.split_at_mut(p.o_mat_bytes());
            ob.copy_from_slice(o_bytes);
            let (pb, sb) = rest.split_at_mut(p.p1_bytes());
            pb.copy_from_slice(p1);
            for (t, e) in s.iter().enumerate() {
                pack::<W>(e, &mut sb[t * mb..(t + 1) * mb]);
            }
            sk
        }
    };

    s.zeroize();
    o_el.zeroize();
    om.zeroize();
    sko.zeroize();
    (sk, pk)
}

/// The secret material signing works from.
struct SignKey<'a> {
    seed: &'a [u8],
    /// `O` by columns (packed).
    o_bytes: &'a [u8],
    p1: &'a [u8],
    /// `S` (expanded keys) or `P2` (`S` left implicit, compressed keys).
    s_or_p2: &'a [u8],
    implicit: bool,
}

/// `UOV.Sign` (with `UOV.ExpandSK` first for a compressed key): writes
/// `w ‖ salt` into `sig`.
pub(super) fn sign<F: Gf, const W: usize, const RW: usize>(
    p: &Params,
    variant: Variant,
    sk: &[u8],
    msg: &[u8],
    salt: &[u8; SALT],
    sig: &mut [u8],
) -> Result<(), Error> {
    match variant {
        Variant::Classic | Variant::Pkc => {
            let (seed, rest) = sk.split_at(SK_SEED);
            let (o_bytes, rest) = rest.split_at(p.o_mat_bytes());
            let (p1, s) = rest.split_at(p.p1_bytes());
            let key = SignKey {
                seed,
                o_bytes,
                p1,
                s_or_p2: s,
                implicit: false,
            };
            sign_core::<F, W, RW>(p, &key, msg, salt, sig)
        }
        Variant::PkcSkc => {
            let mut sko = expand_sk(p, sk);
            let (seed_pk, o_bytes) = sko.split_at(PK_SEED);
            let mut p1p2 = vec![0u8; p.p1_bytes() + p.p2_bytes()];
            expand_p(seed_pk, &mut p1p2);
            let (p1, p2) = p1p2.split_at(p.p1_bytes());
            let key = SignKey {
                seed: sk,
                o_bytes,
                p1,
                s_or_p2: p2,
                implicit: true,
            };
            let r = sign_core::<F, W, RW>(p, &key, msg, salt, sig);
            sko.zeroize();
            r
        }
    }
}

fn sign_core<F: Gf, const W: usize, const RW: usize>(
    p: &Params,
    key: &SignKey<'_>,
    msg: &[u8],
    salt: &[u8; SALT],
    sig: &mut [u8],
) -> Result<(), Error> {
    let (v, o, mb, vb) = (p.v(), p.o(), p.m_bytes(), p.v_bytes());
    assert!(F::bytes_for(o + 1) <= RW * 8);

    // y = H(M ‖ salt); vinegar = H(M ‖ salt ‖ seed_sk ‖ ctr).
    let mut h = Shake256::new();
    h.update(msg);
    h.update(salt);
    let mut hv = h.clone();
    let mut yb = [0u8; 8 * 16];
    h.finalize_into(&mut yb[..mb]);
    let y = unpack::<W>(&yb[..mb]);
    hv.update(key.seed);

    let mut o_el = o_elements::<F>(p, key.o_bytes);
    let mut om = if key.implicit {
        o_masks::<F>(&o_el)
    } else {
        Vec::new()
    };
    let mut vin = vec![0u8; vb];
    let mut ve = vec![0u8; v];
    let mut vm = vec![[0u64; 8]; v];
    let mut lp = vec![Planes::<W>::ZERO; o];
    let mut up = if key.implicit {
        vec![Planes::<W>::ZERO; v]
    } else {
        Vec::new()
    };
    let mut u = if key.implicit {
        vec![[0u64; W]; v]
    } else {
        Vec::new()
    };
    let mut rows = vec![[0u64; RW]; o];
    let mut x = vec![0u8; o];
    let mut tp = Planes::<W>::ZERO;
    let mut cp = Planes::<W>::ZERO;

    let mut solved = false;
    for ctr in 0..MAX_ATTEMPTS {
        let mut hc = hv.clone();
        hc.update(&[ctr as u8]);
        hc.finalize_into(&mut vin);
        for (k, (e, m)) in ve.iter_mut().zip(vm.iter_mut()).enumerate() {
            *e = F::get(&vin, k);
            *m = masks::<F>(*e);
        }

        // c = vᵀ·P1·v and, for a compressed key, u = vᵀ·(P1 + P1ᵀ).
        for i in 0..v {
            // tp = Σ_{j>i} v_j·P1[i][j]
            for j in i + 1..v {
                let a = entry::<W>(key.p1, tri_index(v, i, j), mb);
                tp.add::<F>(&a, &vm[j]);
                if key.implicit {
                    up[j].add::<F>(&a, &vm[i]);
                }
            }
            let mut t = tp.finish::<F>();
            tp.zeroize();
            if key.implicit {
                let mut col = up[i].finish::<F>();
                up[i].zeroize();
                for l in 0..W {
                    u[i][l] = t[l] ^ col[l];
                }
                col.zeroize();
            }
            let d = entry::<W>(key.p1, tri_index(v, i, i), mb);
            madd_masked::<F, W>(&mut t, &d, &vm[i]);
            cp.add::<F>(&t, &vm[i]);
            t.zeroize();
        }
        let mut r = cp.finish::<F>();
        cp.zeroize();
        for l in 0..W {
            r[l] ^= y[l];
        }

        // L = vᵀ·S, with S = (P1 + P1ᵀ)·O + P2 implicit for a compressed key.
        for k in 0..v {
            for (j, pl) in lp.iter_mut().enumerate() {
                let a = entry::<W>(key.s_or_p2, k * o + j, mb);
                pl.add::<F>(&a, &vm[k]);
                if key.implicit {
                    pl.add::<F>(&u[k], &om[k * o + j]);
                }
            }
        }

        // The augmented system (L | r), one row per equation.
        for row in rows.iter_mut() {
            *row = [0u64; RW];
        }
        for (j, pl) in lp.iter_mut().enumerate() {
            let mut lj = pl.finish::<F>();
            pl.zeroize();
            for (e, row) in rows.iter_mut().enumerate() {
                set_w::<F>(row, j, F::get_w(&lj, e));
            }
            lj.zeroize();
        }
        for (e, row) in rows.iter_mut().enumerate() {
            set_w::<F>(row, o, F::get_w(&r, e));
        }
        r.zeroize();

        let ok = solve::<F, RW>(&mut rows, o);
        // Whether the attempt succeeded is public: a rejected attempt is
        // visible as a restart in any implementation (the system's rank).
        if crate::ct::Choice::from((ok & 1) as u8).declassify() {
            for (j, xj) in x.iter_mut().enumerate() {
                *xj = F::get_w(&rows[j], o);
            }
            solved = true;
            break;
        }
    }

    let result = if solved {
        // w = (v + O·x, x) ‖ salt.
        let nb = p.n_bytes();
        sig[..nb].fill(0);
        for k in 0..v {
            let mut e = ve[k];
            for j in 0..o {
                e ^= F::mul(o_el[k * o + j], x[j]);
            }
            F::or_into(&mut sig[..nb], k, e);
        }
        for (j, &xj) in x.iter().enumerate() {
            F::or_into(&mut sig[..nb], v + j, xj);
        }
        sig[nb..].copy_from_slice(salt);
        // The signature is public.
        crate::ct::declassify(sig);
        Ok(())
    } else {
        Err(Error::SigningFailed)
    };

    // Best effort: the absorbed `seed_sk` may still sit in the sponge's
    // input buffer; finalizing hands it to a reader that wipes on drop.
    drop(hv.finalize_xof());
    o_el.zeroize();
    om.zeroize();
    vin.zeroize();
    ve.zeroize();
    vm.zeroize();
    u.zeroize();
    rows.zeroize();
    x.zeroize();
    result
}

/// Sets element `i` (currently zero) of a word vector.
#[inline(always)]
fn set_w<F: Gf>(words: &mut [u64], i: usize, e: u8) {
    let bit = i * F::BITS;
    words[bit / 64] |= u64::from(e) << (bit % 64);
}

/// Constant-time Gauss–Jordan elimination of the `dim × (dim+1)` augmented
/// system in `rows`. Returns an all-ones word when the matrix is invertible
/// (the solution is then column `dim`), zero otherwise.
fn solve<F: Gf, const RW: usize>(rows: &mut [[u64; RW]], dim: usize) -> u64 {
    let mut ok = u64::MAX;
    for i in 0..dim {
        // Make the pivot nonzero by adding every later row while it is zero.
        for j in i + 1..dim {
            let z = zero_mask(F::get_w(&rows[i], i));
            for l in 0..RW {
                rows[i][l] ^= rows[j][l] & z;
            }
        }
        let piv = F::get_w(&rows[i], i);
        ok &= !zero_mask(piv);
        let mut pr = [0u64; RW];
        madd::<F, RW>(&mut pr, &rows[i], F::inv(piv));
        // The multiples pr·xᵇ, shared by every row update below.
        let mut mult = [[0u64; RW]; 8];
        mult[0] = pr;
        for b in 1..F::BITS {
            for l in 0..RW {
                mult[b][l] = F::mul_x(mult[b - 1][l]);
            }
        }
        for (j, row) in rows.iter_mut().enumerate() {
            if j == i {
                *row = pr;
                continue;
            }
            let m = masks::<F>(F::get_w(row, i));
            for l in 0..RW {
                let mut t = 0;
                for b in 0..F::BITS {
                    t ^= mult[b][l] & m[b];
                }
                row[l] ^= t;
            }
        }
        mult.zeroize();
        pr.zeroize();
    }
    ok
}

/// Public-key rows, either from an expanded key or streamed from `seed_pk`.
enum Source<'a> {
    Slice(&'a [u8]),
    Stream(Box<Ctr<Aes128>>, Vec<u8>),
}

impl Source<'_> {
    /// The next `len` bytes of `P1 ‖ P2`.
    fn next(&mut self, len: usize) -> &[u8] {
        match self {
            Source::Slice(s) => {
                let (head, tail) = s.split_at(len);
                *s = tail;
                head
            }
            Source::Stream(ctr, buf) => {
                buf.resize(len, 0);
                buf.fill(0);
                ctr.apply_keystream(buf);
                buf
            }
        }
    }
}

/// `UOV.Verify`: `P(w) == H(M ‖ salt)`. `sig` has the signature length.
pub(super) fn verify<F: Gf, const W: usize>(
    p: &Params,
    variant: Variant,
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    let (n, v, o, mb, nb) = (p.n, p.v(), p.o(), p.m_bytes(), p.n_bytes());
    let w: Vec<u8> = (0..n).map(|t| F::get(&sig[..nb], t)).collect();
    let salt = &sig[nb..];

    let (mut src, p3) = match variant {
        Variant::Classic => {
            let (p12, p3) = pk.split_at(p.p1_bytes() + p.p2_bytes());
            (Source::Slice(p12), p3)
        }
        Variant::Pkc | Variant::PkcSkc => {
            let (seed_pk, p3) = pk.split_at(PK_SEED);
            let ctr = expand_p(seed_pk, &mut []);
            (Source::Stream(Box::new(ctr), Vec::new()), p3)
        }
    };

    // One bucket per coefficient value wᵢwⱼ.
    let mut buckets = vec![[0u64; W]; 1 << F::BITS];
    let mut add = |c: u8, bytes: &[u8]| {
        let e = unpack::<W>(bytes);
        let b = &mut buckets[c as usize];
        for l in 0..W {
            b[l] ^= e[l];
        }
    };
    for i in 0..v {
        let row = src.next((v - i) * mb);
        for (t, j) in (i..v).enumerate() {
            add(F::mul(w[i], w[j]), &row[t * mb..(t + 1) * mb]);
        }
    }
    for i in 0..v {
        let row = src.next(o * mb);
        for j in 0..o {
            add(F::mul(w[i], w[v + j]), &row[j * mb..(j + 1) * mb]);
        }
    }
    for i in 0..o {
        for j in i..o {
            let t = tri_index(o, i, j);
            add(F::mul(w[v + i], w[v + j]), &p3[t * mb..(t + 1) * mb]);
        }
    }
    let mut z = [0u64; W];
    for (c, b) in buckets.iter().enumerate().skip(1) {
        madd::<F, W>(&mut z, b, c as u8);
    }
    let mut zb = [0u8; 8 * 16];
    pack::<W>(&z, &mut zb[..mb]);

    let mut h = Shake256::new();
    h.update(msg);
    h.update(salt);
    let mut yb = [0u8; 8 * 16];
    h.finalize_into(&mut yb[..mb]);
    zb[..mb] == yb[..mb]
}
