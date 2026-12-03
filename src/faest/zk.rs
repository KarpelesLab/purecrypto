//! The QuickSilver constraints for the AES / Rijndael one-way function
//! (spec §7): degree-7 S-box constraints with the meet-in-the-middle split,
//! the key-schedule constraints, and the final `ã` values.
//!
//! The prover works on the secret witness bits together with their VOLE
//! tags; every operation on them is a fixed sequence of field operations and
//! public-index loads. The verifier only touches public values and keys.

use alloc::vec;
use alloc::vec::Vec;

use super::bits::get_bit;
use super::field::{Clmul, Field};
use super::params::{D_ZK, Params};
use super::prims::expand_key;
use super::uhash::{ZkHash, ZkHash7};
use crate::zeroize::Zeroize;

const RCON: [u8; 30] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f,
    0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91,
];

/// A wiped-on-drop vector of field elements.
struct Buf<F: Field>(Vec<F>);

impl<F: Field> Buf<F> {
    fn new(n: usize) -> Self {
        Buf(vec![F::default(); n])
    }
}

impl<F: Field> Drop for Buf<F> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<F: Field> core::ops::Deref for Buf<F> {
    type Target = [F];
    fn deref(&self) -> &[F] {
        &self.0
    }
}

impl<F: Field> core::ops::DerefMut for Buf<F> {
    fn deref_mut(&mut self) -> &mut [F] {
        &mut self.0
    }
}

/// A wiped-on-drop byte vector.
struct Bytes(Vec<u8>);

impl Bytes {
    fn new(n: usize) -> Self {
        Bytes(vec![0; n])
    }
}

impl Drop for Bytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::ops::Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl core::ops::DerefMut for Bytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// Shape-dependent constants of the AES / Rijndael circuit.
#[derive(Clone, Copy)]
struct Shape {
    lambda: usize,
    nk: usize,
    r: usize,
    nst: usize,
}

impl Shape {
    fn of(p: &Params) -> Self {
        Shape {
            lambda: p.lambda,
            nk: p.lambda / 32,
            r: p.r,
            nst: p.nst,
        }
    }
    fn nst_bits(&self) -> usize {
        32 * self.nst
    }
    fn nst_bytes(&self) -> usize {
        4 * self.nst
    }
    fn rcon_every(&self) -> usize {
        4 * (self.lambda / 128)
    }
    fn iwd_inc(&self) -> usize {
        if self.lambda == 192 { 192 } else { 128 }
    }
}

/// Source index of state byte `4c + r` under ShiftRows.
#[inline]
fn shift_src(nst: usize, c: usize, r: usize) -> usize {
    if nst != 8 || r <= 1 {
        4 * ((c + r) % nst) + r
    } else {
        4 * ((c + r + 1) % nst) + r
    }
}

/// Source index of state byte `4c + r` under InvShiftRows.
#[inline]
fn inv_shift_src(nst: usize, c: usize, r: usize) -> usize {
    if nst != 8 || r <= 1 {
        4 * ((c + nst - r) % nst) + r
    } else {
        4 * ((c + nst - r - 1) % nst) + r
    }
}

// ---------------------------------------------------------------------------
// Shared building blocks
// ---------------------------------------------------------------------------

/// The conjugates `x, x², x⁴, …, x^128` of every state byte, from bit
/// commitments (8 per byte), as field elements.
fn conjugates_tags<F: Field>(y: &mut [F], state: &[F], nbytes: usize, cl: Clmul) {
    for i in 0..nbytes {
        let x = &state[8 * i..8 * i + 8];
        y[8 * i] = F::byte_combine(x, cl);
        let mut sq = F::sq_bit(x);
        for j in 1..7 {
            y[8 * i + j] = F::byte_combine(&sq, cl);
            sq = F::sq_bit(&sq);
        }
        y[8 * i + 7] = F::byte_combine(&sq, cl);
    }
}

/// The conjugates of every byte of a known state.
fn conjugates_bytes<F: Field>(y: &mut [F], state: &[u8], nbytes: usize, cl: Clmul) {
    for i in 0..nbytes {
        y[8 * i] = F::byte_combine_bits(state[i]);
        for j in 1..8 {
            y[8 * i + j] = y[8 * i + j - 1].square(cl);
        }
    }
}

/// MixColumns on one column of byte-embedded values.
#[inline]
fn mix_column<F: Field>(y: &mut [F], x: &[F], cl: Clmul) {
    let sum = x[0] + x[1] + x[2] + x[3];
    let bc2 = F::bc2();
    for r in 0..4 {
        let adj = x[r] + x[(r + 1) % 4];
        y[r] = x[r] + sum + adj.mul(&bc2, cl);
    }
}

/// The bit-level MixColumns map on the 32 bit commitments of one column.
fn bitwise_mix_column_tags<F: Field>(out: &mut [F], a: &[F], b: &[F]) {
    for i in 0..8 {
        let column_sum = a[i] + a[8 + i] + a[16 + i] + a[24 + i];
        for r in 0..4 {
            out[8 * r + i] = a[8 * r + i] + column_sum + b[8 * r + i] + b[8 * ((r + 1) % 4) + i];
        }
    }
}

/// `xtime` on the bit commitments of one byte.
fn xtime_tags<F: Field>(b: &mut [F], a: &[F]) {
    b[0] = a[7];
    b[1] = a[0] + a[7];
    b[2] = a[1];
    b[3] = a[2] + a[7];
    b[4] = a[3] + a[7];
    b[5] = a[4];
    b[6] = a[5];
    b[7] = a[6];
}

/// The inverse of the S-box's affine layer on bit commitments; `delta` is
/// added to the bits of the constant `0x05` (zero for the prover's tags).
fn inverse_affine_tags<F: Field>(y: &mut [F], x: &[F], delta: Option<&F>) {
    for i in 0..8 {
        y[i] = x[(i + 7) % 8] + x[(i + 5) % 8] + x[(i + 2) % 8];
    }
    if let Some(d) = delta {
        y[0] += *d;
        y[2] += *d;
    }
}

#[inline]
fn inverse_affine_byte(x: u8) -> u8 {
    x.rotate_right(7) ^ x.rotate_right(5) ^ x.rotate_right(2) ^ 0x05
}

// ---------------------------------------------------------------------------
// Prover
// ---------------------------------------------------------------------------

/// Bits and tags of a state or key region.
struct Prover<'a, F: Field> {
    sh: Shape,
    cl: Clmul,
    hasher: &'a mut ZkHash7<F>,
}

impl<F: Field> Prover<'_, F> {
    /// The degree-7 S-box polynomial evaluated on every byte of the state:
    /// `state_deg7[m * nb + j]` is the degree-`m` coefficient for byte `j`.
    fn sbox_eval(&mut self, state_deg7: &mut [F], bits: &[u8], tags: &[F]) {
        let cl = self.cl;
        let nb = self.sh.nst_bytes();
        let nbits = self.sh.nst_bits();
        let mut conj = Buf::<F>::new(nbits);
        let mut conj_tag = Buf::<F>::new(nbits);
        conjugates_bytes(&mut conj, bits, nb, cl);
        conjugates_tags(&mut conj_tag, tags, nb, cl);
        let c = |i: usize| F::sbox_c(i);
        for j in 0..nb {
            let mut p1 = [[F::default(); 4]; 3];
            let mut f1 = [[F::default(); 4]; 2];
            let mut p2 = [[F::default(); 2]; 5];
            let mut f2 = [[F::default(); 2]; 4];
            for i in 0..4 {
                let (t0, t1) = (conj_tag[8 * j + 2 * i], conj_tag[8 * j + 2 * i + 1]);
                let (v0, v1) = (conj[8 * j + 2 * i], conj[8 * j + 2 * i + 1]);
                p1[0][i] = t0.mul(&t1, cl);
                p1[1][i] = t0.mul(&v1, cl) + v0.mul(&t1, cl);
                p1[2][i] = v0.mul(&v1, cl);
                f1[0][i] = c(2 * i).mul(&t1, cl) + c(2 * i + 1).mul(&t0, cl);
                f1[1][i] = c(2 * i).mul(&v1, cl) + c(2 * i + 1).mul(&v0, cl);
            }
            for i in 0..2 {
                for m in 0..3 {
                    for n in 0..3 {
                        p2[m + n][i] += p1[m][2 * i].mul(&p1[n][2 * i + 1], cl);
                    }
                }
                for m in 0..2 {
                    for n in 0..3 {
                        f2[m + n][i] += f1[m][2 * i].mul(&p1[n][2 * i + 1], cl);
                    }
                }
                for m in 0..2 {
                    for n in 0..3 {
                        f2[m + n][i] += f1[m][2 * i + 1].mul(&p1[n][2 * i], cl);
                    }
                }
            }
            for m in 0..8 {
                state_deg7[m * nb + j] = F::default();
            }
            for m in 0..4 {
                for n in 0..5 {
                    state_deg7[(n + m) * nb + j] += f2[m][0].mul(&p2[n][1], cl);
                }
            }
            for m in 0..4 {
                for n in 0..5 {
                    state_deg7[(n + m) * nb + j] += f2[m][1].mul(&p2[n][0], cl);
                }
            }
            state_deg7[7 * nb + j] += c(8);
            p1.zeroize();
            f1.zeroize();
            p2.zeroize();
            f2.zeroize();
        }
    }

    /// `b_deg[m * nb + j]`: the degree-`m` coefficients of the product of the
    /// conjugates `x², …, x^128` of the inverse-affine image of each byte
    /// (the multiplicative inverse side of the S-box constraint).
    fn inverse_sbox_eval(&mut self, b_deg: &mut [F], s_dd: &[u8], s_dd_tag: &[F]) {
        let cl = self.cl;
        let nb = self.sh.nst_bytes();
        let nbits = self.sh.nst_bits();
        let mut s = Bytes::new(nb);
        let mut s_tag = Buf::<F>::new(nbits);
        for i in 0..nb {
            s[i] = inverse_affine_byte(s_dd[i]);
            inverse_affine_tags(
                &mut s_tag[8 * i..8 * i + 8],
                &s_dd_tag[8 * i..8 * i + 8],
                None,
            );
        }
        let mut conj = Buf::<F>::new(nbits);
        let mut conj_tag = Buf::<F>::new(nbits);
        conjugates_bytes(&mut conj, &s, nb, cl);
        conjugates_tags(&mut conj_tag, &s_tag, nb, cl);
        for j in 0..nb {
            let mut b = [F::default(); 8];
            b[0] = conj_tag[8 * j + 1];
            b[1] = conj[8 * j + 1];
            for i in 2..8 {
                let t = conj_tag[8 * j + i];
                let v = conj[8 * j + i];
                let mut tmp_tag = [F::default(); 8];
                let mut tmp_v = [F::default(); 8];
                for m in 0..i {
                    tmp_tag[m] = b[m].mul(&t, cl);
                    tmp_v[m + 1] = b[m].mul(&v, cl);
                }
                for m in 0..8 {
                    b[m] = tmp_tag[m] + tmp_v[m];
                }
            }
            for m in 0..8 {
                b_deg[m * nb + j] = b[m];
            }
            b.zeroize();
        }
    }

    /// The encryption constraints of one block.
    #[allow(clippy::too_many_arguments)]
    fn enc_constraints(
        &mut self,
        input: &[u8],
        in_tag: &[F],
        out: &[u8],
        out_tag: &[F],
        w: &[u8],
        w_tag: &[F],
        k: &[u8],
        k_tag: &[F],
    ) {
        let cl = self.cl;
        let sh = self.sh;
        let nb = sh.nst_bytes();
        let nbits = sh.nst_bits();
        let mut state = Bytes::new(nb);
        let mut state_tag = Buf::<F>::new(nbits);
        for i in 0..nb {
            state[i] = input[i] ^ k[i];
        }
        for i in 0..nbits {
            state_tag[i] = in_tag[i] + k_tag[i];
        }
        let mut s_tilde = Bytes::new(nb);
        let mut s_tilde_tag = Buf::<F>::new(nbits);
        let mut s_dd = Bytes::new(nb);
        let mut s_dd_tag = Buf::<F>::new(nbits);
        let mut s = Bytes::new(nb);
        let mut s_tag = Buf::<F>::new(nbits);
        let mut b_deg = Buf::<F>::new(8 * nb);
        let mut deg7 = Buf::<F>::new(8 * nb);
        let mut deg7_tmp = Buf::<F>::new(8 * nb);
        let mut k_deg = Buf::<F>::new(2 * nb);
        let half = sh.r / 2;
        for r in 0..half {
            self.sbox_eval(&mut deg7, &state, &state_tag);
            // ShiftRows then MixColumns, coefficient-wise.
            for m in 0..8 {
                for rr in 0..4 {
                    for c in 0..sh.nst {
                        deg7_tmp[m * nb + 4 * c + rr] = deg7[m * nb + shift_src(sh.nst, c, rr)];
                    }
                }
            }
            for m in 0..8 {
                for c in 0..sh.nst {
                    let base = m * nb + 4 * c;
                    let mut col = [F::default(); 4];
                    mix_column(&mut col, &deg7_tmp[base..base + 4], cl);
                    deg7[base..base + 4].copy_from_slice(&col);
                }
            }
            // Round key 2r + 1 as bytes: degree 1 (value) and 0 (tag).
            let rk = &k[(2 * r + 1) * nb..];
            let rk_tag = &k_tag[(2 * r + 1) * nbits..];
            for i in 0..nb {
                k_deg[nb + i] = F::byte_combine_bits(rk[i]);
                k_deg[i] = F::byte_combine(&rk_tag[8 * i..8 * i + 8], cl);
            }
            deg7_tmp[..6 * nb].copy_from_slice(&deg7[..6 * nb]);
            for i in 0..nb {
                deg7_tmp[7 * nb + i] = deg7[7 * nb + i] + k_deg[nb + i];
                deg7_tmp[6 * nb + i] = deg7[6 * nb + i] + k_deg[i];
            }
            if r == half - 1 {
                let kr = &k[sh.r * nb..];
                let kr_tag = &k_tag[sh.r * nbits..];
                for i in 0..nb {
                    s_tilde[i] = out[i] ^ kr[i];
                }
                for i in 0..nbits {
                    s_tilde_tag[i] = out_tag[i] + kr_tag[i];
                }
            } else {
                s_tilde.copy_from_slice(&w[nbits * r / 8..nbits * r / 8 + nb]);
                s_tilde_tag.copy_from_slice(&w_tag[nbits * r..nbits * (r + 1)]);
            }
            for rr in 0..4 {
                for c in 0..sh.nst {
                    let i = inv_shift_src(sh.nst, c, rr);
                    s_dd[4 * c + rr] = s_tilde[i];
                    s_dd_tag[8 * (4 * c + rr)..8 * (4 * c + rr) + 8]
                        .copy_from_slice(&s_tilde_tag[8 * i..8 * i + 8]);
                }
            }
            self.inverse_sbox_eval(&mut b_deg, &s_dd, &s_dd_tag);
            for j in 0..nb {
                let mut tmp = [F::default(); 8];
                for m in 0..8 {
                    tmp[m] = b_deg[m * nb + j] + deg7_tmp[m * nb + j];
                }
                self.hasher.update(&tmp, cl);
                tmp.zeroize();
            }
            if r != half - 1 {
                // Bitwise MixColumns of s̃, then AddRoundKey 2r + 2.
                for c in 0..sh.nst {
                    let a = &s_tilde[4 * c..4 * c + 4];
                    let a_tag = &s_tilde_tag[32 * c..32 * c + 32];
                    let mut b = [0u8; 4];
                    let mut b_tag = [F::default(); 32];
                    for rr in 0..4 {
                        let hi = (a[rr] >> 7).wrapping_neg();
                        b[rr] = (a[rr] << 1) ^ (hi & 0x1b);
                        xtime_tags(&mut b_tag[8 * rr..8 * rr + 8], &a_tag[8 * rr..8 * rr + 8]);
                    }
                    let col_sum = a[0] ^ a[1] ^ a[2] ^ a[3];
                    for rr in 0..4 {
                        s[4 * c + rr] = a[rr] ^ col_sum ^ b[rr] ^ b[(rr + 1) % 4];
                    }
                    bitwise_mix_column_tags(&mut s_tag[32 * c..32 * c + 32], a_tag, &b_tag);
                    b.zeroize();
                    b_tag.zeroize();
                }
                let kk = &k[(2 * r + 2) * nb..];
                let kk_tag = &k_tag[(2 * r + 2) * nbits..];
                for i in 0..nb {
                    state[i] = s[i] ^ kk[i];
                }
                for i in 0..nbits {
                    state_tag[i] = s_tag[i] + kk_tag[i];
                }
            }
        }
    }

    /// The key-schedule constraints (FAEST only); returns the expanded key
    /// bits and tags.
    fn expkey_constraints(&mut self, p: &Params, w: &[u8], w_tag: &[F]) -> (Bytes, Buf<F>) {
        let cl = self.cl;
        let sh = self.sh;
        let ske = p.ske;
        let words = 4 * (sh.r + 1);
        let mut k = Bytes::new(4 * words);
        let mut k_tag = Buf::<F>::new(32 * words);
        // Forward: the round-key words, either fresh witness words (after
        // an S-box) or XORs of earlier ones.
        let lb = sh.lambda / 8;
        k[..lb].copy_from_slice(&w[..lb]);
        k_tag[..sh.lambda].copy_from_slice(&w_tag[..sh.lambda]);
        let mut i_wd = sh.lambda;
        for j in sh.nk..words {
            if j % sh.nk == 0 || (sh.nk > 6 && j % sh.nk == 4) {
                k[4 * j..4 * j + 4].copy_from_slice(&w[i_wd / 8..i_wd / 8 + 4]);
                k_tag[32 * j..32 * j + 32].copy_from_slice(&w_tag[i_wd..i_wd + 32]);
                i_wd += 32;
            } else {
                for t in 0..4 {
                    k[4 * j + t] = k[4 * (j - sh.nk) + t] ^ k[4 * (j - 1) + t];
                }
                for t in 0..32 {
                    k_tag[32 * j + t] = k_tag[32 * (j - sh.nk) + t] + k_tag[32 * (j - 1) + t];
                }
            }
        }
        // Backward: the S-box outputs fed into the schedule, through the
        // inverse affine map.
        let x = &w[lb..];
        let x_tag = &w_tag[sh.lambda..];
        let mut w_flat = Bytes::new(ske);
        let mut w_flat_tag = Buf::<F>::new(8 * ske);
        let mut iwd = 0;
        for j in 0..ske {
            let kb = (iwd + (j % 4) * 8) / 8;
            let mut x_tilde = x[j] ^ k[kb];
            let mut x_tilde_tag = [F::default(); 8];
            for b in 0..8 {
                x_tilde_tag[b] = x_tag[8 * j + b] + k_tag[iwd + (j % 4) * 8 + b];
            }
            if j % sh.rcon_every() == 0 {
                x_tilde ^= RCON[j / sh.rcon_every()];
            }
            w_flat[j] = inverse_affine_byte(x_tilde);
            inverse_affine_tags(&mut w_flat_tag[8 * j..8 * j + 8], &x_tilde_tag, None);
            if j % 4 == 3 {
                iwd += sh.iwd_inc();
            }
            x_tilde.zeroize();
            x_tilde_tag.zeroize();
        }
        // The S-box constraints of the schedule, degree 2 each.
        let mut iwd = 32 * (sh.nk - 1);
        for j in (0..ske).step_by(4) {
            for r in 0..4 {
                let r_prime = if sh.lambda == 256 && j % 8 != 0 {
                    r
                } else {
                    (r + 1) % 4
                };
                let kidx = iwd + 8 * r_prime;
                let widx = 8 * j + 8 * r;
                let k_hat = F::byte_combine_bits(k[kidx / 8]);
                let k_hat_sq = k_hat.square(cl);
                let w_hat = F::byte_combine_bits(w_flat[widx / 8]);
                let w_hat_sq = w_hat.square(cl);
                let k_hat_tag = F::byte_combine(&k_tag[kidx..kidx + 8], cl);
                let k_hat_tag_sq = F::byte_combine_sq(&k_tag[kidx..kidx + 8], cl);
                let w_hat_tag = F::byte_combine(&w_flat_tag[widx..widx + 8], cl);
                let w_hat_tag_sq = F::byte_combine_sq(&w_flat_tag[widx..widx + 8], cl);

                let v1 = k_hat_sq.mul(&w_hat_tag, cl) + k_hat_tag + k_hat_tag_sq.mul(&w_hat, cl);
                let v0 = k_hat_tag_sq.mul(&w_hat_tag, cl);
                self.hasher.raise_and_update(&v0, &v1, cl);
                let v1 = k_hat.mul(&w_hat_tag_sq, cl) + w_hat_tag + k_hat_tag.mul(&w_hat_sq, cl);
                let v0 = k_hat_tag.mul(&w_hat_tag_sq, cl);
                self.hasher.raise_and_update(&v0, &v1, cl);
            }
            iwd += sh.iwd_inc();
        }
        (k, k_tag)
    }
}

/// The FAEST prover's ZK part (spec "FAEST.Prove"): writes `ã₀` and
/// `ã₁..ã₆`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prove<F: Field>(
    p: &Params,
    a0: &mut [u8],
    a1toi: &mut [u8],
    w: &[u8],
    v_rows: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall2: &[u8],
    cl: Clmul,
) {
    let lb = F::BYTES;
    let ell = p.ell;
    let sh = Shape::of(p);
    let mut w_tag = Buf::<F>::new(ell);
    for i in 0..ell {
        w_tag[i] = F::load(&v_rows[i * lb..]);
    }
    let mut hasher = ZkHash7::<F>::new(chall2);
    // Every witness bit is a bit: w(1 − w) = 0.
    for i in 0..ell {
        let d0 = w_tag[i].square(cl);
        let bit = get_bit(w, i);
        let d1 = w_tag[i].mul_bit(1 ^ bit) + w_tag[i].mul_bit(bit);
        hasher.raise_and_update(&d0, &d1, cl);
    }

    {
        let mut pv = Prover {
            sh,
            cl,
            hasher: &mut hasher,
        };
        // The two low key bits are not both set (keeps the OWF injective
        // enough for the security proof): w₀·w₁ = 0.
        let v1 = w_tag[0].mul_bit(get_bit(w, 1)) + w_tag[1].mul_bit(get_bit(w, 0));
        let v0 = w_tag[0].mul(&w_tag[1], cl);
        pv.hasher.raise_and_update(&v0, &v1, cl);

        let bs = 32 * sh.nst;
        let bsb = bs / 8;
        let beta = p.beta();
        let mut input = Bytes::new(bsb);
        let mut in_tag = Buf::<F>::new(bs);
        let mut out = Bytes::new(beta * bsb);
        let mut out_tag = Buf::<F>::new(beta * bs);
        let (rk, rk_tag) = if p.em {
            let nk = sh.nk;
            let keys = expand_key(owf_in, nk, nk, sh.r);
            let mut rk = Bytes::new((sh.r + 1) * bsb);
            rk.copy_from_slice(&keys.bytes[..(sh.r + 1) * bsb]);
            input.copy_from_slice(&w[..bsb]);
            in_tag.copy_from_slice(&w_tag[..bs]);
            for i in 0..bsb {
                out[i] = w[i] ^ owf_out[i];
            }
            out_tag.copy_from_slice(&w_tag[..bs]);
            (rk, Buf::<F>::new((sh.r + 1) * bs))
        } else {
            input.copy_from_slice(&owf_in[..bsb]);
            out.copy_from_slice(&owf_out[..beta * bsb]);
            pv.expkey_constraints(p, w, &w_tag)
        };
        for b in 0..beta {
            if b == 1 {
                input[0] ^= 1;
            }
            let wo = p.lke + b * p.lenc;
            pv.enc_constraints(
                &input,
                &in_tag,
                &out[b * bsb..],
                &out_tag[b * bs..],
                &w[wo / 8..],
                &w_tag[wo..],
                &rk,
                &rk_tag,
            );
        }
    }

    // The masks: x1[0] = v̄₀, x1[j] = ū_{j−1} + v̄_j, x1[6] = ū₅.
    let vbar = &v_rows[ell * lb..];
    let ubar = &v_rows[(ell + super::params::N_MASK) * lb..];
    let mut x1 = [F::default(); 7];
    x1[0] = F::load(vbar);
    for j in 1..D_ZK - 1 {
        x1[j] = F::load(&ubar[(j - 1) * lb..]) + F::load(&vbar[j * lb..]);
    }
    x1[D_ZK - 1] = F::load(&ubar[(D_ZK - 2) * lb..]);
    hasher.finalize(a0, a1toi, &x1, cl);
    x1.zeroize();
}

// ---------------------------------------------------------------------------
// Verifier
// ---------------------------------------------------------------------------

struct Verifier<'a, F: Field> {
    sh: Shape,
    cl: Clmul,
    hasher: &'a mut ZkHash<F>,
    /// Powers `Δ⁰ … Δ⁷`.
    delta: [F; D_ZK + 1],
}

impl<F: Field> Verifier<'_, F> {
    fn sbox_eval(&self, out: &mut [F], bits_key: &[F]) {
        let cl = self.cl;
        let nb = self.sh.nst_bytes();
        let mut conj = vec![F::default(); self.sh.nst_bits()];
        conjugates_tags(&mut conj, bits_key, nb, cl);
        let zeta = F::sbox_c(8).mul(&self.delta[7], cl);
        let c = |i: usize| F::sbox_c(i);
        for j in 0..nb {
            let mut p1 = [F::default(); 4];
            let mut f1 = [F::default(); 4];
            for i in 0..4 {
                let (a, b) = (conj[8 * j + 2 * i], conj[8 * j + 2 * i + 1]);
                p1[i] = a.mul(&b, cl);
                f1[i] = c(2 * i).mul(&b, cl) + c(2 * i + 1).mul(&a, cl);
            }
            let mut p2 = [F::default(); 2];
            let mut f2 = [F::default(); 2];
            for i in 0..2 {
                p2[i] = p1[2 * i].mul(&p1[2 * i + 1], cl);
                f2[i] = f1[2 * i].mul(&p1[2 * i + 1], cl) + f1[2 * i + 1].mul(&p1[2 * i], cl);
            }
            out[j] = f2[0].mul(&p2[1], cl) + f2[1].mul(&p2[0], cl) + zeta;
        }
    }

    fn inverse_sbox_eval(&self, out: &mut [F], s_dd: &[F]) {
        let cl = self.cl;
        let nb = self.sh.nst_bytes();
        let nbits = self.sh.nst_bits();
        let mut s = vec![F::default(); nbits];
        for i in 0..nb {
            inverse_affine_tags(
                &mut s[8 * i..8 * i + 8],
                &s_dd[8 * i..8 * i + 8],
                Some(&self.delta[1]),
            );
        }
        let mut conj = vec![F::default(); nbits];
        conjugates_tags(&mut conj, &s, nb, cl);
        for j in 0..nb {
            let mut b = conj[8 * j + 1];
            for i in 2..8 {
                b = b.mul(&conj[8 * j + i], cl);
            }
            out[j] = b;
        }
    }

    fn enc_constraints(&mut self, in_key: &[F], out_key: &[F], w_key: &[F], rk_key: &[F]) {
        let cl = self.cl;
        let sh = self.sh;
        let nb = sh.nst_bytes();
        let nbits = sh.nst_bits();
        let mut state = vec![F::default(); nbits];
        for i in 0..nbits {
            state[i] = in_key[i] + rk_key[i];
        }
        let mut s_tilde = vec![F::default(); nbits];
        let mut s_dd = vec![F::default(); nbits];
        let mut s_key = vec![F::default(); nbits];
        let mut st = vec![F::default(); nb];
        let mut st_tmp = vec![F::default(); nb];
        let mut b_key = vec![F::default(); nb];
        let half = sh.r / 2;
        for r in 0..half {
            self.sbox_eval(&mut st, &state);
            for rr in 0..4 {
                for c in 0..sh.nst {
                    st_tmp[4 * c + rr] = st[shift_src(sh.nst, c, rr)];
                }
            }
            for c in 0..sh.nst {
                let mut col = [F::default(); 4];
                mix_column(&mut col, &st_tmp[4 * c..4 * c + 4], cl);
                st[4 * c..4 * c + 4].copy_from_slice(&col);
            }
            let rk = &rk_key[(2 * r + 1) * nbits..];
            for i in 0..nb {
                let k = F::byte_combine(&rk[8 * i..8 * i + 8], cl);
                st_tmp[i] = st[i] + k.mul(&self.delta[6], cl);
            }
            if r == half - 1 {
                let kr = &rk_key[sh.r * nbits..];
                for i in 0..nbits {
                    s_tilde[i] = out_key[i] + kr[i];
                }
            } else {
                s_tilde.copy_from_slice(&w_key[nbits * r..nbits * (r + 1)]);
            }
            for rr in 0..4 {
                for c in 0..sh.nst {
                    let i = inv_shift_src(sh.nst, c, rr);
                    s_dd[8 * (4 * c + rr)..8 * (4 * c + rr) + 8]
                        .copy_from_slice(&s_tilde[8 * i..8 * i + 8]);
                }
            }
            self.inverse_sbox_eval(&mut b_key, &s_dd);
            for j in 0..nb {
                let v = b_key[j] + st_tmp[j];
                self.hasher.update(&v, cl);
            }
            if r != half - 1 {
                for c in 0..sh.nst {
                    let a = &s_tilde[32 * c..32 * c + 32];
                    let mut b = [F::default(); 32];
                    for rr in 0..4 {
                        xtime_tags(&mut b[8 * rr..8 * rr + 8], &a[8 * rr..8 * rr + 8]);
                    }
                    bitwise_mix_column_tags(&mut s_key[32 * c..32 * c + 32], a, &b);
                }
                let kk = &rk_key[(2 * r + 2) * nbits..];
                for i in 0..nbits {
                    state[i] = s_key[i] + kk[i];
                }
            }
        }
    }

    fn expkey_constraints(&mut self, p: &Params, w_key: &[F]) -> Vec<F> {
        let cl = self.cl;
        let sh = self.sh;
        let ske = p.ske;
        let words = 4 * (sh.r + 1);
        let d = self.delta[1];
        let mut k = vec![F::default(); 32 * words];
        k[..sh.lambda].copy_from_slice(&w_key[..sh.lambda]);
        let mut i_wd = sh.lambda;
        for j in sh.nk..words {
            if j % sh.nk == 0 || (sh.nk > 6 && j % sh.nk == 4) {
                k[32 * j..32 * j + 32].copy_from_slice(&w_key[i_wd..i_wd + 32]);
                i_wd += 32;
            } else {
                for t in 0..32 {
                    k[32 * j + t] = k[32 * (j - sh.nk) + t] + k[32 * (j - 1) + t];
                }
            }
        }
        let x_key = &w_key[sh.lambda..];
        let mut w_flat = vec![F::default(); 8 * ske];
        let mut iwd = 0;
        for j in 0..ske {
            let mut xt = [F::default(); 8];
            for b in 0..8 {
                xt[b] = x_key[8 * j + b] + k[iwd + (j % 4) * 8 + b];
                if j % sh.rcon_every() == 0 {
                    xt[b] += d.mul_bit(RCON[j / sh.rcon_every()] >> b);
                }
            }
            inverse_affine_tags(&mut w_flat[8 * j..8 * j + 8], &xt, Some(&d));
            if j % 4 == 3 {
                iwd += sh.iwd_inc();
            }
        }
        let mut iwd = 32 * (sh.nk - 1);
        for j in (0..ske).step_by(4) {
            for r in 0..4 {
                let r_prime = if sh.lambda == 256 && j % 8 != 0 {
                    r
                } else {
                    (r + 1) % 4
                };
                let kidx = iwd + 8 * r_prime;
                let widx = 8 * j + 8 * r;
                let k_hat = F::byte_combine(&k[kidx..kidx + 8], cl);
                let k_hat_sq = F::byte_combine_sq(&k[kidx..kidx + 8], cl);
                let w_hat = F::byte_combine(&w_flat[widx..widx + 8], cl);
                let w_hat_sq = F::byte_combine_sq(&w_flat[widx..widx + 8], cl);
                let v = (k_hat_sq.mul(&w_hat, cl) + d.mul(&k_hat, cl)).mul(&self.delta[5], cl);
                self.hasher.update(&v, cl);
                let v = (k_hat.mul(&w_hat_sq, cl) + d.mul(&w_hat, cl)).mul(&self.delta[5], cl);
                self.hasher.update(&v, cl);
            }
            iwd += sh.iwd_inc();
        }
        k
    }
}

/// The FAEST verifier's ZK part: returns `ã₀` recomputed from the keys.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify<F: Field>(
    p: &Params,
    a0: &mut [u8],
    d: &[u8],
    q_rows: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall2: &[u8],
    delta_bytes: &[u8],
    a1toi: &[u8],
    cl: Clmul,
) {
    let lb = F::BYTES;
    let ell = p.ell;
    let sh = Shape::of(p);
    let mut delta = [F::default(); D_ZK + 1];
    delta[0] = F::one();
    delta[1] = F::load(delta_bytes);
    for j in 2..=D_ZK {
        delta[j] = if j % 2 == 0 {
            delta[j / 2].square(cl)
        } else {
            delta[j - 1].mul(&delta[1], cl)
        };
    }
    let mut q_key = vec![F::default(); ell];
    for i in 0..ell {
        q_key[i] = F::load(&q_rows[i * lb..]) + delta[1].mul_bit(get_bit(d, i));
    }
    let q_bar = &q_rows[ell * lb..];
    let mut q_star = F::load(q_bar);
    for j in 1..D_ZK - 1 {
        q_star += F::load(&q_bar[j * lb..]).mul(&delta[j], cl);
    }
    let mut hasher = ZkHash::<F>::new(chall2);
    for i in 0..ell {
        let t = q_key[i].mul(&(q_key[i] + delta[1]), cl).mul(&delta[5], cl);
        hasher.update(&t, cl);
    }
    {
        let mut vf = Verifier {
            sh,
            cl,
            hasher: &mut hasher,
            delta,
        };
        let v = q_key[0].mul(&q_key[1], cl).mul(&delta[5], cl);
        vf.hasher.update(&v, cl);

        let bs = 32 * sh.nst;
        let beta = p.beta();
        let mut in_key = vec![F::default(); bs];
        let mut out_key = vec![F::default(); beta * bs];
        let rk_key = if p.em {
            let keys = expand_key(owf_in, sh.nk, sh.nk, sh.r);
            let mut rk = vec![F::default(); (sh.r + 1) * bs];
            for (i, x) in rk.iter_mut().enumerate() {
                *x = delta[1].mul_bit(get_bit(&keys.bytes, i));
            }
            in_key.copy_from_slice(&q_key[..bs]);
            for i in 0..bs {
                out_key[i] = delta[1].mul_bit(get_bit(owf_out, i)) + q_key[i];
            }
            rk
        } else {
            for i in 0..bs {
                in_key[i] = delta[1].mul_bit(get_bit(owf_in, i));
            }
            for i in 0..beta * bs {
                out_key[i] = delta[1].mul_bit(get_bit(owf_out, i));
            }
            vf.expkey_constraints(p, &q_key)
        };
        for b in 0..beta {
            if b == 1 {
                in_key[0] += delta[1];
            }
            let wo = p.lke + b * p.lenc;
            vf.enc_constraints(&in_key, &out_key[b * bs..], &q_key[wo..], &rk_key);
        }
    }
    let q_tilde = hasher.finalize(&q_star, cl);
    let mut acc = F::load(a1toi).mul(&delta[1], cl) + q_tilde;
    for j in 2..D_ZK {
        acc += F::load(&a1toi[(j - 1) * lb..]).mul(&delta[j], cl);
    }
    acc.store(a0);
}
