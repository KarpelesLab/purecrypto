//! FAEST's symmetric primitives (spec §3.3): the SHAKE-based random oracles
//! `H0`–`H5`, the AES-CTR `PRG`, and the one-way functions (AES-128/192/256
//! and the Even–Mansour variants over AES-128 / Rijndael-192 / Rijndael-256).
//!
//! The PRG and the standard-AES OWFs run on the crate's AES, which is
//! constant time (hardware AES or the bitsliced software path). Rijndael with
//! 192/256-bit blocks — only used by FAEST-EM-192/256 and the witness
//! extension, both with a secret *state* — is implemented here with the
//! constant-time `x^254` S-box.

use super::field::sbox;
use super::params::{IV_SIZE, Params};
use crate::cipher::{Aes128, Aes192, Aes256, BlockCipher};
use crate::hash::{ExtendableOutput, Shake128, Shake256, XofReader};

// ---------------------------------------------------------------------------
// Random oracles
// ---------------------------------------------------------------------------

/// SHAKE128 (λ = 128) or SHAKE256 (λ ∈ {192, 256}).
#[derive(Clone)]
pub(crate) enum Xof {
    S128(Shake128),
    S256(Shake256),
}

/// The squeezing half of [`Xof`].
pub(crate) enum XofOut {
    S128(<Shake128 as ExtendableOutput>::Reader),
    S256(<Shake256 as ExtendableOutput>::Reader),
}

impl Xof {
    pub(crate) fn new(lambda: usize) -> Self {
        if lambda == 128 {
            Xof::S128(Shake128::new())
        } else {
            Xof::S256(Shake256::new())
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Xof::S128(x) => x.update(data),
            Xof::S256(x) => x.update(data),
        }
    }

    /// Appends the domain-separation byte and finalizes.
    pub(crate) fn finish(mut self, domain: u8) -> XofOut {
        self.update(&[domain]);
        match self {
            Xof::S128(x) => XofOut::S128(x.finalize_xof()),
            Xof::S256(x) => XofOut::S256(x.finalize_xof()),
        }
    }

    /// `finish` then squeeze `out.len()` bytes.
    pub(crate) fn finish_into(self, domain: u8, out: &mut [u8]) {
        self.finish(domain).read(out);
    }
}

impl XofOut {
    pub(crate) fn read(&mut self, out: &mut [u8]) {
        match self {
            XofOut::S128(r) => r.read(out),
            XofOut::S256(r) => r.read(out),
        }
    }
}

/// Domain separators of `H0`, `H1`, `H3`, `H4`, `H5` and the four `H2_i`.
pub(crate) const DS_H0: u8 = 0;
pub(crate) const DS_H1: u8 = 1;
pub(crate) const DS_H3: u8 = 3;
pub(crate) const DS_H4: u8 = 4;
pub(crate) const DS_H5: u8 = 5;
pub(crate) const DS_H2_0: u8 = 8;
pub(crate) const DS_H2_1: u8 = 9;
pub(crate) const DS_H2_2: u8 = 10;
pub(crate) const DS_H2_3: u8 = 11;

/// `H4(iv_pre ‖ μ)`: the IV derived from the pre-IV and the message digest.
pub(crate) fn h4(lambda: usize, iv_pre: &[u8], mu: &[u8]) -> [u8; IV_SIZE] {
    let mut x = Xof::new(lambda);
    x.update(&iv_pre[..IV_SIZE]);
    x.update(&mu[..lambda / 4]);
    let mut iv = [0u8; IV_SIZE];
    x.finish_into(DS_H4, &mut iv);
    iv
}

/// `H5(iv ‖ e ‖ L_e)`, truncated to `N_mask = 10` bits (two bytes).
pub(crate) fn h5(lambda: usize, iv: &[u8; IV_SIZE], e: u32, l_e: &[u8]) -> [u8; 2] {
    let mut x = Xof::new(lambda);
    x.update(iv);
    x.update(&e.to_le_bytes());
    x.update(&l_e[..lambda / 8]);
    let mut d = [0u8; 2];
    x.finish_into(DS_H5, &mut d);
    d[1] &= 0x03;
    d
}

// ---------------------------------------------------------------------------
// AES-CTR PRG
// ---------------------------------------------------------------------------

/// AES with a λ-bit key.
pub(crate) enum Aes {
    A128(Aes128),
    A192(Aes192),
    A256(Aes256),
}

impl Aes {
    /// Keys AES-λ with the first λ/8 bytes of `key`.
    #[inline]
    pub(crate) fn new(lambda: usize, key: &[u8]) -> Self {
        match lambda {
            128 => Aes::A128(Aes128::new(key[..16].try_into().expect("16 bytes"))),
            192 => Aes::A192(Aes192::new(key[..24].try_into().expect("24 bytes"))),
            _ => Aes::A256(Aes256::new(key[..32].try_into().expect("32 bytes"))),
        }
    }

    #[inline]
    pub(crate) fn encrypt_blocks(&self, blocks: &mut [u8]) {
        match self {
            Aes::A128(a) => a.encrypt_blocks(blocks),
            Aes::A192(a) => a.encrypt_blocks(blocks),
            Aes::A256(a) => a.encrypt_blocks(blocks),
        }
    }
}

/// `PRG(key, iv, tweak)`: AES-λ in counter mode over `iv` with `tweak` added
/// to its top 32-bit (little-endian) word and the counter in its bottom
/// 32-bit (little-endian, wrapping) word. Fills `out`.
pub(crate) fn prg(lambda: usize, key: &[u8], iv: &[u8; IV_SIZE], tweak: u32, out: &mut [u8]) {
    let aes = Aes::new(lambda, key);
    let mut ctr = *iv;
    let top = u32::from_le_bytes(ctr[12..16].try_into().expect("4 bytes")).wrapping_add(tweak);
    ctr[12..16].copy_from_slice(&top.to_le_bytes());
    let mut c0 = u32::from_le_bytes(ctr[..4].try_into().expect("4 bytes"));
    // Up to 16 blocks per batch so the hardware backend can pipeline.
    let mut buf = [0u8; 16 * 16];
    for chunk in out.chunks_mut(buf.len()) {
        let nblocks = chunk.len().div_ceil(16);
        for b in buf[..16 * nblocks].chunks_exact_mut(16) {
            b.copy_from_slice(&ctr);
            b[..4].copy_from_slice(&c0.to_le_bytes());
            c0 = c0.wrapping_add(1);
        }
        aes.encrypt_blocks(&mut buf[..16 * nblocks]);
        chunk.copy_from_slice(&buf[..chunk.len()]);
    }
    crate::zeroize::Zeroize::zeroize(&mut buf);
}

// ---------------------------------------------------------------------------
// Rijndael (AES with Nb ∈ {4, 6, 8}), constant-time S-box
// ---------------------------------------------------------------------------

const RCON: [u8; 30] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f,
    0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91,
];

/// Expanded Rijndael round keys: `(nr + 1) · nb` words of 4 bytes, row-major
/// by round.
pub(crate) struct RoundKeys {
    pub(crate) bytes: [u8; 15 * 32],
    pub(crate) nb: usize,
    pub(crate) nr: usize,
}

impl Drop for RoundKeys {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

/// The Rijndael key schedule for an `nk`-word key, `nb`-word blocks and `nr`
/// rounds (the S-box is constant time; the key may be secret).
pub(crate) fn expand_key(key: &[u8], nk: usize, nb: usize, nr: usize) -> RoundKeys {
    let mut rk = RoundKeys {
        bytes: [0; 15 * 32],
        nb,
        nr,
    };
    let w = &mut rk.bytes;
    w[..4 * nk].copy_from_slice(&key[..4 * nk]);
    for k in nk..nb * (nr + 1) {
        let mut tmp = [0u8; 4];
        tmp.copy_from_slice(&w[4 * (k - 1)..4 * k]);
        if k % nk == 0 {
            tmp.rotate_left(1);
            for t in tmp.iter_mut() {
                *t = sbox(*t);
            }
            tmp[0] ^= RCON[k / nk - 1];
        }
        if nk > 6 && k % nk == 4 {
            for t in tmp.iter_mut() {
                *t = sbox(*t);
            }
        }
        for i in 0..4 {
            w[4 * k + i] = w[4 * (k - nk) + i] ^ tmp[i];
        }
    }
    rk
}

/// A Rijndael state of up to eight 4-byte columns.
pub(crate) type State = [[u8; 4]; 8];

pub(crate) fn load_state(src: &[u8], nb: usize) -> State {
    let mut s = [[0u8; 4]; 8];
    for i in 0..4 * nb {
        s[i / 4][i % 4] = src[i];
    }
    s
}

pub(crate) fn add_round_key(s: &mut State, rk: &RoundKeys, round: usize) {
    let nb = rk.nb;
    for c in 0..nb {
        for r in 0..4 {
            s[c][r] ^= rk.bytes[4 * (round * nb + c) + r];
        }
    }
}

pub(crate) fn sub_bytes(s: &mut State, nb: usize) {
    for col in s[..nb].iter_mut() {
        for b in col.iter_mut() {
            *b = sbox(*b);
        }
    }
}

pub(crate) fn shift_rows(s: &mut State, nb: usize) {
    let old = *s;
    // Row offsets: (0, 1, 2, 3) for Nb ∈ {4, 6}, (0, 1, 3, 4) for Nb = 8.
    let off: [usize; 4] = if nb == 8 { [0, 1, 3, 4] } else { [0, 1, 2, 3] };
    for c in 0..nb {
        for r in 0..4 {
            s[c][r] = old[(c + off[r]) % nb][r];
        }
    }
}

#[inline(always)]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ ((x >> 7).wrapping_neg() & 0x1b)
}

pub(crate) fn mix_columns(s: &mut State, nb: usize) {
    for col in s[..nb].iter_mut() {
        let [a0, a1, a2, a3] = *col;
        let t = a0 ^ a1 ^ a2 ^ a3;
        col[0] = a0 ^ t ^ xtime(a0 ^ a1);
        col[1] = a1 ^ t ^ xtime(a1 ^ a2);
        col[2] = a2 ^ t ^ xtime(a2 ^ a3);
        col[3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

/// Rijndael encryption of one `4·nb`-byte block.
fn rijndael_encrypt(rk: &RoundKeys, block: &mut [u8]) {
    let nb = rk.nb;
    let mut s = load_state(block, nb);
    add_round_key(&mut s, rk, 0);
    for round in 1..rk.nr {
        sub_bytes(&mut s, nb);
        shift_rows(&mut s, nb);
        mix_columns(&mut s, nb);
        add_round_key(&mut s, rk, round);
    }
    sub_bytes(&mut s, nb);
    shift_rows(&mut s, nb);
    add_round_key(&mut s, rk, rk.nr);
    for i in 0..4 * nb {
        block[i] = s[i / 4][i % 4];
    }
    crate::zeroize::Zeroize::zeroize(&mut s);
}

// ---------------------------------------------------------------------------
// One-way functions
// ---------------------------------------------------------------------------

/// `F(key, x)`: the FAEST one-way function. `out` receives
/// `p.owf_output_size` bytes.
///
/// * FAEST-λ: `AES-λ_key(x)`, and for λ > 128 also `AES-λ_key(x ⊕ 1)`.
/// * FAEST-EM-λ: `Rijndael_x(key) ⊕ key` with `λ`-bit blocks (Even–Mansour:
///   the public `x` is the cipher key, the secret `key` the plaintext).
pub(crate) fn owf(p: &Params, key: &[u8], input: &[u8], out: &mut [u8]) {
    let lb = p.lambda_bytes();
    if !p.em {
        let aes = Aes::new(p.lambda, key);
        let mut buf = [0u8; 32];
        buf[..16].copy_from_slice(&input[..16]);
        if p.lambda > 128 {
            buf[16..32].copy_from_slice(&input[..16]);
            buf[16] ^= 1;
        }
        let n = p.owf_output_size;
        aes.encrypt_blocks(&mut buf[..n]);
        out[..n].copy_from_slice(&buf[..n]);
    } else if p.lambda == 128 {
        let aes = Aes::new(128, input);
        let mut buf = [0u8; 16];
        buf.copy_from_slice(&key[..16]);
        aes.encrypt_blocks(&mut buf);
        for (o, (b, k)) in out[..16].iter_mut().zip(buf.iter().zip(key.iter())) {
            *o = b ^ k;
        }
        crate::zeroize::Zeroize::zeroize(&mut buf);
    } else {
        let nk = lb / 4;
        let rk = expand_key(input, nk, nk, p.r);
        let mut buf = [0u8; 32];
        buf[..lb].copy_from_slice(&key[..lb]);
        rijndael_encrypt(&rk, &mut buf[..lb]);
        for i in 0..lb {
            out[i] = buf[i] ^ key[i];
        }
        crate::zeroize::Zeroize::zeroize(&mut buf);
    }
}

/// The extended witness (spec "ExtendWitness"): for FAEST the key and the
/// key-schedule S-box inputs, for FAEST-EM the secret block; then, for every
/// encrypted block, the state after `SubBytes ∘ ShiftRows` of every even
/// round. Writes `p.ell / 8` bytes.
pub(crate) fn extend_witness(p: &Params, key: &[u8], input: &[u8], w: &mut [u8]) {
    let lambda = p.lambda;
    let lb = p.lambda_bytes();
    let nb = p.nst;
    let (key, input) = if p.em { (input, key) } else { (key, input) };
    let nk = lambda / 32;
    let rk = expand_key(key, nk, if p.em { nb } else { 4 }, p.r);
    let mut pos = 0;
    if !p.em {
        w[..4 * nk].copy_from_slice(&rk.bytes[..4 * nk]);
        pos = 4 * nk;
        let mut ik = nk;
        for _ in 0..p.ske / 4 {
            w[pos..pos + 4].copy_from_slice(&rk.bytes[4 * ik..4 * ik + 4]);
            pos += 4;
            ik += if lambda == 192 { 6 } else { 4 };
        }
    } else {
        w[..lb].copy_from_slice(&input[..lb]);
        pos += lb;
    }
    debug_assert_eq!(pos, p.lke / 8);
    for b in 0..p.beta() {
        let mut blk = [0u8; 32];
        blk[..4 * nb].copy_from_slice(&input[..4 * nb]);
        if b == 1 {
            blk[0] ^= 1;
        }
        let mut s = load_state(&blk, nb);
        add_round_key(&mut s, &rk, 0);
        for round in 1..p.r {
            sub_bytes(&mut s, nb);
            shift_rows(&mut s, nb);
            if round % 2 == 0 {
                for i in 0..4 * nb {
                    w[pos + i] = s[i / 4][i % 4];
                }
                pos += 4 * nb;
            }
            mix_columns(&mut s, nb);
            add_round_key(&mut s, &rk, round);
        }
        crate::zeroize::Zeroize::zeroize(&mut s);
        crate::zeroize::Zeroize::zeroize(&mut blk);
    }
    debug_assert_eq!(pos, p.ell / 8);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 197 Appendix C.1: the generic Rijndael with Nb = 4 is AES.
    #[test]
    fn rijndael_nb4_is_aes() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let mut block: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        let rk = expand_key(&key, 4, 4, 10);
        rijndael_encrypt(&rk, &mut block);
        assert_eq!(
            block,
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
    }
}
