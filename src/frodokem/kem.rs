//! FrodoKEM core: matrix generation, noise sampling, packing, and the
//! FO-transformed KeyGen / Encaps / Decaps shared by all twelve parameter sets.
//!
//! Every function is generic over the LWE dimension `N` (a const generic, so
//! all matrices are fixed-size stack arrays) and takes the remaining
//! parameters from a [`Params`] constant.
//!
//! The public matrix `A` (N × N, up to 3.4 MiB at N = 1344) is never stored:
//! it is regenerated one row at a time, exactly as the reference
//! implementation's AES/SHAKE generators define it, and folded into the
//! products immediately. Likewise `E` in key generation, `B` in encryption
//! and `B'` in decryption are streamed rather than materialised, so peak
//! stack use stays at two `N̄ × N` matrices plus a row of `A`
//! (≈ 48 KiB at N = 1344).

use crate::cipher::{Aes128, BlockCipher};
use crate::ct::{ConditionallySelectable, ConstantTimeEq};
use crate::hash::{ExtendableOutput, KeccakReader, Shake128, Shake256, XofReader};
use crate::zeroize::Zeroize;

/// `n̄`: the number of columns of `S`/`E` (and rows of `S'`/`E'`) — 8 in
/// every parameter set.
pub(crate) const NBAR: usize = 8;
/// `len_seedA` in bytes (16 for every set).
const LEN_SEED_A: usize = 16;
/// Largest `N` across the sets; sizes the byte buffer for one row of `A`.
const MAX_N: usize = 1344;
/// Largest `len_sec` (the FrodoKEM-1344 value).
const MAX_SEC: usize = 32;

/// One FrodoKEM parameter set (spec Table "Parameters"); everything but `N`,
/// which is a const generic on the core functions.
pub(crate) struct Params {
    /// LWE dimension `n`.
    pub(crate) n: usize,
    /// `D = log2 q` (15 or 16).
    pub(crate) logq: usize,
    /// `B`: bits encoded per matrix entry of `μ`.
    pub(crate) b: usize,
    /// `len_sec / 8` in bytes: the length of `s`, `pkh`, `μ`, `k` and `ss`.
    pub(crate) sec: usize,
    /// `len_seedSE` in bytes: `2·sec` for FrodoKEM, `sec` for eFrodoKEM.
    pub(crate) seed_se: usize,
    /// `len_salt` in bytes: `2·sec` for FrodoKEM, `0` for eFrodoKEM.
    pub(crate) salt: usize,
    /// The noise distribution's CDF table `T_χ`.
    pub(crate) cdf: &'static [u16],
    /// The hash/XOF is SHAKE256 (`true`, 976/1344) or SHAKE128 (`false`, 640).
    pub(crate) shake256: bool,
    /// `A` is generated with AES-128 (`true`) or SHAKE128 (`false`).
    pub(crate) aes: bool,
}

const CDF_640: [u16; 13] = [
    4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767,
];
const CDF_976: [u16; 11] = [
    5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767,
];
const CDF_1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

impl Params {
    /// The parameter set for dimension `n` (640, 976 or 1344), standard
    /// (salted) or ephemeral, with AES-128 or SHAKE128 generation of `A`.
    pub(crate) const fn new(n: usize, ephemeral: bool, aes: bool) -> Params {
        let (logq, b, sec, cdf, shake256): (usize, usize, usize, &'static [u16], bool) = match n {
            640 => (15, 2, 16, &CDF_640, false),
            976 => (16, 3, 24, &CDF_976, true),
            1344 => (16, 4, 32, &CDF_1344, true),
            _ => panic!("unsupported FrodoKEM dimension"),
        };
        Params {
            n,
            logq,
            b,
            sec,
            seed_se: if ephemeral { sec } else { 2 * sec },
            salt: if ephemeral { 0 } else { 2 * sec },
            cdf,
            shake256,
            aes,
        }
    }

    /// Public-key size: `seedA ‖ pack(B)`.
    pub(crate) const fn pk_bytes(&self) -> usize {
        LEN_SEED_A + self.logq * self.n * NBAR / 8
    }

    /// Secret-key size: `s ‖ pk ‖ Sᵀ ‖ pkh`.
    pub(crate) const fn sk_bytes(&self) -> usize {
        self.sec + self.pk_bytes() + 2 * self.n * NBAR + self.sec
    }

    /// Ciphertext size: `pack(B') ‖ pack(C) ‖ salt`.
    pub(crate) const fn ct_bytes(&self) -> usize {
        self.logq * self.n * NBAR / 8 + self.logq * NBAR * NBAR / 8 + self.salt
    }

    /// Bytes of randomness consumed by key generation: `s ‖ seedSE ‖ z`.
    pub(crate) const fn keygen_seed_bytes(&self) -> usize {
        self.sec + self.seed_se + LEN_SEED_A
    }

    /// Bytes of randomness consumed by encapsulation: `μ ‖ salt`.
    pub(crate) const fn encaps_seed_bytes(&self) -> usize {
        self.sec + self.salt
    }

    /// Byte offset of `Sᵀ` inside the secret key.
    const fn sk_s_offset(&self) -> usize {
        self.sec + self.pk_bytes()
    }

    /// Byte offset of `pkh` inside the secret key.
    pub(crate) const fn sk_pkh_offset(&self) -> usize {
        self.sk_s_offset() + 2 * self.n * NBAR
    }

    /// Largest magnitude the noise sampler can output.
    const fn max_sample(&self) -> u16 {
        (self.cdf.len() - 1) as u16
    }
}

/// The parameter set's XOF (SHAKE128 or SHAKE256) over the concatenation of
/// `parts`, ready to squeeze.
fn xof(p: &Params, parts: &[&[u8]]) -> KeccakReader {
    if p.shake256 {
        let mut h = Shake256::new();
        for part in parts {
            h.update(part);
        }
        h.finalize_xof()
    } else {
        let mut h = Shake128::new();
        for part in parts {
            h.update(part);
        }
        h.finalize_xof()
    }
}

/// `pkh = SHAKE(pk, len_sec)` — also used by the key types to cache it.
pub(crate) fn hash_pk(p: &Params, pk: &[u8], pkh: &mut [u8]) {
    debug_assert_eq!(pkh.len(), p.sec);
    xof(p, &[pk]).read(pkh);
}

/// Frodo.SampleMatrix over the next `out.len()` 16-bit little-endian words of
/// `r`: the CDF-inversion sampler of the reference `frodo_sample_n`, which
/// scans the whole table with branch-free comparisons (constant time).
fn sample_into(p: &Params, r: &mut KeccakReader, out: &mut [u16]) {
    let mut buf = [0u8; 128];
    for chunk in out.chunks_mut(64) {
        let bytes = &mut buf[..2 * chunk.len()];
        r.read(bytes);
        for (o, w) in chunk.iter_mut().zip(bytes.chunks_exact(2)) {
            *o = sample_word(p.cdf, u16::from_le_bytes([w[0], w[1]]));
        }
    }
    buf.zeroize();
}

/// One sample from 16 uniform bits: bit 0 is the sign, bits 1..16 are
/// compared against every table entry.
#[inline]
fn sample_word(cdf: &[u16], x: u16) -> u16 {
    let prnd = x >> 1;
    let sign = x & 1;
    let mut sample: u16 = 0;
    // The last table entry is 2^15 - 1, never below `prnd`.
    for &t in &cdf[..cdf.len() - 1] {
        // 1 iff t < prnd: both fit in 15 bits, so the borrow lands in bit 15.
        sample = sample.wrapping_add(t.wrapping_sub(prnd) >> 15);
    }
    // Negate iff sign = 1, without a branch.
    (sign.wrapping_neg() ^ sample).wrapping_add(sign)
}

/// Generator for the rows of the public matrix `A` from `seedA`.
struct MatrixA {
    aes: Option<Aes128>,
    seed: [u8; LEN_SEED_A],
}

impl MatrixA {
    fn new(p: &Params, seed: &[u8]) -> MatrixA {
        let mut s = [0u8; LEN_SEED_A];
        s.copy_from_slice(seed);
        MatrixA {
            aes: if p.aes { Some(Aes128::new(&s)) } else { None },
            seed: s,
        }
    }

    /// Writes row `i` of `A` into `out` (`buf` is scratch of at least
    /// `2·N` bytes).
    ///
    /// AES variant: entry block `(i, j)` for `j = 0, 8, 16, …` is
    /// `AES128_seedA(i ‖ j ‖ 0⁹⁶)` with `i`, `j` as 16-bit little-endian,
    /// read as eight 16-bit little-endian entries. SHAKE variant: the row is
    /// `SHAKE128(i ‖ seedA, 2·N)` read as `N` little-endian entries.
    fn row(&self, i: usize, out: &mut [u16], buf: &mut [u8]) {
        let n = out.len();
        let bytes = &mut buf[..2 * n];
        let ib = (i as u16).to_le_bytes();
        match &self.aes {
            Some(aes) => {
                for (blk, chunk) in bytes.chunks_exact_mut(16).enumerate() {
                    let jb = ((blk * 8) as u16).to_le_bytes();
                    chunk.fill(0);
                    chunk[..2].copy_from_slice(&ib);
                    chunk[2..4].copy_from_slice(&jb);
                }
                aes.encrypt_blocks(bytes);
            }
            None => {
                let mut h = Shake128::new();
                h.update(&ib);
                h.update(&self.seed);
                h.finalize_xof().read(bytes);
            }
        }
        for (o, w) in out.iter_mut().zip(bytes.chunks_exact(2)) {
            *o = u16::from_le_bytes([w[0], w[1]]);
        }
    }
}

/// Inner product mod 2¹⁶ (16 independent lanes so it vectorises).
#[inline]
fn dot(a: &[u16], b: &[u16]) -> u16 {
    debug_assert_eq!(a.len(), b.len());
    let mut lanes = [0u16; 16];
    let mut ca = a.chunks_exact(16);
    let mut cb = b.chunks_exact(16);
    for (x, y) in (&mut ca).zip(&mut cb) {
        // Fixed-size views so the lane loop has no bounds checks.
        let (x, y): (&[u16; 16], &[u16; 16]) = (x.try_into().unwrap(), y.try_into().unwrap());
        for l in 0..16 {
            lanes[l] = lanes[l].wrapping_add(x[l].wrapping_mul(y[l]));
        }
    }
    let mut sum = ca
        .remainder()
        .iter()
        .zip(cb.remainder())
        .fold(0u16, |s, (x, y)| s.wrapping_add(x.wrapping_mul(*y)));
    for l in lanes {
        sum = sum.wrapping_add(l);
    }
    sum
}

/// `out += a · S` for one row `a` of `A` and `S` stored as `N` rows of n̄.
/// Four independent accumulators break the add-dependency chain.
#[inline]
fn row_times_s(a: &[u16], sm: &[[u16; NBAR]], out: &mut [u16; NBAR]) {
    let mut acc = [[0u16; NBAR]; 4];
    let mut ca = a.chunks_exact(4);
    let mut cs = sm.chunks_exact(4);
    for (x, s4) in (&mut ca).zip(&mut cs) {
        for u in 0..4 {
            for k in 0..NBAR {
                acc[u][k] = acc[u][k].wrapping_add(x[u].wrapping_mul(s4[u][k]));
            }
        }
    }
    for (&x, s_row) in ca.remainder().iter().zip(cs.remainder()) {
        for k in 0..NBAR {
            acc[0][k] = acc[0][k].wrapping_add(x.wrapping_mul(s_row[k]));
        }
    }
    for k in 0..NBAR {
        out[k] = out[k]
            .wrapping_add(acc[0][k])
            .wrapping_add(acc[1][k])
            .wrapping_add(acc[2][k])
            .wrapping_add(acc[3][k]);
    }
    acc.zeroize();
}

/// Frodo.Pack of eight entries: their low `logq` bits, most significant bit
/// first, into exactly `logq` bytes.
#[inline]
fn pack8(v: &[u16], logq: usize, out: &mut [u8]) {
    debug_assert_eq!(v.len(), 8);
    debug_assert_eq!(out.len(), logq);
    let mask = (1u128 << logq) - 1;
    let mut acc: u128 = 0;
    for &x in v {
        acc = (acc << logq) | (x as u128 & mask);
    }
    for (b, o) in out.iter_mut().enumerate() {
        *o = (acc >> (8 * (logq - 1 - b))) as u8;
    }
}

/// Frodo.Unpack of eight entries from `logq` bytes.
#[inline]
fn unpack8(bytes: &[u8], logq: usize, out: &mut [u16]) {
    debug_assert_eq!(bytes.len(), logq);
    debug_assert_eq!(out.len(), 8);
    let mut acc: u128 = 0;
    for &b in bytes {
        acc = (acc << 8) | b as u128;
    }
    let mask = (1u128 << logq) - 1;
    for (k, o) in out.iter_mut().enumerate() {
        *o = ((acc >> (logq * (7 - k))) & mask) as u16;
    }
}

/// Frodo.Unpack of `out.len()` (a multiple of 8) entries.
fn unpack(bytes: &[u8], logq: usize, out: &mut [u16]) {
    for (o, b) in out.chunks_exact_mut(8).zip(bytes.chunks_exact(logq)) {
        unpack8(b, logq, o);
    }
}

/// Frodo.Encode: `μ` (`B·n̄²` bits) to the `n̄ × n̄` matrix of multiples of
/// `q / 2^B`, `B` bits per entry, least significant first within each
/// `B`-byte group.
fn encode(p: &Params, mu: &[u8], out: &mut [u16; NBAR * NBAR]) {
    let mask = (1u64 << p.b) - 1;
    for (word, chunk) in mu.chunks_exact(p.b).enumerate() {
        let mut t: u64 = 0;
        for (j, &byte) in chunk.iter().enumerate() {
            t |= (byte as u64) << (8 * j);
        }
        for k in 0..8 {
            out[word * 8 + k] = ((t & mask) << (p.logq - p.b)) as u16;
            t >>= p.b;
        }
        t.zeroize();
    }
}

/// Frodo.Decode: rounds each entry to its nearest multiple of `q / 2^B`.
fn decode(p: &Params, w: &[u16; NBAR * NBAR], mu: &mut [u8]) {
    let maskq = ((1u32 << p.logq) - 1) as u16;
    let maskb = (1u64 << p.b) - 1;
    for (word, chunk) in mu.chunks_exact_mut(p.b).enumerate() {
        let mut t: u64 = 0;
        for k in 0..8 {
            let x =
                ((w[word * 8 + k] & maskq) as u32 + (1u32 << (p.logq - p.b - 1))) >> (p.logq - p.b);
            t |= (x as u64 & maskb) << (p.b * k);
        }
        for (j, o) in chunk.iter_mut().enumerate() {
            *o = (t >> (8 * j)) as u8;
        }
        t.zeroize();
    }
}

/// FrodoKEM.KeyGen with explicit randomness `rnd = s ‖ seedSE ‖ z`.
pub(crate) fn keygen<const N: usize>(p: &Params, rnd: &[u8], pk: &mut [u8], sk: &mut [u8]) {
    debug_assert_eq!(N, p.n);
    debug_assert_eq!(rnd.len(), p.keygen_seed_bytes());
    debug_assert_eq!(pk.len(), p.pk_bytes());
    debug_assert_eq!(sk.len(), p.sk_bytes());
    let (s, rest) = rnd.split_at(p.sec);
    let (seed_se, z) = rest.split_at(p.seed_se);

    // seedA = SHAKE(z, len_seedA)
    xof(p, &[z]).read(&mut pk[..LEN_SEED_A]);

    // (Sᵀ, E) from SHAKE(0x5F ‖ seedSE); the stream holds Sᵀ (n̄ × N) row
    // by row, then E (N × n̄).
    let mut r = xof(p, &[&[0x5F], seed_se]);
    // S is kept untransposed (N rows of n̄) so that each row of B = A·S + E
    // is a sum of n̄-wide vectors, one per entry of the row of A.
    let mut sm = [[0u16; NBAR]; N];
    let mut tmp = [0u16; 64];
    for k in 0..NBAR {
        for rows in sm.chunks_mut(64) {
            let len = rows.len();
            sample_into(p, &mut r, &mut tmp[..len]);
            for (row, &x) in rows.iter_mut().zip(tmp[..len].iter()) {
                row[k] = x;
            }
        }
    }
    tmp.zeroize();

    // B = A·S + E, one row of A (and of E, B) at a time.
    let a_gen = MatrixA::new(p, &pk[..LEN_SEED_A]);
    let mut a = [0u16; N];
    let mut buf = [0u8; 2 * MAX_N];
    let mut b = [0u16; NBAR];
    let row_bytes = p.logq; // 8 entries × logq bits
    // E is sampled eight rows at a time (64 entries).
    let mut e = [0u16; 8 * NBAR];
    for i in 0..N {
        if i % 8 == 0 {
            sample_into(p, &mut r, &mut e);
        }
        a_gen.row(i, &mut a, &mut buf);
        b.copy_from_slice(&e[(i % 8) * NBAR..(i % 8 + 1) * NBAR]);
        row_times_s(&a, &sm, &mut b);
        let off = LEN_SEED_A + i * row_bytes;
        pack8(&b, p.logq, &mut pk[off..off + row_bytes]);
    }
    drop(r);

    // sk = s ‖ pk ‖ Sᵀ ‖ pkh
    sk[..p.sec].copy_from_slice(s);
    sk[p.sec..p.sec + pk.len()].copy_from_slice(pk);
    let s_off = p.sk_s_offset();
    for (j, s_row) in sm.iter().enumerate() {
        for (k, &x) in s_row.iter().enumerate() {
            let o = s_off + 2 * (k * N + j);
            sk[o..o + 2].copy_from_slice(&x.to_le_bytes());
        }
    }
    let pkh_off = p.sk_pkh_offset();
    hash_pk(p, pk, &mut sk[pkh_off..pkh_off + p.sec]);

    sm.zeroize();
    e.zeroize();
    b.zeroize();
}

/// FrodoPKE.Enc of `μ` with coins from `seedSE`, emitting the packed
/// ciphertext `c1 ‖ c2` piecewise as `emit(offset, bytes)` so the same code
/// writes the ciphertext (encapsulation) or compares against it
/// (decapsulation's re-encryption).
fn pke_encrypt<const N: usize>(
    p: &Params,
    pk: &[u8],
    seed_se: &[u8],
    mu: &[u8],
    emit: &mut impl FnMut(usize, &[u8]),
) {
    let (seed_a, pk_b) = pk.split_at(LEN_SEED_A);

    // (S', E', E'') from SHAKE(0x96 ‖ seedSE). E' (n̄ × N) seeds the
    // accumulator for B' = S'·A + E'.
    let mut r = xof(p, &[&[0x96], seed_se]);
    let mut sp = [[0u16; N]; NBAR];
    for row in sp.iter_mut() {
        sample_into(p, &mut r, row);
    }
    let mut acc = [[0u16; N]; NBAR];
    for row in acc.iter_mut() {
        sample_into(p, &mut r, row);
    }
    let mut v = [0u16; NBAR * NBAR];
    sample_into(p, &mut r, &mut v);
    drop(r);

    // B' += S'·A, accumulating row j of A into every row of B'.
    let a_gen = MatrixA::new(p, seed_a);
    let mut a = [0u16; N];
    let mut buf = [0u8; 2 * MAX_N];
    for j in 0..N {
        a_gen.row(j, &mut a, &mut buf);
        for (acc_row, sp_row) in acc.iter_mut().zip(sp.iter()) {
            let s = sp_row[j];
            for (o, &x) in acc_row.iter_mut().zip(a.iter()) {
                *o = o.wrapping_add(s.wrapping_mul(x));
            }
        }
    }

    // c1 = Pack(B'), row-major n̄ × N.
    let mut packed = [0u8; 16];
    let row_bytes = p.logq;
    for (k, acc_row) in acc.iter().enumerate() {
        for (c, chunk) in acc_row.chunks_exact(8).enumerate() {
            pack8(chunk, p.logq, &mut packed[..row_bytes]);
            emit((k * N / 8 + c) * row_bytes, &packed[..row_bytes]);
        }
    }

    // V = S'·B + E'', streaming B (N × n̄) row by row from the public key.
    let mut brow = [0u16; NBAR];
    for j in 0..N {
        unpack8(&pk_b[j * row_bytes..(j + 1) * row_bytes], p.logq, &mut brow);
        for (k, sp_row) in sp.iter().enumerate() {
            let s = sp_row[j];
            for (o, &x) in v[k * NBAR..(k + 1) * NBAR].iter_mut().zip(brow.iter()) {
                *o = o.wrapping_add(s.wrapping_mul(x));
            }
        }
    }

    // c2 = Pack(V + Encode(μ)).
    let mut m = [0u16; NBAR * NBAR];
    encode(p, mu, &mut m);
    for (o, &x) in v.iter_mut().zip(m.iter()) {
        *o = o.wrapping_add(x);
    }
    let c2_off = N * row_bytes;
    for (c, chunk) in v.chunks_exact(8).enumerate() {
        pack8(chunk, p.logq, &mut packed[..row_bytes]);
        emit(c2_off + c * row_bytes, &packed[..row_bytes]);
    }

    sp.zeroize();
    acc.zeroize();
    v.zeroize();
    m.zeroize();
    packed.zeroize();
}

/// `seedSE ‖ k = SHAKE(pkh ‖ μ ‖ salt, len_seedSE + len_sec)`.
fn g2(p: &Params, pkh: &[u8], mu: &[u8], salt: &[u8], out: &mut [u8; 3 * MAX_SEC]) {
    xof(p, &[pkh, mu, salt]).read(&mut out[..p.seed_se + p.sec]);
}

/// FrodoKEM.Encaps with explicit randomness `rnd = μ ‖ salt`; writes the
/// ciphertext into `ct` and the shared secret into `ss`.
pub(crate) fn encaps<const N: usize>(
    p: &Params,
    pk: &[u8],
    pkh: &[u8],
    rnd: &[u8],
    ct: &mut [u8],
    ss: &mut [u8],
) {
    debug_assert_eq!(N, p.n);
    debug_assert_eq!(rnd.len(), p.encaps_seed_bytes());
    debug_assert_eq!(ct.len(), p.ct_bytes());
    let (mu, salt) = rnd.split_at(p.sec);

    let mut g = [0u8; 3 * MAX_SEC];
    g2(p, pkh, mu, salt, &mut g);
    let (seed_se, k) = (&g[..p.seed_se], &g[p.seed_se..p.seed_se + p.sec]);

    pke_encrypt::<N>(p, pk, seed_se, mu, &mut |off, bytes| {
        ct[off..off + bytes.len()].copy_from_slice(bytes)
    });
    let ct_len = ct.len();
    ct[ct_len - p.salt..].copy_from_slice(salt);

    // ss = SHAKE(c1 ‖ c2 ‖ salt ‖ k, len_sec)
    xof(p, &[ct, k]).read(ss);
    g.zeroize();
}

/// FrodoPKE.Dec: `μ' = Decode(C − B'·S)`, streaming `B'` from the
/// ciphertext and reading `Sᵀ` from the secret key.
fn pke_decrypt<const N: usize>(p: &Params, sk: &[u8], ct: &[u8], mu: &mut [u8]) {
    let s_off = p.sk_s_offset();
    let mut st = [[0u16; N]; NBAR];
    for (k, row) in st.iter_mut().enumerate() {
        for (j, x) in row.iter_mut().enumerate() {
            let o = s_off + 2 * (k * N + j);
            *x = u16::from_le_bytes([sk[o], sk[o + 1]]);
        }
    }

    let row_bytes = N * p.logq / 8;
    let mut bp = [0u16; N];
    let mut w = [0u16; NBAR * NBAR];
    for i in 0..NBAR {
        unpack(&ct[i * row_bytes..(i + 1) * row_bytes], p.logq, &mut bp);
        for (j, st_row) in st.iter().enumerate() {
            w[i * NBAR + j] = dot(&bp, st_row);
        }
    }
    let mut c = [0u16; NBAR * NBAR];
    let c2_off = NBAR * row_bytes;
    unpack(&ct[c2_off..c2_off + NBAR * p.logq], p.logq, &mut c);
    for (o, &x) in w.iter_mut().zip(c.iter()) {
        *o = x.wrapping_sub(*o);
    }
    decode(p, &w, mu);

    st.zeroize();
    w.zeroize();
}

/// FrodoKEM.Decaps. The re-encryption is compared to `ct` without branching
/// and the key fed to the final hash is selected in constant time between
/// `k'` (match) and the implicit-rejection secret `s` (mismatch).
pub(crate) fn decaps<const N: usize>(p: &Params, sk: &[u8], ct: &[u8], ss: &mut [u8]) {
    debug_assert_eq!(N, p.n);
    debug_assert_eq!(sk.len(), p.sk_bytes());
    debug_assert_eq!(ct.len(), p.ct_bytes());
    let s = &sk[..p.sec];
    let pk = &sk[p.sec..p.sec + p.pk_bytes()];
    let pkh_off = p.sk_pkh_offset();
    let pkh = &sk[pkh_off..pkh_off + p.sec];
    let salt = &ct[ct.len() - p.salt..];

    let mut mu = [0u8; MAX_SEC];
    pke_decrypt::<N>(p, sk, ct, &mut mu[..p.sec]);

    let mut g = [0u8; 3 * MAX_SEC];
    g2(p, pkh, &mu[..p.sec], salt, &mut g);

    // Re-encrypt μ' and OR together every byte difference against c1 ‖ c2
    // (the salt is shared verbatim, so it always matches).
    let mut diff = 0u8;
    pke_encrypt::<N>(p, pk, &g[..p.seed_se], &mu[..p.sec], &mut |off, bytes| {
        for (a, b) in bytes.iter().zip(&ct[off..off + bytes.len()]) {
            diff |= a ^ b;
        }
    });
    let matches = diff.ct_eq(&0u8);

    // k̄ = k' if the ciphertexts match, s otherwise.
    let mut kbar = [0u8; MAX_SEC];
    let mut kprime = [0u8; MAX_SEC];
    kbar[..p.sec].copy_from_slice(s);
    kprime[..p.sec].copy_from_slice(&g[p.seed_se..p.seed_se + p.sec]);
    kbar.conditional_assign(&kprime, matches);

    // ss = SHAKE(c1 ‖ c2 ‖ salt ‖ k̄, len_sec)
    xof(p, &[ct, &kbar[..p.sec]]).read(ss);

    mu.zeroize();
    g.zeroize();
    kbar.zeroize();
    kprime.zeroize();
}

/// Structural check of a secret key, as far as it is self-consistent:
/// `pkh = SHAKE(pk)` and every entry of `Sᵀ` lies in the sampler's range.
/// The range check runs over secret data without branching.
pub(crate) fn sk_is_consistent(p: &Params, sk: &[u8]) -> bool {
    let pk = &sk[p.sec..p.sec + p.pk_bytes()];
    let pkh_off = p.sk_pkh_offset();
    let mut pkh = [0u8; MAX_SEC];
    hash_pk(p, pk, &mut pkh[..p.sec]);
    let pkh_ok = pkh[..p.sec].ct_eq(&sk[pkh_off..pkh_off + p.sec]);

    // |x| ≤ max_sample  ⇔  (x + max) mod 2¹⁶ ≤ 2·max, branch-free.
    let max = p.max_sample();
    let mut bad: u16 = 0;
    for w in sk[p.sk_s_offset()..pkh_off].chunks_exact(2) {
        let x = u16::from_le_bytes([w[0], w[1]]).wrapping_add(max);
        // 2·max < 2^15, so the borrow of (2·max − x) sets bit 15 iff x > 2·max.
        bad |= (2 * max).wrapping_sub(x) >> 15;
        bad |= x >> 15;
    }
    (pkh_ok & bad.ct_eq(&0u16)).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_unpack_roundtrip() {
        for logq in [15usize, 16] {
            let v: [u16; 8] = [0x7fff, 0, 1, 0x1234, 0x4321, 0x7ffe, 0x5555, 0x2aaa];
            let mut bytes = [0u8; 16];
            pack8(&v, logq, &mut bytes[..logq]);
            let mut back = [0u16; 8];
            unpack8(&bytes[..logq], logq, &mut back);
            assert_eq!(back, v);
        }
        // logq = 15: the first entry's top bit lands in the first byte's MSB.
        let mut bytes = [0u8; 15];
        pack8(&[0x4000, 0, 0, 0, 0, 0, 0, 1], 15, &mut bytes);
        assert_eq!(bytes[0], 0x80);
        assert_eq!(bytes[14], 0x01);
    }

    #[test]
    fn encode_decode_roundtrip() {
        for n in [640, 976, 1344] {
            let p = Params::new(n, false, true);
            let mu: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
            let mut m = [0u16; 64];
            encode(&p, &mu[..p.sec], &mut m);
            // Perturb by less than q / 2^(B+1) in both directions.
            let err = (1u16 << (p.logq - p.b - 1)) - 1;
            for (i, x) in m.iter_mut().enumerate() {
                *x = if i % 2 == 0 {
                    x.wrapping_add(err)
                } else {
                    x.wrapping_sub(err)
                };
            }
            let mut back = [0u8; 32];
            decode(&p, &m, &mut back[..p.sec]);
            assert_eq!(back[..p.sec], mu[..p.sec]);
        }
    }

    #[test]
    fn sampler_matches_cdf_inversion() {
        // Compare the branch-free sampler against a direct table search over
        // every 16-bit input.
        for n in [640, 976, 1344] {
            let p = Params::new(n, false, true);
            for x in 0..=u16::MAX {
                let prnd = x >> 1;
                let mut mag = 0u16;
                while (mag as usize) < p.cdf.len() - 1 && p.cdf[mag as usize] < prnd {
                    mag += 1;
                }
                let want = if x & 1 == 1 { mag.wrapping_neg() } else { mag };
                assert_eq!(sample_word(p.cdf, x), want, "x = {x}");
            }
        }
    }
}
