//! ML-DSA — the Module-Lattice Digital Signature Algorithm (FIPS 204), the
//! standardized form of Dilithium.
//!
//! Three security levels are provided — ML-DSA-44, -65, and -87 — built on a
//! single const-generic core (`K`, `L`) plus a per-level `Params` bundle.
//! Keys and signatures use fixed-size arrays and need no allocator.
//! PKCS#8 and SPKI codecs require both `der` and `alloc`.
//!
//! Signing is hedged by default (32 bytes of fresh randomness) with a
//! deterministic variant available; both are validated against the FIPS 204
//! ACVP vectors.

#[cfg(feature = "mldsa-composite")]
pub mod composite;
mod encode;
mod field;
#[cfg(feature = "hazmat-mldsa")]
pub mod hazmat;
#[cfg(feature = "key")]
mod key_impl;
mod reduce;
#[cfg(feature = "x509")]
pub(crate) mod registry;
mod sample;

// `Vec` is only consumed by the DER encoders (and the ACVP test module, which
// imports it itself); gating on `alloc` alone leaves the import unused under
// `--features std,mldsa`.
#[cfg(all(feature = "alloc", feature = "der"))]
use alloc::vec::Vec;

use crate::rng::{CryptoRng, RngCore};
use crate::zeroize::Zeroize;
use encode::*;
use field::{
    D, LPoly, N, Poly, caddq, from_lazy, invntt_acc, invntt_lazy, ntt_lazy, ntt_mul_acc,
    ntt_mul_lazy, sub, to_lazy,
};
use reduce::{
    GAMMA2_32, GAMMA2_88, decompose, high_bits, inf_norm, make_hint, power2_round, use_hint,
};
use sample::{expand_mask_vec, sample_bounded_poly, sample_challenge, sample_ntt_poly};

/// DER tag-length-value whose content is the concatenation of `parts`, for
/// secret content (the private-key encodings below).
///
/// Unlike [`crate::der::encode_tlv`] over a `concat()`, every buffer holding
/// key bytes is allocated once at its final size — so no reallocation leaves
/// an unwiped copy behind — and is wiped on drop. Byte-for-byte the same
/// encoding as the generic writer.
#[cfg(all(feature = "alloc", feature = "der"))]
fn secret_tlv(tag: u8, parts: &[&[u8]]) -> crate::zeroize::Zeroizing<alloc::vec::Vec<u8>> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    // Length octets of the long form (unused below 0x80).
    let n = (usize::BITS - len.leading_zeros()).div_ceil(8) as usize;
    let mut out = crate::zeroize::Zeroizing::new(alloc::vec::Vec::with_capacity(2 + n + len));
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        out.push(0x80 | n as u8);
        for i in (0..n).rev() {
            out.push((len >> (8 * i)) as u8);
        }
    }
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// Size of the key-generation seed.
pub const SEED_SIZE: usize = 32;

/// Errors from ML-DSA operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key or signature had the wrong length.
    InvalidLength,
    /// The context string exceeded 255 bytes.
    ContextTooLong,
    /// A key encoding was structurally invalid.
    Malformed,
    /// A decoded coefficient was outside its permitted range (e.g. `s1`/`s2`
    /// outside `[-η, η]` in a private-key blob). FIPS 204 §6.3 requires
    /// `skDecode` to be paired with a coefficient-range check before use;
    /// returning this error keeps subsequent `sign` calls from panicking on
    /// an attacker-supplied byte string.
    InvalidCoefficient,
    /// Signing gave up because the rejection loop exhausted the 16-bit
    /// `ExpandMask` nonce space (FIPS 204 Algorithm 7, `κ`) without finding
    /// a valid candidate. With honest parameters each attempt is accepted
    /// with probability ≳ 1/5, so reaching the ~13k-16k attempts this needs
    /// is cryptographically negligible; the bound exists so `κ` can never
    /// wrap and reuse mask vectors.
    SigningFailed,
}

/// Per-level ML-DSA parameters.
#[derive(Clone, Copy)]
pub struct Params {
    /// `η`, the secret-key coefficient bound (`s1`/`s2` in `[-η, η]`).
    pub eta: u32,
    /// `τ`, the number of `±1` coefficients in the challenge polynomial.
    pub tau: usize,
    /// Bit width of the `γ₁` mask coefficients (17 or 19).
    pub gamma1_bits: u32,
    /// `γ₁`, the masking-vector coefficient range.
    pub gamma1: u32,
    /// `γ₂`, the low-order rounding range (one of `GAMMA2_32` / `GAMMA2_88`,
    /// re-exported in `mldsa::hazmat`).
    pub gamma2: u32,
    /// `ω`, the maximum number of `1` bits in the hint.
    pub omega: usize,
    /// `β = τ·η`, the rejection bound offset.
    pub beta: u32,
    /// Length of the commitment hash `c̃` (= λ/4).
    pub ctilde: usize,
    /// Encoded public-key length in bytes.
    pub pubkey: usize,
    /// Encoded private-key length in bytes.
    pub privkey: usize,
    /// Encoded signature length in bytes.
    pub sig: usize,
}

/// Widest `c̃` over the parameter sets (`λ/4`, λ = 256 for ML-DSA-87).
const MAX_CTILDE: usize = 256 / 4;
/// Widest packed `w1` polynomial (6 bits per coefficient).
const MAX_W1: usize = N * 6 / 8;

const POLY_T1: usize = N * 10 / 8; // 320
const POLY_T0: usize = N * 13 / 8; // 416

impl Params {
    const fn eta_bytes(&self) -> usize {
        if self.eta == 2 { N * 3 / 8 } else { N * 4 / 8 }
    }
    const fn w1_bytes(&self) -> usize {
        if self.gamma2 == GAMMA2_88 {
            N * 6 / 8
        } else {
            N * 4 / 8
        }
    }
    const fn z_bytes(&self) -> usize {
        if self.gamma1_bits == 17 {
            N * 18 / 8
        } else {
            N * 20 / 8
        }
    }
}

/// ML-DSA-44 (security level 2).
pub(crate) const P44: Params = Params {
    eta: 2,
    tau: 39,
    gamma1_bits: 17,
    gamma1: 1 << 17,
    gamma2: GAMMA2_88,
    omega: 80,
    beta: 2 * 39,
    ctilde: 128 / 4,
    pubkey: 32 + 4 * POLY_T1,
    privkey: 128 + (4 + 4) * (N * 3 / 8) + 4 * POLY_T0,
    sig: 128 / 4 + 4 * (N * 18 / 8) + 80 + 4,
};

/// ML-DSA-65 (security level 3).
pub(crate) const P65: Params = Params {
    eta: 4,
    tau: 49,
    gamma1_bits: 19,
    gamma1: 1 << 19,
    gamma2: GAMMA2_32,
    omega: 55,
    beta: 4 * 49,
    ctilde: 192 / 4,
    pubkey: 32 + 6 * POLY_T1,
    privkey: 128 + (6 + 5) * (N * 4 / 8) + 6 * POLY_T0,
    sig: 192 / 4 + 5 * (N * 20 / 8) + 55 + 6,
};

/// ML-DSA-87 (security level 5).
pub(crate) const P87: Params = Params {
    eta: 2,
    tau: 60,
    gamma1_bits: 19,
    gamma1: 1 << 19,
    gamma2: GAMMA2_32,
    omega: 75,
    beta: 2 * 60,
    ctilde: 256 / 4,
    pubkey: 32 + 8 * POLY_T1,
    privkey: 128 + (8 + 7) * (N * 3 / 8) + 8 * POLY_T0,
    sig: 256 / 4 + 7 * (N * 20 / 8) + 75 + 8,
};

/// Sequential writer over a caller-supplied output buffer.
///
/// Every ML-DSA encoding length is fixed by the parameter set, so key and
/// signature bytes are written straight into a caller's buffer at successive
/// offsets rather than accumulated in a `Vec`. `take` hands a packer the exact
/// subslice it must fill.
struct Cursor<'a> {
    buf: &'a mut [u8],
    off: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Cursor { buf, off: 0 }
    }
    fn put(&mut self, src: &[u8]) {
        self.buf[self.off..self.off + src.len()].copy_from_slice(src);
        self.off += src.len();
    }
    fn take(&mut self, n: usize) -> &mut [u8] {
        let s = &mut self.buf[self.off..self.off + n];
        self.off += n;
        s
    }
    fn done(&self) -> usize {
        self.off
    }
}

// --- encoding dispatch helpers ---

fn pack_eta(f: &Poly, p: &Params, out: &mut [u8]) {
    if p.eta == 2 {
        pack_eta2(f, out)
    } else {
        pack_eta4(f, out)
    }
}
fn unpack_eta(b: &[u8], p: &Params) -> Result<Poly, Error> {
    let r = if p.eta == 2 {
        unpack_eta2(b)
    } else {
        unpack_eta4(b)
    };
    r.map_err(|_| Error::Malformed)
}
fn pack_z(f: &Poly, p: &Params, out: &mut [u8]) {
    if p.gamma1_bits == 17 {
        pack_z17(f, out)
    } else {
        pack_z19(f, out)
    }
}
fn unpack_z(b: &[u8], p: &Params) -> Poly {
    if p.gamma1_bits == 17 {
        unpack_z17(b)
    } else {
        unpack_z19(b)
    }
}
fn pack_w1(f: &Poly, p: &Params, out: &mut [u8]) {
    if p.gamma2 == GAMMA2_88 {
        pack_w1_6(f, out)
    } else {
        pack_w1_4(f, out)
    }
}

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    use crate::hash::{ExtendableOutput, Shake256};
    let mut h = Shake256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize_into(out);
}

/// Branch-free `max` over `u32`. Same bit-trick template as `power2_round` in
/// `reduce.rs`: the sign bit of `(a - b) as i32` is `-1` iff `a < b`, so
/// `mask` selects `b` when `b > a` and `a` otherwise.
#[inline]
fn max_u32_ct(a: u32, b: u32) -> u32 {
    let mask = ((a as i32).wrapping_sub(b as i32) >> 31) as u32;
    (a & !mask) | (b & mask)
}

/// Branch-free `max` over `i32` (used on `r0`, which is signed-centered).
#[inline]
fn max_i32_ct(a: i32, b: i32) -> i32 {
    // a - b underflows on a < b; cast through u64 to compare via sign bit
    // without relying on `i32::abs` (which itself is branch-free on every
    // host LLVM targets, but spelling out the trick makes the intent
    // self-documenting and matches the rest of the file).
    let diff = (a as i64).wrapping_sub(b as i64);
    let mask = (diff >> 63) as i32; // -1 iff a < b
    (a & !mask) | (b & mask)
}

/// Branch-free `|c|` for an `i32` (avoids the implicit `cmovl` LLVM emits for
/// `i32::abs`, which on some microarchitectures still leaks the sign through
/// dispatch timing).
#[inline]
fn abs_i32_ct(c: i32) -> i32 {
    let m = c >> 31; // -1 iff c < 0, else 0
    (c ^ m).wrapping_sub(m)
}

fn vec_inf_norm(v: &[Poly]) -> u32 {
    // Single accumulator, no early-exit. The bound check at the call site
    // (`>= gamma1 - beta`, `>= gamma2`) compares against the final max so the
    // *per-coefficient* timing is uniform; only the *total* timing depends
    // on K · N, which is public.
    let mut m: u32 = 0;
    for p in v {
        for &c in &p.c {
            m = max_u32_ct(m, inf_norm(c));
        }
    }
    m
}

fn vec_inf_norm_signed<const K: usize>(v: &[[i32; N]; K]) -> i32 {
    let mut m: i32 = 0;
    for row in v {
        for &c in row {
            m = max_i32_ct(m, abs_i32_ct(c));
        }
    }
    m
}

fn count_ones(v: &[Poly]) -> usize {
    // Unconditional sum: add `(c != 0) as usize` for every coefficient,
    // never short-circuit on the `<= omega` bound (the bound check on the
    // total happens at the call site). `(c | -c) >> 31 & 1` is 1 iff
    // `c != 0` for any non-zero `u32`, matching `subtle::Choice` semantics
    // without the dependency.
    let mut total: usize = 0;
    for p in v {
        for &c in &p.c {
            let nz = ((c | c.wrapping_neg()) >> 31) as usize;
            total = total.wrapping_add(nz);
        }
    }
    total
}

/// Zeroizes the coefficient memory of every polynomial in `v` before it
/// drops, through [`crate::zeroize::Zeroize`]: volatile stores plus a
/// compiler fence, so the writes cannot be eliminated as dead stores (same
/// wipe pattern as the byte-buffer epilogues in this module).
fn wipe_polys(v: &mut [Poly]) {
    for poly in v.iter_mut() {
        Zeroize::zeroize(&mut poly.c);
    }
}

/// [`wipe_polys`] for lazy (NTT-domain working) polynomials.
fn wipe_lazy(v: &mut [LPoly]) {
    for f in v.iter_mut() {
        Zeroize::zeroize(f);
    }
}

/// The NTT of each polynomial of `v`, in the lazy domain (see
/// [`field::LPoly`]).
fn ntt_vec<const K: usize>(v: &[Poly; K]) -> [LPoly; K] {
    let mut out = [[0i32; N]; K];
    for (o, p) in out.iter_mut().zip(v.iter()) {
        *o = to_lazy(p);
        ntt_lazy(o);
    }
    out
}

/// Row `i` of the matrix-vector product `A·v` back in the ring: `invntt(Σⱼ
/// Â[i][j] ∘ v̂[j])`, accumulated in place in the lazy domain (no per-term
/// temporaries).
fn matrix_row_mul<const K: usize, const L: usize>(
    a: &[[Poly; L]; K],
    i: usize,
    v: &[LPoly; L],
) -> Poly {
    let mut acc = [0i32; N];
    for j in 0..L {
        ntt_mul_acc(&mut acc, &a[i][j], &v[j]);
    }
    let r = invntt_acc(&mut acc);
    Zeroize::zeroize(&mut acc);
    r
}

/// Samples the public matrix `Â` (NTT domain) from `rho`.
///
/// On x86_64 with AVX2 the K·L independent SHAKE128 streams are squeezed
/// batched through the widest available Keccak kernel (byte-identical output); `rho`
/// is public, so the batching's control flow leaks nothing.
fn matrix<const K: usize, const L: usize>(rho: &[u8]) -> [[Poly; L]; K] {
    let mut a = [[Poly::zero(); L]; K];
    let mut done = 0;

    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    {
        use crate::hash::keccak_x4::{LANES, LANES8, supported, supported8};
        // Widest kernel first, then the narrower one, then the scalar tail.
        macro_rules! batch {
            ($w:expr) => {
                while done + $w <= K * L {
                    let sr: [(u8, u8); $w] =
                        core::array::from_fn(|l| (((done + l) % L) as u8, ((done + l) / L) as u8));
                    let polys = sample::sample_ntt_xn::<$w>(rho, sr);
                    for (l, p) in polys.into_iter().enumerate() {
                        a[(done + l) / L][(done + l) % L] = p;
                    }
                    done += $w;
                }
            };
        }
        if supported8() {
            batch!(LANES8);
        }
        if supported() {
            batch!(LANES);
        }
    }

    while done < K * L {
        a[done / L][done % L] = sample_ntt_poly(rho, (done % L) as u8, (done / L) as u8);
        done += 1;
    }
    a
}

/// ML-DSA.KeyGen_internal (FIPS 204 Algorithm 6). Returns `(pk, sk)`.
pub(crate) fn keygen<const K: usize, const L: usize>(
    seed: &[u8; 32],
    p: &Params,
    pk_out: &mut [u8],
    sk_out: &mut [u8],
) {
    let mut expanded = [0u8; 128];
    shake256(&[seed, &[K as u8, L as u8]], &mut expanded);
    // ρ is public: it is the first field of the public key (FIPS 204
    // Algorithm 6), so ExpandA's rejection sampling may branch on it.
    crate::ct::declassify(&expanded[..32]);
    let rho = &expanded[..32];
    let rho1 = &expanded[32..96];
    let key = &expanded[96..128];

    let mut s1 = [Poly::zero(); L];
    for (i, s) in s1.iter_mut().enumerate() {
        *s = sample_bounded_poly(rho1, p.eta, i as u16);
    }
    let mut s2 = [Poly::zero(); K];
    for (i, s) in s2.iter_mut().enumerate() {
        *s = sample_bounded_poly(rho1, p.eta, (L + i) as u16);
    }
    let a = matrix::<K, L>(rho);

    let mut s1_ntt = ntt_vec(&s1);

    let mut t1 = [Poly::zero(); K];
    let mut t0 = [Poly::zero(); K];
    for i in 0..K {
        let t = matrix_row_mul(&a, i, &s1_ntt).add(&s2[i]);
        for jj in 0..N {
            let (hi, lo) = power2_round(t.c[jj]);
            t1[i].c[jj] = hi;
            t0[i].c[jj] = lo;
        }
    }

    // Public key: rho || ByteEncode(t1).
    let mut pkc = Cursor::new(pk_out);
    pkc.put(rho);
    for t in &t1 {
        pack_t1(t, pkc.take(POLY_T1));
    }
    debug_assert_eq!(pkc.done(), p.pubkey);

    let mut tr = [0u8; 64];
    shake256(&[&*pk_out], &mut tr);

    // Secret key: rho || key || tr || s1 || s2 || t0.
    let mut skc = Cursor::new(sk_out);
    skc.put(rho);
    skc.put(key);
    skc.put(&tr);
    for s in &s1 {
        let eb = p.eta_bytes();
        pack_eta(s, p, skc.take(eb));
    }
    for s in &s2 {
        let eb = p.eta_bytes();
        pack_eta(s, p, skc.take(eb));
    }
    for t in &t0 {
        pack_t0(t, skc.take(POLY_T0));
    }
    debug_assert_eq!(skc.done(), p.privkey);
    // Wipe the expanded seed material (rho' and the signing key K live in
    // here) before it drops. Same for the unpacked secret vectors
    // s1 / s2 / t0 and the NTT copy of s1 (t1 is the public key).
    Zeroize::zeroize(&mut expanded);
    wipe_polys(&mut s1);
    wipe_lazy(&mut s1_ntt);
    wipe_polys(&mut s2);
    wipe_polys(&mut t0);
}

/// Advances the `ExpandMask` nonce base `κ` by `l` for the next rejection
/// attempt, returning `None` once any nonce `κ + i` (`i < l`) of that attempt
/// would exceed `u16::MAX` (FIPS 204 encodes `κ + i` in two bytes).
fn next_kappa(kappa: u16, l: usize) -> Option<u16> {
    let l = u16::try_from(l).ok()?;
    let k = kappa.checked_add(l)?;
    k.checked_add(l.checked_sub(1)?)?;
    Some(k)
}

/// ML-DSA.Sign_internal (FIPS 204 Algorithm 7). `m_prime` is the already-formed
/// message representative; `rnd` is the per-signature randomness (zero for the
/// deterministic variant).
///
/// Returns [`Error::SigningFailed`] (with `sig_out` left untouched) if the
/// rejection loop would need a mask nonce `κ + i` beyond `u16::MAX`: wrapping
/// would replay the masks of already-rejected attempts (same `μ`, same `y`,
/// same verdict), so the loop would never terminate.
pub(crate) fn sign_internal<const K: usize, const L: usize>(
    sk: &[u8],
    rnd: &[u8; 32],
    m_prime: &[&[u8]],
    p: &Params,
    sig_out: &mut [u8],
) -> Result<(), Error> {
    let rho = &sk[..32];
    let key = &sk[32..64];
    let tr = &sk[64..128];

    let mut off = 128;
    let eb = p.eta_bytes();
    let mut s1 = [Poly::zero(); L];
    for s in s1.iter_mut() {
        *s = unpack_eta(&sk[off..off + eb], p).expect("valid sk");
        off += eb;
    }
    let mut s2 = [Poly::zero(); K];
    for s in s2.iter_mut() {
        *s = unpack_eta(&sk[off..off + eb], p).expect("valid sk");
        off += eb;
    }
    let mut t0 = [Poly::zero(); K];
    for t in t0.iter_mut() {
        *t = unpack_t0(&sk[off..off + POLY_T0]);
        off += POLY_T0;
    }
    let a = matrix::<K, L>(rho);

    let mut s1_ntt = ntt_vec(&s1);
    let mut s2_ntt = ntt_vec(&s2);
    let mut t0_ntt = ntt_vec(&t0);

    let mut mu = [0u8; 64];
    {
        // `M'` arrives as its parts (see `m_prime_parts`); absorb tr then each.
        let mut parts = [&[] as &[u8]; 4];
        parts[0] = tr;
        parts[1..1 + m_prime.len()].copy_from_slice(m_prime);
        shake256(&parts[..1 + m_prime.len()], &mut mu);
    }
    let mut rho_prime = [0u8; 64];
    shake256(&[key, rnd, &mu], &mut rho_prime);

    let mut seed_buf = [0u8; 66];
    seed_buf[..64].copy_from_slice(&rho_prime);

    let mut kappa: u16 = 0;
    // The rejection-loop candidate state holding secrets (the mask vector y —
    // especially sensitive, since y = z − c·s1 given the published z — and the
    // values derived from it) is hoisted out of the loop so rejected
    // candidates are overwritten by the next attempt and the final values are
    // wiped once after the loop.
    let mut y = [Poly::zero(); L];
    let mut y_ntt = [[0i32; N]; L];
    let mut w = [Poly::zero(); K];
    let mut z = [Poly::zero(); L];
    let mut r0 = [[0i32; N]; K];
    let mut ct0 = [Poly::zero(); K];
    let mut result = Ok(());
    loop {
        // Masking vector y (four SHAKE256 streams per 4-way Keccak
        // permutation when the AVX2 kernel is available).
        expand_mask_vec(&mut y, &mut seed_buf, kappa, p.gamma1_bits);

        for (yi, src) in y_ntt.iter_mut().zip(y.iter()) {
            *yi = to_lazy(src);
            ntt_lazy(yi);
        }

        // w = A·y; w1 = HighBits(w).
        let mut w1 = [Poly::zero(); K];
        for i in 0..K {
            w[i] = matrix_row_mul(&a, i, &y_ntt);
            for jj in 0..N {
                w1[i].c[jj] = high_bits(w[i].c[jj], p.gamma2);
            }
        }

        // c̃ = H(mu || w1); c = SampleInBall(c̃).
        let mut ctilde_buf = [0u8; MAX_CTILDE];
        let ctilde = &mut ctilde_buf[..p.ctilde];
        {
            use crate::hash::{ExtendableOutput, Shake256};
            let mut h = Shake256::new();
            h.update(&mu);
            let mut w1b = [0u8; MAX_W1];
            let w1b = &mut w1b[..p.w1_bytes()];
            for wi in &w1 {
                pack_w1(wi, p, w1b);
                h.update(w1b);
            }
            h.finalize_into(ctilde);
        }
        // Documented residual (docs/validation.md): SampleInBall's rejection
        // loop and the positions it writes are driven by c̃, which is
        // declassified here. For the accepted attempt c̃ is the first field
        // of the published signature; for a rejected attempt only the
        // challenge (not z, not y) is exposed.
        crate::ct::declassify(ctilde);
        let c = sample_challenge(ctilde, p.tau);
        let mut c_ntt = to_lazy(&c);
        ntt_lazy(&mut c_ntt);

        // z = y + c·s1.
        for i in 0..L {
            let mut cs1 = ntt_mul_lazy(&c_ntt, &s1_ntt[i]);
            invntt_lazy(&mut cs1);
            z[i] = y[i].add(&from_lazy(&cs1));
            Zeroize::zeroize(&mut cs1);
        }
        // FIPS 204 Algorithm 7 tests ‖z‖∞ and ‖r0‖∞ *jointly* (line 23), and
        // ‖ct0‖∞ with the hint count jointly (line 30). Keep that grouping:
        // computing r0 before branching on z (and the hints before branching
        // on ct0) means a rejected attempt's duration does not say which of
        // the two bounds it failed. The attempt count itself is public.
        let z_bad = vec_inf_norm(&z) >= p.gamma1 - p.beta;

        // r0 = LowBits(w − c·s2). w itself is not needed again (w1 is
        // already hashed), so it is overwritten with w − c·s2 for the hint
        // pass below instead of recomputing c·s2 there.
        for i in 0..K {
            let mut cs2 = ntt_mul_lazy(&c_ntt, &s2_ntt[i]);
            invntt_lazy(&mut cs2);
            for (jj, slot) in r0[i].iter_mut().enumerate() {
                let r = sub(w[i].c[jj], caddq(cs2[jj]) as u32);
                w[i].c[jj] = r;
                let (_, low) = decompose(r, p.gamma2);
                *slot = low;
            }
            Zeroize::zeroize(&mut cs2);
        }
        let r0_bad = vec_inf_norm_signed(&r0) >= (p.gamma2 - p.beta) as i32;
        // The reject decision is public (only the attempt count is
        // observable; docs/validation.md).
        if crate::ct::declassify_value(z_bad | r0_bad) {
            match next_kappa(kappa, L) {
                Some(k) => kappa = k,
                None => {
                    result = Err(Error::SigningFailed);
                    break;
                }
            }
            continue;
        }

        // ct0 = c·t0; bound check.
        for i in 0..K {
            let mut t = ntt_mul_lazy(&c_ntt, &t0_ntt[i]);
            invntt_lazy(&mut t);
            ct0[i] = from_lazy(&t);
            Zeroize::zeroize(&mut t);
        }
        let ct0_bad = vec_inf_norm(&ct0) >= p.gamma2;

        // Hints, from the w − c·s2 the r0 pass left in w.
        let mut hints = [Poly::zero(); K];
        for i in 0..K {
            for jj in 0..N {
                hints[i].c[jj] = make_hint(ct0[i].c[jj], w[i].c[jj], p.gamma2);
            }
        }
        let hint_bad = count_ones(&hints) > p.omega;
        // As above: the reject decision is public.
        if crate::ct::declassify_value(ct0_bad | hint_bad) {
            match next_kappa(kappa, L) {
                Some(k) => kappa = k,
                None => {
                    result = Err(Error::SigningFailed);
                    break;
                }
            }
            continue;
        }

        // Accepted: z and the hint h are now the published signature, and
        // HintBitPack's output layout depends on where the hint bits are.
        crate::ct::declassify_val(&z);
        crate::ct::declassify_val(&hints);

        // Encode the signature into the caller's buffer.
        let mut sc = Cursor::new(sig_out);
        sc.put(ctilde);
        let zb = p.z_bytes();
        for zi in &z {
            pack_z(zi, p, sc.take(zb));
        }
        pack_hint(&hints, p.omega, sc.take(p.omega + K));
        debug_assert_eq!(sc.done(), p.sig);
        break;
    }

    // Wipe the transient secrets before returning: rho' (and seed_buf, which
    // carries a copy of it), the unpacked secret vectors s1 / s2 / t0 and
    // their NTT copies, the accepted candidate's mask vectors y / y_ntt, and
    // the secret-derived w (by now w − c·s2) / r0 / ct0. mu, w1, c, ctilde, hints and z are
    // public or part of the signature.
    Zeroize::zeroize(&mut rho_prime);
    Zeroize::zeroize(&mut seed_buf);
    wipe_polys(&mut s1);
    wipe_lazy(&mut s1_ntt);
    wipe_polys(&mut s2);
    wipe_lazy(&mut s2_ntt);
    wipe_polys(&mut t0);
    wipe_lazy(&mut t0_ntt);
    wipe_polys(&mut y);
    wipe_lazy(&mut y_ntt);
    wipe_polys(&mut w);
    wipe_polys(&mut z);
    wipe_polys(&mut ct0);
    for row in r0.iter_mut() {
        Zeroize::zeroize(row);
    }
    result
}

/// ML-DSA.Verify_internal (FIPS 204 Algorithm 8), with `tr = H(pk, 64)`
/// supplied by the caller (the public-key types compute it once, at
/// construction, rather than on every verification).
pub(crate) fn verify_internal<const K: usize, const L: usize>(
    pk: &[u8],
    tr: &[u8; 64],
    sig: &[u8],
    m_prime: &[&[u8]],
    p: &Params,
) -> bool {
    if pk.len() != p.pubkey || sig.len() != p.sig {
        return false;
    }
    let rho = &pk[..32];
    let mut t1 = [Poly::zero(); K];
    let mut off = 32;
    for t in t1.iter_mut() {
        *t = unpack_t1(&pk[off..off + POLY_T1]);
        off += POLY_T1;
    }

    let mut mu = [0u8; 64];
    {
        let mut parts = [&[] as &[u8]; 4];
        parts[0] = tr;
        parts[1..1 + m_prime.len()].copy_from_slice(m_prime);
        shake256(&parts[..1 + m_prime.len()], &mut mu);
    }

    // Decode the signature.
    let ctilde = &sig[..p.ctilde];
    let mut so = p.ctilde;
    let zb = p.z_bytes();
    let mut z = [Poly::zero(); L];
    for zi in z.iter_mut() {
        *zi = unpack_z(&sig[so..so + zb], p);
        so += zb;
    }
    if vec_inf_norm(&z) >= p.gamma1 - p.beta {
        return false;
    }
    let mut hints = [Poly::zero(); K];
    if !unpack_hint(&sig[so..], &mut hints, p.omega) {
        return false;
    }

    let a = matrix::<K, L>(rho);
    let c = sample_challenge(ctilde, p.tau);
    let mut c_ntt = to_lazy(&c);
    ntt_lazy(&mut c_ntt);
    let z_ntt = ntt_vec(&z);
    // t1·2ᵈ < q for every 10-bit t1 (1023 · 2¹³ = q − 1), so it is canonical.
    let mut t1_ntt = [[0i32; N]; K];
    for (f, t) in t1_ntt.iter_mut().zip(t1.iter()) {
        for (x, c) in f.iter_mut().zip(t.c.iter()) {
            *x = (c << D) as i32;
        }
        ntt_lazy(f);
    }

    // w'1 = UseHint(A·z − c·t1·2ᵈ), accumulated into the commitment hash.
    use crate::hash::{ExtendableOutput, Shake256};
    let mut h = Shake256::new();
    h.update(&mu);
    for i in 0..K {
        // A·z − c·t1·2ᵈ, accumulated lazily: L + 1 Montgomery products each
        // in (−q, q), well inside the inverse NTT's reduce32 range.
        let mut acc = [0i32; N];
        for j in 0..L {
            ntt_mul_acc(&mut acc, &a[i][j], &z_ntt[j]);
        }
        let ct1 = ntt_mul_lazy(&c_ntt, &t1_ntt[i]);
        for (x, y) in acc.iter_mut().zip(ct1.iter()) {
            *x -= *y;
        }
        let acc = invntt_acc(&mut acc);
        let mut w1 = Poly::zero();
        for jj in 0..N {
            w1.c[jj] = use_hint(hints[i].c[jj], acc.c[jj], p.gamma2);
        }
        let mut w1b = [0u8; MAX_W1];
        let w1b = &mut w1b[..p.w1_bytes()];
        pack_w1(&w1, p, w1b);
        h.update(w1b);
    }
    let mut check_buf = [0u8; MAX_CTILDE];
    let check = &mut check_buf[..p.ctilde];
    h.finalize_into(check);

    // Constant-time comparison of c̃ — both inputs are public, but uniform
    // with the rest of the codebase. The explicit length check protects
    // against zip silently truncating to the shorter slice.
    if ctilde.len() != check.len() {
        return false;
    }
    bool::from(<[u8] as crate::ct::ConstantTimeEq>::ct_eq(ctilde, &*check))
}

/// Derives the public key bytes from a parsed private key (FIPS 204 §7.2:
/// `pk = ρ ‖ ByteEncode₁₀(t1)` where `t = A·s₁ + s₂` and `t = t1·2ᵈ + t0`).
pub(crate) fn derive_public_from_sk<const K: usize, const L: usize>(
    sk: &[u8],
    p: &Params,
    pk_out: &mut [u8],
) {
    let rho = &sk[..32];
    let mut off = 128;
    let eb = p.eta_bytes();
    let mut s1 = [Poly::zero(); L];
    for s in s1.iter_mut() {
        *s = unpack_eta(&sk[off..off + eb], p).expect("valid sk");
        off += eb;
    }
    let mut s2 = [Poly::zero(); K];
    for s in s2.iter_mut() {
        *s = unpack_eta(&sk[off..off + eb], p).expect("valid sk");
        off += eb;
    }
    let a = matrix::<K, L>(rho);
    let mut s1_ntt = ntt_vec(&s1);
    let mut pkc = Cursor::new(pk_out);
    pkc.put(rho);
    for (i, s2i) in s2.iter().enumerate() {
        let t = matrix_row_mul(&a, i, &s1_ntt).add(s2i);
        let mut t1 = Poly::zero();
        for jj in 0..N {
            (t1.c[jj], _) = power2_round(t.c[jj]);
        }
        pack_t1(&t1, pkc.take(POLY_T1));
    }
    debug_assert_eq!(pkc.done(), p.pubkey);
    // Wipe the unpacked secret vectors (and the NTT copy of s1) before they
    // drop — same hygiene as `sign_internal`.
    wipe_polys(&mut s1);
    wipe_lazy(&mut s1_ntt);
    wipe_polys(&mut s2);
}

/// Validates the `s1` and `s2` byte ranges inside a packed ML-DSA private
/// key. `unpack_eta` rejects any 3-/4-bit group that decodes to a value
/// outside `[-η, η]`; rejecting those bytes here turns a downstream
/// `expect("valid sk")` panic in `sign_internal` into a clean
/// [`Error::InvalidCoefficient`]. The `t0` portion uses the full 13-bit
/// encoding range and is therefore always decodable into a valid centered
/// coefficient — no separate range check is needed for it.
fn validate_sk_ranges<const K: usize, const L: usize>(sk: &[u8], p: &Params) -> Result<(), Error> {
    if sk.len() != p.privkey {
        return Err(Error::InvalidLength);
    }
    let mut off = 128;
    let eb = p.eta_bytes();
    for _ in 0..L {
        unpack_eta(&sk[off..off + eb], p).map_err(|_| Error::InvalidCoefficient)?;
        off += eb;
    }
    for _ in 0..K {
        unpack_eta(&sk[off..off + eb], p).map_err(|_| Error::InvalidCoefficient)?;
        off += eb;
    }
    Ok(())
}

/// The pieces of `M' = 0 ‖ len(ctx) ‖ ctx ‖ msg` for the external signing
/// interface.
///
/// `M'` is only ever absorbed into SHAKE, and `msg` is arbitrary-length, so the
/// parts are streamed into the hash instead of being concatenated into a
/// buffer — which is what let this module drop its last unavoidable-looking
/// allocation.
fn m_prime_parts<'a>(prefix: &'a mut [u8; 2], ctx: &'a [u8], msg: &'a [u8]) -> [&'a [u8]; 3] {
    prefix[0] = 0;
    prefix[1] = ctx.len() as u8;
    [&prefix[..], ctx, msg]
}

/// Generates a per-level type family `(PrivateKey, PublicKey)`.
macro_rules! ml_dsa_level {
    (
        $(#[$km:meta])* $kind:ident,
        $sk:ident, $pk:ident,
        $k:expr, $l:expr, $params:ident, $oid:expr
    ) => {
        $(#[$km])*
        #[derive(Clone)]
        // Field 0 is the FIPS 204 expanded secret key. Field 1 is the 32-byte
        // generation seed ξ, retained when known so the PKCS#8 encoder can emit
        // the LAMPS `both` (seed-priv) form OpenSSL 3.5 writes by default; `None`
        // for keys imported from expanded bytes, which can only re-emit
        // `expandedKey`.
        pub struct $sk([u8; $params.privkey], Option<[u8; SEED_SIZE]>);

        #[doc = concat!("An ", stringify!($kind), " public (verification) key.")]
        #[derive(Clone)]
        // Field 1 caches `tr = H(pk, 64)` (FIPS 204 Algorithm 8, line 6), a
        // pure function of field 0, so verification does not rehash the whole
        // key every time. Equality and `Debug` look at the encoding only.
        pub struct $pk([u8; $params.pubkey], [u8; 64]);

        impl PartialEq for $pk {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl Eq for $pk {}

        impl core::fmt::Debug for $pk {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple(stringify!($pk)).field(&self.0).finish()
            }
        }

        impl $sk {
            /// Deterministically derives a key pair from a 32-byte seed.
            pub fn from_seed(seed: &[u8; SEED_SIZE]) -> ($sk, $pk) {
                let mut public = $pk([0u8; $params.pubkey], [0u8; 64]);
                // The returned key gets its own copy; this one is wiped.
                let mut sk = crate::zeroize::Zeroizing::new([0u8; $params.privkey]);
                Self::keygen_into(seed, &mut sk, &mut public);
                ($sk(*sk, Some(*seed)), public)
            }

            /// [`Self::from_seed`] for a key that lives in a box. The key is
            /// generated there: moving a finished one into the box would leave
            /// the original behind on the stack.
            #[cfg(feature = "mldsa-composite")]
            fn from_seed_boxed(
                seed: &[u8; SEED_SIZE],
            ) -> (alloc::boxed::Box<$sk>, alloc::boxed::Box<$pk>) {
                let mut sk = alloc::boxed::Box::new($sk([0u8; $params.privkey], None));
                let mut pk = alloc::boxed::Box::new($pk([0u8; $params.pubkey], [0u8; 64]));
                Self::keygen_into(seed, &mut sk.0, &mut pk);
                sk.1.insert([0u8; SEED_SIZE]).copy_from_slice(seed);
                (sk, pk)
            }

            /// Generates the key pair of `seed` into the caller's buffers.
            fn keygen_into(
                seed: &[u8; SEED_SIZE],
                sk: &mut [u8; $params.privkey],
                $pk(pk, tr): &mut $pk,
            ) {
                keygen::<$k, $l>(seed, &$params, pk, sk);
                // keygen just wrote tr = H(pk) into the secret key.
                tr.copy_from_slice(&sk[64..128]);
                // Declassified (Valgrind harness): the public key, and so the
                // cached tr = H(pk) that verification branches on, is public.
                crate::ct::declassify(pk);
                crate::ct::declassify(tr);
            }

            /// Generates a fresh key pair from `rng`. The RNG must be a
            /// cryptographically secure CSPRNG (see [`CryptoRng`]).
            pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> ($sk, $pk) {
                let mut seed = [0u8; SEED_SIZE];
                rng.fill_bytes(&mut seed);
                let pair = Self::from_seed(&seed);
                // The returned key retains its own copy of the seed (zeroized on
                // drop) so it can be exported in the LAMPS seed-priv PKCS#8 form;
                // wipe this local copy regardless.
                crate::zeroize::Zeroize::zeroize(&mut seed);
                pair
            }

            /// Signs `msg` with an optional `ctx` string (≤ 255 bytes), hedged
            /// with randomness from `rng`.
            ///
            /// `rng` SHOULD be a cryptographically secure CSPRNG (see
            /// [`CryptoRng`]) — a predictable nonce degrades the hedged
            /// signing to its deterministic-only mode (still safe per FIPS 204,
            /// but loses hedging). The bound is left at [`RngCore`] only so
            /// the TLS / DTLS handshake layers can dispatch through a single
            /// shared RNG type.
            pub fn sign<R: RngCore>(
                &self,
                rng: &mut R,
                msg: &[u8],
                ctx: &[u8],
            ) -> Result<[u8; $params.sig], Error> {
                if ctx.len() > 255 {
                    return Err(Error::ContextTooLong);
                }
                let mut rnd = [0u8; 32];
                rng.fill_bytes(&mut rnd);
                let mut sig = [0u8; $params.sig];
                let mut pfx = [0u8; 2];
                let res = sign_internal::<$k, $l>(&self.0, &rnd, &m_prime_parts(&mut pfx, ctx, msg), &$params, &mut sig);
                // `rnd` feeds ρ'' = H(K ‖ rnd ‖ μ) and is not part of the
                // signature: wipe it rather than leave it on the stack.
                Zeroize::zeroize(&mut rnd);
                res.map(|()| sig)
            }

            /// Signs `msg` deterministically (zero randomness).
            pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<[u8; $params.sig], Error> {
                if ctx.len() > 255 {
                    return Err(Error::ContextTooLong);
                }
                let mut sig = [0u8; $params.sig];
                let mut pfx = [0u8; 2];
                sign_internal::<$k, $l>(&self.0, &[0u8; 32], &m_prime_parts(&mut pfx, ctx, msg), &$params, &mut sig)?;
                Ok(sig)
            }

            /// Derives the matching public key from this private key.
            pub fn public_key(&self) -> $pk {
                let mut pk = [0u8; $params.pubkey];
                derive_public_from_sk::<$k, $l>(&self.0, &$params, &mut pk);
                // Hashed afresh rather than copied from the secret key's tr:
                // an imported key's tr is not checked against its (s1, s2).
                $pk::from_array(pk)
            }

            /// The encoded private key.
            pub fn to_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Restores a private key from its encoding. Validates both the
            /// length and the `s1` / `s2` coefficient ranges; returns
            /// [`Error::InvalidCoefficient`] for the latter so a subsequent
            /// `sign` call cannot panic on a malformed buffer.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                validate_sk_ranges::<$k, $l>(bytes, &$params)?;
                // The returned key gets its own copy; this one is wiped.
                let mut b = crate::zeroize::Zeroizing::new([0u8; $params.privkey]);
                b.copy_from_slice(bytes);
                Ok($sk(*b, None))
            }
        }

        #[cfg(all(feature = "alloc", feature = "der"))]
        impl $sk {
            /// Encodes the private key as a PKCS#8 `PrivateKeyInfo` DER.
            ///
            /// The `privateKey` OCTET STRING carries the LAMPS
            /// `ML-DSA-PrivateKey` CHOICE
            /// (draft-ietf-lamps-dilithium-certificates): the `both`
            /// `SEQUENCE { seed, expandedKey }` form when the 32-byte seed ξ is
            /// known (byte-for-byte identical to OpenSSL 3.5's default
            /// `seed-priv` output), or the `expandedKey` OCTET STRING form for
            /// keys imported from expanded bytes. OpenSSL 3.5 loads both.
            pub fn to_pkcs8_der(&self) -> Vec<u8> {
                use crate::der::{encode_integer, encode_sequence, oid_tlv, tag};
                // Every intermediate holding key bytes is built at its final
                // size and wiped on drop; only the returned encoding outlives
                // this call.
                let expanded = crate::mldsa::secret_tlv(tag::OCTET_STRING, &[&self.0[..]]);
                let inner = match &self.1 {
                    // both ::= SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
                    Some(seed) => {
                        let seed = crate::mldsa::secret_tlv(tag::OCTET_STRING, &[&seed[..]]);
                        crate::mldsa::secret_tlv(
                            tag::SEQUENCE,
                            &[seed.as_slice(), expanded.as_slice()],
                        )
                    }
                    // expandedKey ::= OCTET STRING
                    None => expanded,
                };
                let algid = encode_sequence(&oid_tlv($oid));
                let key = crate::mldsa::secret_tlv(tag::OCTET_STRING, &[inner.as_slice()]);
                let mut out = crate::mldsa::secret_tlv(
                    tag::SEQUENCE,
                    &[&encode_integer(&[0]), &algid, key.as_slice()],
                );
                core::mem::take(&mut *out)
            }

            /// Encodes the private key as a PKCS#8 PEM document.
            pub fn to_pkcs8_pem(&self) -> alloc::string::String {
                crate::der::pem_encode(
                    "PRIVATE KEY",
                    &crate::zeroize::Zeroizing::new(self.to_pkcs8_der()),
                )
            }

            /// Parses a PKCS#8 `PrivateKeyInfo` DER.
            ///
            /// Accepts every LAMPS `ML-DSA-PrivateKey` CHOICE alternative in the
            /// `privateKey` OCTET STRING — `seed [0]`, `expandedKey`, and `both`
            /// (so OpenSSL 3.5's default `seed-priv` keys load) — plus the legacy
            /// untagged raw-expanded encoding purecrypto previously emitted. For
            /// the `both` form the seed is regenerated and checked against the
            /// supplied expanded key, which is rejected on mismatch.
            pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
                use crate::der::{Reader, parse_oid};
                let mut r = Reader::new(der);
                let mut seq = r.read_sequence().map_err(|_| Error::Malformed)?;
                seq.read_integer_bytes().map_err(|_| Error::Malformed)?;
                let mut algid = seq.read_sequence().map_err(|_| Error::Malformed)?;
                let oid = parse_oid(algid.read_oid().map_err(|_| Error::Malformed)?)
                    .map_err(|_| Error::Malformed)?;
                if oid.as_slice() != $oid {
                    return Err(Error::Malformed);
                }
                // LAMPS: the AlgorithmIdentifier parameters MUST be absent.
                algid.finish().map_err(|_| Error::Malformed)?;
                let inner = seq.read_octet_string().map_err(|_| Error::Malformed)?;
                // Only the RFC 5958 OPTIONAL `[0]` attributes / `[1]` publicKey
                // may follow, and nothing may follow the PrivateKeyInfo.
                crate::der::finish_one_asymmetric_key_tail(seq).map_err(|_| Error::Malformed)?;
                r.finish().map_err(|_| Error::Malformed)?;

                // Legacy fast-path: the historical encoding was the raw expanded
                // key with no inner CHOICE tag. Its length is exactly `privkey`,
                // which can never equal a tagged alternative (those add ≥2 bytes
                // of tag+length), so the length alone disambiguates.
                if inner.len() == $params.privkey {
                    return Self::from_bytes(inner);
                }

                let mut cr = Reader::new(inner);
                let key = match cr.peek_tag() {
                    // expandedKey ::= OCTET STRING
                    Some(0x04) => {
                        let expanded = cr.read_octet_string().map_err(|_| Error::Malformed)?;
                        Self::from_bytes(expanded)
                    }
                    // seed ::= [0] IMPLICIT OCTET STRING (SIZE (32))
                    Some(0x80) => {
                        let seed = cr.read_tlv(0x80).map_err(|_| Error::Malformed)?;
                        let mut seed: [u8; SEED_SIZE] =
                            seed.try_into().map_err(|_| Error::Malformed)?;
                        let key = Self::from_seed(&seed).0;
                        // The key keeps its own (wiped-on-drop) copy of the
                        // seed; this stack copy must not linger.
                        Zeroize::zeroize(&mut seed);
                        Ok(key)
                    }
                    // both ::= SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
                    Some(0x30) => {
                        let mut both = cr.read_sequence().map_err(|_| Error::Malformed)?;
                        let seed = both.read_octet_string().map_err(|_| Error::Malformed)?;
                        let expanded = both.read_octet_string().map_err(|_| Error::Malformed)?;
                        both.finish().map_err(|_| Error::Malformed)?;
                        let mut seed: [u8; SEED_SIZE] =
                            seed.try_into().map_err(|_| Error::Malformed)?;
                        let key = Self::from_seed(&seed).0;
                        Zeroize::zeroize(&mut seed);
                        // LAMPS: when both are present the recipient MUST reject a
                        // seed/expandedKey pair that is inconsistent. (Length check
                        // guards `ct_eq`'s zip from silently truncating.)
                        if key.0.len() != expanded.len()
                            || !bool::from(<[u8] as crate::ct::ConstantTimeEq>::ct_eq(
                                &key.0, expanded,
                            ))
                        {
                            return Err(Error::Malformed);
                        }
                        Ok(key)
                    }
                    _ => Err(Error::Malformed),
                }?;
                // The CHOICE must fill the whole `privateKey` OCTET STRING.
                cr.finish().map_err(|_| Error::Malformed)?;
                Ok(key)
            }

            /// Parses a PKCS#8 PEM private key.
            pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
                let der = crate::zeroize::Zeroizing::new(
                    crate::der::pem_decode(pem, "PRIVATE KEY").map_err(|_| Error::Malformed)?,
                );
                Self::from_pkcs8_der(&der)
            }

            /// Encrypts the PKCS#8 encoding under PBES2 (RFC 5958 §3 +
            /// RFC 8018 §6.2), returning the DER-encoded
            /// `EncryptedPrivateKeyInfo`.
            #[cfg(feature = "kdf")]
            pub fn to_pkcs8_der_encrypted(
                &self,
                password: &[u8],
                params: &crate::kdf::pbes2::Pbes2Params,
                rng: &mut impl crate::rng::RngCore,
            ) -> Vec<u8> {
                crate::kdf::pbes2::encrypt(
                    &crate::zeroize::Zeroizing::new(self.to_pkcs8_der()),
                    password,
                    params,
                    rng,
                )
            }

            /// PEM-wrapped variant of [`Self::to_pkcs8_der_encrypted`].
            #[cfg(feature = "kdf")]
            pub fn to_pkcs8_pem_encrypted(
                &self,
                password: &[u8],
                params: &crate::kdf::pbes2::Pbes2Params,
                rng: &mut impl crate::rng::RngCore,
            ) -> alloc::string::String {
                crate::kdf::pbes2::encrypt_pem(
                    &crate::zeroize::Zeroizing::new(self.to_pkcs8_der()),
                    password,
                    params,
                    rng,
                )
            }

            /// Parses an `EncryptedPrivateKeyInfo` DER and decrypts it
            /// back to a PKCS#8 ML-DSA private key.
            #[cfg(feature = "kdf")]
            pub fn from_pkcs8_der_encrypted(der: &[u8], password: &[u8]) -> Result<Self, Error> {
                let inner = crate::zeroize::Zeroizing::new(
                    crate::kdf::pbes2::decrypt(der, password).map_err(|_| Error::Malformed)?,
                );
                Self::from_pkcs8_der(&inner)
            }

            /// PEM-wrapped variant of [`Self::from_pkcs8_der_encrypted`].
            #[cfg(feature = "kdf")]
            pub fn from_pkcs8_pem_encrypted(pem: &str, password: &[u8]) -> Result<Self, Error> {
                let inner = crate::zeroize::Zeroizing::new(
                    crate::kdf::pbes2::decrypt_pem(pem, password)
                        .map_err(|_| Error::Malformed)?,
                );
                Self::from_pkcs8_der(&inner)
            }
        }

        // FIPS 204 expects the ML-DSA expanded private key to be wiped
        // before deallocation. `crate::zeroize::Zeroize` overwrites the
        // bytes with volatile stores plus a compiler fence, so LLVM cannot
        // eliminate the writes as dead stores.
        impl Drop for $sk {
            fn drop(&mut self) {
                crate::zeroize::Zeroize::zeroize(&mut self.0);
                // The retained generation seed reconstructs the whole key, so it
                // is just as sensitive — wipe it too.
                if let Some(seed) = &mut self.1 {
                    crate::zeroize::Zeroize::zeroize(seed);
                }
            }
        }

        impl $pk {
            /// Verifies `sig` over `msg` with optional `ctx`.
            pub fn verify(&self, sig: &[u8], msg: &[u8], ctx: &[u8]) -> bool {
                if ctx.len() > 255 {
                    return false;
                }
                {
                    let mut pfx = [0u8; 2];
                    verify_internal::<$k, $l>(&self.0, &self.1, sig, &m_prime_parts(&mut pfx, ctx, msg), &$params)
                }
            }

            /// The raw encoded public key.
            pub fn to_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Restores a public key from its raw encoding.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != $params.pubkey {
                    return Err(Error::InvalidLength);
                }
                let mut b = [0u8; $params.pubkey];
                b.copy_from_slice(bytes);
                Ok($pk::from_array(b))
            }

            fn from_array(pk: [u8; $params.pubkey]) -> Self {
                let mut tr = [0u8; 64];
                shake256(&[&pk], &mut tr);
                // Declassified (Valgrind harness): a public key derived from a
                // private key is public, as is its cached tr.
                crate::ct::declassify(&pk);
                crate::ct::declassify(&tr);
                $pk(pk, tr)
            }
        }

        #[cfg(all(feature = "alloc", feature = "der"))]
        impl $pk {
            /// Encodes the key as a PKIX `SubjectPublicKeyInfo` DER structure
            /// (draft-ietf-lamps-dilithium-certificates).
            pub fn to_spki_der(&self) -> Vec<u8> {
                use crate::der::{encode_bit_string, encode_sequence, oid_tlv};
                let algid = encode_sequence(&oid_tlv($oid));
                encode_sequence(&[algid, encode_bit_string(&self.0)].concat())
            }

            /// Encodes the key as a PKIX PEM document.
            pub fn to_spki_pem(&self) -> alloc::string::String {
                crate::der::pem_encode("PUBLIC KEY", &self.to_spki_der())
            }

            /// Parses a PKIX `SubjectPublicKeyInfo` DER structure.
            pub fn from_spki_der(der: &[u8]) -> Result<Self, Error> {
                use crate::der::{Reader, parse_oid};
                let mut reader = Reader::new(der);
                let mut spki = reader.read_sequence().map_err(|_| Error::Malformed)?;
                let mut algid = spki.read_sequence().map_err(|_| Error::Malformed)?;
                let oid = parse_oid(algid.read_oid().map_err(|_| Error::Malformed)?)
                    .map_err(|_| Error::Malformed)?;
                if oid.as_slice() != $oid {
                    return Err(Error::Malformed);
                }
                // draft-ietf-lamps-dilithium-certificates §4: parameters MUST
                // be absent, and nothing may follow the subjectPublicKey BIT
                // STRING or the SPKI itself (mirrors `x509::pubkey`).
                algid.finish().map_err(|_| Error::Malformed)?;
                let bits = spki.read_bit_string().map_err(|_| Error::Malformed)?;
                spki.finish().map_err(|_| Error::Malformed)?;
                reader.finish().map_err(|_| Error::Malformed)?;
                Self::from_bytes(bits)
            }

            /// Parses a PKIX PEM public key.
            pub fn from_spki_pem(pem: &str) -> Result<Self, Error> {
                let der = crate::der::pem_decode(pem, "PUBLIC KEY").map_err(|_| Error::Malformed)?;
                Self::from_spki_der(&der)
            }
        }
    };
}

/// `id-ml-dsa-44` (2.16.840.1.101.3.4.3.17).
#[cfg(all(feature = "alloc", feature = "der"))]
const OID_44: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 17];
/// `id-ml-dsa-65` (2.16.840.1.101.3.4.3.18).
#[cfg(all(feature = "alloc", feature = "der"))]
const OID_65: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
/// `id-ml-dsa-87` (2.16.840.1.101.3.4.3.19).
#[cfg(all(feature = "alloc", feature = "der"))]
const OID_87: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 19];

ml_dsa_level!(
    /// An ML-DSA-44 private (signing) key.
    MlDsa44,
    MlDsa44PrivateKey,
    MlDsa44PublicKey,
    4,
    4,
    P44,
    OID_44
);
ml_dsa_level!(
    /// An ML-DSA-65 private (signing) key.
    MlDsa65,
    MlDsa65PrivateKey,
    MlDsa65PublicKey,
    6,
    5,
    P65,
    OID_65
);
ml_dsa_level!(
    /// An ML-DSA-87 private (signing) key.
    MlDsa87,
    MlDsa87PrivateKey,
    MlDsa87PublicKey,
    8,
    7,
    P87,
    OID_87
);

// The ACVP vector suite decodes hex into `Vec`s; `nobuf_tests` covers the
// allocator-free path.
#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use alloc::vec::Vec;

    /// `secret_tlv` must emit exactly what the generic DER writer does, across
    /// the short/long length-form boundaries.
    #[cfg(feature = "der")]
    #[test]
    fn secret_tlv_matches_generic_der_writer() {
        for len in [0usize, 1, 127, 128, 255, 256, 4000, 65535, 65536] {
            let content: alloc::vec::Vec<u8> = (0..len).map(|i| i as u8).collect();
            let (a, b) = content.split_at(len / 3);
            for tag in [crate::der::tag::OCTET_STRING, crate::der::tag::SEQUENCE] {
                assert_eq!(
                    secret_tlv(tag, &[a, b]).as_slice(),
                    crate::der::encode_tlv(tag, &content).as_slice(),
                    "len {len}"
                );
            }
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut v = Vec::with_capacity(b.len() / 2);
        let mut i = 0;
        while i < b.len() {
            let hi = (b[i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
            v.push((hi << 4) | lo);
            i += 2;
        }
        v
    }

    // ACVP FIPS 204 known-answer tests (keyGen, deterministic sigGen, sigVer).
    macro_rules! acvp_tests {
        ($kg:ident, $sg:ident, $sv:ident, $k:expr, $l:expr, $params:expr,
         $kgf:expr, $sgf:expr, $svf:expr) => {
            #[test]
            fn $kg() {
                for line in include_str!($kgf).lines() {
                    let mut it = line.split_whitespace();
                    let seed: [u8; 32] = unhex(it.next().unwrap()).try_into().unwrap();
                    let pk_exp = unhex(it.next().unwrap());
                    let sk_exp = unhex(it.next().unwrap());
                    let mut pk = alloc::vec![0u8; $params.pubkey];
                    let mut sk = alloc::vec![0u8; $params.privkey];
                    keygen::<$k, $l>(&seed, &$params, &mut pk, &mut sk);
                    assert_eq!(pk, pk_exp, "pk");
                    assert_eq!(sk, sk_exp, "sk");
                }
            }

            #[test]
            fn $sg() {
                for line in include_str!($sgf).lines() {
                    let mut it = line.split_whitespace();
                    let sk = unhex(it.next().unwrap());
                    let rnd: [u8; 32] = unhex(it.next().unwrap()).try_into().unwrap();
                    let msg = unhex(it.next().unwrap());
                    let sig_exp = unhex(it.next().unwrap());
                    let mut sig = alloc::vec![0u8; $params.sig];
                    sign_internal::<$k, $l>(&sk, &rnd, &[&msg[..]], &$params, &mut sig).unwrap();
                    assert_eq!(sig, sig_exp, "signature");
                }
            }

            #[test]
            fn $sv() {
                for line in include_str!($svf).lines() {
                    let mut it = line.split_whitespace();
                    let pk = unhex(it.next().unwrap());
                    let msg = unhex(it.next().unwrap());
                    let sig = unhex(it.next().unwrap());
                    let want = it.next().unwrap() == "1";
                    let mut tr = [0u8; 64];
                    shake256(&[&pk], &mut tr);
                    let got = verify_internal::<$k, $l>(&pk, &tr, &sig, &[&msg[..]], &$params);
                    assert_eq!(got, want, "verify");
                }
            }
        };
    }

    acvp_tests!(
        acvp_keygen_44,
        acvp_siggen_44,
        acvp_sigver_44,
        4,
        4,
        P44,
        "../../testdata/mldsa44_keygen.kat",
        "../../testdata/mldsa44_siggen.kat",
        "../../testdata/mldsa44_sigver.kat"
    );
    acvp_tests!(
        acvp_keygen_65,
        acvp_siggen_65,
        acvp_sigver_65,
        6,
        5,
        P65,
        "../../testdata/mldsa65_keygen.kat",
        "../../testdata/mldsa65_siggen.kat",
        "../../testdata/mldsa65_sigver.kat"
    );
    acvp_tests!(
        acvp_keygen_87,
        acvp_siggen_87,
        acvp_sigver_87,
        8,
        7,
        P87,
        "../../testdata/mldsa87_keygen.kat",
        "../../testdata/mldsa87_siggen.kat",
        "../../testdata/mldsa87_sigver.kat"
    );

    // ACVP FIPS 204 sigGen vectors for the *external* interface, hedged
    // (`deterministic = false`, `signatureInterface = external`, pure, with a
    // non-empty context), from the same internalProjection.json: lines are
    // `sk rnd ctx msg sig`. The `acvp_tests!` sigGen vectors above are all
    // deterministic (`rnd = 0³²`) and drive `sign_internal` with a bare `M'`,
    // so neither the placement of `rnd` in `ρ'' = H(K ‖ rnd ‖ μ)` nor the
    // `0 ‖ |ctx| ‖ ctx ‖ M` framing was pinned by NIST vectors before.
    macro_rules! acvp_ext_tests {
        ($name:ident, $sk_ty:ty, $k:expr, $l:expr, $params:expr, $file:expr) => {
            #[test]
            fn $name() {
                let mut n = 0;
                for line in include_str!($file).lines() {
                    let mut it = line.split_whitespace();
                    let sk = unhex(it.next().unwrap());
                    let rnd: [u8; 32] = unhex(it.next().unwrap()).try_into().unwrap();
                    let ctx = unhex(it.next().unwrap());
                    let msg = unhex(it.next().unwrap());
                    let sig_exp = unhex(it.next().unwrap());
                    assert!(!ctx.is_empty() && ctx.len() <= 255);
                    // Hedged signing with the vector's `rnd`, through the
                    // crate's own M' framing.
                    let mut pfx = [0u8; 2];
                    let mut sig = alloc::vec![0u8; $params.sig];
                    sign_internal::<$k, $l>(
                        &sk,
                        &rnd,
                        &m_prime_parts(&mut pfx, &ctx, &msg),
                        &$params,
                        &mut sig,
                    )
                    .unwrap();
                    assert_eq!(sig, sig_exp, "hedged external signature");
                    // The public external verifier accepts it under exactly
                    // this (msg, ctx), with the public key derived from sk.
                    let pk = <$sk_ty>::from_bytes(&sk).unwrap().public_key();
                    assert!(pk.verify(&sig_exp, &msg, &ctx));
                    assert!(!pk.verify(&sig_exp, &msg, b""));
                    n += 1;
                }
                assert_eq!(n, 2, "every fixture line must run");
            }
        };
    }

    acvp_ext_tests!(
        acvp_siggen_ext_44,
        MlDsa44PrivateKey,
        4,
        4,
        P44,
        "../../testdata/mldsa44_siggen_ext.kat"
    );
    acvp_ext_tests!(
        acvp_siggen_ext_65,
        MlDsa65PrivateKey,
        6,
        5,
        P65,
        "../../testdata/mldsa65_siggen_ext.kat"
    );
    acvp_ext_tests!(
        acvp_siggen_ext_87,
        MlDsa87PrivateKey,
        8,
        7,
        P87,
        "../../testdata/mldsa87_siggen_ext.kat"
    );

    #[cfg(feature = "der")]
    #[test]
    fn spki_matches_openssl() {
        // OpenSSL 3.5 ML-DSA-65 public key for seed = 0³², as a PKIX SPKI.
        let expected = unhex(include_str!("../../testdata/mldsa65_openssl_spki.hex").trim());
        let (_sk, pk) = MlDsa65PrivateKey::from_seed(&[0u8; 32]);
        assert_eq!(pk.to_spki_der(), expected);
        // Round-trip through SPKI PEM.
        let parsed = MlDsa65PublicKey::from_spki_pem(&pk.to_spki_pem()).unwrap();
        assert_eq!(parsed, pk);
    }

    /// `from_spki_der` is as strict as `x509::pubkey` and the registry parser:
    /// NULL AlgorithmIdentifier parameters (LAMPS: MUST be absent), junk
    /// after the BIT STRING inside the SPKI, and junk after the SPKI are all
    /// rejected.
    #[cfg(feature = "der")]
    #[test]
    fn spki_noncanonical_rejected() {
        use crate::der::{encode_bit_string, encode_sequence, oid_tlv};
        let (_sk, pk) = MlDsa44PrivateKey::from_seed(&[7u8; 32]);
        let bits = encode_bit_string(pk.to_bytes());
        assert_eq!(
            MlDsa44PublicKey::from_spki_der(&pk.to_spki_der()).unwrap(),
            pk
        );

        let null_algid = encode_sequence(&[oid_tlv(OID_44), alloc::vec![0x05, 0x00]].concat());
        let der = encode_sequence(&[null_algid, bits.clone()].concat());
        assert!(MlDsa44PublicKey::from_spki_der(&der).is_err());

        let algid = encode_sequence(&oid_tlv(OID_44));
        let der = encode_sequence(&[algid, bits, alloc::vec![0x05, 0x00]].concat());
        assert!(MlDsa44PublicKey::from_spki_der(&der).is_err());

        let mut der = pk.to_spki_der();
        der.extend_from_slice(&[0x05, 0x00]);
        assert!(MlDsa44PublicKey::from_spki_der(&der).is_err());
    }

    /// `from_pkcs8_der` rejects NULL parameters, junk inside the
    /// `privateKey` OCTET STRING after the CHOICE, unknown trailing elements
    /// in the `PrivateKeyInfo`, and junk after it, while still accepting the
    /// RFC 5958 OPTIONAL `[0]` attributes / `[1]` publicKey.
    #[cfg(feature = "der")]
    #[test]
    fn pkcs8_noncanonical_rejected() {
        use crate::der::{encode_integer, encode_octet_string, encode_sequence, oid_tlv};
        let seed = [9u8; 32];
        let (sk, pk) = MlDsa44PrivateKey::from_seed(&seed);
        let mut choice = alloc::vec![0x80, 32];
        choice.extend_from_slice(&seed);
        let build = |params: &[u8], inner: &[u8], tail: &[u8]| {
            let algid = encode_sequence(&[oid_tlv(TEST_OID_44), params.to_vec()].concat());
            encode_sequence(
                &[
                    encode_integer(&[0]),
                    algid,
                    encode_octet_string(inner),
                    tail.to_vec(),
                ]
                .concat(),
            )
        };
        let ok = MlDsa44PrivateKey::from_pkcs8_der(&build(&[], &choice, &[])).unwrap();
        assert_eq!(ok.0, sk.0);

        // OPTIONAL [0] attributes + [1] publicKey still parse.
        let mut pkbits = alloc::vec![0x00];
        pkbits.extend_from_slice(pk.to_bytes());
        let tail = [&[0xa0, 0x00][..], &crate::der::encode_tlv(0x81, &pkbits)].concat();
        assert!(MlDsa44PrivateKey::from_pkcs8_der(&build(&[], &choice, &tail)).is_ok());

        assert!(MlDsa44PrivateKey::from_pkcs8_der(&build(&[0x05, 0x00], &choice, &[])).is_err());
        assert!(MlDsa44PrivateKey::from_pkcs8_der(&build(&[], &choice, &[0x05, 0x00])).is_err());
        let mut junk_choice = choice.clone();
        junk_choice.extend_from_slice(&[0x05, 0x00]);
        assert!(MlDsa44PrivateKey::from_pkcs8_der(&build(&[], &junk_choice, &[])).is_err());
        let mut der = build(&[], &choice, &[]);
        der.extend_from_slice(&[0x05, 0x00]);
        assert!(MlDsa44PrivateKey::from_pkcs8_der(&der).is_err());
    }

    /// The FIPS 204 *external* interface (`M' = 0 ‖ |ctx| ‖ ctx ‖ M`, and the
    /// hedged/deterministic `rnd`) against an independent implementation.
    /// The ACVP `sigGen` vectors above drive `sign_internal` with a bare `M'`,
    /// so they never exercise the context-string framing; a wrong prefix
    /// would still round-trip within this crate. These are OpenSSL 3.6
    /// ML-DSA-65 deterministic signatures for seed `0³²` over the message
    /// below, with and without a context string, so byte-equality with our
    /// `sign_deterministic` pins the framing and `verify` accepts theirs.
    #[test]
    fn external_interface_matches_openssl() {
        let msg = b"purecrypto ml-dsa external interface";
        let (sk, pk) = MlDsa65PrivateKey::from_seed(&[0u8; 32]);
        for (ctx, file) in [
            (
                &b"ctx-string-1"[..],
                include_str!("../../testdata/mldsa65_openssl_sig_ctx.hex"),
            ),
            (
                &b""[..],
                include_str!("../../testdata/mldsa65_openssl_sig_noctx.hex"),
            ),
        ] {
            let theirs = unhex(file.trim());
            assert_eq!(theirs.len(), P65.sig);
            assert!(
                pk.verify(&theirs, msg, ctx),
                "OpenSSL signature must verify"
            );
            assert!(!pk.verify(&theirs, msg, b"other"), "context is bound");
            let ours = sk.sign_deterministic(msg, ctx).unwrap();
            assert_eq!(&ours[..], &theirs[..], "deterministic signature bytes");
        }
    }

    /// The rejection-loop nonce never wraps: the last attempt whose nonces
    /// `κ..κ+L-1` all fit in a `u16` is allowed, the one after is refused
    /// (previously `kappa += L` panicked in debug / wrapped in release).
    #[test]
    fn next_kappa_stops_before_u16_wrap() {
        for l in [4usize, 5, 7] {
            let l16 = l as u16;
            assert_eq!(next_kappa(0, l), Some(l16));
            // Last valid base: κ + l - 1 == u16::MAX.
            let last = u16::MAX - (l16 - 1);
            assert_eq!(next_kappa(last - l16, l), Some(last));
            assert_eq!(next_kappa(last, l), None);
            assert_eq!(next_kappa(last - l16 + 1, l), None);
            assert_eq!(next_kappa(u16::MAX, l), None);
            // Walking from 0 terminates without wrapping.
            let (mut k, mut steps) = (0u16, 0u32);
            while let Some(n) = next_kappa(k, l) {
                assert!(n > k);
                k = n;
                steps += 1;
            }
            assert_eq!(steps, (u16::MAX as u32 + 1) / l as u32 - 1);
        }
    }

    #[test]
    fn roundtrip_and_reject() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mldsa", b"nonce", &[]);
        let (sk, pk) = MlDsa65PrivateKey::generate(&mut rng);
        let sig = sk.sign(&mut rng, b"hello purecrypto", b"ctx").unwrap();
        assert!(pk.verify(&sig, b"hello purecrypto", b"ctx"));
        // Wrong message, wrong context, and a tampered signature all fail.
        assert!(!pk.verify(&sig, b"other", b"ctx"));
        assert!(!pk.verify(&sig, b"hello purecrypto", b"other"));
        let mut bad = sig;
        *bad.last_mut().unwrap() ^= 1;
        assert!(!pk.verify(&bad, b"hello purecrypto", b"ctx"));

        // Deterministic signing is reproducible and verifies.
        let d1 = sk.sign_deterministic(b"abc", b"").unwrap();
        let d2 = sk.sign_deterministic(b"abc", b"").unwrap();
        assert_eq!(d1, d2);
        assert!(pk.verify(&d1, b"abc", b""));
    }

    /// ML-DSA-44 OID, for hand-building PKCS#8 CHOICE alternatives in tests.
    #[cfg(feature = "der")]
    const TEST_OID_44: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 17];

    /// Wraps an already-encoded `privateKey` CHOICE body in a PKCS#8
    /// `PrivateKeyInfo` carrying the ML-DSA-44 OID.
    #[cfg(feature = "der")]
    fn wrap_pkcs8_44(inner: &[u8]) -> Vec<u8> {
        use crate::der::{encode_integer, encode_octet_string, encode_sequence, oid_tlv};
        let algid = encode_sequence(&oid_tlv(TEST_OID_44));
        encode_sequence(&[encode_integer(&[0]), algid, encode_octet_string(inner)].concat())
    }

    /// Returns the first byte of the `privateKey` OCTET STRING content (the
    /// inner CHOICE tag) of a PKCS#8 DER.
    #[cfg(feature = "der")]
    fn inner_tag(der: &[u8]) -> u8 {
        use crate::der::Reader;
        let mut r = Reader::new(der);
        let mut seq = r.read_sequence().unwrap();
        seq.read_integer_bytes().unwrap();
        seq.read_sequence().unwrap();
        seq.read_octet_string().unwrap()[0]
    }

    /// A generated key retains its seed and emits the LAMPS `both` form; an
    /// expanded-only import emits `expandedKey`. Both round-trip and re-emit
    /// identically.
    #[cfg(feature = "der")]
    #[test]
    fn pkcs8_emits_both_or_expandedkey_and_roundtrips() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mldsa-pkcs8", b"nonce", &[]);
        let (sk, pk) = MlDsa44PrivateKey::generate(&mut rng);

        // Generated -> both (inner SEQUENCE, tag 0x30).
        let der_both = sk.to_pkcs8_der();
        assert_eq!(inner_tag(&der_both), 0x30);
        let back = MlDsa44PrivateKey::from_pkcs8_der(&der_both).unwrap();
        assert_eq!(
            back.to_pkcs8_der(),
            der_both,
            "both must re-emit identically"
        );
        let sig = back.sign_deterministic(b"m", b"").unwrap();
        assert!(pk.verify(&sig, b"m", b""));

        // from_bytes drops the seed -> expandedKey (inner OCTET STRING, tag 0x04),
        // shorter than the both form.
        let imported = MlDsa44PrivateKey::from_bytes(sk.to_bytes()).unwrap();
        let der_exp = imported.to_pkcs8_der();
        assert_eq!(inner_tag(&der_exp), 0x04);
        assert!(der_exp.len() < der_both.len());
        let back2 = MlDsa44PrivateKey::from_pkcs8_der(&der_exp).unwrap();
        assert_eq!(back2.to_bytes(), sk.to_bytes());
        assert_eq!(back2.to_pkcs8_der(), der_exp);
    }

    /// The decoder accepts the seed-only `[0]` form and the legacy untagged
    /// raw-expanded form, and rejects a `both` whose seed and expandedKey
    /// disagree.
    #[cfg(feature = "der")]
    #[test]
    fn pkcs8_accepts_seed_and_legacy_rejects_inconsistent_both() {
        use crate::der::{encode_octet_string, encode_sequence};
        let mut rng = HmacDrbg::<Sha256>::new(b"mldsa-forms", b"nonce", &[]);
        let mut seed = [0u8; SEED_SIZE];
        rng.fill_bytes(&mut seed);
        let (sk, _pk) = MlDsa44PrivateKey::from_seed(&seed);
        let expanded = sk.to_bytes().to_vec();

        // seed ::= [0] IMPLICIT OCTET STRING (SIZE (32)) — tag 0x80.
        let mut seed_inner = alloc::vec![0x80u8, SEED_SIZE as u8];
        seed_inner.extend_from_slice(&seed);
        let from_seed_form =
            MlDsa44PrivateKey::from_pkcs8_der(&wrap_pkcs8_44(&seed_inner)).unwrap();
        assert_eq!(from_seed_form.to_bytes(), expanded.as_slice());
        // A key decoded from the seed knows its seed, so it re-emits `both`.
        assert_eq!(inner_tag(&from_seed_form.to_pkcs8_der()), 0x30);

        // Legacy: the privateKey OCTET STRING content is the raw expanded key
        // with no inner CHOICE tag.
        let legacy = wrap_pkcs8_44(&expanded);
        // (sanity: this is shaped like the pre-fix encoder's output)
        let mut probe = crate::der::Reader::new(&legacy);
        let mut s = probe.read_sequence().unwrap();
        s.read_integer_bytes().unwrap();
        s.read_sequence().unwrap();
        assert_eq!(s.read_octet_string().unwrap().len(), expanded.len());
        let from_legacy = MlDsa44PrivateKey::from_pkcs8_der(&legacy).unwrap();
        assert_eq!(from_legacy.to_bytes(), expanded.as_slice());

        // both with a tampered expandedKey must be rejected.
        let mut bad_expanded = expanded.clone();
        bad_expanded[0] ^= 1;
        let both_inner = encode_sequence(
            &[
                encode_octet_string(&seed),
                encode_octet_string(&bad_expanded),
            ]
            .concat(),
        );
        match MlDsa44PrivateKey::from_pkcs8_der(&wrap_pkcs8_44(&both_inner)) {
            Err(Error::Malformed) => {}
            other => panic!("expected Malformed, got {:?}", other.err()),
        }
    }

    /// Byte-for-byte interop with OpenSSL 3.5's default `seed-priv` output: load
    /// a real OpenSSL ML-DSA-44 key, re-emit identical bytes, and sign with it.
    #[cfg(feature = "der")]
    #[test]
    fn pkcs8_matches_openssl_seed_priv() {
        let der = unhex(include_str!("../../testdata/mldsa44_openssl_pkcs8.hex").trim());
        let sk = MlDsa44PrivateKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(inner_tag(&der), 0x30, "OpenSSL default is the both form");
        assert_eq!(
            sk.to_pkcs8_der(),
            der,
            "must re-emit OpenSSL's bytes verbatim"
        );
        let pk = sk.public_key();
        let sig = sk.sign_deterministic(b"interop", b"").unwrap();
        assert!(pk.verify(&sig, b"interop", b""));
    }

    /// `from_bytes` must reject a buffer whose length is correct but whose
    /// `s1` group decodes to an out-of-range coefficient (would otherwise
    /// trigger a panic on the first `sign` via `expect("valid sk")`).
    #[test]
    fn from_bytes_rejects_out_of_range_coefficient() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mldsa-fb", b"nonce", &[]);
        let (sk, _pk) = MlDsa65PrivateKey::generate(&mut rng);
        let mut bad = sk.to_bytes().to_vec();
        // For ML-DSA-65, eta = 4, so the η byte region starts at offset 128
        // and uses 4 bits per coefficient. Stuffing the first eta nibble
        // with 0xFF makes both 4-bit groups decode to 15 — outside [-4, 4]
        // — so unpack_eta4's MSB-mask check rejects it.
        bad[128] = 0xFF;
        match MlDsa65PrivateKey::from_bytes(&bad) {
            Err(Error::InvalidCoefficient) => {}
            other => panic!("expected InvalidCoefficient, got {:?}", other.err()),
        }
        // And the eta-2 path (ML-DSA-44, 3 bits per coefficient): a 3-bit
        // group of 0b101 = 5 is outside [-2, 2] and must be rejected.
        let (sk44, _) = MlDsa44PrivateKey::generate(&mut rng);
        let mut bad44 = sk44.to_bytes().to_vec();
        bad44[128] = 0xFF; // every 3-bit group in the first byte ≥ 5
        match MlDsa44PrivateKey::from_bytes(&bad44) {
            Err(Error::InvalidCoefficient) => {}
            other => panic!("expected InvalidCoefficient, got {:?}", other.err()),
        }
        // Length check still triggers when the buffer is truncated.
        let short = sk.to_bytes()[..sk.to_bytes().len() - 1].to_vec();
        match MlDsa65PrivateKey::from_bytes(&short) {
            Err(Error::InvalidLength) => {}
            other => panic!("expected InvalidLength, got {:?}", other.err()),
        }
    }

    /// Branch-free `vec_inf_norm` must scan the whole vector and pick up the
    /// global max regardless of where it sits. Includes a coefficient near
    /// `Q` (whose centered inf-norm is *small*) followed by a numerically
    /// larger value later — a fold that stopped after the first "big" raw
    /// coefficient would miss the real maximum.
    #[test]
    fn vec_inf_norm_correct_across_array() {
        use super::field::{Poly, Q};
        let mut p = Poly::zero();
        // Raw value near Q has inf_norm = 5 (the small side).
        p.c[0] = Q - 5;
        // Middle holds the true max under inf_norm semantics.
        p.c[100] = 1000;
        // Trailing decoy with a smaller inf-norm.
        p.c[N - 1] = 7;
        assert_eq!(super::vec_inf_norm(&[p]), 1000);

        // True max strictly at the end of the vector.
        let mut q = Poly::zero();
        q.c[0] = 500;
        q.c[N - 1] = Q / 2;
        let got = super::vec_inf_norm(&[q]);
        // inf_norm(Q/2) = min(Q/2, Q - Q/2) = Q/2 (since Q is odd, Q-Q/2 = Q/2+1)
        assert_eq!(got, Q / 2);
        assert!(got > 500);
    }

    /// `count_ones` over a polynomial where the only non-zero coefficient is
    /// at the very end exercises the no-early-exit accumulator: a branch-free
    /// rewrite that mistakenly stopped on the first match would miss it.
    #[test]
    fn count_ones_visits_full_polynomial() {
        use super::field::Poly;
        let mut p = Poly::zero();
        p.c[N - 1] = 1;
        p.c[0] = 1;
        let v = [p];
        assert_eq!(super::count_ones(&v), 2);

        // Zero polynomial: zero.
        let z = [Poly::zero()];
        assert_eq!(super::count_ones(&z), 0);

        // Mixed across multiple polynomials.
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        for c in &mut a.c[..5] {
            *c = 1;
        }
        for i in 0..3 {
            b.c[N - 1 - i] = 7;
        }
        assert_eq!(super::count_ones(&[a, b]), 5 + 3);
    }

    /// `vec_inf_norm_signed` over an `[i32; N]` row where the absolute peak
    /// is at the end (and a small but earlier value would have set `m`
    /// under the old early-exit).
    #[test]
    fn vec_inf_norm_signed_no_early_exit() {
        let mut row = [0i32; N];
        row[10] = -5;
        row[N - 1] = -12345;
        let v = [row];
        assert_eq!(super::vec_inf_norm_signed(&v), 12345);
    }

    /// `inf_norm` agreement: branch-free path must match the spec
    /// (`min(a, q-a)`) on a sweep of edge cases.
    #[test]
    fn inf_norm_branch_free_matches_spec() {
        use super::field::{Q, Q_MINUS_1_DIV2};
        use super::reduce::inf_norm;
        for a in [
            0u32,
            1,
            Q_MINUS_1_DIV2 - 1,
            Q_MINUS_1_DIV2,
            Q_MINUS_1_DIV2 + 1,
            Q - 2,
            Q - 1,
        ] {
            let want = if a <= Q_MINUS_1_DIV2 { a } else { Q - a };
            assert_eq!(inf_norm(a), want, "inf_norm({})", a);
        }
    }

    /// Offset of the hint region (`ω` position bytes ‖ `k` running counts)
    /// inside an ML-DSA-44 signature.
    const HINT_44: usize = P44.sig - (P44.omega + 4);

    /// Deterministically signs messages until one yields a hint encoding
    /// with at least two positions in the first polynomial and fewer than
    /// `ω` positions in total, so every malformation below is constructible.
    fn sig_with_hint_room(sk: &MlDsa44PrivateKey) -> (Vec<u8>, [u8; P44.sig]) {
        for i in 0u8..=255 {
            let msg = alloc::vec![i; 8];
            let sig = sk.sign_deterministic(&msg, b"").unwrap();
            let h = &sig[HINT_44..];
            let count0 = h[P44.omega] as usize;
            let total = h[P44.omega + 3] as usize;
            if count0 >= 2 && total < P44.omega {
                return (msg, sig);
            }
        }
        panic!("no signature with hint room");
    }

    /// Every malformed hint encoding FIPS 204 Algorithm 21 rejects — a
    /// duplicated position, positions out of order, a non-zero padding byte,
    /// a running count above `ω`, and a running count that decreases across
    /// polynomials — must make verification fail (each is a distinct
    /// encoding of the same hint vector, so accepting one would make the
    /// signature malleable).
    #[test]
    fn verify_rejects_malformed_hint_encodings() {
        let (sk, pk) = MlDsa44PrivateKey::from_seed(&[5u8; SEED_SIZE]);
        let (msg, sig) = sig_with_hint_room(&sk);
        assert!(pk.verify(&sig, &msg, b""));
        let omega = P44.omega;
        let total = sig[HINT_44 + omega + 3] as usize;

        let mut dup = sig;
        dup[HINT_44 + 1] = dup[HINT_44];
        assert!(!pk.verify(&dup, &msg, b""), "duplicate position");

        let mut dec = sig;
        dec.swap(HINT_44, HINT_44 + 1);
        assert!(!pk.verify(&dec, &msg, b""), "decreasing positions");

        let mut pad = sig;
        pad[HINT_44 + total] = 1;
        assert!(!pk.verify(&pad, &msg, b""), "non-zero padding byte");

        let mut big = sig;
        big[HINT_44 + omega + 3] = (omega + 1) as u8;
        assert!(!pk.verify(&big, &msg, b""), "count byte = ω + 1");

        let mut down = sig;
        down[HINT_44 + omega + 1] = down[HINT_44 + omega] - 1;
        assert!(
            !pk.verify(&down, &msg, b""),
            "count decreasing across polys"
        );
    }

    /// Table test for the hint decoder itself (ML-DSA-44 shape, `ω = 80`,
    /// `k = 4`): the accepted encodings and each rejection rule.
    #[test]
    fn unpack_hint_table() {
        const OMEGA: usize = 80;
        const K: usize = 4;
        fn enc(pos: &[u8], counts: [u8; K]) -> [u8; OMEGA + K] {
            let mut b = [0u8; OMEGA + K];
            b[..pos.len()].copy_from_slice(pos);
            b[OMEGA..].copy_from_slice(&counts);
            b
        }
        fn run(b: &[u8]) -> Option<[Poly; K]> {
            let mut h = [Poly::zero(); K];
            unpack_hint(b, &mut h, OMEGA).then_some(h)
        }

        // Valid: poly 0 = {3, 7}, poly 2 = {0, 255}; polys 1 and 3 empty.
        let h = run(&enc(&[3, 7, 0, 255], [2, 2, 4, 4])).expect("valid hint");
        assert_eq!(h[0].c[3], 1);
        assert_eq!(h[0].c[7], 1);
        assert_eq!(h[2].c[0], 1);
        assert_eq!(h[2].c[255], 1);
        assert_eq!(count_ones(&h), 4);
        // No hint at all.
        assert!(run(&enc(&[], [0; K])).is_some());
        // Exactly ω positions (no padding bytes left).
        let full: Vec<u8> = (0..OMEGA as u8).collect();
        assert!(run(&enc(&full, [OMEGA as u8; K])).is_some());

        // Duplicate index.
        assert!(run(&enc(&[3, 3], [2, 2, 2, 2])).is_none());
        // Decreasing indices.
        assert!(run(&enc(&[7, 3], [2, 2, 2, 2])).is_none());
        // Non-zero byte in the padding after the last position.
        let mut b = enc(&[3, 7], [2, 2, 2, 2]);
        b[2] = 9;
        assert!(run(&b).is_none());
        let mut b = enc(&[3, 7], [2, 2, 2, 2]);
        b[OMEGA - 1] = 1;
        assert!(run(&b).is_none());
        // Running count above ω.
        assert!(run(&enc(&[], [0, 0, 0, OMEGA as u8 + 1])).is_none());
        // Running count decreasing across polynomials.
        assert!(run(&enc(&[3, 7], [2, 1, 2, 2])).is_none());
        assert!(run(&enc(&[3, 7], [2, 2, 2, 0])).is_none());
    }

    /// `‖z‖∞ ≥ γ₁ − β` is rejected at the boundary itself (FIPS 204
    /// Algorithm 8 line 23), for both signs of the coefficient.
    #[test]
    fn verify_rejects_z_at_norm_bound() {
        use super::field::Q;
        let (sk, pk) = MlDsa44PrivateKey::from_seed(&[7u8; SEED_SIZE]);
        let msg = b"z-bound";
        let sig = sk.sign_deterministic(msg, b"").unwrap();
        assert!(pk.verify(&sig, msg, b""));

        let bound = P44.gamma1 - P44.beta;
        let z0 = P44.ctilde..P44.ctilde + P44.z_bytes();
        let mut z = unpack_z17(&sig[z0.clone()]);
        assert!(vec_inf_norm(core::slice::from_ref(&z)) < bound);

        for v in [bound, Q - bound] {
            z.c[0] = v;
            let mut s = sig;
            pack_z17(&z, &mut s[z0.clone()]);
            let back = unpack_z17(&s[z0.clone()]);
            assert_eq!(vec_inf_norm(core::slice::from_ref(&back)), bound);
            assert!(!pk.verify(&s, msg, b""), "z coefficient at ±(γ₁ − β)");
        }
    }

    /// The context string is at most 255 bytes: 255 is accepted by both
    /// roles, 256 is refused by the signers and fails verification.
    #[test]
    fn context_longer_than_255_is_rejected() {
        let (sk, pk) = MlDsa44PrivateKey::from_seed(&[9u8; SEED_SIZE]);
        let ctx255 = [0x41u8; 255];
        let ctx256 = [0x41u8; 256];
        let sig = sk
            .sign_deterministic(b"m", &ctx255)
            .expect("255-byte context is the maximum");
        assert!(pk.verify(&sig, b"m", &ctx255));

        assert!(matches!(
            sk.sign_deterministic(b"m", &ctx256),
            Err(Error::ContextTooLong)
        ));
        let mut rng = HmacDrbg::<Sha256>::new(b"mldsa-ctx", b"nonce", &[]);
        assert!(matches!(
            sk.sign(&mut rng, b"m", &ctx256),
            Err(Error::ContextTooLong)
        ));
        assert!(!pk.verify(&sig, b"m", &ctx256));
    }
}

#[cfg(test)]
mod nobuf_tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    /// Keygen, sign and verify with no allocator: every ML-DSA length is fixed
    /// by the parameter set, so the keys and the signature are plain arrays.
    #[test]
    fn sign_verify_roundtrip_no_alloc() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mldsa-nobuf", b"nonce", &[]);
        let (sk, pk) = MlDsa44PrivateKey::generate(&mut rng);
        let sig = sk.sign(&mut rng, b"firmware", b"").expect("sign");
        assert_eq!(sig.len(), P44.sig);
        assert!(pk.verify(&sig, b"firmware", b""));
        assert!(!pk.verify(&sig, b"other", b""));
    }

    /// Deterministic signing is reproducible and independent of the RNG.
    #[test]
    fn deterministic_sign_is_stable_no_alloc() {
        let seed = [3u8; SEED_SIZE];
        let (sk, pk) = MlDsa44PrivateKey::from_seed(&seed);
        let a = sk.sign_deterministic(b"msg", b"ctx").expect("sign");
        let b = sk.sign_deterministic(b"msg", b"ctx").expect("sign");
        assert_eq!(a, b);
        assert!(pk.verify(&a, b"msg", b"ctx"));
        // The context is bound into the signature.
        assert!(!pk.verify(&a, b"msg", b"other"));
    }

    /// Keys round-trip through their fixed-size encodings.
    #[test]
    fn key_encoding_roundtrip_no_alloc() {
        let seed = [9u8; SEED_SIZE];
        let (sk, pk) = MlDsa65PrivateKey::from_seed(&seed);
        assert_eq!(pk.to_bytes().len(), P65.pubkey);
        assert_eq!(sk.to_bytes().len(), P65.privkey);
        let pk2 = MlDsa65PublicKey::from_bytes(pk.to_bytes()).expect("pk");
        assert_eq!(pk2.to_bytes(), pk.to_bytes());
        let sk2 = MlDsa65PrivateKey::from_bytes(sk.to_bytes()).expect("sk");
        assert_eq!(sk2.public_key().to_bytes(), pk.to_bytes());
        // Wrong length is rejected.
        assert!(MlDsa65PublicKey::from_bytes(&pk.to_bytes()[..10]).is_err());
    }
}
