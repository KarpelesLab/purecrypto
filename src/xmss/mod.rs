//! XMSS / XMSS^MT stateful hash-based signatures (RFC 8391, NIST SP 800-208).
//!
//! XMSS is a stateful hash-based signature scheme: each signature consumes one
//! WOTS+ one-time key, indexed by a leaf counter `idx` carried *inside* the
//! private key. The scheme is built entirely from this crate's hash primitives
//! (SHA-256 / SHAKE) and needs `alloc` only for the multi-kilobyte signatures.
//!
//! # Statefulness — read this before using the signing API
//!
//! **The private key is single-use per index, and reusing an index destroys
//! all security.** Two distinct messages signed from the same `idx` let an
//! attacker forge signatures. To use XMSS safely you MUST:
//!
//! - **Persist the serialized key after *every* [`sign`][XmssPrivateKey::sign]**
//!   — `sign` takes `&mut self`, advances `idx`, and the new `idx` must reach
//!   stable storage *before* the produced signature is released. Serialize with
//!   [`to_bytes`][XmssPrivateKey::to_bytes] and write it out on each signature.
//! - **Never sign twice from the same `idx`.** Do not roll the index back, do
//!   not restore an old serialized copy and keep signing, and do not run two
//!   signers from the same key file.
//! - **Never clone a key and sign from both copies.** This type is deliberately
//!   *not* [`Clone`]; copying the secret material and signing from each copy
//!   reuses indices. Keep exactly one live signer per key.
//! - **Handle exhaustion.** After `2^h` signatures the key is spent;
//!   [`sign`][XmssPrivateKey::sign] returns [`Error::KeyExhausted`] rather than
//!   reusing the final index. Check [`remaining`][XmssPrivateKey::remaining].
//!
//! Secret material is wiped on drop.
//!
//! # Example
//!
//! ```
//! # #[cfg(all(feature = "xmss", feature = "alloc"))] {
//! use purecrypto::xmss::{XmssParamSet, XmssPrivateKey};
//! use purecrypto::rng::HmacDrbg;
//! use purecrypto::hash::Sha256;
//!
//! let mut rng = HmacDrbg::<Sha256>::new(b"seed", b"nonce", &[]);
//! let mut sk = XmssPrivateKey::generate(XmssParamSet::Sha2_10_256, &mut rng);
//! let pk = sk.public_key();
//!
//! let sig = sk.sign(b"hello").unwrap();
//! // Persist sk.to_bytes() here, before using `sig`.
//! assert!(pk.verify(b"hello", &sig));
//! # }
//! ```
#![cfg_attr(
    not(feature = "alloc"),
    doc = "",
    doc = "[XmssPrivateKey::sign]: crate#no_std",
    doc = "[XmssPrivateKey::to_bytes]: crate#no_std",
    doc = "[XmssPrivateKey::remaining]: crate#no_std"
)]
// The tree routines thread params, seeds, addresses, and several buffers
// explicitly, as faithful ports of the reference C.
#![allow(clippy::too_many_arguments)]

mod adrs;
mod hash;
#[cfg(feature = "key")]
mod key_impl;
mod params;

use adrs::{Adrs, AdrsType};
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use params::{MAX_N, MAX_WOTS_LEN, Params};

pub use params::{XmssMtParamSet, XmssParamSet};

use crate::ct::ConstantTimeEq;
use crate::hash::Sha256;
#[cfg(feature = "alloc")]
use crate::rng::{CryptoRng, RngCore};

/// Errors from XMSS / XMSS^MT operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key or signature had the wrong length, a serialized key was for a
    /// different parameter set, or a private key's stored root is not the one
    /// its seeds derive (the key file was damaged or modified).
    InvalidKey,
    /// The signing key has no one-time keys left (`idx` reached `2^h`). The key
    /// MUST NOT be used again; signing was refused rather than reuse an index.
    KeyExhausted,
}

// ---------------------------------------------------------------------------
// WOTS+ (RFC 8391 §3)
// ---------------------------------------------------------------------------

/// Derives the `len` WOTS+ secret chain starts from `SK_SEED` via `PRF_keygen`
/// (SP 800-208), writing `len·n` bytes into `out`. Mirrors `expand_seed`.
#[cfg(feature = "alloc")]
fn wots_expand_seed(p: &Params, sk_seed: &[u8], pub_seed: &[u8], addr: &mut Adrs, out: &mut [u8]) {
    // The `wots_len` (~67) PRF_keygen calls are mutually independent, so on
    // x86_64 / aarch64 (SHA-256 sets) derive them several at a time through
    // the multi-buffer SHA-256 kernel — this is on the hot keygen/tree-build
    // path.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if wots_mb::eligible(p) {
        wots_mb::expand_seed(p, sk_seed, pub_seed, addr, out);
        return;
    }
    wots_expand_seed_scalar(p, sk_seed, pub_seed, addr, out);
}

/// Scalar reference path for [`wots_expand_seed`]: one `PRF_keygen` per chain.
#[cfg(feature = "alloc")]
fn wots_expand_seed_scalar(
    p: &Params,
    sk_seed: &[u8],
    pub_seed: &[u8],
    addr: &mut Adrs,
    out: &mut [u8],
) {
    let n = p.n;
    addr.set_hash(0);
    addr.set_key_and_mask(0);
    // Input to PRF_keygen is PUB_SEED ‖ ADRS (n + 32 bytes).
    let mut buf = [0u8; MAX_N + 32];
    buf[..n].copy_from_slice(&pub_seed[..n]);
    for i in 0..p.wots_len {
        addr.set_chain(i as u32);
        buf[n..n + 32].copy_from_slice(&addr.to_bytes());
        hash::prf_keygen(p, sk_seed, &buf[..n + 32], &mut out[i * n..i * n + n]);
    }
}

/// WOTS+ chaining function (RFC 8391 §3.1.2): apply `F` `steps` times starting
/// from chain position `start`, keying `F` and its bitmask from `PUB_SEED`.
fn wots_chain(
    p: &Params,
    pub_seed: &[u8],
    inout: &mut [u8],
    start: u32,
    steps: u32,
    addr: &mut Adrs,
) {
    let n = p.n;
    let end = (start + steps).min(p.wots_w);
    // PUB_SEED is fixed across the whole chain, so precompute the PRF midstate
    // once and clone it per call (see `hash::prf_base`).
    let base = hash::prf_base(p, pub_seed);
    let mut masked = [0u8; MAX_N];
    for i in start..end {
        addr.set_hash(i);
        // KEY = PRF(PUB_SEED, ADRS@keyAndMask=0); BM = PRF(.. keyAndMask=1).
        let mut key = [0u8; MAX_N];
        let mut bm = [0u8; MAX_N];
        addr.set_key_and_mask(0);
        hash::prf_with(p, &base, pub_seed, &addr.to_bytes(), &mut key);
        addr.set_key_and_mask(1);
        hash::prf_with(p, &base, pub_seed, &addr.to_bytes(), &mut bm);
        for j in 0..n {
            masked[j] = inout[j] ^ bm[j];
        }
        hash::f(p, &key, &masked, inout);
    }
    // The bitmask is public, so `masked` gives away the chain value one step
    // below the output, which when signing is secret. (Once per chain, not per
    // step: verification runs through here too.)
    wipe(&mut masked);
}

/// Advances every WOTS+ chain `i` of `vals` (`wots_len` values of `n` bytes,
/// in place) from position `pos[i]` to `end[i]` (`end[i] <= w − 1`; chains
/// with `pos >= end` are left untouched). `addr` is OTS-typed with the
/// layer/tree/OTS fields set; chain, hash and keyAndMask are set per step.
/// Chain positions are public (the base-`w` digits of the published
/// signature's message digest).
///
/// The chains are mutually independent, so on x86_64 / aarch64 (SHA-256
/// sets) they run in lockstep through the multi-buffer SHA-256 kernel — this
/// dominates keygen, tree building, signing and verification. Byte-identical
/// to the scalar [`wots_chain`] loop (pinned by differential tests).
fn wots_chains(
    p: &Params,
    pub_seed: &[u8],
    addr: &mut Adrs,
    vals: &mut [u8],
    pos: &[u32],
    end: &[u32],
) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if wots_mb::eligible(p) {
        wots_mb::chains(p, pub_seed, addr, vals, pos, end);
        return;
    }
    let n = p.n;
    for i in 0..p.wots_len {
        addr.set_chain(i as u32);
        wots_chain(
            p,
            pub_seed,
            &mut vals[i * n..i * n + n],
            pos[i],
            end[i].saturating_sub(pos[i]),
            addr,
        );
    }
}

/// Chain position `0` for every chain (full-chain start).
#[cfg(feature = "alloc")]
const CHAIN_START: [u32; MAX_WOTS_LEN] = [0; MAX_WOTS_LEN];

/// WOTS+ public key generation (RFC 8391 §3.1.4): full chains over the secret.
#[cfg(feature = "alloc")]
fn wots_pkgen(p: &Params, sk_seed: &[u8], pub_seed: &[u8], addr: &mut Adrs, pk: &mut [u8]) {
    wots_expand_seed(p, sk_seed, pub_seed, addr, pk);
    let end = [p.wots_w - 1; MAX_WOTS_LEN];
    wots_chains(
        p,
        pub_seed,
        addr,
        pk,
        &CHAIN_START[..p.wots_len],
        &end[..p.wots_len],
    );
}

/// Multi-buffer WOTS+ evaluation: independent chains hashed in lockstep
/// through a SHA-256 kernel — the AVX2 / AVX-512 multi-buffer kernels on
/// x86_64, and otherwise (aarch64) four single-stream compressions issued
/// back-to-back, which the out-of-order core overlaps (measured on Apple
/// M-series: 51.6 → 22.9 ns per hardware SHA-256 compression). Produces
/// byte-identical output to the scalar [`wots_chain`] / `wots_expand_seed`
/// loops (pinned by differential tests); used only for the SHA-256 `n = 32`
/// sets, where `F`/`PRF` are exactly two 64-byte blocks of a 96-byte message.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod wots_mb {
    use super::Adrs;
    use super::params::{HashFamily, Params};
    use crate::hash::sha256::{H256, compress256_soft};

    /// Lanes of the lockstep (non-SIMD) kernel.
    pub(super) const LOCKSTEP: usize = 4;

    /// An `L`-lane SHA-256 kernel: compresses `blocks[l]` into `states[l]` for
    /// every `l < lanes` (the SIMD kernels process all `L` lanes regardless).
    pub(super) type Sha256Kernel<const L: usize> = fn(&mut [[u32; 8]; L], &[[u8; 64]; L], usize);

    pub(super) fn lockstep256<const L: usize>(
        states: &mut [[u32; 8]; L],
        blocks: &[[u8; 64]; L],
        lanes: usize,
    ) {
        for (s, b) in states.iter_mut().zip(blocks).take(lanes) {
            crate::hash::sha256::compress256(s, b);
        }
    }

    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    fn sha256_x8(
        states: &mut [[u32; 8]; crate::hash::sha256_mb::LANES],
        blocks: &[[u8; 64]; crate::hash::sha256_mb::LANES],
        _lanes: usize,
    ) {
        crate::hash::sha256_mb::compress8(states, blocks);
    }

    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    fn sha256_x16(
        states: &mut [[u32; 8]; crate::hash::sha256_mb::LANES16],
        blocks: &[[u8; 64]; crate::hash::sha256_mb::LANES16],
        _lanes: usize,
    ) {
        crate::hash::sha256_mb::compress16(states, blocks);
    }

    /// Expands to `$f::<L>($args…, kernel)` with the widest available
    /// SHA-256 kernel: 16 lanes on AVX-512, 8 on AVX2, else the lockstep
    /// kernel. Must be the tail expression of a function returning what `$f`
    /// returns.
    macro_rules! sha256_dispatch {
        ($f:ident($($a:expr),* $(,)?)) => {{
            #[cfg(all(feature = "std", target_arch = "x86_64"))]
            {
                if crate::hash::sha256_mb::supported16() {
                    return $f::<{ crate::hash::sha256_mb::LANES16 }>($($a,)* sha256_x16);
                }
                if crate::hash::sha256_mb::supported() {
                    return $f::<{ crate::hash::sha256_mb::LANES }>($($a,)* sha256_x8);
                }
            }
            $f::<LOCKSTEP>($($a,)* lockstep256::<LOCKSTEP>)
        }};
    }

    const N: usize = 32;

    /// The batcher handles only the SHA-256, `n = 32`, `padding_len = 32` sets,
    /// where `pad‖key` is exactly one block and `F`/`PRF` are 96-byte messages.
    pub(super) fn eligible(p: &Params) -> bool {
        matches!(p.family, HashFamily::Sha2_256) && p.n == N && p.padding_len == N
    }

    /// Second block of a 96-byte (2-block) SHA-256 message: `data ‖ 0x80 ‖
    /// 0…0 ‖ len`, with `len = 768` bits.
    #[inline]
    fn block1_96(data: &[u8; N]) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..N].copy_from_slice(data);
        b[N] = 0x80;
        b[56..64].copy_from_slice(&768u64.to_be_bytes());
        b
    }

    /// Big-endian serialization of a SHA-256 state into its 32-byte digest.
    #[inline]
    fn state_be(s: &[u32; 8]) -> [u8; N] {
        let mut o = [0u8; N];
        for (i, w) in s.iter().enumerate() {
            o[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        o
    }

    /// PRF shared block 0 = `toByte(3, 32) ‖ PUB_SEED` → a single midstate
    /// reused for every key/bitmask PRF (PUB_SEED is constant).
    fn prf_midstate(pub_seed: &[u8]) -> [u32; 8] {
        let mut b0 = [0u8; 64];
        b0[31] = 3;
        b0[32..64].copy_from_slice(&pub_seed[..N]);
        let mut mid = H256;
        compress256_soft(&mut mid, &b0);
        mid
    }

    /// [`super::wots_chains`] through the SHA-256 kernel.
    pub(super) fn chains(
        p: &Params,
        pub_seed: &[u8],
        base: &Adrs,
        vals: &mut [u8],
        pos: &[u32],
        end: &[u32],
    ) {
        sha256_dispatch!(chains_n(p, pub_seed, base, vals, pos, end))
    }

    /// Advances chain `c` (the value at `vals[c·N..]`, `c < wots_len`) from
    /// position `pos[c]` to `end[c]` in place, `L` chains in lockstep: per
    /// step, the key and bitmask PRFs (one block each on the PRF midstate),
    /// then `F(KEY, inout ⊕ BM) = SHA-256(toByte(0,32) ‖ KEY ‖ masked)` (two
    /// blocks) — four kernel calls per step.
    ///
    /// Lanes are refilled as chains finish, so the kernel runs with every
    /// lane active until the last `L − 1` chains drain — the total work is
    /// `⌈Σ steps / L⌉` kernel calls rather than `Σ max-of-group`. Chain
    /// positions are public, so the scheduling may depend on them.
    pub(super) fn chains_n<const L: usize>(
        p: &Params,
        pub_seed: &[u8],
        base: &Adrs,
        vals: &mut [u8],
        pos: &[u32],
        end: &[u32],
        kernel: Sha256Kernel<L>,
    ) {
        let prf_mid = prf_midstate(pub_seed);
        let len = p.wots_len;
        let mut chain = [0u32; L];
        let mut at = [0u32; L];
        let mut stop = [0u32; L];
        // The lane buffers are declared once and reused (never shadowed inside
        // the step loop) so that every copy of a secret chain value lives in
        // memory that is wiped before this function returns.
        let mut inout = [[0u8; N]; L];
        let mut keyb1 = [[0u8; 64]; L];
        let mut bmb1 = [[0u8; 64]; L];
        let mut fb0 = [[0u8; 64]; L];
        let mut fb1 = [[0u8; 64]; L];
        let mut ks = [prf_mid; L];
        let mut bs = [prf_mid; L];
        let mut fs = [H256; L];
        let mut active = 0usize;
        let mut next = 0usize;
        loop {
            // Fill idle lanes with the next chains that have steps left.
            while active < L && next < len {
                let c = next;
                next += 1;
                if pos[c] >= end[c] {
                    continue;
                }
                chain[active] = c as u32;
                at[active] = pos[c];
                stop[active] = end[c];
                inout[active].copy_from_slice(&vals[c * N..c * N + N]);
                active += 1;
            }
            if active == 0 {
                break;
            }
            // KEY = PRF(.., keyAndMask=0); BM = PRF(.., keyAndMask=1).
            for l in 0..active {
                let mut a = *base;
                a.set_chain(chain[l]);
                a.set_hash(at[l]);
                a.set_key_and_mask(0);
                keyb1[l] = block1_96(&a.to_bytes());
                a.set_key_and_mask(1);
                bmb1[l] = block1_96(&a.to_bytes());
            }
            ks = [prf_mid; L];
            kernel(&mut ks, &keyb1, active);
            bs = [prf_mid; L];
            kernel(&mut bs, &bmb1, active);

            // F(KEY, inout ⊕ BM) = SHA-256(toByte(0,32) ‖ KEY ‖ masked).
            for l in 0..active {
                let key = state_be(&ks[l]);
                let bm = state_be(&bs[l]);
                fb0[l] = [0u8; 64];
                fb0[l][N..64].copy_from_slice(&key);
                let mut masked = [0u8; N];
                for j in 0..N {
                    masked[j] = inout[l][j] ^ bm[j];
                }
                fb1[l] = block1_96(&masked);
                super::wipe(&mut masked);
            }
            fs = [H256; L];
            kernel(&mut fs, &fb0, active);
            kernel(&mut fs, &fb1, active);
            for l in 0..active {
                inout[l] = state_be(&fs[l]);
                at[l] += 1;
            }
            // Retire finished lanes, moving the last active lane into the gap
            // so the active lanes stay a prefix.
            let mut l = 0;
            while l < active {
                if at[l] == stop[l] {
                    let c = chain[l] as usize;
                    vals[c * N..c * N + N].copy_from_slice(&inout[l]);
                    active -= 1;
                    chain[l] = chain[active];
                    at[l] = at[active];
                    stop[l] = stop[active];
                    inout[l] = inout[active];
                } else {
                    l += 1;
                }
            }
        }
        // `inout` held the secret chain starts and every intermediate, `fb1`
        // the masked chain values, and `fs` the hash state over them. Only the
        // chain *ends* were copied out, so wipe the rest rather than leave it
        // on the stack. (`keyb1`/`bmb1`/`ks`/`bs`/`fb0` derive only from the
        // public PUB_SEED and address, but wiping them too costs nothing.)
        super::wipe(inout.as_flattened_mut());
        for b in [&mut keyb1, &mut bmb1, &mut fb0, &mut fb1] {
            super::wipe(b.as_flattened_mut());
        }
        for s in [&mut ks, &mut bs, &mut fs] {
            crate::zeroize::Zeroize::zeroize(s.as_flattened_mut());
        }
    }

    /// [`super::wots_expand_seed`] through the SHA-256 kernel.
    #[cfg(feature = "alloc")]
    pub(super) fn expand_seed(
        p: &Params,
        sk_seed: &[u8],
        pub_seed: &[u8],
        addr: &mut Adrs,
        out: &mut [u8],
    ) {
        sha256_dispatch!(expand_seed_n(p, sk_seed, pub_seed, addr, out))
    }

    /// Derives every WOTS+ secret chain start via `PRF_keygen`, `L` chains at
    /// a time. Byte-identical to the scalar `wots_expand_seed` loop (pinned by
    /// a differential test); SHA-256 `n = 32` sets only.
    ///
    /// `PRF_keygen(SK_SEED, PUB_SEED ‖ ADRS_i)` = SHA-256 over a 128-byte
    /// (3-block) message `toByte(4,32) ‖ SK_SEED ‖ PUB_SEED ‖ ADRS_i`:
    /// - block0 = `toByte(4,32) ‖ SK_SEED` — constant (SK_SEED fixed) → one
    ///   precomputed midstate, reused for every chain;
    /// - block1 = `PUB_SEED ‖ ADRS_i` — a full 64-byte block, ADRS differs per
    ///   lane (chain index);
    /// - block2 = padding only (`0x80 …  len=1024` bits), identical for all lanes.
    #[cfg(feature = "alloc")]
    pub(super) fn expand_seed_n<const L: usize>(
        p: &Params,
        sk_seed: &[u8],
        pub_seed: &[u8],
        addr: &mut Adrs,
        out: &mut [u8],
        kernel: Sha256Kernel<L>,
    ) {
        // block0 = toByte(4, 32) ‖ SK_SEED → one midstate (SK_SEED is constant).
        let mut b0 = [0u8; 64];
        b0[31] = 4;
        b0[32..64].copy_from_slice(&sk_seed[..N]);
        let mut keygen_mid = H256;
        compress256_soft(&mut keygen_mid, &b0);
        // `b0` is a copy of SK_SEED; the midstate is wiped on the way out
        // (it derives every WOTS+ secret of the key, like the seed itself).
        crate::zeroize::Zeroize::zeroize(&mut b0);

        // block2 = padding for a 128-byte message: 0x80 then the bit length
        // (1024) in the trailing u64. Identical across all lanes.
        let mut block2 = [0u8; 64];
        block2[0] = 0x80;
        block2[56..64].copy_from_slice(&1024u64.to_be_bytes());
        let block2s = [block2; L];

        // Mirror the scalar address state: hash = 0, keyAndMask = 0 (chain set
        // per lane). Leaves `addr` with chain = wots_len - 1, matching the
        // scalar path so any later reader sees the same address.
        addr.set_hash(0);
        addr.set_key_and_mask(0);

        let mut b1 = [[0u8; 64]; L];
        let mut states = [keygen_mid; L];
        let mut c0 = 0usize;
        while c0 < p.wots_len {
            let lanes = (p.wots_len - c0).min(L);
            // block1 = PUB_SEED ‖ ADRS_i per lane.
            for (l, b) in b1.iter_mut().enumerate().take(lanes) {
                addr.set_chain((c0 + l) as u32);
                b[..N].copy_from_slice(&pub_seed[..N]);
                b[N..64].copy_from_slice(&addr.to_bytes());
            }
            states = [keygen_mid; L];
            kernel(&mut states, &b1, lanes);
            kernel(&mut states, &block2s, lanes);
            for (l, st) in states.iter().enumerate().take(lanes) {
                let mut start = state_be(st);
                out[(c0 + l) * N..(c0 + l) * N + N].copy_from_slice(&start);
                super::wipe(&mut start);
            }
            c0 += lanes;
        }
        // `states` *is* the WOTS+ secret chain starts (the caller keeps its
        // own copy in `out`).
        crate::zeroize::Zeroize::zeroize(states.as_flattened_mut());

        // Leave `addr` exactly as the scalar loop does: chain = wots_len - 1.
        if p.wots_len > 0 {
            addr.set_chain((p.wots_len - 1) as u32);
        }
        crate::zeroize::Zeroize::zeroize(&mut keygen_mid);
    }
}

/// Differential tests: the batched WOTS+ paths must equal the scalar loops
/// over the same inputs (a single WOTS+ key, so they avoid the multi-second
/// RFC KAT tree builds), for full and random partial chains, through the
/// dispatched kernel and the lockstep kernel explicitly.
#[cfg(all(
    test,
    feature = "alloc",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod wots_mb_tests {
    use super::*;

    #[test]
    fn batched_matches_scalar() {
        let p = XmssParamSet::Sha2_10_256.params();
        let n = p.n;
        let len = p.wots_len;
        let mut starts = vec![0u8; len * n];
        for (i, b) in starts.iter_mut().enumerate() {
            *b = (i * 7 + 1) as u8;
        }
        let pub_seed: Vec<u8> = (0..n).map(|i| (i * 3 + 5) as u8).collect();
        let mut base = Adrs::new();
        base.set_type(AdrsType::Ots);
        base.set_ots(42);

        for salt in 0..3u32 {
            let mut pos = [0u32; MAX_WOTS_LEN];
            let mut end = [p.wots_w - 1; MAX_WOTS_LEN];
            if salt > 0 {
                for i in 0..len {
                    let a = (i as u32 * 7 + salt * 3) % 16;
                    let b = (i as u32 * 11 + salt * 5 + 1) % 16;
                    pos[i] = a.min(b);
                    end[i] = a.max(b);
                }
            }
            let mut want = starts.clone();
            for i in 0..len {
                let mut a = base;
                a.set_chain(i as u32);
                wots_chain(
                    &p,
                    &pub_seed,
                    &mut want[i * n..i * n + n],
                    pos[i],
                    end[i] - pos[i],
                    &mut a,
                );
            }
            let mut got = starts.clone();
            let mut a = base;
            wots_chains(&p, &pub_seed, &mut a, &mut got, &pos[..len], &end[..len]);
            assert_eq!(want, got, "salt {salt} dispatch");
            let mut got = starts.clone();
            wots_mb::chains_n::<4>(
                &p,
                &pub_seed,
                &base,
                &mut got,
                &pos[..len],
                &end[..len],
                wots_mb::lockstep256::<4>,
            );
            assert_eq!(want, got, "salt {salt} lockstep");
        }
    }

    #[test]
    fn expand_seed_batched_matches_scalar() {
        let p = XmssParamSet::Sha2_10_256.params();
        let n = p.n;
        let sk_seed: Vec<u8> = (0..n).map(|i| (i * 11 + 3) as u8).collect();
        let pub_seed: Vec<u8> = (0..n).map(|i| (i * 5 + 9) as u8).collect();
        let mut base = Adrs::new();
        base.set_type(AdrsType::Ots);
        base.set_ots(7);

        let mut out_scalar = vec![0u8; p.wots_len * n];
        let mut a_scalar = base;
        wots_expand_seed_scalar(&p, &sk_seed, &pub_seed, &mut a_scalar, &mut out_scalar);

        let mut out_batched = vec![0u8; p.wots_len * n];
        let mut a_batched = base;
        wots_expand_seed(&p, &sk_seed, &pub_seed, &mut a_batched, &mut out_batched);
        assert_eq!(out_scalar, out_batched);
        // The dispatcher and scalar fallback must leave `addr` in the same state.
        assert_eq!(a_scalar.to_bytes(), a_batched.to_bytes());

        let mut out_lockstep = vec![0u8; p.wots_len * n];
        let mut a_lockstep = base;
        wots_mb::expand_seed_n::<4>(
            &p,
            &sk_seed,
            &pub_seed,
            &mut a_lockstep,
            &mut out_lockstep,
            wots_mb::lockstep256::<4>,
        );
        assert_eq!(out_scalar, out_lockstep);
        assert_eq!(a_scalar.to_bytes(), a_lockstep.to_bytes());
    }
}

/// `base_w` (RFC 8391 §2.6): decompose `input` into `out.len()` base-`w` digits.
fn base_w(p: &Params, input: &[u8], out: &mut [u32]) {
    let mut total = 0u8;
    let mut bits = 0i32;
    let mut in_idx = 0usize;
    for o in out.iter_mut() {
        if bits == 0 {
            total = input[in_idx];
            in_idx += 1;
            bits = 8;
        }
        bits -= p.wots_log_w as i32;
        *o = ((total >> bits) as u32) & (p.wots_w - 1);
    }
}

/// Computes the `len` WOTS+ chain lengths for an `n`-byte message digest:
/// `base_w(msg)` followed by the base-`w` checksum (RFC 8391 §3.1.5).
fn chain_lengths(p: &Params, msg: &[u8]) -> [u32; MAX_WOTS_LEN] {
    let mut lengths = [0u32; MAX_WOTS_LEN];
    base_w(p, msg, &mut lengths[..p.wots_len1]);

    let mut csum: u32 = 0;
    for &l in &lengths[..p.wots_len1] {
        csum += p.wots_w - 1 - l;
    }
    // Left-shift so the meaningful bits are MSB-aligned in the byte string.
    let shift = (8 - ((p.wots_len2 * p.wots_log_w as usize) % 8)) % 8;
    csum <<= shift;
    let csum_bytes_len = (p.wots_len2 * p.wots_log_w as usize).div_ceil(8);
    let mut csum_bytes = [0u8; 4];
    for (i, b) in csum_bytes.iter_mut().enumerate().take(csum_bytes_len) {
        *b = (csum >> (8 * (csum_bytes_len - 1 - i))) as u8;
    }
    base_w(
        p,
        &csum_bytes[..csum_bytes_len],
        &mut lengths[p.wots_len1..p.wots_len1 + p.wots_len2],
    );
    lengths
}

/// WOTS+ sign (RFC 8391 §3.1.5): partial chains to the message lengths.
#[cfg(feature = "alloc")]
fn wots_sign(
    p: &Params,
    msg: &[u8],
    sk_seed: &[u8],
    pub_seed: &[u8],
    addr: &mut Adrs,
    sig: &mut [u8],
) {
    let lengths = chain_lengths(p, msg);
    wots_expand_seed(p, sk_seed, pub_seed, addr, sig);
    wots_chains(
        p,
        pub_seed,
        addr,
        sig,
        &CHAIN_START[..p.wots_len],
        &lengths[..p.wots_len],
    );
}

/// WOTS+ public key from a signature (RFC 8391 §3.1.6).
fn wots_pk_from_sig(
    p: &Params,
    sig: &[u8],
    msg: &[u8],
    pub_seed: &[u8],
    addr: &mut Adrs,
    pk: &mut [u8],
) {
    let total = p.wots_len * p.n;
    let lengths = chain_lengths(p, msg);
    pk[..total].copy_from_slice(&sig[..total]);
    let end = [p.wots_w - 1; MAX_WOTS_LEN];
    wots_chains(
        p,
        pub_seed,
        addr,
        pk,
        &lengths[..p.wots_len],
        &end[..p.wots_len],
    );
}

// ---------------------------------------------------------------------------
// Randomized tree hashing (RFC 8391 §4.1.4 RAND_HASH)
// ---------------------------------------------------------------------------

/// `RAND_HASH(left, right, PUB_SEED, ADRS)` = `H(KEY, (L⊕BM0)‖(R⊕BM1))` with
/// KEY/BM0/BM1 derived from `PUB_SEED` and the address via PRF.
///
/// `base` is `hash::prf_base(p, pub_seed)`, built once by the caller per tree
/// walk: rebuilding it here cost one extra compression in seven.
fn rand_hash(
    p: &Params,
    left: &[u8],
    right: &[u8],
    pub_seed: &[u8],
    base: &Option<Sha256>,
    addr: &mut Adrs,
    out: &mut [u8],
) {
    let n = p.n;
    let mut key = [0u8; MAX_N];
    let mut bm = [0u8; 2 * MAX_N];
    addr.set_key_and_mask(0);
    hash::prf_with(p, base, pub_seed, &addr.to_bytes(), &mut key);
    addr.set_key_and_mask(1);
    hash::prf_with(p, base, pub_seed, &addr.to_bytes(), &mut bm[..n]);
    addr.set_key_and_mask(2);
    hash::prf_with(p, base, pub_seed, &addr.to_bytes(), &mut bm[n..2 * n]);

    let mut masked = [0u8; 2 * MAX_N];
    for i in 0..n {
        masked[i] = left[i] ^ bm[i];
        masked[n + i] = right[i] ^ bm[n + i];
    }
    hash::h(p, &key, &masked, out);
}

/// L-tree (RFC 8391 §4.1.5): compresses a WOTS+ public key to a single leaf.
/// Operates in place over `wots_pk` (which it consumes).
fn l_tree(
    p: &Params,
    wots_pk: &mut [u8],
    pub_seed: &[u8],
    base: &Option<Sha256>,
    addr: &mut Adrs,
    leaf: &mut [u8],
) {
    let n = p.n;
    let mut l = p.wots_len;
    let mut height = 0u32;
    addr.set_tree_height(0);
    while l > 1 {
        let parents = l / 2;
        for i in 0..parents {
            addr.set_tree_index(i as u32);
            let mut node = [0u8; MAX_N];
            let mut left = [0u8; MAX_N];
            let mut right = [0u8; MAX_N];
            left[..n].copy_from_slice(&wots_pk[2 * i * n..2 * i * n + n]);
            right[..n].copy_from_slice(&wots_pk[(2 * i + 1) * n..(2 * i + 1) * n + n]);
            rand_hash(p, &left[..n], &right[..n], pub_seed, base, addr, &mut node);
            wots_pk[i * n..i * n + n].copy_from_slice(&node[..n]);
        }
        if l & 1 == 1 {
            let (lo, hi) = ((l / 2) * n, (l - 1) * n);
            wots_pk.copy_within(hi..hi + n, lo);
            l = l / 2 + 1;
        } else {
            l /= 2;
        }
        height += 1;
        addr.set_tree_height(height);
    }
    leaf[..n].copy_from_slice(&wots_pk[..n]);
}

/// Computes the leaf (L-tree root) for the WOTS+ key pair addressed by
/// `ltree_addr` / `ots_addr` (RFC 8391 §4.1.6).
#[cfg(feature = "alloc")]
fn gen_leaf(
    p: &Params,
    sk_seed: &[u8],
    pub_seed: &[u8],
    base: &Option<Sha256>,
    ltree_addr: &mut Adrs,
    ots_addr: &mut Adrs,
    leaf: &mut [u8],
) {
    // `wots_sig_bytes() = wots_len * n <= MAX_WOTS_LEN * MAX_N`, so this scratch
    // fits on the stack and `gen_leaf` needs no allocator.
    let mut pk = [0u8; MAX_WOTS_LEN * MAX_N];
    let pk = &mut pk[..p.wots_sig_bytes()];
    wots_pkgen(p, sk_seed, pub_seed, ots_addr, pk);
    l_tree(p, pk, pub_seed, base, ltree_addr, leaf);
}

#[cfg(feature = "alloc")]
/// How many levels below a subtree's root a [`Subtree`] keeps resident:
/// heights `h − TOP_LEVELS ..= h`, i.e. at most `2^(TOP_LEVELS+1) − 1` nodes
/// (4 MiB at `n = 32`). Subtrees of height `h <= TOP_LEVELS` are kept whole;
/// the `h = 20` ones (64 MiB whole) keep that top tier plus the one 16-leaf
/// bottom block holding the current leaf, rebuilt every 16 signatures — about
/// one extra leaf computation per signature, amortized.
///
/// One level more than `lms::tree::TOP_LEVELS`: XMSS has `h = 16` sets, and
/// tiering those would buy 2 MiB for that same per-signature leaf rebuild
/// (measured: ~3× the signing time), so they stay whole.
const TOP_LEVELS: usize = 16;

#[cfg(feature = "alloc")]
/// Every node of the `2^height`-leaf block whose first leaf is `start`, within
/// the subtree addressed by `subtree_addr` (its layer + tree fields),
/// level-by-level: `levels[0]` holds the leaves, `levels[L]` the `2^{height-L}`
/// nodes at height `L`, `levels[height]` the block root. Node addresses use
/// the subtree-wide index, so a block's nodes are exactly the corresponding
/// nodes of the whole subtree (`start = 0, height = h` is the whole subtree).
fn build_block(
    p: &Params,
    sk_seed: &[u8],
    pub_seed: &[u8],
    base: &Option<Sha256>,
    subtree_addr: &Adrs,
    start: u32,
    height: usize,
) -> Vec<Vec<u8>> {
    let n = p.n;
    let mut ots_addr = Adrs::new();
    let mut ltree_addr = Adrs::new();
    ots_addr.copy_subtree(subtree_addr);
    ltree_addr.copy_subtree(subtree_addr);
    ots_addr.set_type(AdrsType::Ots);
    ltree_addr.set_type(AdrsType::Ltree);

    let leaf_count = 1usize << height;
    let mut leaves = vec![0u8; leaf_count * n];
    for k in 0..leaf_count {
        let idx = start + k as u32;
        ltree_addr.set_ltree(idx);
        ots_addr.set_ots(idx);
        gen_leaf(
            p,
            sk_seed,
            pub_seed,
            base,
            &mut ltree_addr,
            &mut ots_addr,
            &mut leaves[k * n..k * n + n],
        );
    }
    let mut levels = Vec::with_capacity(height + 1);
    levels.push(leaves);
    for level in 1..=height {
        let parents = hash_level(
            p,
            pub_seed,
            base,
            subtree_addr,
            &levels[level - 1],
            level,
            start >> level,
        );
        levels.push(parents);
    }
    levels
}

#[cfg(feature = "alloc")]
/// The parents (at height `level`) of the consecutive height-`level − 1`
/// nodes `children`, the first parent having subtree-wide index `first`.
/// Parent `first + i` hashes children `2i`, `2i+1` under
/// ADRS{tree_height = level − 1, tree_index = first + i} — the same addressing
/// `root_from_sig` (the verifier) uses.
fn hash_level(
    p: &Params,
    pub_seed: &[u8],
    base: &Option<Sha256>,
    subtree_addr: &Adrs,
    children: &[u8],
    level: usize,
    first: u32,
) -> Vec<u8> {
    let n = p.n;
    let mut node_addr = Adrs::new();
    node_addr.copy_subtree(subtree_addr);
    node_addr.set_type(AdrsType::HashTree);
    let count = children.len() / (2 * n);
    let mut nodes = vec![0u8; count * n];
    for i in 0..count {
        node_addr.set_tree_height((level - 1) as u32);
        node_addr.set_tree_index(first + i as u32);
        let mut parent = [0u8; MAX_N];
        rand_hash(
            p,
            &children[2 * i * n..2 * i * n + n],
            &children[(2 * i + 1) * n..(2 * i + 1) * n + n],
            pub_seed,
            base,
            &mut node_addr,
            &mut parent,
        );
        nodes[i * n..i * n + n].copy_from_slice(&parent[..n]);
    }
    nodes
}

#[cfg(feature = "alloc")]
/// The resident nodes of one subtree: its top tier (heights `split ..= h`)
/// and, when `split > 0`, the bottom block (heights `0 .. split`) holding the
/// leaf being signed.
///
/// A subtree depends only on `(sk_seed, pub_seed, layer, tree)` — never on the
/// message or the leaf index — so a signer builds it once and reads every
/// authentication path out of it in `O(h)` (see [`SubtreeCache`]) rather than
/// re-hashing all `2^h` leaves per signature. Every node is a public Merkle
/// hash, and which bottom block is resident follows the public leaf index, so
/// the tiering leaks nothing. It cannot affect one-time-key use either: no
/// signature byte exists before the caller has reserved the index, and a wrong
/// node would only make the signature fail to verify.
struct Subtree {
    /// Lowest height held in `top`: `h − TOP_LEVELS`, or 0 when the whole
    /// subtree fits.
    split: usize,
    /// `top[k]`: every node at height `split + k`; the last entry is the root.
    top: Vec<Vec<u8>>,
    /// `(block, levels)`: heights `0 ..= split` of the block of leaves
    /// starting at `block · 2^split`, as built by [`build_block`]. Always
    /// `None` when `split == 0`.
    bottom: Option<(u32, Vec<Vec<u8>>)>,
}

#[cfg(feature = "alloc")]
impl Subtree {
    /// Builds the subtree addressed by `subtree_addr`. A tall subtree is built
    /// one bottom block at a time, keeping only each block's root, so the peak
    /// footprint is the resident top tier plus a single block.
    fn build(p: &Params, sk_seed: &[u8], pub_seed: &[u8], subtree_addr: &Adrs) -> Subtree {
        Self::build_tiered(p, sk_seed, pub_seed, subtree_addr, TOP_LEVELS)
    }

    /// [`build`](Self::build) with the resident tier height as a parameter,
    /// so tests can exercise the two-tier path on a cheap tree.
    fn build_tiered(
        p: &Params,
        sk_seed: &[u8],
        pub_seed: &[u8],
        subtree_addr: &Adrs,
        top_levels: usize,
    ) -> Subtree {
        let n = p.n;
        let th = p.tree_height as usize;
        let split = th.saturating_sub(top_levels);
        let base = hash::prf_base(p, pub_seed);
        if split == 0 {
            let top = build_block(p, sk_seed, pub_seed, &base, subtree_addr, 0, th);
            return Subtree {
                split,
                top,
                bottom: None,
            };
        }
        let blocks = 1usize << (th - split);
        let mut roots = vec![0u8; blocks * n];
        for b in 0..blocks {
            let block = build_block(
                p,
                sk_seed,
                pub_seed,
                &base,
                subtree_addr,
                (b << split) as u32,
                split,
            );
            roots[b * n..b * n + n].copy_from_slice(&block[split][..n]);
        }
        let mut top = Vec::with_capacity(th - split + 1);
        top.push(roots);
        for level in split + 1..=th {
            let parents = hash_level(
                p,
                pub_seed,
                &base,
                subtree_addr,
                &top[level - split - 1],
                level,
                0,
            );
            top.push(parents);
        }
        Subtree {
            split,
            top,
            bottom: None,
        }
    }

    /// The subtree root.
    fn root(&self) -> &[u8] {
        &self.top[self.top.len() - 1]
    }

    /// Writes the height-`h` authentication path for `idx_leaf`:
    /// `auth_path[j]` is the sibling of the path node at height `j`, i.e. node
    /// `(idx_leaf >> j) ^ 1` at that height. Heights below `split` come from
    /// the bottom block holding `idx_leaf` (below the block root a sibling lies
    /// in the same block), built first if it is not the resident one.
    fn auth_path(
        &mut self,
        p: &Params,
        sk_seed: &[u8],
        pub_seed: &[u8],
        subtree_addr: &Adrs,
        idx_leaf: u32,
        auth_path: &mut [u8],
    ) {
        let n = p.n;
        let split = self.split;
        if split > 0 {
            let block = idx_leaf >> split;
            if !matches!(&self.bottom, Some((b, _)) if *b == block) {
                // Drop the old block before building its successor.
                self.bottom = None;
                let base = hash::prf_base(p, pub_seed);
                let levels = build_block(
                    p,
                    sk_seed,
                    pub_seed,
                    &base,
                    subtree_addr,
                    block << split,
                    split,
                );
                self.bottom = Some((block, levels));
            }
            if let Some((_, bottom)) = &self.bottom {
                let first = (block << split) as usize;
                for j in 0..split {
                    let sib = ((idx_leaf >> j) ^ 1) as usize - (first >> j);
                    auth_path[j * n..j * n + n].copy_from_slice(&bottom[j][sib * n..sib * n + n]);
                }
            }
        }
        for j in split..p.tree_height as usize {
            let sib = ((idx_leaf >> j) ^ 1) as usize;
            auth_path[j * n..j * n + n].copy_from_slice(&self.top[j - split][sib * n..sib * n + n]);
        }
    }
}

#[cfg(feature = "alloc")]
/// A signer-side cache of built subtrees, keyed by `(layer, tree)`.
///
/// XMSS / XMSS^MT consume leaves sequentially, so at any moment only the `d`
/// subtrees on the current index path are live; this keeps at most one entry per
/// layer (signing into a new tree at a layer evicts the old one), bounding the
/// cache to `d` subtrees of at most ~4 MiB each (see [`TOP_LEVELS`]). Cached
/// nodes are public Merkle hashes — the cache holds no secret material and is
/// never serialized; it is rebuilt lazily from the seeds after
/// [`XmssPrivateKey::from_bytes`].
#[derive(Default)]
struct SubtreeCache {
    entries: Vec<(u32, u64, Subtree)>,
}

#[cfg(feature = "alloc")]
impl SubtreeCache {
    /// A cache pre-populated with one already-built subtree (used to hand the
    /// top subtree built during key generation straight to the signer, so the
    /// first signature doesn't rebuild it).
    fn seeded(layer: u32, tree: u64, nodes: Subtree) -> Self {
        SubtreeCache {
            entries: alloc::vec![(layer, tree, nodes)],
        }
    }

    /// The subtree `(layer, tree)`, built on first use, and its address.
    fn subtree(
        &mut self,
        p: &Params,
        sk_seed: &[u8],
        pub_seed: &[u8],
        layer: u32,
        tree: u64,
    ) -> (&mut Subtree, Adrs) {
        let mut subtree_addr = Adrs::new();
        subtree_addr.set_layer(layer);
        subtree_addr.set_tree(tree);
        let pos = match self
            .entries
            .iter()
            .position(|(l, t, _)| *l == layer && *t == tree)
        {
            Some(pos) => pos,
            None => {
                // Only one active subtree per layer; drop any stale sibling.
                self.entries.retain(|(l, _, _)| *l != layer);
                let nodes = Subtree::build(p, sk_seed, pub_seed, &subtree_addr);
                self.entries.push((layer, tree, nodes));
                self.entries.len() - 1
            }
        };
        (&mut self.entries[pos].2, subtree_addr)
    }

    /// Writes the authentication path of leaf `idx_leaf` of subtree
    /// `(layer, tree)` and returns that subtree's root, building the subtree on
    /// first use.
    #[allow(clippy::too_many_arguments)]
    fn auth_path(
        &mut self,
        p: &Params,
        sk_seed: &[u8],
        pub_seed: &[u8],
        layer: u32,
        tree: u64,
        idx_leaf: u32,
        auth_path: &mut [u8],
    ) -> &[u8] {
        let (subtree, subtree_addr) = self.subtree(p, sk_seed, pub_seed, layer, tree);
        subtree.auth_path(p, sk_seed, pub_seed, &subtree_addr, idx_leaf, auth_path);
        subtree.root()
    }
}

/// Computes a subtree root from a leaf and an authentication path
/// (RFC 8391 §4.1.10, XMSS_rootFromSig inner loop).
fn root_from_sig(
    p: &Params,
    mut leaf_idx: u32,
    leaf: &[u8],
    auth_path: &[u8],
    pub_seed: &[u8],
    base: &Option<Sha256>,
    node_addr: &mut Adrs,
    root: &mut [u8],
) {
    let n = p.n;
    let th = p.tree_height;
    let mut buffer = [0u8; 2 * MAX_N];
    if leaf_idx & 1 == 1 {
        buffer[..n].copy_from_slice(&auth_path[..n]);
        buffer[n..2 * n].copy_from_slice(&leaf[..n]);
    } else {
        buffer[..n].copy_from_slice(&leaf[..n]);
        buffer[n..2 * n].copy_from_slice(&auth_path[..n]);
    }
    let mut ap = &auth_path[n..];

    for i in 0..th - 1 {
        node_addr.set_tree_height(i);
        leaf_idx >>= 1;
        node_addr.set_tree_index(leaf_idx);
        let mut out = [0u8; MAX_N];
        let mut left = [0u8; MAX_N];
        let mut right = [0u8; MAX_N];
        left[..n].copy_from_slice(&buffer[..n]);
        right[..n].copy_from_slice(&buffer[n..2 * n]);
        rand_hash(
            p,
            &left[..n],
            &right[..n],
            pub_seed,
            base,
            node_addr,
            &mut out,
        );
        if leaf_idx & 1 == 1 {
            buffer[n..2 * n].copy_from_slice(&out[..n]);
            buffer[..n].copy_from_slice(&ap[..n]);
        } else {
            buffer[..n].copy_from_slice(&out[..n]);
            buffer[n..2 * n].copy_from_slice(&ap[..n]);
        }
        ap = &ap[n..];
    }
    node_addr.set_tree_height(th - 1);
    leaf_idx >>= 1;
    node_addr.set_tree_index(leaf_idx);
    let mut left = [0u8; MAX_N];
    let mut right = [0u8; MAX_N];
    left[..n].copy_from_slice(&buffer[..n]);
    right[..n].copy_from_slice(&buffer[n..2 * n]);
    rand_hash(p, &left[..n], &right[..n], pub_seed, base, node_addr, root);
}

// ---------------------------------------------------------------------------
// Core sign / verify (XMSS^MT, with d=1 covering plain XMSS)
// ---------------------------------------------------------------------------

/// Raw secret-key view: `idx ‖ SK_SEED ‖ SK_PRF ‖ root ‖ PUB_SEED`.
#[cfg(feature = "alloc")]
struct SkView<'a> {
    p: &'a Params,
    bytes: &'a [u8],
}

#[cfg(feature = "alloc")]
impl SkView<'_> {
    fn sk_seed(&self) -> &[u8] {
        &self.bytes[self.p.index_bytes..self.p.index_bytes + self.p.n]
    }
    fn sk_prf(&self) -> &[u8] {
        let o = self.p.index_bytes + self.p.n;
        &self.bytes[o..o + self.p.n]
    }
    fn root(&self) -> &[u8] {
        let o = self.p.index_bytes + 2 * self.p.n;
        &self.bytes[o..o + self.p.n]
    }
    fn pub_seed(&self) -> &[u8] {
        let o = self.p.index_bytes + 3 * self.p.n;
        &self.bytes[o..o + self.p.n]
    }
}

/// Big-endian decode of `len` index bytes.
fn bytes_to_idx(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |acc, &v| (acc << 8) | v as u64)
}

/// Big-endian encode an index into `out` (length `out.len()`).
#[cfg(feature = "alloc")]
fn idx_to_bytes(idx: u64, out: &mut [u8]) {
    let len = out.len();
    let mut v = idx;
    for i in (0..len).rev() {
        out[i] = (v & 0xff) as u8;
        v >>= 8;
    }
}

/// Refuses with [`Error::InvalidKey`] if the stored root is not the one the
/// stored seeds derive.
///
/// [`validate_raw_sk`] makes this check at load only for subtrees cheap enough
/// to derive there. For the others a damaged root, `SK_SEED` or `PUB_SEED`
/// goes unnoticed until the key signs, and every signature would then consume
/// a one-time key and verify under no one's public key. So each `sign` calls
/// this *before* it reserves an index. The top layer's only subtree is on every
/// signature's path, so building it here costs nothing extra: [`core_sign`]
/// reads it from `cache`.
#[cfg(feature = "alloc")]
fn check_stored_root(p: &Params, sk: &SkView, cache: &mut SubtreeCache) -> Result<(), Error> {
    let (top, _) = cache.subtree(p, sk.sk_seed(), sk.pub_seed(), p.d - 1, 0);
    // Declassified (Valgrind harness): both sides are public — the root is half
    // of the public key — and so is whether they agree.
    if top.root()[..p.n].ct_eq(sk.root()).declassify() {
        Ok(())
    } else {
        Err(Error::InvalidKey)
    }
}

#[cfg(feature = "alloc")]
/// Produces a full XMSS / XMSS^MT signature for leaf `idx` over `msg`. The
/// signature buffer layout is `idx ‖ R ‖ (WOTS_sig ‖ auth_path)^d`.
fn core_sign(p: &Params, sk: &SkView, idx: u64, msg: &[u8], cache: &mut SubtreeCache) -> Vec<u8> {
    let n = p.n;
    let mut sig = vec![0u8; p.sig_bytes()];

    // idx
    idx_to_bytes(idx, &mut sig[..p.index_bytes]);

    // R = PRF(SK_PRF, toByte(idx, 32)).
    let mut idx32 = [0u8; 32];
    idx32[24..32].copy_from_slice(&idx.to_be_bytes());
    hash::prf(
        p,
        sk.sk_prf(),
        &idx32,
        &mut sig[p.index_bytes..p.index_bytes + n],
    );

    // Declassified (Valgrind harness): `R` is published in the signature.
    crate::ct::declassify(&sig[p.index_bytes..p.index_bytes + n]);

    // mhash = H_msg(R, root, idx, msg).
    let mut mhash = [0u8; MAX_N];
    {
        let r = sig[p.index_bytes..p.index_bytes + n].to_vec();
        hash::h_msg(p, &r, sk.root(), idx, msg, &mut mhash);
    }
    // Declassified (Valgrind harness): `mhash` is a function of `R`, the
    // public root, `idx` and the message — every verifier recomputes it — and
    // its base-w digits set the (public) WOTS+ chain lengths.
    crate::ct::declassify(&mhash);

    let mut off = p.index_bytes + n;
    let leaf_mask = (1u64 << p.tree_height) - 1;
    let mut cur_idx = idx;
    let mut root = [0u8; MAX_N];
    root[..n].copy_from_slice(&mhash[..n]);

    let mut ots_addr = Adrs::new();
    ots_addr.set_type(AdrsType::Ots);

    for layer in 0..p.d {
        let idx_leaf = (cur_idx & leaf_mask) as u32;
        let tree = cur_idx >> p.tree_height;

        ots_addr.set_layer(layer);
        ots_addr.set_tree(tree);
        ots_addr.set_ots(idx_leaf);

        // WOTS+ signature over the current root (mhash for layer 0).
        wots_sign(
            p,
            &root[..n],
            sk.sk_seed(),
            sk.pub_seed(),
            &mut ots_addr,
            &mut sig[off..off + p.wots_sig_bytes()],
        );
        off += p.wots_sig_bytes();

        // Authentication path + new (upper) root, read from the cached subtree
        // (built once per (layer, tree) instead of rebuilt every signature).
        let th = p.tree_height as usize;
        let subtree_root = cache.auth_path(
            p,
            sk.sk_seed(),
            sk.pub_seed(),
            layer,
            tree,
            idx_leaf,
            &mut sig[off..off + th * n],
        );
        // The subtree root becomes the message signed at the next layer up.
        root[..n].copy_from_slice(&subtree_root[..n]);
        // Declassified (Valgrind harness): a subtree root is public — the
        // verifier recomputes it from the signature, and it is the message
        // the next layer's WOTS+ signs (its digits set the chain lengths).
        crate::ct::declassify(&root[..n]);
        off += th * n;

        cur_idx = tree;
    }
    sig
}

/// Verifies a full XMSS / XMSS^MT signature against `pub_root ‖ pub_seed`.
fn core_verify(p: &Params, pub_root: &[u8], pub_seed: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    let n = p.n;
    if sig.len() != p.sig_bytes() {
        return false;
    }
    let idx = bytes_to_idx(&sig[..p.index_bytes]);
    // A valid signature is always produced at a leaf strictly below the tree;
    // reject an out-of-range index early instead of relying on the final ct_eq.
    if p.full_height < 64 && idx >= (1u64 << p.full_height) {
        return false;
    }
    let r = &sig[p.index_bytes..p.index_bytes + n];

    let mut mhash = [0u8; MAX_N];
    hash::h_msg(p, r, pub_root, idx, msg, &mut mhash);

    let mut off = p.index_bytes + n;
    let leaf_mask = (1u64 << p.tree_height) - 1;
    let mut cur_idx = idx;
    let mut root = [0u8; MAX_N];
    root[..n].copy_from_slice(&mhash[..n]);

    let mut ots_addr = Adrs::new();
    let mut ltree_addr = Adrs::new();
    let mut node_addr = Adrs::new();
    ots_addr.set_type(AdrsType::Ots);
    ltree_addr.set_type(AdrsType::Ltree);
    node_addr.set_type(AdrsType::HashTree);
    let base = hash::prf_base(p, pub_seed);

    for layer in 0..p.d {
        let idx_leaf = (cur_idx & leaf_mask) as u32;
        let tree = cur_idx >> p.tree_height;

        ots_addr.set_layer(layer);
        ltree_addr.set_layer(layer);
        node_addr.set_layer(layer);
        ots_addr.set_tree(tree);
        ltree_addr.set_tree(tree);
        node_addr.set_tree(tree);
        ots_addr.set_ots(idx_leaf);

        // Recover the WOTS+ public key, then the leaf via L-tree.
        // Same bound as in `gen_leaf`: stack scratch keeps verification
        // allocator-free, which is the path constrained devices actually run.
        let mut wots_pk = [0u8; MAX_WOTS_LEN * MAX_N];
        let wots_pk: &mut [u8] = &mut wots_pk[..p.wots_sig_bytes()];
        wots_pk_from_sig(
            p,
            &sig[off..off + p.wots_sig_bytes()],
            &root[..n],
            pub_seed,
            &mut ots_addr,
            wots_pk,
        );
        off += p.wots_sig_bytes();

        ltree_addr.set_ltree(idx_leaf);
        let mut leaf = [0u8; MAX_N];
        l_tree(p, wots_pk, pub_seed, &base, &mut ltree_addr, &mut leaf);

        let auth_path = &sig[off..off + p.tree_height as usize * n];
        off += p.tree_height as usize * n;
        let mut new_root = [0u8; MAX_N];
        root_from_sig(
            p,
            idx_leaf,
            &leaf[..n],
            auth_path,
            pub_seed,
            &base,
            &mut node_addr,
            &mut new_root,
        );
        root[..n].copy_from_slice(&new_root[..n]);
        cur_idx = tree;
    }
    bool::from(root[..n].ct_eq(&pub_root[..n]))
}

#[cfg(feature = "alloc")]
/// Generates the raw secret/public key payloads from a `3n`-byte seed
/// (`SK_SEED ‖ SK_PRF ‖ PUB_SEED`). Returns `(sk_bytes, pk_bytes, top_subtree)`,
/// where `top_subtree` is the fully-built layer-`(d-1)` tree (for seeding the
/// signer's [`SubtreeCache`]).
fn core_keygen(p: &Params, seed: &[u8]) -> (Vec<u8>, Vec<u8>, Subtree) {
    let n = p.n;
    let mut sk = vec![0u8; p.sk_bytes()];
    // idx = 0 (already zero).
    sk[p.index_bytes..p.index_bytes + 2 * n].copy_from_slice(&seed[..2 * n]); // SK_SEED ‖ SK_PRF
    sk[p.index_bytes + 3 * n..p.index_bytes + 4 * n].copy_from_slice(&seed[2 * n..3 * n]); // PUB_SEED

    // Compute the top-most subtree root. Borrow the seeds from the caller's
    // buffer rather than copying SK_SEED into a heap allocation that would
    // never be wiped.
    let sk_seed = &seed[..n];
    let pub_seed = &seed[2 * n..3 * n];
    let mut top_addr = Adrs::new();
    top_addr.set_layer(p.d - 1);
    let levels = Subtree::build(p, sk_seed, pub_seed, &top_addr);
    sk[p.index_bytes + 2 * n..p.index_bytes + 3 * n].copy_from_slice(&levels.root()[..n]);

    let mut pk = vec![0u8; p.pk_bytes()];
    pk[..n].copy_from_slice(&levels.root()[..n]);
    pk[n..2 * n].copy_from_slice(pub_seed);
    // Hand the just-built top subtree to the caller so it can seed the signer's
    // cache (the top layer's tree is always tree 0, so this is reused on every
    // signature; for single-tree XMSS it means signing never rebuilds the tree).
    (sk, pk, levels)
}

// ---------------------------------------------------------------------------
// Serialization helpers (raw, self-describing format)
// ---------------------------------------------------------------------------

#[cfg(feature = "alloc")]
const SK_MAGIC: &[u8; 4] = b"XMSk";
#[cfg(feature = "alloc")]
const MTSK_MAGIC: &[u8; 4] = b"XMTk";

/// Maximum per-layer subtree height for which [`validate_raw_sk`] recomputes
/// the top-layer Merkle root from the stored seeds as a defense-in-depth check
/// against a tampered `root` field.
///
/// The recompute is a full `O(2^tree_height)` subtree build (each leaf is a
/// WOTS+ keygen plus an L-tree), and `tree_height` reaches 20 for
/// `Sha2_20_256` / `Shake_20_256` / `Sha2_40_2_256` / `Sha2_60_3_256` etc. —
/// roughly `10^9` hash compressions from a hostile blob whose parameter OID
/// the attacker controls, i.e. a CPU-DoS on load. `tree_height <= 15` (`2^15`
/// leaves) recomputes in well under a second on the worst supported set and
/// covers all `tree_height ∈ {5, 10}` XMSS^MT splits plus `Sha2_10_256` /
/// `Shake_10_256`; taller trees trust the stored root instead (see
/// [`validate_raw_sk`] for why that is fail-closed). Mirrors
/// `lms::LEGACY_RECOMPUTE_MAX_H`.
#[cfg(feature = "alloc")]
const RECOMPUTE_MAX_TREE_HEIGHT: u32 = 15;

/// Validates a parsed raw signing key (`idx ‖ SK_SEED ‖ SK_PRF ‖ root ‖
/// PUB_SEED`) before it is trusted for signing — the integrity check that
/// stateful schemes need so a corrupted or rewound persisted key cannot lead to
/// one-time-key reuse (mirrors `lms::*::from_bytes` index bounds and root
/// handling).
///
/// Rejects:
/// 1. An out-of-range leaf index. The signer treats `idx == 2^full_height` as
///    the exhausted sentinel (see `XmssPrivateKey::sign`), so that value is a
///    legitimate persisted state and is accepted; only `idx > 2^full_height` is
///    rejected.
/// 2. For `tree_height <= RECOMPUTE_MAX_TREE_HEIGHT` only: a stored root that
///    does not match the one recomputed from the seeds, so a tampered `root`
///    (or a seed/root pair that never belonged together) fails.
///
/// # Trusting the stored root is safe (tall trees)
///
/// Above the cap the stored root is taken as-is — recomputing it would be the
/// `O(2^tree_height)` CPU-DoS described at [`RECOMPUTE_MAX_TREE_HEIGHT`]. The
/// root is NOT secret: it is the first half of the public key (`root ‖
/// PUB_SEED`) and is only ever fed to `H_msg` randomization and
/// `public_key()`; authentication paths and WOTS+ chains are always recomputed
/// from `SK_SEED`, never read from `root`. A tampered root therefore yields a
/// wrong public key under which the genuine signatures simply fail to verify —
/// a fail-closed self-DoS, never a forgery (the attacker lacks the seeds) — and
/// not even one-time keys are lost to it: `sign`, which has to build the top
/// subtree anyway, compares its root first ([`check_stored_root`]). An
/// attacker able to rewrite the key file could instead rewind `idx` and force
/// catastrophic one-time-key reuse, which is strictly worse — so burning a
/// full keygen on every load to validate a public value buys nothing. Same
/// policy as `lms::LmsPrivateKey::from_bytes` (root-bearing format).
#[cfg(feature = "alloc")]
fn validate_raw_sk(p: &Params, raw: &[u8]) -> Result<(), Error> {
    let n = p.n;
    let idx = bytes_to_idx(&raw[..p.index_bytes]);
    // Match the signer's exhaustion convention exactly: `full_height >= 64`
    // never exhausts (the index can never overflow the tree), otherwise the
    // valid range is `0..=exhausted_index()` (inclusive of the exhausted
    // sentinel). For the h=40 sets that sentinel is `2^h - 1` rather than `2^h`,
    // so a wrapped/edge state above it cannot be reloaded as usable.
    if let Some(max) = p.exhausted_index()
        && idx > max
    {
        return Err(Error::InvalidKey);
    }

    if p.tree_height > RECOMPUTE_MAX_TREE_HEIGHT {
        // Trust the stored (public) root — see the method docs above for the
        // fail-closed argument.
        return Ok(());
    }

    // Recompute the top (layer `d-1`) subtree root from the stored seeds and
    // compare it against the persisted root, the same way `core_keygen` derives
    // it. Tree 0 of the top layer is the public root for both XMSS and XMSS^MT.
    let sk_seed = &raw[p.index_bytes..p.index_bytes + n];
    let stored_root = &raw[p.index_bytes + 2 * n..p.index_bytes + 3 * n];
    let pub_seed = &raw[p.index_bytes + 3 * n..p.index_bytes + 4 * n];
    let mut top_addr = Adrs::new();
    top_addr.set_layer(p.d - 1);
    let levels = Subtree::build(p, sk_seed, pub_seed, &top_addr);
    if !bool::from(levels.root()[..n].ct_eq(stored_root)) {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// Wipes a secret byte buffer through [`crate::zeroize::Zeroize`]: volatile
/// stores plus a compiler fence, so the writes cannot be elided as dead stores.
#[inline]
fn wipe(v: &mut [u8]) {
    crate::zeroize::Zeroize::zeroize(v);
}

// ---------------------------------------------------------------------------
// Public XMSS key API
// ---------------------------------------------------------------------------

#[cfg(feature = "alloc")]
/// A stateful XMSS signing key (RFC 8391 §4.1).
///
/// Holds the secret seeds and the next leaf index. See the [module
/// docs](self) for the mandatory persist-after-every-sign discipline; this type
/// is intentionally not [`Clone`].
pub struct XmssPrivateKey {
    set: XmssParamSet,
    /// `idx ‖ SK_SEED ‖ SK_PRF ‖ root ‖ PUB_SEED`.
    bytes: Vec<u8>,
    /// In-memory, non-serialized cache of built subtrees (public node hashes),
    /// so each signature reads its authentication path in `O(h)`.
    cache: SubtreeCache,
}

/// An XMSS verification key (`root ‖ PUB_SEED`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct XmssPublicKey {
    set: XmssParamSet,
    /// `root ‖ PUB_SEED`, i.e. `2n <= 2 * MAX_N` octets; the parameter set
    /// fixes the used prefix, so this needs no heap.
    bytes: [u8; 2 * MAX_N],
}

#[cfg(feature = "alloc")]
impl XmssPrivateKey {
    /// The parameter set this key was generated for.
    pub fn parameter_set(&self) -> XmssParamSet {
        self.set
    }

    /// Deterministically derives a key pair from a `3n`-byte seed
    /// (`SK_SEED ‖ SK_PRF ‖ PUB_SEED`). The seed is caller-supplied local key
    /// material.
    ///
    /// # Security
    ///
    /// The returned key **always starts at index `0`**: this constructor
    /// carries no signing state. Calling it twice with the same seed yields
    /// two keys that will sign with the *same* one-time (WOTS+) keys, and two
    /// signatures from one WOTS+ key let anyone forge signatures. Never call it
    /// more than once with the same seed material for a key that signs real
    /// messages; in particular, do not use it to "reload" a key.
    ///
    /// For live keys, create the key once with [`generate`](Self::generate),
    /// and persist the advancing state with [`to_bytes`](Self::to_bytes) after
    /// every signature, restoring it with [`from_bytes`](Self::from_bytes).
    /// Reserve this constructor for test vectors and reproducible fixtures.
    ///
    /// # Panics
    ///
    /// Panics if `seed` is shorter than `3n` bytes.
    pub fn from_seed(set: XmssParamSet, seed: &[u8]) -> Self {
        let p = set.params();
        assert!(
            seed.len() >= 3 * p.n,
            "XMSS from_seed: seed must be 3n bytes"
        );
        let (bytes, _pk, top) = core_keygen(&p, &seed[..3 * p.n]);
        XmssPrivateKey {
            set,
            bytes,
            cache: SubtreeCache::seeded(p.d - 1, 0, top),
        }
    }

    /// Generates a fresh key pair from a cryptographically secure `rng`.
    pub fn generate<R: RngCore + CryptoRng>(set: XmssParamSet, rng: &mut R) -> Self {
        let p = set.params();
        let mut seed = vec![0u8; 3 * p.n];
        rng.fill_bytes(&mut seed);
        let sk = Self::from_seed(set, &seed);
        wipe(&mut seed);
        sk
    }

    /// The matching public key (`root ‖ PUB_SEED`).
    pub fn public_key(&self) -> XmssPublicKey {
        let p = self.set.params();
        let n = p.n;
        let mut bytes = [0u8; 2 * MAX_N];
        bytes[..n].copy_from_slice(&self.bytes[p.index_bytes + 2 * n..p.index_bytes + 3 * n]);
        bytes[n..2 * n].copy_from_slice(&self.bytes[p.index_bytes + 3 * n..p.index_bytes + 4 * n]);
        XmssPublicKey {
            set: self.set,
            bytes,
        }
    }

    /// The next leaf index that will be consumed by [`sign`](Self::sign).
    pub fn index(&self) -> u64 {
        let p = self.set.params();
        bytes_to_idx(&self.bytes[..p.index_bytes])
    }

    /// The number of one-time keys still available (`2^h − idx`).
    pub fn remaining(&self) -> u64 {
        let p = self.set.params();
        let total = 1u64 << p.full_height;
        total.saturating_sub(self.index())
    }

    /// Signs `msg`, consuming the current one-time key and advancing the index.
    ///
    /// **Persist `self.to_bytes()` to durable storage before releasing the
    /// returned signature**, and never sign twice from the same index — see the
    /// [module docs](self). Returns [`Error::KeyExhausted`] when no one-time
    /// keys remain (the key MUST NOT be reused after that), and
    /// [`Error::InvalidKey`], without consuming an index, when the key's stored
    /// root is not the one its seeds derive.
    pub fn sign(&mut self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let p = self.set.params();
        let idx = self.index();
        if idx >= (1u64 << p.full_height) {
            return Err(Error::KeyExhausted);
        }
        let view = SkView {
            p: &p,
            bytes: &self.bytes,
        };
        check_stored_root(&p, &view, &mut self.cache)?;
        // Reserve `idx` BEFORE any signature byte exists (SP 800-208 §8.1):
        // the stored index moves on first, so an abort part-way through
        // `core_sign` can never be followed by a second signature on the same
        // one-time key. `core_sign` takes the leaf explicitly and only reads
        // the seeds/root through `SkView`, never the stored index.
        idx_to_bytes(idx + 1, &mut self.bytes[..p.index_bytes]);
        let view = SkView {
            p: &p,
            bytes: &self.bytes,
        };
        Ok(core_sign(&p, &view, idx, msg, &mut self.cache))
    }

    /// The serialized signing key: `magic ‖ oid ‖ raw_sk`, where `raw_sk` is
    /// `idx ‖ SK_SEED ‖ SK_PRF ‖ root ‖ PUB_SEED`. The embedded `idx` is what
    /// makes the state recoverable — persist this after every sign.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.bytes.len());
        out.extend_from_slice(SK_MAGIC);
        out.extend_from_slice(&self.set.oid().to_be_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Parses a signing key previously produced by [`to_bytes`](Self::to_bytes),
    /// resuming from its stored index.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 8 || &bytes[..4] != SK_MAGIC {
            return Err(Error::InvalidKey);
        }
        let oid = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let set = XmssParamSet::from_oid(oid).ok_or(Error::InvalidKey)?;
        let p = set.params();
        let raw = &bytes[8..];
        if raw.len() != p.sk_bytes() {
            return Err(Error::InvalidKey);
        }
        validate_raw_sk(&p, raw)?;
        Ok(XmssPrivateKey {
            set,
            bytes: raw.to_vec(),
            cache: SubtreeCache::default(),
        })
    }
}

#[cfg(feature = "alloc")]
impl Drop for XmssPrivateKey {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

#[cfg(feature = "alloc")]
impl crate::zeroize::ZeroizeOnDrop for XmssPrivateKey {}

impl XmssPublicKey {
    /// The parameter set this key belongs to.
    pub fn parameter_set(&self) -> XmssParamSet {
        self.set
    }

    /// Verifies `sig` over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let p = self.set.params();
        let n = p.n;
        core_verify(&p, &self.bytes[..n], &self.bytes[n..2 * n], sig, msg)
    }

    /// The raw public key bytes (`root ‖ PUB_SEED`).
    ///
    /// The backing array is sized for the widest parameter set, so this slices
    /// to the `2n` actually in use — returning the whole array would append
    /// trailing zeros for the `n = 24` sets.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.params().pk_bytes()]
    }

    /// Parses a raw public key (`root ‖ PUB_SEED`) for parameter `set`.
    pub fn from_bytes(set: XmssParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.params().pk_bytes() {
            return Err(Error::InvalidKey);
        }
        let mut b = [0u8; 2 * MAX_N];
        b[..bytes.len()].copy_from_slice(bytes);
        Ok(XmssPublicKey { set, bytes: b })
    }
}

// ---------------------------------------------------------------------------
// Public XMSS^MT key API
// ---------------------------------------------------------------------------

#[cfg(feature = "alloc")]
/// A stateful XMSS^MT signing key (RFC 8391 §4.2).
///
/// Same single-use-per-index discipline as [`XmssPrivateKey`]; see the [module
/// docs](self). Not [`Clone`].
pub struct XmssMtPrivateKey {
    set: XmssMtParamSet,
    bytes: Vec<u8>,
    /// In-memory, non-serialized cache of built subtrees (public node hashes);
    /// holds at most one subtree per layer along the current index path.
    cache: SubtreeCache,
}

/// An XMSS^MT verification key (`root ‖ PUB_SEED`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct XmssMtPublicKey {
    set: XmssMtParamSet,
    /// `root ‖ PUB_SEED` — see [`XmssPublicKey::bytes`].
    bytes: [u8; 2 * MAX_N],
}

#[cfg(feature = "alloc")]
impl XmssMtPrivateKey {
    /// The parameter set this key was generated for.
    pub fn parameter_set(&self) -> XmssMtParamSet {
        self.set
    }

    /// Deterministically derives a key pair from a `3n`-byte seed
    /// (`SK_SEED ‖ SK_PRF ‖ PUB_SEED`).
    ///
    /// # Security
    ///
    /// The returned key **always starts at index `0`**: this constructor
    /// carries no signing state. Calling it twice with the same seed yields
    /// two keys that will sign with the *same* one-time (WOTS+) keys, and two
    /// signatures from one WOTS+ key let anyone forge signatures. Never call it
    /// more than once with the same seed material for a key that signs real
    /// messages; in particular, do not use it to "reload" a key.
    ///
    /// For live keys, create the key once with [`generate`](Self::generate),
    /// and persist the advancing state with [`to_bytes`](Self::to_bytes) after
    /// every signature, restoring it with [`from_bytes`](Self::from_bytes).
    /// Reserve this constructor for test vectors and reproducible fixtures.
    ///
    /// # Panics
    ///
    /// Panics if `seed` is shorter than `3n` bytes.
    pub fn from_seed(set: XmssMtParamSet, seed: &[u8]) -> Self {
        let p = set.params();
        assert!(
            seed.len() >= 3 * p.n,
            "XMSS^MT from_seed: seed must be 3n bytes"
        );
        let (bytes, _pk, top) = core_keygen(&p, &seed[..3 * p.n]);
        XmssMtPrivateKey {
            set,
            bytes,
            cache: SubtreeCache::seeded(p.d - 1, 0, top),
        }
    }

    /// Generates a fresh key pair from a cryptographically secure `rng`.
    pub fn generate<R: RngCore + CryptoRng>(set: XmssMtParamSet, rng: &mut R) -> Self {
        let p = set.params();
        let mut seed = vec![0u8; 3 * p.n];
        rng.fill_bytes(&mut seed);
        let sk = Self::from_seed(set, &seed);
        wipe(&mut seed);
        sk
    }

    /// The matching public key.
    pub fn public_key(&self) -> XmssMtPublicKey {
        let p = self.set.params();
        let n = p.n;
        let mut bytes = [0u8; 2 * MAX_N];
        bytes[..n].copy_from_slice(&self.bytes[p.index_bytes + 2 * n..p.index_bytes + 3 * n]);
        bytes[n..2 * n].copy_from_slice(&self.bytes[p.index_bytes + 3 * n..p.index_bytes + 4 * n]);
        XmssMtPublicKey {
            set: self.set,
            bytes,
        }
    }

    /// The next leaf index that will be consumed by [`sign`](Self::sign).
    pub fn index(&self) -> u64 {
        let p = self.set.params();
        bytes_to_idx(&self.bytes[..p.index_bytes])
    }

    /// The number of one-time keys still available.
    ///
    /// This is exactly the number of times [`sign`](Self::sign) will still
    /// succeed, so it uses the same exhaustion threshold `sign` does: normally
    /// `2^h − idx`, but `2^h − 1 − idx` for the `h = 40` sets, whose index field
    /// is exactly `h` bits wide and therefore cannot hold the `2^h` spent
    /// sentinel — there the last leaf is sacrificed (see
    /// `Params::exhausted_index`). Reporting `2^h − idx` for those sets claimed
    /// one signature more than the key can actually issue.
    pub fn remaining(&self) -> u64 {
        let p = self.set.params();
        p.exhausted_index()
            .unwrap_or(u64::MAX)
            .saturating_sub(self.index())
    }

    /// Signs `msg`, consuming the current one-time key and advancing the index.
    ///
    /// **Persist `self.to_bytes()` before releasing the returned signature.**
    /// Returns [`Error::KeyExhausted`] when no one-time keys remain, and
    /// [`Error::InvalidKey`], without consuming an index, when the key's stored
    /// root is not the one its seeds derive.
    pub fn sign(&mut self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let p = self.set.params();
        let idx = self.index();
        // `exhausted_index()` is `None` for h >= 64 (no overflow possible) and,
        // crucially, returns `2^h - 1` instead of `2^h` for the h=40 sets whose
        // index field is exactly `h` bits wide — there `2^h` would wrap to 0 on
        // store and reuse leaf 0's one-time key.
        if p.exhausted_index().is_some_and(|max| idx >= max) {
            return Err(Error::KeyExhausted);
        }
        let view = SkView {
            p: &p,
            bytes: &self.bytes,
        };
        check_stored_root(&p, &view, &mut self.cache)?;
        // Reserve `idx` before signing — see `XmssPrivateKey::sign`.
        idx_to_bytes(idx + 1, &mut self.bytes[..p.index_bytes]);
        let view = SkView {
            p: &p,
            bytes: &self.bytes,
        };
        Ok(core_sign(&p, &view, idx, msg, &mut self.cache))
    }

    /// The serialized signing key: `magic ‖ oid ‖ raw_sk`. Persist after every
    /// sign; the embedded index makes the state recoverable.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.bytes.len());
        out.extend_from_slice(MTSK_MAGIC);
        out.extend_from_slice(&self.set.oid().to_be_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Parses a signing key previously produced by [`to_bytes`](Self::to_bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 8 || &bytes[..4] != MTSK_MAGIC {
            return Err(Error::InvalidKey);
        }
        let oid = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let set = XmssMtParamSet::from_oid(oid).ok_or(Error::InvalidKey)?;
        let p = set.params();
        let raw = &bytes[8..];
        if raw.len() != p.sk_bytes() {
            return Err(Error::InvalidKey);
        }
        validate_raw_sk(&p, raw)?;
        Ok(XmssMtPrivateKey {
            set,
            bytes: raw.to_vec(),
            cache: SubtreeCache::default(),
        })
    }
}

#[cfg(feature = "alloc")]
impl Drop for XmssMtPrivateKey {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

#[cfg(feature = "alloc")]
impl crate::zeroize::ZeroizeOnDrop for XmssMtPrivateKey {}

impl XmssMtPublicKey {
    /// The parameter set this key belongs to.
    pub fn parameter_set(&self) -> XmssMtParamSet {
        self.set
    }

    /// Verifies `sig` over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let p = self.set.params();
        let n = p.n;
        core_verify(&p, &self.bytes[..n], &self.bytes[n..2 * n], sig, msg)
    }

    /// The raw public key bytes (`root ‖ PUB_SEED`).
    ///
    /// The backing array is sized for the widest parameter set, so this slices
    /// to the `2n` actually in use — returning the whole array would append
    /// trailing zeros for the `n = 24` sets.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes[..self.set.params().pk_bytes()]
    }

    /// Parses a raw public key for parameter `set`.
    pub fn from_bytes(set: XmssMtParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.params().pk_bytes() {
            return Err(Error::InvalidKey);
        }
        let mut b = [0u8; 2 * MAX_N];
        b[..bytes.len()].copy_from_slice(bytes);
        Ok(XmssMtPublicKey { set, bytes: b })
    }
}

// The RFC 8391 vector suite exercises keygen and signing, which are
// `alloc`-gated (the subtree cache is runtime-sized); `nobuf_tests` covers the
// allocator-free verification path.
#[cfg(all(test, feature = "alloc"))]
mod tests;

#[cfg(test)]
mod nobuf_tests {
    use super::*;

    /// Verification — the path a constrained device actually runs — must work
    /// with no allocator. The key and signature are produced by the
    /// `alloc`-gated signer, then checked through the same API a no-alloc build
    /// would use.
    #[cfg(feature = "alloc")]
    #[test]
    fn verify_roundtrip() {
        let set = XmssParamSet::Sha2_10_256;
        let seed = [7u8; 96];
        let mut sk = XmssPrivateKey::from_seed(set, &seed);
        let pk = sk.public_key();
        let sig = sk.sign(b"firmware").expect("sign");
        assert!(pk.verify(b"firmware", &sig));
        assert!(!pk.verify(b"other", &sig));
    }

    /// The fixed-size public key round-trips through its raw encoding, which is
    /// what a device stores in ROM.
    #[test]
    fn public_key_roundtrip_no_alloc() {
        let set = XmssParamSet::Sha2_10_256;
        let raw = [0x5au8; 64];
        let pk = XmssPublicKey::from_bytes(set, &raw[..set.params().pk_bytes()]).expect("parse");
        assert_eq!(pk.to_bytes(), &raw[..set.params().pk_bytes()]);
        assert_eq!(pk.parameter_set(), set);
        // A wrong length is rejected rather than silently padded.
        assert!(XmssPublicKey::from_bytes(set, &raw[..10]).is_err());
    }

    /// A garbage signature must be rejected without allocating (and without
    /// panicking on the length arithmetic).
    #[test]
    fn rejects_malformed_signature_no_alloc() {
        let set = XmssParamSet::Sha2_10_256;
        let raw = [0x11u8; 64];
        let pk = XmssPublicKey::from_bytes(set, &raw[..set.params().pk_bytes()]).expect("parse");
        assert!(!pk.verify(b"m", &[]));
        assert!(!pk.verify(b"m", &[0u8; 32]));
    }
}
