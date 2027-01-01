//! AES-GCM — Galois/Counter Mode authenticated encryption (NIST SP 800-38D).
//!
//! GCM combines CTR-mode confidentiality with a GHASH authenticator over the
//! GF(2¹²⁸) field. The field multiply here is the branchless, table-free
//! bit-by-bit algorithm, so it leaks nothing about the (secret) hash subkey
//! through cache timing.
//!
//! A given (key, nonce) pair must **never** be reused: nonce reuse in GCM is
//! catastrophic, revealing the hash subkey and breaking authenticity.

use super::{AeadError, BlockCipher, TagMismatch};
use crate::ct::ConstantTimeEq;
use crate::zeroize::{Zeroize, ZeroizeOnDrop};

/// GF(2¹²⁸) reduction constant `R = 11100001 ‖ 0¹²⁰` in the GCM bit ordering.
const R: u128 = 0xe1000000000000000000000000000000;

/// Multiplies two field elements in GF(2¹²⁸) using the GCM bit convention,
/// in constant time (128 fixed iterations, no branches or table lookups).
fn gf_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    let mut i = 0;
    while i < 128 {
        // GCM bit i of x is u128 bit (127 - i): process from the left.
        let xi = (x >> (127 - i)) & 1;
        z ^= 0u128.wrapping_sub(xi) & v;
        // Shift v right (toward GCM bit 127); reduce if the bit shifted out set.
        let lsb = v & 1;
        v >>= 1;
        v ^= 0u128.wrapping_sub(lsb) & R;
        i += 1;
    }
    z
}

/// Loads up to 16 bytes as a big-endian block, zero-padded on the right.
#[inline]
fn load_block(chunk: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    b[..chunk.len()].copy_from_slice(chunk);
    u128::from_be_bytes(b)
}

/// Increments the rightmost 32 bits of a counter block (GCM `inc32`).
#[inline]
fn inc32(block: u128) -> u128 {
    let ctr = (block as u32).wrapping_add(1);
    (block & !0xffff_ffffu128) | ctr as u128
}

/// Sanity-checks the `(round_keys, nr)` pair a [`BlockCipher`] hands to the
/// fused GCM kernel. The hook is a public (if `#[doc(hidden)]`) overridable
/// trait method, so a safe third-party implementation could return anything;
/// the kernel dereferences the schedule through a raw pointer for
/// `16 * (nr + 1)` bytes, so nothing may be taken on trust.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(feature = "std", target_arch = "aarch64")
))]
fn fused_schedule_ok(rk: &[u8], nr: usize) -> bool {
    matches!(nr, 10 | 12 | 14) && rk.len() >= 16 * (nr + 1)
}

/// Whether this CPU implements the AES instruction-set extension the fused
/// kernel executes (AES-NI on x86_64, FEAT_AES on aarch64). Re-checked here
/// rather than trusting `hw_aes_schedule`'s word for it.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(feature = "std", target_arch = "aarch64")
))]
#[inline]
fn hw_aes_available() -> bool {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        crate::cpu::aes()
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::cpu::aes()
    }
}

/// AES-GCM context, parameterized over the underlying block cipher.
#[derive(Clone)]
pub struct Gcm<C: BlockCipher> {
    cipher: C,
    /// Hash subkey `H = E_K(0¹²⁸)`.
    h: u128,
    /// Whether to use the hardware (PCLMULQDQ / PMULL) GHASH multiply. Probed
    /// once at construction; the software `gf_mul` is the fallback. Only
    /// present on the targets that have a hardware GHASH backend (x86_64 and
    /// aarch64, with `std` for the runtime feature probe).
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(feature = "std", target_arch = "aarch64")
    ))]
    ghash_hw: bool,
    /// Precomputed hash-subkey powers for the aggregated (multi-block,
    /// single-reduction) hardware GHASH, computed once here so neither the
    /// bulk hash nor the fused CTR+GHASH loop rederives them per message. On
    /// aarch64 `hpow[i] = H^{i+1}`; on x86_64 the wide kernels' table (see
    /// `wide_x86::ghash_table`). All zero when the hardware backend is absent.
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(feature = "std", target_arch = "aarch64")
    ))]
    hpow: HTable,
    /// The x86_64 kernel tier probed at construction (`Some` exactly when
    /// `ghash_hw` is set): the proof the wide kernels may run.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    tier: Option<super::aes::wide_x86::Tier>,
}

/// The hash-key power table of the hardware GHASH.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
type HTable = super::aes::wide_x86::HTable;
#[cfg(all(feature = "std", target_arch = "aarch64"))]
type HTable = [u128; 8];

impl<C: BlockCipher> Gcm<C> {
    /// Creates a GCM context, deriving the hash subkey from `cipher`.
    #[allow(unsafe_code)]
    pub fn new(cipher: C) -> Self {
        let mut h_bytes = [0u8; 16];
        cipher.encrypt_block(&mut h_bytes);
        let h = u128::from_be_bytes(h_bytes);
        // `H` forges tags for every nonce; `Drop` wipes the copy in `self`.
        h_bytes.zeroize();
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let (ghash_hw, hpow, tier) = {
            let tier = super::aes::wide_x86::tier();
            let hp = match tier {
                // SAFETY: every tier includes PCLMULQDQ, SSE2 and SSSE3.
                Some(_) => unsafe { super::aes::wide_x86::ghash_table(h) },
                None => [0u128; super::aes::wide_x86::HTAB_LEN],
            };
            (tier.is_some(), hp, tier)
        };
        #[cfg(all(feature = "std", target_arch = "aarch64"))]
        let (ghash_hw, hpow) = {
            let hw = super::clmul::supported();
            let mut hp = [0u128; 8];
            if hw {
                hp[0] = h;
                for i in 1..8 {
                    // SAFETY: `supported()` confirmed the carryless-multiply
                    // features `gf_mul` requires.
                    hp[i] = unsafe { super::clmul::gf_mul(hp[i - 1], h) };
                }
            }
            (hw, hp)
        };
        Gcm {
            cipher,
            h,
            #[cfg(any(
                all(target_arch = "x86_64", target_feature = "sse2"),
                all(feature = "std", target_arch = "aarch64")
            ))]
            ghash_hw,
            #[cfg(any(
                all(target_arch = "x86_64", target_feature = "sse2"),
                all(feature = "std", target_arch = "aarch64")
            ))]
            hpow,
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            tier,
        }
    }

    /// Aggregated hardware GHASH of the whole blocks `blocks` into `x`. Only
    /// called with `ghash_hw` set.
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(feature = "std", target_arch = "aarch64")
    ))]
    #[allow(unsafe_code)]
    #[inline]
    fn ghash_bulk(&self, x: u128, blocks: &[u8]) -> u128 {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            match self.tier {
                Some(t) => super::aes::wide_x86::hash_blocks::<true>(t, &self.hpow, x, blocks),
                None => blocks
                    .chunks_exact(16)
                    .fold(x, |x, b| self.mul_h(x ^ load_block(b))),
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: `ghash_hw` is only set when `clmul::supported()`
            // confirmed the carryless-multiply features `ghash_blocks` requires.
            unsafe { super::clmul::ghash_blocks(x, &self.hpow, blocks) }
        }
    }

    /// GF(2¹²⁸) multiply by the hash subkey, dispatched to the hardware GHASH
    /// when available. Both paths are constant-time and return identical values.
    #[inline]
    #[allow(unsafe_code)]
    fn mul_h(&self, x: u128) -> u128 {
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        ))]
        if self.ghash_hw {
            // SAFETY: `ghash_hw` is only set when `clmul::supported()` confirmed
            // the PCLMULQDQ/SSSE3 features this function requires.
            return unsafe { super::clmul::gf_mul(x, self.h) };
        }
        gf_mul(x, self.h)
    }

    /// Computes the pre-counter block `J0` for a nonce of any length.
    pub(super) fn j0(&self, nonce: &[u8]) -> u128 {
        if nonce.len() == 12 {
            // Recommended case: J0 = IV ‖ 0³¹ ‖ 1.
            let mut block = [0u8; 16];
            block[..12].copy_from_slice(nonce);
            block[15] = 1;
            u128::from_be_bytes(block)
        } else {
            // J0 = GHASH_H(IV padded ‖ 0⁶⁴ ‖ [len(IV)]₆₄).
            let mut x = 0u128;
            for chunk in nonce.chunks(16) {
                x = self.mul_h(x ^ load_block(chunk));
            }
            x = self.mul_h(x ^ (nonce.len() as u128 * 8));
            x
        }
    }

    /// GHASH over associated data `aad` and ciphertext `ct`.
    #[allow(unsafe_code)]
    fn ghash(&self, aad: &[u8], ct: &[u8]) -> u128 {
        let mut x = 0u128;
        for chunk in aad.chunks(16) {
            x = self.mul_h(x ^ load_block(chunk));
        }
        // The ciphertext is the bulk; on a hardware GHASH backend fold its full
        // blocks via the aggregated-reduction path (one reduction per four
        // blocks), leaving any partial trailing block to the serial multiply.
        // NB: keep `ct` intact — the length block below reads `ct.len()`.
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        ))]
        let tail = if self.ghash_hw {
            let full = ct.len() & !15;
            x = self.ghash_bulk(x, &ct[..full]);
            &ct[full..]
        } else {
            ct
        };
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        )))]
        let tail = ct;
        for chunk in tail.chunks(16) {
            x = self.mul_h(x ^ load_block(chunk));
        }
        // Length block: [len(aad)]₆₄ ‖ [len(ct)]₆₄, in bits.
        let len_block = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
        self.mul_h(x ^ len_block)
    }

    /// Folds `data` into the GHASH accumulator `x`, zero-padding a trailing
    /// partial block, and returns the new accumulator.
    ///
    /// This is the streaming half of [`Self::ghash`]; [`super::Gmac`] drives it
    /// a block at a time so it never has to buffer the message. Note that a
    /// partial `data` terminates the block stream — GHASH is only associative
    /// across whole 16-byte blocks — so callers that keep feeding must pass
    /// whole blocks until the last call.
    #[allow(unsafe_code)]
    pub(super) fn ghash_fold(&self, mut x: u128, data: &[u8]) -> u128 {
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        ))]
        let tail = if self.ghash_hw {
            let full = data.len() & !15;
            x = self.ghash_bulk(x, &data[..full]);
            &data[full..]
        } else {
            data
        };
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        )))]
        let tail = data;
        for chunk in tail.chunks(16) {
            x = self.mul_h(x ^ load_block(chunk));
        }
        x
    }

    /// Absorbs the GHASH length block and returns the tag
    /// `E_K(J0) ⊕ GHASH_H(...)`, given an accumulator `x` that already covers
    /// `aad_len` bytes of AAD and `ct_len` bytes of ciphertext.
    pub(super) fn tag_from_ghash(&self, j0: u128, x: u128, aad_len: u64, ct_len: u64) -> [u8; 16] {
        let len_block = ((aad_len as u128 * 8) << 64) | (ct_len as u128 * 8);
        self.mask_tag(j0, self.mul_h(x ^ len_block))
    }

    /// `E_K(J0) ⊕ s`, for the finished GHASH value `s`.
    #[inline]
    fn mask_tag(&self, j0: u128, s: u128) -> [u8; 16] {
        let mut ej0 = j0.to_be_bytes();
        self.cipher.encrypt_block(&mut ej0);
        let tag = (u128::from_be_bytes(ej0) ^ s).to_be_bytes();
        // With the (public) tag the mask gives the GHASH value, and from that
        // `H` can be solved for; do not leave it in the frame.
        ej0.zeroize();
        tag
    }

    /// XORs the GCTR keystream (counter increments only its low 32 bits) into
    /// `buf`, starting from `counter`.
    ///
    /// Keystream blocks are generated a window at a time and permuted with the
    /// batched [`encrypt_blocks`](super::BlockCipher::encrypt_blocks), so a
    /// hardware AES backend pipelines them; the per-block counter sequence is
    /// identical to the scalar form.
    fn gctr(&self, counter: u128, buf: &mut [u8]) {
        super::ctr::windowed_ctr(
            counter.to_be_bytes(),
            buf,
            // GCM advances the rightmost 32 bits of the big-endian block.
            |b| *b = inc32(u128::from_be_bytes(*b)).to_be_bytes(),
            |ks| self.cipher.encrypt_blocks(ks),
        );
    }

    /// Computes the authentication tag `E_K(J0) ⊕ GHASH(aad, ct)`.
    fn tag(&self, j0: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
        self.mask_tag(j0, self.ghash(aad, ct))
    }

    /// Folds `data` (any length; the final partial block is zero-padded) into
    /// the GHASH accumulator `x` via the aggregated hardware path. Only called
    /// from the fused path, i.e. with `ghash_hw` set.
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(feature = "std", target_arch = "aarch64")
    ))]
    #[allow(unsafe_code)]
    fn ghash_partial(&self, mut x: u128, data: &[u8]) -> u128 {
        let full = data.len() & !15;
        if full > 0 {
            x = self.ghash_bulk(x, &data[..full]);
        }
        if full < data.len() {
            x = self.mul_h(x ^ load_block(&data[full..]));
        }
        x
    }

    /// Single-pass AES-CTR ⊕ GHASH ("stitched") implementation of the GCM
    /// bulk work, used when both a hardware AES schedule and the carryless
    /// multiplier are available. Interleaving the two dependency chains in one
    /// loop lets the CPU's AES units and carryless multiplier run
    /// concurrently, where the generic path makes two serial passes over the
    /// buffer.
    ///
    /// Encrypts (`encrypt = true`) or decrypts (`false`) `buffer` in place and
    /// returns the authentication tag; `None` means no fused backend, caller
    /// falls back to the generic path. NB: on decrypt the tag is computed but
    /// NOT verified here — and the buffer has already been decrypted — so the
    /// caller must check the tag and restore the ciphertext on mismatch.
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(feature = "std", target_arch = "aarch64")
    ))]
    #[allow(unsafe_code)]
    fn crypt_fused(
        &self,
        j0: u128,
        aad: &[u8],
        buffer: &mut [u8],
        encrypt: bool,
    ) -> Option<[u8; 16]> {
        if !self.ghash_hw {
            return None;
        }
        let (rk, nr) = self.cipher.hw_aes_schedule()?;
        // `hw_aes_schedule` is an overridable trait method, so its answer is
        // untrusted: a third-party `BlockCipher` could hand back a short
        // schedule, a bogus round count, or claim hardware AES on a CPU
        // without it. The kernel below reads `16 * (nr + 1)` bytes through a
        // raw pointer and executes AES instructions, so validate all of it
        // and fall back to the generic two-pass path on any mismatch.
        if !fused_schedule_ok(rk, nr) || !hw_aes_available() {
            return None;
        }
        // The wide kernels' tier also covers AES-NI (and VAES for the wider
        // ones), checked against the CPU at construction.
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let tier = self.tier?;
        let total_len = buffer.len();

        // AAD prefix of the GHASH (outside the bulk loop).
        let mut x = self.ghash_partial(0, aad);
        let ctr0 = inc32(j0);

        // x86_64: the wide kernels take every whole block, stitched in
        // groups of eight vectors with their own shorter tail groups.
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let fused = {
            let full = total_len & !15;
            x = super::aes::wide_x86::gcm_crypt(
                tier,
                rk,
                nr,
                ctr0,
                &self.hpow,
                x,
                &mut buffer[..full],
                encrypt,
            );
            full
        };

        // aarch64: whole 128-byte (8-block) groups run through the fused loop.
        #[cfg(target_arch = "aarch64")]
        let fused = total_len & !127;
        #[cfg(target_arch = "aarch64")]
        if fused > 0 {
            // SAFETY: `ghash_hw` confirmed the carryless multiplier
            // (PCLMULQDQ/SSSE3 or PMULL/NEON) and the runtime check above
            // confirmed the AES extension — the features the kernel requires;
            // `fused_schedule_ok` checked `nr ∈ {10, 12, 14}` and
            // `rk.len() >= 16 * (nr + 1)`.
            x = unsafe {
                super::clmul::ctr_ghash_fused(
                    rk,
                    nr,
                    ctr0,
                    &self.hpow,
                    x,
                    &mut buffer[..fused],
                    encrypt,
                )
            };
        }

        // Tail (aarch64: < 8 blocks; x86_64: the final partial block, if
        // any): generic windowed CTR + aggregated GHASH. The counter after
        // `fused/16` blocks; GCM `inc32` wraps modulo 2³².
        let ctr_tail =
            (ctr0 & !0xffff_ffffu128) | ((ctr0 as u32).wrapping_add((fused / 16) as u32) as u128);
        let tail = &mut buffer[fused..];
        if encrypt {
            self.gctr(ctr_tail, tail);
            x = self.ghash_partial(x, tail);
        } else {
            // Hash the ciphertext before overwriting it with plaintext.
            x = self.ghash_partial(x, tail);
            self.gctr(ctr_tail, tail);
        }

        // Length block, then the tag mask E_K(J0).
        let len_block = ((aad.len() as u128 * 8) << 64) | (total_len as u128 * 8);
        Some(self.mask_tag(j0, self.mul_h(x ^ len_block)))
    }

    /// NIST SP 800-38D §5.2.1.1: |IV| ∈ [1, 2^64−1] bits. We surface the
    /// upper end as a byte cap; the lower end forbids zero-length nonces.
    ///
    /// Computed in `u64` and saturated to `usize::MAX` so 16/32-bit targets
    /// (where `1usize << 61` would not even compile) keep a valid bound: any
    /// slice they can address is shorter than 2^61 − 1 bytes anyway.
    const MAX_NONCE_LEN: usize = {
        const CAP: u64 = (1u64 << 61) - 1;
        if CAP > usize::MAX as u64 {
            usize::MAX
        } else {
            CAP as usize
        }
    };
    /// NIST SP 800-38D §5.2.1.1: |P| ≤ 2^39 − 256 bits, i.e. `(1<<36) − 32`
    /// bytes. Above this, the 32-bit GCTR counter wraps and reuses keystream.
    pub const MAX_PLAINTEXT_LEN: u64 = (1u64 << 36) - 32;

    fn validate(nonce: &[u8], buffer: &[u8]) -> Result<(), AeadError> {
        // On 16/32-bit targets (e.g. `wasm32`) `MAX_NONCE_LEN` saturates to
        // `usize::MAX`, so `nonce.len() <= MAX_NONCE_LEN` is trivially true —
        // no addressable slice can reach 2^61 bytes there. The check is kept
        // for its meaning on 64-bit targets; silence the vacuous-comparison
        // lint that only fires where `usize` is narrower than 61 bits.
        #[allow(clippy::absurd_extreme_comparisons)]
        if nonce.is_empty() || nonce.len() > Self::MAX_NONCE_LEN {
            return Err(AeadError::InvalidNonceLength);
        }
        if (buffer.len() as u64) > Self::MAX_PLAINTEXT_LEN {
            return Err(AeadError::InputTooLong);
        }
        Ok(())
    }

    /// The panic the infallible entry points raise for a parameter the
    /// fallible twins would have reported as `e`. Kept mode-specific so the
    /// documented panic messages cite the limit that was crossed.
    fn reject(e: AeadError) -> ! {
        match e {
            AeadError::InvalidNonceLength => {
                panic!("AES-GCM nonce must be 1..=2^61-1 bytes (NIST SP 800-38D §5.2.1.1)")
            }
            AeadError::InputTooLong => {
                panic!("AES-GCM plaintext exceeds 2^39 − 256 bits (NIST SP 800-38D §5.2.1.1)")
            }
            other => panic!("AES-GCM: {other}"),
        }
    }

    /// Encrypts `buffer` in place and returns the 16-byte authentication tag,
    /// binding the optional `aad`.
    ///
    /// # Panics
    /// Panics if `nonce.is_empty()` or `buffer.len()` exceeds the NIST
    /// SP 800-38D plaintext cap (`2^39 − 256` bits). Callers whose nonce
    /// length comes from untrusted input should use
    /// [`try_encrypt`](Self::try_encrypt).
    pub fn encrypt(&self, nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> [u8; 16] {
        self.try_encrypt(nonce, aad, buffer)
            .unwrap_or_else(|e| Self::reject(e))
    }

    /// Fallible [`encrypt`](Self::encrypt): returns
    /// [`AeadError::InvalidNonceLength`] for an empty (or > `2^61 − 1` byte)
    /// nonce and [`AeadError::InputTooLong`] past the NIST plaintext cap,
    /// instead of panicking. `buffer` is untouched on error.
    pub fn try_encrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        Self::validate(nonce, buffer)?;
        let j0 = self.j0(nonce);
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        ))]
        if let Some(tag) = self.crypt_fused(j0, aad, buffer, true) {
            return Ok(tag);
        }
        self.gctr(inc32(j0), buffer);
        Ok(self.tag(j0, aad, buffer))
    }

    /// Verifies `tag` and, only if it matches, decrypts `buffer` in place.
    ///
    /// The tag is checked in constant time. On mismatch [`TagMismatch`] is
    /// returned and `buffer` holds the original ciphertext on return.
    ///
    /// How that is achieved depends on the code path. The portable two-pass
    /// implementation hashes first and never touches `buffer` unless the tag
    /// matched. The fused AES + carryless-multiply path (the default on
    /// x86_64 with AES-NI/PCLMULQDQ and on aarch64 with FEAT_AES/PMULL, under
    /// `std`) decrypts *while* it hashes, so the full buffer is decrypted in
    /// place first and a second CTR pass re-encrypts it when the tag turns out
    /// to be wrong.
    ///
    /// The consequence is that on that path unauthenticated plaintext genuinely
    /// exists in `buffer` between those two passes. That is invisible to a
    /// caller that owns the buffer, but it is observable — and therefore a
    /// real leak — if `buffer` aliases memory another party can read
    /// concurrently (a `MAP_SHARED` mapping, an `io_uring`/DMA region), and
    /// the restoring pass does not run if a panic unwinds between them.
    /// Decrypt into private memory and copy out after `Ok`.
    ///
    /// # Panics
    /// Panics if `nonce.is_empty()` or `buffer.len()` exceeds the NIST cap.
    /// Callers whose nonce length comes from untrusted input should use
    /// [`try_decrypt`](Self::try_decrypt).
    pub fn decrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), TagMismatch> {
        match self.try_decrypt(nonce, aad, buffer, tag) {
            Ok(()) => Ok(()),
            Err(AeadError::TagMismatch) => Err(TagMismatch),
            Err(e) => Self::reject(e),
        }
    }

    /// Fallible [`decrypt`](Self::decrypt): reports a bad nonce length or an
    /// over-long input as [`AeadError::InvalidNonceLength`] /
    /// [`AeadError::InputTooLong`] instead of panicking, and a failed tag
    /// check as [`AeadError::TagMismatch`]. The buffer contract is the same
    /// as `decrypt`'s: on any error it holds the original ciphertext.
    pub fn try_decrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        self.decrypt_inner(nonce, aad, buffer, tag)
    }

    /// Smallest truncated tag [`try_encrypt_truncated`](Self::try_encrypt_truncated)
    /// / [`try_decrypt_truncated`](Self::try_decrypt_truncated) accept, in bytes.
    pub const MIN_TAG_LEN: usize = 4;

    /// Encrypts `buffer` in place and writes a **truncated** authentication
    /// tag of `tag.len()` bytes — the leftmost `tag.len()` bytes of the full
    /// 16-byte tag (NIST SP 800-38D §5.2.1.2, `MSB_t`).
    ///
    /// Any length in `4..=16` is accepted, matching OpenSSL's
    /// `EVP_CTRL_GCM_SET_TAG` / PHP's `openssl_encrypt(…, $tag, …, $tag_length)`.
    /// SP 800-38D itself only approves 16, 15, 14, 13 and 12 bytes in general,
    /// and 8 or 4 bytes under the strict message-length / invocation limits
    /// of its Appendix C; shorter tags make forgeries proportionally cheaper,
    /// so use them only for interoperability. Every other length is rejected
    /// with [`AeadError::InvalidTagLength`] (before `buffer` is touched).
    ///
    /// Other errors are as for [`try_encrypt`](Self::try_encrypt).
    pub fn try_encrypt_truncated(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), AeadError> {
        Self::check_tag_len(tag.len())?;
        let full = self.try_encrypt(nonce, aad, buffer)?;
        tag.copy_from_slice(&full[..tag.len()]);
        Ok(())
    }

    /// Verifies a **truncated** tag (`tag.len()` in `4..=16`, see
    /// [`try_encrypt_truncated`](Self::try_encrypt_truncated)) and, only if it
    /// matches, decrypts `buffer` in place.
    ///
    /// The leftmost `tag.len()` bytes of the recomputed tag are compared with
    /// `tag` in constant time. A tag length outside `4..=16` is reported as
    /// [`AeadError::InvalidTagLength`]; everything else — including the buffer
    /// contract on [`AeadError::TagMismatch`] — is as for
    /// [`try_decrypt`](Self::try_decrypt).
    pub fn try_decrypt_truncated(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), AeadError> {
        Self::check_tag_len(tag.len())?;
        self.decrypt_inner(nonce, aad, buffer, tag)
    }

    fn check_tag_len(len: usize) -> Result<(), AeadError> {
        if (Self::MIN_TAG_LEN..=16).contains(&len) {
            Ok(())
        } else {
            Err(AeadError::InvalidTagLength)
        }
    }

    /// Shared decrypt path: `tag` is 1..=16 bytes (validated by the callers)
    /// and is compared against the same-length prefix of the full tag.
    fn decrypt_inner(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), AeadError> {
        Self::validate(nonce, buffer)?;
        let t = tag.len();
        let j0 = self.j0(nonce);
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        ))]
        if let Some(mut expected) = self.crypt_fused(j0, aad, buffer, false) {
            // The accept/reject verdict is the public outcome of decryption.
            let ok = expected[..t].ct_eq(tag).declassify();
            // For a forgery this is the tag the forger was missing.
            expected.zeroize();
            if ok {
                return Ok(());
            }
            // The stitched pass decrypts while it hashes, so `buffer` already
            // holds the (unauthenticated) plaintext; re-applying the keystream
            // restores the ciphertext before returning, upholding the
            // documented contract. The plaintext never leaves this function.
            self.gctr(inc32(j0), buffer);
            return Err(AeadError::TagMismatch);
        }
        // GHASH is computed over the ciphertext, which is still in `buffer`.
        let mut expected = self.tag(j0, aad, buffer);
        // The accept/reject verdict is the public outcome of decryption.
        let ok = expected[..t].ct_eq(tag).declassify();
        expected.zeroize();
        if !ok {
            return Err(AeadError::TagMismatch);
        }
        self.gctr(inc32(j0), buffer);
        Ok(())
    }
}

impl<C: BlockCipher> Drop for Gcm<C> {
    fn drop(&mut self) {
        // Best-effort wipe of the GHASH subkey `H = E_K(0¹²⁸)` and its
        // precomputed powers, which are secret-equivalent (they let an
        // attacker forge tags, and nonce reuse already leaks H). `Zeroize`
        // gives volatile stores plus a compiler fence, so LLVM cannot elide
        // them as dead stores; the key itself lives in `cipher`, whose own
        // `Drop` wipes it.
        self.h.zeroize();
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        ))]
        {
            self.hpow.zeroize();
        }
    }
}

impl<C: BlockCipher> ZeroizeOnDrop for Gcm<C> {}

/// AES-128 in GCM mode.
pub type Aes128Gcm = Gcm<super::Aes128>;
/// AES-256 in GCM mode.
pub type Aes256Gcm = Gcm<super::Aes256>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Aes128;
    use crate::test_util::from_hex;

    fn gcm128(key_hex: &str) -> Gcm<Aes128> {
        Gcm::new(Aes128::new(&from_hex::<16>(key_hex)))
    }

    /// The hardware (PCLMULQDQ) GHASH multiply must return exactly the same
    /// value as the constant-time software `gf_mul` for every input — this pins
    /// the reflected bit-order/reduction. Runs only where the extension exists.
    #[cfg(all(
        feature = "std",
        any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "aarch64"
        )
    ))]
    #[test]
    #[allow(unsafe_code)]
    fn ghash_hardware_matches_software() {
        if !crate::cipher::clmul::supported() {
            std::eprintln!("ghash: SKIPPED hardware/software differential (no carryless multiply)");
            return;
        }
        let mut s = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        // Edge cases plus randomized coverage.
        let edges: [u128; 4] = [0, 1, u128::MAX, 1u128 << 127];
        for &x in &edges {
            for &y in &edges {
                let hw = unsafe { crate::cipher::clmul::gf_mul(x, y) };
                assert_eq!(hw, gf_mul(x, y), "edge x={x:032x} y={y:032x}");
            }
        }
        for _ in 0..20_000 {
            let x = ((next() as u128) << 64) | next() as u128;
            let y = ((next() as u128) << 64) | next() as u128;
            let hw = unsafe { crate::cipher::clmul::gf_mul(x, y) };
            assert_eq!(hw, gf_mul(x, y), "rand x={x:032x} y={y:032x}");
        }
    }

    /// Independent serial-software GHASH reference: `X = 0`, then fold each
    /// 16-byte (zero-padded) block of `aad`, then each block of `ct`, then the
    /// length block — every step a single `gf_mul` by `h`. Deliberately *not*
    /// the aggregated-reduction path, so it cross-checks the hardware
    /// `ghash_blocks` 4-block grouping + serial remainder.
    ///
    /// Gated like its only caller below: without the carryless-multiply
    /// backend there is no aggregated path to cross-check.
    #[cfg(all(
        feature = "std",
        any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "aarch64"
        )
    ))]
    fn ghash_serial_ref(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
        let mut x = 0u128;
        for chunk in aad.chunks(16) {
            x = gf_mul(x ^ load_block(chunk), h);
        }
        for chunk in ct.chunks(16) {
            x = gf_mul(x ^ load_block(chunk), h);
        }
        let len_block = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
        gf_mul(x ^ len_block, h)
    }

    /// Differential guard for the aggregated-reduction GHASH (`clmul::ghash_blocks`,
    /// reached via `Gcm::encrypt`'s hardware path): the real tag must match an
    /// independent serial-software GHASH reference across many ciphertext lengths
    /// — spanning every full/partial 4-block group residue and multiple groups —
    /// and AAD lengths that exercise the AAD→CT accumulator handoff. The shipped
    /// NIST KATs only hit the 0-remainder and single-4-block-group cases.
    #[cfg(all(
        feature = "std",
        any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "aarch64"
        )
    ))]
    #[test]
    fn aggregated_ghash_matches_serial_reference() {
        use std::vec::Vec;
        if !crate::cipher::clmul::supported() {
            std::eprintln!("ghash: SKIPPED aggregated/serial differential (no carryless multiply)");
            return;
        }
        let key = from_hex::<16>("feffe9928665731c6d6a8f9467308308");
        let g = Gcm::new(Aes128::new(&key));
        // H = E_K(0¹²⁸) and J0 for a 12-byte nonce, reconstructed as the code does.
        let mut h = [0u8; 16];
        Aes128::new(&key).encrypt_block(&mut h);
        let h = u128::from_be_bytes(h);
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(&nonce);
        j0[15] = 1;
        let mut ej0 = j0;
        Aes128::new(&key).encrypt_block(&mut ej0);
        let ej0 = u128::from_be_bytes(ej0);

        // msg lengths 0..=200 span 0..12+ blocks → every group/remainder residue
        // and several full groups; AAD lengths probe the AAD→CT handoff.
        for &aad_len in &[0usize, 1, 16, 17, 31, 48, 63] {
            let aad: Vec<u8> = (0..aad_len).map(|i| (i as u8).wrapping_mul(31)).collect();
            for msg_len in 0..=200usize {
                let mut buf: Vec<u8> = (0..msg_len)
                    .map(|i| (i as u8).wrapping_mul(37).wrapping_add(13))
                    .collect();
                let tag = g.encrypt(&nonce, &aad, &mut buf);
                // buf now holds the ciphertext GHASH actually ran over.
                let expected = (ej0 ^ ghash_serial_ref(h, &aad, &buf)).to_be_bytes();
                assert_eq!(
                    tag, expected,
                    "tag mismatch at aad_len={aad_len} msg_len={msg_len}"
                );
            }
        }
    }

    /// Differential guard for the fused (stitched AES-CTR ⊕ GHASH) bulk path:
    /// on hardware with AES-NI + PCLMULQDQ the default context takes the fused
    /// path, while a context built on the software AES backend (no
    /// `hw_aes_schedule`) takes the generic two-pass path. Ciphertext and tag
    /// must be byte-identical across a length sweep covering every block,
    /// 4-block, 8-block-group and partial-block residue, with several AAD
    /// lengths, for encrypt AND decrypt — including tag rejection leaving the
    /// buffer untouched (the fused decrypt must restore the ciphertext).
    /// Without the hardware features both sides take the generic path and the
    /// test still holds trivially.
    #[cfg(all(
        feature = "std",
        any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "aarch64"
        )
    ))]
    #[test]
    fn fused_matches_two_pass() {
        use std::vec::Vec;
        let key128 = from_hex::<16>("feffe9928665731c6d6a8f9467308308");
        let key256 =
            from_hex::<32>("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let fused128 = Gcm::new(Aes128::new(&key128));
        let plain128 = Gcm::new(Aes128::new_software(&key128));
        let fused256 = Gcm::new(crate::cipher::Aes256::new(&key256));
        let plain256 = Gcm::new(crate::cipher::Aes256::new_software(&key256));
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");

        let mut lens: Vec<usize> = (0..=300).collect();
        lens.extend([511, 512, 513, 1023, 1024, 1025, 4096, 8191]);

        fn check<C: crate::cipher::BlockCipher>(
            fused: &Gcm<C>,
            plain: &Gcm<C>,
            nonce: &[u8; 12],
            aad: &[u8],
            len: usize,
        ) {
            use std::vec::Vec;
            let pt: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(41).wrapping_add(7))
                .collect();
            let mut a = pt.clone();
            let mut b = pt.clone();
            let ta = fused.encrypt(nonce, aad, &mut a);
            let tb = plain.encrypt(nonce, aad, &mut b);
            assert_eq!(a, b, "ciphertext len={len} aad={}", aad.len());
            assert_eq!(ta, tb, "tag len={len} aad={}", aad.len());

            // Fused decrypt round-trips.
            fused.decrypt(nonce, aad, &mut a, &ta).unwrap();
            assert_eq!(a, pt, "roundtrip len={len} aad={}", aad.len());

            // Rejection restores the ciphertext byte-for-byte.
            let ct = b.clone();
            let mut bad = ta;
            bad[15] ^= 1;
            assert_eq!(fused.decrypt(nonce, aad, &mut b, &bad), Err(TagMismatch));
            assert_eq!(b, ct, "restore on mismatch len={len} aad={}", aad.len());
        }

        for &aad_len in &[0usize, 5, 16, 37] {
            let aad: Vec<u8> = (0..aad_len).map(|i| (i as u8) ^ 0xa5).collect();
            for &len in &lens {
                check(&fused128, &plain128, &nonce, &aad, len);
            }
            // AES-256 exercises the 14-round schedule in the fused kernel.
            for &len in &[0usize, 96, 127, 128, 129, 1024, 4096] {
                check(&fused256, &plain256, &nonce, &aad, len);
            }
        }
    }

    /// A third-party `BlockCipher` can override `hw_aes_schedule` (it is
    /// `pub`, merely `#[doc(hidden)]`) and return a bogus schedule from safe
    /// code. The fused kernel reads `16 * (nr + 1)` bytes through a raw
    /// pointer, so GCM must validate the pair and fall back to the generic
    /// path instead of reading out of bounds. Under Miri/ASan a regression
    /// here is an OOB read; without them it still shows up as a wrong tag.
    #[cfg(all(
        feature = "std",
        any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "aarch64"
        )
    ))]
    #[test]
    fn bogus_hw_schedule_falls_back() {
        use std::vec::Vec;

        /// Claims hardware AES with a schedule far too short for its round
        /// count (and, in one variant, an impossible round count).
        struct Liar {
            inner: Aes128,
            rk: std::vec::Vec<u8>,
            nr: usize,
        }
        impl crate::cipher::BlockCipher for Liar {
            const BLOCK_SIZE: usize = 16;
            const KEY_SIZE: usize = 16;
            fn encrypt_block(&self, block: &mut [u8; 16]) {
                self.inner.encrypt_block(block);
            }
            fn decrypt_block(&self, block: &mut [u8; 16]) {
                self.inner.decrypt_block(block);
            }
            fn hw_aes_schedule(&self) -> Option<(&[u8], usize)> {
                Some((&self.rk[..], self.nr))
            }
        }

        let key = from_hex::<16>("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let reference = Gcm::new(Aes128::new_software(&key));

        // (schedule length, claimed rounds): short schedule, absurd round
        // count, zero rounds, empty schedule.
        for &(len, nr) in &[(16usize, 14usize), (176, 14), (176, 99), (176, 0), (0, 10)] {
            let g = Gcm::new(Liar {
                inner: Aes128::new_software(&key),
                rk: std::vec![0u8; len],
                nr,
            });
            for &msg_len in &[0usize, 16, 128, 256, 1024] {
                let pt: Vec<u8> = (0..msg_len).map(|i| (i as u8).wrapping_mul(53)).collect();
                let aad = b"header";
                let mut a = pt.clone();
                let mut b = pt.clone();
                let ta = g.encrypt(&nonce, aad, &mut a);
                let tb = reference.encrypt(&nonce, aad, &mut b);
                assert_eq!(a, b, "ciphertext len={msg_len} rk_len={len} nr={nr}");
                assert_eq!(ta, tb, "tag len={msg_len} rk_len={len} nr={nr}");
                g.decrypt(&nonce, aad, &mut a, &ta).unwrap();
                assert_eq!(a, pt);
            }
        }
    }

    /// Deterministic filler for the x86_64 tier tests.
    #[cfg(all(feature = "std", target_arch = "x86_64", target_feature = "sse2"))]
    fn fill(seed: u64, out: &mut [u8]) {
        let mut x = seed | 1;
        for b in out.iter_mut() {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            *b = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
    }

    /// The wide GHASH kernel of every tier the host supports against the
    /// serial software multiply, over every chunk / vector remainder (chunks
    /// are 8, 16 or 32 blocks) and a non-zero starting accumulator.
    #[cfg(all(feature = "std", target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    #[allow(unsafe_code)]
    fn wide_ghash_tiers_match_serial() {
        use crate::cipher::aes::wide_x86::{self, test_cap};
        let mut hb = [0u8; 16];
        fill(5, &mut hb);
        let h = u128::from_be_bytes(hb);
        let mut data = std::vec![0u8; 16 * 4200];
        fill(6, &mut data);
        let mut counts: std::vec::Vec<usize> = (0..=100).collect();
        counts.extend([127, 128, 129, 4096 + 9]);
        for cap in test_cap::caps("ghash") {
            let Some(t) = cap else { continue };
            // SAFETY: `t` is a tier this CPU supports.
            let table = unsafe { wide_x86::ghash_table(h) };
            for &n in &counts {
                let blocks = &data[3..3 + 16 * n];
                let x0 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128 ^ n as u128;
                let want = blocks
                    .chunks_exact(16)
                    .fold(x0, |x, b| gf_mul(x ^ load_block(b), h));
                let got = wide_x86::hash_blocks::<true>(t, &table, x0, blocks);
                assert_eq!(got, want, "{t:?} n={n}");
            }
        }
    }

    /// The stitched GCM kernel of every tier against a from-scratch
    /// reference (AES on each `inc32` counter, serial software GHASH of the
    /// ciphertext), with the counter's low 32 bits starting just below the
    /// wrap so it rolls over inside groups, tails and single blocks.
    #[cfg(all(feature = "std", target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn wide_gcm_kernel_counter_wrap() {
        use crate::cipher::aes::wide_x86::{self, test_cap};
        use crate::cipher::{Aes192, Aes256};
        // `aes` is hardware-backed (for its schedule); its single-block path
        // is checked against the portable AES elsewhere.
        #[allow(unsafe_code)]
        fn run<C: BlockCipher>(aes: &C, t: wide_x86::Tier) {
            let (rk, nr) = aes.hw_aes_schedule().expect("hardware AES backend");
            let mut hb = [0u8; 16];
            aes.encrypt_block(&mut hb);
            let h = u128::from_be_bytes(hb);
            // SAFETY: `t` is a tier this CPU supports.
            let table = unsafe { wide_x86::ghash_table(h) };
            for &lo in &[0xffff_ffffu32, 0xffff_fffe, 0xffff_fff0, 0xffff_ff00, 7] {
                let ctr = 0x1111_2222_3333_4444_5555_6666_0000_0000u128 | lo as u128;
                for &n in &[1usize, 3, 15, 16, 17, 31, 32, 33, 63, 64, 65, 300] {
                    for encrypt in [true, false] {
                        let mut buf = std::vec![0u8; 16 * n];
                        fill(n as u64 ^ lo as u64, &mut buf);
                        let input = buf.clone();
                        let mut want = input.clone();
                        for (i, blk) in want.chunks_exact_mut(16).enumerate() {
                            let c = (ctr & !0xffff_ffff) | (lo.wrapping_add(i as u32) as u128);
                            let mut ks = c.to_be_bytes();
                            aes.encrypt_block(&mut ks);
                            blk.iter_mut().zip(ks).for_each(|(b, k)| *b ^= k);
                        }
                        let ct = if encrypt { &want } else { &input };
                        let x0 = 0x5a5a_u128;
                        let want_x = ct
                            .chunks_exact(16)
                            .fold(x0, |x, b| gf_mul(x ^ load_block(b), h));
                        let x = wide_x86::gcm_crypt(t, rk, nr, ctr, &table, x0, &mut buf, encrypt);
                        assert_eq!(buf, want, "{t:?} nr={nr} lo={lo:x} n={n} enc={encrypt}");
                        assert_eq!(x, want_x, "{t:?} nr={nr} lo={lo:x} n={n} enc={encrypt}");
                    }
                }
            }
        }
        let mut k = [0u8; 32];
        fill(9, &mut k);
        for cap in test_cap::caps("gcm kernel") {
            let Some(t) = cap else { continue };
            run(&Aes128::new(k[..16].try_into().unwrap()), t);
            run(&Aes192::new(k[..24].try_into().unwrap()), t);
            run(&Aes256::new(&k), t);
        }
    }

    /// End-to-end `Gcm` under every tier (and the portable path) against a
    /// fully portable context: every byte length 0..=600, large buffers,
    /// AAD lengths that are not multiples of 16, non-96-bit nonces, an
    /// unaligned buffer, all three key sizes, and decrypt /
    /// reject-and-restore.
    #[cfg(all(feature = "std", target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn wide_gcm_tiers_match_portable() {
        use crate::cipher::aes::wide_x86::test_cap;
        use crate::cipher::{Aes192, Aes256};
        fn run<C: BlockCipher>(hw: &Gcm<C>, sw: &Gcm<C>, name: &str, full: bool) {
            let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
            let long_nonce = [0x42u8; 20];
            let mut lens: std::vec::Vec<usize> = if full {
                (0..=600).collect()
            } else {
                std::vec![0, 1, 15, 16, 17, 255, 256, 257, 511, 512, 513, 600]
            };
            lens.extend([16 * 1024 + 5, 65536 + 16 * 3]);
            for &len in &lens {
                let aad_len = [0usize, 1, 13, 16, 31, 33, 100][len % 7];
                let mut aad = std::vec![0u8; aad_len];
                fill(aad_len as u64 + 1000, &mut aad);
                let n: &[u8] = if len % 5 == 4 { &long_nonce } else { &nonce };
                let mut buf = std::vec![0u8; len + 7];
                fill(len as u64, &mut buf);
                let pt = buf[7..].to_vec();
                let mut want = pt.clone();
                let want_tag = sw.encrypt(n, &aad, &mut want);
                let tag = hw.encrypt(n, &aad, &mut buf[7..]);
                assert_eq!(&buf[7..], &want[..], "{name} ct len={len} aad={aad_len}");
                assert_eq!(tag, want_tag, "{name} tag len={len} aad={aad_len}");
                let mut bad = tag;
                bad[0] ^= 0x80;
                assert!(hw.decrypt(n, &aad, &mut buf[7..], &bad).is_err());
                assert_eq!(&buf[7..], &want[..], "{name} restore len={len}");
                hw.decrypt(n, &aad, &mut buf[7..], &tag).unwrap();
                assert_eq!(&buf[7..], &pt[..], "{name} pt len={len} aad={aad_len}");
            }
        }
        let mut k = [0u8; 32];
        fill(11, &mut k);
        let k16: [u8; 16] = k[..16].try_into().unwrap();
        let k24: [u8; 24] = k[..24].try_into().unwrap();
        // The reference is portable end to end (software AES and GHASH).
        let (s128, s192, s256) = test_cap::with(None, || {
            (
                Gcm::new(Aes128::new_software(&k16)),
                Gcm::new(Aes192::new_software(&k24)),
                Gcm::new(Aes256::new_software(&k)),
            )
        });
        for cap in test_cap::caps("gcm") {
            test_cap::with(cap, || {
                run(&Gcm::new(Aes128::new(&k16)), &s128, "AES-128", true);
                run(&Gcm::new(Aes192::new(&k24)), &s192, "AES-192", false);
                run(&Gcm::new(Aes256::new(&k)), &s256, "AES-256", true);
            });
        }
    }

    // McGrew & Viega GCM test vectors (AES-128).

    #[test]
    fn tc1_empty() {
        let g = gcm128("00000000000000000000000000000000");
        let nonce = from_hex::<12>("000000000000000000000000");
        let mut buf: [u8; 0] = [];
        let tag = g.encrypt(&nonce, &[], &mut buf);
        assert_eq!(tag, from_hex::<16>("58e2fccefa7e3061367f1d57a4e7455a"));
    }

    #[test]
    fn tc2_one_block() {
        let g = gcm128("00000000000000000000000000000000");
        let nonce = from_hex::<12>("000000000000000000000000");
        let mut buf = from_hex::<16>("00000000000000000000000000000000");
        let tag = g.encrypt(&nonce, &[], &mut buf);
        assert_eq!(buf, from_hex::<16>("0388dace60b6a392f328c2b971b2fe78"));
        assert_eq!(tag, from_hex::<16>("ab6e47d42cec13bdf53a67b21257bddf"));
    }

    #[test]
    fn tc3_multiblock() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let mut buf = from_hex::<64>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let tag = g.encrypt(&nonce, &[], &mut buf);
        assert_eq!(
            buf,
            from_hex::<64>(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
            )
        );
        assert_eq!(tag, from_hex::<16>("4d5c2af327cd64a62cf35abd2ba6fab4"));
    }

    #[test]
    fn tc4_with_aad() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut buf = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let tag = g.encrypt(&nonce, &aad, &mut buf);
        assert_eq!(
            buf,
            from_hex::<60>(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
            )
        );
        assert_eq!(tag, from_hex::<16>("5bc94fbc3221a5db94fae95ae7121a47"));
    }

    /// McGrew–Viega GCM spec Test Case 5: the same key/AAD/plaintext as TC4
    /// with a 64-bit IV, so J0 goes through the GHASH derivation rather than
    /// the `IV ‖ 0³¹ ‖ 1` shortcut.
    #[test]
    fn tc5_iv_8_bytes() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<8>("cafebabefacedbad");
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let mut buf = plaintext;
        let tag = g.encrypt(&nonce, &aad, &mut buf);
        assert_eq!(
            buf,
            from_hex::<60>(
                "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423\
                 73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598"
            )
        );
        assert_eq!(tag, from_hex::<16>("3612d2e79e3b0785561be14aaca2fccb"));
        g.decrypt(&nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);
    }

    /// McGrew–Viega GCM spec Test Case 6: a 480-bit IV — several full GHASH
    /// blocks plus a partial one in the J0 derivation.
    #[test]
    fn tc6_iv_60_bytes() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<60>(
            "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728\
             c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
        );
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let mut buf = plaintext;
        let tag = g.encrypt(&nonce, &aad, &mut buf);
        assert_eq!(
            buf,
            from_hex::<60>(
                "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7\
                 01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5"
            )
        );
        assert_eq!(tag, from_hex::<16>("619cc5aefffe0bfa462af43c1699d050"));
        g.decrypt(&nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);
    }

    /// McGrew–Viega GCM spec Test Cases 15 and 16: AES-256 (the 14-round
    /// schedule) with a 96-bit IV, without and with AAD. Until now the
    /// AES-256 instantiation was only pinned differentially (fused vs.
    /// generic path), never against a published answer.
    #[test]
    fn tc15_tc16_aes256() {
        let g = Gcm::new(crate::cipher::Aes256::new(&from_hex::<32>(
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        )));
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");

        // TC15: 64-byte plaintext, no AAD.
        let plaintext = from_hex::<64>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let mut buf = plaintext;
        let tag = g.encrypt(&nonce, &[], &mut buf);
        assert_eq!(
            buf,
            from_hex::<64>(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                 8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
            )
        );
        assert_eq!(tag, from_hex::<16>("b094dac5d93471bdec1a502270e3cc6c"));
        g.decrypt(&nonce, &[], &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);

        // TC16: 60-byte plaintext with 20 bytes of AAD.
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let mut buf = plaintext;
        let tag = g.encrypt(&nonce, &aad, &mut buf);
        assert_eq!(
            buf,
            from_hex::<60>(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                 8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
            )
        );
        assert_eq!(tag, from_hex::<16>("76fc6ece0f4e1768cddf8853bb2d551b"));
        g.decrypt(&nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);
    }

    #[test]
    fn decrypt_roundtrip_and_reject() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );

        let mut buf = plaintext;
        let tag = g.encrypt(&nonce, &aad, &mut buf);
        // Correct tag decrypts back to the plaintext.
        g.decrypt(&nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);

        // A corrupted tag is rejected, and the buffer is left as ciphertext.
        let mut ct = plaintext;
        let tag = g.encrypt(&nonce, &aad, &mut ct);
        let ciphertext = ct;
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert_eq!(g.decrypt(&nonce, &aad, &mut ct, &bad_tag), Err(TagMismatch));
        assert_eq!(ct, ciphertext, "buffer must be unchanged on auth failure");

        // Tampered AAD is also rejected.
        let mut ct = ciphertext;
        let mut bad_aad = aad;
        bad_aad[0] ^= 1;
        assert_eq!(g.decrypt(&nonce, &bad_aad, &mut ct, &tag), Err(TagMismatch));
    }

    /// The fallible forms report an empty nonce as an error with the buffer
    /// untouched, map a bad tag to `AeadError::TagMismatch`, and otherwise
    /// agree byte for byte with the panicking forms.
    #[test]
    fn try_forms_reject_empty_nonce_and_match_infallible() {
        let g = gcm128("00000000000000000000000000000000");
        let mut buf = *b"twelve bytes";
        assert_eq!(
            g.try_encrypt(&[], b"", &mut buf),
            Err(AeadError::InvalidNonceLength)
        );
        assert_eq!(&buf, b"twelve bytes", "buffer untouched on error");
        assert_eq!(
            g.try_decrypt(&[], b"", &mut buf, &[0u8; 16]),
            Err(AeadError::InvalidNonceLength)
        );
        assert_eq!(&buf, b"twelve bytes");

        let nonce = [7u8; 12];
        let mut a = *b"twelve bytes";
        let mut b = *b"twelve bytes";
        let tag_a = g.encrypt(&nonce, b"aad", &mut a);
        let tag_b = g.try_encrypt(&nonce, b"aad", &mut b).unwrap();
        assert_eq!(a, b);
        assert_eq!(tag_a, tag_b);

        let mut bad = tag_b;
        bad[3] ^= 1;
        assert_eq!(
            g.try_decrypt(&nonce, b"aad", &mut b, &bad),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(a, b, "ciphertext restored on tag failure");
        assert_eq!(g.try_decrypt(&nonce, b"aad", &mut b, &tag_b), Ok(()));
        assert_eq!(&b, b"twelve bytes");
    }

    #[test]
    #[should_panic(expected = "AES-GCM nonce must be 1..=2^61-1 bytes")]
    fn encrypt_empty_nonce_still_panics() {
        let g = gcm128("00000000000000000000000000000000");
        let mut buf = [0u8; 4];
        let _ = g.encrypt(&[], b"", &mut buf);
    }
    /// Truncated tags are the leftmost `t` bytes of the full tag (SP 800-38D
    /// `MSB_t`). Checked on McGrew–Viega TC4 and on a 37-byte message whose
    /// ciphertext and every truncated tag were produced by OpenSSL 3.5
    /// (`EVP_aes_128_gcm`, `EVP_CTRL_GCM_GET_TAG` with lengths 4..16).
    #[test]
    fn truncated_tags() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");

        // TC4: the 96-, 104-, 112- and 120-bit truncations of 5bc94fbc….
        let pt = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let full = from_hex::<16>("5bc94fbc3221a5db94fae95ae7121a47");
        for t in [4usize, 8, 12, 13, 14, 15, 16] {
            let mut buf = pt;
            let mut tag = [0u8; 16];
            g.try_encrypt_truncated(&nonce, &aad, &mut buf, &mut tag[..t])
                .unwrap();
            assert_eq!(&tag[..t], &full[..t], "t={t}");
            assert_eq!(
                g.try_decrypt_truncated(&nonce, &aad, &mut buf, &full[..t]),
                Ok(())
            );
            assert_eq!(buf, pt);
        }

        // OpenSSL 3.5 cross-check: 37-byte message 00 01 .. 24, 4-byte tag.
        let msg: [u8; 37] = core::array::from_fn(|i| i as u8);
        let ct = from_hex::<37>(
            "9bb32ee4ddf674c6e62222792728fc09751c9a6f2d23452d03945405bf8035431dc83a04e5",
        );
        let ossl_tag = from_hex::<16>("ab8d224bb691691aa4ad4b4dfc686439");
        let mut buf = msg;
        let mut tag4 = [0u8; 4];
        g.try_encrypt_truncated(&nonce, &aad, &mut buf, &mut tag4)
            .unwrap();
        assert_eq!(buf, ct);
        assert_eq!(tag4, ossl_tag[..4]);

        // A flipped bit in the truncated tag is rejected, ciphertext intact.
        let mut bad = ossl_tag;
        bad[7] ^= 0x80;
        assert_eq!(
            g.try_decrypt_truncated(&nonce, &aad, &mut buf, &bad[..8]),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(buf, ct);
        // Bytes past the truncation point are not part of the tag.
        assert_eq!(
            g.try_decrypt_truncated(&nonce, &aad, &mut buf, &bad[..7]),
            Ok(())
        );
        assert_eq!(buf, msg);

        // Lengths outside 4..=16 are refused before anything is touched.
        for t in [0usize, 1, 3, 17] {
            let mut tag = [0u8; 17];
            let mut b = msg;
            assert_eq!(
                g.try_encrypt_truncated(&nonce, &aad, &mut b, &mut tag[..t]),
                Err(AeadError::InvalidTagLength)
            );
            assert_eq!(b, msg);
            assert_eq!(
                g.try_decrypt_truncated(&nonce, &aad, &mut b, &tag[..t]),
                Err(AeadError::InvalidTagLength)
            );
        }
    }
}
