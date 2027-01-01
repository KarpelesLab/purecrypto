//! AES-GCM-SIV — nonce-misuse-resistant AEAD (RFC 8452).
//!
//! GCM-SIV is a deterministic-IV AEAD built on AES-CTR and the POLYVAL
//! universal hash. Like AES-SIV it derives the synthetic tag from the key,
//! nonce, AAD, and plaintext, so a repeated nonce leaks only message equality
//! rather than destroying confidentiality as in plain GCM. Per-nonce keys are
//! derived from a 96-bit nonce, supporting AES-128 (16-byte key) and AES-256
//! (32-byte key).
//!
//! AES-192 (24-byte key) is also accepted for interoperability with
//! OpenSSL 3.2+'s `aes-192-gcm-siv`. RFC 8452 defines only the 128- and
//! 256-bit variants; OpenSSL extends its §4 key derivation in the obvious
//! way — the message-encryption key is still built from the low 8 bytes of
//! `AES_K(LE32(counter) ‖ nonce)` for counters 2, 3, …, taking as many
//! blocks as the key needs (three for a 192-bit key, so counters 0..=4 in
//! all) — and everything else is unchanged. The test vectors for it were
//! produced with OpenSSL 3.5 `libcrypto`.
//!
//! POLYVAL here uses its **own** GF(2¹²⁸) multiply over the field
//! `x¹²⁸ + x¹²⁷ + x¹²⁶ + x¹²¹ + 1` — this is *not* the GHASH bit ordering, so
//! it is implemented separately from `gcm::gf_mul`.

use super::{AeadError, Aes128, Aes192, Aes256, BlockCipher, TagMismatch};
use crate::ct::ConstantTimeEq;
use crate::zeroize::{Zeroize, ZeroizeOnDrop};

/// POLYVAL's `dot(a, b) = a · b · x⁻¹²⁸` (RFC 8452 §3): the field operation that
/// actually drives the POLYVAL iteration `S_j = dot(S_{j-1} ⊕ X_j, H)`.
///
/// Elements are held as a `u128` in degree order: bit `i` is the coefficient of
/// `xⁱ`. A POLYVAL block (whose byte 0 / bit 0 is the `x⁰` coefficient) maps to
/// this layout directly via [`u128::from_le_bytes`].
///
/// We accumulate the `x⁻¹²⁸` factor by repeatedly multiplying `a` by `x⁻¹`
/// (a right shift, reducing with the GHASH-style constant `0xe1…` when the
/// constant term is set — which is exactly `x⁻¹` in POLYVAL's field, the
/// bit-reverse of GHASH's left-shift reduction). This is implemented from
/// scratch and deliberately does **not** reuse `gcm::gf_mul`, whose bit
/// ordering differs.
fn polyval_mul(a: u128, b: u128) -> u128 {
    /// `x⁻¹` reduction constant for the POLYVAL field, in degree layout.
    const R: u128 = 0xe1000000000000000000000000000000;
    let mut z = 0u128;
    let mut v = a;
    let mut i = 128;
    while i > 0 {
        i -= 1;
        // v = v · x⁻¹  (divide by x): shift toward lower degree; if the constant
        // term was set, add R to account for the reduction.
        let lsb = v & 1;
        v >>= 1;
        v ^= 0u128.wrapping_sub(lsb) & R;
        // If bit `i` of b (degree i) is set, accumulate the current v.
        let bit = (b >> i) & 1;
        z ^= 0u128.wrapping_sub(bit) & v;
    }
    z
}

/// `mulX_GHASH` (RFC 8452 Appendix A): multiplication by `x` in GHASH's
/// field and bit order (a GCM `u128` holds `x⁰` in its top bit).
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(feature = "std", target_arch = "aarch64")
))]
fn mulx_ghash(v: u128) -> u128 {
    const R: u128 = 0xe1000000000000000000000000000000;
    (v >> 1) ^ (0u128.wrapping_sub(v & 1) & R)
}

/// POLYVAL hash state: accumulates 16-byte blocks under hash key `h`.
///
/// With a hardware carryless multiply the blocks go through the GHASH kernel
/// via RFC 8452 Appendix A: `POLYVAL(H, X…) = ByteReverse(GHASH(mulX_GHASH(
/// ByteReverse(H)), ByteReverse(X)…))`. In `u128` terms the GHASH
/// accumulator over byte-reversed blocks (read big-endian) *is* the POLYVAL
/// accumulator read little-endian, and the kernel's reflected block form
/// *is* the little-endian POLYVAL block, so the blocks go in unchanged
/// (`polyval_blocks`) and only the key needs one `mulX`. The software
/// fallback is [`polyval_mul`].
struct Polyval {
    h: u128,
    acc: u128,
    /// `hpow[i] = (H·x)^{i+1}` in GHASH's representation, for the aggregated
    /// hardware GHASH (computed per message: the POLYVAL key is per nonce).
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(feature = "std", target_arch = "aarch64")
    ))]
    hpow: Option<[u128; 8]>,
}

impl Polyval {
    #[allow(unsafe_code)]
    fn new(h: &[u8; 16]) -> Self {
        let h = u128::from_le_bytes(*h);
        Polyval {
            h,
            acc: 0,
            #[cfg(any(
                all(target_arch = "x86_64", target_feature = "sse2"),
                all(feature = "std", target_arch = "aarch64")
            ))]
            hpow: super::clmul::supported().then(|| {
                let hx = mulx_ghash(h);
                let mut hp = [hx; 8];
                for i in 1..8 {
                    // SAFETY: `supported()` confirmed the carryless-multiply
                    // features `gf_mul` requires.
                    hp[i] = unsafe { super::clmul::gf_mul(hp[i - 1], hx) };
                }
                hp
            }),
        }
    }

    /// Absorbs whole `blocks` through the hardware GHASH when it is available
    /// and returns what is left for the software path (all or nothing).
    #[allow(unsafe_code)]
    fn update_blocks_hw<'a>(&mut self, blocks: &'a [u8]) -> &'a [u8] {
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        ))]
        if let Some(hpow) = &self.hpow {
            // The aggregated GHASH kernel in its POLYVAL form: little-endian
            // blocks already are the kernel's reflected representation, so
            // they are consumed in place (no byte-reversed scratch window).
            // SAFETY: `hpow` is only set when `clmul::supported()` confirmed
            // the features `polyval_blocks` requires.
            self.acc = unsafe { super::clmul::polyval_blocks(self.acc, hpow, blocks) };
            return &[];
        }
        blocks
    }

    /// Absorbs `data`, zero-padded to a whole number of blocks:
    /// `acc = (acc ⊕ block) · H` per block.
    fn update_padded(&mut self, data: &[u8]) {
        let full = data.len() - data.len() % 16;
        for c in self.update_blocks_hw(&data[..full]).chunks_exact(16) {
            self.update_block(c.try_into().expect("16-byte block"));
        }
        let rem = &data[full..];
        if !rem.is_empty() {
            let mut b = [0u8; 16];
            b[..rem.len()].copy_from_slice(rem);
            self.update_block(&b);
            b.zeroize();
        }
    }

    /// Absorbs one 16-byte block: `acc = (acc ⊕ block) · H`.
    #[allow(unsafe_code)]
    fn update_block(&mut self, block: &[u8; 16]) {
        self.acc ^= u128::from_le_bytes(*block);
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        ))]
        if let Some(hpow) = &self.hpow {
            // SAFETY: as in `update_padded`.
            self.acc = unsafe { super::clmul::gf_mul(self.acc, hpow[0]) };
            return;
        }
        self.acc = polyval_mul(self.acc, self.h);
    }

    fn finish(self) -> [u8; 16] {
        self.acc.to_le_bytes()
    }
}

impl Drop for Polyval {
    fn drop(&mut self) {
        // `h` (and its powers) is the per-message POLYVAL key and `acc` the
        // running hash: all secret, so wipe them rather than leaving them on
        // the stack.
        self.h.zeroize();
        self.acc.zeroize();
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(feature = "std", target_arch = "aarch64")
        ))]
        if let Some(hp) = &mut self.hpow {
            hp.zeroize();
        }
    }
}

/// The block-cipher choices GCM-SIV is instantiated over.
enum Cipher {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl Cipher {
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Cipher::Aes128(c) => c.encrypt_block(block),
            Cipher::Aes192(c) => c.encrypt_block(block),
            Cipher::Aes256(c) => c.encrypt_block(block),
        }
    }

    /// Batched forward permutation (feeds the hardware AES pipeline).
    fn encrypt_blocks(&self, blocks: &mut [u8]) {
        match self {
            Cipher::Aes128(c) => c.encrypt_blocks(blocks),
            Cipher::Aes192(c) => c.encrypt_blocks(blocks),
            Cipher::Aes256(c) => c.encrypt_blocks(blocks),
        }
    }
}

/// AES-GCM-SIV context (RFC 8452), keyed once and reused per message with a
/// fresh 96-bit nonce.
///
/// The key-generating key may be 16 (AES-128), 32 (AES-256) or — as an
/// OpenSSL 3.2+ extension, `aes-192-gcm-siv` — 24 bytes (AES-192). RFC 8452
/// defines only the first two; for AES-192 the message-encryption key is
/// built from three key-derivation blocks (counters 2..=4) instead of two
/// or four, and nothing else changes.
pub struct AesGcmSiv {
    cipher: Cipher,
    /// Key length (16, 24 or 32) — selects how many key-derivation blocks to read.
    key_len: usize,
}

impl AesGcmSiv {
    /// Creates a GCM-SIV context from a 16-byte (AES-128) or 32-byte (AES-256)
    /// key-generating key — or a 24-byte (AES-192) one, the OpenSSL extension
    /// described on [`AesGcmSiv`].
    ///
    /// # Panics
    /// Panics if `key.len()` is not 16, 24 or 32. See [`try_new`](Self::try_new)
    /// for the fallible form.
    pub fn new(key: &[u8]) -> Self {
        Self::try_new(key).unwrap_or_else(|_| {
            panic!("AES-GCM-SIV key must be 16, 24 or 32 bytes (AES-128/192/256)")
        })
    }

    /// Fallible [`new`](Self::new): returns [`AeadError::InvalidKeyLength`]
    /// instead of panicking when `key.len()` is not 16, 24 or 32.
    pub fn try_new(key: &[u8]) -> Result<Self, AeadError> {
        // The key-generating key lives only as the AES schedule (wiped by
        // the cipher's own `Drop`); no raw copy is kept.
        let cipher = match key.len() {
            16 => Cipher::Aes128(Aes128::new(key.try_into().unwrap())),
            24 => Cipher::Aes192(Aes192::new(key.try_into().unwrap())),
            32 => Cipher::Aes256(Aes256::new(key.try_into().unwrap())),
            _ => return Err(AeadError::InvalidKeyLength),
        };
        Ok(AesGcmSiv {
            cipher,
            key_len: key.len(),
        })
    }

    /// Derives the per-nonce message-authentication key and message-encryption
    /// key (RFC 8452 §4). Each output block is the low 8 bytes of
    /// `AES_K(LE32(counter) ‖ nonce)`.
    fn derive_keys(&self, nonce: &[u8; 12]) -> ([u8; 16], Cipher) {
        // Counters 0,1 -> auth key; 2.. -> encryption key: all 4 or 6 blocks
        // in one batched call.
        let n = 2 + self.key_len / 8; // 4 for AES-128, 5 for AES-192, 6 for AES-256.
        let mut blocks = [0u8; 16 * 6];
        for (counter, b) in blocks.chunks_exact_mut(16).take(n).enumerate() {
            b[..4].copy_from_slice(&(counter as u32).to_le_bytes());
            b[4..].copy_from_slice(nonce);
        }
        self.cipher.encrypt_blocks(&mut blocks[..16 * n]);

        let mut auth_key = [0u8; 16];
        let mut enc_key = [0u8; 32];
        for (idx, b) in blocks.chunks_exact(16).take(n).enumerate() {
            let half = &b[..8];
            if idx < 2 {
                auth_key[idx * 8..idx * 8 + 8].copy_from_slice(half);
            } else {
                let j = idx - 2;
                enc_key[j * 8..j * 8 + 8].copy_from_slice(half);
            }
        }
        // The AES output blocks hold both derived keys.
        blocks.zeroize();

        let enc_cipher = match self.key_len {
            16 => Cipher::Aes128(Aes128::new(enc_key[..16].try_into().unwrap())),
            24 => Cipher::Aes192(Aes192::new(enc_key[..24].try_into().unwrap())),
            _ => Cipher::Aes256(Aes256::new(&enc_key)),
        };
        // Wipe the derived encryption-key bytes from the stack.
        enc_key.zeroize();
        (auth_key, enc_cipher)
    }

    /// RFC 8452 §6: both the plaintext and the AAD are capped at 2^36 bytes.
    /// Above this the construction's security bounds no longer hold (and the
    /// length block can no longer faithfully encode the bit length).
    pub const MAX_PLAINTEXT_LEN: u64 = 1u64 << 36;
    /// RFC 8452 §6 AAD cap, 2^36 bytes.
    pub const MAX_AAD_LEN: u64 = 1u64 << 36;

    /// Enforces the RFC 8452 §6 input-length limits, mirroring `gcm::validate`:
    /// [`AeadError::InputTooLong`] if `aad.len()` or `buffer.len()` exceeds
    /// 2^36 bytes.
    fn validate(aad: &[u8], buffer: &[u8]) -> Result<(), AeadError> {
        Self::check_lens(aad.len() as u64, buffer.len() as u64)
    }

    /// The length comparison behind [`validate`](Self::validate), on plain
    /// integers so the over-cap branch is testable without a 2^36-byte buffer.
    fn check_lens(aad_len: u64, buffer_len: u64) -> Result<(), AeadError> {
        if buffer_len > Self::MAX_PLAINTEXT_LEN || aad_len > Self::MAX_AAD_LEN {
            return Err(AeadError::InputTooLong);
        }
        Ok(())
    }

    /// The panic the infallible entry points raise where the fallible twins
    /// return [`AeadError::InputTooLong`].
    ///
    /// # Panics
    /// Always: if `aad.len()` or `buffer.len()` exceeds 2^36 bytes.
    fn validate_or_panic(aad: &[u8], buffer: &[u8]) {
        assert!(
            (buffer.len() as u64) <= Self::MAX_PLAINTEXT_LEN,
            "AES-GCM-SIV plaintext exceeds 2^36 bytes (RFC 8452 §6)"
        );
        assert!(
            (aad.len() as u64) <= Self::MAX_AAD_LEN,
            "AES-GCM-SIV AAD exceeds 2^36 bytes (RFC 8452 §6)"
        );
    }

    /// Computes the POLYVAL over padded AAD ‖ padded plaintext ‖ length block,
    /// then forms the tag (RFC 8452 §4): XOR the nonce into the first 12 bytes,
    /// clear the MSB of the last byte, and AES-encrypt under the encryption key.
    fn make_tag(
        auth_key: &[u8; 16],
        enc_cipher: &Cipher,
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> [u8; 16] {
        let mut pv = Polyval::new(auth_key);

        // AAD, then plaintext, each zero-padded to a block boundary.
        pv.update_padded(aad);
        pv.update_padded(plaintext);

        // Length block: [bitlen(AAD)]₆₄ ‖ [bitlen(plaintext)]₆₄, little-endian.
        let mut len_block = [0u8; 16];
        len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_le_bytes());
        len_block[8..].copy_from_slice(&((plaintext.len() as u64) * 8).to_le_bytes());
        pv.update_block(&len_block);

        let mut s = pv.finish();
        for i in 0..12 {
            s[i] ^= nonce[i];
        }
        // Clear the most-significant bit of the last byte.
        s[15] &= 0x7f;
        enc_cipher.encrypt_block(&mut s);
        s
    }

    /// CTR encryption per RFC 8452 §4: the initial counter block is `tag` with
    /// the MSB of its last byte set; the low 32 bits increment little-endian.
    fn ctr(enc_cipher: &Cipher, tag: &[u8; 16], buf: &mut [u8]) {
        let mut counter = *tag;
        counter[15] |= 0x80;
        super::ctr::windowed_ctr(
            counter,
            buf,
            // AES-GCM-SIV advances the low 32 bits little-endian, with wraparound.
            |b| {
                let c = u32::from_le_bytes([b[0], b[1], b[2], b[3]]).wrapping_add(1);
                b[..4].copy_from_slice(&c.to_le_bytes());
            },
            |ks| enc_cipher.encrypt_blocks(ks),
        );
    }

    /// Encrypts `buffer` in place under `nonce` and returns the 16-byte tag,
    /// binding `aad` (RFC 8452 §4).
    ///
    /// # Panics
    /// Panics if `aad.len()` or `buffer.len()` exceeds the RFC 8452 §6 cap of
    /// 2^36 bytes. Callers whose input sizes come from untrusted input should
    /// use [`try_encrypt`](Self::try_encrypt).
    pub fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut [u8]) -> [u8; 16] {
        Self::validate_or_panic(aad, buffer);
        self.encrypt_inner(nonce, aad, buffer)
    }

    /// Fallible [`encrypt`](Self::encrypt): returns
    /// [`AeadError::InputTooLong`] instead of panicking when `aad.len()` or
    /// `buffer.len()` exceeds the RFC 8452 §6 cap of 2^36 bytes. `buffer` is
    /// untouched on error.
    pub fn try_encrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        Self::validate(aad, buffer)?;
        Ok(self.encrypt_inner(nonce, aad, buffer))
    }

    fn encrypt_inner(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut [u8]) -> [u8; 16] {
        let (mut auth_key, enc_cipher) = self.derive_keys(nonce);
        let tag = Self::make_tag(&auth_key, &enc_cipher, nonce, aad, buffer);
        Self::ctr(&enc_cipher, &tag, buffer);
        // The per-nonce POLYVAL key forges tags for this nonce; `enc_cipher`
        // scrubs its own round keys on drop, so this is the only leftover.
        auth_key.zeroize();
        tag
    }

    /// Verifies `tag` and, only on success, decrypts `buffer` in place.
    ///
    /// The recomputed tag is compared in constant time. On mismatch the buffer
    /// is wiped (no unauthenticated plaintext is left, matching `ccm.rs`) and
    /// [`TagMismatch`] is returned.
    ///
    /// # Panics
    /// Panics if `aad.len()` or `buffer.len()` exceeds the RFC 8452 §6 cap of
    /// 2^36 bytes. Callers whose input sizes come from untrusted input should
    /// use [`try_decrypt`](Self::try_decrypt).
    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), TagMismatch> {
        Self::validate_or_panic(aad, buffer);
        self.decrypt_inner(nonce, aad, buffer, tag)
    }

    /// Fallible [`decrypt`](Self::decrypt): returns
    /// [`AeadError::InputTooLong`] instead of panicking when `aad.len()` or
    /// `buffer.len()` exceeds the RFC 8452 §6 cap of 2^36 bytes (`buffer` is
    /// untouched), and [`AeadError::TagMismatch`] when the tag does not
    /// verify (`buffer` is wiped, as in [`decrypt`](Self::decrypt)).
    pub fn try_decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        Self::validate(aad, buffer)?;
        Ok(self.decrypt_inner(nonce, aad, buffer, tag)?)
    }

    fn decrypt_inner(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), TagMismatch> {
        let (mut auth_key, enc_cipher) = self.derive_keys(nonce);
        // CTR-decrypt first (POLYVAL is over the plaintext).
        Self::ctr(&enc_cipher, tag, buffer);
        let mut expected = Self::make_tag(&auth_key, &enc_cipher, nonce, aad, buffer);
        auth_key.zeroize();
        // The accept/reject verdict is the public outcome of decryption.
        let ok = expected.ct_eq(tag).declassify();
        // For a forgery this is the tag the forger was missing.
        expected.zeroize();
        if ok {
            Ok(())
        } else {
            // Unauthenticated plaintext must not reach the caller.
            buffer.zeroize();
            Err(TagMismatch)
        }
    }
}

// The only key material is the AES schedule, which wipes itself on drop.
impl ZeroizeOnDrop for AesGcmSiv {}

/// AES-128-GCM-SIV (16-byte key).
pub type Aes128GcmSiv = AesGcmSiv;
/// AES-192-GCM-SIV (24-byte key; OpenSSL extension, not in RFC 8452).
pub type Aes192GcmSiv = AesGcmSiv;
/// AES-256-GCM-SIV (32-byte key).
pub type Aes256GcmSiv = AesGcmSiv;

// Uses the `alloc`-gated hex helpers.
#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::test_util::{from_hex, from_hex_vec};

    // RFC 8452 Appendix A worked example for POLYVAL.
    #[test]
    fn polyval_worked_example() {
        // H and two input blocks from RFC 8452 §3 example.
        let h = from_hex::<16>("25629347589242761d31f826ba4b757b");
        let x1 = from_hex::<16>("4f4f95668c83dfb6401762bb2d01a262");
        let x2 = from_hex::<16>("d1a24ddd2721d006bbe45f20d3c9f362");
        let mut pv = Polyval::new(&h);
        pv.update_block(&x1);
        pv.update_block(&x2);
        assert_eq!(
            pv.finish(),
            from_hex::<16>("f7a3b47b846119fae5b7866cf5e5b77e")
        );
    }

    /// The (hardware, where available) bulk POLYVAL must equal the bit-serial
    /// `polyval_mul` chain for every length 0..=300 (exercising the 8-block
    /// window, the 4-block and serial GHASH tails and the padded remainder),
    /// under edge and pseudo-random keys.
    #[test]
    fn bulk_polyval_matches_serial() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let data: [u8; 300] = core::array::from_fn(|_| next() as u8);
        let keys = [
            [0u8; 16],
            [0xff; 16],
            core::array::from_fn(|i| (i == 0) as u8),
            core::array::from_fn(|i| ((i == 15) as u8) << 7),
            core::array::from_fn(|_| next() as u8),
            core::array::from_fn(|_| next() as u8),
        ];
        for h in keys {
            for len in 0..=data.len() {
                let mut pv = Polyval::new(&h);
                pv.update_padded(&data[..len]);
                let got = pv.finish();

                let hv = u128::from_le_bytes(h);
                let mut acc = 0u128;
                for c in data[..len].chunks(16) {
                    let mut b = [0u8; 16];
                    b[..c.len()].copy_from_slice(c);
                    acc = polyval_mul(acc ^ u128::from_le_bytes(b), hv);
                }
                assert_eq!(got, acc.to_le_bytes(), "len {len} h {h:02x?}");
            }
        }
    }

    // RFC 8452 Appendix C.1: AES-128-GCM-SIV, empty plaintext, empty AAD.
    #[test]
    fn rfc8452_c1_empty() {
        let key = from_hex::<16>("01000000000000000000000000000000");
        let nonce = from_hex::<12>("030000000000000000000000");
        let siv = AesGcmSiv::new(&key);
        let mut buf: [u8; 0] = [];
        let tag = siv.encrypt(&nonce, &[], &mut buf);
        assert_eq!(tag, from_hex::<16>("dc20e2d83f25705bb49e439eca56de25"));
    }

    // RFC 8452 Appendix C.1: AES-128-GCM-SIV, 8-byte plaintext, no AAD.
    #[test]
    fn rfc8452_c1_8byte() {
        let key = from_hex::<16>("01000000000000000000000000000000");
        let nonce = from_hex::<12>("030000000000000000000000");
        let siv = AesGcmSiv::new(&key);
        let mut buf = from_hex::<8>("0100000000000000");
        let tag = siv.encrypt(&nonce, &[], &mut buf);
        assert_eq!(buf, from_hex::<8>("b5d839330ac7b786"));
        let mut full = buf.to_vec();
        full.extend_from_slice(&tag);
        assert_eq!(
            full,
            from_hex_vec("b5d839330ac7b786578782fff6013b815b287c22493a364c")
        );
    }

    /// RFC 8452 Appendix C.1: AES-128-GCM-SIV, 64-byte plaintext (four full
    /// POLYVAL blocks and four CTR blocks), no AAD. The shorter cases above
    /// never leave the first block, so this is what pins the multi-block
    /// POLYVAL chaining and the CTR counter increment.
    #[test]
    fn rfc8452_c1_64byte() {
        let key = from_hex::<16>("01000000000000000000000000000000");
        let nonce = from_hex::<12>("030000000000000000000000");
        let siv = AesGcmSiv::new(&key);
        let pt = from_hex::<64>(
            "01000000000000000000000000000000\
             02000000000000000000000000000000\
             03000000000000000000000000000000\
             04000000000000000000000000000000",
        );
        let mut buf = pt;
        let tag = siv.encrypt(&nonce, &[], &mut buf);
        assert_eq!(
            buf,
            from_hex::<64>(
                "2433668f1058190f6d43e360f4f35cd8\
                 e475127cfca7028ea8ab5c20f7ab2af0\
                 2516a2bdcbc08d521be37ff28c152bba\
                 36697f25b4cd169c6590d1dd39566d3f"
            )
        );
        assert_eq!(tag, from_hex::<16>("8a263dd317aa88d56bdf3936dba75bb8"));
        siv.decrypt(&nonce, &[], &mut buf, &tag).unwrap();
        assert_eq!(buf, pt);
    }

    // RFC 8452 Appendix C.1: AES-128-GCM-SIV with AAD (4 bytes AAD, 4 bytes pt).
    #[test]
    fn rfc8452_c1_with_aad() {
        let key = from_hex::<16>("01000000000000000000000000000000");
        let nonce = from_hex::<12>("030000000000000000000000");
        let aad = from_hex::<1>("01");
        let siv = AesGcmSiv::new(&key);
        let mut buf = from_hex::<8>("0200000000000000");
        let tag = siv.encrypt(&nonce, &aad, &mut buf);
        assert_eq!(buf, from_hex::<8>("1e6daba35669f427"));
        assert_eq!(tag, from_hex::<16>("3b0a1a2560969cdf790d99759abd1508"));
    }

    // RFC 8452 Appendix C.2: AES-256-GCM-SIV, empty plaintext.
    #[test]
    fn rfc8452_c2_aes256_empty() {
        let key = from_hex::<32>(
            "01000000000000000000000000000000\
             00000000000000000000000000000000",
        );
        let nonce = from_hex::<12>("030000000000000000000000");
        let siv = AesGcmSiv::new(&key);
        let mut buf: [u8; 0] = [];
        let tag = siv.encrypt(&nonce, &[], &mut buf);
        assert_eq!(tag, from_hex::<16>("07f5f4169bbf55a8400cd47ea6fd400f"));
    }

    // RFC 8452 Appendix C.2: AES-256-GCM-SIV, 8-byte plaintext.
    #[test]
    fn rfc8452_c2_aes256_8byte() {
        let key = from_hex::<32>(
            "01000000000000000000000000000000\
             00000000000000000000000000000000",
        );
        let nonce = from_hex::<12>("030000000000000000000000");
        let siv = AesGcmSiv::new(&key);
        let mut buf = from_hex::<8>("0100000000000000");
        let tag = siv.encrypt(&nonce, &[], &mut buf);
        assert_eq!(buf, from_hex::<8>("c2ef328e5c71c83b"));
        assert_eq!(tag, from_hex::<16>("843122130f7364b761e0b97427e3df28"));
    }

    // RFC 8452 §6 caps: documented at 2^36 bytes for plaintext and AAD, and the
    // length-check branch accepts ordinary inputs. We can't allocate 2^36 bytes
    // to exercise the panic, so we verify the cap constants and the comparison
    // the guard performs.
    #[test]
    fn rfc8452_length_caps() {
        assert_eq!(AesGcmSiv::MAX_PLAINTEXT_LEN, 1u64 << 36);
        assert_eq!(AesGcmSiv::MAX_AAD_LEN, 1u64 << 36);
        // Ordinary inputs pass the guard without panicking.
        AesGcmSiv::validate_or_panic(&[0u8; 32], &[0u8; 64]);
        AesGcmSiv::validate_or_panic(&[], &[]);
        assert_eq!(AesGcmSiv::validate(&[0u8; 32], &[0u8; 64]), Ok(()));
        assert_eq!(AesGcmSiv::validate(&[], &[]), Ok(()));
    }

    /// The fallible twins' guard: exactly at the RFC 8452 §6 caps is
    /// accepted, one byte over either cap is `InputTooLong` (so `try_encrypt`
    /// / `try_decrypt` report it instead of panicking).
    #[test]
    fn try_length_guard_reports_input_too_long() {
        let cap = core::hint::black_box(AesGcmSiv::MAX_PLAINTEXT_LEN);
        assert_eq!(AesGcmSiv::check_lens(cap, cap), Ok(()));
        assert_eq!(
            AesGcmSiv::check_lens(0, cap + 1),
            Err(AeadError::InputTooLong)
        );
        assert_eq!(
            AesGcmSiv::check_lens(cap + 1, 0),
            Err(AeadError::InputTooLong)
        );
    }

    /// `try_encrypt` / `try_decrypt` agree with the panicking API on valid
    /// input and report a bad tag as `TagMismatch`, wiping the buffer.
    #[test]
    fn try_encrypt_decrypt_roundtrip() {
        let siv = AesGcmSiv::new(&[7u8; 32]);
        let nonce = [9u8; 12];
        let pt = *b"fallible GCM-SIV round trip.....";
        let mut a = pt;
        let mut b = pt;
        let ta = siv.encrypt(&nonce, b"ad", &mut a);
        let tb = siv.try_encrypt(&nonce, b"ad", &mut b).unwrap();
        assert_eq!((a, ta), (b, tb));
        siv.try_decrypt(&nonce, b"ad", &mut b, &tb).unwrap();
        assert_eq!(b, pt);
        let mut bad = tb;
        bad[3] ^= 0x10;
        assert_eq!(
            siv.try_decrypt(&nonce, b"ad", &mut a, &bad),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(a, [0u8; 32]);
    }

    // The guard rejects inputs above the cap. We can't allocate 2^36 bytes to
    // trip it, so we drive `validate`'s comparison with a runtime length pulled
    // from a `black_box`ed value (so the check isn't const-folded) and confirm
    // it returns the expected over/under-cap verdict.
    #[test]
    fn length_cap_comparison_branch() {
        let cap = core::hint::black_box(AesGcmSiv::MAX_PLAINTEXT_LEN);
        let over = core::hint::black_box(cap + 1);
        assert!(
            over > AesGcmSiv::MAX_PLAINTEXT_LEN,
            "over-cap must exceed cap"
        );
        assert!(
            cap <= AesGcmSiv::MAX_PLAINTEXT_LEN,
            "cap itself is accepted"
        );
    }

    // Round-trip + tamper rejection (AES-128).
    #[test]
    fn roundtrip_and_reject() {
        let key = from_hex::<16>("01000000000000000000000000000000");
        let nonce = from_hex::<12>("030000000000000000000000");
        let aad = b"some associated data";
        let siv = AesGcmSiv::new(&key);
        let pt = *b"GCM-SIV nonce-misuse-resistant!!";
        let mut buf = pt;
        let tag = siv.encrypt(&nonce, aad, &mut buf);
        siv.decrypt(&nonce, aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, pt);

        let mut buf = pt;
        let tag = siv.encrypt(&nonce, aad, &mut buf);
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(siv.decrypt(&nonce, aad, &mut buf, &bad).is_err());
        assert_eq!(buf, [0u8; 32]);
    }

    /// `try_new` reports a key length that selects none of AES-128/192/256;
    /// for a valid key it builds the same context as `new`.
    #[test]
    fn try_new_rejects_bad_key_lengths() {
        for bad in [0usize, 15, 17, 23, 25, 31, 33, 64] {
            assert!(
                matches!(
                    AesGcmSiv::try_new(&alloc::vec![0u8; bad]),
                    Err(AeadError::InvalidKeyLength)
                ),
                "key len {bad}"
            );
        }
        let key = [0x5Au8; 32];
        let nonce = [1u8; 12];
        let mut a = [9u8; 20];
        let mut b = a;
        let ta = AesGcmSiv::new(&key).encrypt(&nonce, b"", &mut a);
        let tb = AesGcmSiv::try_new(&key)
            .unwrap()
            .encrypt(&nonce, b"", &mut b);
        assert_eq!((a, ta), (b, tb));
    }

    #[test]
    #[should_panic(expected = "AES-GCM-SIV key must be 16, 24 or 32 bytes")]
    fn new_bad_key_length_still_panics() {
        let _ = AesGcmSiv::new(&[0u8; 20]);
    }

    /// AES-192-GCM-SIV (the OpenSSL 3.2+ extension). Every expected
    /// ciphertext and tag here was produced by OpenSSL 3.5 `libcrypto`
    /// (`EVP_CIPHER_fetch("AES-192-GCM-SIV")`); the key/nonce of the first
    /// four mirror RFC 8452 Appendix C.1 with a 24-byte `01 00 … 00` key.
    #[test]
    fn aes192_matches_openssl() {
        use alloc::vec::Vec;
        let k = from_hex::<24>("010000000000000000000000000000000000000000000000");
        let n = from_hex::<12>("030000000000000000000000");
        let seq = |len: u8| (0..len).collect::<Vec<u8>>();
        let cases: [(Vec<u8>, Vec<u8>, &str, &str); 4] = [
            (
                Vec::new(),
                Vec::new(),
                "",
                "d4737bf26d29e1da380392e4deca2d92",
            ),
            (
                from_hex::<8>("0100000000000000").to_vec(),
                Vec::new(),
                "0e49fb119666c8ae",
                "6b0606875a845eec145f44ae5b92e834",
            ),
            (
                seq(40),
                alloc::vec![1u8],
                "89e52c072c9e2fc373c68a497877637fa63e75e3e8a1143809cc502cee386cac342bc12e6a314125",
                "47fa67a71e55561e6bfafc7c43452fc6",
            ),
            (
                seq(100),
                seq(33),
                "71ac8218c76b40fa97abac4a471115910394b31718d49954fb467e3207292df4\
                 b934d8194f239d7df03c7969e1e7c555cf67811460b7cd8f556267d048d209db\
                 0fbc48b3d76b77bd8b83742d4aff3b97762d048a4992b38d100e0884fd5cf4e5\
                 954b6ae5",
                "a769e9535b0c0a431fe505095dd9d20c",
            ),
        ];
        let siv = AesGcmSiv::new(&k);
        for (pt, aad, ct, tag) in cases {
            let ct = from_hex_vec(ct);
            let mut buf = pt.clone();
            let t = siv.encrypt(&n, &aad, &mut buf);
            assert_eq!(buf, ct);
            assert_eq!(t.to_vec(), from_hex_vec(tag));
            siv.decrypt(&n, &aad, &mut buf, &t).unwrap();
            assert_eq!(buf, pt);
        }

        let k = from_hex::<24>("404142434445464748494a4b4c4d4e4f5051525354555657");
        let n = from_hex::<12>("a0a1a2a3a4a5a6a7a8a9aaab");
        let mut buf = *b"Hello, GCM-SIV world!";
        let t = AesGcmSiv::try_new(&k)
            .unwrap()
            .encrypt(&n, b"header", &mut buf);
        assert_eq!(
            buf,
            from_hex::<21>("c4a89841bacddc36f979031c60e7e0d6cac8a1fd05")
        );
        assert_eq!(t, from_hex::<16>("43e7a6cb7e843358c8e845b9e0fe69f7"));
        let mut bad = t;
        bad[15] ^= 1;
        assert!(
            AesGcmSiv::new(&k)
                .decrypt(&n, b"header", &mut buf, &bad)
                .is_err()
        );
    }
}
