//! AEGIS — AES-round-based authenticated encryption
//! (`draft-irtf-cfrg-aegis-aead`, the CFRG AEGIS family).
//!
//! Implements [`Aegis128L`] (128-bit key and nonce, eight-block state) and
//! [`Aegis256`] (256-bit key and nonce, six-block state), plus — behind the
//! opt-in `legacy-ciphers` feature — the original CAESAR-portfolio `Aegis128`
//! (128-bit key and nonce, five-block state, not interoperable with 128L).
//! All are AEAD schemes whose state transition
//! is built entirely from the bare AES round, so on a constant-time AES core
//! the whole construction is constant time and table-free. The bulk of a
//! message runs through a register-resident kernel on the hardware AES
//! extension when one is present (the state never leaves the vector
//! registers between updates); the portable definition below is the
//! fallback and the reference the kernels are tested against.
//!
//! The crate AEAD shape is followed: [`encrypt`](Aegis128L::encrypt) transforms
//! the buffer in place and returns the 128-bit tag; [`decrypt`](Aegis128L::decrypt)
//! verifies the tag in constant time and only then releases the plaintext,
//! returning [`TagMismatch`] (and leaving the buffer untouched) on failure.
//! The 256-bit tag variants ([`encrypt_tag256`](Aegis128L::encrypt_tag256) /
//! [`decrypt_tag256`](Aegis128L::decrypt_tag256)) are also provided.
//!
//! As with all nonce-based AEADs, a given (key, nonce) pair must **never** be
//! reused.
//!
//! # Pick one tag length per key
//!
//! The 128-bit and 256-bit tags are two different linear functions of the same
//! final state, so publishing both for messages under one key leaks relations
//! between state words. `draft-irtf-cfrg-aegis-aead` therefore requires the tag
//! length to be fixed per key. Nothing in this API enforces that — both pairs
//! are inherent methods on the same keyed object — so it is the caller's job:
//! choose [`encrypt`](Aegis128L::encrypt)/[`decrypt`](Aegis128L::decrypt) *or*
//! [`encrypt_tag256`](Aegis128L::encrypt_tag256)/[`decrypt_tag256`](Aegis128L::decrypt_tag256)
//! for a given key and never mix them.
//!
//! # Decryption without `alloc`
//!
//! Decryption trial-decrypts into a scratch buffer so a bad tag cannot
//! overwrite the caller's ciphertext. With `alloc` that buffer is a `Vec` and
//! there is no size limit; without it, it is a fixed 4 KiB array and a longer
//! ciphertext is rejected with [`TagMismatch`] rather than panicking (the
//! length is attacker-controlled, so aborting the process is not an option).

use super::TagMismatch;
use super::aes::AesRounds;
use crate::ct::ConstantTimeEq;
use crate::zeroize::{Zeroize, ZeroizeOnDrop};

/// AEGIS constant `C0` (`draft-irtf-cfrg-aegis-aead`, derived from the
/// Fibonacci sequence modulo 256).
const C0: [u8; 16] = [
    0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62,
];
/// AEGIS constant `C1` (`draft-irtf-cfrg-aegis-aead`, derived from the
/// golden-ratio prime).
const C1: [u8; 16] = [
    0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd,
];

/// XOR of two 128-bit blocks.
#[inline]
fn xor(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = a[i] ^ b[i];
    }
    o
}

/// Bitwise AND of two 128-bit blocks.
#[inline]
fn and(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = a[i] & b[i];
    }
    o
}

/// Loads up to 16 bytes as a block, zero-padded on the right.
#[inline]
fn zero_pad16(chunk: &[u8]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..chunk.len()].copy_from_slice(chunk);
    b
}

/// Builds the 128-bit length block `LE64(ad_bits) || LE64(msg_bits)`.
#[inline]
fn len_block(ad_len: usize, msg_len: usize) -> [u8; 16] {
    let ad_bits = (ad_len as u64) * 8;
    let msg_bits = (msg_len as u64) * 8;
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&ad_bits.to_le_bytes());
    b[8..].copy_from_slice(&msg_bits.to_le_bytes());
    b
}

// ===========================================================================
// AEGIS-128
// ===========================================================================

/// AEGIS-128: the original single-rate member of the family (Wu & Preneel,
/// SAC 2013; CAESAR final portfolio) — 128-bit key, 128-bit nonce, 128-bit
/// tag, 640-bit (five-block) state.
///
/// This is **not** [`Aegis128L`]: AEGIS-128 processes one 128-bit block per
/// state update (AEGIS-128L does two over eight blocks), so the two are not
/// interoperable. `draft-irtf-cfrg-aegis-aead` standardizes only 128L and
/// 256; this variant exists for interoperability with CAESAR-era
/// deployments and is validated against the Wycheproof `aegis128` vectors.
///
/// Construct with [`Aegis128::new`], then call [`encrypt`](Aegis128::encrypt)
/// / [`decrypt`](Aegis128::decrypt). Only the 128-bit tag is defined.
#[cfg(feature = "legacy-ciphers")]
#[derive(Clone)]
pub struct Aegis128 {
    key: [u8; 16],
    rounds: AesRounds,
}

/// The mutable 640-bit AEGIS-128 state: five 128-bit blocks.
#[cfg(feature = "legacy-ciphers")]
struct State128 {
    s: [[u8; 16]; 5],
    rounds: AesRounds,
}

#[cfg(feature = "legacy-ciphers")]
impl State128 {
    /// `StateUpdate128(S, m)` — the AEGIS-128 round, injecting one 128-bit
    /// block at state word 0.
    #[inline]
    fn update(&mut self, m: [u8; 16]) {
        let r = self.rounds;
        let s = &self.s;
        let n0 = r.round(s[4], xor(s[0], m));
        let n1 = r.round(s[0], s[1]);
        let n2 = r.round(s[1], s[2]);
        let n3 = r.round(s[2], s[3]);
        let n4 = r.round(s[3], s[4]);
        self.s = [n0, n1, n2, n3, n4];
    }

    /// Whole 16-byte blocks of AD through the state update (hardware
    /// kernel, else the portable loop). `data.len()` must be a multiple of 16.
    fn absorb_blocks(&mut self, data: &[u8]) {
        if !self.rounds.aegis128_absorb(&mut self.s, data) {
            for c in data.chunks_exact(16) {
                self.update(zero_pad16(c));
            }
        }
    }

    /// Whole 16-byte blocks encrypted (`decrypt == false`) or decrypted in
    /// place. `buf.len()` must be a multiple of 16.
    fn crypt_blocks(&mut self, buf: &mut [u8], decrypt: bool) {
        if !self.rounds.aegis128_crypt(&mut self.s, buf, decrypt) {
            for c in buf.chunks_exact_mut(16) {
                let b = zero_pad16(c);
                let out = if decrypt { self.dec(b) } else { self.enc(b) };
                c.copy_from_slice(&out);
            }
        }
    }

    /// `Init(key, nonce)`: `S = (K ⊕ IV, C1, C0, K ⊕ C0, K ⊕ C1)`, then ten
    /// updates with the alternating message blocks `K, K ⊕ IV, K, …`.
    fn init(key: &[u8; 16], nonce: &[u8; 16], rounds: AesRounds) -> Self {
        let mut kn = xor(*key, *nonce);
        let mut st = State128 {
            s: [kn, C1, C0, xor(*key, C0), xor(*key, C1)],
            rounds,
        };
        // Ten updates with `K, K ⊕ IV, K, …`: the bulk absorb over the
        // repeated blocks keeps the state in registers throughout.
        let mut rep = [0u8; 16 * 10];
        for pair in rep.chunks_exact_mut(32) {
            pair[..16].copy_from_slice(key);
            pair[16..].copy_from_slice(&kn);
        }
        st.absorb_blocks(&rep);
        rep.zeroize();
        // `K ⊕ nonce` is the key to anyone who saw the nonce.
        kn.zeroize();
        st
    }

    /// Keystream block `S1 ⊕ S4 ⊕ (S2 & S3)`.
    #[inline]
    fn keystream(&self) -> [u8; 16] {
        let s = &self.s;
        xor(xor(s[1], s[4]), and(s[2], s[3]))
    }

    /// `Enc(xi)` for a full 128-bit plaintext block, returning ciphertext.
    #[inline]
    fn enc(&mut self, t: [u8; 16]) -> [u8; 16] {
        let c = xor(t, self.keystream());
        self.update(t);
        c
    }

    /// `Dec(ci)` for a full 128-bit ciphertext block, returning plaintext.
    #[inline]
    fn dec(&mut self, c: [u8; 16]) -> [u8; 16] {
        let t = xor(c, self.keystream());
        self.update(t);
        t
    }

    /// `Finalize`: seven updates with `S3 ⊕ (LE64(ad_bits) ‖ LE64(msg_bits))`.
    fn finalize(&mut self, ad_len: usize, msg_len: usize) {
        let t = xor(self.s[3], len_block(ad_len, msg_len));
        let mut rep = [0u8; 16 * 7];
        for b in rep.chunks_exact_mut(16) {
            b.copy_from_slice(&t);
        }
        self.absorb_blocks(&rep);
        rep.zeroize();
    }

    /// 128-bit tag: `S0 ^ S1 ^ S2 ^ S3 ^ S4`.
    fn tag128(&self) -> [u8; 16] {
        let mut t = self.s[0];
        for si in &self.s[1..5] {
            t = xor(t, *si);
        }
        t
    }
}

#[cfg(feature = "legacy-ciphers")]
impl Drop for State128 {
    fn drop(&mut self) {
        self.s.zeroize();
    }
}

#[cfg(feature = "legacy-ciphers")]
impl Aegis128 {
    /// AEGIS-128 key size in bytes.
    pub const KEY_SIZE: usize = 16;
    /// AEGIS-128 nonce size in bytes.
    pub const NONCE_SIZE: usize = 16;
    /// AEGIS-128 tag size in bytes.
    pub const TAG_SIZE: usize = 16;

    /// Creates an AEGIS-128 instance from a 128-bit key.
    pub fn new(key: &[u8; 16]) -> Self {
        Aegis128 {
            key: *key,
            rounds: AesRounds::detect(),
        }
    }

    /// Forces the portable AES round. Test-only (differential checks of the
    /// hardware bulk kernel against the reference construction).
    #[cfg(all(test, feature = "alloc"))]
    pub(crate) fn new_software(key: &[u8; 16]) -> Self {
        Aegis128 {
            key: *key,
            rounds: AesRounds::software(),
        }
    }

    /// Absorbs the associated data in 16-byte blocks, zero-padding the tail.
    fn absorb_ad(st: &mut State128, ad: &[u8]) {
        let full = ad.len() & !15;
        st.absorb_blocks(&ad[..full]);
        let rem = &ad[full..];
        if !rem.is_empty() {
            st.update(zero_pad16(rem));
        }
    }

    /// Encrypts `buffer` in place, binding `aad`, and returns the 128-bit tag.
    pub fn encrypt(&self, nonce: &[u8; 16], aad: &[u8], buffer: &mut [u8]) -> [u8; 16] {
        let mut st = State128::init(&self.key, nonce, self.rounds);
        Self::absorb_ad(&mut st, aad);
        let msg_len = buffer.len();
        let full = msg_len & !15;
        st.crypt_blocks(&mut buffer[..full], false);
        let rem = &mut buffer[full..];
        if !rem.is_empty() {
            let ct = st.enc(zero_pad16(rem));
            rem.copy_from_slice(&ct[..rem.len()]);
        }
        st.finalize(aad.len(), msg_len);
        st.tag128()
    }

    /// Decrypts `buffer` (ciphertext on entry, plaintext on return) and
    /// returns the final state, from which the caller takes the tag.
    fn decrypt_inner(&self, nonce: &[u8; 16], aad: &[u8], buffer: &mut [u8]) -> State128 {
        let mut st = State128::init(&self.key, nonce, self.rounds);
        Self::absorb_ad(&mut st, aad);
        let msg_len = buffer.len();
        let full = msg_len & !15;
        st.crypt_blocks(&mut buffer[..full], true);
        let rem = &mut buffer[full..];
        if !rem.is_empty() {
            // DecPartial: keystream-XOR the zero-padded ciphertext, truncate
            // to the real length, then absorb the re-zero-padded plaintext.
            let mut xn = xor(zero_pad16(rem), st.keystream());
            for b in xn.iter_mut().skip(rem.len()) {
                *b = 0;
            }
            st.update(xn);
            rem.copy_from_slice(&xn[..rem.len()]);
        }
        st.finalize(aad.len(), msg_len);
        st
    }

    /// Verifies `tag` and, only if it matches, decrypts `buffer` in place. On
    /// mismatch the buffer is left as ciphertext and [`TagMismatch`] is
    /// returned. The tag check is constant time.
    ///
    /// Without the `alloc` feature a `buffer` longer than 4 KiB also returns
    /// [`TagMismatch`]; see the module docs.
    pub fn decrypt(
        &self,
        nonce: &[u8; 16],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), TagMismatch> {
        let mut scratch = ScratchVec::from_slice(buffer).ok_or(TagMismatch)?;
        let st = self.decrypt_inner(nonce, aad, scratch.as_mut());
        let mut expected = st.tag128();
        // The accept/reject verdict is the public outcome of decryption.
        let ok = expected.ct_eq(tag).declassify();
        // For a forgery this is the tag the forger was missing.
        expected.zeroize();
        if !ok {
            return Err(TagMismatch);
        }
        buffer.copy_from_slice(scratch.as_mut());
        Ok(())
    }
}

#[cfg(feature = "legacy-ciphers")]
impl Drop for Aegis128 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[cfg(feature = "legacy-ciphers")]
impl ZeroizeOnDrop for Aegis128 {}

// ===========================================================================
// AEGIS-128L
// ===========================================================================

/// AEGIS-128L: 128-bit key, 128-bit nonce, 1024-bit (eight-block) state.
///
/// Construct with [`Aegis128L::new`], then call one of the AEAD methods. The
/// instance only stores the key; per-message state lives on the stack and is
/// wiped between calls.
#[derive(Clone)]
pub struct Aegis128L {
    key: [u8; 16],
    rounds: AesRounds,
}

/// The mutable 1024-bit AEGIS-128L state: eight 128-bit blocks.
struct State128L {
    s: [[u8; 16]; 8],
    rounds: AesRounds,
}

impl State128L {
    /// `StateUpdate128L(M0, M1)` — the AEGIS-128L round, injecting two 128-bit
    /// message blocks at state words 0 and 4.
    #[inline]
    fn update(&mut self, m0: [u8; 16], m1: [u8; 16]) {
        let r = self.rounds;
        let s = &self.s;
        let n0 = r.round(s[7], xor(s[0], m0));
        let n1 = r.round(s[0], s[1]);
        let n2 = r.round(s[1], s[2]);
        let n3 = r.round(s[2], s[3]);
        let n4 = r.round(s[3], xor(s[4], m1));
        let n5 = r.round(s[4], s[5]);
        let n6 = r.round(s[5], s[6]);
        let n7 = r.round(s[6], s[7]);
        self.s = [n0, n1, n2, n3, n4, n5, n6, n7];
    }

    /// Whole 32-byte blocks of AD through the state update (hardware
    /// kernel, else the portable loop). `data.len()` must be a multiple of 32.
    fn absorb_blocks(&mut self, data: &[u8]) {
        if !self.rounds.aegis128l_absorb(&mut self.s, data) {
            for c in data.chunks_exact(32) {
                self.absorb(zero_pad16(&c[..16]), zero_pad16(&c[16..]));
            }
        }
    }

    /// Whole 32-byte blocks encrypted (`decrypt == false`) or decrypted in
    /// place. `buf.len()` must be a multiple of 32.
    fn crypt_blocks(&mut self, buf: &mut [u8], decrypt: bool) {
        if !self.rounds.aegis128l_crypt(&mut self.s, buf, decrypt) {
            for c in buf.chunks_exact_mut(32) {
                let b0 = zero_pad16(&c[..16]);
                let b1 = zero_pad16(&c[16..]);
                let (o0, o1) = if decrypt {
                    self.dec(b0, b1)
                } else {
                    self.enc(b0, b1)
                };
                c[..16].copy_from_slice(&o0);
                c[16..].copy_from_slice(&o1);
            }
        }
    }

    /// `Init(key, nonce)`.
    fn init(key: &[u8; 16], nonce: &[u8; 16], rounds: AesRounds) -> Self {
        let mut kn = xor(*key, *nonce);
        let mut st = State128L {
            s: [
                kn,
                C1,
                C0,
                C1,
                kn,
                xor(*key, C0),
                xor(*key, C1),
                xor(*key, C0),
            ],
            rounds,
        };
        // Ten updates with `(nonce, key)`: the bulk absorb over the repeated
        // blocks keeps the state in registers throughout.
        let mut rep = [0u8; 32 * 10];
        for pair in rep.chunks_exact_mut(32) {
            pair[..16].copy_from_slice(nonce);
            pair[16..].copy_from_slice(key);
        }
        st.absorb_blocks(&rep);
        rep.zeroize();
        // `K ⊕ nonce` is the key to anyone who saw the nonce.
        kn.zeroize();
        st
    }

    /// `Absorb(ai)` for a full 256-bit AD block.
    #[inline]
    fn absorb(&mut self, t0: [u8; 16], t1: [u8; 16]) {
        self.update(t0, t1);
    }

    /// `Enc(xi)` for a full 256-bit plaintext block, returning the ciphertext.
    #[inline]
    fn enc(&mut self, t0: [u8; 16], t1: [u8; 16]) -> ([u8; 16], [u8; 16]) {
        let s = &self.s;
        let z0 = xor(xor(s[1], s[6]), and(s[2], s[3]));
        let z1 = xor(xor(s[2], s[5]), and(s[6], s[7]));
        let c0 = xor(t0, z0);
        let c1 = xor(t1, z1);
        self.update(t0, t1);
        (c0, c1)
    }

    /// `Dec(ci)` for a full 256-bit ciphertext block, returning the plaintext.
    #[inline]
    fn dec(&mut self, c0: [u8; 16], c1: [u8; 16]) -> ([u8; 16], [u8; 16]) {
        let s = &self.s;
        let z0 = xor(xor(s[1], s[6]), and(s[2], s[3]));
        let z1 = xor(xor(s[2], s[5]), and(s[6], s[7]));
        let t0 = xor(c0, z0);
        let t1 = xor(c1, z1);
        self.update(t0, t1);
        (t0, t1)
    }

    /// `Finalize`: seven updates with `S2 ⊕ (LE64(ad_bits) ‖ LE64(msg_bits))`
    /// in both lanes.
    fn finalize(&mut self, ad_len: usize, msg_len: usize) {
        let t = xor(self.s[2], len_block(ad_len, msg_len));
        let mut rep = [0u8; 32 * 7];
        for b in rep.chunks_exact_mut(16) {
            b.copy_from_slice(&t);
        }
        self.absorb_blocks(&rep);
        rep.zeroize();
    }

    /// 128-bit tag: `S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5 ^ S6`.
    fn tag128(&self) -> [u8; 16] {
        let mut t = self.s[0];
        for si in &self.s[1..7] {
            t = xor(t, *si);
        }
        t
    }

    /// 256-bit tag: `(S0^S1^S2^S3) || (S4^S5^S6^S7)`.
    fn tag256(&self) -> [u8; 32] {
        let a = xor(xor(self.s[0], self.s[1]), xor(self.s[2], self.s[3]));
        let b = xor(xor(self.s[4], self.s[5]), xor(self.s[6], self.s[7]));
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&a);
        out[16..].copy_from_slice(&b);
        out
    }
}

impl Drop for State128L {
    fn drop(&mut self) {
        self.s.zeroize();
    }
}

/// Absorbs all associated data through the state.
fn absorb_ad_128l(st: &mut State128L, ad: &[u8]) {
    let full = ad.len() & !31;
    st.absorb_blocks(&ad[..full]);
    let rem = &ad[full..];
    if !rem.is_empty() {
        let t0 = zero_pad16(&rem[..rem.len().min(16)]);
        let t1 = if rem.len() > 16 {
            zero_pad16(&rem[16..])
        } else {
            [0u8; 16]
        };
        st.absorb(t0, t1);
    }
}

impl Aegis128L {
    /// AEGIS-128L key size in bytes.
    pub const KEY_SIZE: usize = 16;
    /// AEGIS-128L nonce size in bytes.
    pub const NONCE_SIZE: usize = 16;
    /// AEGIS-128L tag size in bytes (the default 128-bit tag).
    pub const TAG_SIZE: usize = 16;

    /// Creates an AEGIS-128L instance from a 128-bit key.
    pub fn new(key: &[u8; 16]) -> Self {
        Aegis128L {
            key: *key,
            rounds: AesRounds::detect(),
        }
    }

    /// Forces the portable AES round. Test-only (differential checks of the
    /// hardware bulk kernel against the reference construction).
    #[cfg(all(test, feature = "alloc"))]
    pub(crate) fn new_software(key: &[u8; 16]) -> Self {
        Aegis128L {
            key: *key,
            rounds: AesRounds::software(),
        }
    }

    fn encrypt_inner(&self, nonce: &[u8; 16], aad: &[u8], buffer: &mut [u8]) -> State128L {
        let mut st = State128L::init(&self.key, nonce, self.rounds);
        absorb_ad_128l(&mut st, aad);
        let msg_len = buffer.len();
        let full = msg_len & !31;
        st.crypt_blocks(&mut buffer[..full], false);
        let rem = &mut buffer[full..];
        if !rem.is_empty() {
            let t0 = zero_pad16(&rem[..rem.len().min(16)]);
            let t1 = if rem.len() > 16 {
                zero_pad16(&rem[16..])
            } else {
                [0u8; 16]
            };
            let (c0, c1) = st.enc(t0, t1);
            let mut full = [0u8; 32];
            full[..16].copy_from_slice(&c0);
            full[16..].copy_from_slice(&c1);
            rem.copy_from_slice(&full[..rem.len()]);
        }
        st.finalize(aad.len(), msg_len);
        st
    }

    /// Encrypts `buffer` in place, binding `aad`, and returns the 128-bit tag.
    pub fn encrypt(&self, nonce: &[u8; 16], aad: &[u8], buffer: &mut [u8]) -> [u8; 16] {
        self.encrypt_inner(nonce, aad, buffer).tag128()
    }

    /// Encrypts `buffer` in place, binding `aad`, and returns the 256-bit tag.
    ///
    /// A key must use either the 128-bit or the 256-bit tag, never both: the
    /// two are different linear functions of the same final state, so
    /// publishing both under one key leaks relations between state words
    /// (`draft-irtf-cfrg-aegis-aead` forbids it).
    pub fn encrypt_tag256(&self, nonce: &[u8; 16], aad: &[u8], buffer: &mut [u8]) -> [u8; 32] {
        self.encrypt_inner(nonce, aad, buffer).tag256()
    }

    /// Decrypts the partial tail in place, returning the updated state. `buffer`
    /// holds the ciphertext on entry; the matching plaintext on return.
    fn decrypt_inner_tag(&self, nonce: &[u8; 16], aad: &[u8], buffer: &mut [u8]) -> State128L {
        let mut st = State128L::init(&self.key, nonce, self.rounds);
        absorb_ad_128l(&mut st, aad);
        let msg_len = buffer.len();
        let full = msg_len & !31;
        st.crypt_blocks(&mut buffer[..full], true);
        let rem = &mut buffer[full..];
        if !rem.is_empty() {
            // DecPartial: keystream-XOR the zero-padded ciphertext, truncate to
            // the real length, then absorb the re-zero-padded plaintext.
            let s = &st.s;
            let z0 = xor(xor(s[1], s[6]), and(s[2], s[3]));
            let z1 = xor(xor(s[2], s[5]), and(s[6], s[7]));
            let c0 = zero_pad16(&rem[..rem.len().min(16)]);
            let c1 = if rem.len() > 16 {
                zero_pad16(&rem[16..])
            } else {
                [0u8; 16]
            };
            let out0 = xor(c0, z0);
            let out1 = xor(c1, z1);
            let mut xn = [0u8; 32];
            xn[..16].copy_from_slice(&out0);
            xn[16..].copy_from_slice(&out1);
            // Truncate (zero the padding region) before feeding back in.
            for b in xn.iter_mut().skip(rem.len()) {
                *b = 0;
            }
            let v0 = zero_pad16(&xn[..16]);
            let v1 = zero_pad16(&xn[16..]);
            st.update(v0, v1);
            rem.copy_from_slice(&xn[..rem.len()]);
        }
        st.finalize(aad.len(), msg_len);
        st
    }

    /// Verifies `tag` (128-bit) and, only if it matches, decrypts `buffer` in
    /// place. On mismatch the buffer is left as ciphertext and [`TagMismatch`]
    /// is returned. The tag check is constant time.
    ///
    /// Without the `alloc` feature a `buffer` longer than 4 KiB also returns
    /// [`TagMismatch`]; see the module docs.
    pub fn decrypt(
        &self,
        nonce: &[u8; 16],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), TagMismatch> {
        // Decrypt into a scratch copy so a tag failure leaves `buffer` intact.
        // Without `alloc` that copy is a fixed 4 KiB buffer; a longer
        // ciphertext is *rejected*, not a panic — the length is under the
        // attacker's control (see the module docs).
        let mut scratch = ScratchVec::from_slice(buffer).ok_or(TagMismatch)?;
        let st = self.decrypt_inner_tag(nonce, aad, scratch.as_mut());
        let mut expected = st.tag128();
        // The accept/reject verdict is the public outcome of decryption.
        let ok = expected.ct_eq(tag).declassify();
        // For a forgery this is the tag the forger was missing.
        expected.zeroize();
        if !ok {
            return Err(TagMismatch);
        }
        buffer.copy_from_slice(scratch.as_mut());
        Ok(())
    }

    /// Verifies `tag` (256-bit) and, only if it matches, decrypts `buffer` in
    /// place. On mismatch the buffer is left as ciphertext.
    ///
    /// A key must use either the 128-bit or the 256-bit tag, never both — the
    /// two tags are different linear functions of the same final state. Without
    /// the `alloc` feature a `buffer` longer than 4 KiB returns
    /// [`TagMismatch`]; see the module docs.
    pub fn decrypt_tag256(
        &self,
        nonce: &[u8; 16],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 32],
    ) -> Result<(), TagMismatch> {
        let mut scratch = ScratchVec::from_slice(buffer).ok_or(TagMismatch)?;
        let st = self.decrypt_inner_tag(nonce, aad, scratch.as_mut());
        let mut expected = st.tag256();
        // The accept/reject verdict is the public outcome of decryption.
        let ok = expected.ct_eq(tag).declassify();
        // For a forgery this is the tag the forger was missing.
        expected.zeroize();
        if !ok {
            return Err(TagMismatch);
        }
        buffer.copy_from_slice(scratch.as_mut());
        Ok(())
    }
}

impl Drop for Aegis128L {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ZeroizeOnDrop for Aegis128L {}

// ===========================================================================
// AEGIS-256
// ===========================================================================

/// AEGIS-256: 256-bit key, 256-bit nonce, 768-bit (six-block) state.
///
/// Construct with [`Aegis256::new`], then call one of the AEAD methods.
#[derive(Clone)]
pub struct Aegis256 {
    key: [u8; 32],
    rounds: AesRounds,
}

/// The mutable 768-bit AEGIS-256 state: six 128-bit blocks.
struct State256 {
    s: [[u8; 16]; 6],
    rounds: AesRounds,
}

impl State256 {
    /// `StateUpdate256(M)` — the AEGIS-256 round, injecting one 128-bit block
    /// at state word 0.
    #[inline]
    fn update(&mut self, m: [u8; 16]) {
        let r = self.rounds;
        let s = &self.s;
        let n0 = r.round(s[5], xor(s[0], m));
        let n1 = r.round(s[0], s[1]);
        let n2 = r.round(s[1], s[2]);
        let n3 = r.round(s[2], s[3]);
        let n4 = r.round(s[3], s[4]);
        let n5 = r.round(s[4], s[5]);
        self.s = [n0, n1, n2, n3, n4, n5];
    }

    /// Whole 16-byte blocks of AD through the state update (hardware
    /// kernel, else the portable loop). `data.len()` must be a multiple of 16.
    fn absorb_blocks(&mut self, data: &[u8]) {
        if !self.rounds.aegis256_absorb(&mut self.s, data) {
            for c in data.chunks_exact(16) {
                self.absorb(zero_pad16(c));
            }
        }
    }

    /// Whole 16-byte blocks encrypted (`decrypt == false`) or decrypted in
    /// place. `buf.len()` must be a multiple of 16.
    fn crypt_blocks(&mut self, buf: &mut [u8], decrypt: bool) {
        if !self.rounds.aegis256_crypt(&mut self.s, buf, decrypt) {
            for c in buf.chunks_exact_mut(16) {
                let b = zero_pad16(c);
                let out = if decrypt { self.dec(b) } else { self.enc(b) };
                c.copy_from_slice(&out);
            }
        }
    }

    /// `Init(key, nonce)`.
    fn init(key: &[u8; 32], nonce: &[u8; 32], rounds: AesRounds) -> Self {
        let mut k0 = [0u8; 16];
        let mut k1 = [0u8; 16];
        k0.copy_from_slice(&key[..16]);
        k1.copy_from_slice(&key[16..]);
        let mut n0 = [0u8; 16];
        let mut n1 = [0u8; 16];
        n0.copy_from_slice(&nonce[..16]);
        n1.copy_from_slice(&nonce[16..]);
        let mut kn0 = xor(k0, n0);
        let mut kn1 = xor(k1, n1);
        let mut st = State256 {
            s: [kn0, kn1, C1, C0, xor(k0, C0), xor(k1, C1)],
            rounds,
        };
        // Sixteen updates with `K0, K1, K0 ⊕ N0, K1 ⊕ N1, …`: the bulk
        // absorb over the repeated blocks keeps the state in registers.
        let mut rep = [0u8; 16 * 16];
        for quad in rep.chunks_exact_mut(64) {
            quad[..16].copy_from_slice(&k0);
            quad[16..32].copy_from_slice(&k1);
            quad[32..48].copy_from_slice(&kn0);
            quad[48..].copy_from_slice(&kn1);
        }
        st.absorb_blocks(&rep);
        rep.zeroize();
        // The key halves, plain and masked with the public nonce.
        k0.zeroize();
        k1.zeroize();
        kn0.zeroize();
        kn1.zeroize();
        st
    }

    /// `Absorb(ai)` for a full 128-bit AD block.
    #[inline]
    fn absorb(&mut self, t: [u8; 16]) {
        self.update(t);
    }

    /// `Enc(xi)` for a full 128-bit plaintext block, returning ciphertext.
    #[inline]
    fn enc(&mut self, t: [u8; 16]) -> [u8; 16] {
        let s = &self.s;
        let z = xor(xor(xor(s[1], s[4]), s[5]), and(s[2], s[3]));
        let c = xor(t, z);
        self.update(t);
        c
    }

    /// `Dec(ci)` for a full 128-bit ciphertext block, returning plaintext.
    #[inline]
    fn dec(&mut self, c: [u8; 16]) -> [u8; 16] {
        let s = &self.s;
        let z = xor(xor(xor(s[1], s[4]), s[5]), and(s[2], s[3]));
        let t = xor(c, z);
        self.update(t);
        t
    }

    /// `Finalize`: seven updates with `S3 ⊕ (LE64(ad_bits) ‖ LE64(msg_bits))`.
    fn finalize(&mut self, ad_len: usize, msg_len: usize) {
        let t = xor(self.s[3], len_block(ad_len, msg_len));
        let mut rep = [0u8; 16 * 7];
        for b in rep.chunks_exact_mut(16) {
            b.copy_from_slice(&t);
        }
        self.absorb_blocks(&rep);
        rep.zeroize();
    }

    /// 128-bit tag: `S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5`.
    fn tag128(&self) -> [u8; 16] {
        let mut t = self.s[0];
        for si in &self.s[1..6] {
            t = xor(t, *si);
        }
        t
    }

    /// 256-bit tag: `(S0^S1^S2) || (S3^S4^S5)`.
    fn tag256(&self) -> [u8; 32] {
        let a = xor(xor(self.s[0], self.s[1]), self.s[2]);
        let b = xor(xor(self.s[3], self.s[4]), self.s[5]);
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&a);
        out[16..].copy_from_slice(&b);
        out
    }
}

impl Drop for State256 {
    fn drop(&mut self) {
        self.s.zeroize();
    }
}

/// Absorbs all associated data through the state.
fn absorb_ad_256(st: &mut State256, ad: &[u8]) {
    let full = ad.len() & !15;
    st.absorb_blocks(&ad[..full]);
    let rem = &ad[full..];
    if !rem.is_empty() {
        st.absorb(zero_pad16(rem));
    }
}

impl Aegis256 {
    /// AEGIS-256 key size in bytes.
    pub const KEY_SIZE: usize = 32;
    /// AEGIS-256 nonce size in bytes.
    pub const NONCE_SIZE: usize = 32;
    /// AEGIS-256 tag size in bytes (the default 128-bit tag).
    pub const TAG_SIZE: usize = 16;

    /// Creates an AEGIS-256 instance from a 256-bit key.
    pub fn new(key: &[u8; 32]) -> Self {
        Aegis256 {
            key: *key,
            rounds: AesRounds::detect(),
        }
    }

    /// Forces the portable AES round. Test-only (differential checks of the
    /// hardware bulk kernel against the reference construction).
    #[cfg(all(test, feature = "alloc"))]
    pub(crate) fn new_software(key: &[u8; 32]) -> Self {
        Aegis256 {
            key: *key,
            rounds: AesRounds::software(),
        }
    }

    fn encrypt_inner(&self, nonce: &[u8; 32], aad: &[u8], buffer: &mut [u8]) -> State256 {
        let mut st = State256::init(&self.key, nonce, self.rounds);
        absorb_ad_256(&mut st, aad);
        let msg_len = buffer.len();
        let full = msg_len & !15;
        st.crypt_blocks(&mut buffer[..full], false);
        let rem = &mut buffer[full..];
        if !rem.is_empty() {
            let ct = st.enc(zero_pad16(rem));
            rem.copy_from_slice(&ct[..rem.len()]);
        }
        st.finalize(aad.len(), msg_len);
        st
    }

    /// Encrypts `buffer` in place, binding `aad`, and returns the 128-bit tag.
    pub fn encrypt(&self, nonce: &[u8; 32], aad: &[u8], buffer: &mut [u8]) -> [u8; 16] {
        self.encrypt_inner(nonce, aad, buffer).tag128()
    }

    /// Encrypts `buffer` in place, binding `aad`, and returns the 256-bit tag.
    ///
    /// A key must use either the 128-bit or the 256-bit tag, never both: the
    /// two are different linear functions of the same final state, so
    /// publishing both under one key leaks relations between state words
    /// (`draft-irtf-cfrg-aegis-aead` forbids it).
    pub fn encrypt_tag256(&self, nonce: &[u8; 32], aad: &[u8], buffer: &mut [u8]) -> [u8; 32] {
        self.encrypt_inner(nonce, aad, buffer).tag256()
    }

    fn decrypt_inner_tag(&self, nonce: &[u8; 32], aad: &[u8], buffer: &mut [u8]) -> State256 {
        let mut st = State256::init(&self.key, nonce, self.rounds);
        absorb_ad_256(&mut st, aad);
        let msg_len = buffer.len();
        let full = msg_len & !15;
        st.crypt_blocks(&mut buffer[..full], true);
        let rem = &mut buffer[full..];
        if !rem.is_empty() {
            let s = &st.s;
            let z = xor(xor(xor(s[1], s[4]), s[5]), and(s[2], s[3]));
            let out = xor(zero_pad16(rem), z);
            let mut xn = out;
            for b in xn.iter_mut().skip(rem.len()) {
                *b = 0;
            }
            st.update(xn);
            rem.copy_from_slice(&xn[..rem.len()]);
        }
        st.finalize(aad.len(), msg_len);
        st
    }

    /// Verifies `tag` (128-bit) and, only if it matches, decrypts `buffer` in
    /// place. On mismatch the buffer is left as ciphertext.
    ///
    /// Without the `alloc` feature a `buffer` longer than 4 KiB also returns
    /// [`TagMismatch`]; see the module docs.
    pub fn decrypt(
        &self,
        nonce: &[u8; 32],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), TagMismatch> {
        let mut scratch = ScratchVec::from_slice(buffer).ok_or(TagMismatch)?;
        let st = self.decrypt_inner_tag(nonce, aad, scratch.as_mut());
        let mut expected = st.tag128();
        // The accept/reject verdict is the public outcome of decryption.
        let ok = expected.ct_eq(tag).declassify();
        // For a forgery this is the tag the forger was missing.
        expected.zeroize();
        if !ok {
            return Err(TagMismatch);
        }
        buffer.copy_from_slice(scratch.as_mut());
        Ok(())
    }

    /// Verifies `tag` (256-bit) and, only if it matches, decrypts `buffer` in
    /// place. On mismatch the buffer is left as ciphertext.
    ///
    /// A key must use either the 128-bit or the 256-bit tag, never both — the
    /// two tags are different linear functions of the same final state. Without
    /// the `alloc` feature a `buffer` longer than 4 KiB returns
    /// [`TagMismatch`]; see the module docs.
    pub fn decrypt_tag256(
        &self,
        nonce: &[u8; 32],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 32],
    ) -> Result<(), TagMismatch> {
        let mut scratch = ScratchVec::from_slice(buffer).ok_or(TagMismatch)?;
        let st = self.decrypt_inner_tag(nonce, aad, scratch.as_mut());
        let mut expected = st.tag256();
        // The accept/reject verdict is the public outcome of decryption.
        let ok = expected.ct_eq(tag).declassify();
        // For a forgery this is the tag the forger was missing.
        expected.zeroize();
        if !ok {
            return Err(TagMismatch);
        }
        buffer.copy_from_slice(scratch.as_mut());
        Ok(())
    }
}

impl Drop for Aegis256 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ZeroizeOnDrop for Aegis256 {}

#[cfg(all(test, feature = "legacy-ciphers"))]
mod aegis128_tests {
    use super::*;

    // Wycheproof `aegis128_test.json` tcId 1 (also the all-zero vector of
    // the AEGIS paper, Wu & Preneel 2013 §B): K = IV = P = 0¹²⁸.
    #[test]
    fn all_zero_vector() {
        let aead = Aegis128::new(&[0u8; 16]);
        let mut buf = [0u8; 16];
        let tag = aead.encrypt(&[0u8; 16], &[], &mut buf);
        assert_eq!(
            buf,
            crate::test_util::from_hex::<16>("951b050fa72b1a2fc16d2e1f01b07d7e")
        );
        assert_eq!(
            tag,
            crate::test_util::from_hex::<16>("a7d2a99773249542f422217ee888d5f1")
        );
        aead.decrypt(&[0u8; 16], &[], &mut buf, &tag).unwrap();
        assert_eq!(buf, [0u8; 16]);
    }

    #[test]
    fn partial_block_round_trip_and_rejection() {
        let aead = Aegis128::new(&[9u8; 16]);
        let nonce = [3u8; 16];
        let msg = b"twenty-three byte input";
        let mut buf = *msg;
        let tag = aead.encrypt(&nonce, b"ad", &mut buf);
        let ct = buf;
        let mut bad = tag;
        bad[0] ^= 1;
        assert_eq!(
            aead.decrypt(&nonce, b"ad", &mut buf, &bad),
            Err(TagMismatch)
        );
        assert_eq!(buf, ct);
        aead.decrypt(&nonce, b"ad", &mut buf, &tag).unwrap();
        assert_eq!(&buf, msg);
    }

    /// The hardware bulk kernel must match the portable construction for
    /// every message/AD length residue (whole blocks, partial tails, AD
    /// tails), both directions, including the tag.
    #[cfg(feature = "alloc")]
    #[test]
    fn hardware_matches_software() {
        let hw = Aegis128::new(&[0x42u8; 16]);
        let sw = Aegis128::new_software(&[0x42u8; 16]);
        let nonce = [7u8; 16];
        for aad_len in [0usize, 5, 16, 33] {
            let aad: alloc::vec::Vec<u8> = (0..aad_len).map(|i| i as u8 ^ 0x5a).collect();
            for len in [0usize, 1, 15, 16, 17, 32, 48, 63, 64, 100, 255, 256, 1000] {
                let pt: alloc::vec::Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
                let (mut a, mut b) = (pt.clone(), pt.clone());
                let ta = hw.encrypt(&nonce, &aad, &mut a);
                let tb = sw.encrypt(&nonce, &aad, &mut b);
                assert_eq!(a, b, "ct len={len} aad={aad_len}");
                assert_eq!(ta, tb, "tag len={len} aad={aad_len}");
                hw.decrypt(&nonce, &aad, &mut a, &ta).unwrap();
                assert_eq!(a, pt, "roundtrip len={len} aad={aad_len}");
            }
        }
    }
}

/// A small heap-free scratch buffer for trial decryption, so a tag mismatch
/// never overwrites the caller's ciphertext. Uses `alloc` when available, and
/// a fixed-size inline buffer otherwise (decryption inputs above
/// [`NO_ALLOC_SCRATCH`] require `alloc`).
pub(super) struct ScratchVec {
    #[cfg(feature = "alloc")]
    data: alloc::vec::Vec<u8>,
    #[cfg(not(feature = "alloc"))]
    data: [u8; NO_ALLOC_SCRATCH],
    #[cfg(not(feature = "alloc"))]
    len: usize,
}

/// Largest ciphertext an `alloc`-free build can decrypt in one call.
#[cfg(not(feature = "alloc"))]
const NO_ALLOC_SCRATCH: usize = 4096;

impl ScratchVec {
    /// Returns `None` when the input does not fit — never panics, because the
    /// length is attacker-controlled on a decryption path.
    #[cfg(feature = "alloc")]
    pub(super) fn from_slice(s: &[u8]) -> Option<Self> {
        Some(ScratchVec { data: s.to_vec() })
    }

    #[cfg(not(feature = "alloc"))]
    pub(super) fn from_slice(s: &[u8]) -> Option<Self> {
        if s.len() > NO_ALLOC_SCRATCH {
            return None;
        }
        let mut data = [0u8; NO_ALLOC_SCRATCH];
        data[..s.len()].copy_from_slice(s);
        Some(ScratchVec { data, len: s.len() })
    }

    #[cfg(feature = "alloc")]
    pub(super) fn as_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    #[cfg(not(feature = "alloc"))]
    pub(super) fn as_mut(&mut self) -> &mut [u8] {
        &mut self.data[..self.len]
    }
}

impl Drop for ScratchVec {
    fn drop(&mut self) {
        // The buffer is as long as the message, so this stays a plain
        // (memset-able) zeroing loop plus `black_box` rather than
        // `crate::zeroize::Zeroize`'s per-byte volatile stores, which would
        // put a byte-at-a-time pass over every decrypted message.
        for b in self.as_mut().iter_mut() {
            *b = 0;
        }
        let _ = core::hint::black_box(self.as_mut());
    }
}

// Regression guard for the `alloc`-free scratch buffer. Only compiles (and
// runs) in an allocator-free test build — `cargo test --no-default-features
// --features aez` — which is exactly the configuration the limit applies to.
#[cfg(all(test, not(feature = "alloc")))]
mod no_alloc_tests {
    use super::*;

    /// A ciphertext longer than the inline scratch buffer must be *rejected*,
    /// not panic: on a `no_std` target the length is attacker-supplied, and the
    /// old `assert!` turned a 4097-byte AEGIS message into a process abort.
    #[test]
    fn oversized_ciphertext_is_rejected_not_a_panic() {
        let cipher = Aegis128L::new(&[0x42u8; 16]);
        let mut buf = [0u8; NO_ALLOC_SCRATCH + 1];
        assert_eq!(
            cipher.decrypt(&[0u8; 16], &[], &mut buf, &[0u8; 16]),
            Err(TagMismatch)
        );
        assert_eq!(
            cipher.decrypt_tag256(&[0u8; 16], &[], &mut buf, &[0u8; 32]),
            Err(TagMismatch)
        );

        let cipher = Aegis256::new(&[0x42u8; 32]);
        assert_eq!(
            cipher.decrypt(&[0u8; 32], &[], &mut buf, &[0u8; 16]),
            Err(TagMismatch)
        );
        assert_eq!(
            cipher.decrypt_tag256(&[0u8; 32], &[], &mut buf, &[0u8; 32]),
            Err(TagMismatch)
        );
    }

    /// Right at the cap it must still decrypt correctly (round-trip).
    #[test]
    fn at_the_cap_still_round_trips() {
        let cipher = Aegis128L::new(&[0x42u8; 16]);
        let mut buf = [0x11u8; NO_ALLOC_SCRATCH];
        let tag = cipher.encrypt(&[7u8; 16], b"ad", &mut buf);
        assert!(cipher.decrypt(&[7u8; 16], b"ad", &mut buf, &tag).is_ok());
        assert_eq!(buf, [0x11u8; NO_ALLOC_SCRATCH]);
    }
}

// The KAT suite uses `Vec`-backed hex fixtures, so it requires `alloc`.
#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::test_util::from_hex;
    use crate::test_util::from_hex_vec;

    // --- AEGIS-128L Update intermediate (draft Appendix A.2.1) ---
    #[test]
    fn aegis128l_update_kat() {
        let mut st = State128L {
            s: [
                from_hex::<16>("9b7e60b24cc873ea894ecc07911049a3"),
                from_hex::<16>("330be08f35300faa2ebf9a7b0d274658"),
                from_hex::<16>("7bbd5bd2b049f7b9b515cf26fbe7756c"),
                from_hex::<16>("c35a00f55ea86c3886ec5e928f87db18"),
                from_hex::<16>("9ebccafce87cab446396c4334592c91f"),
                from_hex::<16>("58d83e31f256371e60fc6bb257114601"),
                from_hex::<16>("1639b56ea322c88568a176585bc915de"),
                from_hex::<16>("640818ffb57dc0fbc2e72ae93457e39a"),
            ],
            rounds: AesRounds::detect(),
        };
        st.update(
            from_hex::<16>("033e6975b94816879e42917650955aa0"),
            from_hex::<16>("fcc1968a46b7e97861bd6e89af6aa55f"),
        );
        assert_eq!(st.s[0], from_hex::<16>("596ab773e4433ca0127c73f60536769d"));
        assert_eq!(st.s[1], from_hex::<16>("790394041a3d26ab697bde865014652d"));
        assert_eq!(st.s[2], from_hex::<16>("38cf49e4b65248acd533041b64dd0611"));
        assert_eq!(st.s[3], from_hex::<16>("16d8e58748f437bfff1797f780337cee"));
        assert_eq!(st.s[4], from_hex::<16>("9689ecdf08228c74d7e3360cca53d0a5"));
        assert_eq!(st.s[5], from_hex::<16>("a21746bb193a569e331e1aa985d0d729"));
        assert_eq!(st.s[6], from_hex::<16>("09d714e6fcf9177a8ed1cde7e3d259a6"));
        assert_eq!(st.s[7], from_hex::<16>("61279ba73167f0ab76f0a11bf203bdff"));
    }

    fn check_128l(
        key: &str,
        nonce: &str,
        ad: &str,
        msg: &str,
        ct: &str,
        tag128: &str,
        tag256: &str,
    ) {
        let k = from_hex::<16>(key);
        let n = from_hex::<16>(nonce);
        let aad = from_hex_vec(ad);
        let pt = from_hex_vec(msg);
        let expect_ct = from_hex_vec(ct);
        let cipher = Aegis128L::new(&k);

        // 128-bit tag.
        let mut buf = pt.clone();
        let t = cipher.encrypt(&n, &aad, &mut buf);
        assert_eq!(buf, expect_ct, "ct mismatch ({msg})");
        assert_eq!(&t[..], &from_hex_vec(tag128)[..], "tag128 mismatch ({msg})");
        cipher.decrypt(&n, &aad, &mut buf, &t).unwrap();
        assert_eq!(buf, pt, "decrypt roundtrip ({msg})");

        // 256-bit tag.
        let mut buf = pt.clone();
        let t256_v = from_hex_vec(tag256);
        let mut t256 = [0u8; 32];
        t256.copy_from_slice(&t256_v);
        let t = cipher.encrypt_tag256(&n, &aad, &mut buf);
        assert_eq!(buf, expect_ct, "ct mismatch tag256 ({msg})");
        assert_eq!(t, t256, "tag256 mismatch ({msg})");
        cipher.decrypt_tag256(&n, &aad, &mut buf, &t).unwrap();
        assert_eq!(buf, pt, "decrypt256 roundtrip ({msg})");
    }

    #[test]
    fn aegis128l_tv1() {
        check_128l(
            "10010000000000000000000000000000",
            "10000200000000000000000000000000",
            "",
            "00000000000000000000000000000000",
            "c1c0e58bd913006feba00f4b3cc3594e",
            "abe0ece80c24868a226a35d16bdae37a",
            "25835bfbb21632176cf03840687cb968cace4617af1bd0f7d064c639a5c79ee4",
        );
    }

    #[test]
    fn aegis128l_tv2_empty() {
        check_128l(
            "10010000000000000000000000000000",
            "10000200000000000000000000000000",
            "",
            "",
            "",
            "c2b879a67def9d74e6c14f708bbcc9b4",
            "1360dc9db8ae42455f6e5b6a9d488ea4f2184c4e12120249335c4ee84bafe25d",
        );
    }

    #[test]
    fn aegis128l_tv3() {
        check_128l(
            "10010000000000000000000000000000",
            "10000200000000000000000000000000",
            "0001020304050607",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "79d94593d8c2119d7e8fd9b8fc77845c5c077a05b2528b6ac54b563aed8efe84",
            "cc6f3372f6aa1bb82388d695c3962d9a",
            "022cb796fe7e0ae1197525ff67e309484cfbab6528ddef89f17d74ef8ecd82b3",
        );
    }

    #[test]
    fn aegis128l_tv4_partial() {
        check_128l(
            "10010000000000000000000000000000",
            "10000200000000000000000000000000",
            "0001020304050607",
            "000102030405060708090a0b0c0d",
            "79d94593d8c2119d7e8fd9b8fc77",
            "5c04b3dba849b2701effbe32c7f0fab7",
            "86f1b80bfb463aba711d15405d094baf4a55a15dbfec81a76f35ed0b9c8b04ac",
        );
    }

    #[test]
    fn aegis128l_tv5_long() {
        check_128l(
            "10010000000000000000000000000000",
            "10000200000000000000000000000000",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829",
            "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637",
            "b31052ad1cca4e291abcf2df3502e6bdb1bfd6db36798be3607b1f94d34478aa7ede7f7a990fec10",
            "7542a745733014f9474417b337399507",
            "b91e2947a33da8bee89b6794e647baf0fc835ff574aca3fc27c33be0db2aff98",
        );
    }

    /// The hardware bulk kernels (AEGIS-128L and AEGIS-256) must match the
    /// portable construction for every message/AD length residue (whole
    /// blocks, partial tails, AD tails), both directions, both tag sizes.
    #[test]
    fn hardware_matches_software() {
        let hw = Aegis128L::new(&[0x42u8; 16]);
        let sw = Aegis128L::new_software(&[0x42u8; 16]);
        let hw256 = Aegis256::new(&[0x42u8; 32]);
        let sw256 = Aegis256::new_software(&[0x42u8; 32]);
        let nonce = [7u8; 16];
        let nonce32 = [7u8; 32];
        for aad_len in [0usize, 5, 16, 32, 33, 50] {
            let aad: alloc::vec::Vec<u8> = (0..aad_len).map(|i| i as u8 ^ 0x5a).collect();
            for len in [
                0usize, 1, 15, 16, 17, 31, 32, 33, 48, 63, 64, 100, 255, 256, 1000,
            ] {
                let pt: alloc::vec::Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
                let (mut a, mut b) = (pt.clone(), pt.clone());
                let ta = hw.encrypt(&nonce, &aad, &mut a);
                let tb = sw.encrypt(&nonce, &aad, &mut b);
                assert_eq!(a, b, "128L ct len={len} aad={aad_len}");
                assert_eq!(ta, tb, "128L tag len={len} aad={aad_len}");
                sw.decrypt(&nonce, &aad, &mut a, &ta).unwrap();
                assert_eq!(a, pt, "128L sw-dec of hw-enc len={len} aad={aad_len}");
                hw.decrypt(&nonce, &aad, &mut b, &tb).unwrap();
                assert_eq!(b, pt, "128L hw-dec of sw-enc len={len} aad={aad_len}");
                let (mut a, mut b) = (pt.clone(), pt.clone());
                let ta = hw.encrypt_tag256(&nonce, &aad, &mut a);
                let tb = sw.encrypt_tag256(&nonce, &aad, &mut b);
                assert_eq!((a, ta), (b, tb), "128L tag256 len={len} aad={aad_len}");

                let (mut a, mut b) = (pt.clone(), pt.clone());
                let ta = hw256.encrypt(&nonce32, &aad, &mut a);
                let tb = sw256.encrypt(&nonce32, &aad, &mut b);
                assert_eq!(a, b, "256 ct len={len} aad={aad_len}");
                assert_eq!(ta, tb, "256 tag len={len} aad={aad_len}");
                sw256.decrypt(&nonce32, &aad, &mut a, &ta).unwrap();
                assert_eq!(a, pt, "256 sw-dec of hw-enc len={len} aad={aad_len}");
                hw256.decrypt(&nonce32, &aad, &mut b, &tb).unwrap();
                assert_eq!(b, pt, "256 hw-dec of sw-enc len={len} aad={aad_len}");
            }
        }
    }

    #[test]
    fn aegis128l_auth_failure() {
        // TV6: key/nonce swapped vs TV4 — must reject.
        let k = from_hex::<16>("10000200000000000000000000000000");
        let n = from_hex::<16>("10010000000000000000000000000000");
        let aad = from_hex_vec("0001020304050607");
        let cipher = Aegis128L::new(&k);
        let mut buf = from_hex_vec("79d94593d8c2119d7e8fd9b8fc77");
        let saved = buf.clone();
        let tag = from_hex::<16>("5c04b3dba849b2701effbe32c7f0fab7");
        assert_eq!(cipher.decrypt(&n, &aad, &mut buf, &tag), Err(TagMismatch));
        assert_eq!(buf, saved, "buffer must be untouched on auth failure");

        // TV7: altered last ciphertext byte.
        let k = from_hex::<16>("10010000000000000000000000000000");
        let n = from_hex::<16>("10000200000000000000000000000000");
        let cipher = Aegis128L::new(&k);
        let mut buf = from_hex_vec("79d94593d8c2119d7e8fd9b8fc78");
        let tag = from_hex::<16>("5c04b3dba849b2701effbe32c7f0fab7");
        assert_eq!(cipher.decrypt(&n, &aad, &mut buf, &tag), Err(TagMismatch));

        // TV8: altered AD.
        let aad_bad = from_hex_vec("0001020304050608");
        let mut buf = from_hex_vec("79d94593d8c2119d7e8fd9b8fc77");
        assert_eq!(
            cipher.decrypt(&n, &aad_bad, &mut buf, &tag),
            Err(TagMismatch)
        );

        // TV9: altered tag.
        let mut buf = from_hex_vec("79d94593d8c2119d7e8fd9b8fc77");
        let bad_tag = from_hex::<16>("6c04b3dba849b2701effbe32c7f0fab8");
        assert_eq!(
            cipher.decrypt(&n, &aad, &mut buf, &bad_tag),
            Err(TagMismatch)
        );
    }

    // --- AEGIS-256 Update intermediate (draft Appendix A.3.1) ---
    #[test]
    fn aegis256_update_kat() {
        let mut st = State256 {
            s: [
                from_hex::<16>("1fa1207ed76c86f2c4bb40e8b395b43e"),
                from_hex::<16>("b44c375e6c1e1978db64bcd12e9e332f"),
                from_hex::<16>("0dab84bfa9f0226432ff630f233d4e5b"),
                from_hex::<16>("d7ef65c9b93e8ee60c75161407b066e7"),
                from_hex::<16>("a760bb3da073fbd92bdc24734b1f56fb"),
                from_hex::<16>("a828a18d6a964497ac6e7e53c5f55c73"),
            ],
            rounds: AesRounds::detect(),
        };
        st.update(from_hex::<16>("b165617ed04ab738afb2612c6d18a1ec"));
        assert_eq!(st.s[0], from_hex::<16>("e6bc643bae82dfa3d991b1b323839dcd"));
        assert_eq!(st.s[1], from_hex::<16>("648578232ba0f2f0a3677f617dc052c3"));
        assert_eq!(st.s[2], from_hex::<16>("ea788e0e572044a46059212dd007a789"));
        assert_eq!(st.s[3], from_hex::<16>("2f1498ae19b80da13fba698f088a8590"));
        assert_eq!(st.s[4], from_hex::<16>("a54c2ee95e8c2a2c3dae2ec743ae6b86"));
        assert_eq!(st.s[5], from_hex::<16>("a3240fceb68e32d5d114df1b5363ab67"));
    }

    fn check_256(
        key: &str,
        nonce: &str,
        ad: &str,
        msg: &str,
        ct: &str,
        tag128: &str,
        tag256: &str,
    ) {
        let k = from_hex::<32>(key);
        let n = from_hex::<32>(nonce);
        let aad = from_hex_vec(ad);
        let pt = from_hex_vec(msg);
        let expect_ct = from_hex_vec(ct);
        let cipher = Aegis256::new(&k);

        let mut buf = pt.clone();
        let t = cipher.encrypt(&n, &aad, &mut buf);
        assert_eq!(buf, expect_ct, "ct mismatch ({msg})");
        assert_eq!(&t[..], &from_hex_vec(tag128)[..], "tag128 mismatch ({msg})");
        cipher.decrypt(&n, &aad, &mut buf, &t).unwrap();
        assert_eq!(buf, pt, "decrypt roundtrip ({msg})");

        let mut buf = pt.clone();
        let t256_v = from_hex_vec(tag256);
        let mut t256 = [0u8; 32];
        t256.copy_from_slice(&t256_v);
        let t = cipher.encrypt_tag256(&n, &aad, &mut buf);
        assert_eq!(buf, expect_ct, "ct mismatch tag256 ({msg})");
        assert_eq!(t, t256, "tag256 mismatch ({msg})");
        cipher.decrypt_tag256(&n, &aad, &mut buf, &t).unwrap();
        assert_eq!(buf, pt, "decrypt256 roundtrip ({msg})");
    }

    #[test]
    fn aegis256_tv1() {
        check_256(
            "1001000000000000000000000000000000000000000000000000000000000000",
            "1000020000000000000000000000000000000000000000000000000000000000",
            "",
            "00000000000000000000000000000000",
            "754fc3d8c973246dcc6d741412a4b236",
            "3fe91994768b332ed7f570a19ec5896e",
            "1181a1d18091082bf0266f66297d167d2e68b845f61a3b0527d31fc7b7b89f13",
        );
    }

    #[test]
    fn aegis256_tv2_empty() {
        check_256(
            "1001000000000000000000000000000000000000000000000000000000000000",
            "1000020000000000000000000000000000000000000000000000000000000000",
            "",
            "",
            "",
            "e3def978a0f054afd1e761d7553afba3",
            "6a348c930adbd654896e1666aad67de989ea75ebaa2b82fb588977b1ffec864a",
        );
    }

    #[test]
    fn aegis256_tv3() {
        check_256(
            "1001000000000000000000000000000000000000000000000000000000000000",
            "1000020000000000000000000000000000000000000000000000000000000000",
            "0001020304050607",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "f373079ed84b2709faee373584585d60accd191db310ef5d8b11833df9dec711",
            "8d86f91ee606e9ff26a01b64ccbdd91d",
            "b7d28d0c3c0ebd409fd22b44160503073a547412da0854bfb9723020dab8da1a",
        );
    }

    #[test]
    fn aegis256_tv4_partial() {
        check_256(
            "1001000000000000000000000000000000000000000000000000000000000000",
            "1000020000000000000000000000000000000000000000000000000000000000",
            "0001020304050607",
            "000102030405060708090a0b0c0d",
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215652",
            "8c1cc703c81281bee3f6d9966e14948b4a175b2efbdc31e61a98b4465235c2d9",
        );
    }

    #[test]
    fn aegis256_tv5_long() {
        check_256(
            "1001000000000000000000000000000000000000000000000000000000000000",
            "1000020000000000000000000000000000000000000000000000000000000000",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829",
            "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637",
            "57754a7d09963e7c787583a2e7b859bb24fa1e04d49fd550b2511a358e3bca252a9b1b8b30cc4a67",
            "ab8a7d53fd0e98d727accca94925e128",
            "a3aca270c006094d71c20e6910b5161c0826df233d08919a566ec2c05990f734",
        );
    }

    #[test]
    fn aegis256_auth_failure() {
        // TV6: key/nonce swapped.
        let k = from_hex::<32>("1000020000000000000000000000000000000000000000000000000000000000");
        let n = from_hex::<32>("1001000000000000000000000000000000000000000000000000000000000000");
        let aad = from_hex_vec("0001020304050607");
        let cipher = Aegis256::new(&k);
        let mut buf = from_hex_vec("f373079ed84b2709faee37358458");
        let saved = buf.clone();
        let tag = from_hex::<16>("c60b9c2d33ceb058f96e6dd03c215652");
        assert_eq!(cipher.decrypt(&n, &aad, &mut buf, &tag), Err(TagMismatch));
        assert_eq!(buf, saved, "buffer must be untouched on auth failure");

        // TV9: altered tag with correct key/nonce.
        let k = from_hex::<32>("1001000000000000000000000000000000000000000000000000000000000000");
        let n = from_hex::<32>("1000020000000000000000000000000000000000000000000000000000000000");
        let cipher = Aegis256::new(&k);
        let mut buf = from_hex_vec("f373079ed84b2709faee37358458");
        let bad_tag = from_hex::<16>("c60b9c2d33ceb058f96e6dd03c215653");
        assert_eq!(
            cipher.decrypt(&n, &aad, &mut buf, &bad_tag),
            Err(TagMismatch)
        );
    }
}
