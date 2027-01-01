//! TLS 1.0 / 1.1 CBC MAC-then-encrypt record protection (RFC 2246 / 4346 §6.2.3.2).
//!
//! Legacy CBC suites protect a record as
//! `CBC(content || MAC || padding)` where
//! `MAC = HMAC_h(mac_key, seq(8) || type(1) || version(2) || len(2) || content)`
//! and the padding is `pad_len+1` bytes each equal to `pad_len` (so the total is
//! a multiple of the cipher block size). TLS 1.1 prepends a fresh random
//! explicit IV per record; TLS 1.0 chains the IV from the previous record's last
//! ciphertext block.
//!
//! # Security
//!
//! These suites are deprecated (RFC 8996) and gated behind `tls-legacy`; they
//! exist only to talk to legacy devices. The decrypt path validates the CBC
//! padding in constant time, verifies the MAC with a constant-time comparison,
//! and returns a single uniform `BadRecordMac` for any failure (no early return,
//! no padding-vs-MAC distinction) — which defeats the classic Vaudenay / POODLE
//! padding oracle.
//!
//! **BEAST** (CVE-2011-3389): TLS 1.0 (`explicit_iv == false`) chains each
//! record's IV from the previous record's last ciphertext block, so the IV of
//! the next record is predictable to an observer — the protocol flaw BEAST
//! exploits via adaptive chosen-plaintext records. This is inherent to the
//! TLS 1.0 record format and cannot be fixed in the record crypter itself;
//! the write side mitigates it with the 1/n-1 record split (the leading
//! plaintext byte is sent in a record of its own — see
//! `client12::send_application_data` and `server12::send_application_data`;
//! SSL 3.0 chains the same way and gets the same split), and TLS 1.1+
//! removes the flaw outright with the per-record random explicit IV. Avoid
//! TLS 1.0 CBC wherever the peer offers anything newer.
//!
//! To blunt **Lucky13**, the decrypt path also equalises the number of
//! hash-compression blocks the MAC computation performs: after the real HMAC it
//! runs throwaway compression work sized so that every path — minimal padding,
//! maximal padding, and invalid padding alike — performs exactly
//! `max_blocks + 1` content-dependent compressions (see
//! [`CbcRecordCrypter::equalize_mac_blocks`]), so the total compression-call
//! count is fixed by the public record length rather than the secret plaintext
//! length. The received MAC is also lifted out of the plaintext buffer by a
//! fixed scan ([`ct_extract_mac`]) instead of `buf[content_len..]`, so the
//! padding length never steers a memory address — a direct index would have
//! leaked through the cache exactly what the equaliser hides from the clock.
//!
//! The equaliser performs no secret-sized allocation — the dummy compressions
//! are driven from a fixed 64-byte zero block, so neither an allocator call
//! nor a `memset` scales with the padding length — and its digest is passed
//! through `core::hint::black_box` so the compiler cannot delete the
//! throwaway hash as dead code.
//!
//! One gap remains, and it is not closed here: the MAC is still computed over
//! `buf[..content_len]`, whose *length* — and therefore the read pattern over
//! the record — depends on the padding, and the equaliser is built on the
//! high-level hash API rather than controlling intermediate compression
//! states the way a bespoke constant-time HMAC would. Closing that needs the
//! OpenSSL-style fixed-width HMAC over a maximum-length buffer. SSL 3.0 is
//! not covered at all (POODLE-broken regardless). Treat these suites as
//! last-resort interop only and prefer TLS 1.2+ AEAD, which this crate keeps
//! fully constant-time.

// The suite-selection enums and the crypter are exercised by this module's
// tests now and wired into the legacy handshake in later phases; allow the
// transient dead code until then.
#![allow(dead_code)]

use crate::cipher::{Aes128, Aes256, BlockCipher, BlockCipher64, TdesEde3};
use crate::ct::ConstantTimeEq;
use crate::hash::{Digest, Hmac, Sha1, Sha256};
use crate::rng::RngCore;
use crate::tls::ContentType;
use crate::tls::Error;
use crate::tls::codec::CipherSuite;
use crate::tls::version::ProtocolVersion;
use crate::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use alloc::vec;
use alloc::vec::Vec;

/// Key-exchange of a legacy CBC suite.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LegacyKx {
    /// Static RSA key transport (`TLS_RSA_WITH_*`): the client encrypts the
    /// premaster to the server's RSA cert key. No forward secrecy.
    Rsa,
    /// Ephemeral ECDHE with an RSA-signed ServerKeyExchange (`TLS_ECDHE_RSA_*`).
    EcdheRsa,
}

/// A legacy CBC cipher suite: its wire code and the cipher/MAC/kx it selects.
#[derive(Clone, Copy)]
pub(crate) struct LegacyCbcSuite {
    pub(crate) suite: CipherSuite,
    pub(crate) cipher: CbcCipherAlg,
    pub(crate) mac: CbcMacAlg,
    pub(crate) kx: LegacyKx,
}

/// The legacy CBC suites we support, strongest-first within each kx family.
/// ECDHE-RSA (forward-secret) is preferred over static RSA; AES over 3DES;
/// AES-256 over AES-128 (legacy peers rarely prefer 256 but offer it anyway).
pub(crate) const LEGACY_CBC_SUITES: [LegacyCbcSuite; 10] = [
    LegacyCbcSuite {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256,
        cipher: CbcCipherAlg::Aes256,
        mac: CbcMacAlg::Sha256,
        kx: LegacyKx::EcdheRsa,
    },
    LegacyCbcSuite {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        cipher: CbcCipherAlg::Aes128,
        mac: CbcMacAlg::Sha256,
        kx: LegacyKx::EcdheRsa,
    },
    LegacyCbcSuite {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        cipher: CbcCipherAlg::Aes256,
        mac: CbcMacAlg::Sha1,
        kx: LegacyKx::EcdheRsa,
    },
    LegacyCbcSuite {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        cipher: CbcCipherAlg::Aes128,
        mac: CbcMacAlg::Sha1,
        kx: LegacyKx::EcdheRsa,
    },
    LegacyCbcSuite {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
        cipher: CbcCipherAlg::Tdes,
        mac: CbcMacAlg::Sha1,
        kx: LegacyKx::EcdheRsa,
    },
    LegacyCbcSuite {
        suite: CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA256,
        cipher: CbcCipherAlg::Aes256,
        mac: CbcMacAlg::Sha256,
        kx: LegacyKx::Rsa,
    },
    LegacyCbcSuite {
        suite: CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA256,
        cipher: CbcCipherAlg::Aes128,
        mac: CbcMacAlg::Sha256,
        kx: LegacyKx::Rsa,
    },
    LegacyCbcSuite {
        suite: CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
        cipher: CbcCipherAlg::Aes256,
        mac: CbcMacAlg::Sha1,
        kx: LegacyKx::Rsa,
    },
    LegacyCbcSuite {
        suite: CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
        cipher: CbcCipherAlg::Aes128,
        mac: CbcMacAlg::Sha1,
        kx: LegacyKx::Rsa,
    },
    LegacyCbcSuite {
        suite: CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
        cipher: CbcCipherAlg::Tdes,
        mac: CbcMacAlg::Sha1,
        kx: LegacyKx::Rsa,
    },
];

/// Looks up a legacy CBC suite by its wire code.
pub(crate) fn lookup_legacy_cbc(s: CipherSuite) -> Option<LegacyCbcSuite> {
    LEGACY_CBC_SUITES.iter().copied().find(|p| p.suite == s)
}

/// One direction's CBC key material, sliced from the `key_block`.
pub(crate) struct CbcKeyMaterial {
    pub(crate) client_mac: Vec<u8>,
    pub(crate) server_mac: Vec<u8>,
    pub(crate) client_key: Vec<u8>,
    pub(crate) server_key: Vec<u8>,
    /// `fixed_iv` per direction — non-empty only for TLS 1.0 (`explicit_iv`
    /// false); TLS 1.1+ uses a fresh per-record explicit IV instead.
    pub(crate) client_iv: Vec<u8>,
    pub(crate) server_iv: Vec<u8>,
}

/// Every field is `key_block` output — MAC keys, cipher keys and (TLS 1.0)
/// the secret initial IVs. The crypters copy what they need, so these
/// slices die at the end of `build_legacy_crypters`; wipe them rather than
/// leave them in freed heap.
impl Zeroize for CbcKeyMaterial {
    fn zeroize(&mut self) {
        for v in [
            &mut self.client_mac,
            &mut self.server_mac,
            &mut self.client_key,
            &mut self.server_key,
            &mut self.client_iv,
            &mut self.server_iv,
        ] {
            v.zeroize();
        }
    }
}

impl Drop for CbcKeyMaterial {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CbcKeyMaterial {}

/// `key_block` length for a CBC suite (RFC 5246 §6.3):
/// `2·mac_key + 2·enc_key + 2·fixed_iv`, where `fixed_iv = block_size` for
/// TLS 1.0 and `0` for TLS 1.1+ (explicit per-record IV).
pub(crate) fn cbc_key_block_len(cipher: CbcCipherAlg, mac: CbcMacAlg, explicit_iv: bool) -> usize {
    let fixed_iv = if explicit_iv { 0 } else { cipher.block_size() };
    2 * mac.key_len() + 2 * cipher.key_len() + 2 * fixed_iv
}

/// Slices a derived `key_block` into the per-direction CBC key material in the
/// RFC 5246 §6.3 order: client/server MAC keys, client/server enc keys, then
/// (TLS 1.0 only) client/server fixed IVs.
pub(crate) fn split_cbc_key_block(
    kb: &[u8],
    cipher: CbcCipherAlg,
    mac: CbcMacAlg,
    explicit_iv: bool,
) -> CbcKeyMaterial {
    let mk = mac.key_len();
    let ek = cipher.key_len();
    let iv = if explicit_iv { 0 } else { cipher.block_size() };
    let mut o = 0;
    let mut take = |n: usize| {
        let s = kb[o..o + n].to_vec();
        o += n;
        s
    };
    CbcKeyMaterial {
        client_mac: take(mk),
        server_mac: take(mk),
        client_key: take(ek),
        server_key: take(ek),
        client_iv: take(iv),
        server_iv: take(iv),
    }
}

/// The two directional CBC record crypters for a legacy connection.
pub(crate) struct LegacyCrypters {
    /// Protects/parses records the client sends.
    pub(crate) client: CbcRecordCrypter,
    /// Protects/parses records the server sends.
    pub(crate) server: CbcRecordCrypter,
}

/// Derives the legacy `key_block` and builds both directions' CBC record
/// crypters. `version` selects the IV regime (TLS 1.1+ explicit per-record IV
/// vs TLS 1.0 chained). Used by both the client and server legacy handshakes so
/// the key-block layout is computed in exactly one place.
///
/// The TLS 1.1 explicit-IV CSPRNG seeds come from 64 extra bytes of `key_block`
/// PRF stream past the keys/MACs — secret, unique per connection, and unused by
/// the spec, so safe to repurpose as private DRBG seeds (they never appear on
/// the wire). For TLS 1.0 the seeds are unused (the IV is chained).
pub(crate) fn build_legacy_crypters(
    ls: LegacyCbcSuite,
    version: ProtocolVersion,
    master: &[u8; 48],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> LegacyCrypters {
    // SSL 3.0: chained IV, SSLv3 key derivation + record MAC.
    if version == ProtocolVersion::SSLv3 {
        let kb_len = cbc_key_block_len(ls.cipher, ls.mac, false);
        // The whole key block is secret: wiped on drop.
        let mut kb = Zeroizing::new(vec![0u8; kb_len]);
        super::ssl3::ssl3_key_block(master, server_random, client_random, &mut kb);
        let km = split_cbc_key_block(&kb, ls.cipher, ls.mac, false);
        let client = CbcRecordCrypter::new_ssl3(
            ls.cipher,
            &km.client_key,
            ls.mac,
            &km.client_mac,
            &km.client_iv,
        );
        let server = CbcRecordCrypter::new_ssl3(
            ls.cipher,
            &km.server_key,
            ls.mac,
            &km.server_mac,
            &km.server_iv,
        );
        return LegacyCrypters { client, server };
    }
    let explicit_iv = version.as_u16() >= ProtocolVersion::TLSv1_1.as_u16();
    let kb_len = cbc_key_block_len(ls.cipher, ls.mac, explicit_iv);
    // The whole key block is secret — keys, MAC keys, IVs and the explicit-IV
    // DRBG seeds past them: wiped on drop.
    let mut kb = Zeroizing::new(vec![0u8; kb_len + 64]);
    crate::tls::crypto::prf::key_block_legacy(master, server_random, client_random, &mut kb);
    let km = split_cbc_key_block(&kb[..kb_len], ls.cipher, ls.mac, explicit_iv);
    let client_iv_seed = &kb[kb_len..kb_len + 32];
    let server_iv_seed = &kb[kb_len + 32..kb_len + 64];
    let client = CbcRecordCrypter::new(
        ls.cipher,
        &km.client_key,
        ls.mac,
        &km.client_mac,
        explicit_iv,
        &km.client_iv,
        client_iv_seed,
    );
    let server = CbcRecordCrypter::new(
        ls.cipher,
        &km.server_key,
        ls.mac,
        &km.server_mac,
        explicit_iv,
        &km.server_iv,
        server_iv_seed,
    );
    LegacyCrypters { client, server }
}

/// CBC block cipher selection for a legacy suite.
#[derive(Clone, Copy)]
pub(crate) enum CbcCipherAlg {
    Aes128,
    Aes256,
    Tdes,
}

impl CbcCipherAlg {
    pub(crate) fn block_size(self) -> usize {
        match self {
            CbcCipherAlg::Aes128 | CbcCipherAlg::Aes256 => 16,
            CbcCipherAlg::Tdes => 8,
        }
    }
    pub(crate) fn key_len(self) -> usize {
        match self {
            CbcCipherAlg::Aes128 => 16,
            CbcCipherAlg::Aes256 => 32,
            CbcCipherAlg::Tdes => 24,
        }
    }
}

/// HMAC hash for a legacy CBC suite.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CbcMacAlg {
    Sha1,
    Sha256,
}

impl CbcMacAlg {
    pub(crate) fn mac_len(self) -> usize {
        match self {
            CbcMacAlg::Sha1 => 20,
            CbcMacAlg::Sha256 => 32,
        }
    }
    /// HMAC key length equals the digest length for the standard CBC suites.
    pub(crate) fn key_len(self) -> usize {
        self.mac_len()
    }
}

/// The keyed block cipher backing a CBC record crypter.
enum Cipher {
    Aes128(Aes128),
    Aes256(Aes256),
    Tdes(TdesEde3),
}

impl Cipher {
    fn cbc_encrypt(&self, iv: &[u8], buf: &mut [u8]) {
        match self {
            Cipher::Aes128(c) => cbc_encrypt16(c, iv, buf),
            Cipher::Aes256(c) => cbc_encrypt16(c, iv, buf),
            Cipher::Tdes(c) => cbc_encrypt8(c, iv, buf),
        }
    }
    fn cbc_decrypt(&self, iv: &[u8], buf: &mut [u8]) {
        match self {
            Cipher::Aes128(c) => cbc_decrypt16(c, iv, buf),
            Cipher::Aes256(c) => cbc_decrypt16(c, iv, buf),
            Cipher::Tdes(c) => cbc_decrypt8(c, iv, buf),
        }
    }
}

fn cbc_encrypt16<C: BlockCipher>(c: &C, iv: &[u8], buf: &mut [u8]) {
    let mut chain = [0u8; 16];
    chain.copy_from_slice(iv);
    for blk in buf.chunks_exact_mut(16) {
        for (b, ch) in blk.iter_mut().zip(chain.iter()) {
            *b ^= *ch;
        }
        let b: &mut [u8; 16] = blk.try_into().unwrap();
        c.encrypt_block(b);
        chain.copy_from_slice(blk);
    }
}

fn cbc_decrypt16<C: BlockCipher>(c: &C, iv: &[u8], buf: &mut [u8]) {
    let mut chain = [0u8; 16];
    chain.copy_from_slice(iv);
    for blk in buf.chunks_exact_mut(16) {
        let saved = <[u8; 16]>::try_from(&blk[..]).unwrap();
        let b: &mut [u8; 16] = blk.try_into().unwrap();
        c.decrypt_block(b);
        for (b, ch) in blk.iter_mut().zip(chain.iter()) {
            *b ^= *ch;
        }
        chain = saved;
    }
}

fn cbc_encrypt8<C: BlockCipher64>(c: &C, iv: &[u8], buf: &mut [u8]) {
    let mut chain = [0u8; 8];
    chain.copy_from_slice(iv);
    for blk in buf.chunks_exact_mut(8) {
        for (b, ch) in blk.iter_mut().zip(chain.iter()) {
            *b ^= *ch;
        }
        let b: &mut [u8; 8] = blk.try_into().unwrap();
        c.encrypt_block(b);
        chain.copy_from_slice(blk);
    }
}

fn cbc_decrypt8<C: BlockCipher64>(c: &C, iv: &[u8], buf: &mut [u8]) {
    let mut chain = [0u8; 8];
    chain.copy_from_slice(iv);
    for blk in buf.chunks_exact_mut(8) {
        let saved = <[u8; 8]>::try_from(&blk[..]).unwrap();
        let b: &mut [u8; 8] = blk.try_into().unwrap();
        c.decrypt_block(b);
        for (b, ch) in blk.iter_mut().zip(chain.iter()) {
            *b ^= *ch;
        }
        chain = saved;
    }
}

// ---- small constant-time helpers over public-but-secret-derived lengths ----

/// `0xff` if `a == b`, else `0x00` (constant-time).
#[inline]
fn ct_eq_u8(a: u8, b: u8) -> u8 {
    let d = a ^ b;
    // d == 0  →  0xff ; d != 0  →  0x00
    let z = (d as i32 - 1) >> 8; // 0xffffff.. iff d==0 (for d in 0..=255)
    z as u8
}

/// `0xff` if `a <= b`, else `0x00` (constant-time; inputs are small lengths).
#[inline]
fn ct_le(a: usize, b: usize) -> u8 {
    let r = (b as i64).wrapping_sub(a as i64); // >= 0 iff a <= b
    !((r >> 63) as u8) // r>=0 → !0x00=0xff ; r<0 → !0xff=0x00
}

/// `0xff` if `a == b`, else `0x00` (constant-time), for small lengths/indices.
#[inline]
fn ct_eq_usize(a: usize, b: usize) -> u8 {
    let d = (a ^ b) as u64;
    // The top bit of `d | -d` is 1 iff d != 0; invert to get "equal".
    let differ = ((d | d.wrapping_neg()) >> 63) as u8;
    differ.wrapping_sub(1)
}

/// Copies the `mac_len` MAC octets that begin at the **secret** offset
/// `content_len` out of `buf`, without ever indexing `buf` at a secret
/// position.
///
/// Indexing directly (`&buf[content_len..][..mac_len]`) makes the *address*
/// depend on the padding length, which is exactly the secret Lucky13 tries to
/// recover — a cache-timing leak that survives the compression-count
/// equalisation done elsewhere. Instead, note that `pad_len <= 255` bounds the
/// MAC to the last `mac_len + 256` octets, so a fixed scan of that window with
/// constant-time selection suffices (~5 KiB of byte ops for SHA-1, independent
/// of the record size).
///
/// When the padding was invalid the caller passes `content_len = 0`, in which
/// case some or all of the wanted indices fall outside the window and the
/// corresponding output bytes stay zero — harmless, since that path is already
/// forced to fail.
fn ct_extract_mac(buf: &[u8], content_len: usize, mac_len: usize) -> Vec<u8> {
    let total = buf.len();
    let window_start = total.saturating_sub(mac_len + 256);
    let mut out = vec![0u8; mac_len];
    for (j, slot) in out.iter_mut().enumerate() {
        let want = content_len + j;
        let mut acc = 0u8;
        for (i, &b) in buf.iter().enumerate().skip(window_start) {
            acc |= b & ct_eq_usize(i, want);
        }
        *slot = acc;
    }
    out
}

/// One direction's TLS 1.0/1.1 CBC record protection (MAC-then-encrypt).
/// The record HMAC keyed once: each record's MAC clones this state rather
/// than re-hashing the `ipad` / `opad` key blocks. (A fixed cost per record,
/// independent of the content, so the Lucky13 equaliser's accounting of
/// content-dependent compressions is unaffected.) Wipes itself on drop.
#[derive(Clone)]
enum KeyedMac {
    Sha1(Hmac<Sha1>),
    Sha256(Hmac<Sha256>),
}

impl KeyedMac {
    fn new(alg: CbcMacAlg, key: &[u8]) -> Self {
        match alg {
            CbcMacAlg::Sha1 => KeyedMac::Sha1(Hmac::new(key)),
            CbcMacAlg::Sha256 => KeyedMac::Sha256(Hmac::new(key)),
        }
    }
}

pub(crate) struct CbcRecordCrypter {
    cipher: Cipher,
    mac_key: Vec<u8>,
    /// HMAC keyed with `mac_key` (unused in SSL 3.0 mode).
    keyed_mac: KeyedMac,
    mac: CbcMacAlg,
    block_size: usize,
    /// TLS 1.1+ prepends a fresh random explicit IV; TLS 1.0 chains.
    explicit_iv: bool,
    /// Running chaining value for TLS 1.0 (the previous record's last ciphertext
    /// block); unused when `explicit_iv` is set.
    chain: Vec<u8>,
    /// CSPRNG for the TLS 1.1 per-record explicit IV, seeded once at
    /// construction from the connection RNG so record emission needs no RNG
    /// threading. Unused (but kept) for the TLS 1.0 chained path.
    iv_rng: crate::rng::HmacDrbg<crate::hash::Sha256>,
    /// SSL 3.0 mode: use the SSLv3 record MAC (no version byte, non-HMAC
    /// cascade) and accept arbitrary CBC padding content on decrypt (the POODLE
    /// weakness — SSLv3 padding bytes are not authenticated). Always chained-IV.
    ssl3: bool,
    seq: u64,
}

/// The cipher key schedule and the explicit-IV DRBG wipe themselves on drop;
/// the MAC key and the IV chain (which starts as the secret TLS 1.0 / SSL 3.0
/// `key_block` IV) are plain `Vec`s that live as long as the connection, so
/// they are wiped here. A wiped crypter is unusable (empty MAC key).
impl Zeroize for CbcRecordCrypter {
    fn zeroize(&mut self) {
        self.mac_key.zeroize();
        self.chain.zeroize();
        // Replacing the keyed state drops (and so wipes) the old one.
        self.keyed_mac = KeyedMac::new(self.mac, &[]);
    }
}

impl Drop for CbcRecordCrypter {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CbcRecordCrypter {}

impl CbcRecordCrypter {
    /// Builds a record crypter for one direction. `enc_key`/`mac_key` come from
    /// the CBC `key_block`; `initial_iv` is that direction's `key_block` IV and
    /// is used only for TLS 1.0 (the `explicit_iv = false` case). `iv_seed` seeds
    /// the per-record explicit-IV CSPRNG for TLS 1.1; the caller supplies fresh
    /// randomness from the connection RNG.
    #[allow(dead_code)] // wired into the legacy handshake in a later phase
    pub(crate) fn new(
        cipher_alg: CbcCipherAlg,
        enc_key: &[u8],
        mac_alg: CbcMacAlg,
        mac_key: &[u8],
        explicit_iv: bool,
        initial_iv: &[u8],
        iv_seed: &[u8],
    ) -> Self {
        let cipher = match cipher_alg {
            CbcCipherAlg::Aes128 => {
                Cipher::Aes128(Aes128::new(enc_key.try_into().expect("aes128 key")))
            }
            CbcCipherAlg::Aes256 => {
                Cipher::Aes256(Aes256::new(enc_key.try_into().expect("aes256 key")))
            }
            CbcCipherAlg::Tdes => {
                Cipher::Tdes(TdesEde3::new(enc_key.try_into().expect("3des key")))
            }
        };
        CbcRecordCrypter {
            cipher,
            mac_key: mac_key.to_vec(),
            keyed_mac: KeyedMac::new(mac_alg, mac_key),
            mac: mac_alg,
            block_size: cipher_alg.block_size(),
            explicit_iv,
            chain: initial_iv.to_vec(),
            iv_rng: crate::rng::HmacDrbg::new(iv_seed, b"tls-cbc-explicit-iv", &[]),
            ssl3: false,
            seq: 0,
        }
    }

    /// Builds an SSL 3.0 CBC record crypter (RFC 6101): chained IV, the SSLv3
    /// record MAC, and lenient (unauthenticated) CBC padding. SSLv3 has no
    /// SHA-256 CBC suites, so the MAC is always the SSLv3 MD5/SHA-1 cascade
    /// selected by `mac_alg` (only `Sha1` is reachable through our suite table).
    pub(crate) fn new_ssl3(
        cipher_alg: CbcCipherAlg,
        enc_key: &[u8],
        mac_alg: CbcMacAlg,
        mac_key: &[u8],
        initial_iv: &[u8],
    ) -> Self {
        let mut c = Self::new(
            cipher_alg,
            enc_key,
            mac_alg,
            mac_key,
            false,
            initial_iv,
            b"ssl3-unused",
        );
        c.ssl3 = true;
        c
    }

    /// HMAC over `seq || type || version || len(content) || content`, or the
    /// SSL 3.0 cascade MAC (no version byte) in SSLv3 mode.
    fn compute_mac(&self, ct: ContentType, version: ProtocolVersion, content: &[u8]) -> Vec<u8> {
        if self.ssl3 {
            let m = match self.mac {
                CbcMacAlg::Sha1 => super::ssl3::Ssl3Mac::Sha1,
                // No SHA-256 SSLv3 suite exists; treat anything else as SHA-1.
                CbcMacAlg::Sha256 => super::ssl3::Ssl3Mac::Sha1,
            };
            return super::ssl3::ssl3_record_mac(m, &self.mac_key, self.seq, ct, content);
        }
        let mut header = [0u8; 13];
        header[..8].copy_from_slice(&self.seq.to_be_bytes());
        header[8] = ct.as_u8();
        header[9..11].copy_from_slice(&version.as_u16().to_be_bytes());
        header[11..13].copy_from_slice(&(content.len() as u16).to_be_bytes());
        match self.keyed_mac.clone() {
            KeyedMac::Sha1(h) => h.chain(&header).chain(content).finalize().as_ref().to_vec(),
            KeyedMac::Sha256(h) => h.chain(&header).chain(content).finalize().as_ref().to_vec(),
        }
    }

    /// Runs throwaway hash-compression work so the total compression-function
    /// call count of the MAC verification is fixed by the public record length
    /// rather than the secret plaintext length (the Lucky13 equaliser).
    /// `content_len` is the recovered plaintext length and `total` the
    /// ciphertext length (a public multiple of the block size).
    ///
    /// # Compression accounting
    ///
    /// The TLS legacy MAC input is `header(13) || content`; SHA-1/SHA-256 hash
    /// in 64-byte blocks, and finalisation appends a `0x80` byte + 8-byte
    /// length (9 bytes of trailing overhead), so hashing a message of `m`
    /// bytes costs exactly `ceil((m + 9) / 64)` compression calls — note the
    /// overhead spills into ONE ADDITIONAL block whenever `m` is a multiple of
    /// 64. The HMAC above therefore performs
    /// `real_blocks = ceil((13 + content_len + 9) / 64)` content-dependent
    /// compressions (the constant ipad/opad/outer blocks do not depend on
    /// `content_len` and need no compensation).
    ///
    /// With `extra = max_blocks - real_blocks`, we hash a dummy message of
    /// `(extra + 1) * 64 - 9` bytes — fed as `extra` repetitions of a fixed
    /// 64-byte zero block plus a 55-byte tail, so no allocation's size ever
    /// depends on the secret — which by the formula above costs exactly
    /// `extra + 1` compressions (update + finalisation block included). Every
    /// path — minimal padding (`extra == 0`), maximal padding, and invalid
    /// padding (`content_len` masked to 0) — thus performs the same
    /// `real_blocks + extra + 1 = max_blocks + 1` content-dependent
    /// compressions in total. There is deliberately no `extra == 0` early
    /// return: `extra` derives from the secret `content_len`, and skipping the
    /// dummy hash on that one path would make minimal padding exactly one
    /// compression cheaper than every other case — the Lucky13 distinguisher.
    fn equalize_mac_blocks(&self, content_len: usize, total: usize) {
        const BLOCK: usize = 64; // SHA-1 / SHA-256 compression block
        const OVERHEAD: usize = 9; // 0x80 + 8-byte length
        const HEADER: usize = 13; // seq || type || version || len
        let mac_len = self.mac.mac_len();
        // Largest possible content for this ciphertext (minimum 1 padding byte).
        let max_content = total.saturating_sub(mac_len + 1);
        let real_blocks = (HEADER + content_len + OVERHEAD).div_ceil(BLOCK);
        let max_blocks = (HEADER + max_content + OVERHEAD).div_ceil(BLOCK);
        let extra = max_blocks.saturating_sub(real_blocks);
        // `(extra + 1) * 64 - 9` bytes hash in exactly `extra + 1` compressions
        // (see the accounting note above); run on every path, including
        // `extra == 0`. The bytes are fed from a fixed 64-byte zero block —
        // `extra` full blocks plus a 55-byte tail — rather than from a
        // heap buffer: allocating `(extra + 1) * 64 - 9` bytes would make the
        // allocation size (and its zero-fill cost) a linear function of the
        // secret padding length, reintroducing Lucky13 with a smaller
        // coefficient (memset instead of SHA).
        const ZERO: [u8; BLOCK] = [0u8; BLOCK];
        // The digest output is discarded, but must be fed through
        // `black_box`: without an optimisation barrier the compiler is free
        // to see the result is unused and delete the whole dummy hash,
        // silently removing the equaliser.
        match self.mac {
            CbcMacAlg::Sha1 => {
                let mut h = Sha1::new();
                for _ in 0..extra {
                    h.update(&ZERO);
                }
                h.update(&ZERO[..BLOCK - OVERHEAD]);
                let _ = core::hint::black_box(h.finalize());
            }
            CbcMacAlg::Sha256 => {
                let mut h = Sha256::new();
                for _ in 0..extra {
                    h.update(&ZERO);
                }
                h.update(&ZERO[..BLOCK - OVERHEAD]);
                let _ = core::hint::black_box(h.finalize());
            }
        }
    }

    /// Encrypts one record's `plaintext`, returning the record fragment
    /// (`explicit_iv || ciphertext` for TLS 1.1, `ciphertext` for TLS 1.0).
    #[allow(dead_code)]
    pub(crate) fn encrypt(
        &mut self,
        ct: ContentType,
        version: ProtocolVersion,
        plaintext: &[u8],
    ) -> Vec<u8> {
        self.encrypt_padded(ct, version, plaintext, 0)
    }

    /// Test hook: [`Self::encrypt`] with the padding stretched to the
    /// longest RFC 5246 §6.2.3.2 permits (at most 256 bytes in total), the
    /// way peers that randomise padding lengths may pad a record. Lets the
    /// tests build a full-size CBC record that exceeds the `2^14 + 256`
    /// AEAD bound but stays within the `2^14 + 2048` block-cipher bound.
    #[cfg(all(test, feature = "tls-legacy"))]
    pub(crate) fn encrypt_max_padding(
        &mut self,
        ct: ContentType,
        version: ProtocolVersion,
        plaintext: &[u8],
    ) -> Vec<u8> {
        // Minimal padding is 1..=block_size bytes; each extra block adds
        // `block_size`. Stop before the 256-byte ceiling.
        let extra_blocks = (256 - self.block_size) / self.block_size;
        self.encrypt_padded(ct, version, plaintext, extra_blocks)
    }

    /// Shared body of [`Self::encrypt`]: MAC, pad by the minimum plus
    /// `extra_pad_blocks` whole blocks, then CBC-encrypt.
    fn encrypt_padded(
        &mut self,
        ct: ContentType,
        version: ProtocolVersion,
        plaintext: &[u8],
        extra_pad_blocks: usize,
    ) -> Vec<u8> {
        let mac = self.compute_mac(ct, version, plaintext);
        let mut buf = Vec::with_capacity(plaintext.len() + mac.len() + self.block_size);
        buf.extend_from_slice(plaintext);
        buf.extend_from_slice(&mac);
        // TLS padding: append `pad_total` bytes each equal to `pad_total - 1`.
        let pad_total =
            self.block_size - (buf.len() % self.block_size) + extra_pad_blocks * self.block_size;
        debug_assert!(pad_total <= 256);
        let pad_val = (pad_total - 1) as u8;
        buf.resize(buf.len() + pad_total, pad_val);

        let out = if self.explicit_iv {
            let mut iv = vec![0u8; self.block_size];
            self.iv_rng.fill_bytes(&mut iv);
            self.cipher.cbc_encrypt(&iv, &mut buf);
            let mut out = iv;
            out.extend_from_slice(&buf);
            out
        } else {
            // The first record's IV is the secret `key_block` IV: wiped.
            let iv = Zeroizing::new(core::mem::take(&mut self.chain));
            self.cipher.cbc_encrypt(&iv, &mut buf);
            self.chain = buf[buf.len() - self.block_size..].to_vec();
            buf
        };
        self.seq = self.seq.wrapping_add(1);
        out
    }

    /// Verifies and decrypts one record fragment, returning the plaintext
    /// content. Any padding or MAC failure yields a single uniform
    /// [`Error::BadRecordMac`]; see the module-level security note.
    #[allow(dead_code)]
    pub(crate) fn decrypt(
        &mut self,
        ct: ContentType,
        version: ProtocolVersion,
        fragment: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let bs = self.block_size;
        let mac_len = self.mac.mac_len();

        // Split off the explicit IV (TLS 1.1) or use the running chain (TLS 1.0).
        // (The first TLS 1.0 record's IV is the secret `key_block` IV, so
        // the copy is wiped on drop.)
        let (iv, ciphertext): (Zeroizing<Vec<u8>>, &[u8]) = if self.explicit_iv {
            if fragment.len() < bs {
                return Err(Error::BadRecordMac);
            }
            (Zeroizing::new(fragment[..bs].to_vec()), &fragment[bs..])
        } else {
            (Zeroizing::new(self.chain.clone()), fragment)
        };

        // The ciphertext must be a non-empty whole number of blocks, with room
        // for at least one MAC plus the mandatory padding-length byte. These are
        // public-length checks (independent of plaintext), so an early return is
        // safe here.
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(bs) {
            return Err(Error::BadRecordMac);
        }
        let total = ciphertext.len();
        if total < mac_len + 1 {
            return Err(Error::BadRecordMac);
        }

        // For TLS 1.0, the next IV is this record's last ciphertext block.
        let next_chain = ciphertext[total - bs..].to_vec();
        // Holds the plaintext from here on: wiped on every way out.
        let mut buf = Zeroizing::new(ciphertext.to_vec());
        self.cipher.cbc_decrypt(&iv, &mut buf);
        if !self.explicit_iv {
            self.chain.zeroize();
            self.chain = next_chain;
        }

        // ---- constant-time padding validation ----
        let pad_len = buf[total - 1] as usize;
        // Enough room for content(>=0) + MAC + (pad_len + 1) padding bytes.
        let mut good = ct_le(mac_len + pad_len + 1, total);
        // SSL 3.0 padding bytes are NOT authenticated (RFC 6101 §5.2.3.2): the
        // receiver only honours the length byte. This is exactly the POODLE
        // weakness; we therefore skip the per-byte padding scan in SSLv3 mode
        // (documented in the module header). TLS 1.0/1.1 require every padding
        // byte to equal `pad_len`, checked in constant time below.
        if self.ssl3 {
            // RFC 6101 §5.2.3.2: the SSL 3.0 padding length "must be less than
            // the cipher's block length". It is the only constraint SSLv3
            // puts on its padding, so enforce it: a longer claim lets a
            // forger strip whole blocks off the end of a record, which is
            // extra freedom POODLE-style manipulation does not need to have.
            // Constant time like the rest of the check.
            good &= ct_le(pad_len + 1, bs);
        } else {
            // Scan a fixed window (max TLS padding is 255 bytes) bounded by
            // `total`.
            let window = core::cmp::min(256, total);
            for i in 0..window {
                let byte = buf[total - 1 - i];
                let in_pad = ct_le(i, pad_len); // 0xff if this byte is in the padding
                let is_val = ct_eq_u8(byte, pad_len as u8);
                // if in_pad then require is_val:  good &= (is_val | !in_pad)
                good &= is_val | !in_pad;
            }
        }

        // content_len = total - mac_len - pad_len - 1 when the padding is valid,
        // else 0 (chosen with a constant-time mask). When `good`, the value is in
        // range [0, total - mac_len]; when not, the mask forces 0 (also in range,
        // since total >= mac_len + 1 was checked above).
        let cand = total
            .wrapping_sub(mac_len)
            .wrapping_sub(pad_len)
            .wrapping_sub(1);
        let mask = 0usize.wrapping_sub((good & 1) as usize);
        let content_len = cand & mask;

        // Extracted with a fixed scan rather than `buf[content_len..]`, so the
        // padding length never steers a memory address (see `ct_extract_mac`).
        let received_mac = ct_extract_mac(&buf, content_len, mac_len);
        let computed_mac = self.compute_mac(ct, version, &buf[..content_len]);
        // Lucky13: the HMAC above processes a number of hash-compression blocks
        // that depends on the (secret) plaintext length, which leaks the padding
        // length through timing. Equalise it with throwaway compression work
        // sized so every path performs the same `max_blocks + 1` total
        // compressions, fixed by the public record length (see
        // `equalize_mac_blocks` for the exact accounting). (SSL 3.0 is
        // POODLE-broken regardless, so the equaliser is skipped there.)
        if !self.ssl3 {
            self.equalize_mac_blocks(content_len, total);
        }
        let mac_ok = computed_mac.as_slice().ct_eq(received_mac.as_slice());

        self.seq = self.seq.wrapping_add(1);

        if good == 0xff && bool::from(mac_ok) {
            Ok(buf[..content_len].to_vec())
        } else {
            Err(Error::BadRecordMac)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::version::ProtocolVersion;

    fn pair(
        cipher: CbcCipherAlg,
        mac: CbcMacAlg,
        explicit_iv: bool,
    ) -> (CbcRecordCrypter, CbcRecordCrypter) {
        let enc = vec![0x11u8; cipher.key_len()];
        let mk = vec![0x22u8; mac.key_len()];
        let iv = vec![0x33u8; cipher.block_size()];
        (
            CbcRecordCrypter::new(cipher, &enc, mac, &mk, explicit_iv, &iv, b"iv-seed-a"),
            CbcRecordCrypter::new(cipher, &enc, mac, &mk, explicit_iv, &iv, b"iv-seed-b"),
        )
    }

    #[test]
    fn roundtrip_all_variants() {
        for &cipher in &[
            CbcCipherAlg::Aes128,
            CbcCipherAlg::Aes256,
            CbcCipherAlg::Tdes,
        ] {
            for &mac in &[CbcMacAlg::Sha1, CbcMacAlg::Sha256] {
                for &explicit in &[true, false] {
                    let (mut enc, mut dec) = pair(cipher, mac, explicit);
                    // Several records of varying length to exercise padding and
                    // (for TLS 1.0) the IV chaining across records.
                    for len in [0usize, 1, 15, 16, 17, 31, 200] {
                        let pt: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
                        let rec = enc.encrypt(
                            ContentType::ApplicationData,
                            ProtocolVersion::TLSv1_1,
                            &pt,
                        );
                        let got = dec
                            .decrypt(ContentType::ApplicationData, ProtocolVersion::TLSv1_1, &rec)
                            .expect("decrypt ok");
                        assert_eq!(got, pt, "cipher/mac/explicit roundtrip len={len}");
                    }
                }
            }
        }
    }

    #[test]
    fn tampering_yields_bad_record_mac() {
        let (mut enc, mut dec) = pair(CbcCipherAlg::Aes128, CbcMacAlg::Sha1, true);
        let pt = b"provisioning config payload";
        let rec = enc.encrypt(ContentType::ApplicationData, ProtocolVersion::TLSv1_1, pt);

        // Flip a ciphertext byte → corrupts plaintext/MAC/padding → BadRecordMac.
        let mut bad = rec.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(matches!(
            dec.decrypt(ContentType::ApplicationData, ProtocolVersion::TLSv1_1, &bad),
            Err(Error::BadRecordMac)
        ));

        // A truncated record (not a whole number of blocks) is rejected.
        assert!(matches!(
            dec.decrypt(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_1,
                &rec[..rec.len() - 1]
            ),
            Err(Error::BadRecordMac)
        ));
    }

    /// Builds `explicit_iv || CBC(content || MAC || pad)` by hand so the tests
    /// can drive padding shapes `encrypt` never produces (multi-block padding,
    /// corrupted padding, out-of-range padding length). Uses the crypter's
    /// current `seq` (0 for a fresh crypter) for the MAC.
    fn craft_record(enc: &CbcRecordCrypter, content: &[u8], pad: &[u8]) -> Vec<u8> {
        let mac = enc.compute_mac(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_1,
            content,
        );
        let mut buf = content.to_vec();
        buf.extend_from_slice(&mac);
        buf.extend_from_slice(pad);
        assert!(
            buf.len().is_multiple_of(enc.block_size),
            "test record must be block-aligned"
        );
        let iv = [0x55u8; 16];
        enc.cipher.cbc_encrypt(&iv, &mut buf);
        let mut rec = iv.to_vec();
        rec.extend_from_slice(&buf);
        rec
    }

    /// Exercises the padding extremes the Lucky13 equaliser distinguishes
    /// between: minimal padding (`extra == 0`, the case the old equaliser
    /// short-circuited), maximal multi-block padding, corrupted padding, and an
    /// out-of-range padding length. The compression accounting itself is
    /// pinned by `lucky13_equalizer_compression_accounting`.
    #[test]
    fn padding_extremes_and_invalid_padding() {
        // Minimal padding: 11 content + 20 MAC + 1 pad byte = 32 = 2 blocks,
        // i.e. content_len == max_content and the equaliser's `extra` is 0.
        let (enc, mut dec) = pair(CbcCipherAlg::Aes128, CbcMacAlg::Sha1, true);
        let content = [0xabu8; 11];
        let rec = craft_record(&enc, &content, &[0u8]);
        let got = dec
            .decrypt(ContentType::ApplicationData, ProtocolVersion::TLSv1_1, &rec)
            .expect("minimal padding decrypts");
        assert_eq!(got, content);

        // Maximal padding for a 4-block record: empty content + 20 MAC +
        // 44 padding bytes (pad_len 43) = 64; the padding spans blocks.
        let (enc, mut dec) = pair(CbcCipherAlg::Aes128, CbcMacAlg::Sha1, true);
        let rec = craft_record(&enc, b"", &[43u8; 44]);
        let got = dec
            .decrypt(ContentType::ApplicationData, ProtocolVersion::TLSv1_1, &rec)
            .expect("maximal padding decrypts");
        assert!(got.is_empty());

        // Invalid padding: one padding byte != pad_len → uniform BadRecordMac.
        let (enc, mut dec) = pair(CbcCipherAlg::Aes128, CbcMacAlg::Sha1, true);
        let mut pad = [43u8; 44];
        pad[0] ^= 0x01;
        let rec = craft_record(&enc, b"", &pad);
        assert!(matches!(
            dec.decrypt(ContentType::ApplicationData, ProtocolVersion::TLSv1_1, &rec),
            Err(Error::BadRecordMac)
        ));

        // Padding length byte exceeding the record (255 in a 32-byte record):
        // `content_len` is masked to 0 → uniform BadRecordMac.
        let (enc, mut dec) = pair(CbcCipherAlg::Aes128, CbcMacAlg::Sha1, true);
        let rec = craft_record(&enc, &[0xabu8; 11], &[0xffu8]);
        assert!(matches!(
            dec.decrypt(ContentType::ApplicationData, ProtocolVersion::TLSv1_1, &rec),
            Err(Error::BadRecordMac)
        ));
    }

    /// The Lucky13 equaliser must not allocate a buffer whose SIZE derives
    /// from the secret padding length — the allocation + zero-fill cost is
    /// itself a monotone function of exactly what the equaliser hides. The
    /// dummy compressions are therefore driven from a fixed 64-byte zero
    /// block: `extra` whole blocks plus a 55-byte tail. This pins that the
    /// block-fed message is byte-identical to the contiguous
    /// `(extra + 1) * 64 - 9` buffer it replaced, so the compression
    /// accounting the equaliser depends on is unchanged.
    #[test]
    fn lucky13_equalizer_block_feed_matches_contiguous_dummy() {
        const BLOCK: usize = 64;
        const OVERHEAD: usize = 9;
        for extra in 0..8usize {
            let contiguous = alloc::vec![0u8; (extra + 1) * BLOCK - OVERHEAD];

            let mut a = Sha1::new();
            a.update(&contiguous);
            let mut b = Sha1::new();
            let zero = [0u8; BLOCK];
            for _ in 0..extra {
                b.update(&zero);
            }
            b.update(&zero[..BLOCK - OVERHEAD]);
            assert_eq!(
                a.finalize().as_ref(),
                b.finalize().as_ref(),
                "SHA-1 block-fed dummy must equal the contiguous one (extra={extra})"
            );

            let mut a = Sha256::new();
            a.update(&contiguous);
            let mut b = Sha256::new();
            for _ in 0..extra {
                b.update(&zero);
            }
            b.update(&zero[..BLOCK - OVERHEAD]);
            assert_eq!(
                a.finalize().as_ref(),
                b.finalize().as_ref(),
                "SHA-256 block-fed dummy must equal the contiguous one (extra={extra})"
            );
        }
    }

    /// Pins the Lucky13 equaliser's compression accounting. Hashing `n` bytes
    /// through a 64-byte Merkle–Damgård hash costs `ceil((n + 9) / 64)`
    /// compressions (the 0x80 marker + 8-byte length spill into one extra
    /// block when `n` is a multiple of 64), so the dummy length
    /// `(extra + 1) * 64 - 9` chosen by `equalize_mac_blocks` must make
    /// `real_blocks + dummy_compressions` a constant function of the public
    /// record length — for EVERY recoverable `content_len`, including the
    /// invalid-padding case (`content_len == 0`) and the minimal-padding case
    /// (`content_len == max_content`, where the old early-out leaked one
    /// compression).
    #[test]
    fn lucky13_equalizer_compression_accounting() {
        // Compressions performed by update+finalize over an n-byte message.
        let compressions = |n: usize| (n + 9).div_ceil(64);
        const HEADER: usize = 13;
        for mac_len in [20usize, 32] {
            // All AES-block-aligned record lengths up to 1024 bytes.
            for total in (1..=64).map(|b| b * 16).filter(|t| *t > mac_len) {
                let max_content = total - mac_len - 1;
                let max_blocks = compressions(HEADER + max_content);
                for content_len in 0..=max_content {
                    let real_blocks = compressions(HEADER + content_len);
                    let extra = max_blocks - real_blocks;
                    let dummy_len = (extra + 1) * 64 - 9;
                    assert_eq!(
                        real_blocks + compressions(dummy_len),
                        max_blocks + 1,
                        "total compressions must be constant \
                         (mac_len={mac_len} total={total} content_len={content_len})"
                    );
                }
            }
        }
    }

    /// RFC 6101 §5.2.3.2: SSL 3.0 padding bytes are unchecked, but the
    /// padding length must stay below the block size. A record whose length
    /// byte claims a whole extra block of padding is rejected even though its
    /// MAC (placed where the claim says) would verify.
    #[test]
    fn ssl3_padding_length_must_be_below_block_size() {
        let enc_key = [0x11u8; 16];
        let mk = [0x22u8; 20];
        let iv = [0x33u8; 16];
        let make = || {
            CbcRecordCrypter::new_ssl3(CbcCipherAlg::Aes128, &enc_key, CbcMacAlg::Sha1, &mk, &iv)
        };
        // Hand-build `CBC(content || MAC || pad)` under the chained IV.
        let craft = |enc: &CbcRecordCrypter, content: &[u8], pad: &[u8]| {
            let mac = enc.compute_mac(
                ContentType::ApplicationData,
                ProtocolVersion::SSLv3,
                content,
            );
            let mut buf = content.to_vec();
            buf.extend_from_slice(&mac);
            buf.extend_from_slice(pad);
            assert!(buf.len().is_multiple_of(16));
            enc.cipher.cbc_encrypt(&iv, &mut buf);
            buf
        };
        // In-range padding with arbitrary (unauthenticated) filler: accepted.
        let content = [0xabu8; 7];
        let mut pad = [0x99u8; 5]; // 4 filler bytes + length byte 4
        pad[4] = 4;
        let rec = craft(&make(), &content, &pad);
        let got = make()
            .decrypt(ContentType::ApplicationData, ProtocolVersion::SSLv3, &rec)
            .expect("SSLv3 padding below the block size decrypts");
        assert_eq!(got, content);

        // A padding claim of a full block (length byte 16 -> 17 bytes) on a
        // record that could otherwise hold it: rejected.
        let mut pad = [0x99u8; 17];
        pad[16] = 16;
        let rec = craft(&make(), &[0xabu8; 11], &pad);
        assert!(matches!(
            make().decrypt(ContentType::ApplicationData, ProtocolVersion::SSLv3, &rec),
            Err(Error::BadRecordMac)
        ));
    }

    /// Finding: legacy CBC key material was never wiped — the `key_block`
    /// and its sliced `CbcKeyMaterial` were freed as-is, and each
    /// crypter's MAC key (plus the TLS 1.0 chained IV, which starts as
    /// secret `key_block` output) lived unwiped for the connection. Both
    /// types now wipe on drop through the crate's `Zeroize`.
    #[test]
    fn cbc_key_material_and_crypters_wipe() {
        fn wipes_on_drop<T: ZeroizeOnDrop>() {}
        wipes_on_drop::<CbcKeyMaterial>();
        wipes_on_drop::<CbcRecordCrypter>();
        assert!(core::mem::needs_drop::<CbcKeyMaterial>());

        let kb: Vec<u8> = (1..=136u8).collect();
        let mut km = split_cbc_key_block(&kb, CbcCipherAlg::Aes256, CbcMacAlg::Sha1, false);
        assert!(!km.client_mac.is_empty() && !km.server_iv.is_empty());
        km.zeroize();
        for v in [
            &km.client_mac,
            &km.server_mac,
            &km.client_key,
            &km.server_key,
            &km.client_iv,
            &km.server_iv,
        ] {
            assert!(v.is_empty());
        }

        // TLS 1.0 (chained IV) and TLS 1.1 (explicit IV) crypters alike.
        let ls = lookup_legacy_cbc(CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA).unwrap();
        for version in [ProtocolVersion::TLSv1_0, ProtocolVersion::TLSv1_1] {
            let LegacyCrypters { mut client, .. } =
                build_legacy_crypters(ls, version, &[7u8; 48], &[1u8; 32], &[2u8; 32]);
            assert_eq!(client.mac_key.len(), 20);
            assert!(client.mac_key.iter().any(|&b| b != 0));
            client.zeroize();
            assert!(client.mac_key.is_empty() && client.chain.is_empty());
        }
    }

    #[test]
    fn legacy_suite_lookup() {
        let s = lookup_legacy_cbc(CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA).unwrap();
        assert!(matches!(s.cipher, CbcCipherAlg::Aes128));
        assert!(matches!(s.mac, CbcMacAlg::Sha1));
        assert!(matches!(s.kx, LegacyKx::Rsa));

        let s = lookup_legacy_cbc(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256).unwrap();
        assert!(matches!(s.cipher, CbcCipherAlg::Aes256));
        assert!(matches!(s.mac, CbcMacAlg::Sha256));
        assert!(matches!(s.kx, LegacyKx::EcdheRsa));

        let s = lookup_legacy_cbc(CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA).unwrap();
        assert!(matches!(s.cipher, CbcCipherAlg::Tdes));

        assert!(lookup_legacy_cbc(CipherSuite::AES_128_GCM_SHA256).is_none());
    }

    #[test]
    fn cbc_key_block_layout() {
        // AES-128 + HMAC-SHA1, TLS 1.1 (explicit IV → no fixed IVs):
        //   2*20 (mac) + 2*16 (key) = 72 bytes.
        let len = cbc_key_block_len(CbcCipherAlg::Aes128, CbcMacAlg::Sha1, true);
        assert_eq!(len, 72);
        let kb: Vec<u8> = (0..len as u8).collect();
        let km = split_cbc_key_block(&kb, CbcCipherAlg::Aes128, CbcMacAlg::Sha1, true);
        assert_eq!(km.client_mac, &kb[0..20]);
        assert_eq!(km.server_mac, &kb[20..40]);
        assert_eq!(km.client_key, &kb[40..56]);
        assert_eq!(km.server_key, &kb[56..72]);
        assert!(km.client_iv.is_empty() && km.server_iv.is_empty());

        // AES-256 + HMAC-SHA1, TLS 1.0 (chained → 16-byte fixed IVs each):
        //   2*20 + 2*32 + 2*16 = 136 bytes.
        let len = cbc_key_block_len(CbcCipherAlg::Aes256, CbcMacAlg::Sha1, false);
        assert_eq!(len, 136);
        let kb: Vec<u8> = (0..len as u8).collect();
        let km = split_cbc_key_block(&kb, CbcCipherAlg::Aes256, CbcMacAlg::Sha1, false);
        assert_eq!(km.client_mac.len(), 20);
        assert_eq!(km.client_key.len(), 32);
        assert_eq!(km.client_iv, &kb[104..120]);
        assert_eq!(km.server_iv, &kb[120..136]);
    }

    /// The MAC input construction matches an independent Python `hmac` reference
    /// (HMAC-SHA1 over `seq || type || version || len || content`). This pins the
    /// byte layout that interop depends on.
    #[test]
    fn mac_input_known_answer() {
        let mk = vec![0x22u8; 20];
        let c = CbcRecordCrypter::new(
            CbcCipherAlg::Aes128,
            &[0u8; 16],
            CbcMacAlg::Sha1,
            &mk,
            true,
            &[0u8; 16],
            b"seed",
        );
        // seq=0, type=23 (application_data), version=0x0301 (TLS 1.0), content="hi"
        let mac = c.compute_mac(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_0,
            b"hi",
        );
        let expected = [
            0xa2, 0xf1, 0xca, 0x0b, 0x8e, 0xce, 0x38, 0x5e, 0x27, 0x0b, 0x9b, 0xab, 0x0e, 0x55,
            0x38, 0x2c, 0xda, 0x40, 0x81, 0xc1,
        ];
        assert_eq!(mac, expected);
    }
}
