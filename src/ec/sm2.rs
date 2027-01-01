//! SM2 — the Chinese commercial public-key algorithm (GB/T 32918, RFC 8998).
//!
//! SM2 is an elliptic-curve scheme over the [`sm2p256v1`](super::CurveId::Sm2p256v1)
//! curve, paired with the [`Sm3`] hash. This module implements
//! the two SM2 sub-algorithms purecrypto needs:
//!
//! * **Digital signatures** (GB/T 32918.2 / RFC 8998 §2): `(r, s)` over the
//!   message digest `e = SM3(ZA ‖ M)`, where `ZA` binds the signer's identity
//!   and public key into the hash.
//! * **Public-key encryption** (GB/T 32918.4 / RFC 8998 §3): the SM2 hybrid
//!   PKE producing the `C1 ‖ C3 ‖ C2` ciphertext layout mandated by RFC 8998.
//!
//! The secret scalar is held in a [`BoxedUint`] and wiped on drop; all scalar
//! and point arithmetic runs on the constant-time stack engine of the
//! runtime-curve layer (`weierstrass::Curve`).
//!
//! Keys serialize as standard SEC1 / PKIX structures carrying the SM2 named
//! curve OID (`1.2.156.10197.1.301`), so PKCS#8 / PEM round-trips work through
//! the same DER machinery as the other EC curves.

use super::Error;
use super::boxed::reduce_once;
use super::curves::CurveId;
use crate::bignum::BoxedUint;
use crate::ct::{Choice, ConstantTimeEq};
use crate::hash::{Digest, Sm3};
use crate::rng::{CryptoRng, RngCore};
use crate::zeroize::Zeroize;
#[cfg(feature = "der")]
use crate::zeroize::Zeroizing;
use alloc::vec;
use alloc::vec::Vec;

/// The SM2 curve identifier (`sm2p256v1`).
const CURVE: CurveId = CurveId::Sm2p256v1;

/// `id-ecPublicKey` (`1.2.840.10045.2.1`) — the SubjectPublicKeyInfo
/// algorithm OID for EC keys. Defined locally (mirroring the per-curve
/// OID constants in `ed25519`) so the `der`-gated SPKI codecs below stay
/// self-contained and do not pull in the `x509` feature: RFC 8998 reuses
/// the standard PKIX EC SPKI shape, only swapping in the SM2 named curve.
#[cfg(feature = "der")]
const EC_PUBLIC_KEY_OID: &[u64] = &[1, 2, 840, 10045, 2, 1];

/// The default user identity `"1234567812345678"` (GB/T 32918.2 §A,
/// RFC 8998 §2).
pub const DEFAULT_ID: &[u8] = b"1234567812345678";

/// `1 <= v < n`, evaluated without short-circuiting (`v` may be a secret
/// scalar — private-key import, nonce rejection sampling — so the zero test
/// must not leak which limb first differed).
fn in_range(v: &BoxedUint, n: &BoxedUint) -> bool {
    // The verdict is public in every caller: a key-import result, or a
    // rejection-sampling decision whose only observable is the retry count.
    (!v.ct_is_zero() & crate::ct::ConstantTimeLess::ct_lt(v, n)).declassify()
}

/// `1 <= d <= n-2` — the GB/T 32918.1 §6.1 private-key range. `d = n-1`
/// is excluded because signing inverts `1 + d`, which is `0 mod n` there:
/// every signature would come out with `s = 0` and the signer could never
/// produce one. Non-short-circuiting, like [`in_range`].
fn in_key_range(d: &BoxedUint, n: &BoxedUint) -> bool {
    let n_minus_1 = n.sub(&BoxedUint::from_u64(1));
    in_range(d, &n_minus_1)
}

/// `id` must fit the two-byte `ENTLA` bit-length field of `ZA`: at most
/// `(2^16 - 1) / 8 = 8191` bytes.
fn id_len_ok(id: &[u8]) -> bool {
    id.len()
        .checked_mul(8)
        .is_some_and(|b| b <= u16::MAX as usize)
}

/// Upper bound on nonce resamples in [`Sm2PrivateKey::sign`]. A degenerate
/// nonce occurs with probability about `3/n ≈ 2^-254` per draw, so hitting
/// this cap means the RNG is broken (e.g. stuck), not bad luck; failing
/// beats spinning forever.
const MAX_SIGN_ATTEMPTS: usize = 64;

/// Why an internal signing attempt did not produce a signature.
enum SignFailure {
    /// The nonce was degenerate (`r == 0`, `r + k == n`, or `s == 0`); a
    /// fresh nonce may succeed.
    Retry,
    /// A permanent error (bad identity length, out-of-range nonce) that no
    /// amount of resampling fixes.
    Fatal(Error),
}

/// Upper bound on rejection-sampling draws in [`random_scalar`]. The high
/// byte is masked to `n.bit_len()` bits, so each draw is accepted with
/// probability above 1/2 and `MAX_SCALAR_DRAWS` consecutive rejections happen
/// with probability below `2^-128`: hitting the cap means the RNG is stuck
/// (e.g. all zeros), not bad luck.
const MAX_SCALAR_DRAWS: usize = 128;

/// A uniformly random scalar in `[1, n-1]` via rejection sampling, masking the
/// high byte to `n.bit_len()` bits to keep the rejection rate low. Pass
/// `n - 1` as `n` to draw a private key from `[1, n-2]`. `None` after
/// [`MAX_SCALAR_DRAWS`] rejected draws (a broken RNG).
fn random_scalar<R: RngCore>(n: &BoxedUint, rng: &mut R) -> Option<BoxedUint> {
    let bytes = CURVE.order_len();
    let nbits = n.bit_len();
    let high_keep_bits = ((nbits - 1) % 8) + 1;
    let high_mask = if high_keep_bits == 8 {
        0xff
    } else {
        (1u8 << high_keep_bits) - 1
    };
    for _ in 0..MAX_SCALAR_DRAWS {
        let mut buf = vec![0u8; bytes];
        rng.fill_bytes(&mut buf);
        buf[0] &= high_mask;
        let mut candidate = BoxedUint::from_be_bytes(&buf);
        // The raw bytes are the secret scalar; don't leave them on the heap.
        wipe(&mut buf);
        if in_range(&candidate, n) {
            return Some(candidate);
        }
        candidate.zeroize();
    }
    None
}

/// Best-effort wipe of a heap buffer holding secret material (a scalar's raw
/// bytes, a KDF key stream, the shared point `x2 ‖ y2`) via
/// [`crate::zeroize::Zeroize`]: volatile stores plus a compiler fence, so LLVM
/// cannot elide them as dead stores. Mirrors `boxed::random_scalar`.
#[inline]
fn wipe(buf: &mut [u8]) {
    crate::zeroize::Zeroize::zeroize(buf);
}

/// The 32-byte big-endian encoding of a field element / scalar.
///
/// Widened when `v` genuinely needs more than 32 bytes — a signature built
/// through [`Sm2Signature::from_components`] from arbitrary integers — so the
/// re-encoders (`to_bytes`, `to_der`) stay total instead of panicking in
/// `BoxedUint::to_be_bytes`; the verifier's range check is what rejects such
/// a value (mirrors `boxed::enc_len`).
fn enc32(v: &BoxedUint) -> Vec<u8> {
    v.to_be_bytes(super::boxed::enc_len(v, 32))
}

/// Fixed-width 32-byte encoding for **secret** field elements and scalars
/// (the ECDH point `(x2, y2)`, the private key): unlike [`enc32`] it never
/// consults `bit_len()`, whose top-down limb scan depends on the value.
fn enc32_secret(v: &BoxedUint) -> Vec<u8> {
    v.to_be_bytes(32)
}

/// `x2 ‖ y2`, the encryption shared point, as a fixed 64-byte stack buffer.
///
/// Built without growing a `Vec`: appending `y2` to a 32-byte `x2` vector
/// reallocates and frees the old buffer (holding `x2`) unwiped. The two
/// temporary encodings are wiped here; the caller wipes the result.
fn shared_z(x2: &BoxedUint, y2: &BoxedUint) -> [u8; 64] {
    let mut z = [0u8; 64];
    let mut xb = enc32_secret(x2);
    let mut yb = enc32_secret(y2);
    z[..32].copy_from_slice(&xb);
    z[32..].copy_from_slice(&yb);
    wipe(&mut xb);
    wipe(&mut yb);
    z
}

/// An SM2 public key: an affine point `PA = (xA, yA)` on `sm2p256v1`.
#[derive(Clone, Debug)]
pub struct Sm2PublicKey {
    x: BoxedUint,
    y: BoxedUint,
}

/// An SM2 private key: a scalar `dA ∈ [1, n-2]` (GB/T 32918.1 §6.1). The scalar is wiped on drop.
#[derive(Clone)]
pub struct Sm2PrivateKey {
    d: BoxedUint,
    /// `PA = [dA]G`, derived once at construction: every signature hashes it
    /// into `ZA`, and deriving it is a full scalar multiplication plus an
    /// inversion — about half the cost of a signature.
    pk: Sm2PublicKey,
}

/// An SM2 signature `(r, s)`, each in `[1, n-1]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sm2Signature {
    r: BoxedUint,
    s: BoxedUint,
}

/// Computes `ZA = SM3(ENTLA ‖ ID ‖ a ‖ b ‖ Gx ‖ Gy ‖ xA ‖ yA)`.
///
/// `ENTLA` is the two-byte big-endian bit length of `id` (so `id` is limited to
/// `2^16 - 1` bits = 8191 bytes; longer ids are rejected by the callers).
fn za(id: &[u8], x: &BoxedUint, y: &BoxedUint) -> Result<[u8; 32], Error> {
    if !id_len_ok(id) {
        return Err(Error::InvalidInput);
    }
    let bitlen = id.len() * 8;
    let c = CURVE.curve();
    // a, b in plain (non-Montgomery) form, 32-byte big-endian.
    let (a, b) = c.coefficients();
    let (gx, gy) = c.generator_affine();

    let mut h = Sm3::new();
    h.update(&[(bitlen >> 8) as u8, bitlen as u8]);
    h.update(id);
    h.update(&enc32(&a));
    h.update(&enc32(&b));
    h.update(&enc32(&gx));
    h.update(&enc32(&gy));
    h.update(&enc32(x));
    h.update(&enc32(y));
    Ok(h.finalize())
}

/// Computes the signing/verification digest `e = SM3(ZA ‖ M)` as an integer.
fn message_hash(za: &[u8; 32], msg: &[u8]) -> BoxedUint {
    let mut h = Sm3::new();
    h.update(za);
    h.update(msg);
    BoxedUint::from_be_bytes(h.finalize().as_ref())
}

/// A caller-supplied digest as the integer `e mod n`. Any length is
/// accepted, as OpenSSL does for a bare digest (`BN_bin2bn` then a full
/// modular reduction), so a digest wider than SM3's 32 bytes is reduced
/// rather than rejected. The digest is public, so the variable-time long
/// division is fine.
fn prehash_int(digest: &[u8], n: &BoxedUint) -> BoxedUint {
    let e = BoxedUint::from_be_bytes(digest);
    if digest.len() <= 32 {
        // `e < 2^256 < 2n` for SM2's `n > 2^255`.
        reduce_once(&e, n)
    } else {
        e.reduce(n)
    }
}

/// The GB/T 32918 KDF built on SM3: counter-mode `Ha = SM3(Z ‖ ct)` with a
/// 32-bit big-endian counter starting at 1, concatenated to `klen` bytes.
fn kdf(z: &[u8], klen: usize) -> Vec<u8> {
    // Reserve whole SM3 blocks up front: growing the Vec mid-loop would free
    // the previous buffer (key stream) without wiping it.
    let mut out = Vec::with_capacity(klen.div_ceil(32) * 32);
    let mut ct: u32 = 1;
    while out.len() < klen {
        let mut h = Sm3::new();
        h.update(z);
        h.update(&ct.to_be_bytes());
        let mut ha = h.finalize();
        out.extend_from_slice(ha.as_ref());
        // The per-block output is key stream; wipe the stack copy.
        wipe(ha.as_mut());
        ct = ct.wrapping_add(1);
    }
    // The bytes past `klen` stay in the Vec's capacity after `truncate`;
    // zero them first so no key stream outlives the returned length.
    wipe(&mut out[klen..]);
    out.truncate(klen);
    out
}

impl Sm2PublicKey {
    /// Parses an uncompressed SEC1 point (`0x04 ‖ X ‖ Y`, 65 bytes), rejecting
    /// off-curve points and coordinates out of range.
    pub fn from_sec1(bytes: &[u8]) -> Result<Self, Error> {
        let flen = CURVE.field_len();
        if bytes.len() != 1 + 2 * flen || bytes[0] != 0x04 {
            return Err(Error::Malformed);
        }
        let x = BoxedUint::from_be_bytes(&bytes[1..1 + flen]);
        let y = BoxedUint::from_be_bytes(&bytes[1 + flen..]);
        let c = CURVE.curve();
        if !c.in_field(&x) || !c.in_field(&y) || !c.is_on_curve(&x, &y) {
            return Err(Error::InvalidInput);
        }
        Ok(Sm2PublicKey { x, y })
    }

    /// Encodes the key as an uncompressed SEC1 point (`0x04 ‖ X ‖ Y`).
    pub fn to_sec1(&self) -> Vec<u8> {
        let flen = CURVE.field_len();
        let mut out = vec![0u8; 1 + 2 * flen];
        out[0] = 0x04;
        out[1..1 + flen].copy_from_slice(&self.x.to_be_bytes(flen));
        out[1 + flen..].copy_from_slice(&self.y.to_be_bytes(flen));
        out
    }

    /// The affine `x` coordinate.
    pub fn x(&self) -> &BoxedUint {
        &self.x
    }

    /// The affine `y` coordinate.
    pub fn y(&self) -> &BoxedUint {
        &self.y
    }

    /// Computes `ZA` for this public key and the given identity.
    pub fn za(&self, id: &[u8]) -> Result<[u8; 32], Error> {
        za(id, &self.x, &self.y)
    }

    /// Verifies an SM2 signature `sig` over `msg` under identity `id`
    /// (GB/T 32918.2 §7, RFC 8998 §2).
    pub fn verify(&self, msg: &[u8], sig: &Sm2Signature, id: &[u8]) -> Result<(), Error> {
        let za = self.za(id)?;
        let n = CURVE.curve().order();
        self.verify_e(&reduce_once(&message_hash(&za, msg), &n), sig)
    }

    /// Verifies `sig` over a bare digest `e` the caller already computed —
    /// no `ZA`, no identity: the signature is checked against `e` as given.
    /// This is what OpenSSL 3 does when handed a digest to verify
    /// (`EVP_PKEY_verify` on an SM2 key), so it interoperates with
    /// signatures produced over `H(M)` without an ID. For the standard
    /// scheme, `digest = SM3(ZA ‖ M)` makes this agree with
    /// [`verify`](Self::verify). Any digest length is accepted; the integer
    /// is reduced modulo `n`.
    pub fn verify_prehash(&self, digest: &[u8], sig: &Sm2Signature) -> Result<(), Error> {
        let n = CURVE.curve().order();
        self.verify_e(&prehash_int(digest, &n), sig)
    }

    /// The verification core over `e < n`.
    fn verify_e(&self, e: &BoxedUint, sig: &Sm2Signature) -> Result<(), Error> {
        let c = CURVE.curve();
        let n = c.order();
        // r, s ∈ [1, n-1].
        if !in_range(&sig.r, &n) || !in_range(&sig.s, &n) {
            return Err(Error::Verification);
        }
        // t = (r + s) mod n; reject t == 0.
        let t = c.add_mod_n(&sig.r, &sig.s);
        if t.is_zero() {
            return Err(Error::Verification);
        }
        // (x1, _) = [s]G + [t]PA.
        // (x1, _) = [s]G + [t]PA. Signature, digest and key are public, so
        // the variable-time double-scalar multiplication is sound here.
        let point = c.lift_affine(&self.x, &self.y);
        let sum = c.mul_double_vartime(&sig.s, &t, &point);
        // Accept iff R = (e + x1) mod n equals r, i.e. x1 ≡ r − e (mod n),
        // tested without inverting Z.
        if c.affine_x_eq_mod_n(&sum, &c.sub_mod_n(&sig.r, e)) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }

    /// Encrypts `msg` to this public key with the SM2 hybrid PKE, returning the
    /// `C1 ‖ C3 ‖ C2` ciphertext (GB/T 32918.4, RFC 8998 §3 ordering). The nonce
    /// `k` is drawn from `rng`, which MUST be a CSPRNG.
    ///
    /// Returns [`Error::InvalidInput`] if `rng` is broken (it never yields an
    /// in-range nonce within a bounded number of draws).
    pub fn encrypt<R: RngCore + CryptoRng>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let c = CURVE.curve();
        let n = c.order();
        let point = c.lift_affine(&self.x, &self.y);
        loop {
            // A broken RNG that never yields an in-range scalar fails here
            // rather than spinning forever.
            let mut k = random_scalar(&n, rng).ok_or(Error::InvalidInput)?;
            // C1 = [k]G (uncompressed point). C1 is public, but its projective
            // representative says something about `k`: wipe it.
            let mut kg = c.mul_generator(&k);
            let c1 = c.to_affine(&kg);
            kg.zeroize();
            let (x1, y1) = c1.ok_or(Error::InvalidInput)?;
            // [k]PA = (x2, y2). PA has order n (cofactor 1), so this is never
            // the identity for k in [1, n-1]. It is the shared secret, in
            // either form.
            let mut shared = c.scalar_mul(&k, &point);
            let affine = c.to_affine(&shared);
            shared.zeroize();
            let (mut x2, mut y2) = affine.ok_or(Error::InvalidInput)?;
            // `k` has done its work; the shared point (x2, y2) is what the
            // rest of the encryption derives from.
            k.zeroize();

            // t = KDF(x2 ‖ y2, mlen); retry if all-zero.
            let mut z = shared_z(&x2, &y2);
            let mut t = kdf(&z, msg.len());
            // GB/T 32918.4 requires retrying when the whole key stream is zero.
            // `t` is derived from the shared secret, so fold every byte into one
            // accumulator instead of using a short-circuiting `all()`, whose
            // exit point would reveal the index of the first non-zero byte of
            // secret key stream.
            let mut acc = 0u8;
            for &b in t.iter() {
                acc |= b;
            }
            // An empty plaintext has an empty key stream, so the accumulator is
            // trivially zero and the retry would never terminate; the zero-key
            // rule only makes sense for a stream that actually masks something.
            // Declassified (Valgrind harness): the all-zero key-stream retry is
            // the standard's public rejection rule.
            if !msg.is_empty() && acc.ct_eq(&0).declassify() {
                wipe(&mut z);
                wipe(&mut t);
                x2.zeroize();
                y2.zeroize();
                continue;
            }

            // C2 = M ⊕ t.
            let c2: Vec<u8> = msg.iter().zip(&t).map(|(m, k)| m ^ k).collect();
            // C3 = SM3(x2 ‖ M ‖ y2).
            let mut h = Sm3::new();
            h.update(&z[..32]);
            h.update(msg);
            h.update(&z[32..]);
            let c3 = h.finalize();

            // The shared point and the key stream are secret; wipe them now
            // that C2 and C3 are computed.
            wipe(&mut z);
            wipe(&mut t);
            x2.zeroize();
            y2.zeroize();

            // Output C1 ‖ C3 ‖ C2 (RFC 8998 §3).
            let flen = CURVE.field_len();
            let mut out = Vec::with_capacity(1 + 2 * flen + 32 + c2.len());
            out.push(0x04);
            out.extend_from_slice(&x1.to_be_bytes(flen));
            out.extend_from_slice(&y1.to_be_bytes(flen));
            out.extend_from_slice(c3.as_ref());
            out.extend_from_slice(&c2);
            return Ok(out);
        }
    }
}

impl Sm2PrivateKey {
    /// Creates a private key from a big-endian scalar, checking it is in
    /// `[1, n-2]` (GB/T 32918.1 §6.1; `d = n-1` makes `1 + d` zero modulo
    /// the order, so it can never produce a signature).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = BoxedUint::from_be_bytes(bytes);
        let n = CURVE.curve().order();
        if in_key_range(&d, &n) {
            Ok(Self::from_scalar(d))
        } else {
            d.zeroize();
            Err(Error::InvalidInput)
        }
    }

    /// Generates a new SM2 private key from `rng` (a CSPRNG).
    ///
    /// This constructor is infallible, so it keeps drawing until a scalar is
    /// accepted: an RNG that never yields an in-range value (e.g. one stuck at
    /// all zeros) makes it loop forever. The fallible operations
    /// ([`Sm2PublicKey::encrypt`], [`Self::sign`]) instead return an error
    /// after a bounded number of draws.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let n = CURVE.curve().order();
        // Draw from [1, n-2]: bound the sampler by n-1.
        let n_minus_1 = n.sub(&BoxedUint::from_u64(1));
        loop {
            if let Some(d) = random_scalar(&n_minus_1, rng) {
                return Self::from_scalar(d);
            }
        }
    }

    /// Wraps an in-range scalar, deriving its public key once.
    fn from_scalar(d: BoxedUint) -> Self {
        let c = CURVE.curve();
        // The projective [d]G says something about `d`; only the affine point
        // is public.
        let mut dg = c.mul_generator(&d);
        let affine = c.to_affine(&dg);
        dg.zeroize();
        let (x, y) = affine.expect("d in [1,n-2] so d*G is not the identity");
        // The public key is public (its encoders scan it for its width).
        crate::ct::declassify_val(x.as_limbs());
        crate::ct::declassify_val(y.as_limbs());
        Sm2PrivateKey {
            d,
            pk: Sm2PublicKey { x, y },
        }
    }

    /// The secret scalar as a big-endian 32-byte string.
    pub fn to_bytes(&self) -> Vec<u8> {
        enc32_secret(&self.d)
    }

    /// The public key `PA = [dA]G`.
    pub fn public_key(&self) -> Sm2PublicKey {
        self.pk.clone()
    }

    /// Signs `msg` under identity `id`, drawing the nonce `k` from `rng`
    /// (a CSPRNG). See [`Self::sign_with_k`] for the pinned-nonce variant used
    /// by Known-Answer-Tests.
    ///
    /// Returns [`Error::InvalidInput`] if `rng` is broken (it never yields a
    /// usable nonce within a bounded number of draws).
    pub fn sign<R: RngCore + CryptoRng>(
        &self,
        msg: &[u8],
        id: &[u8],
        rng: &mut R,
    ) -> Result<Sm2Signature, Error> {
        // Permanent failures must surface before the resampling loop, or
        // it would spin forever on them.
        if !id_len_ok(id) {
            return Err(Error::InvalidInput);
        }
        let n = CURVE.curve().order();
        let za = self.pk.za(id)?;
        self.sign_e(&reduce_once(&message_hash(&za, msg), &n), rng)
    }

    /// Signs a bare digest `digest` the caller already computed — no `ZA`,
    /// no identity: `e` is the digest itself. This is what OpenSSL 3 does
    /// when handed a digest to sign (`EVP_PKEY_sign` on an SM2 key), so it
    /// produces signatures over `H(M)` without an ID that such peers verify.
    /// For the standard scheme, pass `digest = SM3(ZA ‖ M)` (see
    /// [`Sm2PublicKey::za`]) and the result verifies under
    /// [`Sm2PublicKey::verify`]. Any digest length is accepted; the integer
    /// is reduced modulo `n`. The nonce comes from `rng` (a CSPRNG).
    pub fn sign_prehash<R: RngCore + CryptoRng>(
        &self,
        digest: &[u8],
        rng: &mut R,
    ) -> Result<Sm2Signature, Error> {
        let n = CURVE.curve().order();
        self.sign_e(&prehash_int(digest, &n), rng)
    }

    /// [`sign_prehash`](Self::sign_prehash) with an explicit nonce `k`, for
    /// Known-Answer-Tests; the same contract as [`sign_with_k`](Self::sign_with_k).
    pub fn sign_prehash_with_k(&self, digest: &[u8], k: &BoxedUint) -> Result<Sm2Signature, Error> {
        let n = CURVE.curve().order();
        self.sign_e_with_k(&prehash_int(digest, &n), k)
            .map_err(|f| match f {
                SignFailure::Retry => Error::InvalidInput,
                SignFailure::Fatal(e) => e,
            })
    }

    /// The randomized signing loop over `e < n`.
    fn sign_e<R: RngCore + CryptoRng>(
        &self,
        e: &BoxedUint,
        rng: &mut R,
    ) -> Result<Sm2Signature, Error> {
        let n = CURVE.curve().order();
        for _ in 0..MAX_SIGN_ATTEMPTS {
            let Some(mut k) = random_scalar(&n, rng) else {
                // Only a broken RNG gets here (see `MAX_SCALAR_DRAWS`).
                return Err(Error::InvalidInput);
            };
            let out = self.sign_e_with_k(e, &k);
            // The nonce alone recovers the private key; wipe it on every path.
            k.zeroize();
            match out {
                Ok(sig) => return Ok(sig),
                // Degenerate nonce (r == 0, r + k == n, or s == 0): resample.
                Err(SignFailure::Retry) => continue,
                Err(SignFailure::Fatal(e)) => return Err(e),
            }
        }
        // Only a broken RNG gets here (see `MAX_SIGN_ATTEMPTS`).
        Err(Error::InvalidInput)
    }

    /// Signs `msg` under identity `id` with an explicit nonce `k`
    /// (GB/T 32918.2 §6). Returns [`Error::InvalidInput`] if the nonce is
    /// degenerate (`r == 0`, `r + k == n`, or `s == 0`), so callers using a
    /// CSPRNG should resample; KAT callers pin a `k` that the vector accepts.
    ///
    /// `k` MUST be a secret, uniformly-random value in `[1, n-1]` — reusing or
    /// leaking it discloses the private key.
    pub fn sign_with_k(&self, msg: &[u8], id: &[u8], k: &BoxedUint) -> Result<Sm2Signature, Error> {
        let za = self.pk.za(id)?;
        let n = CURVE.curve().order();
        let e = reduce_once(&message_hash(&za, msg), &n);
        self.sign_e_with_k(&e, k).map_err(|f| match f {
            SignFailure::Retry => Error::InvalidInput,
            SignFailure::Fatal(e) => e,
        })
    }

    /// The signing core over the digest integer `e < n`, failures split
    /// into retryable (degenerate nonce) and permanent.
    fn sign_e_with_k(&self, e: &BoxedUint, k: &BoxedUint) -> Result<Sm2Signature, SignFailure> {
        let c = CURVE.curve();
        let n = c.order();
        if !in_range(k, &n) {
            return Err(SignFailure::Fatal(Error::InvalidInput));
        }

        // (x1, _) = [k]G. k ∈ [1, n-1] and G has prime order n, so this is
        // never the identity; treat it as retryable regardless. The
        // projective [k]G says something about the nonce: wipe it.
        let mut kg = c.mul_generator(k);
        let affine = c.to_affine(&kg);
        kg.zeroize();
        let (x1, _) = affine.ok_or(SignFailure::Retry)?;
        // r = (e + x1) mod n; reject r == 0 or r + k == n.
        let r = c.add_mod_n(e, &reduce_once(&x1, &n));
        // `r + k` involves the nonce: no early-exit zero test on it, and one
        // combined retry verdict (public: only the retry count is observable).
        if (r.ct_is_zero() | c.add_mod_n(&r, k).ct_is_zero()).declassify() {
            return Err(SignFailure::Retry);
        }
        // s = ((1 + dA)^-1 · (k − r·dA)) mod n.
        let one = BoxedUint::from_u64(1);
        let mut d_plus_1_inv = c.invert_scalar(&c.add_mod_n(&one, &self.d));
        let mut rd = c.mul_mod_n(&r, &self.d);
        let mut k_minus_rd = c.sub_mod_n(k, &rd);
        let s = c.mul_mod_n(&d_plus_1_inv, &k_minus_rd);
        // Each intermediate is a function of `dA` or `k`; wipe them.
        d_plus_1_inv.zeroize();
        rd.zeroize();
        k_minus_rd.zeroize();
        if s.ct_is_zero().declassify() {
            return Err(SignFailure::Retry);
        }
        // The signature is public from here (its encoders size it by
        // `bit_len`, which scans the limbs).
        crate::ct::declassify_val(r.as_limbs());
        crate::ct::declassify_val(s.as_limbs());
        Ok(Sm2Signature { r, s })
    }

    /// Decrypts an SM2 `C1 ‖ C3 ‖ C2` ciphertext (GB/T 32918.4, RFC 8998 §3).
    /// Validates `C1` is a non-identity on-curve point and checks `C3` in
    /// constant time.
    ///
    /// Past the public checks on the encoding and on `C1`, every rejection is
    /// the same [`Error::Verification`] after the same work: a `C3` mismatch
    /// and the standard's all-zero key-stream rule are not told apart.
    pub fn decrypt(&self, ct: &[u8]) -> Result<Vec<u8>, Error> {
        let c = CURVE.curve();
        let flen = CURVE.field_len();
        let c1_len = 1 + 2 * flen;
        // C1 (65 bytes) ‖ C3 (32 bytes) ‖ C2 (>= 0 bytes).
        if ct.len() < c1_len + 32 {
            return Err(Error::Malformed);
        }
        let (c1_bytes, rest) = ct.split_at(c1_len);
        let (c3, c2) = rest.split_at(32);

        // Parse and validate C1 = (x1, y1): uncompressed, in field, on curve,
        // not the identity.
        if c1_bytes[0] != 0x04 {
            return Err(Error::Malformed);
        }
        let x1 = BoxedUint::from_be_bytes(&c1_bytes[1..1 + flen]);
        let y1 = BoxedUint::from_be_bytes(&c1_bytes[1 + flen..]);
        if !c.in_field(&x1) || !c.in_field(&y1) || !c.is_on_curve(&x1, &y1) {
            return Err(Error::InvalidInput);
        }
        let c1 = c.lift_affine(&x1, &y1);
        // [dB]C1 = (x2, y2). With cofactor 1 and C1 on the curve, the only way
        // this is the identity is C1 = identity (already rejected by the SEC1
        // 0x04 parse) — guard anyway. The projective form is the shared
        // secret as much as the affine one: wipe it.
        let mut shared = c.scalar_mul(&self.d, &c1);
        let affine = c.to_affine(&shared);
        shared.zeroize();
        let (mut x2, mut y2) = affine.ok_or(Error::InvalidInput)?;

        // t = KDF(x2 ‖ y2, |C2|); M = C2 ⊕ t.
        let mut z = shared_z(&x2, &y2);
        x2.zeroize();
        y2.zeroize();
        let mut t = kdf(&z, c2.len());
        // GB/T 32918.4-2016 §7 step B4: refuse a KDF stream of all zeros (the
        // ciphertext would then equal the plaintext); an empty `C2` has an
        // empty stream, which is not one. Accumulate in constant time — `t`
        // is derived from the shared secret.
        let mut acc = 0u8;
        for &b in &t {
            acc |= b;
        }
        let zero_stream = Choice::from(u8::from(!c2.is_empty())) & acc.ct_eq(&0);
        let mut msg: Vec<u8> = c2.iter().zip(&t).map(|(c, k)| c ^ k).collect();

        // u = SM3(x2 ‖ M ‖ y2); verify u == C3 in constant time.
        let mut h = Sm3::new();
        h.update(&z[..32]);
        h.update(&msg);
        h.update(&z[32..]);
        let u = h.finalize();
        // One verdict for both rules. The stream's first bytes do not depend
        // on `|C2|`, which the submitter chooses, so an error (or a shortcut)
        // of its own for the all-zero stream would tell anyone replaying
        // someone else's `C1` with a one-byte `C2` whether that ciphertext's
        // first key-stream byte is zero.
        //
        // Declassified (Valgrind harness): the verdict is returned as an
        // error.
        let ok = u.as_ref().ct_eq(c3) & !zero_stream;
        let result = if ok.declassify() {
            Ok(msg)
        } else {
            // A rejected decryption must not leak the candidate plaintext.
            wipe(&mut msg);
            Err(Error::Verification)
        };
        // The shared point and the key stream are secret on every path.
        wipe(&mut z);
        wipe(&mut t);
        result
    }
}

impl Sm2Signature {
    /// Builds a signature from its `(r, s)` components.
    pub fn from_components(r: BoxedUint, s: BoxedUint) -> Self {
        Sm2Signature { r, s }
    }

    /// The `r` component.
    pub fn r(&self) -> &BoxedUint {
        &self.r
    }

    /// The `s` component.
    pub fn s(&self) -> &BoxedUint {
        &self.s
    }

    /// The fixed `r ‖ s` encoding, each half 32 bytes big-endian.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = enc32(&self.r);
        out.extend_from_slice(&enc32(&self.s));
        out
    }

    /// Parses a fixed 64-byte `r ‖ s` encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 64 {
            return Err(Error::Malformed);
        }
        Ok(Sm2Signature {
            r: BoxedUint::from_be_bytes(&bytes[..32]),
            s: BoxedUint::from_be_bytes(&bytes[32..]),
        })
    }
}

impl Drop for Sm2PrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of the secret scalar before its heap-backing `Vec`
        // is freed. Mirrors `BoxedEcdsaPrivateKey`.
        self.d.zeroize();
    }
}

/// DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` — the form X.509
/// uses for the `SM2-with-SM3` signature value (RFC 8998 §2).
#[cfg(feature = "der")]
impl Sm2Signature {
    /// Encodes the signature as a DER `Ecdsa-Sig-Value`.
    pub fn to_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_sequence};
        encode_sequence(
            &[
                encode_integer(&enc32(&self.r)),
                encode_integer(&enc32(&self.s)),
            ]
            .concat(),
        )
    }

    /// Decodes a DER `Ecdsa-Sig-Value` with strict-DER enforcement, rejecting
    /// `r` or `s` wider than the 32-byte sm2p256v1 group order.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        use crate::der::Reader;
        let mut reader = Reader::new(der);
        let mut seq = reader.read_sequence().map_err(|_| Error::Malformed)?;
        let r = seq
            .read_unsigned_integer_bytes()
            .map_err(|_| Error::Malformed)?;
        let s = seq
            .read_unsigned_integer_bytes()
            .map_err(|_| Error::Malformed)?;
        seq.finish().map_err(|_| Error::Malformed)?;
        reader.finish().map_err(|_| Error::Malformed)?;
        // sm2p256v1's order is 32 bytes; anything wider would panic in
        // `enc32`'s `to_be_bytes(32)` when the signature is re-encoded
        // (`to_bytes`, `to_der`) before verification.
        if super::boxed::der_magnitude_len(r) > 32 || super::boxed::der_magnitude_len(s) > 32 {
            return Err(Error::Malformed);
        }
        Ok(Sm2Signature {
            r: BoxedUint::from_be_bytes(r),
            s: BoxedUint::from_be_bytes(s),
        })
    }
}

/// Checks the OPTIONAL `[1] EXPLICIT BIT STRING` publicKey of a SEC1
/// `ECPrivateKey` against the scalar that was just parsed, consuming it when
/// present. Mirrors the boxed EC parser: a private key whose embedded public
/// key belongs to a *different* scalar is not a key at all, so it is rejected
/// at parse time rather than surfacing later as an unverifiable signature.
#[cfg(feature = "der")]
fn check_embedded_public_key(
    seq: &mut crate::der::Reader<'_>,
    key: &Sm2PrivateKey,
) -> Result<(), Error> {
    use crate::der::{Reader, tag};
    if seq.peek_tag() != Some(tag::context(1)) {
        // Absent: the field is OPTIONAL.
        return Ok(());
    }
    let field = seq
        .read_tlv(tag::context(1))
        .map_err(|_| Error::Malformed)?;
    let mut pr = Reader::new(field);
    let bits = pr.read_bit_string().map_err(|_| Error::Malformed)?;
    pr.finish().map_err(|_| Error::Malformed)?;
    let embedded = Sm2PublicKey::from_sec1(bits)?;
    if embedded.to_sec1() != key.public_key().to_sec1() {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// SEC1 `ECPrivateKey` and PKIX `SubjectPublicKeyInfo` encoding, reusing the
/// SM2 named-curve OID so PKCS#8 / PEM round-trips through the shared DER
/// machinery.
#[cfg(feature = "der")]
impl Sm2PrivateKey {
    /// Encodes the key as a SEC1 `ECPrivateKey` DER structure (named curve +
    /// public key included).
    pub fn to_sec1_der(&self) -> Vec<u8> {
        use crate::der::{
            encode_bit_string, encode_context, encode_integer, encode_octet_string,
            encode_sequence, oid_tlv,
        };
        // Every buffer that holds `d` is wiped on drop, and `body` is sized
        // up front so no growth leaves an unwiped copy behind.
        let d = Zeroizing::new(self.to_bytes());
        let priv_oct = Zeroizing::new(encode_octet_string(&d));
        let version = encode_integer(&[1]);
        let params = encode_context(0, &oid_tlv(CURVE.named_curve_oid()));
        let pubkey = encode_context(1, &encode_bit_string(&self.public_key().to_sec1()));
        let mut body = Zeroizing::new(Vec::with_capacity(
            version.len() + priv_oct.len() + params.len() + pubkey.len(),
        ));
        for part in [&version[..], &priv_oct[..], &params[..], &pubkey[..]] {
            body.extend_from_slice(part);
        }
        encode_sequence(&body)
    }

    /// Encodes the key as a SEC1 PEM document (`-----BEGIN EC PRIVATE KEY-----`).
    pub fn to_sec1_pem(&self) -> alloc::string::String {
        let der = Zeroizing::new(self.to_sec1_der());
        crate::der::pem_encode("EC PRIVATE KEY", &der)
    }

    /// Parses a SEC1 `ECPrivateKey` DER structure (the named curve must be
    /// `sm2p256v1`).
    ///
    /// Strict, like [`BoxedEcdsaPrivateKey::from_sec1_der`]: the OPTIONAL
    /// `[1]` publicKey is checked against the private scalar when present (a
    /// key that disagrees with itself is rejected), and trailing data inside
    /// the `[0]` parameters, inside the structure, or after it is rejected.
    ///
    /// [`BoxedEcdsaPrivateKey::from_sec1_der`]: super::boxed::BoxedEcdsaPrivateKey::from_sec1_der
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, Error> {
        use crate::der::{Reader, parse_oid, tag};
        let mut outer = Reader::new(der);
        let mut seq = outer.read_sequence().map_err(|_| Error::Malformed)?;
        // version: ecPrivkeyVer1 (RFC 5915 §3).
        if seq.read_integer_bytes().map_err(|_| Error::Malformed)? != [1] {
            return Err(Error::Malformed);
        }
        let priv_bytes = seq.read_octet_string().map_err(|_| Error::Malformed)?;
        if seq.peek_tag() != Some(tag::context(0)) {
            return Err(Error::Malformed);
        }
        let params = seq
            .read_tlv(tag::context(0))
            .map_err(|_| Error::Malformed)?;
        let mut pr = Reader::new(params);
        let arcs = parse_oid(pr.read_oid().map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
        pr.finish().map_err(|_| Error::Malformed)?;
        if CurveId::from_named_curve_oid(&arcs) != Some(CURVE) {
            return Err(Error::Malformed);
        }
        let key = Self::from_bytes(priv_bytes)?;
        check_embedded_public_key(&mut seq, &key)?;
        seq.finish().map_err(|_| Error::Malformed)?;
        outer.finish().map_err(|_| Error::Malformed)?;
        Ok(key)
    }

    /// Parses a SEC1 PEM EC private key (`sm2p256v1`).
    pub fn from_sec1_pem(pem: &str) -> Result<Self, Error> {
        let der = Zeroizing::new(
            crate::der::pem_decode(pem, "EC PRIVATE KEY").map_err(|_| Error::Malformed)?,
        );
        Self::from_sec1_der(&der)
    }
}

#[cfg(feature = "der")]
impl Sm2PublicKey {
    /// Encodes the key as a PKIX `SubjectPublicKeyInfo` DER structure
    /// (`id-ecPublicKey` + the SM2 named curve, RFC 8998 §1).
    pub fn to_spki_der(&self) -> Vec<u8> {
        use crate::der::{encode_bit_string, encode_sequence, oid_tlv};
        let algid = encode_sequence(
            &[oid_tlv(EC_PUBLIC_KEY_OID), oid_tlv(CURVE.named_curve_oid())].concat(),
        );
        encode_sequence(&[algid, encode_bit_string(&self.to_sec1())].concat())
    }

    /// Encodes the key as a PKIX PEM document (`-----BEGIN PUBLIC KEY-----`).
    pub fn to_spki_pem(&self) -> alloc::string::String {
        crate::der::pem_encode("PUBLIC KEY", &self.to_spki_der())
    }

    /// Parses a PKIX `SubjectPublicKeyInfo` for an SM2 key. Trailing data
    /// after the structure is rejected.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, Error> {
        use crate::der::{Reader, parse_oid};
        let mut reader = Reader::new(der);
        let mut spki = reader.read_sequence().map_err(|_| Error::Malformed)?;
        let mut algid = spki.read_sequence().map_err(|_| Error::Malformed)?;
        let alg = parse_oid(algid.read_oid().map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
        if alg.as_slice() != EC_PUBLIC_KEY_OID {
            return Err(Error::Malformed);
        }
        let arcs = parse_oid(algid.read_oid().map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
        if CurveId::from_named_curve_oid(&arcs) != Some(CURVE) {
            return Err(Error::Malformed);
        }
        algid.finish().map_err(|_| Error::Malformed)?;
        let key_bits = spki.read_bit_string().map_err(|_| Error::Malformed)?;
        spki.finish().map_err(|_| Error::Malformed)?;
        reader.finish().map_err(|_| Error::Malformed)?;
        Self::from_sec1(key_bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    fn from_hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(core::str::from_utf8(&s[i..i + 2]).unwrap(), 16).unwrap())
            .collect()
    }

    fn uint(s: &str) -> BoxedUint {
        BoxedUint::from_be_bytes(&from_hex(s))
    }

    // GB/T 32918.2 Annex A.2 / widely-published SM2 signature example.
    //   dA  = 3945208F7B2144B13F36E38AC6D39F958893936928 60B51A42FB81EF4DF7C5B8
    //   ID  = "1234567812345678"
    //   M   = "message digest"
    //   k   = 59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21
    //   r   = F5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3
    //   s   = B1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA
    #[test]
    fn sign_kat_pinned_k() {
        let d = from_hex("3945208F7B2144B13F36E38AC6D39F9588939369286 0B51A42FB81EF4DF7C5B8");
        let sk = Sm2PrivateKey::from_bytes(&d).unwrap();
        let k = uint("59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21");
        let sig = sk.sign_with_k(b"message digest", DEFAULT_ID, &k).unwrap();
        assert_eq!(
            sig.r().to_be_bytes(32),
            from_hex("F5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3")
        );
        assert_eq!(
            sig.s().to_be_bytes(32),
            from_hex("B1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA")
        );
    }

    #[test]
    fn verify_kat() {
        let d = from_hex("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let sk = Sm2PrivateKey::from_bytes(&d).unwrap();
        let pk = sk.public_key();
        let sig = Sm2Signature::from_components(
            uint("F5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3"),
            uint("B1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA"),
        );
        pk.verify(b"message digest", &sig, DEFAULT_ID).unwrap();
        // Tampered message and tampered signature are both rejected.
        assert!(pk.verify(b"tampered digest", &sig, DEFAULT_ID).is_err());
        let bad =
            Sm2Signature::from_components(sig.r().clone(), sig.s().add(&BoxedUint::from_u64(1)));
        assert!(pk.verify(b"message digest", &bad, DEFAULT_ID).is_err());
    }

    /// `from_components` accepts arbitrary integers; the re-encoders must
    /// stay total (widen) rather than panic in `to_be_bytes(32)`, and the
    /// verifier's range check is what rejects the value.
    #[test]
    fn oversize_components_reencode_without_panic() {
        let wide = BoxedUint::from_be_bytes(&[0xffu8; 40]);
        let sig = Sm2Signature::from_components(wide.clone(), BoxedUint::from_u64(1));
        let bytes = sig.to_bytes();
        assert_eq!(bytes.len(), 40 + 32);
        assert_eq!(&bytes[..40], &[0xffu8; 40]);
        #[cfg(feature = "der")]
        {
            let der = sig.to_der();
            let back = Sm2Signature::from_der(&der);
            // A 40-byte `r` is wider than the group order: strict parse rejects.
            assert!(back.is_err());
        }
        // And the verifier rejects it (r ∉ [1, n-1]).
        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-wide", b"n", &[]);
        let pk = Sm2PrivateKey::generate(&mut rng).public_key();
        assert!(pk.verify(b"m", &sig, DEFAULT_ID).is_err());
        let sig = Sm2Signature::from_components(BoxedUint::from_u64(1), wide);
        assert_eq!(sig.to_bytes().len(), 32 + 40);
        assert!(pk.verify(b"m", &sig, DEFAULT_ID).is_err());
    }

    #[test]
    fn sign_verify_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-sign", b"n", &[]);
        let sk = Sm2PrivateKey::generate(&mut rng);
        let pk = sk.public_key();
        let sig = sk.sign(b"hello sm2", DEFAULT_ID, &mut rng).unwrap();
        pk.verify(b"hello sm2", &sig, DEFAULT_ID).unwrap();
        assert!(pk.verify(b"hello sm3", &sig, DEFAULT_ID).is_err());
        // Wrong id is rejected (ZA differs).
        assert!(pk.verify(b"hello sm2", &sig, b"other-id").is_err());
    }

    /// The prehash entry points agree with the `ZA` path when handed
    /// `SM3(ZA ‖ M)`, and the pinned-nonce variant reproduces the GB/T
    /// 32918.2 Annex A.2 signature.
    #[test]
    fn prehash_matches_za_path() {
        let d = from_hex("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let sk = Sm2PrivateKey::from_bytes(&d).unwrap();
        let pk = sk.public_key();
        let mut h = Sm3::new();
        h.update(&pk.za(DEFAULT_ID).unwrap());
        h.update(b"message digest");
        let e = h.finalize();
        let k = uint("59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21");
        let sig = sk.sign_prehash_with_k(e.as_ref(), &k).unwrap();
        assert_eq!(
            sig.r(),
            &uint("F5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3")
        );
        assert_eq!(
            sig.s(),
            &uint("B1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA")
        );
        pk.verify_prehash(e.as_ref(), &sig).unwrap();
        pk.verify(b"message digest", &sig, DEFAULT_ID).unwrap();

        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-prehash", b"n", &[]);
        let sig = sk.sign_prehash(e.as_ref(), &mut rng).unwrap();
        pk.verify(b"message digest", &sig, DEFAULT_ID).unwrap();
        let mut bad = e;
        bad.as_mut()[0] ^= 1;
        assert!(pk.verify_prehash(bad.as_ref(), &sig).is_err());

        // A digest wider than the order is reduced, not rejected: `D` and
        // `D + n` (as integers) are the same `e`.
        let wide = [0xa5u8; 64];
        let sig = sk.sign_prehash(&wide, &mut rng).unwrap();
        pk.verify_prehash(&wide, &sig).unwrap();
        let n = CURVE.curve().order();
        let shifted = BoxedUint::from_be_bytes(&wide).add(&n).to_be_bytes(64);
        pk.verify_prehash(&shifted, &sig).unwrap();
        let e_mod_n = BoxedUint::from_be_bytes(&wide).reduce(&n).to_be_bytes(32);
        pk.verify_prehash(&e_mod_n, &sig).unwrap();
    }

    /// OpenSSL 3.5 `pkeyutl -sign` on an SM2 key signs the digest as given,
    /// without an identity (`e = SHA-256("hello world")` here).
    #[cfg(feature = "der")]
    #[test]
    fn prehash_openssl_interop() {
        let pk = Sm2PublicKey::from_sec1(&from_hex(
            "04fbda9655f80fb6f65059dd4aba23f0de9158573cfec826240f9b49dc4682ff06\
             41c3b0f40aee5782f8f3bc1404544cc75383d6423232aa641d41581c6fcf8dbb",
        ))
        .unwrap();
        let sig = Sm2Signature::from_der(&from_hex(
            "30450221008895953da764f32a0d29863ffd4c7c8dc8f368f672b34e6e45f0dc29\
             f0c8c2d9022071f6fb04a5d07404e1c004db4270e94c17e28706c2d7952d2e2917\
             57fa6415b0",
        ))
        .unwrap();
        let digest = Sha256::digest(b"hello world");
        pk.verify_prehash(digest.as_ref(), &sig).unwrap();
        assert!(pk.verify(b"hello world", &sig, DEFAULT_ID).is_err());
    }

    // GB/T 32918.4 SM2 public-key-encryption example (the canonical worked
    // example, plaintext "encryption standard"). Verified independently against
    // a reference SM2/SM3 implementation; the same SM3 path is pinned by the
    // signature KAT above, so this ciphertext is an end-to-end KAT.
    //   dB  = 1649AB77A00637BD5E2EFE283FBF353534AA7F7CB89463F208DDBC2920BB0DA0
    //   k   = 4C62EEFD6ECFC2B95B92FD6C3D9575148AFA17425546D49018E5388D49DD7B4F
    //   M   = "encryption standard"
    #[test]
    fn encrypt_decrypt_kat_pinned_k() {
        let db = from_hex("1649AB77A00637BD5E2EFE283FBF353534AA7F7CB89463F208DDBC2920BB0DA0");
        let sk = Sm2PrivateKey::from_bytes(&db).unwrap();
        let pk = sk.public_key();
        let msg = b"encryption standard";

        // Build the ciphertext using the pinned k from the standard via a
        // deterministic single-shot RNG, then check decryption recovers M and
        // that the ciphertext bytes match the published vector.
        struct OneShot(Vec<u8>);
        impl crate::rng::RngCore for OneShot {
            fn next_u32(&mut self) -> u32 {
                unimplemented!()
            }
            fn next_u64(&mut self) -> u64 {
                unimplemented!()
            }
            fn fill_bytes(&mut self, dst: &mut [u8]) {
                dst.copy_from_slice(&self.0[..dst.len()]);
            }
        }
        impl crate::rng::CryptoRng for OneShot {}

        let k = from_hex("4C62EEFD6ECFC2B95B92FD6C3D9575148AFA17425546D49018E5388D49DD7B4F");
        let mut rng = OneShot(k);
        let ct = pk.encrypt(msg, &mut rng).unwrap();

        let expected = from_hex(
            "0411C88AE04CEC1BA554D03D5B5970333A83585826C2A985DE5520D9E934389EFB\
             84B52D344FB21AA8EA38A4940C8332692B8D4DA2393549212EAFDC0F11CA5C9C01\
             37E757931553826A245A0BAEF73E2A693A861C6E93509CDA65C2B97C0AB2EDD76B\
             28B93A4B3765997A3BBC58F998731D0AA2",
        );
        assert_eq!(ct, expected, "SM2 encryption KAT mismatch");

        // Decryption recovers the plaintext.
        let pt = sk.decrypt(&ct).unwrap();
        assert_eq!(pt, msg);
    }

    /// An RNG stuck at all zeros never yields a scalar in `[1, n-1]`; the
    /// fallible operations must fail instead of spinning forever.
    #[test]
    fn stuck_rng_errors_instead_of_hanging() {
        struct ZeroRng;
        impl RngCore for ZeroRng {
            fn next_u32(&mut self) -> u32 {
                0
            }
            fn next_u64(&mut self) -> u64 {
                0
            }
            fn fill_bytes(&mut self, dest: &mut [u8]) {
                dest.fill(0);
            }
        }
        impl CryptoRng for ZeroRng {}

        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-stuck", b"n", &[]);
        let sk = Sm2PrivateKey::generate(&mut rng);
        let pk = sk.public_key();
        assert_eq!(
            sk.sign(b"msg", DEFAULT_ID, &mut ZeroRng).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            sk.sign_prehash(&[1u8; 32], &mut ZeroRng).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            pk.encrypt(b"msg", &mut ZeroRng).unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn kdf_reserves_whole_blocks_and_prefixes_agree() {
        let z = [0x5au8; 64];
        let full = kdf(&z, 96);
        for klen in [0usize, 1, 31, 32, 33, 63, 64, 65, 95, 96] {
            let t = kdf(&z, klen);
            assert_eq!(t.len(), klen);
            // Capacity was reserved once for whole SM3 blocks: no growth.
            assert_eq!(t.capacity(), klen.div_ceil(32) * 32);
            assert_eq!(&t[..], &full[..klen]);
        }
    }

    #[test]
    fn shared_z_is_x_then_y() {
        let x = BoxedUint::from_u64(0x0102);
        let y = BoxedUint::from_u64(0x0304);
        let z = shared_z(&x, &y);
        assert_eq!(&z[30..32], &[0x01, 0x02]);
        assert_eq!(&z[62..64], &[0x03, 0x04]);
        assert!(z[..30].iter().chain(&z[32..62]).all(|&b| b == 0));
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_tamper() {
        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-enc", b"n", &[]);
        let sk = Sm2PrivateKey::generate(&mut rng);
        let pk = sk.public_key();
        let msg = b"the quick brown fox jumps over the lazy dog";
        let mut ct = pk.encrypt(msg, &mut rng).unwrap();
        assert_eq!(sk.decrypt(&ct).unwrap(), msg);

        // Tampering with C2 (last byte) flips a plaintext bit and breaks C3.
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(sk.decrypt(&ct).is_err());
    }

    /// The all-zero key-stream rule (GB/T 32918.4 §7 step B4) must not be
    /// told apart from a `C3` mismatch: whoever submits `C1* ‖ junk ‖ 1 byte`
    /// for someone else's `C1*` would learn whether that ciphertext's first
    /// key-stream byte is zero.
    #[test]
    fn decrypt_zero_key_stream_is_a_plain_verification_failure() {
        let sk = Sm2PrivateKey::from_bytes(&[0x42; 32]).unwrap();
        let pk = sk.public_key();
        let c = CURVE.curve();
        let pb = c.lift_affine(&pk.x, &pk.y);

        // Walk C1 = [i]G, whose shared point is [i]PB, until the first
        // key-stream byte is zero (1/256 per step). `[1]G` has a nonzero one.
        let mut shared = pb.clone();
        let mut i = 1u64;
        let (zero_i, zero_z) = loop {
            let (x, y) = c.to_affine(&shared).unwrap();
            let z = shared_z(&x, &y);
            if kdf(&z, 1)[0] == 0 {
                break (i, z);
            }
            i += 1;
            assert!(i < 1 << 14, "no zero key-stream byte found");
            shared = c.point_add(&shared, &pb);
        };
        assert!(zero_i > 1);

        let ciphertext = |i: u64, c3: &[u8], c2: &[u8]| {
            let (x, y) = c
                .to_affine(&c.mul_generator(&BoxedUint::from_u64(i)))
                .unwrap();
            let mut ct = vec![0x04];
            ct.extend_from_slice(&x.to_be_bytes(32));
            ct.extend_from_slice(&y.to_be_bytes(32));
            ct.extend_from_slice(c3);
            ct.extend_from_slice(c2);
            ct
        };

        // A junk C3: the same error whatever the key stream.
        for i in [1, zero_i] {
            assert_eq!(
                sk.decrypt(&ciphertext(i, &[0; 32], &[0x5a])),
                Err(Error::Verification),
                "i = {i}"
            );
        }

        // The rule itself still holds: a zero key stream (M = C2) is refused
        // even under the C3 that matches it.
        let mut h = Sm3::new();
        h.update(&zero_z[..32]);
        h.update(&[0x5a]);
        h.update(&zero_z[32..]);
        let c3 = h.finalize();
        assert_eq!(
            sk.decrypt(&ciphertext(zero_i, c3.as_ref(), &[0x5a])),
            Err(Error::Verification)
        );
    }

    #[cfg(feature = "der")]
    #[test]
    fn key_encoding_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-der", b"n", &[]);
        let sk = Sm2PrivateKey::generate(&mut rng);

        let pem = sk.to_sec1_pem();
        assert!(pem.starts_with("-----BEGIN EC PRIVATE KEY-----"));
        assert_eq!(
            crate::der::pem_decode(&pem, "EC PRIVATE KEY").unwrap(),
            sk.to_sec1_der()
        );
        let parsed = Sm2PrivateKey::from_sec1_pem(&pem).unwrap();
        assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());

        let spki = sk.public_key().to_spki_der();
        let pk2 = Sm2PublicKey::from_spki_der(&spki).unwrap();
        assert_eq!(pk2.to_sec1(), sk.public_key().to_sec1());

        let sig = sk.sign(b"der", DEFAULT_ID, &mut rng).unwrap();
        let der = sig.to_der();
        assert_eq!(Sm2Signature::from_der(&der).unwrap(), sig);
    }

    /// The SEC1 encoder's output is pinned byte for byte (captured before
    /// its temporaries were made wipe-on-drop).
    #[cfg(feature = "der")]
    #[test]
    fn sec1_encoding_is_pinned() {
        let d: Vec<u8> = (1..=32u8).collect();
        let sk = Sm2PrivateKey::from_bytes(&d).unwrap();
        let want = [
            "30770201010420",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "a00a06082a811ccf5501822da14403420004",
            "46d1086f6e5c938447f05280db707c279a7b459c38f19e4d9a30ad2dadf9f28a",
            "f45fc1dc5b377736b57e97e7e0563ccca24c97f440e1d137e5941d84d2eb43c9",
        ]
        .concat();
        assert_eq!(sk.to_sec1_der(), from_hex(&want));
        // The version must be ecPrivkeyVer1 (30 77 02 01 vv).
        let mut bad = from_hex(&want);
        bad[4] = 2;
        assert_eq!(
            Sm2PrivateKey::from_sec1_der(&bad).err(),
            Some(Error::Malformed)
        );
    }

    /// The SEC1 / SPKI parsers must be as strict as the boxed EC ones: an
    /// embedded `[1]` publicKey belonging to a different scalar, junk after
    /// the curve OID inside `[0]`, and trailing data inside or after either
    /// structure are all rejected — while keys without the optional public
    /// key still load.
    #[cfg(feature = "der")]
    #[test]
    fn sec1_and_spki_parsers_are_strict() {
        use crate::der::{
            encode_bit_string, encode_context, encode_integer, encode_octet_string,
            encode_sequence, oid_tlv,
        };
        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-strict", b"n", &[]);
        let sk = Sm2PrivateKey::generate(&mut rng);
        let other = Sm2PrivateKey::generate(&mut rng);

        // Builds a SEC1 ECPrivateKey with the given `[0]` params body and
        // optional `[1]` public key.
        let sec1 = |params: &[u8], pubkey: Option<&Sm2PrivateKey>| {
            let mut body = encode_integer(&[1]);
            body.extend_from_slice(&encode_octet_string(&sk.to_bytes()));
            body.extend_from_slice(&encode_context(0, params));
            if let Some(k) = pubkey {
                body.extend_from_slice(&encode_context(
                    1,
                    &encode_bit_string(&k.public_key().to_sec1()),
                ));
            }
            encode_sequence(&body)
        };
        let oid = oid_tlv(CURVE.named_curve_oid());

        // Baseline: with and without the optional public key.
        for der in [sec1(&oid, Some(&sk)), sec1(&oid, None)] {
            let k = Sm2PrivateKey::from_sec1_der(&der).unwrap();
            assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1());
        }

        // A public key belonging to a different scalar.
        assert!(Sm2PrivateKey::from_sec1_der(&sec1(&oid, Some(&other))).is_err());

        // Junk after the curve OID inside `[0]`.
        let mut oid_junk = oid.clone();
        oid_junk.extend_from_slice(&[0x05, 0x00]);
        assert!(Sm2PrivateKey::from_sec1_der(&sec1(&oid_junk, None)).is_err());

        // Trailing data inside the SEQUENCE (after `[1]`) and after it.
        let inner = sec1(&oid, Some(&sk));
        // Rebuild the SEQUENCE with an extra NULL element appended (the
        // 2-byte header is `30 len`, the body is short-form).
        let mut body = inner[2..].to_vec();
        body.extend_from_slice(&[0x05, 0x00]);
        assert!(Sm2PrivateKey::from_sec1_der(&encode_sequence(&body)).is_err());
        let mut trailing = sec1(&oid, None);
        trailing.push(0x00);
        assert!(Sm2PrivateKey::from_sec1_der(&trailing).is_err());

        // SPKI: trailing data after the structure.
        let spki = sk.public_key().to_spki_der();
        Sm2PublicKey::from_spki_der(&spki).unwrap();
        let mut spki_trailing = spki.clone();
        spki_trailing.push(0x00);
        assert!(Sm2PublicKey::from_spki_der(&spki_trailing).is_err());

        // The keys this crate emits still load.
        Sm2PrivateKey::from_sec1_der(&sk.to_sec1_der()).unwrap();
    }

    /// An SM2 DER signature with an over-wide `r`/`s` must be rejected at
    /// parse rather than panicking in `enc32` when re-encoded.
    #[cfg(feature = "der")]
    #[test]
    fn oversize_der_signature_rejected_at_parse() {
        use crate::der::{encode_integer, encode_sequence};

        let wide = [0x7fu8; 40];
        let der = encode_sequence(&[encode_integer(&wide), encode_integer(&[1])].concat());
        assert!(matches!(
            Sm2Signature::from_der(&der),
            Err(Error::Malformed)
        ));

        let der2 = encode_sequence(&[encode_integer(&[1]), encode_integer(&wide)].concat());
        assert!(matches!(
            Sm2Signature::from_der(&der2),
            Err(Error::Malformed)
        ));

        // Exactly 32 bytes is fine and round-trips.
        let ok = [0x7fu8; 32];
        let der3 = encode_sequence(&[encode_integer(&ok), encode_integer(&ok)].concat());
        let sig = Sm2Signature::from_der(&der3).unwrap();
        assert_eq!(sig.to_bytes().len(), 64);
        assert_eq!(sig.to_der(), der3);
    }

    /// An identity too long for `ENTLA` is a permanent failure: `sign` must
    /// return an error instead of resampling nonces forever.
    #[test]
    fn sign_rejects_oversize_id() {
        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-long-id", b"n", &[]);
        let sk = Sm2PrivateKey::generate(&mut rng);
        let id = vec![0x41u8; 8192];
        assert!(matches!(
            sk.sign(b"m", &id, &mut rng),
            Err(Error::InvalidInput)
        ));
        // 8191 bytes is the longest legal id and still works.
        let id = vec![0x41u8; 8191];
        let sig = sk.sign(b"m", &id, &mut rng).unwrap();
        sk.public_key().verify(b"m", &sig, &id).unwrap();
    }

    /// `d = n-1` makes `1 + d ≡ 0`, so no signature can ever be produced;
    /// GB/T 32918.1 limits keys to `[1, n-2]` and import must enforce it.
    #[test]
    fn private_key_n_minus_1_rejected() {
        let n = CURVE.curve().order();
        let one = BoxedUint::from_u64(1);
        let n1 = n.sub(&one).to_be_bytes(32);
        assert!(matches!(
            Sm2PrivateKey::from_bytes(&n1),
            Err(Error::InvalidInput)
        ));
        let n2 = n.sub(&BoxedUint::from_u64(2)).to_be_bytes(32);
        let sk = Sm2PrivateKey::from_bytes(&n2).unwrap();
        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-n-2", b"n", &[]);
        let sig = sk.sign(b"m", DEFAULT_ID, &mut rng).unwrap();
        sk.public_key().verify(b"m", &sig, DEFAULT_ID).unwrap();
        assert!(Sm2PrivateKey::from_bytes(&n.to_be_bytes(32)).is_err());
        assert!(Sm2PrivateKey::from_bytes(&[0u8; 32]).is_err());
        #[cfg(feature = "der")]
        {
            use crate::der::{
                encode_context, encode_integer, encode_octet_string, encode_sequence, oid_tlv,
            };
            let der = encode_sequence(
                &[
                    encode_integer(&[1]),
                    encode_octet_string(&n1),
                    encode_context(0, &oid_tlv(CURVE.named_curve_oid())),
                ]
                .concat(),
            );
            assert!(Sm2PrivateKey::from_sec1_der(&der).is_err());
        }
    }

    /// GB/T 32918.4 §7 step B4: an all-zero KDF stream must abort decryption.
    /// The stream is SM3-derived, so it cannot be forced from outside; what is
    /// testable — and what the guard must not break — is that the check does
    /// not fire on the legitimate degenerate case (an empty message, where
    /// `t` is empty and the accumulator is trivially zero), and that normal
    /// messages still round-trip. The zero detection itself is exercised
    /// directly on `kdf`'s output.
    #[test]
    fn kdf_zero_check_does_not_break_valid_ciphertexts() {
        let mut rng = HmacDrbg::<Sha256>::new(b"sm2-kdf-zero", b"n", &[]);
        let sk = Sm2PrivateKey::generate(&mut rng);
        let pk = sk.public_key();

        // Empty message: C2 is empty, so `t` is empty and its all-zero test is
        // vacuously true. `encrypt` used to spin forever retrying here — this
        // is the regression guard for that hang.
        let ct = pk.encrypt(b"", &mut rng).unwrap();
        assert_eq!(sk.decrypt(&ct).unwrap(), b"");

        // Non-empty messages of a few lengths, spanning the 32-byte chunks the
        // KDF emits.
        for len in [1usize, 31, 32, 33, 100] {
            let msg = vec![0xa5u8; len];
            let ct = pk.encrypt(&msg, &mut rng).unwrap();
            assert_eq!(sk.decrypt(&ct).unwrap(), msg);
        }

        // The KDF never produces an all-zero stream for these inputs, which is
        // why the check is a belt-and-braces guard rather than a live path.
        for len in [1usize, 32, 96] {
            let t = kdf(b"some shared secret", len);
            assert_eq!(t.len(), len);
            assert!(t.iter().any(|&b| b != 0), "KDF stream unexpectedly zero");
        }
    }
}
