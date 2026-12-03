//! Finite-field Diffie-Hellman key exchange.
//!
//! [`DhPrivateKey`] / [`DhPublicKey`] perform the classic `g^x mod p`
//! key-agreement protocol on any [`DhGroup`]: a named RFC 3526 group such as
//! [`group14`](super::groups::group14), a custom group built via
//! [`DhGroup::from_custom`](super::groups::DhGroup::from_custom) for RFC 4419
//! SSH group-exchange, or an explicit-subgroup group built via
//! [`DhGroup::from_params`](super::groups::DhGroup::from_params) (RFC 5114,
//! X9.42).
//!
//! The public-key validation and contributory-failure rejection follow
//! standard subgroup-confinement defense (see NIST SP 800-56A §5.6.2.3).

use super::groups::DhGroup;
use crate::bignum::BoxedUint;
use crate::ct::ConstantTimeEq;
use crate::rng::{CryptoRng, RngCore};
use alloc::vec;
use alloc::vec::Vec;

/// Errors from a finite-field DH operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The peer's public value was outside `[2, p - 2]` — i.e. one of
    /// `0`, `1`, `p - 1`, or `≥ p` — or outside the group's prime-order
    /// subgroup (`y^q ≢ 1 (mod p)` on a
    /// [`from_params`](super::groups::DhGroup::from_params) group). These are
    /// small-order or invalid elements that would leak the local exponent,
    /// so the exchange is aborted.
    InvalidPublicKey,
    /// The shared secret was `0` or `1`. This should not occur for a
    /// well-formed peer once [`Error::InvalidPublicKey`] is screened out; if
    /// it does, the peer chose a pathological public value despite passing
    /// the range check (e.g. on a malformed custom group) and the secret
    /// would be guessable.
    ContributoryFailure,
    /// [`DhGroup::from_custom`](super::groups::DhGroup::from_custom) or
    /// [`DhGroup::from_params`](super::groups::DhGroup::from_params) was
    /// called with parameters that fail validation (even `p`, `g` outside
    /// `[2, p - 2]`, a degenerate `priv_bits`, a width out of bounds, a
    /// composite `p` or `q`, `q ∤ p − 1`, or `g^q ≢ 1`).
    InvalidGroup,
    /// A scalar passed to [`DhPrivateKey::from_bytes`] was outside
    /// `[1, p - 1]` (`[1, q - 1]` on a group with an explicit `q`).
    InvalidScalar,
    /// The peer's public key lives on a different group (`p` or `g` differs)
    /// than this private key. Computing `y^x mod p` across groups silently
    /// uses the local prime with a foreign public value, which is not a
    /// Diffie-Hellman exchange at all — and lets a peer that chooses both
    /// halves steer the result.
    GroupMismatch,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidPublicKey => f.write_str("invalid Diffie-Hellman public value"),
            Error::GroupMismatch => f.write_str("Diffie-Hellman peer key is on another group"),
            Error::ContributoryFailure => {
                f.write_str("Diffie-Hellman shared secret failed contributory check")
            }
            Error::InvalidGroup => f.write_str("invalid Diffie-Hellman group parameters"),
            Error::InvalidScalar => f.write_str("Diffie-Hellman private scalar out of range"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// A finite-field DH private exponent on a specific group.
///
/// The exponent `x` is drawn from `[1, 2^priv_bits - 1]` per
/// [`DhGroup::priv_bits`](super::groups::DhGroup) — typically 256 bits for a
/// 2048-bit prime, doubled to 512 for the 6144- and 8192-bit primes. Shorter
/// exponents speed up `g^x mod p` substantially while preserving the
/// effective security level (RFC 7919 §A). On a group with an explicit
/// subgroup order `q` ([`DhGroup::from_params`]) it is uniform in
/// `[1, q - 1]` instead.
///
/// [`DhGroup::from_params`]: super::groups::DhGroup::from_params
#[derive(Clone)]
pub struct DhPrivateKey {
    group: DhGroup,
    x: BoxedUint,
}

/// A finite-field DH public value `y = g^x mod p`.
#[derive(Clone)]
pub struct DhPublicKey {
    group: DhGroup,
    y: BoxedUint,
}

/// The byte-encoded shared secret `g^(x·y) mod p`.
///
/// Encoded big-endian, left-padded with zeros to `(p.bit_len() + 7) / 8`
/// bytes — the fixed-width form TLS 1.3 FFDHE (RFC 8446 §7.4.1) and IKEv2
/// (RFC 7296 §2.14) feed into their key schedules. Two widely used protocols
/// want a *different* encoding of the same integer, and the caller is
/// responsible for converting:
///
/// * **SSH** (RFC 4253 §8, RFC 4419 §3) hashes `K` as an `mpint`: minimal
///   two's-complement, so leading zero bytes must be stripped and a `0x00`
///   prepended when the top bit of the first remaining byte is set.
/// * **TLS 1.2 and earlier** (RFC 5246 §8.1.2) use the value with all
///   leading zero bytes stripped as the pre-master secret.
///
/// Feeding the padded form into either yields a different key from a
/// conforming peer whenever `Z` happens to start with a zero byte (≈ 1 in
/// 256 handshakes), a classic intermittent interop failure.
pub struct SharedSecret {
    bytes: Vec<u8>,
}

impl SharedSecret {
    /// The shared secret as big-endian bytes, left-padded to the group's
    /// prime width.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the shared secret and returns the underlying byte buffer.
    pub fn into_bytes(mut self) -> Vec<u8> {
        // `SharedSecret` implements `Drop`, so the field cannot be moved out
        // directly (E0509). Swap the buffer out with an empty `Vec` and hand
        // it to the caller — the wiping `Drop` then runs over the now-empty
        // `self.bytes`, a no-op, and the caller owns (and must protect) the
        // raw secret.
        core::mem::take(&mut self.bytes)
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        // Best-effort wipe of the raw finite-field shared secret before its
        // heap buffer is freed, with the volatile stores the rest of the
        // crate uses, mirroring the explicit wipe `DhPrivateKey::drop`
        // performs on the exponent `x`. Wipes the spare capacity too.
        crate::zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

impl crate::zeroize::ZeroizeOnDrop for SharedSecret {}

impl DhPrivateKey {
    /// Generates a fresh private exponent of `group.priv_bits()` bits.
    ///
    /// The high bit is forced on so the exponent is guaranteed at least
    /// `priv_bits - 1` bits wide — this prevents a freshly generated value
    /// from coincidentally being 0 or 1 and keeps the modexp running time
    /// stable across keys on the same group.
    ///
    /// On a group with an explicit `q` ([`DhGroup::from_params`]) the
    /// exponent is instead uniform in `[1, q − 1]`, by rejection sampling
    /// over `q`'s width (NIST SP 800-56A Rev 3 §5.6.1.1.4) — an exponent
    /// outside that range only aliases one inside it.
    ///
    /// `rng` must be a cryptographically secure CSPRNG (see [`CryptoRng`]).
    ///
    /// [`DhGroup::from_params`]: super::groups::DhGroup::from_params
    pub fn generate<R: RngCore + CryptoRng>(group: DhGroup, rng: &mut R) -> Self {
        if let Some(q) = &group.q {
            let x = random_below(q, rng);
            return DhPrivateKey { group, x };
        }
        let priv_bits = group.priv_bits;
        let nbytes = priv_bits.div_ceil(8);
        let mut bytes = vec![0u8; nbytes];
        rng.fill_bytes(&mut bytes);
        // Mask off the high byte to `priv_bits` bits, then set the top bit
        // of that range so the exponent has exactly `priv_bits` bits.
        let high_bits = priv_bits - (nbytes - 1) * 8; // 1..=8
        let mask: u8 = if high_bits == 8 {
            0xFF
        } else {
            (1u8 << high_bits) - 1
        };
        bytes[0] &= mask;
        bytes[0] |= 1 << (high_bits - 1);
        let x = BoxedUint::from_be_bytes(&bytes);
        // `bytes` is the private exponent in the clear; wipe it before the
        // `Vec` goes back to the allocator (`x` keeps the only live copy, and
        // `BoxedUint` zeroizes itself on drop).
        crate::zeroize::Zeroize::zeroize(&mut bytes[..]);
        DhPrivateKey { group, x }
    }

    /// Builds a private key from an explicit big-endian scalar.
    ///
    /// Validates `1 ≤ x < p` (`1 ≤ x < q` on a group with an explicit
    /// `q`). This is `priv_bits`-agnostic — passing a shorter or longer
    /// scalar than the group's default size is allowed, for interop with
    /// peers that demand a fixed exponent.
    ///
    /// Input wider than the bound (`q`, else `p`) is accepted only if the
    /// excess leading octets are zero, and they are dropped: the
    /// exponentiation ladder runs over the stored width, so without this a
    /// zero-padded scalar would cost work proportional to its padding.
    pub fn from_bytes(group: DhGroup, bytes: &[u8]) -> Result<Self, Error> {
        let bound = group.q.as_ref().unwrap_or(&group.p);
        // Trim to the bound's octet width by *public* length. The excess
        // prefix is OR-folded without an early exit; a non-zero prefix means
        // `x ≥ bound`, which is rejected below anyway, so the verdict
        // reveals nothing the `Err` does not.
        let width = bound.bit_len().div_ceil(8);
        let excess = bytes.len().saturating_sub(width);
        let (prefix, bytes) = bytes.split_at(excess);
        let prefix_nonzero = prefix.iter().fold(0u8, |acc, &b| acc | b) != 0;
        let x = BoxedUint::from_be_bytes(bytes);
        // One non-short-circuiting range verdict; it is public (the caller
        // sees it as `Ok`/`Err`).
        let too_big = crate::ct::Choice::from((prefix_nonzero | !x.lt(bound)) as u8);
        if (x.ct_is_zero() | too_big).declassify() {
            return Err(Error::InvalidScalar);
        }
        Ok(DhPrivateKey { group, x })
    }

    /// Computes the public value `y = g^x mod p` to send to the peer.
    pub fn public_key(&self) -> DhPublicKey {
        let y = self
            .group
            .mont()
            .pow_bits(self.group.g(), &self.x, self.exp_bits());
        DhPublicKey {
            group: self.group.clone(),
            y,
        }
    }

    /// Computes the shared secret `peer.y ^ x mod p`.
    ///
    /// Rejects:
    /// * `peer.y < 2` or `peer.y ≥ p - 1` — range check: the only values
    ///   outside `[2, p − 2]` are 0, 1, `p - 1` and out-of-range integers,
    ///   the first three being the elements of order 1 and 2. For a **safe
    ///   prime** `p = 2q + 1` (every RFC 3526 / RFC 7919 group, and every
    ///   group [`DhGroup::from_custom`] lets through) this is already the
    ///   complete small-subgroup defense: the multiplicative group has
    ///   order `2q`, so every remaining element has order `q` or `2q` and
    ///   there is no small subgroup to confine `x` into. This is the
    ///   validation NIST SP 800-56A Rev 3 §5.6.2.3.1 prescribes for
    ///   safe-prime groups;
    /// * `peer.y ^ q mod p ∉ {1, p − 1}` where `q = (p − 1) / 2` — a
    ///   consistency check that, by Euler's criterion, can only fail when
    ///   `p` is not prime at all. It costs one full-width exponentiation, is
    ///   skipped for the RFC 3526 groups (published safe primes, where it
    ///   cannot fail), and exists so that a modulus smuggled in through
    ///   [`DhGroup::from_custom_unchecked`] without the primality test still
    ///   cannot silently confine `x` to a subgroup of a composite "prime".
    ///   Note it does **not** protect an unchecked group whose `p` is a
    ///   prime with smooth `(p − 1) / 2`: those callers own that risk. Both
    ///   values are accepted deliberately — `y^q ≡ p − 1` means `y` has
    ///   order `2q` (a generator of the whole group), which is exactly what
    ///   an honest peer with an odd private exponent sends whenever `g` is
    ///   a primitive root, as the RFC 4419 groups in OpenSSH's `moduli`
    ///   file are (`g = 2` with `p ≡ 3 (mod 8)`, or `g = 5`). Insisting on
    ///   `y^q ≡ 1` would reject half of all honest peers on such groups.
    ///   The price is the standard, accepted one: for an order-`2q` peer
    ///   value the shared secret reveals the parity of `x` (one bit of a
    ///   ≥ 256-bit exponent), which does not affect the DLP hardness the
    ///   exchange rests on;
    /// * on a group with an explicit `q` ([`DhGroup::from_params`]):
    ///   `peer.y ^ q mod p ≠ 1` **instead of** the check above — such a `p`
    ///   is not a safe prime, `Z_p^*` has small subgroups besides the
    ///   order-`q` one, and only full subgroup membership keeps a peer from
    ///   learning `x` modulo their orders (NIST SP 800-56A Rev 3
    ///   §5.6.2.3.1). This costs one exponentiation by `q` (not by `p`'s
    ///   width) and is never skipped;
    /// * a resulting shared secret of 0 or 1 — contributory-failure
    ///   rejection per NIST SP 800-56A §5.6.2.3;
    /// * a peer key on a different group ([`Error::GroupMismatch`]) — the
    ///   computation would otherwise use the *local* prime with a foreign
    ///   public value, which is not an exchange with that peer. A stated
    ///   `q` is part of the group, so the same `(p, g)` with and without one
    ///   counts as a mismatch.
    ///
    /// [`DhGroup::from_params`]: super::groups::DhGroup::from_params
    pub fn shared_secret(&self, peer: &DhPublicKey) -> Result<SharedSecret, Error> {
        // Both keys must live on the same group: `p`, `g` and any stated `q`
        // are what define it (the private-exponent budget is a local policy
        // knob, and an honest peer may legitimately have chosen a different
        // one).
        if self.group.p() != peer.group.p()
            || self.group.g() != peer.group.g()
            || self.group.q != peer.group.q
        {
            return Err(Error::GroupMismatch);
        }
        let p = self.group.p();
        // [2, p - 2]  ⇔  y ≥ 2 AND y < p - 1.
        let two = BoxedUint::from_u64(2);
        let p_minus_one = p.sub(&BoxedUint::from_u64(1));
        if peer.y.lt(&two) || !peer.y.lt(&p_minus_one) {
            return Err(Error::InvalidPublicKey);
        }

        let m = self.group.mont();

        // peer.y ^ q mod p ∈ {1, p − 1}, q = (p − 1) / 2. For a safe prime
        // this holds for every y in [2, p − 2] (order q → 1, order 2q →
        // p − 1) and the range check above is the whole subgroup defense;
        // only a composite modulus from `from_custom_unchecked` can fail
        // here. Accepting p − 1 (order-2q peer values) is what keeps
        // primitive-root generators — the RFC 4419 / OpenSSH `moduli`
        // groups — interoperable; see the doc comment.
        //
        // The RFC 3526 groups' `p` is a published safe prime, for which the
        // check cannot fail, so it is skipped there; custom groups (whose
        // validation, if any, rests on public Miller-Rabin bases) keep it.
        // `y` and `q` are both public, so the variable-time ladder is fine.
        let one = BoxedUint::from_u64(1);
        if let Some(q) = &self.group.q {
            // Explicit subgroup: y must have order exactly q (y ≠ 1 is
            // already excluded above). Public inputs, variable-time ladder.
            if m.pow_public(&peer.y, q) != one {
                return Err(Error::InvalidPublicKey);
            }
        } else if !self.group.known_safe_prime {
            let q = p_minus_one.shr_bits(1);
            let y_to_q = m.pow_public(&peer.y, &q);
            if !bool::from(y_to_q.ct_eq(&one) | y_to_q.ct_eq(&p_minus_one)) {
                return Err(Error::InvalidPublicKey);
            }
        }

        let z = m.pow_bits(&peer.y, &self.x, self.exp_bits());

        // Contributory-failure rejection: z != 0 and z != 1. Use ct_eq for
        // consistency with the rest of the codebase even though z is no
        // longer secret-input by the time it gets here.
        let zero_eq = z.ct_eq(&BoxedUint::from_u64(0));
        let one_eq = z.ct_eq(&one);
        // Public: `z ∈ {0, 1}` iff the (public) peer value is degenerate.
        if (zero_eq | one_eq).declassify() {
            return Err(Error::ContributoryFailure);
        }

        let bytes = z.to_be_bytes(self.group.byte_size());
        Ok(SharedSecret { bytes })
    }

    /// The group this key lives on.
    pub fn group(&self) -> &DhGroup {
        &self.group
    }

    /// Public bound on the bit length of `x` for the exponentiation ladder:
    /// its storage width. That is fixed by how the key was made — `priv_bits`
    /// rounded up to a limb by [`generate`](Self::generate), the input length
    /// for [`from_bytes`](Self::from_bytes) (capped at the width of `q`, else
    /// `p`) — never by the value, so a
    /// 256-bit exponent on group14 runs a 256-bit ladder instead of being
    /// padded to the 2048-bit width of `p`.
    fn exp_bits(&self) -> usize {
        64 * self.x.limbs()
    }

    /// The raw private scalar as big-endian bytes, left-padded to the
    /// group's prime width. Exposed mainly for fixture tests and
    /// PKCS#3 / SSH key serialization; treat it as secret.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.x.to_be_bytes(self.group.byte_size())
    }
}

/// Uniform in `[1, q − 1]` by rejection sampling over `q`'s bit width (the
/// draw is masked to that width, so each attempt succeeds with probability
/// above one half).
fn random_below<R: RngCore + CryptoRng>(q: &BoxedUint, rng: &mut R) -> BoxedUint {
    let qlen = q.bit_len().div_ceil(8);
    let keep = ((q.bit_len() - 1) % 8) + 1;
    let mask = if keep == 8 { 0xff } else { (1u8 << keep) - 1 };
    loop {
        let mut buf = vec![0u8; qlen];
        rng.fill_bytes(&mut buf);
        buf[0] &= mask;
        let candidate = BoxedUint::from_be_bytes(&buf);
        crate::zeroize::Zeroize::zeroize(&mut buf[..]);
        // Declassified (Valgrind harness): only the rejection count is
        // observable, and it is independent of the accepted value.
        if (!candidate.ct_is_zero() & candidate.reduce(q).ct_eq(&candidate)).declassify() {
            return candidate;
        }
    }
}

impl Drop for DhPrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of the secret exponent `x` before its heap-backing
        // `Vec` is freed. `BoxedUint` already zeroizes on its own `Drop`, so
        // this is belt-and-suspenders, but it mirrors the explicit convention
        // used by every EC private-key type (e.g. `BoxedEcdsaPrivateKey`,
        // `BoxedEcdhPrivateKey` in `ec/boxed.rs`).
        self.x.zeroize();
    }
}

impl DhPublicKey {
    /// `y` as big-endian bytes, left-padded to the group's prime byte width.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.y.to_be_bytes(self.group.byte_size())
    }

    /// Builds a public key from big-endian bytes.
    ///
    /// Validates `2 ≤ y < p - 1` (subgroup-confinement check). Values of
    /// `0`, `1`, `p - 1`, and `≥ p` are tiny-order or out-of-range and
    /// rejected with [`Error::InvalidPublicKey`]. The exponentiation-based
    /// half of the validation (`y^q ≡ 1` on an explicit-subgroup group) is
    /// left to [`DhPrivateKey::shared_secret`], which runs it on every use.
    pub fn from_bytes(group: DhGroup, bytes: &[u8]) -> Result<Self, Error> {
        let y = BoxedUint::from_be_bytes(bytes);
        let two = BoxedUint::from_u64(2);
        let p_minus_one = group.p().sub(&BoxedUint::from_u64(1));
        if y.lt(&two) || !y.lt(&p_minus_one) {
            return Err(Error::InvalidPublicKey);
        }
        Ok(DhPublicKey { group, y })
    }

    /// The group this key lives on.
    pub fn group(&self) -> &DhGroup {
        &self.group
    }

    /// The public value as a [`BoxedUint`] reference.
    pub fn y(&self) -> &BoxedUint {
        &self.y
    }
}

#[cfg(test)]
mod tests {
    use super::super::groups::{DhGroup, group14, group15, group16};
    use super::*;
    use crate::bignum::BoxedMontModulus;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    /// A peer key from another group must be refused, not silently
    /// exponentiated with the local prime — including through the `key`
    /// facade, whose `agree` had no group check at all.
    #[test]
    fn shared_secret_rejects_cross_group_peer() {
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-cross-group", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group14(), &mut rng);
        let bob = DhPrivateKey::generate(group15(), &mut rng);
        assert!(matches!(
            alice.shared_secret(&bob.public_key()),
            Err(Error::GroupMismatch)
        ));
        assert!(matches!(
            bob.shared_secret(&alice.public_key()),
            Err(Error::GroupMismatch)
        ));
        // Same group still works.
        let carol = DhPrivateKey::generate(group14(), &mut rng);
        assert!(alice.shared_secret(&carol.public_key()).is_ok());
    }

    /// RFC 7919 groups against OpenSSL 3.5 as a differential oracle
    /// (`testdata/rfc7919_ffdhe.txt` `kat` lines: an OpenSSL private key
    /// `x_a`, an OpenSSL peer public value `y_b`, and the shared secret
    /// OpenSSL derived with `dh_pad:1`, i.e. the fixed-width TLS 1.3 form).
    #[test]
    fn ffdhe_shared_secret_matches_openssl() {
        use super::super::groups::{ffdhe2048, ffdhe3072, ffdhe4096};
        use crate::test_util::from_hex_vec;
        const DATA: &str = include_str!("../../testdata/rfc7919_ffdhe.txt");
        let mut seen = 0;
        for line in DATA.lines().filter(|l| l.starts_with("kat ")) {
            let f: Vec<&str> = line.split_whitespace().collect();
            let group = match f[1] {
                "ffdhe2048" => ffdhe2048(),
                "ffdhe3072" => ffdhe3072(),
                "ffdhe4096" => ffdhe4096(),
                other => panic!("unexpected group {other}"),
            };
            let x = DhPrivateKey::from_bytes(group.clone(), &from_hex_vec(f[2])).unwrap();
            let y = DhPublicKey::from_bytes(group.clone(), &from_hex_vec(f[3])).unwrap();
            let z = x.shared_secret(&y).unwrap();
            assert_eq!(z.as_bytes(), from_hex_vec(f[4]).as_slice(), "{}", f[1]);
            assert_eq!(z.as_bytes().len(), group.byte_size());
            seen += 1;
        }
        assert_eq!(seen, 3);
    }

    #[test]
    fn group14_keyx_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-group14", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group14(), &mut rng);
        let bob = DhPrivateKey::generate(group14(), &mut rng);

        let a_shared = alice.shared_secret(&bob.public_key()).unwrap();
        let b_shared = bob.shared_secret(&alice.public_key()).unwrap();
        assert_eq!(a_shared.as_bytes(), b_shared.as_bytes());
        assert_eq!(a_shared.as_bytes().len(), 256);
        // Must not be trivially zero/all-zero.
        assert!(a_shared.as_bytes().iter().any(|&b| b != 0));
    }

    #[test]
    fn group15_keyx_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-group15", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group15(), &mut rng);
        let bob = DhPrivateKey::generate(group15(), &mut rng);

        let a_shared = alice.shared_secret(&bob.public_key()).unwrap();
        let b_shared = bob.shared_secret(&alice.public_key()).unwrap();
        assert_eq!(a_shared.as_bytes(), b_shared.as_bytes());
        assert_eq!(a_shared.as_bytes().len(), 384);
    }

    #[test]
    fn group16_keyx_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-group16", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group16(), &mut rng);
        let bob = DhPrivateKey::generate(group16(), &mut rng);

        let a_shared = alice.shared_secret(&bob.public_key()).unwrap();
        let b_shared = bob.shared_secret(&alice.public_key()).unwrap();
        assert_eq!(a_shared.as_bytes(), b_shared.as_bytes());
        assert_eq!(a_shared.as_bytes().len(), 512);
    }

    /// 8192-bit group18 round-trip. Excluded from the default test run
    /// because the four 512-bit modexps over the 8192-bit modulus take
    /// ~10s in a debug build; run with `cargo test --release -- --ignored`.
    #[test]
    #[ignore]
    fn group18_keyx_roundtrip() {
        use super::super::groups::{group17, group18};
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-group17-18", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group17(), &mut rng);
        let bob = DhPrivateKey::generate(group17(), &mut rng);
        let a = alice.shared_secret(&bob.public_key()).unwrap();
        let b = bob.shared_secret(&alice.public_key()).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_eq!(a.as_bytes().len(), 768);

        let alice = DhPrivateKey::generate(group18(), &mut rng);
        let bob = DhPrivateKey::generate(group18(), &mut rng);
        let a = alice.shared_secret(&bob.public_key()).unwrap();
        let b = bob.shared_secret(&alice.public_key()).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_eq!(a.as_bytes().len(), 1024);
    }

    fn expect_invalid_pub(r: Result<DhPublicKey, Error>) {
        match r {
            Err(Error::InvalidPublicKey) => {}
            Err(other) => panic!("expected InvalidPublicKey, got {other:?}"),
            Ok(_) => panic!("expected InvalidPublicKey, got Ok"),
        }
    }

    fn expect_invalid_scalar(r: Result<DhPrivateKey, Error>) {
        match r {
            Err(Error::InvalidScalar) => {}
            Err(other) => panic!("expected InvalidScalar, got {other:?}"),
            Ok(_) => panic!("expected InvalidScalar, got Ok"),
        }
    }

    #[test]
    fn rejects_invalid_public_key_zero() {
        let buf = vec![0u8; 256];
        expect_invalid_pub(DhPublicKey::from_bytes(group14(), &buf));
    }

    #[test]
    fn rejects_invalid_public_key_one() {
        let mut buf = vec![0u8; 256];
        buf[255] = 1;
        expect_invalid_pub(DhPublicKey::from_bytes(group14(), &buf));
    }

    #[test]
    fn rejects_invalid_public_key_p_minus_one() {
        let g = group14();
        let pm1 = g.p().sub(&BoxedUint::from_u64(1));
        let buf = pm1.to_be_bytes(256);
        expect_invalid_pub(DhPublicKey::from_bytes(g, &buf));
    }

    #[test]
    fn rejects_invalid_public_key_ge_p() {
        // p itself.
        let buf = group14().p().to_be_bytes(256);
        expect_invalid_pub(DhPublicKey::from_bytes(group14(), &buf));
        // p + 1 — extend by one byte so it parses as a larger value.
        let mut extended = vec![0u8; 257];
        extended[1..].copy_from_slice(&buf);
        let plus_one = BoxedUint::from_be_bytes(&extended).add(&BoxedUint::from_u64(1));
        let plus_one_bytes = plus_one.to_be_bytes(257);
        expect_invalid_pub(DhPublicKey::from_bytes(group14(), &plus_one_bytes));
    }

    #[test]
    fn from_bytes_round_trip_public_key() {
        // A valid `y = g^x mod p` for some small x must survive
        // to_bytes / from_bytes.
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-roundtrip", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group14(), &mut rng);
        let pk = alice.public_key();
        let bytes = pk.to_bytes();
        let pk2 = DhPublicKey::from_bytes(group14(), &bytes).unwrap();
        assert_eq!(pk.to_bytes(), pk2.to_bytes());
    }

    #[test]
    fn group_exchange_custom_group() {
        // Use group14's (p, g) as a "custom" group to exercise the
        // from_custom code path without standing up a separately-validated
        // prime.
        let p = group14().p().clone();
        let g = group14().g().clone();
        let custom = DhGroup::from_custom(p, g, 256).expect("from_custom accepts group14 (p, g)");
        assert_eq!(custom.name(), "custom");
        assert_eq!(custom.bit_size(), 2048);

        let mut rng = HmacDrbg::<Sha256>::new(b"dh-custom", b"nonce", &[]);
        let alice = DhPrivateKey::generate(custom.clone(), &mut rng);
        let bob = DhPrivateKey::generate(custom, &mut rng);
        let a = alice.shared_secret(&bob.public_key()).unwrap();
        let b = bob.shared_secret(&alice.public_key()).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn from_bytes_rejects_out_of_range_scalar() {
        // x = 0
        let buf = vec![0u8; 256];
        expect_invalid_scalar(DhPrivateKey::from_bytes(group14(), &buf));
        // x = p
        let buf = group14().p().to_be_bytes(256);
        expect_invalid_scalar(DhPrivateKey::from_bytes(group14(), &buf));
        // x = 1 is valid.
        let mut buf = vec![0u8; 256];
        buf[255] = 1;
        assert!(DhPrivateKey::from_bytes(group14(), &buf).is_ok());
    }

    /// RSADH-4: a zero-padded scalar is trimmed to the bound's width, so the
    /// ladder length (`exp_bits`) cannot be inflated by padding; a non-zero
    /// byte in the excess prefix is still out of range.
    #[test]
    fn from_bytes_trims_zero_padding_to_bound_width() {
        let p_len = group14().byte_size();
        let mut padded = vec![0u8; 64 * 1024];
        let last = padded.len() - 1;
        padded[last] = 7;
        let sk = DhPrivateKey::from_bytes(group14(), &padded).unwrap();
        assert!(sk.exp_bits() <= 8 * p_len);
        let short = DhPrivateKey::from_bytes(group14(), &[7]).unwrap();
        assert_eq!(sk.public_key().to_bytes(), short.public_key().to_bytes());
        // Non-zero byte in the excess prefix → out of range.
        padded[0] = 1;
        expect_invalid_scalar(DhPrivateKey::from_bytes(group14(), &padded));
        // Exactly p's width (what `to_bytes` produces) still round-trips.
        let rt = DhPrivateKey::from_bytes(group14(), &sk.to_bytes()).unwrap();
        assert_eq!(rt.public_key().to_bytes(), short.public_key().to_bytes());
    }

    /// `into_bytes` must still hand back exactly the same secret it held,
    /// proving the wiping `Drop` (which forbids a direct field move) didn't
    /// change the consuming accessor's output.
    #[test]
    fn shared_secret_into_bytes_preserves_value() {
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-into-bytes", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group14(), &mut rng);
        let bob = DhPrivateKey::generate(group14(), &mut rng);
        let shared = alice.shared_secret(&bob.public_key()).unwrap();
        let expected = shared.as_bytes().to_vec();
        let owned = shared.into_bytes();
        assert_eq!(owned, expected);
        assert_eq!(owned.len(), 256);
    }

    #[test]
    fn shared_secret_byte_length_matches_prime() {
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-len", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group14(), &mut rng);
        let bob = DhPrivateKey::generate(group14(), &mut rng);
        let s = alice.shared_secret(&bob.public_key()).unwrap();
        assert_eq!(s.as_bytes().len(), group14().p().bit_len().div_ceil(8));
    }

    /// DH-1 / BN-1 (subgroup check semantics on an unchecked group): `p = 7`
    /// is a safe prime (`q = 3`). The multiplicative group has order 6;
    /// `6 = p − 1` (order 2) is filtered by the range check, `2` and `4`
    /// have order 3 (`2^3 mod 7 = 1`) and `3`, `5` have order 6 —
    /// generators, with `5^3 mod 7 = 6 = p − 1`. Both kinds are honest
    /// public values (an odd exponent on a primitive-root generator yields
    /// an order-6 value), so both must be accepted.
    #[test]
    fn shared_secret_accepts_order_q_and_order_2q_elements() {
        let p = BoxedUint::from_u64(7);
        let g = BoxedUint::from_u64(3); // primitive root mod 7.
        let group = DhGroup::from_custom_unchecked(p, g, 2).unwrap();
        let alice = DhPrivateKey::from_bytes(group.clone(), &[2u8]).unwrap();
        // `5`: order 6, `5^q = 5^3 ≡ 6 = p − 1`. Accepted.
        let order_2q = DhPublicKey {
            group: group.clone(),
            y: BoxedUint::from_u64(5),
        };
        // 5^2 mod 7 = 4.
        assert_eq!(
            alice.shared_secret(&order_2q).unwrap().as_bytes(),
            &[4u8],
            "order-2q peer value (y^q = p − 1) must be accepted"
        );
        // `2`: order 3, `2^3 ≡ 1`. Accepted; 2^2 mod 7 = 4.
        let order_q = DhPublicKey {
            group,
            y: BoxedUint::from_u64(2),
        };
        assert_eq!(alice.shared_secret(&order_q).unwrap().as_bytes(), &[4u8]);
    }

    /// The `y^q ∈ {1, p − 1}` check is exactly the condition every element
    /// of a prime field satisfies (Euler's criterion), so the only thing it
    /// can reject is a value on a **composite** modulus that
    /// `from_custom_unchecked` let through: `p = 15` (`q = 7`), `y = 2`:
    /// `2^7 mod 15 = 128 mod 15 = 8 ∉ {1, 14}`.
    #[test]
    fn shared_secret_rejects_element_of_composite_modulus() {
        let p = BoxedUint::from_u64(15);
        let group = DhGroup::from_custom_unchecked(p, BoxedUint::from_u64(4), 2).unwrap();
        let alice = DhPrivateKey::from_bytes(group.clone(), &[3u8]).unwrap();
        let peer = DhPublicKey {
            group,
            y: BoxedUint::from_u64(2),
        };
        assert!(
            matches!(alice.shared_secret(&peer), Err(Error::InvalidPublicKey)),
            "y^q ∉ {{1, p − 1}} must be rejected"
        );
    }

    /// BN-1: a primitive-root generator (the RFC 4419 / OpenSSH `moduli`
    /// shape) must interoperate for *every* private exponent, odd ones
    /// included — with the old `y^q == 1` rule every odd `x` produced a
    /// rejected public value. `p = 23` (`q = 11`), `g = 5`:
    /// `5^11 mod 23 = 22 = p − 1`, so 5 is a quadratic non-residue and a
    /// primitive root. All `x ∈ 1..=10` on both sides must succeed and
    /// agree.
    #[test]
    fn primitive_root_generator_interoperates_for_all_exponents() {
        let p = BoxedUint::from_u64(23);
        let g = BoxedUint::from_u64(5);
        let m = BoxedMontModulus::new(&p);
        assert_eq!(
            m.pow(&g, &BoxedUint::from_u64(11)),
            BoxedUint::from_u64(22),
            "5 must be a primitive root mod 23"
        );
        let group = DhGroup::from_custom_unchecked(p, g, 4).unwrap();
        for xa in 1u8..=10 {
            let alice = DhPrivateKey::from_bytes(group.clone(), &[xa]).unwrap();
            let a_pub = alice.public_key();
            for xb in 1u8..=10 {
                let bob = DhPrivateKey::from_bytes(group.clone(), &[xb]).unwrap();
                let b_pub = bob.public_key();
                let a = alice
                    .shared_secret(&b_pub)
                    .unwrap_or_else(|e| panic!("alice x={xa}, bob x={xb}: {e:?}"));
                let b = bob
                    .shared_secret(&a_pub)
                    .unwrap_or_else(|e| panic!("bob x={xb}, alice x={xa}: {e:?}"));
                assert_eq!(a.as_bytes(), b.as_bytes(), "x_a={xa} x_b={xb}");
                // 5^(xa·xb) mod 23 by hand.
                let mut expected = 1u64;
                for _ in 0..(xa as u64 * xb as u64) {
                    expected = expected * 5 % 23;
                }
                assert_eq!(a.as_bytes(), &[expected as u8]);
            }
        }
    }

    /// BN-1 at production size: group14's modulus with a quadratic
    /// non-residue generator (`p − 2 ≡ −2`; `−1` is a non-residue for
    /// `p ≡ 3 mod 4` and `2` a residue for `p ≡ 7 mod 8`) round-trips with
    /// odd private exponents on both sides, i.e. with both public values of
    /// order `2q`.
    #[test]
    fn qnr_generator_on_group14_modulus_round_trips() {
        let p = group14().p().clone();
        let one = BoxedUint::from_u64(1);
        let g = p.sub(&BoxedUint::from_u64(2));
        let q = p.sub(&one).shr_bits(1);
        let m = BoxedMontModulus::new(&p);
        assert_eq!(m.pow(&g, &q), p.sub(&one), "p − 2 must be a QNR");
        let group = DhGroup::from_custom_unchecked(p, g, 256).unwrap();

        let mut xa = vec![0u8; 32];
        xa[31] = 0x0f; // 15: odd
        let mut xb = vec![0u8; 32];
        xb[0] = 0x80;
        xb[31] = 0x01; // 2^255 + 1: odd
        let alice = DhPrivateKey::from_bytes(group.clone(), &xa).unwrap();
        let bob = DhPrivateKey::from_bytes(group, &xb).unwrap();
        let a_pub = alice.public_key();
        let b_pub = bob.public_key();
        // Both public values have order 2q.
        assert_eq!(m.pow(a_pub.y(), &q), group14().p().sub(&one));
        assert_eq!(m.pow(b_pub.y(), &q), group14().p().sub(&one));
        let a = alice.shared_secret(&b_pub).expect("order-2q peer value");
        let b = bob.shared_secret(&a_pub).expect("order-2q peer value");
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_eq!(a.as_bytes().len(), 256);
    }

    /// All five RFC 3526 named groups are safe primes, so every well-formed
    /// peer-generated public value lies inside the order-`q` subgroup and
    /// the new confinement check is invisible to honest exchanges.
    #[test]
    fn shared_secret_subgroup_check_passes_on_named_group14() {
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-subgroup-honest", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group14(), &mut rng);
        let bob = DhPrivateKey::generate(group14(), &mut rng);
        let a = alice.shared_secret(&bob.public_key()).unwrap();
        let b = bob.shared_secret(&alice.public_key()).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn known_small_dh_via_custom_group() {
        // A tiny safe-prime group exercises the full pipeline against
        // hand-computable values. p = 23 = 2 * 11 + 1 (11 is prime), g = 2
        // is a quadratic residue mod 23 and so generates the order-11
        // subgroup. Use priv_bits = 4 so the random exponent fits in
        // [1, 15].
        let p = BoxedUint::from_u64(23);
        let g = BoxedUint::from_u64(2);
        // Bypass the MIN_CUSTOM_GROUP_BITS gate — this toy group only exists
        // to exercise the maths against hand-computable values; production
        // callers always go through `from_custom`.
        let group = DhGroup::from_custom_unchecked(p.clone(), g.clone(), 4).unwrap();

        // x_alice = 6, y_alice = 2^6 mod 23 = 64 mod 23 = 18.
        let mut a_buf = vec![0u8];
        a_buf[0] = 6;
        let alice = DhPrivateKey::from_bytes(group.clone(), &a_buf).unwrap();
        let a_pub = alice.public_key();
        assert_eq!(a_pub.y(), &BoxedUint::from_u64(18));

        // x_bob = 9, y_bob = 2^9 mod 23 = 512 mod 23 = 6.
        let mut b_buf = vec![0u8];
        b_buf[0] = 9;
        let bob = DhPrivateKey::from_bytes(group, &b_buf).unwrap();
        let b_pub = bob.public_key();
        assert_eq!(b_pub.y(), &BoxedUint::from_u64(6));

        // Shared = 2^(6*9) mod 23 = 2^54 mod 23. Since 2^11 ≡ 1 mod 23,
        // 2^54 = 2^(4*11 + 10) = 2^10 = 1024 mod 23 = 1024 - 44*23 = 12.
        let a_shared = alice.shared_secret(&b_pub).unwrap();
        let b_shared = bob.shared_secret(&a_pub).unwrap();
        assert_eq!(a_shared.as_bytes(), b_shared.as_bytes());
        // p byte-length is 1.
        assert_eq!(a_shared.as_bytes(), &[12u8]);
    }

    /// RFC 5114 groups: agreement round-trips, private keys land in
    /// `[1, q - 1]`, and public values in the order-`q` subgroup.
    #[test]
    fn rfc5114_groups_agree() {
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-rfc5114", b"nonce", &[]);
        for group in super::super::groups::rfc5114::groups() {
            let q = group.q().unwrap().clone();
            let alice = DhPrivateKey::generate(group.clone(), &mut rng);
            let bob = DhPrivateKey::generate(group.clone(), &mut rng);
            for k in [&alice, &bob] {
                assert!(!k.x.is_zero() && k.x.lt(&q));
                let y = k.public_key();
                assert_eq!(group.mont().pow_public(y.y(), &q), BoxedUint::from_u64(1));
            }
            let a = alice.shared_secret(&bob.public_key()).unwrap();
            let b = bob.shared_secret(&alice.public_key()).unwrap();
            assert_eq!(a.as_bytes(), b.as_bytes());
            assert_eq!(a.as_bytes().len(), group.byte_size());
            // The wire form round-trips.
            let bob_pub = DhPublicKey::from_bytes(group, &bob.public_key().to_bytes()).unwrap();
            assert_eq!(
                alice.shared_secret(&bob_pub).unwrap().as_bytes(),
                a.as_bytes()
            );
        }
    }

    /// On an explicit-subgroup group a peer value in `[2, p - 2]` but
    /// outside the order-`q` subgroup must be refused: the safe-prime
    /// `y^((p-1)/2)` test would let it through.
    #[test]
    fn rfc5114_rejects_peer_outside_subgroup() {
        let [group, ..] = super::super::groups::rfc5114::groups();
        let q = group.q().unwrap().clone();
        let one = BoxedUint::from_u64(1);
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-rfc5114-bad-peer", b"nonce", &[]);
        let alice = DhPrivateKey::generate(group.clone(), &mut rng);
        let honest = DhPrivateKey::generate(group.clone(), &mut rng).public_key();
        let m = group.mont();
        // 2 is in range but (checked) not of order q; so is an honest value
        // times 2.
        let two = BoxedUint::from_u64(2);
        let shifted = m.mul_mod(honest.y(), &two);
        for y in [two, shifted] {
            assert_ne!(m.pow_public(&y, &q), one);
            let peer = DhPublicKey::from_bytes(group.clone(), &y.to_be_bytes(group.byte_size()))
                .expect("in range");
            assert!(matches!(
                alice.shared_secret(&peer),
                Err(Error::InvalidPublicKey)
            ));
        }
        // The range check still applies.
        let pm1 = group.p().sub(&one).to_be_bytes(group.byte_size());
        expect_invalid_pub(DhPublicKey::from_bytes(group.clone(), &pm1));
        // And an honest value is accepted.
        assert!(alice.shared_secret(&honest).is_ok());
    }

    #[test]
    fn rfc5114_private_scalar_range_and_group_identity() {
        let [group, ..] = super::super::groups::rfc5114::groups();
        let q = group.q().unwrap().clone();
        let one = BoxedUint::from_u64(1);
        // x in [1, q - 1]: q itself is refused.
        expect_invalid_scalar(DhPrivateKey::from_bytes(group.clone(), &q.to_be_bytes(20)));
        let q_minus_1 = q.sub(&one).to_be_bytes(20);
        let alice = DhPrivateKey::from_bytes(group.clone(), &q_minus_1).unwrap();
        // The same (p, g) without q is a different group.
        let no_q =
            DhGroup::from_custom_unchecked(group.p().clone(), group.g().clone(), 160).unwrap();
        let mut rng = HmacDrbg::<Sha256>::new(b"dh-rfc5114-identity", b"nonce", &[]);
        let bob = DhPrivateKey::generate(no_q, &mut rng);
        assert!(matches!(
            alice.shared_secret(&bob.public_key()),
            Err(Error::GroupMismatch)
        ));
        assert!(matches!(
            bob.shared_secret(&alice.public_key()),
            Err(Error::GroupMismatch)
        ));
    }
}
