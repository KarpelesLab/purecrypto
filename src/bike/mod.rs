//! BIKE — Bit Flipping Key Encapsulation, the QC-MDPC code-based KEM of
//! the NIST post-quantum process (round 4), in its three parameter sets:
//!
//!  - [`BikeL1`] / [`BikeL1DecapsKey`] / [`BikeL1EncapsKey`] / [`BikeL1Ciphertext`] (NIST level 1)
//!  - [`BikeL3`] / [`BikeL3DecapsKey`] / [`BikeL3EncapsKey`] / [`BikeL3Ciphertext`] (NIST level 3)
//!  - [`BikeL5`] / [`BikeL5DecapsKey`] / [`BikeL5EncapsKey`] / [`BikeL5Ciphertext`] (NIST level 5)
//!
//! This follows **BIKE specification version 5.2, released 2024-10-10**
//! (`BIKE_Spec.2024.10.10.1.pdf`, bikesuite.org), the latest revision: the
//! encapsulation error is `H(m, μ)` with `μ` the first 256 bits of the
//! public key (multi-target protection), constant-weight words come from the
//! Fisher–Yates sampler `FY-CWW` over SHAKE256 (uniform with rejection for
//! keys, fixed-time for errors), `L` and `K` are SHA3-384 truncated to 256
//! bits, and the decoder is BIKE-Flip with `NbIter = 7` and the specified
//! threshold schedule. Keys, ciphertexts and shared secrets are
//! byte-for-byte those of the official KAT files
//! (`KAT.2024.10.10.1.zip`).
//!
//! | Set | r | w = 2d | t | public key | secret key | ciphertext |
//! |-----|---|--------|---|-----------:|-----------:|-----------:|
//! | L1  | 12 323 | 142 | 134 | 1 541 B | 3 146 B | 1 573 B |
//! | L3  | 24 659 | 206 | 199 | 3 083 B | 6 230 B | 3 115 B |
//! | L5  | 40 973 | 274 | 264 | 5 122 B | 10 308 B | 5 154 B |
//!
//! The shared secret is 32 bytes for every set.
//!
//! The earlier **v5.1** (2022-10-10, the round-4 submission) is available
//! in the [`v51`] submodule, with the same type names.
//!
//! # v5.1 and v5.2
//!
//! The two revisions share the parameters `(r, w, t)`, the ring encoding,
//! the hashes `L` and `K`, the shape of the ciphertext and the public key,
//! but are **not interoperable**. Comparing the reference implementations
//! of the round-4 package (`Reference_Implementation.2022.10.04.1`) and of
//! v5.2 (`Reference_Implementation.2024.10.10.1`), they differ in exactly:
//!
//! | | v5.1 | v5.2 |
//! |-|------|------|
//! | `H` (encaps error) | FY-CWW seeded by `m` | FY-CWW seeded by `m ‖ μ`, `μ` = first 32 bytes of `h` |
//! | `h0`, `h1` sampler | fixed-time `randint` (spec Algorithm 3) | uniform `randint` (rejection) |
//! | secret key | `h0 ‖ h1 ‖ σ` (3 114 / 6 198 / 10 276 B) | `h0 ‖ h1 ‖ μ ‖ σ` (3 146 / 6 230 / 10 308 B) |
//! | recommended decoder | BGF, `NbIter = 5`, `τ = 3` | BIKE-Flip, `NbIter = 7` |
//!
//! The decoder is not part of the wire format (v5.1 §4.2.1: "the choice of
//! a different decoder ... does not affect interoperability"; any decoder
//! that succeeds returns the unique error vector of weight `t`), so both
//! revisions here run the same constant-time BIKE-Flip decoder with the
//! v5.2 thresholds, which depend only on `(r, w, t)`. That decoder's DFR is
//! the one v5.2 analyses, lower than BGF's; the v5.1 KATs (whose honest
//! ciphertexts all decode) are reproduced with it.
//!
//! # Constant time
//!
//! Everything that touches secret data runs in time independent of it:
//! ring multiplication (Karatsuba over carry-less 64-bit products, PCLMULQDQ
//! on x86_64 when present), Itoh–Tsujii inversion (multiplications and
//! fixed bit permutations), the sampler's membership tests and bit-vector
//! construction, a fixed number of decoder iterations with bit-sliced
//! counters, barrel-shift rotations and masked threshold arithmetic, and
//! the implicit-rejection select in decapsulation. The one variable-time
//! step is the rejection loop of the v5.2 *key* sampler, which the
//! specification permits (its input is fresh randomness, §2.4); the v5.1
//! key sampler has no rejection.
//!
//! A decoding failure — rare for honest ciphertexts (DFR ≈ 2^−λ),
//! deliberate for malformed ones — is not an error: decapsulation then
//! returns the pseudo-random `K(σ, c)` (implicit rejection), as for any
//! ciphertext that does not re-encrypt.
//!
//! # Memory
//!
//! No allocation. Working buffers live on the stack and are sized for the
//! largest set: decapsulation uses roughly 200 KiB of stack, key generation
//! and encapsulation under 100 KiB. Secret buffers are wiped after use and
//! decapsulation keys on drop.
//!
//! # Test vectors
//!
//! The unit tests reproduce the official KATs (v5.2:
//! `PQCkemKAT_BIKE_{3146,6230,10308}.rsp` of `KAT.2024.10.10.1.zip`; v5.1:
//! `PQCkemKAT_BIKE_{3114,6198,10276}.rsp` of the NIST round-4 package; 100
//! entries per set) through the NIST `PQCgenKAT` DRBG: a few entries are
//! compared in full and every entry through SHA3-256 digests of its `pk`,
//! `sk`, `ct` and `ss` (`testdata/bike/`).

pub(crate) mod decode;
pub(crate) mod gf2x;
pub(crate) mod kem;
pub(crate) mod sampling;

#[cfg(feature = "key")]
mod key_impl;

#[cfg(test)]
mod tests;

use crate::rng::RngCore;

/// Words of the largest ring element (`⌈40 973 / 64⌉`).
pub(crate) const MAX_QW: usize = 641;
/// Bytes of the largest ring element encoding (`⌈40 973 / 8⌉`).
pub(crate) const MAX_RB: usize = 5122;
/// Largest error weight `t`.
pub(crate) const MAX_T: usize = 264;
/// Largest number of counter slices (`bit_len(d) + 1` for `d = 137`).
pub(crate) const MAX_SLICES: usize = 9;

/// Size in bytes of a BIKE shared secret (all sets).
pub const SHARED_SECRET_BYTES: usize = 32;

/// The revision of the specification a parameter set follows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    /// v5.1 (2022-10-10): `H(m)`, fixed-time key sampler, `sk = h0 ‖ h1 ‖ σ`.
    V51,
    /// v5.2 (2024-10-10): `H(m, μ)`, uniform key sampler, `sk = h0 ‖ h1 ‖ μ ‖ σ`.
    V52,
}

/// The public constants of one parameter set.
pub(crate) struct Params {
    /// Specification revision (hashing of `H`, key sampler, key layout).
    pub(crate) version: Version,
    /// Block length `r`.
    pub(crate) r: usize,
    /// Column weight `d = w/2`.
    pub(crate) d: usize,
    /// Error weight `t`.
    pub(crate) t: usize,
    /// Threshold offset `δ`.
    pub(crate) delta: u32,
    /// Slope of `f_t`, scaled by `2^64` (exact).
    pub(crate) fa: u128,
    /// Intercept of `f_t`, scaled by `2^64` (exact).
    pub(crate) fb: u128,
    /// 64-bit words of a ring element.
    pub(crate) qw: usize,
    /// Bytes of a ring element encoding.
    pub(crate) rb: usize,
    /// Bit-sliced counter slices: `bit_len(d)` plus a sign slice.
    pub(crate) slices: usize,
}

impl Params {
    const fn new(
        version: Version,
        r: usize,
        d: usize,
        t: usize,
        delta: u32,
        a: f64,
        b: f64,
    ) -> Params {
        // The doubles of the specification times 2^64 are exact integers
        // (their ulps are at least 2^−64), so the casts lose nothing.
        const SCALE: f64 = 18_446_744_073_709_551_616.0;
        let fa = (a * SCALE) as u128;
        let fb = (b * SCALE) as u128;
        assert!(fa as f64 == a * SCALE && fb as f64 == b * SCALE);
        let slices = (usize::BITS - d.leading_zeros()) as usize + 1;
        assert!(slices <= MAX_SLICES && t <= MAX_T && r.div_ceil(64) <= MAX_QW);
        Params {
            version,
            r,
            d,
            t,
            delta,
            fa,
            fb,
            qw: r.div_ceil(64),
            rb: r.div_ceil(8),
            slices,
        }
    }

    /// Length of `μ` in the secret key and in the seed of `H`: 32 bytes
    /// under v5.2, absent (0) under v5.1.
    #[inline]
    pub(crate) const fn mu_len(&self) -> usize {
        match self.version {
            Version::V51 => 0,
            Version::V52 => 32,
        }
    }

    /// Mask of the bits below `r` in the last word.
    #[inline]
    pub(crate) const fn last_mask(&self) -> u64 {
        (1u64 << (self.r % 64)) - 1
    }
}

/// Level 1: `r = 12 323`, `d = 71`, `t = 134`, `δ = 3`.
const fn level1(version: Version) -> Params {
    Params::new(
        version,
        12323,
        71,
        134,
        3,
        0.006254868353074983,
        11.101432337243956,
    )
}
/// Level 3: `r = 24 659`, `d = 103`, `t = 199`, `δ = 5`.
const fn level3(version: Version) -> Params {
    Params::new(
        version,
        24659,
        103,
        199,
        5,
        0.004533882596007288,
        13.282669604666431,
    )
}
/// Level 5: `r = 40 973`, `d = 137`, `t = 264`, `δ = 6`.
const fn level5(version: Version) -> Params {
    Params::new(
        version,
        40973,
        137,
        264,
        6,
        0.0036083738659016262,
        15.430866686308178,
    )
}

/// Level 1 under v5.2.
pub(crate) const L1: Params = level1(Version::V52);
/// Level 3 under v5.2.
pub(crate) const L3: Params = level3(Version::V52);
/// Level 5 under v5.2.
pub(crate) const L5: Params = level5(Version::V52);
/// Level 1 under v5.1 (same code and decoder constants as v5.2).
pub(crate) const L1_V51: Params = level1(Version::V51);
/// Level 3 under v5.1.
pub(crate) const L3_V51: Params = level3(Version::V51);
/// Level 5 under v5.1.
pub(crate) const L5_V51: Params = level5(Version::V51);

/// Errors from decoding BIKE keys and ciphertexts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A ring element encoding has non-zero padding bits above `r`.
    NonCanonicalEncoding,
    /// A secret key whose `h0` or `h1` does not have weight `d`.
    InvalidSecretKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::NonCanonicalEncoding => "BIKE encoding has non-zero padding bits",
            Error::InvalidSecretKey => "BIKE secret key has the wrong weight",
        })
    }
}

impl core::error::Error for Error {}

/// Emits the typed API of one BIKE parameter set.
macro_rules! bike_set {
    (
        $set_doc:literal, $marker:ident,
        $dk_name:ident, $ek_name:ident, $ct_name:ident,
        $params:ident, $d:expr, $pk_size:expr, $sk_size:expr, $ct_size:expr,
        $sk_layout:literal, $mu_doc:literal
    ) => {
        #[doc = concat!("Marker for ", $set_doc, "; carries no data.")]
        pub struct $marker;

        #[doc = concat!("A ", $set_doc, " encapsulation (public) key `h`.")]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct $ek_name([u8; $pk_size]);

        #[doc = concat!("A ", $set_doc, " decapsulation (secret) key `", $sk_layout, "`.")]
        #[derive(Clone)]
        // Field 1 holds the supports of h0 and h1 (the decoder's rotation
        // amounts), derived from field 0 when the key is created or loaded.
        pub struct $dk_name(
            pub(in crate::bike) [u8; $sk_size],
            pub(in crate::bike) [[u32; $d]; 2],
        );

        #[doc = concat!("A ", $set_doc, " ciphertext `(c0, c1)`.")]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct $ct_name([u8; $ct_size]);

        impl $dk_name {
            /// Encapsulation-key size in bytes.
            pub const ENCAPS_KEY_BYTES: usize = $pk_size;
            /// Decapsulation-key size in bytes.
            pub const DECAPS_KEY_BYTES: usize = $sk_size;
            /// Ciphertext size in bytes.
            pub const CIPHERTEXT_BYTES: usize = $ct_size;

            /// Generates a fresh key pair: one 64-byte draw from `rng`, split
            /// into the secret-key seed and `σ` (the reference
            /// implementation's call pattern).
            ///
            /// `rng` SHOULD be a cryptographically secure generator (see
            /// [`CryptoRng`](crate::rng::CryptoRng)).
            pub fn generate<R: RngCore>(rng: &mut R) -> ($dk_name, $ek_name) {
                let mut seeds = [0u8; 64];
                rng.fill_bytes(&mut seeds);
                let mut seed = [0u8; 32];
                let mut sigma = [0u8; 32];
                seed.copy_from_slice(&seeds[..32]);
                sigma.copy_from_slice(&seeds[32..]);
                let pair = Self::from_seeds(&seed, &sigma);
                crate::zeroize::Zeroize::zeroize(&mut seeds);
                crate::zeroize::Zeroize::zeroize(&mut seed);
                crate::zeroize::Zeroize::zeroize(&mut sigma);
                pair
            }

            /// Deterministically derives a key pair: `(h0, h1)` from the
            /// SHAKE256 stream of `seed`, and the rejection value `σ`.
            /// Intended for testing.
            pub fn from_seeds(seed: &[u8; 32], sigma: &[u8; 32]) -> ($dk_name, $ek_name) {
                let mut pk = [0u8; $pk_size];
                let mut sk = [0u8; $sk_size];
                let mut pos = [[0u32; $d]; 2];
                {
                    let [p0, p1] = &mut pos;
                    kem::keygen(&$params, seed, sigma, &mut pk, &mut sk, [p0, p1]);
                }
                ($dk_name(sk, pos), $ek_name(pk))
            }

            /// The matching encapsulation key, recomputed as `h1·h0^(−1)`
            /// (one ring inversion: about as costly as key generation).
            pub fn encapsulation_key(&self) -> $ek_name {
                let mut pk = [0u8; $pk_size];
                kem::public_from_secret(&$params, &self.0, &mut pk);
                $ek_name(pk)
            }

            /// Decapsulates `ct`, returning the 32-byte shared secret. A
            /// ciphertext that fails to decode or to re-encrypt yields a
            /// pseudo-random value (implicit rejection), not an error.
            pub fn decapsulate(&self, ct: &$ct_name) -> [u8; SHARED_SECRET_BYTES] {
                kem::decaps(&$params, &self.0, [&self.1[0], &self.1[1]], &ct.0)
            }

            #[doc = concat!("Restores a decapsulation key from its encoding `", $sk_layout, "`,")]
            /// checking that `h0` and `h1` are canonical and of weight `d`.
            #[doc = $mu_doc]
            pub fn from_bytes(bytes: [u8; $sk_size]) -> Result<Self, Error> {
                let p = &$params;
                let rb = p.rb;
                if !gf2x::padding_is_zero(p, &bytes[..rb])
                    || !gf2x::padding_is_zero(p, &bytes[rb..2 * rb])
                {
                    return Err(Error::NonCanonicalEncoding);
                }
                let mut pos = [[0u32; $d]; 2];
                let mut ok = true;
                for (i, slot) in pos.iter_mut().enumerate() {
                    let mut h = gf2x::from_bytes(p, &bytes[i * rb..(i + 1) * rb]);
                    // The weight is public: it is d for every valid key.
                    let w = kem::support(p, &h, slot);
                    ok &= crate::ct::declassify_value(w) == $d;
                    crate::zeroize::Zeroize::zeroize(&mut h);
                }
                let key = $dk_name(bytes, pos);
                if ok {
                    Ok(key)
                } else {
                    Err(Error::InvalidSecretKey)
                }
            }

            #[doc = concat!("The byte encoding `", $sk_layout, "`.")]
            pub fn to_bytes(&self) -> [u8; $sk_size] {
                self.0
            }

            /// Marks `h0`, `h1`, `σ` and the cached supports of `h0`, `h1`
            /// secret for the Valgrind harness; `μ` (v5.2 only, a prefix of
            /// the public key) stays public.
            #[cfg(feature = "__ct-check")]
            #[allow(dead_code)]
            pub(crate) fn ct_classify_secrets(&self) {
                let rb = $params.rb;
                crate::ct::classify(&self.0[..2 * rb]);
                crate::ct::classify(&self.0[$sk_size - 32..]);
                crate::ct::classify_val(&self.1);
            }
        }

        impl Drop for $dk_name {
            fn drop(&mut self) {
                crate::zeroize::Zeroize::zeroize(&mut self.0);
                crate::zeroize::Zeroize::zeroize(&mut self.1);
            }
        }

        impl $ek_name {
            /// Encapsulation-key size in bytes.
            pub const BYTES: usize = $pk_size;

            /// Encapsulates to a fresh shared secret, returning
            /// `(ciphertext, secret)`. Draws the 32-byte message `m` from
            /// `rng`, which SHOULD be a cryptographically secure generator.
            pub fn encapsulate<R: RngCore>(
                &self,
                rng: &mut R,
            ) -> ($ct_name, [u8; SHARED_SECRET_BYTES]) {
                let mut m = [0u8; 32];
                rng.fill_bytes(&mut m);
                let out = self.encapsulate_deterministic(&m);
                crate::zeroize::Zeroize::zeroize(&mut m);
                out
            }

            /// Encapsulates with an explicit message `m`. Intended for
            /// testing.
            pub fn encapsulate_deterministic(
                &self,
                m: &[u8; 32],
            ) -> ($ct_name, [u8; SHARED_SECRET_BYTES]) {
                let mut ct = [0u8; $ct_size];
                let ss = kem::encaps(&$params, &self.0, m, &mut ct);
                ($ct_name(ct), ss)
            }

            /// Restores an encapsulation key from its encoding, rejecting
            /// non-zero padding bits.
            pub fn from_bytes(bytes: [u8; $pk_size]) -> Result<Self, Error> {
                if !gf2x::padding_is_zero(&$params, &bytes) {
                    return Err(Error::NonCanonicalEncoding);
                }
                Ok($ek_name(bytes))
            }

            /// The byte encoding of `h`.
            pub fn to_bytes(&self) -> [u8; $pk_size] {
                self.0
            }
        }

        impl $ct_name {
            /// Ciphertext size in bytes.
            pub const BYTES: usize = $ct_size;

            /// Restores a ciphertext from its encoding `c0 ‖ c1`, rejecting
            /// non-zero padding bits in `c0`.
            pub fn from_bytes(bytes: [u8; $ct_size]) -> Result<Self, Error> {
                let p = &$params;
                if !gf2x::padding_is_zero(p, &bytes[..p.rb]) {
                    return Err(Error::NonCanonicalEncoding);
                }
                Ok($ct_name(bytes))
            }

            /// The byte encoding `c0 ‖ c1`.
            pub fn to_bytes(&self) -> [u8; $ct_size] {
                self.0
            }
        }
    };
}

bike_set!(
    "BIKE Level 1",
    BikeL1,
    BikeL1DecapsKey,
    BikeL1EncapsKey,
    BikeL1Ciphertext,
    L1,
    71,
    1541,
    3146,
    1573,
    "h0 ‖ h1 ‖ μ ‖ σ",
    "`μ` is not checked against the public key (that would cost an inversion); a wrong `μ` only makes every decapsulation take the rejection path."
);
bike_set!(
    "BIKE Level 3",
    BikeL3,
    BikeL3DecapsKey,
    BikeL3EncapsKey,
    BikeL3Ciphertext,
    L3,
    103,
    3083,
    6230,
    3115,
    "h0 ‖ h1 ‖ μ ‖ σ",
    "`μ` is not checked against the public key (that would cost an inversion); a wrong `μ` only makes every decapsulation take the rejection path."
);
bike_set!(
    "BIKE Level 5",
    BikeL5,
    BikeL5DecapsKey,
    BikeL5EncapsKey,
    BikeL5Ciphertext,
    L5,
    137,
    5122,
    10308,
    5154,
    "h0 ‖ h1 ‖ μ ‖ σ",
    "`μ` is not checked against the public key (that would cost an inversion); a wrong `μ` only makes every decapsulation take the rejection path."
);

// The specification v5.1 sets; declared after `bike_set!` (textual macro
// scope).
pub mod v51;

// The literal sizes in the invocations above must agree with the parameters.
const _: () = {
    assert!(L1.rb == 1541 && L3.rb == 3083 && L5.rb == 5122 && L5.rb == MAX_RB);
    assert!(L1.d == 71 && L3.d == 103 && L5.d == 137);
    assert!(L5.qw == MAX_QW && L5.slices == MAX_SLICES && L5.t == MAX_T);
    assert!(2 * L1.rb + L1.mu_len() + 32 == 3146);
    assert!(2 * L3.rb + L3.mu_len() + 32 == 6230);
    assert!(2 * L5.rb + L5.mu_len() + 32 == 10308);
};
