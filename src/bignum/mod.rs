//! Constant-time big-integer arithmetic.
//!
//! [`Uint<LIMBS>`] is a fixed-size unsigned integer stored as `LIMBS` 64-bit
//! limbs in little-endian order. The size is part of the type, and every
//! operation processes all limbs unconditionally, so running time depends only
//! on the (public) size — never on the values. Data-dependent choices route
//! through the [`crate::ct`] primitives.
//!
//! This is the foundation for the integer-based asymmetric algorithms (RSA,
//! Diffie-Hellman, ECDSA). Modular arithmetic (Montgomery form, modexp,
//! inversion) is layered on top.

#[cfg(feature = "alloc")]
mod boxed;
#[cfg(feature = "alloc")]
mod boxed_montgomery;
mod ct_inverse;
#[cfg(all(feature = "alloc", target_arch = "x86_64", target_feature = "sse2"))]
mod ifma;
mod inverse;
mod modpow;
mod montgomery;
mod mul;
// Safegcd inversion backs the fixed 256-bit curves (secp256k1, P-256) only.
#[cfg(feature = "ec")]
pub(crate) mod safegcd;
// Probable-prime testing needs `BoxedUint` (alloc) and random bases (rng);
// only the `rsa` (keygen), `dh` (custom-group validation) and `dsa`
// (subgroup-order validation) features use it, so gate on those too to keep
// other feature combos free of dead code.
#[cfg(all(
    feature = "alloc",
    feature = "rng",
    any(
        feature = "rsa",
        feature = "dh",
        feature = "dsa",
        feature = "ec-custom"
    )
))]
pub(crate) mod prime;
mod uint;

#[cfg(feature = "alloc")]
pub use boxed::BoxedUint;
#[cfg(feature = "alloc")]
pub use boxed_montgomery::BoxedMontModulus;
pub use ct_inverse::{inv_mod_ct, inv_mod_odd_ct};
#[cfg(feature = "alloc")]
pub use ct_inverse::{inv_mod_ct_boxed, inv_mod_odd_ct_boxed};
pub use inverse::inv_mod;
#[cfg(feature = "alloc")]
pub use inverse::inv_mod_boxed;
pub use montgomery::MontModulus;
// The prime-testing helpers are only reached from `prime` (above) and
// `rsa::prime`; gate them the same way so other feature sets stay free of
// dead code.
pub use uint::{LIMB_BITS, Limb, Uint};
#[cfg(all(
    feature = "rng",
    any(
        feature = "rsa",
        feature = "dh",
        feature = "dsa",
        feature = "ec-custom"
    )
))]
pub(crate) use uint::{mod_small_limbs, mod_u32_with_recip, recip_u32, trailing_zeros_step};
// The incremental-sieve window is RSA key generation's alone.
#[cfg(all(feature = "rng", feature = "rsa"))]
pub(crate) use uint::{SIEVE_MIN_BITS, SIEVE_WINDOW};
