//! Finite-field Diffie-Hellman over RFC 3526 MODP safe-prime groups, the
//! RFC 7919 negotiated FFDHE groups (`ffdhe2048` … `ffdhe8192`),
//! RFC 4419 group-exchange (caller-supplied custom group), and explicit
//! prime-order-subgroup groups (RFC 5114, ANSI X9.42) via
//! [`DhGroup::from_params`].
//!
//! For interop with SSH (`diffie-hellman-group14-sha256`,
//! `diffie-hellman-group16-sha512`, `diffie-hellman-group-exchange-sha256`),
//! legacy TLS (ciphersuites with `DHE_RSA` / `DHE_DSS`), and IKE peers that
//! don't speak ECDH. For new code, prefer the elliptic-curve DH API in
//! [`crate::ec`] — finite-field DH is here for compatibility, not because
//! the security margin is better.
//!
//! # Quick start
//!
//! The example uses `OsRng` with `std`. On `no_std`, supply
//! a platform generator implementing [`crate::rng::CryptoRngCore`].
//!
//! ```
//! use purecrypto::dh::{DhPrivateKey, group14};
//! # #[cfg(feature = "std")]
//! use purecrypto::rng::OsRng;
//!
//! # #[cfg(feature = "std")]
//! let mut rng = OsRng;
//! # #[cfg(not(feature = "std"))]
//! # let mut rng = purecrypto::rng::HmacDrbg::<purecrypto::hash::Sha256>::new(&[7; 32], b"doctest", &[]);
//! let alice = DhPrivateKey::generate(group14(), &mut rng);
//! let alice_pub = alice.public_key();
//! // ... send alice_pub.to_bytes() to Bob, receive bob_pub_bytes back ...
//! # let bob = DhPrivateKey::generate(group14(), &mut rng);
//! # let bob_pub_bytes = bob.public_key().to_bytes();
//! let bob_pub = purecrypto::dh::DhPublicKey::from_bytes(
//!     purecrypto::dh::group14(),
//!     &bob_pub_bytes,
//! )?;
//! let shared = alice.shared_secret(&bob_pub)?;
//! # assert_eq!(shared.as_bytes(), bob.shared_secret(&alice_pub)?.as_bytes());
//! # Ok::<_, purecrypto::dh::Error>(())
//! ```
//!
//! # Validation
//!
//! [`DhPublicKey::from_bytes`] and [`DhPrivateKey::shared_secret`] both
//! enforce the standard subgroup-confinement check `2 ≤ y < p - 1`, and
//! the shared secret is screened against the contributory-failure values
//! `0` and `1` (NIST SP 800-56A §5.6.2.3). On a group with an explicit
//! subgroup order `q`, [`DhPrivateKey::shared_secret`] additionally requires
//! `y^q ≡ 1 (mod p)`, and private keys are drawn from `[1, q − 1]`.
#![cfg_attr(not(feature = "ec"), doc = "", doc = "[`crate::ec`]: crate")]

pub mod groups;
mod key;
#[cfg(feature = "key")]
mod key_impl;

pub use groups::{
    DhGroup, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192, group14, group15, group16,
    group17, group18,
};
pub use key::{DhPrivateKey, DhPublicKey, Error, SharedSecret};
