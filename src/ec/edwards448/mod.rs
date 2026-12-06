//! Edwards448 group, low-level exposure.
//!
//! The audited RFC 8032 signing API lives in [`crate::ec::ed448`]. This
//! module instead exposes the raw edwards448 group and order-`L` scalar
//! arithmetic for callers building higher-level protocols (threshold
//! signatures, verifiable secret sharing, FROST(Ed448, SHAKE256) per
//! RFC 9591, …) on top of the same constant-time `curve448` backend.
//!
//! The exposure is gated behind the `hazmat-edwards448` feature and lives in
//! the `hazmat` submodule; see its module documentation for the stability
//! and constant-time contract.

#[cfg(feature = "hazmat-edwards448")]
pub mod hazmat;
