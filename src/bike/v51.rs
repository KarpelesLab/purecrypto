//! BIKE as of **specification version 5.1, released 2022-10-10**
//! (`BIKE_Spec.2022.10.10.1.pdf`), the revision submitted to the fourth
//! round of the NIST process: the same three parameter sets, with the same
//! names as the v5.2 types of the parent module.
//!
//!  - [`BikeL1`] / [`BikeL1DecapsKey`] / [`BikeL1EncapsKey`] / [`BikeL1Ciphertext`] (NIST level 1)
//!  - [`BikeL3`] / [`BikeL3DecapsKey`] / [`BikeL3EncapsKey`] / [`BikeL3Ciphertext`] (NIST level 3)
//!  - [`BikeL5`] / [`BikeL5DecapsKey`] / [`BikeL5EncapsKey`] / [`BikeL5Ciphertext`] (NIST level 5)
//!
//! Keys, ciphertexts and shared secrets are byte-for-byte those of the
//! round-4 package's KAT files (`PQCkemKAT_BIKE_{3114,6198,10276}.rsp`).
//! v5.1 and v5.2 keys and ciphertexts are **not interchangeable**; see the
//! [parent module](super#v51-and-v52) for the differences. Everything else
//! — ring arithmetic, sampler, decoder, hashes `L` and `K`, encodings and
//! the constant-time and memory guarantees — is shared with v5.2.
//!
//! | Set | public key | secret key | ciphertext |
//! |-----|-----------:|-----------:|-----------:|
//! | L1  | 1 541 B | 3 114 B | 1 573 B |
//! | L3  | 3 083 B | 6 198 B | 3 115 B |
//! | L5  | 5 122 B | 10 276 B | 5 154 B |
//!
//! Prefer the v5.2 types for new deployments: v5.2 adds multi-target
//! protection to `H`. These exist for interoperability with v5.1 peers.

use super::{Error, L1_V51, L3_V51, L5_V51, SHARED_SECRET_BYTES, gf2x, kem};
use crate::rng::RngCore;

bike_set!(
    "BIKE v5.1 Level 1",
    BikeL1,
    BikeL1DecapsKey,
    BikeL1EncapsKey,
    BikeL1Ciphertext,
    L1_V51,
    71,
    1541,
    3114,
    1573,
    "h0 ‖ h1 ‖ σ",
    ""
);
bike_set!(
    "BIKE v5.1 Level 3",
    BikeL3,
    BikeL3DecapsKey,
    BikeL3EncapsKey,
    BikeL3Ciphertext,
    L3_V51,
    103,
    3083,
    6198,
    3115,
    "h0 ‖ h1 ‖ σ",
    ""
);
bike_set!(
    "BIKE v5.1 Level 5",
    BikeL5,
    BikeL5DecapsKey,
    BikeL5EncapsKey,
    BikeL5Ciphertext,
    L5_V51,
    137,
    5122,
    10276,
    5154,
    "h0 ‖ h1 ‖ σ",
    ""
);

// The literal sizes above must agree with the parameters.
const _: () = {
    assert!(L1_V51.rb == 1541 && L3_V51.rb == 3083 && L5_V51.rb == 5122);
    assert!(L1_V51.d == 71 && L3_V51.d == 103 && L5_V51.d == 137);
    assert!(2 * L1_V51.rb + L1_V51.mu_len() + 32 == 3114);
    assert!(2 * L3_V51.rb + L3_V51.mu_len() + 32 == 6198);
    assert!(2 * L5_V51.rb + L5_V51.mu_len() + 32 == 10276);
};
