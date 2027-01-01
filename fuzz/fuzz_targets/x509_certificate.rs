//! Fuzz `Certificate::from_der` plus every public accessor. The parser
//! is lazy: `from_der` does the outer structural pass, and the accessors
//! parse sub-regions on demand. A bug hiding behind an accessor only
//! surfaces if we actually call it.
//!
//! Three views of the input:
//!
//! * the raw bytes as certificate DER;
//! * the same bytes as the value of every v3 extension an accessor decodes,
//!   inside an otherwise well-formed certificate. Without a seed corpus a
//!   fuzzer takes long to assemble a certificate whose issuer, validity and
//!   SPKI all parse, and the extension decoders (subjectAltName, keyUsage,
//!   extendedKeyUsage, name constraints, policies, ...) sit behind them;
//! * as text, through the PEM entry points (`from_pem`, `pem_iter`).

#![no_main]
use libfuzzer_sys::fuzz_target;
use purecrypto::ec::Ed25519PrivateKey;
use purecrypto::x509::{
    AnyPublicKey, Certificate, DistinguishedName, Extension, SignatureAlgId, Time, Validity,
};
use std::sync::OnceLock;

/// The extensions that an accessor decodes.
const EXTENSIONS: &[&[u64]] = &[
    &[2, 5, 29, 15],                     // keyUsage
    &[2, 5, 29, 17],                     // subjectAltName
    &[2, 5, 29, 19],                     // basicConstraints
    &[2, 5, 29, 30],                     // nameConstraints
    &[2, 5, 29, 32],                     // certificatePolicies
    &[2, 5, 29, 33],                     // policyMappings
    &[2, 5, 29, 36],                     // policyConstraints
    &[2, 5, 29, 37],                     // extKeyUsage
    &[2, 5, 29, 54],                     // inhibitAnyPolicy
    &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2], // RFC 6962 SCT list
];

/// Calls every read accessor. `verify_signature_with` runs against the
/// certificate's own key, as the self-issued check of an analyzer does.
fn inspect(cert: &Certificate) {
    let _ = cert.check_well_formed();
    let _ = cert.serial_bytes();
    let _ = cert.signature_algorithm_oid();
    let _ = cert.signature_algorithm();
    let _ = cert.issuer();
    let _ = cert.validity();
    let _ = cert.subject();
    let _ = cert.spki_der();
    let _ = cert.subject_public_key_insecure();
    if let Ok(key) = cert.subject_public_key() {
        let _ = cert.subject_public_key_matches(&key);
        let _ = cert.verify_signature_with(&key);
    }
    inspect_extensions(cert);
}

fn inspect_extensions(cert: &Certificate) {
    let _ = cert.extensions();
    let _ = cert.basic_constraints();
    let _ = cert.key_usage();
    let _ = cert.extended_key_usages();
    let _ = cert.name_constraints();
    let _ = cert.certificate_policies();
    let _ = cert.policy_mappings();
    let _ = cert.policy_constraints();
    let _ = cert.inhibit_any_policy();
    let _ = cert.sct_list_extension();
    let _ = cert.has_subject_alt_name();
    let _ = cert.subject_alt_names();
    let _ = cert.subject_alt_general_names();
    let _ = cert.subject_alt_ips();
    let _ = cert.subject_alt_emails();
    let _ = cert.subject_alt_uris();
    let _ = cert.subject_alt_directory_names();
}

/// A well-formed certificate (with a placeholder signature: nothing here
/// checks it) carrying `value` in each of [`EXTENSIONS`]. Every accessor
/// decodes its own extension only, so one certificate serves them all.
fn with_extensions(value: &[u8]) -> Certificate {
    static KEY: OnceLock<AnyPublicKey> = OnceLock::new();
    let key = KEY.get_or_init(|| {
        AnyPublicKey::Ed25519(Ed25519PrivateKey::from_bytes([0x42; 32]).public_key())
    });
    let name = DistinguishedName::common_name("fuzz.example");
    let extensions: Vec<Extension> = EXTENSIONS
        .iter()
        .map(|oid| Extension {
            oid: oid.to_vec(),
            critical: false,
            value: value.to_vec(),
        })
        .collect();
    Certificate::prepare(
        SignatureAlgId::Ed25519,
        &name,
        &name,
        key,
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        ),
        1,
        &extensions,
    )
    .finish(&[0u8; 64])
}

fuzz_target!(|data: &[u8]| {
    if let Ok(cert) = Certificate::from_der(data.to_vec()) {
        inspect(&cert);
        let again = Certificate::from_pem(&cert.to_pem()).expect("own PEM must re-parse");
        assert_eq!(again.to_der(), data);
    }

    let wrapped = with_extensions(data);
    let _ = wrapped.check_well_formed();
    inspect_extensions(&wrapped);
    // The generic walk sees every value verbatim.
    let extensions = wrapped.extensions().expect("well-formed certificate");
    assert_eq!(extensions.len(), EXTENSIONS.len());
    assert!(extensions.iter().all(|e| e.value == data));

    if let Ok(text) = core::str::from_utf8(data) {
        let _ = Certificate::from_pem(text);
        for cert in Certificate::pem_iter(text).flatten() {
            inspect(&cert);
        }
    }
});
