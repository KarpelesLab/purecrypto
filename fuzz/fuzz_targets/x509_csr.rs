//! Fuzz `CertificationRequest::from_der` (PKCS#10) plus every public
//! accessor and the self-signature check. Like `Certificate`, the parser
//! is lazy: `from_der` only checks the outer SEQUENCE, and everything a CA
//! or a reviewer reads off a request is decoded by the accessors.
//!
//! Besides the raw input as DER and as PEM text, the input is used as the
//! value of a requested subjectAltName inside an otherwise well-formed
//! request, so the name decoders are reached without the fuzzer having to
//! assemble the surrounding request first.

#![no_main]
use libfuzzer_sys::fuzz_target;
use purecrypto::der::{
    encode_bit_string, encode_context, encode_integer, encode_octet_string, encode_sequence,
    encode_tlv, oid_tlv, tag,
};
use purecrypto::ec::Ed25519PrivateKey;
use purecrypto::x509::{AnyPublicKey, CertificationRequest};
use std::sync::OnceLock;

fn inspect(csr: &CertificationRequest) {
    let _ = csr.subject();
    let _ = csr.spki_der();
    let _ = csr.public_key();
    inspect_requests(csr);
    let _ = csr.signature_algorithm_oid();
    let _ = csr.signature_algorithm();
    let _ = csr.verify_self_signed();
}

fn inspect_requests(csr: &CertificationRequest) {
    let _ = csr.subject_alt_names();
    let _ = csr.subject_alt_general_names();
    let _ = csr.extension_requests();
}

/// A request (empty subject, placeholder signature: nothing here checks it)
/// whose one `extensionRequest` attribute asks for a subjectAltName holding
/// `value`. Assembled by hand, since `CertificationRequest::create*` signs.
fn requesting_san(value: &[u8]) -> CertificationRequest {
    const ID_ED25519: &[u64] = &[1, 3, 101, 112];
    const EXTENSION_REQUEST: &[u64] = &[1, 2, 840, 113549, 1, 9, 14];
    const SUBJECT_ALT_NAME: &[u64] = &[2, 5, 29, 17];
    static SPKI: OnceLock<Vec<u8>> = OnceLock::new();
    let spki = SPKI.get_or_init(|| {
        AnyPublicKey::Ed25519(Ed25519PrivateKey::from_bytes([0x42; 32]).public_key()).to_spki_der()
    });

    let ext = encode_sequence(&[oid_tlv(SUBJECT_ALT_NAME), encode_octet_string(value)].concat());
    let values = encode_tlv(tag::SET, &encode_sequence(&ext));
    let attribute = encode_sequence(&[oid_tlv(EXTENSION_REQUEST), values].concat());
    let info = encode_sequence(
        &[
            encode_integer(&[0]), // version v1
            encode_sequence(&[]), // subject
            spki.clone(),
            encode_context(0, &attribute),
        ]
        .concat(),
    );
    let algorithm = encode_sequence(&oid_tlv(ID_ED25519));
    let der = encode_sequence(&[info, algorithm, encode_bit_string(&[0u8; 64])].concat());
    CertificationRequest::from_der(der).expect("well-formed request")
}

fuzz_target!(|data: &[u8]| {
    if let Ok(csr) = CertificationRequest::from_der(data.to_vec()) {
        inspect(&csr);
        let again = CertificationRequest::from_pem(&csr.to_pem()).expect("own PEM must re-parse");
        assert_eq!(again.to_der(), data);
    }

    let wrapped = requesting_san(data);
    inspect_requests(&wrapped);
    // The value must come back verbatim: it is what a CA would copy.
    let requested = wrapped.extension_requests().expect("well-formed request");
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0].value, data);

    if let Ok(text) = core::str::from_utf8(data)
        && let Ok(csr) = CertificationRequest::from_pem(text)
    {
        inspect(&csr);
    }
});
