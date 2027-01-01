//! Fuzz `<GeneralName as FromStr>::from_str`, the subjectAltName text
//! syntax (`example.com`, `DNS:`, `IP:`, `email:`, `URI:`) behind the CLI's
//! `-san` options, its certificate templates and the C API's CSR builders.
//!
//! The input is parsed as is and behind each prefix. A name the parser
//! accepts is then encoded into a certificate's subjectAltName and read
//! back. Decoding may refuse it (the parser checks the text encoding and
//! IP syntax only, the decoder also dNSName label rules), but it must never
//! come back as a *different* name: that would be a certificate for
//! something other than what was asked.

#![no_main]
use libfuzzer_sys::fuzz_target;
use purecrypto::ec::Ed25519PrivateKey;
use purecrypto::x509::{
    AnyPublicKey, Certificate, DistinguishedName, GeneralName, SignatureAlgId, Time, Validity,
    extension,
};
use std::sync::OnceLock;

const PREFIXES: &[&str] = &["", "DNS:", "IP:", "email:", "URI:"];
/// Longer than any name an X.509 field sensibly carries.
const MAX_INPUT: usize = 1024;

fn certify(name: &GeneralName) -> Certificate {
    static KEY: OnceLock<AnyPublicKey> = OnceLock::new();
    let key = KEY.get_or_init(|| {
        AnyPublicKey::Ed25519(Ed25519PrivateKey::from_bytes([0x42; 32]).public_key())
    });
    let dn = DistinguishedName::common_name("fuzz.example");
    Certificate::prepare(
        SignatureAlgId::Ed25519,
        &dn,
        &dn,
        key,
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        ),
        1,
        &[extension::subject_alt_name(std::slice::from_ref(name))],
    )
    .finish(&[0u8; 64])
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    for prefix in PREFIXES {
        let Ok(name) = format!("{prefix}{text}").parse::<GeneralName>() else {
            continue;
        };
        // An explicit prefix fixes the type.
        match (*prefix, &name) {
            ("DNS:", GeneralName::Dns(_))
            | ("IP:", GeneralName::IpV4(_) | GeneralName::IpV6(_))
            | ("email:", GeneralName::Email(_))
            | ("URI:", GeneralName::Uri(_))
            | ("", _) => {}
            _ => panic!("{prefix}{text:?} parsed as {name:?}"),
        }
        if let Ok(read_back) = certify(&name).subject_alt_general_names() {
            assert_eq!(read_back, [name]);
        }
    }
});
