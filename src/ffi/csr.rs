//! C ABI for X.509 CSR (PKCS#10) creation, parse, verify.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

use super::common::{PcStatus, guard, out_write, settle_out_len, slice};
use super::rsa::PcRsaKey;
use super::x509::{dn_json, json_array, jstr, key_json, oid_dotted};
use crate::der::{Reader, base64_encode, parse_oid, tag};
use crate::x509::{
    CertSigner, CertificationRequest, DistinguishedName, Error, GeneralName,
    decode_directory_string, oid, read_default_false_boolean,
};

/// An opaque CSR.
pub struct PcCsr(CertificationRequest);

/// Creates a CSR signed by `rsa_key`, with `subject_cn` as the only subject
/// attribute (CN). `dns_names`/`dns_count` are optional DNS subjectAltName
/// extension requests. Returns NULL on failure.
///
/// # Safety
/// `rsa_key` valid; `subject_cn` a NUL-terminated UTF-8 string; `dns_names`
/// points to `dns_count` NUL-terminated UTF-8 C strings (or NULL when
/// `dns_count == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_create_rsa(
    rsa_key: *const PcRsaKey,
    subject_cn: *const core::ffi::c_char,
    dns_names: *const *const core::ffi::c_char,
    dns_count: usize,
) -> *mut PcCsr {
    crate::ffi::common::guard_ptr(|| {
        if rsa_key.is_null() || subject_cn.is_null() {
            return core::ptr::null_mut();
        }
        let cn = unsafe { core::ffi::CStr::from_ptr(subject_cn) };
        let Ok(cn) = cn.to_str() else {
            return core::ptr::null_mut();
        };
        // Cap the caller-controlled count BEFORE reserving so a garbage
        // `dns_count` can't drive `Vec::with_capacity` into
        // `handle_alloc_error` (an abort the panic guard can't catch).
        // 1024 SAN entries comfortably exceeds any realistic request.
        const PC_DNS_MAX: usize = 1024;
        if dns_count > PC_DNS_MAX {
            return core::ptr::null_mut();
        }
        if dns_count > 0 && dns_names.is_null() {
            return core::ptr::null_mut();
        }
        let mut dns: Vec<&str> = Vec::with_capacity(dns_count);
        for i in 0..dns_count {
            let p = unsafe { dns_names.add(i).read_unaligned() };
            if p.is_null() {
                return core::ptr::null_mut();
            }
            let s = unsafe { core::ffi::CStr::from_ptr(p) };
            let Ok(s) = s.to_str() else {
                return core::ptr::null_mut();
            };
            dns.push(s);
        }
        let subject = DistinguishedName::common_name(cn);
        // SAFETY: PcRsaKey is allocated by Box::into_raw, so we can borrow
        // the inner key through a shared reference. The internal field
        // `key` is private; expose it via a small accessor.
        let key_ref = unsafe { rsa_key_inner(&*rsa_key) };
        let signer = CertSigner::Rsa(key_ref);
        match CertificationRequest::create(&signer, &subject, &dns) {
            Ok(csr) => Box::into_raw(Box::new(PcCsr(csr))),
            Err(_) => core::ptr::null_mut(),
        }
    })
}

/// Helper that exposes the borrow of the inner BoxedRsaPrivateKey. Defined
/// here (rather than in `rsa.rs`) so the public field need not be widened.
fn rsa_key_inner(k: &PcRsaKey) -> &crate::rsa::BoxedRsaPrivateKey {
    k.key()
}

// Provide a small accessor on PcRsaKey. Done via an inherent impl below in
// rsa.rs is awkward — instead, declare the accessor in rsa.rs's
// `impl PcRsaKey`. We forward to it here. To avoid re-declaring it twice,
// gate on a method we add to PcRsaKey via an extension trait.
trait PcRsaKeyAccess {
    fn key(&self) -> &crate::rsa::BoxedRsaPrivateKey;
}

impl PcRsaKeyAccess for PcRsaKey {
    fn key(&self) -> &crate::rsa::BoxedRsaPrivateKey {
        super::rsa::pc_rsa_inner_key(self)
    }
}

/// Builds a CSR for common-name `cn` signed by `signer`, requesting each
/// newline-separated entry of `sans` as a typed [`GeneralName`], and writes the
/// PEM to `out`. A JS/wasm-friendly path: strings are `ptr`+`len` (not C
/// strings) and the PEM is returned directly rather than via an opaque handle.
///
/// # Safety
/// `cn`/`sans` point to `cn_len`/`sans_len` valid bytes (or are NULL when the
/// length is 0); `out`/`out_len` follow the usual out-buffer convention.
unsafe fn create_csr_pem(
    signer: &CertSigner,
    cn: *const core::ffi::c_char,
    cn_len: usize,
    sans: *const core::ffi::c_char,
    sans_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let Some(cn_bytes) = (unsafe { slice(cn.cast(), cn_len) }) else {
        return PcStatus::NullPointer;
    };
    let Ok(cn_str) = core::str::from_utf8(cn_bytes) else {
        return PcStatus::BadEncoding;
    };
    let Some(sans_bytes) = (unsafe { slice(sans.cast(), sans_len) }) else {
        return PcStatus::NullPointer;
    };
    let Ok(sans_str) = core::str::from_utf8(sans_bytes) else {
        return PcStatus::BadEncoding;
    };
    let Ok(names) = sans_str
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse::<GeneralName>)
        .collect::<Result<Vec<_>, _>>()
    else {
        return PcStatus::BadEncoding;
    };
    let subject = DistinguishedName::common_name(cn_str);
    match CertificationRequest::create_with_sans(signer, &subject, &names) {
        Ok(csr) => unsafe { out_write(csr.to_pem().as_bytes(), out, out_len) },
        Err(_) => PcStatus::Internal,
    }
}

/// Creates an RSA-signed CSR and writes its PEM to `out`. See [`create_csr_pem`].
///
/// # Safety
/// `rsa_key` valid; string/out pointers as in [`create_csr_pem`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_create_rsa_pem(
    rsa_key: *const PcRsaKey,
    cn: *const core::ffi::c_char,
    cn_len: usize,
    sans: *const core::ffi::c_char,
    sans_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if rsa_key.is_null() {
            return PcStatus::NullPointer;
        }
        let signer = CertSigner::Rsa(super::rsa::pc_rsa_inner_key(unsafe { &*rsa_key }));
        unsafe { create_csr_pem(&signer, cn, cn_len, sans, sans_len, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Creates an ECDSA-signed CSR and writes its PEM to `out`. See [`create_csr_pem`].
///
/// # Safety
/// `ec_key` valid; string/out pointers as in [`create_csr_pem`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_create_ec_pem(
    ec_key: *const super::ec::PcEcKey,
    cn: *const core::ffi::c_char,
    cn_len: usize,
    sans: *const core::ffi::c_char,
    sans_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if ec_key.is_null() {
            return PcStatus::NullPointer;
        }
        let signer = CertSigner::Ecdsa(super::ec::pc_ec_inner_key(unsafe { &*ec_key }));
        unsafe { create_csr_pem(&signer, cn, cn_len, sans, sans_len, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Creates an Ed25519-signed CSR and writes its PEM to `out`. See [`create_csr_pem`].
///
/// # Safety
/// `ed_key` valid; string/out pointers as in [`create_csr_pem`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_create_ed25519_pem(
    ed_key: *const super::ec::PcEd25519Key,
    cn: *const core::ffi::c_char,
    cn_len: usize,
    sans: *const core::ffi::c_char,
    sans_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if ed_key.is_null() {
            return PcStatus::NullPointer;
        }
        let signer = CertSigner::Ed25519(super::ec::pc_ed25519_inner_key(unsafe { &*ed_key }));
        unsafe { create_csr_pem(&signer, cn, cn_len, sans, sans_len, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Parses a CSR from PEM.
///
/// # Safety
/// `pem` valid for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_from_pem(pem: *const u8, len: usize) -> *mut PcCsr {
    crate::ffi::common::guard_ptr(|| {
        let Some(bytes) = (unsafe { slice(pem, len) }) else {
            return core::ptr::null_mut();
        };
        let Ok(s) = core::str::from_utf8(bytes) else {
            return core::ptr::null_mut();
        };
        match CertificationRequest::from_pem(s) {
            Ok(csr) => Box::into_raw(Box::new(PcCsr(csr))),
            Err(_) => core::ptr::null_mut(),
        }
    })
}

/// Parses one DER-encoded CSR with no trailing bytes. Parsing checks
/// framing only. Use [`pc_csr_verify_self_signed`] to check the signature.
///
/// # Safety
/// `der` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_from_der(der: *const u8, len: usize) -> *mut PcCsr {
    crate::ffi::common::guard_ptr(|| {
        let Some(bytes) = (unsafe { slice(der, len) }) else {
            return core::ptr::null_mut();
        };
        match CertificationRequest::from_der(bytes.to_vec()) {
            Ok(csr) => Box::into_raw(Box::new(PcCsr(csr))),
            Err(_) => core::ptr::null_mut(),
        }
    })
}

/// Writes the request's complete DER encoding.
///
/// # Safety
/// `csr` must be a live request. The usual buffer rules apply to `out` and
/// `out_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_to_der(
    csr: *const PcCsr,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if csr.is_null() {
            return PcStatus::NullPointer;
        }
        let der = unsafe { &*csr }.0.to_der();
        unsafe { out_write(der, out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Writes the original DER SubjectPublicKeyInfo from a request. This
/// extracts the bytes without checking the signature or decoding the key.
///
/// # Safety
/// `csr` must be a live request. The usual buffer rules apply to `out` and
/// `out_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_public_key_spki(
    csr: *const PcCsr,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if csr.is_null() {
            return PcStatus::NullPointer;
        }
        match unsafe { &*csr }.0.spki_der() {
            Ok(spki) => unsafe { out_write(spki, out, out_len) },
            Err(_) => PcStatus::BadEncoding,
        }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Writes the CSR as a `CERTIFICATE REQUEST` PEM to `out`.
///
/// # Safety
/// `csr` valid; buffer rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_to_pem(
    csr: *const PcCsr,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if csr.is_null() {
            return PcStatus::NullPointer;
        }
        let pem = unsafe { &*csr }.0.to_pem();
        unsafe { out_write(pem.as_bytes(), out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Verifies the CSR's self-signature (the public key inside the request
/// signs its TBS contents). Returns [`PcStatus::Ok`] iff the signature is
/// valid and its algorithm and key size meet the default
/// [`SignaturePolicy`](crate::signature_registry::SignaturePolicy::modern),
/// as for `pc_cert_verify`.
///
/// # Safety
/// `csr` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_verify_self_signed(csr: *const PcCsr) -> PcStatus {
    guard(|| {
        if csr.is_null() {
            return PcStatus::NullPointer;
        }
        let request = &unsafe { &*csr }.0;
        // The requester picks both the key and the algorithm.
        let (Ok(key), Ok(alg)) = (request.public_key(), request.signature_algorithm()) else {
            return PcStatus::Verification;
        };
        let permitted = key.signature_algorithm(&alg).is_some_and(|algo| {
            crate::signature_registry::SignaturePolicy::modern()
                .permit("rsa-pkcs1-sha512")
                .permits(algo, &key.to_spki_der())
        });
        if !permitted {
            return PcStatus::Verification;
        }
        match request.verify_self_signed() {
            Ok(()) => PcStatus::Ok,
            Err(_) => PcStatus::Verification,
        }
    })
}

/// Writes the CSR subject's CN attribute to `out` as a UTF-8 string (no NUL).
/// Returns [`PcStatus::BadEncoding`] if there is no CN.
///
/// # Safety
/// `csr` valid; buffer rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_subject_cn(
    csr: *const PcCsr,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if csr.is_null() {
            return PcStatus::NullPointer;
        }
        let subject = match unsafe { &*csr }.0.subject() {
            Ok(s) => s,
            Err(_) => return PcStatus::BadEncoding,
        };
        let Some(cn) = subject.common_name else {
            return PcStatus::BadEncoding;
        };
        unsafe { out_write(cn.as_bytes(), out, out_len) }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// The usual short name of a subject attribute, request attribute or
/// extension OID, for display next to the dotted form.
fn oid_name(arcs: &[u64]) -> Option<&'static str> {
    Some(match arcs {
        [2, 5, 4, 3] => "CN",
        [2, 5, 4, 4] => "surname",
        [2, 5, 4, 5] => "serialNumber",
        [2, 5, 4, 6] => "C",
        [2, 5, 4, 7] => "L",
        [2, 5, 4, 8] => "ST",
        [2, 5, 4, 9] => "street",
        [2, 5, 4, 10] => "O",
        [2, 5, 4, 11] => "OU",
        [2, 5, 4, 12] => "title",
        [2, 5, 4, 42] => "givenName",
        [0, 9, 2342, 19200300, 100, 1, 1] => "UID",
        [0, 9, 2342, 19200300, 100, 1, 25] => "DC",
        [1, 2, 840, 113549, 1, 9, 1] => "emailAddress",
        [1, 2, 840, 113549, 1, 9, 2] => "unstructuredName",
        [1, 2, 840, 113549, 1, 9, 7] => "challengePassword",
        [1, 3, 6, 1, 4, 1, 311, 2, 1, 14] => "msExtensionRequest",
        [1, 3, 6, 1, 5, 5, 7, 1, 24] => "tlsFeature",
        [2, 5, 29, 14] => "subjectKeyIdentifier",
        [2, 5, 29, 15] => "keyUsage",
        [2, 5, 29, 17] => "subjectAltName",
        [2, 5, 29, 19] => "basicConstraints",
        [2, 5, 29, 30] => "nameConstraints",
        [2, 5, 29, 31] => "cRLDistributionPoints",
        [2, 5, 29, 32] => "certificatePolicies",
        [2, 5, 29, 35] => "authorityKeyIdentifier",
        [2, 5, 29, 36] => "policyConstraints",
        [2, 5, 29, 37] => "extKeyUsage",
        _ => return None,
    })
}

/// `"oid":"…","name":…`, the members that open every OID-keyed JSON object.
fn oid_members(arcs: &[u64]) -> String {
    format!(
        "\"oid\":{},\"name\":{}",
        jstr(&oid_dotted(arcs)),
        oid_name(arcs).map_or_else(|| "null".to_string(), jstr),
    )
}

fn general_name_json(name: &GeneralName) -> String {
    let (kind, value) = match name {
        GeneralName::Dns(s) => ("dns", jstr(s)),
        GeneralName::IpV4(ip) => ("ip", jstr(&Ipv4Addr::from(*ip).to_string())),
        GeneralName::IpV6(ip) => ("ip", jstr(&Ipv6Addr::from(*ip).to_string())),
        GeneralName::Email(s) => ("email", jstr(s)),
        GeneralName::Uri(s) => ("uri", jstr(s)),
        GeneralName::DirectoryName(dn) => ("dirname", dn_json(dn)),
    };
    format!("{{\"type\":\"{kind}\",\"value\":{value}}}")
}

/// `(cA, pathLenConstraint)` of a requested `basicConstraints`, held to the
/// rules [`Certificate::basic_constraints`](crate::x509::Certificate) applies
/// to an issued one.
fn requested_basic_constraints(value: &[u8]) -> Result<(bool, Option<u32>), Error> {
    let mut reader = Reader::new(value);
    let mut seq = reader.read_sequence()?;
    reader.finish()?;
    let is_ca = read_default_false_boolean(&mut seq)?;
    let mut path_len = None;
    if !seq.is_empty() {
        let raw = seq.read_unsigned_integer_bytes()?;
        // One leading zero octet is the DER sign byte.
        let raw = match raw {
            [0, rest @ ..] if !rest.is_empty() => rest,
            _ => raw,
        };
        if !is_ca || raw.len() > 4 {
            return Err(Error::Malformed);
        }
        path_len = Some(raw.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b)));
    }
    seq.finish()?;
    Ok((is_ca, path_len))
}

/// The JSON behind [`pc_csr_analyze`]. Any part that does not decode fails
/// the whole report: a summary with a name silently missing is worse than
/// none for the reviewer reading it.
fn analyze_json(csr: &CertificationRequest) -> Result<String, Error> {
    // Applies the strict name rules the raw walk below relies on.
    let subject = csr.subject()?;
    let extensions = csr.extension_requests()?;
    let sans = csr.subject_alt_general_names()?;
    let (is_ca, path_len) = match extensions.iter().find(|e| e.oid == oid::BASIC_CONSTRAINTS) {
        Some(e) => {
            let (ca, path_len) = requested_basic_constraints(&e.value)?;
            (ca.to_string(), path_len.map(|n| n.to_string()))
        }
        None => ("null".to_string(), None),
    };

    // `DistinguishedName` keeps five attribute types and the last of each,
    // and the extension walk skips other request attributes. List all of
    // them from the original encoding.
    let mut outer = Reader::new(csr.to_der());
    let mut info = outer.read_sequence()?.read_sequence()?;
    info.read_element()?; // version
    let mut name = info.read_sequence()?;
    let mut subject_attributes: Vec<String> = Vec::new();
    while !name.is_empty() {
        let mut rdn = Reader::new(name.read_tlv(tag::SET)?);
        while !rdn.is_empty() {
            let mut attribute = rdn.read_sequence()?;
            let id = parse_oid(attribute.read_oid()?)?;
            let (value_tag, value) = attribute.read_any()?;
            let value = decode_directory_string(value_tag, value)?;
            subject_attributes.push(format!(
                "{{{},\"value\":{}}}",
                oid_members(&id),
                jstr(&value)
            ));
        }
    }
    info.read_element()?; // subjectPublicKeyInfo
    let mut other_attributes: Vec<String> = Vec::new();
    if !info.is_empty() {
        let mut attributes = Reader::new(info.read_tlv(tag::context(0))?);
        info.finish()?;
        while !attributes.is_empty() {
            let id = parse_oid(attributes.read_sequence()?.read_oid()?)?;
            if id != oid::EXTENSION_REQUEST {
                other_attributes.push(format!("{{{}}}", oid_members(&id)));
            }
        }
    }

    let pin = base64_encode(&crate::hash::sha256(csr.spki_der()?));
    Ok(format!(
        concat!(
            "{{\"subject\":{},\"subject_attributes\":[{}],\"sans\":{},",
            "\"is_ca\":{},\"path_len\":{},\"extensions\":{},\"other_attributes\":[{}],",
            "\"key\":{},\"spki_pin\":{},\"sig_alg_oid\":{}}}"
        ),
        dn_json(&subject),
        subject_attributes.join(","),
        json_array(&sans, general_name_json),
        is_ca,
        path_len.as_deref().unwrap_or("null"),
        json_array(&extensions, |e| format!(
            "{{{},\"critical\":{},\"value\":{}}}",
            oid_members(&e.oid),
            e.critical,
            jstr(&crate::hex::encode(&e.value)),
        )),
        other_attributes.join(","),
        key_json(csr.public_key()),
        jstr(&format!("sha256//{pin}")),
        jstr(&oid_dotted(&csr.signature_algorithm_oid()?)),
    ))
}

/// Writes a JSON summary of everything the request asks for to `out` (see
/// the ABI's out-buffer convention). Fields: `subject` (CN/O/OU/C/email, as
/// in `pc_cert_analyze`), `subject_attributes` (every subject attribute in
/// order, as `{oid, name, value}`), `sans` (every requested subjectAltName in
/// order, as `{type, value}`), `is_ca` / `path_len` of a requested
/// basicConstraints (`null` when absent), `extensions` (every requested
/// extension as `{oid, name, critical, value}`, the value being its DER in
/// hex), `other_attributes` (request attributes other than `extensionRequest`,
/// which are not decoded), `key` {algorithm, curve, bits}, `spki_pin` and
/// `sig_alg_oid`.
///
/// Returns [`PcStatus::BadEncoding`] when the subject, the extension request,
/// a requested subjectAltName or a requested basicConstraints does not
/// decode, and [`PcStatus::Unsupported`] when the request carries a
/// subjectAltName form that cannot be reported faithfully (e.g. `otherName`).
/// An absent common name is `null`, not an error. The signature is not
/// checked; see [`pc_csr_verify_self_signed`].
///
/// # Safety
/// `csr` valid; buffer rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_analyze(
    csr: *const PcCsr,
    out: *mut u8,
    out_len: *mut usize,
) -> PcStatus {
    let st = guard(|| {
        if csr.is_null() {
            return PcStatus::NullPointer;
        }
        match analyze_json(&unsafe { &*csr }.0) {
            Ok(json) => unsafe { out_write(json.as_bytes(), out, out_len) },
            Err(Error::UnsupportedGeneralName(_)) => PcStatus::Unsupported,
            Err(_) => PcStatus::BadEncoding,
        }
    });
    unsafe { settle_out_len(out_len, st) }
}

/// Frees a CSR. NULL is ignored.
///
/// # Safety
/// `csr` from a constructor, not freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pc_csr_free(csr: *mut PcCsr) {
    if !csr.is_null() {
        drop(unsafe { Box::from_raw(csr) });
    }
}
