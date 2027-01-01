//! X.509 certificate building, parsing, and verification.
//!
//! Signatures use RSA with PKCS#1 v1.5 over SHA-256
//! (`sha256WithRSAEncryption`).

use alloc::string::String;
use alloc::vec::Vec;

use super::extension::{self, Extension, GeneralName};
use super::{
    AnyPrivateKey, AnyPublicKey, CertSigner, CertificationRequest, DistinguishedName, Error,
    SignatureAlgId, Validity, algorithm_identifier, oid,
};
use crate::der::{
    Reader, encode_bit_string, encode_context, encode_integer, encode_sequence, parse_oid,
    pem_decode, pem_encode, tag,
};
use crate::hash::Sha256;
use crate::rsa::{RsaPrivateKey, RsaPublicKey};

const PEM_LABEL: &str = "CERTIFICATE";

/// Upper bound on the `PolicyInformation` entries accepted in one
/// `certificatePolicies` extension, and on the pairs accepted in one
/// `policyMappings` extension. Both feed RFC 5280 §6.1 policy-tree
/// processing, whose growth is the product of these counts across the path
/// (see `tls::pki::policy::MAX_POLICY_TREE_NODES`); bounding the per-cert
/// fan-out keeps the parse itself, and the transient work before the tree
/// cap fires, small. Real certificates carry a handful of entries.
const MAX_POLICY_ENTRIES: usize = 256;

/// Upper bound on the number of entries accepted in a certificate's
/// `extensions` field.
///
/// Duplicate-extension detection in [`Certificate::walk_extensions`] is a
/// linear scan over the OIDs seen so far, so one walk is quadratic in the
/// entry count — and every extension accessor (`key_usage`,
/// `basic_constraints`, `subject_alt_names`, …) walks the field afresh, more
/// than a dozen times per certificate during path validation, for every
/// certificate in a peer-supplied chain, before anything about the chain is
/// trusted. A 128 KiB TLS `Certificate` message can carry a single cert with
/// ~10 000 minimal, distinct extensions, which would cost on the order of
/// 10^9 slice comparisons per handshake. Real certificates carry well under
/// twenty extensions (the CA/Browser Forum profile lists about a dozen), so
/// 64 is far above anything conformant; the CRL parser bounds
/// `crlExtensions` the same way.
const MAX_CERT_EXTENSIONS: usize = 64;

/// A parsed/owned X.509 certificate, stored as its DER encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    der: Vec<u8>,
}

/// The three top-level fields of a `Certificate`.
struct CertParts<'a> {
    /// Raw `TBSCertificate` element (tag-length-value), used for signing.
    tbs: &'a [u8],
    /// Raw `signatureAlgorithm` `AlgorithmIdentifier` (tag-length-value).
    sig_algid: &'a [u8],
    /// Signature bits.
    signature: &'a [u8],
}

/// Encodes an RSA `SubjectPublicKeyInfo`.
fn rsa_spki<const LIMBS: usize>(pk: &RsaPublicKey<LIMBS>) -> Vec<u8> {
    let algid = algorithm_identifier(oid::RSA_ENCRYPTION, true);
    let key = pk.to_pkcs1_der();
    encode_sequence(&[algid, encode_bit_string(&key)].concat())
}

/// Translates the legacy `(is_ca, sans)` shape into a fresh [`Extension`]
/// vector: critical basicConstraints + (when non-empty) non-critical
/// subjectAltName. Each `sans` string is auto-routed to the correct
/// GeneralName variant by shape: an IPv4 dotted-quad becomes iPAddress
/// (`[7]` 4-byte form); any other string goes into dNSName (`[2]`). IPv6
/// strings require the explicit `GeneralName::IpV6` form via a caller
/// that builds extensions directly — this helper handles only IPv4 and
/// hostnames because that's what the existing `&[&str]` callers use.
pub(crate) fn legacy_extensions(is_ca: bool, sans: &[&str]) -> Vec<Extension> {
    let mut v = Vec::new();
    v.push(extension::basic_constraints(is_ca, None));
    if !sans.is_empty() {
        let names: Vec<GeneralName> = sans
            .iter()
            .map(|s| {
                if let Some(v4) = parse_ipv4(s) {
                    GeneralName::IpV4(v4)
                } else {
                    GeneralName::Dns((*s).into())
                }
            })
            .collect();
        v.push(extension::subject_alt_name(&names));
    }
    v
}

/// Encodes the `[3] Extensions` field for an arbitrary slice of extensions.
fn extensions_explicit(exts: &[Extension]) -> Vec<u8> {
    extension::encode_extensions_field(exts)
}

/// Builds the DER `TBSCertificate` from a pre-encoded subject
/// `SubjectPublicKeyInfo`, inner `signature` AlgorithmIdentifier, and an
/// arbitrary slice of v3 extensions.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_tbs_raw(
    serial: u64,
    issuer: &DistinguishedName,
    subject: &DistinguishedName,
    validity: &Validity,
    spki_der: &[u8],
    sig_algid: &[u8],
    extensions: &[Extension],
) -> Vec<u8> {
    build_tbs_issuer_der(
        serial,
        &issuer.to_der(),
        subject,
        validity,
        spki_der,
        sig_algid,
        extensions,
    )
}

/// [`build_tbs_raw`] with the issuer as the DER of a `Name`, which goes into
/// the TBS verbatim.
fn build_tbs_issuer_der(
    serial: u64,
    issuer_der: &[u8],
    subject: &DistinguishedName,
    validity: &Validity,
    spki_der: &[u8],
    sig_algid: &[u8],
    extensions: &[Extension],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&encode_context(0, &encode_integer(&[2]))); // version v3
    body.extend_from_slice(&encode_integer(&serial.to_be_bytes()));
    body.extend_from_slice(sig_algid);
    body.extend_from_slice(issuer_der);
    body.extend_from_slice(&validity.to_der());
    body.extend_from_slice(&subject.to_der());
    body.extend_from_slice(spki_der);
    // RFC 5280 §4.1.2.9: `Extensions ::= SEQUENCE SIZE (1..MAX)` — a
    // present-but-empty extensions block is malformed (and the parser
    // rejects it), so omit the OPTIONAL `[3]` field entirely when the
    // caller supplies no extensions.
    if !extensions.is_empty() {
        body.extend_from_slice(&extensions_explicit(extensions));
    }
    encode_sequence(&body)
}

/// Checks that `der` is exactly one well-formed `Name`, for the entry points
/// that copy a caller's issuer name into what they sign.
pub(super) fn check_name_der(der: &[u8]) -> Result<(), Error> {
    let mut r = Reader::new(der);
    DistinguishedName::skip(&mut r)?;
    Ok(r.finish()?)
}

/// Builds the DER `TBSCertificate` for an RSA subject key (SHA-256 with RSA).
#[allow(clippy::too_many_arguments)]
fn build_tbs<const LIMBS: usize>(
    serial: u64,
    issuer: &DistinguishedName,
    subject: &DistinguishedName,
    validity: &Validity,
    subject_key: &RsaPublicKey<LIMBS>,
    is_ca: bool,
    dns_names: &[&str],
) -> Vec<u8> {
    let exts = legacy_extensions(is_ca, dns_names);
    build_tbs_raw(
        serial,
        issuer,
        subject,
        validity,
        &rsa_spki(subject_key),
        &algorithm_identifier(oid::SHA256_WITH_RSA, true),
        &exts,
    )
}

/// A `TBSCertificate` awaiting an externally produced signature.
///
/// Returned by [`Certificate::prepare`]. Sign [`tbs`](Self::tbs) with the CA's
/// out-of-process key, then call [`finish`](Self::finish) with the resulting
/// signature to obtain the complete [`Certificate`].
pub struct PreparedCertificate {
    tbs: Vec<u8>,
    algid: Vec<u8>,
}

impl PreparedCertificate {
    /// The DER `TBSCertificate` bytes the external signer must sign. The signer
    /// applies the hash/padding of the algorithm passed to
    /// [`Certificate::prepare`]; these bytes are unhashed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Assembles the final `Certificate` from the externally produced
    /// `signature` (the raw `signatureValue` bytes, encoded as documented on
    /// the [`SignatureAlgId`] variant).
    pub fn finish(self, signature: &[u8]) -> Certificate {
        let der = encode_sequence(&[self.tbs, self.algid, encode_bit_string(signature)].concat());
        Certificate { der }
    }
}

impl Certificate {
    /// Issues a certificate for `subject_key`, signed by `issuer_key` under
    /// `issuer` (use the same key/name for a self-signed certificate). Uses
    /// SHA-256 with RSA PKCS#1 v1.5.
    pub fn issue<const LIMBS: usize>(
        issuer_key: &RsaPrivateKey<LIMBS>,
        issuer: &DistinguishedName,
        subject: &DistinguishedName,
        subject_key: &RsaPublicKey<LIMBS>,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
    ) -> Result<Certificate, Error> {
        Self::issue_with_sans(
            issuer_key,
            issuer,
            subject,
            subject_key,
            validity,
            serial,
            is_ca,
            &[],
        )
    }

    /// Like [`issue`](Self::issue) but adds a `subjectAltName` extension with
    /// the given dNSName entries (the modern way to bind host names).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_sans<const LIMBS: usize>(
        issuer_key: &RsaPrivateKey<LIMBS>,
        issuer: &DistinguishedName,
        subject: &DistinguishedName,
        subject_key: &RsaPublicKey<LIMBS>,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let tbs = build_tbs(
            serial,
            issuer,
            subject,
            validity,
            subject_key,
            is_ca,
            dns_names,
        );
        let sig = issuer_key.sign_pkcs1v15::<Sha256>(&tbs)?;
        let der = encode_sequence(
            &[
                tbs,
                algorithm_identifier(oid::SHA256_WITH_RSA, true),
                encode_bit_string(&sig),
            ]
            .concat(),
        );
        Ok(Certificate { der })
    }

    /// Issues a self-signed certificate (issuer == subject, signed by `key`).
    pub fn self_signed<const LIMBS: usize>(
        key: &RsaPrivateKey<LIMBS>,
        subject: &DistinguishedName,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
    ) -> Result<Certificate, Error> {
        Self::issue(
            key,
            subject,
            subject,
            &key.public_key(),
            validity,
            serial,
            is_ca,
        )
    }

    /// Issues a self-signed certificate carrying a `subjectAltName` with the
    /// given dNSName entries, signed by any [`AnyPrivateKey`] capable of
    /// signing (RSA, ECDSA, EdDSA, ML-DSA, SLH-DSA). A key-agreement key
    /// (X25519, X448) returns [`Error::UnsupportedAlgorithm`].
    pub fn self_signed_with_sans(
        key: &AnyPrivateKey,
        subject: &DistinguishedName,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let signer = key.cert_signer()?;
        let subject_key = signer.public_key();
        Self::issue_general(
            &signer,
            subject,
            subject,
            &subject_key,
            validity,
            serial,
            is_ca,
            dns_names,
        )
    }

    /// Issues a certificate signed by `signer` (RSA or ECDSA), binding
    /// `subject` to `subject_key`. This is the general form behind the RSA-only
    /// [`issue`](Self::issue): the subject key may be any [`AnyPublicKey`] and
    /// the CA key any [`CertSigner`].
    #[allow(clippy::too_many_arguments)]
    pub fn issue_general(
        signer: &CertSigner,
        issuer: &DistinguishedName,
        subject: &DistinguishedName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let exts = legacy_extensions(is_ca, dns_names);
        Self::issue_with_extensions(
            signer,
            issuer,
            subject,
            subject_key,
            validity,
            serial,
            &exts,
        )
    }

    /// Issues a certificate carrying an arbitrary slice of v3 extensions.
    ///
    /// This is the broadest entry point — every other `issue_*` helper is
    /// either a wrapper around it ([`issue_general`](Self::issue_general)
    /// translates `is_ca`/`dns_names` into a default extension vector and
    /// calls into here) or a thin RSA-only convenience.
    ///
    /// `issuer` must encode to the same bytes as the CA certificate's
    /// subject for the result to chain. That holds for a CA certificate this
    /// crate issued. For any other one, [`DistinguishedName`] may not be able
    /// to reproduce the name: use
    /// [`issue_with_issuer_der`](Self::issue_with_issuer_der).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_extensions(
        signer: &CertSigner,
        issuer: &DistinguishedName,
        subject: &DistinguishedName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        Self::issue_from_issuer_der(
            signer,
            &issuer.to_der(),
            subject,
            subject_key,
            validity,
            serial,
            extensions,
        )
    }

    /// [`issue_with_extensions`](Self::issue_with_extensions) with the issuer
    /// given as the DER of its `Name`, copied into the certificate verbatim.
    /// Pass the CA certificate's [`subject_der`](Self::subject_der).
    ///
    /// Path validation links a certificate to its issuer by comparing those
    /// bytes (RFC 5280 §7.1), and [`DistinguishedName`] is not a lossless
    /// model of a name: it keeps one value each of C, O, OU, CN and
    /// emailAddress, in a fixed order and with fixed string types. Going
    /// through it for a CA whose subject has, say, a `ST` attribute or a
    /// `PrintableString` commonName names a different issuer, and the
    /// certificate does not chain.
    ///
    /// Returns an error unless `issuer_der` is exactly one well-formed `Name`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_issuer_der(
        signer: &CertSigner,
        issuer_der: &[u8],
        subject: &DistinguishedName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        check_name_der(issuer_der)?;
        Self::issue_from_issuer_der(
            signer,
            issuer_der,
            subject,
            subject_key,
            validity,
            serial,
            extensions,
        )
    }

    fn issue_from_issuer_der(
        signer: &CertSigner,
        issuer_der: &[u8],
        subject: &DistinguishedName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        let algid = signer.algorithm_identifier();
        let tbs = build_tbs_issuer_der(
            serial,
            issuer_der,
            subject,
            validity,
            &subject_key.to_spki_der(),
            &algid,
            extensions,
        );
        let sig = signer.sign(&tbs)?;
        Ok(PreparedCertificate { tbs, algid }.finish(&sig))
    }

    /// Begins two-phase issuance for a CA key held outside the process
    /// (TPM/HSM): encodes the `TBSCertificate` with the `sig_alg` algorithm
    /// identifier and returns a [`PreparedCertificate`] exposing the bytes to
    /// sign. The caller signs [`PreparedCertificate::tbs`] with its external
    /// key and calls [`PreparedCertificate::finish`] with the signature to
    /// assemble the certificate.
    ///
    /// No CA key material is needed here; `subject_key` is the subject's public
    /// key (the certified key), and `sig_alg` must match the algorithm the
    /// external CA signer will use — it is written into both the inner
    /// `signature` field and the outer `signatureAlgorithm`.
    ///
    /// For a CA certificate this crate did not issue, see
    /// [`prepare_with_issuer_der`](Self::prepare_with_issuer_der).
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        sig_alg: SignatureAlgId,
        issuer: &DistinguishedName,
        subject: &DistinguishedName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> PreparedCertificate {
        let algid = sig_alg.algorithm_identifier();
        let tbs = build_tbs_raw(
            serial,
            issuer,
            subject,
            validity,
            &subject_key.to_spki_der(),
            &algid,
            extensions,
        );
        PreparedCertificate { tbs, algid }
    }

    /// [`prepare`](Self::prepare) with the issuer given as the DER of its
    /// `Name`, copied verbatim; see
    /// [`issue_with_issuer_der`](Self::issue_with_issuer_der).
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_with_issuer_der(
        sig_alg: SignatureAlgId,
        issuer_der: &[u8],
        subject: &DistinguishedName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> Result<PreparedCertificate, Error> {
        check_name_der(issuer_der)?;
        let algid = sig_alg.algorithm_identifier();
        let tbs = build_tbs_issuer_der(
            serial,
            issuer_der,
            subject,
            validity,
            &subject_key.to_spki_der(),
            &algid,
            extensions,
        );
        Ok(PreparedCertificate { tbs, algid })
    }

    /// Issues a self-signed certificate (issuer == subject, signed by `signer`)
    /// carrying an arbitrary slice of v3 extensions.
    pub fn self_signed_with_extensions(
        signer: &CertSigner,
        subject: &DistinguishedName,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        let key = signer.public_key();
        Self::issue_with_extensions(signer, subject, subject, &key, validity, serial, extensions)
    }

    /// Issues a self-signed certificate using `signer` for both the key and the
    /// signature (RSA or ECDSA).
    pub fn self_signed_general(
        signer: &CertSigner,
        subject: &DistinguishedName,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let key = signer.public_key();
        Self::issue_general(
            signer, subject, subject, &key, validity, serial, is_ca, dns_names,
        )
    }

    /// Issues a certificate from a verified PKCS#10 [`CertificationRequest`].
    ///
    /// The CSR's self-signature is checked first; the new certificate takes its
    /// subject, public key, and `subjectAltName` dNSNames from the request, and
    /// is signed by `signer` under `issuer`.
    ///
    /// This legacy helper copies only DNS names. To issue other name types,
    /// inspect [`CertificationRequest::subject_alt_general_names`], authorize
    /// each name and pass the approved extensions to [`Self::issue_with_extensions`].
    /// A valid CSR signature alone does not establish control of a name.
    pub fn issue_from_csr(
        signer: &CertSigner,
        issuer: &DistinguishedName,
        csr: &CertificationRequest,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
    ) -> Result<Certificate, Error> {
        csr.verify_self_signed()?;
        let subject = csr.subject()?;
        let subject_key = csr.public_key()?;
        let sans = csr.subject_alt_names()?;
        let san_refs: Vec<&str> = sans.iter().map(|s| s.as_str()).collect();
        Self::issue_general(
            signer,
            issuer,
            &subject,
            &subject_key,
            validity,
            serial,
            is_ca,
            &san_refs,
        )
    }

    /// Wraps existing certificate DER (validating only that it is a single
    /// SEQUENCE with no trailing bytes). Rejecting trailing junk is
    /// important so `to_der()` returns the same bytes a hash of the cert
    /// would commit to — two implementations parsing the same blob agree.
    pub fn from_der(der: Vec<u8>) -> Result<Certificate, Error> {
        let mut r = Reader::new(&der);
        r.read_sequence()?;
        r.finish()?;
        Ok(Certificate { der })
    }

    /// Parses a PEM `CERTIFICATE` document. The decoded body goes through the
    /// same structural check as [`Certificate::from_der`]: a single SEQUENCE
    /// with no trailing bytes.
    pub fn from_pem(pem: &str) -> Result<Certificate, Error> {
        Certificate::from_der(pem_decode(pem, PEM_LABEL)?)
    }

    /// Iterates over the `CERTIFICATE` blocks of a PEM bundle in file order.
    /// Each result owns the same DER bytes as [`Self::from_pem`]. Text and
    /// other PEM labels outside certificate blocks are ignored. A bundle
    /// without certificates yields no items.
    ///
    /// An unmatched, nested or unfinished certificate boundary or a decoding
    /// error produces an error and ends iteration. Collect into
    /// `Result<Vec<_>, _>` to reject the whole bundle on the first error.
    pub fn pem_iter(pem: &str) -> impl Iterator<Item = Result<Self, Error>> + '_ {
        let mut lines = pem.split_inclusive('\n');
        let mut offset = 0;
        let mut done = false;
        core::iter::from_fn(move || {
            if done {
                return None;
            }
            done = true;
            let mut start = None;
            for line in lines.by_ref() {
                let before = offset;
                offset += line.len();
                let marker = line.trim_ascii();
                if marker.starts_with("-----BEGIN CERTIFICATE-----") {
                    if start.is_some() || marker != "-----BEGIN CERTIFICATE-----" {
                        return Some(Err(Error::Malformed));
                    }
                    start = Some(offset);
                } else if marker.starts_with("-----END CERTIFICATE-----") {
                    let Some(first) = start else {
                        return Some(Err(Error::Malformed));
                    };
                    if marker != "-----END CERTIFICATE-----" {
                        return Some(Err(Error::Malformed));
                    }
                    let cert = crate::der::base64_decode(&pem[first..before])
                        .map_err(Error::from)
                        .and_then(Self::from_der);
                    done = cert.is_err();
                    return Some(cert);
                }
            }
            start.map(|_| Err(Error::Malformed))
        })
    }

    /// Returns the owned DER encoding without copying it.
    pub fn into_der(self) -> Vec<u8> {
        self.der
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// The PEM encoding.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, &self.der)
    }

    /// Splits the outer certificate into its three top-level parts.
    fn parts(&self) -> Result<CertParts<'_>, Error> {
        let mut outer = Reader::new(&self.der);
        let mut cert = outer.read_sequence()?;
        let tbs = cert.read_element()?;
        let sig_algid = cert.read_element()?;
        let signature = cert.read_bit_string()?;
        // Strict DER (X.690 §11): no trailing bytes inside the outer
        // SEQUENCE. Two parsers must agree on what was signed; trailing
        // junk inside the wrapper is both a covert channel and a
        // fingerprint-collision risk.
        cert.finish()?;
        Ok(CertParts {
            tbs,
            sig_algid,
            signature,
        })
    }

    /// Returns a sub-reader over the `TBSCertificate` contents, positioned at
    /// the issuer (version, serial, and inner signature algorithm skipped).
    fn tbs_after_algid(&self) -> Result<Reader<'_>, Error> {
        let tbs = self.parts()?.tbs;
        let mut outer = Reader::new(tbs);
        let mut seq = outer.read_sequence()?;
        if seq.peek_tag() == Some(tag::context(0)) {
            seq.read_tlv(tag::context(0))?; // version
        }
        seq.read_integer_bytes()?; // serialNumber
        seq.read_sequence()?; // inner signature AlgorithmIdentifier
        Ok(seq)
    }

    /// Returns the raw DER body of the certificate's `serialNumber` INTEGER
    /// (big-endian, strict-DER-canonical: at most one leading `0x00` to keep
    /// the value non-negative). Used to compare against CRL `userCertificate`
    /// entries during revocation checks.
    ///
    /// RFC 5280 §4.1.2.2 enforcement:
    /// * the value must be non-negative (handled by
    ///   [`Reader::read_unsigned_integer_bytes`], which rejects two's-
    ///   complement negatives at the DER layer);
    /// * the magnitude must fit in 20 octets — i.e. at most 20 value bytes,
    ///   plus an optional leading `0x00` sign byte when the high bit of the
    ///   first magnitude byte is set. CAs that issue 21+ octet serials are
    ///   non-conformant and have been used in past trust-store confusion
    ///   attacks to collide with shorter serials in CRL/OCSP comparisons.
    pub fn serial_bytes(&self) -> Result<&[u8], Error> {
        let tbs = self.parts()?.tbs;
        let mut outer = Reader::new(tbs);
        let mut seq = outer.read_sequence()?;
        if seq.peek_tag() == Some(tag::context(0)) {
            seq.read_tlv(tag::context(0))?; // version
        }
        let body = seq.read_unsigned_integer_bytes()?;
        // Strip an optional leading 0x00 sign byte (present iff the next
        // byte's high bit is set; strict-DER guarantees no other leading
        // 0x00). The remaining "magnitude" bytes must be ≤ 20.
        let magnitude_len = match body {
            [0x00, rest @ ..] if !rest.is_empty() => rest.len(),
            other => other.len(),
        };
        if magnitude_len > 20 {
            return Err(Error::Malformed);
        }
        Ok(body)
    }

    /// Returns the DER bytes of the inner `signature` AlgorithmIdentifier
    /// inside `TBSCertificate` (RFC 5280 §4.1.2.3). The outer
    /// `signatureAlgorithm` MUST match these bytes byte-for-byte; a
    /// difference indicates an algorithm-substitution attempt and triggers
    /// rejection in [`check_signature_algid_consistent`].
    pub(crate) fn inner_signature_algid_der(&self) -> Result<&[u8], Error> {
        let tbs = self.parts()?.tbs;
        let mut outer = Reader::new(tbs);
        let mut seq = outer.read_sequence()?;
        if seq.peek_tag() == Some(tag::context(0)) {
            seq.read_tlv(tag::context(0))?;
        }
        seq.read_integer_bytes()?;
        let bytes = seq.read_element()?;
        Ok(bytes)
    }

    /// Returns the DER bytes of the outer `signatureAlgorithm`
    /// AlgorithmIdentifier (RFC 5280 §4.1.1.2).
    pub(crate) fn outer_signature_algid_der(&self) -> Result<&[u8], Error> {
        Ok(self.parts()?.sig_algid)
    }

    /// RFC 5280 §4.1.1.2: the inner and outer signature AlgorithmIdentifier
    /// fields MUST be identical. We compare the raw DER (parameters
    /// included), which catches both OID and parameter mismatches.
    pub(crate) fn check_signature_algid_consistent(&self) -> Result<(), Error> {
        let inner = self.inner_signature_algid_der()?;
        let outer = self.outer_signature_algid_der()?;
        if inner == outer {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    /// The certificate issuer.
    pub fn issuer(&self) -> Result<DistinguishedName, Error> {
        let mut seq = self.tbs_after_algid()?;
        DistinguishedName::decode(&mut seq)
    }

    /// The raw DER bytes of the certificate's `issuer` field — the full
    /// `Name` TLV (`30 LL …`). Used for byte-exact chain-building matches
    /// (RFC 5280 §7.1 requires byte equality for issuer/subject linking).
    // Consumed only by the `tls`-gated path validator (`tls::pki`); dead under a
    // bare `x509` build (e.g. `--features pkcs12 --no-default-features`).
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    pub(crate) fn issuer_der(&self) -> Result<&[u8], Error> {
        let mut seq = self.tbs_after_algid()?;
        let bytes = seq.read_element()?;
        Ok(bytes)
    }

    /// The certificate subject.
    pub fn subject(&self) -> Result<DistinguishedName, Error> {
        let mut seq = self.tbs_after_algid()?;
        DistinguishedName::decode(&mut seq)?; // issuer
        Validity::decode(&mut seq)?; // validity
        DistinguishedName::decode(&mut seq)
    }

    /// The raw DER bytes of the certificate's `subject` field — the full
    /// `Name` TLV. Used for byte-exact chain-building matches, and as the
    /// issuer of what this certificate's key signs: see
    /// [`issue_with_issuer_der`](Self::issue_with_issuer_der) and
    /// [`CrlBuilder::with_issuer_der`](super::CrlBuilder::with_issuer_der).
    pub fn subject_der(&self) -> Result<&[u8], Error> {
        let mut seq = self.tbs_after_algid()?;
        seq.read_element()?; // issuer
        seq.read_element()?; // validity
        let bytes = seq.read_element()?;
        Ok(bytes)
    }

    /// The subject's RSA public key. `LIMBS` must match the key's modulus size.
    pub fn public_key<const LIMBS: usize>(&self) -> Result<RsaPublicKey<LIMBS>, Error> {
        let mut seq = self.tbs_after_algid()?;
        DistinguishedName::decode(&mut seq)?; // issuer
        Validity::decode(&mut seq)?; // validity
        DistinguishedName::decode(&mut seq)?; // subject
        let mut spki = seq.read_sequence()?;
        let alg = parse_oid(spki.read_sequence()?.read_oid()?)?;
        if alg.as_slice() != oid::RSA_ENCRYPTION {
            return Err(Error::UnsupportedAlgorithm);
        }
        let key_der = spki.read_bit_string()?;
        Ok(RsaPublicKey::from_pkcs1_der(key_der)?)
    }

    /// Verifies the certificate signature against `issuer_key`. Only
    /// `sha256WithRSAEncryption` is supported.
    ///
    /// As mandated by RFC 5280 §4.1.1.2, this first confirms the outer
    /// `signatureAlgorithm` is byte-identical to the inner
    /// `TBSCertificate.signature` AlgorithmIdentifier (via
    /// `check_signature_algid_consistent`), keeping this typed entry point
    /// uniform with [`verify_signature_with`](Self::verify_signature_with).
    pub fn verify_signature<const LIMBS: usize>(
        &self,
        issuer_key: &RsaPublicKey<LIMBS>,
    ) -> Result<(), Error> {
        self.check_signature_algid_consistent()?;
        let parts = self.parts()?;
        if super::sigalg::algid_oid(parts.sig_algid)? != oid::SHA256_WITH_RSA {
            return Err(Error::UnsupportedAlgorithm);
        }
        issuer_key.verify_pkcs1v15::<Sha256>(parts.tbs, parts.signature)?;
        Ok(())
    }

    /// The subject's public key as an algorithm-agnostic [`AnyPublicKey`]
    /// (every SPKI algorithm [`AnyPublicKey::from_spki_der`] accepts; an
    /// `id-RSASSA-PSS` key SPKI is [`AnyPublicKey::RsaPss`] with its RFC
    /// 4055 restriction preserved).
    ///
    /// [`AnyPublicKey::from_spki_der`]: super::AnyPublicKey::from_spki_der
    /// [`AnyPublicKey::RsaPss`]: super::AnyPublicKey::RsaPss
    pub fn subject_public_key(&self) -> Result<super::AnyPublicKey, Error> {
        super::AnyPublicKey::from_spki_der(self.spki_der()?)
    }

    /// **Insecure.** [`subject_public_key`](Self::subject_public_key) that
    /// also accepts RSA keys below 1024 bits (down to
    /// [`MIN_RSA_INSECURE_BITS`](crate::rsa::MIN_RSA_INSECURE_BITS), 256),
    /// via [`AnyPublicKey::from_spki_der_insecure`]. Pair it with a policy
    /// gate such as [`verify_signature_with_policy`](Self::verify_signature_with_policy)
    /// so the key size is still decided explicitly.
    ///
    /// [`AnyPublicKey::from_spki_der_insecure`]: super::AnyPublicKey::from_spki_der_insecure
    pub fn subject_public_key_insecure(&self) -> Result<super::AnyPublicKey, Error> {
        super::AnyPublicKey::from_spki_der_insecure(self.spki_der()?)
    }

    /// `true` when `key` is the subject public key this certificate certifies.
    ///
    /// Both sides are compared as their *canonical* `SubjectPublicKeyInfo`
    /// re-encoding ([`AnyPublicKey::to_spki_der`]), so the answer is
    /// independent of how the certificate happened to encode the key —
    /// non-canonical parameter encodings do not cause false negatives.
    /// Different algorithms (or the same algorithm on a different curve /
    /// parameter set) never match, with one deliberate exception: the two
    /// RSA forms ([`AnyPublicKey::Rsa`] and [`AnyPublicKey::RsaPss`]) are
    /// compared on the RSA key itself, so an RSA private key's public half
    /// (always the `rsaEncryption` form) matches a certificate that
    /// certifies the same modulus under an `id-RSASSA-PSS`
    /// AlgorithmIdentifier — the key does belong to that certificate; the
    /// PSS restriction governs how it may be *used*, which is
    /// [`subject_public_key`](Self::subject_public_key)'s job to report.
    /// Errors only when the certificate's SPKI cannot be parsed.
    ///
    /// This is the check behind "does this private key belong to this
    /// certificate": derive the public key from the private key and pass it
    /// here (e.g. before installing a TLS identity or signing with a CA key).
    ///
    /// [`AnyPublicKey::to_spki_der`]: super::AnyPublicKey::to_spki_der
    /// [`AnyPublicKey::Rsa`]: super::AnyPublicKey::Rsa
    /// [`AnyPublicKey::RsaPss`]: super::AnyPublicKey::RsaPss
    pub fn subject_public_key_matches(&self, key: &super::AnyPublicKey) -> Result<bool, Error> {
        use super::AnyPublicKey;
        // A pure comparison against a key the caller already holds, so the
        // small-RSA floor of the default parser protects nothing here.
        let certified = self.subject_public_key_insecure()?;
        Ok(match (&certified, key) {
            (AnyPublicKey::Rsa(a) | AnyPublicKey::RsaPss(a, _), AnyPublicKey::Rsa(b))
            | (AnyPublicKey::Rsa(a), AnyPublicKey::RsaPss(b, _)) => {
                a.to_pkcs1_der() == b.to_pkcs1_der()
            }
            _ => certified.to_spki_der() == key.to_spki_der(),
        })
    }

    /// The DER `SubjectPublicKeyInfo` exactly as encoded in the certificate
    /// (the full tag-length-value), borrowed from the stored DER.
    ///
    /// Unlike `subject_public_key()?.to_spki_der()` — which re-encodes the SPKI
    /// from the parsed key and so can differ for a non-canonically encoded
    /// certificate — this returns the original on-the-wire bytes. Hash these
    /// directly for public-key pinning (e.g. curl/OpenSSL
    /// `--pinnedpubkey sha256//…`, which pins `SHA-256(SPKI)`).
    pub fn spki_der(&self) -> Result<&[u8], Error> {
        let mut seq = self.tbs_after_algid()?;
        DistinguishedName::decode(&mut seq)?; // issuer
        Validity::decode(&mut seq)?; // validity
        DistinguishedName::decode(&mut seq)?; // subject
        Ok(seq.read_element()?) // full SubjectPublicKeyInfo TLV
    }

    /// The raw value of the `subjectPublicKey` BIT STRING (the key bits,
    /// with the leading unused-bits octet stripped, exactly as the wire
    /// carried them). Used to compute the `issuerKeyHash` field of an OCSP
    /// `CertID` (RFC 6960 §4.1.1): the hash MUST be over the SubjectPublicKey
    /// BIT STRING's value content excluding the tag, length, and number-of-
    /// unused-bits octets.
    #[allow(dead_code)]
    pub(crate) fn subject_public_key_bits(&self) -> Result<&[u8], Error> {
        let mut seq = self.tbs_after_algid()?;
        DistinguishedName::decode(&mut seq)?; // issuer
        Validity::decode(&mut seq)?; // validity
        DistinguishedName::decode(&mut seq)?; // subject
        let spki = seq.read_element()?; // full SubjectPublicKeyInfo TLV
        let mut spki_r = Reader::new(spki);
        let mut spki_seq = spki_r.read_sequence()?;
        spki_seq.read_sequence()?; // algid
        Ok(spki_seq.read_bit_string()?)
    }

    /// Verifies the certificate signature against `issuer`, dispatching on the
    /// certificate's `signatureAlgorithm` — OID and parameters, see
    /// [`signature_algorithm`](Self::signature_algorithm) — through
    /// [`crate::signature_registry`] (RSA PKCS#1 v1.5 and PSS, ECDSA on every
    /// supported curve, Ed25519/Ed448, SM2, ML-DSA, SLH-DSA).
    ///
    /// As mandated by RFC 5280 §4.1.1.2, this first confirms the outer
    /// `signatureAlgorithm` is byte-identical to the inner
    /// `TBSCertificate.signature` AlgorithmIdentifier (returning
    /// [`Error::Malformed`] otherwise), closing the signature-algorithm-
    /// confusion gap where an attacker pairs a strong inner algid with a weak
    /// (attacker-controlled) outer one. The check is idempotent, so callers
    /// such as the TLS path that already invoke
    /// `check_signature_algid_consistent`
    /// separately remain correct.
    ///
    /// SECURITY: this method applies **no** signature-algorithm-strength or
    /// key-size policy. A SHA-1- or MD5-based signature, or an undersized RSA
    /// key, will verify **successfully** here. Callers MUST enforce their own
    /// policy (e.g. `tls::pki::verify` gates each signature through
    /// `SignaturePolicy::permits` before trusting it). Do not treat a
    /// successful return as evidence the algorithm is acceptable.
    pub fn verify_signature_with(&self, issuer: &super::AnyPublicKey) -> Result<(), Error> {
        self.check_signature_algid_consistent()?;
        let parts = self.parts()?;
        let alg = super::SignatureAlgorithmIdentifier::from_der(parts.sig_algid)?;
        issuer.verify(&alg, parts.tbs, parts.signature)
    }

    /// [`verify_signature_with`](Self::verify_signature_with) behind a
    /// [`SignaturePolicy`](crate::signature_registry::SignaturePolicy) gate —
    /// the check the TLS chain validator applies to every chain signature:
    /// the registry entry the signature dispatches to must be on the
    /// policy's whitelist, and the issuer key must meet its key-size floors
    /// (RSA ≥ 2048 bits and EC ≥ 256-bit order under
    /// [`SignaturePolicy::modern`](crate::signature_registry::SignaturePolicy::modern)).
    /// A refused algorithm or key is [`Error::Verification`].
    ///
    /// This is how a non-TLS caller (e.g. an `openssl_x509_verify`
    /// equivalent) opts in to legacy keys: parse the issuer with
    /// [`subject_public_key_insecure`](Self::subject_public_key_insecure) and
    /// verify under `SignaturePolicy::modern().with_min_rsa_bits(512)`.
    pub fn verify_signature_with_policy(
        &self,
        issuer: &super::AnyPublicKey,
        policy: &crate::signature_registry::SignaturePolicy,
    ) -> Result<(), Error> {
        let alg = self.signature_algorithm()?;
        let algo = issuer
            .signature_algorithm(&alg)
            .ok_or(Error::Verification)?;
        if !policy.permits(algo, &issuer.to_spki_der()) {
            return Err(Error::Verification);
        }
        self.verify_signature_with(issuer)
    }

    /// The OID arcs of the certificate's outer `signatureAlgorithm` field,
    /// parameters ignored. Useful for inspection (e.g. CLI tooling printing
    /// a chain); routing a verify through the signature-algorithm registry
    /// takes [`signature_algorithm`](Self::signature_algorithm), which
    /// carries the parameters an `id-RSASSA-PSS` signature needs.
    pub fn signature_algorithm_oid(&self) -> Result<Vec<u64>, Error> {
        super::sigalg::algid_oid(self.parts()?.sig_algid)
    }

    /// The certificate's outer `signatureAlgorithm` — OID plus the
    /// parameters that select the verifier (the `RSASSA-PSS-params` of an
    /// `id-RSASSA-PSS` signature, RFC 4055 §3.1). See
    /// [`SignatureAlgorithmIdentifier::from_der`] for what is rejected.
    ///
    /// [`SignatureAlgorithmIdentifier::from_der`]: super::SignatureAlgorithmIdentifier::from_der
    pub fn signature_algorithm(&self) -> Result<super::SignatureAlgorithmIdentifier, Error> {
        super::SignatureAlgorithmIdentifier::from_der(self.parts()?.sig_algid)
    }

    /// The certificate's validity period (`notBefore` / `notAfter`).
    pub fn validity(&self) -> Result<Validity, Error> {
        let mut seq = self.tbs_after_algid()?;
        DistinguishedName::decode(&mut seq)?; // issuer
        Validity::decode(&mut seq)
    }

    /// The dNSName entries of the `subjectAltName` extension, or an empty list
    /// if the certificate has no such extension.
    pub fn subject_alt_names(&self) -> Result<Vec<String>, Error> {
        let mut names = Vec::new();
        self.walk_extensions(|id, _critical, value| {
            if id == oid::SUBJECT_ALT_NAME {
                parse_dns_names(value, &mut names)?;
            }
            Ok(())
        })?;
        Ok(names)
    }

    /// All subject alternative names in wire order, preserving their types.
    /// Returns an empty list when absent. Unlike [`Self::subject_alt_names`],
    /// this never filters out non-DNS entries. Returns
    /// [`Error::UnsupportedGeneralName`] for names that cannot be represented
    /// losslessly by [`GeneralName`].
    pub fn subject_alt_general_names(&self) -> Result<Vec<GeneralName>, Error> {
        let mut names = Vec::new();
        self.walk_extensions(|id, _, value| {
            if id == oid::SUBJECT_ALT_NAME {
                super::cert::parse_general_names(value, &mut names)?;
            }
            Ok(())
        })?;
        Ok(names)
    }

    /// Whether the certificate carries a `subjectAltName` extension at all —
    /// regardless of which `GeneralName` variants it holds.
    ///
    /// This is the predicate RFC 6125 §6.4.4 and the CA/Browser Forum Baseline
    /// Requirements attach the commonName fallback to: the subject
    /// commonName may stand in as a presented identifier **only** when the
    /// certificate has NO subjectAltName extension. A certificate whose SAN
    /// carries only `iPAddress` / `rfc822Name` / `uniformResourceIdentifier`
    /// entries has an empty [`Certificate::subject_alt_names`] list but is
    /// still SAN-bearing, and its commonName must be ignored — otherwise an
    /// IP-only certificate with a misleading `CN=login.bank.example` would
    /// authenticate that hostname.
    ///
    /// Callers doing their own identity matching want this predicate, not
    /// `subject_alt_names().is_empty()`.
    pub fn has_subject_alt_name(&self) -> Result<bool, Error> {
        let mut found = false;
        self.walk_extensions(|id, _critical, _value| {
            if id == oid::SUBJECT_ALT_NAME {
                found = true;
            }
            Ok(())
        })?;
        Ok(found)
    }

    /// The iPAddress entries of the `subjectAltName` extension, returned as
    /// the canonical 4-byte (IPv4) or 16-byte (IPv6) octet strings per
    /// RFC 5280 §4.2.1.6.
    ///
    /// IPv4-mapped-IPv6 addresses (`::ffff:0.0.0.0/96` — 16-byte entries
    /// whose first 10 bytes are zero and bytes 10..12 are `0xff 0xff`)
    /// are rejected: the host-level TCP/IP stack treats them as the
    /// embedded IPv4, but a name-constraints checker comparing 16-byte
    /// blobs would not. To avoid that scope confusion this accessor
    /// refuses to surface them at all; senders that genuinely mean to
    /// bind the IPv4 address should put it in a 4-byte iPAddress entry
    /// instead.
    pub fn subject_alt_ips(&self) -> Result<Vec<SanIp>, Error> {
        let mut out = Vec::new();
        self.walk_extensions(|id, _critical, value| {
            if id == oid::SUBJECT_ALT_NAME {
                parse_ip_addresses(value, &mut out)?;
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// The rfc822Name entries of the `subjectAltName` extension (RFC 5280
    /// §4.2.1.6), verbatim, or an empty list if the certificate has no such
    /// extension. Each entry must be non-empty printable ASCII (an IA5String
    /// with no control characters), else the certificate is `Malformed`.
    pub fn subject_alt_emails(&self) -> Result<Vec<String>, Error> {
        let mut out = Vec::new();
        self.walk_extensions(|id, _critical, value| {
            if id == oid::SUBJECT_ALT_NAME {
                walk_general_names(value, |t, v| {
                    if t == 0x81 {
                        out.push(String::from(ia5_san_name(v)?));
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// The uniformResourceIdentifier entries of the `subjectAltName`
    /// extension, verbatim, or an empty list if the certificate has no such
    /// extension. Each entry must be non-empty printable ASCII, else the
    /// certificate is `Malformed`.
    pub fn subject_alt_uris(&self) -> Result<Vec<String>, Error> {
        let mut out = Vec::new();
        self.walk_extensions(|id, _critical, value| {
            if id == oid::SUBJECT_ALT_NAME {
                walk_general_names(value, |t, v| {
                    if t == 0x86 {
                        out.push(String::from(ia5_san_name(v)?));
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// The directoryName entries of the `subjectAltName` extension as raw
    /// DER `Name` TLVs, or an empty list if the certificate has no such
    /// extension. Each entry must decode as an `RDNSequence`, else the
    /// certificate is `Malformed`.
    pub fn subject_alt_directory_names(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut out = Vec::new();
        self.walk_extensions(|id, _critical, value| {
            if id == oid::SUBJECT_ALT_NAME {
                walk_general_names(value, |t, v| {
                    if t == 0xA4 {
                        out.push(directory_name_tlv(v)?.to_vec());
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Bitmask of the `GeneralName` CHOICE alternatives present in the
    /// `subjectAltName` extension: bit `n` is set when at least one `[n]`
    /// entry exists (`otherName` is bit 0, `rfc822Name` bit 1, … ,
    /// `registeredID` bit 8). Zero when there is no such extension. Used by
    /// the chain validator to tell whether a name-constraint form it cannot
    /// evaluate would actually apply to this certificate.
    // Consumed only by the `tls`-gated path validator (`tls::pki`).
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    pub(crate) fn subject_alt_name_forms(&self) -> Result<u16, Error> {
        let mut forms = 0u16;
        self.walk_extensions(|id, _critical, value| {
            if id == oid::SUBJECT_ALT_NAME {
                walk_general_names(value, |t, _| {
                    let choice = t & 0x1f;
                    if choice <= 8 {
                        forms |= 1 << choice;
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        Ok(forms)
    }

    /// Every `GeneralName` of the `subjectAltName` extension as a raw
    /// `(tag, content)` pair, in wire order; empty when there is no such
    /// extension. Used by the chain validator to compare the name set of a
    /// re-issued pinned certificate against the pinned anchor's byte-for-byte.
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    pub(crate) fn subject_alt_name_entries(&self) -> Result<Vec<(u8, Vec<u8>)>, Error> {
        let mut out = Vec::new();
        self.walk_extensions(|id, _critical, value| {
            if id == oid::SUBJECT_ALT_NAME {
                walk_general_names(value, |t, v| {
                    out.push((t, v.to_vec()));
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns `(is_ca, path_len_constraint)` from the `basicConstraints`
    /// extension, or `None` if the certificate has none. `path_len_constraint`
    /// is `None` when omitted (i.e. unlimited).
    pub fn basic_constraints(&self) -> Result<Option<(bool, Option<u32>)>, Error> {
        let mut out = None;
        self.walk_extensions(|id, _critical, value| {
            if id == oid::BASIC_CONSTRAINTS {
                let mut r = Reader::new(value);
                let mut seq = r.read_sequence()?;
                // `cA BOOLEAN DEFAULT FALSE`: an explicit FALSE is not DER.
                let is_ca = super::read_default_false_boolean(&mut seq)?;
                let path_len = if !seq.is_empty() {
                    // Strict-DER unsigned INTEGER: no leading sign byte
                    // unnecessarily, no negative encodings, no empty body.
                    // `pathLenConstraint` must fit in u32 — reject ≥ 5 bytes
                    // (after the at-most-one permitted leading 0x00) before
                    // accumulation rather than relying on `checked_shl`,
                    // which doesn't detect value overflow (RFC 5280 §4.2.1.9).
                    let bytes = seq.read_unsigned_integer_bytes()?;
                    // Strip the at-most-one permitted leading 0x00.
                    let mag = if bytes.len() > 1 && bytes[0] == 0x00 {
                        &bytes[1..]
                    } else {
                        bytes
                    };
                    if mag.len() > 4 {
                        return Err(Error::Malformed);
                    }
                    let mut v: u32 = 0;
                    for &b in mag {
                        v = (v << 8) | b as u32;
                    }
                    Some(v)
                } else {
                    None
                };
                // RFC 5280 §4.2.1.9: pathLenConstraint is only meaningful
                // when cA=TRUE (and keyCertSign is asserted). A cA=FALSE
                // cert carrying one is malformed — reject it rather than
                // let two parsers disagree on what it means.
                if !is_ca && path_len.is_some() {
                    return Err(Error::Malformed);
                }
                // No trailing bytes inside the BasicConstraints SEQUENCE,
                // and nothing after it inside the extnValue.
                seq.finish()?;
                r.finish()?;
                out = Some((is_ca, path_len));
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns the parsed `nameConstraints` extension (RFC 5280 §4.2.1.10),
    /// or `None` if the certificate has none. The dNSName, iPAddress,
    /// rfc822Name, uniformResourceIdentifier and directoryName subtrees are
    /// surfaced by form; any other GeneralName form is recorded in
    /// [`NameSubtrees::unsupported_forms`] so the chain validator can fail
    /// closed when a subordinate certificate presents a name of that form.
    pub fn name_constraints(&self) -> Result<Option<NameConstraints>, Error> {
        let mut out: Option<NameConstraints> = None;
        self.walk_extensions(|id, _critical, value| {
            if id == oid::NAME_CONSTRAINTS {
                out = Some(parse_name_constraints(value)?);
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns the `policyIdentifier` OIDs from the `certificatePolicies`
    /// extension (RFC 5280 §4.2.1.4), in order, or an empty list if the
    /// certificate has no such extension. `anyPolicy` (2.5.29.32.0) is
    /// surfaced like any other OID — the policy-tree validator interprets it.
    ///
    /// Policy qualifiers are parsed-past but not returned (only the leading
    /// `policyIdentifier` of each `PolicyInformation` is needed for path
    /// validation). The second flag of the tuple reports whether the
    /// extension was marked critical.
    ///
    /// At most 256 `PolicyInformation` entries are accepted; a longer list is
    /// rejected as malformed (it bounds RFC 5280 §6.1 policy-tree fan-out).
    #[allow(clippy::type_complexity)]
    pub fn certificate_policies(&self) -> Result<Option<(Vec<Vec<u64>>, bool)>, Error> {
        let mut out: Option<(Vec<Vec<u64>>, bool)> = None;
        self.walk_extensions(|id, critical, value| {
            if id == oid::CERTIFICATE_POLICIES {
                let mut oids = Vec::new();
                let mut r = Reader::new(value);
                let mut seq = r.read_sequence()?;
                // RFC 5280 §4.2.1.4: `certificatePolicies ::= SEQUENCE SIZE
                // (1..MAX) OF PolicyInformation` — an empty list is malformed.
                if seq.is_empty() {
                    return Err(Error::Malformed);
                }
                // PolicyInformation ::= SEQUENCE { policyIdentifier OID,
                //   policyQualifiers SEQUENCE OF .. OPTIONAL }
                while !seq.is_empty() {
                    let mut pi = seq.read_sequence()?;
                    let pid = parse_oid(pi.read_oid()?)?;
                    // RFC 5280 §4.2.1.4: at most one PolicyInformation per
                    // policyIdentifier. A duplicate is a parser-confusion
                    // vector (two validators disagreeing on which entry wins),
                    // so reject it.
                    if oids
                        .iter()
                        .any(|p: &Vec<u64>| p.as_slice() == pid.as_slice())
                    {
                        return Err(Error::Malformed);
                    }
                    if oids.len() >= MAX_POLICY_ENTRIES {
                        return Err(Error::Malformed);
                    }
                    oids.push(pid);
                    // Ignore the optional policyQualifiers (we don't surface
                    // them) but require a clean structure: any remaining
                    // element is the qualifiers SEQUENCE, which we skip.
                    if !pi.is_empty() {
                        pi.read_element()?;
                    }
                    pi.finish()?;
                }
                r.finish()?;
                out = Some((oids, critical));
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns the `policyMappings` extension (RFC 5280 §4.2.1.5) as a list of
    /// `(issuerDomainPolicy, subjectDomainPolicy)` OID pairs, or `None` if
    /// absent. The boolean reports the extension's critical flag.
    ///
    /// RFC 5280 §4.2.1.5: a CA MUST NOT map to or from `anyPolicy`; such a
    /// mapping is rejected as malformed.
    ///
    /// At most 256 pairs are accepted; a longer list is rejected as
    /// malformed (it bounds RFC 5280 §6.1 policy-tree fan-out).
    #[allow(clippy::type_complexity)]
    pub fn policy_mappings(&self) -> Result<Option<(Vec<(Vec<u64>, Vec<u64>)>, bool)>, Error> {
        let mut out: Option<(Vec<(Vec<u64>, Vec<u64>)>, bool)> = None;
        self.walk_extensions(|id, critical, value| {
            if id == oid::POLICY_MAPPINGS {
                let mut pairs = Vec::new();
                let mut r = Reader::new(value);
                let mut seq = r.read_sequence()?;
                if seq.is_empty() {
                    // SEQUENCE SIZE (1..MAX): an empty mapping list is malformed.
                    return Err(Error::Malformed);
                }
                while !seq.is_empty() {
                    let mut m = seq.read_sequence()?;
                    let issuer = parse_oid(m.read_oid()?)?;
                    let subject = parse_oid(m.read_oid()?)?;
                    m.finish()?;
                    // RFC 5280 §4.2.1.5: neither domain policy may be anyPolicy.
                    if issuer.as_slice() == oid::ANY_POLICY || subject.as_slice() == oid::ANY_POLICY
                    {
                        return Err(Error::Malformed);
                    }
                    if pairs.len() >= MAX_POLICY_ENTRIES {
                        return Err(Error::Malformed);
                    }
                    pairs.push((issuer, subject));
                }
                r.finish()?;
                out = Some((pairs, critical));
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns the `policyConstraints` extension (RFC 5280 §4.2.1.11) as
    /// `(requireExplicitPolicy, inhibitPolicyMapping)` skip-counts, each
    /// `Option<u32>` (`None` when that field is absent). The boolean reports
    /// the critical flag. Returns `None` for the whole tuple if the
    /// certificate carries no `policyConstraints` extension.
    #[allow(clippy::type_complexity)]
    pub fn policy_constraints(&self) -> Result<Option<(Option<u32>, Option<u32>, bool)>, Error> {
        let mut out: Option<(Option<u32>, Option<u32>, bool)> = None;
        self.walk_extensions(|id, critical, value| {
            if id == oid::POLICY_CONSTRAINTS {
                let mut r = Reader::new(value);
                let mut seq = r.read_sequence()?;
                // PolicyConstraints ::= SEQUENCE {
                //   requireExplicitPolicy [0] SkipCerts OPTIONAL,
                //   inhibitPolicyMapping  [1] SkipCerts OPTIONAL }
                // SkipCerts ::= INTEGER (0..MAX). The fields are IMPLICIT-
                // tagged on a primitive INTEGER, so they carry the PRIMITIVE
                // context tags 0x80 ([0]) / 0x81 ([1]) — not the constructed
                // 0xA0 / 0xA1.
                const CTX0: u8 = 0x80;
                const CTX1: u8 = 0x81;
                let require = if seq.peek_tag() == Some(CTX0) {
                    Some(read_skipcerts(seq.read_tlv(CTX0)?)?)
                } else {
                    None
                };
                let inhibit = if seq.peek_tag() == Some(CTX1) {
                    Some(read_skipcerts(seq.read_tlv(CTX1)?)?)
                } else {
                    None
                };
                seq.finish()?;
                r.finish()?;
                // RFC 5280 §4.2.1.11: the extension MUST carry at least one
                // of the two fields — an empty SEQUENCE is malformed.
                if require.is_none() && inhibit.is_none() {
                    return Err(Error::Malformed);
                }
                out = Some((require, inhibit, critical));
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns the `inhibitAnyPolicy` skip-count (RFC 5280 §4.2.1.14), or
    /// `None` if the extension is absent. The boolean reports the critical
    /// flag (the RFC requires this extension to be critical).
    pub fn inhibit_any_policy(&self) -> Result<Option<(u32, bool)>, Error> {
        let mut out: Option<(u32, bool)> = None;
        self.walk_extensions(|id, critical, value| {
            if id == oid::INHIBIT_ANY_POLICY {
                // InhibitAnyPolicy ::= SkipCerts ::= INTEGER (0..MAX).
                let mut r = Reader::new(value);
                let n = read_skipcerts(r.read_tlv(tag::INTEGER)?)?;
                r.finish()?;
                out = Some((n, critical));
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns the raw inner DER (the `extnValue` body) of the
    /// `SignedCertificateTimestampList` extension (RFC 6962 §3.3), or `None`
    /// if the certificate carries no embedded-SCT extension. The body is the
    /// DER OCTET STRING wrapping the TLS-serialized SCT list — see
    /// [`crate::x509::sct`] for parsing.
    pub fn sct_list_extension(&self) -> Result<Option<Vec<u8>>, Error> {
        let mut out = None;
        self.walk_extensions(|id, _critical, value| {
            if id == oid::SCT_LIST {
                out = Some(value.to_vec());
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns the raw DER `TBSCertificate` element (tag-length-value) — the
    /// bytes the certificate signature commits to. Exposed for RFC 6962
    /// precertificate reconstruction in [`crate::x509::sct`].
    pub(crate) fn tbs_der(&self) -> Result<&[u8], Error> {
        Ok(self.parts()?.tbs)
    }

    /// Returns the `keyUsage` bit-mask, or `None` if the certificate has no
    /// such extension. The mask is read MSB-first per BIT STRING wire order:
    /// `keyUsage` bit 0 (`digitalSignature`) appears in `mask & 0x80`,
    /// bit 5 (`keyCertSign`) in `mask & 0x04`, etc.
    pub fn key_usage(&self) -> Result<Option<u16>, Error> {
        let mut out = None;
        self.walk_extensions(|id, _critical, value| {
            if id == oid::KEY_USAGE {
                // Parse the BIT STRING manually so we accept non-zero unused-
                // bits prefixes (the `Reader::read_bit_string` helper only
                // handles `unused_bits == 0`, which is fine for SPKI keys but
                // not for `keyUsage`).
                let mut r = Reader::new(value);
                let raw = r.read_tlv(tag::BIT_STRING)?;
                if raw.is_empty() {
                    return Err(Error::Malformed);
                }
                // X.690 §8.6.2.2: `unused_bits` is in the range 0..=7.
                if raw[0] > 7 {
                    return Err(Error::Malformed);
                }
                let unused = raw[0];
                let bytes = &raw[1..];
                // DER §11.2.1: the `unused` trailing bits of the final content
                // octet MUST be zero. A BIT STRING that declares N unused bits
                // but leaves any of them set is non-canonical — reject it,
                // matching the codebase's strict-DER stance (it rejects
                // non-canonical INTEGERs and trailing data elsewhere). With no
                // content octets there are no trailing bits, so `unused` must
                // also be 0 (an empty BIT STRING cannot have unused bits).
                if let Some(&last) = bytes.last() {
                    if unused > 0 && (last & ((1u8 << unused) - 1)) != 0 {
                        return Err(Error::Malformed);
                    }
                } else if unused != 0 {
                    return Err(Error::Malformed);
                }
                // DER §11.2.2 (named bit list): trailing zero bits are
                // removed, so the final content octet is never 0x00 and
                // `KeyUsage` (nine named bits) never needs more than two
                // octets. Anything longer either carries bits RFC 5280 does
                // not define or pads with zero octets a strict decoder
                // would not emit — reject both rather than silently ignore
                // the extra octets.
                if bytes.len() > 2 || bytes.last() == Some(&0) {
                    return Err(Error::Malformed);
                }
                let mut mask: u16 = 0;
                if !bytes.is_empty() {
                    mask |= bytes[0] as u16;
                }
                if bytes.len() > 1 {
                    mask |= (bytes[1] as u16) << 8;
                }
                // No trailing bytes after the BIT STRING inside extnValue.
                r.finish()?;
                out = Some(mask);
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns the OIDs in the `extKeyUsage` extension, or an empty list if
    /// absent.
    pub fn extended_key_usages(&self) -> Result<Vec<Vec<u64>>, Error> {
        let mut out = Vec::new();
        self.walk_extensions(|id, _critical, value| {
            if id == oid::EXT_KEY_USAGE {
                let mut r = Reader::new(value);
                let mut seq = r.read_sequence()?;
                // RFC 5280 §4.2.1.12: `ExtKeyUsageSyntax ::= SEQUENCE SIZE
                // (1..MAX) OF KeyPurposeId`. An empty list is malformed —
                // and must not be mistaken for "no extKeyUsage extension"
                // (an unconstrained certificate) by callers that key off
                // the returned list being empty.
                if seq.is_empty() {
                    return Err(Error::Malformed);
                }
                while !seq.is_empty() {
                    let raw = seq.read_oid()?;
                    out.push(parse_oid(raw)?);
                }
                // No trailing bytes after the SEQUENCE inside extnValue.
                r.finish()?;
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns every v3 extension carried by this certificate, in order.
    /// Used by the CLI's `x509 -text -ext` dump and the chain validator
    /// for unknown-critical detection.
    pub fn extensions(&self) -> Result<Vec<Extension>, Error> {
        let mut out = Vec::new();
        self.walk_extensions(|id, critical, value| {
            out.push(Extension {
                oid: id.to_vec(),
                critical,
                value: value.to_vec(),
            });
            Ok(())
        })?;
        Ok(out)
    }

    /// Walks the certificate's extensions and returns the OIDs of every entry
    /// marked `critical = true`. Used by chain validation to enforce RFC 5280
    /// §4.2: any critical extension the verifier doesn't understand must
    /// cause the certificate to be rejected.
    pub(crate) fn critical_extension_oids(&self) -> Result<Vec<Vec<u64>>, Error> {
        let mut out = Vec::new();
        self.walk_extensions(|id, critical, _value| {
            if critical {
                out.push(id.to_vec());
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// The certificate's X.509 version as a number (1, 2 or 3), read from the
    /// TBSCertificate `version` field (absent means v1, RFC 5280 §4.1.2.1).
    pub(crate) fn version(&self) -> Result<u8, Error> {
        let tbs_bytes = self.parts()?.tbs;
        let mut outer = Reader::new(tbs_bytes);
        let mut seq = outer.read_sequence()?;
        if seq.peek_tag() == Some(tag::context(0)) {
            let body = seq.read_tlv(tag::context(0))?;
            let mut vr = Reader::new(body);
            let v = vr.read_integer_bytes()?;
            vr.finish()?;
            // INTEGER 0 ⇒ v1, INTEGER 1 ⇒ v2, INTEGER 2 ⇒ v3.
            match v {
                [0] => Ok(1),
                [1] => Ok(2),
                [2] => Ok(3),
                _ => Err(Error::Malformed),
            }
        } else {
            // Default is v1 when the version field is absent.
            Ok(1)
        }
    }

    /// Walks the certificate's `extensions` field, calling `f(oid, critical,
    /// value)` for each entry. Returns `Ok(())` if the certificate has no
    /// extensions block at all.
    fn walk_extensions(
        &self,
        mut f: impl FnMut(&[u64], bool, &[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        // RFC 5280 §4.1.2.1: the extensions field MUST only be present when
        // version is v3 (`INTEGER 2`). Re-parse the version field from the
        // raw TBSCertificate so we can enforce this constraint regardless
        // of what `tbs_after_algid` chose to skip.
        let version = self.version()?;

        let mut seq = self.tbs_after_algid()?;
        // The names are validated exactly as `DistinguishedName::decode`
        // would, without building their strings: every extension accessor
        // must still reject a certificate with a malformed issuer/subject.
        DistinguishedName::skip(&mut seq)?; // issuer
        Validity::decode(&mut seq)?; // validity
        DistinguishedName::skip(&mut seq)?; // subject
        seq.read_element()?; // subjectPublicKeyInfo

        // Skip the optional issuerUniqueID [1] and subjectUniqueID [2]
        // (IMPLICIT primitive context tags 0x81 / 0x82), each at most once
        // and in that order. RFC 5280 §4.1.2.8 permits these in v2 / v3 only
        // — a v1 cert carrying them is malformed, and we will reject any
        // v1/v2 cert that exposes an extensions block below anyway.
        if seq.peek_tag() == Some(0x81) {
            seq.read_element()?;
        }
        if seq.peek_tag() == Some(0x82) {
            seq.read_element()?;
        }
        // What remains is the optional [3] EXPLICIT extensions wrapper
        // (constructed context tag 0xA3) and nothing else. Any other element
        // here — a stray `[4]`, a repeated unique ID, junk — is malformed.
        // Returning "no extensions" on an unexpected tag (as this once did)
        // silently dropped every extension of a certificate with a stray
        // element spliced in before `[3]`: basicConstraints, keyUsage and the
        // SAN all vanished while `check_well_formed` still passed, a parser
        // differential against every verifier that parses TBSCertificate to
        // the end.
        match seq.peek_tag() {
            None => {
                seq.finish()?;
                return Ok(());
            }
            Some(t) if t == tag::context(3) => {}
            Some(_) => return Err(Error::Malformed),
        }
        // RFC 5280 §4.1.2.1: extensions MUST only appear in v3 certificates.
        // Reject any v1 / v2 certificate that carries an `[3] extensions`
        // block — historically a downgrade vector when a verifier was
        // lulled into reading critical extensions (basicConstraints,
        // keyUsage, …) from a cert it then treated as pre-v3 and so
        // exempted from extension-driven policy.
        if version < 3 {
            return Err(Error::Malformed);
        }
        let wrapper = seq.read_tlv(tag::context(3))?;
        // `extensions` is the last TBSCertificate field (RFC 5280 §4.1):
        // nothing may follow it.
        seq.finish()?;
        let mut outer = Reader::new(wrapper);
        let mut exts = outer.read_sequence()?;
        // No trailing bytes between the extensions SEQUENCE and the end of
        // the [3] wrapper.
        outer.finish()?;
        // RFC 5280 §4.1.2.9: `Extensions ::= SEQUENCE SIZE (1..MAX) OF
        // Extension` — a present-but-empty extensions block is malformed.
        if exts.is_empty() {
            return Err(Error::Malformed);
        }

        // RFC 5280 §4.2: "A certificate MUST NOT include more than one
        // instance of a particular extension." Track seen OIDs and reject
        // a duplicate at the first repetition. Without this check, two
        // parsers that disagree on which copy wins (the first or the last)
        // can be steered to opposite policy decisions on the same cert —
        // the classic CVE-2014-1568 / CVE-2020-0601 shape.
        //
        // The OIDs are compared as their DER bodies: `parse_oid` accepts
        // only the canonical encoding, so two bodies name the same OID
        // exactly when they are byte-equal.
        let mut seen: Vec<&[u8]> = Vec::new();
        while !exts.is_empty() {
            let mut ext = exts.read_sequence()?;
            let id_der = ext.read_oid()?;
            let id = parse_oid(id_der)?;
            if seen.contains(&id_der) {
                return Err(Error::Malformed);
            }
            // Bound the quadratic duplicate scan (see `MAX_CERT_EXTENSIONS`)
            // before it is fed another entry.
            if seen.len() >= MAX_CERT_EXTENSIONS {
                return Err(Error::Malformed);
            }
            seen.push(id_der);
            let critical = super::read_default_false_boolean(&mut ext)?;
            let value = ext.read_octet_string()?;
            // No trailing bytes inside the Extension SEQUENCE after extnValue.
            ext.finish()?;
            f(&id, critical, value)?;
        }
        Ok(())
    }

    /// Checks that the certificate is structurally well-formed: the outer
    /// SEQUENCE, signature algorithm and value, and every parsed `TBSCertificate`
    /// field (issuer, validity, subject, SPKI, extensions). Returns
    /// [`Error::Malformed`] on any structural defect.
    pub fn check_well_formed(&self) -> Result<(), Error> {
        self.parts()?; // outer structure: tbs, signatureAlgorithm, signature
        self.issuer()?;
        self.validity()?;
        self.subject()?;
        self.subject_alt_names()?; // walks SPKI + extensions
        Ok(())
    }
}

/// Parses a `SubjectAltName` value (`SEQUENCE OF GeneralName`), collecting
/// the dNSName (`[2] IA5String`, tag 0x82) entries.
///
/// The validation here is intentionally strict beyond a literal reading of
/// RFC 5280 §4.2.1.6 (which only requires IA5). Each entry must additionally:
///
/// * be non-empty (zero-length dNSName entries are nonsense and exist only
///   to confuse downstream matchers);
/// * contain only printable ASCII (`0x20..=0x7E`) — control characters
///   (including NUL) are rejected to defeat embedded-NUL host confusion in
///   any consumer that forwards the parsed `String` across an FFI boundary
///   or into a log line that splits on `\n`;
/// * NOT be an IP literal in disguise. RFC 6125 §6.5.2: implementations
///   "MUST NOT seek a match for a reference identifier of CN-ID or DNS-ID
///   if the presented identifiers include an IP address". The cheapest way
///   to enforce that is at parse time: dNSName entries shaped like an IPv4
///   address `inet_aton` accepts ([`looks_like_ip_literal`]) or containing
///   a colon (any IPv6 form) are rejected here so they can never reach the
///   hostname matcher. IPs belong in the iPAddress (`[7]`) slot — see
///   [`Certificate::subject_alt_ips`];
/// * have no empty label ([`has_empty_dns_label`]): `a..b`, `.a`, `a..`.
pub(super) fn parse_dns_names(der: &[u8], out: &mut Vec<String>) -> Result<(), Error> {
    walk_general_names(der, |t, value| {
        if t == 0x82 {
            out.push(dns_san_name(value)?);
        }
        Ok(())
    })
}

fn dns_san_name(value: &[u8]) -> Result<String, Error> {
    let s = ia5_san_name(value)?;
    if looks_like_ip_literal(s) || has_empty_dns_label(s) {
        return Err(Error::Malformed);
    }
    Ok(String::from(s))
}

/// Typed, lossless decoding shared by certificate and request inspection.
pub(super) fn parse_general_names(der: &[u8], out: &mut Vec<GeneralName>) -> Result<(), Error> {
    walk_general_names(der, |t, value| {
        out.push(match t {
            0x81 => GeneralName::Email(ia5_san_name(value)?.into()),
            0x82 => GeneralName::Dns(dns_san_name(value)?),
            0x86 => GeneralName::Uri(ia5_san_name(value)?.into()),
            0x87 => match ip_san(value)? {
                SanIp::V4(ip) => GeneralName::IpV4(ip),
                SanIp::V6(ip) => GeneralName::IpV6(ip),
            },
            0xa4 => {
                let mut r = Reader::new(value);
                let dn = DistinguishedName::decode(&mut r)?;
                r.finish()?;
                // DistinguishedName models a subset of X.501. Never
                // silently discard attributes or reorder an RDN sequence.
                if dn.to_der() != value {
                    return Err(Error::UnsupportedGeneralName(t));
                }
                GeneralName::DirectoryName(dn)
            }
            _ => return Err(Error::UnsupportedGeneralName(t)),
        });
        Ok(())
    })
}

/// Walks a `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName` body
/// (the value of a `subjectAltName` extension), handing each entry's raw
/// tag and content octets to `f`. An empty list, or trailing bytes after
/// the SEQUENCE, is `Malformed`.
fn walk_general_names(
    der: &[u8],
    mut f: impl FnMut(u8, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut reader = Reader::new(der);
    let mut seq = reader.read_sequence()?;
    // RFC 5280 §4.2.1.6: `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF
    // GeneralName` — an empty subjectAltName is malformed.
    if seq.is_empty() {
        return Err(Error::Malformed);
    }
    while !seq.is_empty() {
        let (t, value) = seq.read_any()?;
        f(t, value)?;
    }
    // No trailing bytes after the SEQUENCE inside extnValue.
    reader.finish()?;
    Ok(())
}

/// Validates a SAN entry carried as an IA5String (dNSName, rfc822Name,
/// uniformResourceIdentifier): non-empty printable ASCII only, see
/// [`ia5_name`]. A constraint may legitimately be empty (a dNSName `""`
/// covers every host); a presented name may not.
fn ia5_san_name(value: &[u8]) -> Result<&str, Error> {
    if value.is_empty() {
        return Err(Error::Malformed);
    }
    ia5_name(value)
}

/// An iPAddress SAN entry surfaced from a parsed cert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SanIp {
    /// 4-byte IPv4 address as stored in the SAN.
    V4([u8; 4]),
    /// 16-byte IPv6 address (an IPv4-mapped form is rejected at parse
    /// time and never appears here).
    V6([u8; 16]),
}

/// Parses iPAddress (`[7] OCTET STRING`, tag 0x87) entries from a SAN
/// extension body. 4-byte entries are returned as `V4`; 16-byte entries
/// as `V6`, with IPv4-mapped-IPv6 (`::ffff:0.0.0.0/96`) rejected as
/// Malformed.
fn parse_ip_addresses(der: &[u8], out: &mut Vec<SanIp>) -> Result<(), Error> {
    walk_general_names(der, |t, value| {
        if t == 0x87 {
            out.push(ip_san(value)?);
        }
        Ok(())
    })
}

fn ip_san(value: &[u8]) -> Result<SanIp, Error> {
    if let Ok(v4) = <[u8; 4]>::try_from(value) {
        return Ok(SanIp::V4(v4));
    }
    let v6 = <[u8; 16]>::try_from(value).map_err(|_| Error::Malformed)?;
    // Preserve the existing rejection of IPv4-mapped IPv6 addresses.
    if core::net::Ipv6Addr::from(v6).to_ipv4_mapped().is_some() {
        return Err(Error::Malformed);
    }
    Ok(SanIp::V6(v6))
}

/// True if `s` is shaped like an IP literal: any string containing a colon
/// (IPv6 in any form), or one whose last label (after a single trailing dot)
/// is all decimal digits or `0x`/`0X` followed by hex digits. The latter
/// covers every form libc's `inet_aton` (and so `getaddrinfo`, `ping`,
/// `curl`, ...) resolves as an IPv4 address without DNS: the dotted quad,
/// but also `10.1`, `2130706433`, `0x7f.1` and octal `010.0.0.1`. A strict
/// dotted-quad test missed those, so such a dNSName SAN reached an IP while
/// dodging iPAddress name constraints. No real top-level domain is
/// all-numeric (RFC 3696 §2), so names such as `1password.com` or
/// `123.example` are unaffected. Used at parse time (dNSName entries that
/// look like IPs are rejected outright) and by the hostname matcher (an
/// IP-shaped host or pattern matches no dNSName).
pub(crate) fn looks_like_ip_literal(s: &str) -> bool {
    if s.bytes().any(|b| b == b':') {
        return true;
    }
    let s = s.strip_suffix('.').unwrap_or(s);
    let last = s.rsplit('.').next().unwrap_or(s);
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    match last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

/// True if the DNS name `s` has an empty label: a leading dot, `..`, or
/// more than one trailing dot (a single trailing dot, the explicit-FQDN
/// form, is not an empty label). Such a name is no valid host name, and
/// stripping only one trailing dot left `victim.com..` distinct from (and so
/// outside an excluded subtree for) `victim.com`.
pub(crate) fn has_empty_dns_label(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    s.split('.').any(str::is_empty)
}

/// Parses an IPv4 dotted-quad string into 4 bytes. Returns `None` for
/// anything that is not exactly four canonical decimal labels in `0..=255`:
/// each label is 1–3 ASCII digits, with no sign and no leading zero (`"0"`
/// itself excepted).
///
/// The strictness is the point. `str::parse::<u32>` (used here before)
/// accepts `"+10"` and `"010"`, so `"010.0.0.1"` parsed as 10.0.0.1 — while
/// libc's `inet_aton` reads a leading-zero label as *octal* (`010` = 8) and
/// connects to 8.0.0.1. A reference identifier that means one address to
/// the resolver must not be matched against an iPAddress SAN as another.
/// Such ambiguous forms now parse as nothing, so they authenticate nothing:
/// they are not IP literals, and the dNSName matcher refuses IP-shaped
/// hosts.
pub(crate) fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut count = 0usize;
    for label in s.split('.') {
        if count >= 4 {
            return None;
        }
        let digits = label.as_bytes();
        if digits.is_empty()
            || digits.len() > 3
            || !digits.iter().all(u8::is_ascii_digit)
            || (digits.len() > 1 && digits[0] == b'0')
        {
            return None;
        }
        let n = digits
            .iter()
            .fold(0u32, |acc, d| acc * 10 + u32::from(d - b'0'));
        if n > 255 {
            return None;
        }
        out[count] = n as u8;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    Some(out)
}

/// Parsed `nameConstraints` extension (RFC 5280 §4.2.1.10).
///
/// Every subtree form the chain validator evaluates — dNSName, iPAddress,
/// rfc822Name, uniformResourceIdentifier and directoryName — is surfaced in
/// its own list of [`NameSubtrees`]. The remaining `GeneralName` forms
/// (otherName, x400Address, ediPartyName, registeredID) cannot be matched
/// by this crate; a subtree of such a form is recorded in
/// [`NameSubtrees::unsupported_forms`] so the validator can fail closed
/// exactly when a subordinate certificate presents a name of that form,
/// and stay silent otherwise (a name form with no name in the certificate
/// has nothing to constrain).
///
/// Per RFC 5280 §6.1.4, the constraints apply regardless of whether the
/// extension was marked critical.
#[derive(Clone, Debug, Default)]
pub struct NameConstraints {
    /// `permittedSubtrees`: for every name form with at least one entry
    /// here, each name of that form in a subordinate certificate must fall
    /// within one of the entries. A form with no entry is unrestricted.
    pub permitted: NameSubtrees,
    /// `excludedSubtrees`: a name matching any entry is refused.
    pub excluded: NameSubtrees,
}

impl NameConstraints {
    /// Bitmask (`1 << choice`) of the `GeneralName` CHOICE alternatives that
    /// appear in either subtree list but cannot be evaluated by this crate.
    /// See [`NameSubtrees::unsupported_forms`].
    pub fn unsupported_forms(&self) -> u16 {
        self.permitted.unsupported_forms | self.excluded.unsupported_forms
    }
}

/// One `GeneralSubtrees` list of a [`NameConstraints`] extension, split by
/// `GeneralName` form.
#[derive(Clone, Debug, Default)]
pub struct NameSubtrees {
    /// dNSName subtrees. `".example.com"` covers any host ending with
    /// `.example.com`; `"example.com"` covers that exact name plus any
    /// subdomain; `""` covers every host.
    pub dns: Vec<String>,
    /// iPAddress subtrees as `(address_octets, mask_octets)`: 4 + 4 bytes
    /// for IPv4, 16 + 16 for IPv6, the mask always in CIDR form.
    pub ip: Vec<(Vec<u8>, Vec<u8>)>,
    /// rfc822Name subtrees, verbatim: a full mailbox (`user@example.com`),
    /// a host (`example.com`: every mailbox at exactly that host) or a
    /// leading-dot domain (`.example.com`: every mailbox at any subdomain,
    /// not the domain itself).
    pub email: Vec<String>,
    /// uniformResourceIdentifier subtrees, verbatim. They constrain the
    /// host component of a URI and take the host / leading-dot domain forms
    /// of [`NameSubtrees::email`].
    pub uri: Vec<String>,
    /// directoryName subtrees as the raw DER `Name` TLV. A subtree matches
    /// a distinguished name when its RDN sequence is a prefix of the name's
    /// (RFC 5280 §7.1, each RDN compared byte-for-byte, as the crate does
    /// for issuer/subject chaining). An empty `Name` is a prefix of every
    /// name.
    pub directory: Vec<Vec<u8>>,
    /// Bitmask of the `GeneralName` CHOICE alternatives this list mentions
    /// that the crate cannot evaluate: bit `n` is set for `[n]`, so
    /// `otherName` is `1 << 0`, `x400Address` `1 << 3`, `ediPartyName`
    /// `1 << 5` and `registeredID` `1 << 8`. Every bit outside that set is
    /// always clear.
    pub unsupported_forms: u16,
}

/// Parses a `nameConstraints` extension body (the inner SEQUENCE of
/// `permittedSubtrees [0] OPTIONAL` and `excludedSubtrees [1] OPTIONAL`).
fn parse_name_constraints(value: &[u8]) -> Result<NameConstraints, Error> {
    let mut out = NameConstraints::default();
    let mut r = Reader::new(value);
    let mut seq = r.read_sequence()?;
    let mut any_subtrees = false;
    // permittedSubtrees [0] IMPLICIT GeneralSubtrees → constructed tag 0xA0.
    if seq.peek_tag() == Some(tag::context(0)) {
        any_subtrees = true;
        let body = seq.read_tlv(tag::context(0))?;
        parse_subtrees(body, &mut out.permitted)?;
    }
    if seq.peek_tag() == Some(tag::context(1)) {
        any_subtrees = true;
        let body = seq.read_tlv(tag::context(1))?;
        parse_subtrees(body, &mut out.excluded)?;
    }
    seq.finish()?;
    r.finish()?;
    // RFC 5280 §4.2.1.10: "Conforming CAs MUST NOT issue certificates where
    // name constraints is an empty sequence. That is, either the
    // permittedSubtrees field or the excludedSubtrees MUST be present."
    if !any_subtrees {
        return Err(Error::Malformed);
    }
    Ok(out)
}

/// True if `mask` is a valid CIDR (contiguous) subnet mask: zero or more
/// high-order 1-bits followed by zero or more low-order 0-bits, big-endian.
/// `0.0.0.0`, `255.255.255.255`, and every `/n` in between (0..=len*8) pass;
/// `0xff00ff00`, `0x80800000`, or any inverted / interleaved pattern fails.
fn is_contiguous_cidr_mask(mask: &[u8]) -> bool {
    // Treat the mask as a big-endian unsigned integer m. Then m is contiguous
    // iff `m & (m + 1) == 0` after byte-wise NOT-folding into a u128, which we
    // do per-octet to stay length-agnostic.
    let mut seen_zero = false;
    for &b in mask {
        if seen_zero && b != 0 {
            return false;
        }
        match b {
            0x00 => seen_zero = true,
            0xff => {}
            // Within a single byte the bits must be a high-run of 1s, so
            // !b + 1 must be a power of two (or zero).
            other => {
                seen_zero = true;
                let inv = !other;
                if inv & (inv.wrapping_add(1)) != 0 {
                    return false;
                }
            }
        }
    }
    true
}

/// Validates an IA5String body carrying a name (a dNSName, rfc822Name or
/// uniformResourceIdentifier): every byte must be printable ASCII
/// (`0x20..=0x7E`). Control characters (NUL, newline, …) and DEL have no
/// place in a name and can confuse a downstream matcher or log sink; a byte
/// above `0x7E` is not IA5 at all.
fn ia5_name(value: &[u8]) -> Result<&str, Error> {
    if value.iter().any(|b| !(0x20..=0x7E).contains(b)) {
        return Err(Error::Malformed);
    }
    // Every byte is 0x20..=0x7E, so this is valid UTF-8.
    core::str::from_utf8(value).map_err(|_| Error::Malformed)
}

/// Validates the body of an EXPLICIT `[4] directoryName` — it must be exactly
/// one well-formed `Name` TLV — and returns that TLV.
fn directory_name_tlv(value: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(value);
    let name = r.read_element()?;
    r.finish()?;
    let mut nr = Reader::new(name);
    DistinguishedName::decode(&mut nr)?;
    nr.finish()?;
    Ok(name)
}

/// Parses a `GeneralSubtrees` (`SEQUENCE OF GeneralSubtree`) body into `out`.
/// `GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0] DEFAULT 0,
/// maximum [1] OPTIONAL }`. RFC 5280 §4.2.1.10 forbids both `minimum` (when
/// not zero) and `maximum` — we refuse anything non-default.
fn parse_subtrees(body: &[u8], out: &mut NameSubtrees) -> Result<(), Error> {
    let mut r = Reader::new(body);
    // RFC 5280 §4.2.1.10: `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF
    // GeneralSubtree`. A present-but-empty permittedSubtrees would otherwise
    // parse as "no permitted subtree declared" — i.e. unconstrained — when
    // the only sane reading of an empty permitted set is that nothing is
    // permitted. Refuse the malformed encoding outright.
    if r.is_empty() {
        return Err(Error::Malformed);
    }
    while !r.is_empty() {
        let mut subtree = r.read_sequence()?;
        let (t, value) = subtree.read_any()?;
        match t {
            // rfc822Name [1] IMPLICIT IA5String → primitive context 0x81.
            // Kept verbatim; the three constraint shapes (mailbox, host,
            // leading-dot domain) are told apart at match time.
            0x81 => out.email.push(String::from(ia5_name(value)?)),
            // dNSName [2] IMPLICIT IA5String → primitive context 0x82.
            0x82 => {
                // Mirror the SAN dNSName validation in `parse_dns_names` for
                // the byte repertoire: any byte outside printable ASCII
                // (control chars, NUL, DEL) is rejected — an embedded NUL or
                // newline in a constraint string can confuse a downstream name
                // matcher or log sink just as it can in a SAN.
                //
                // Unlike a SAN entry, an EMPTY dNSName is legal here and
                // meaningful: RFC 5280 §4.2.1.10 matches a dNSName constraint
                // against any name obtained by adding labels to its left, and
                // the empty string is a suffix of every name. CA/Browser Forum
                // technically-constrained sub-CAs use `excluded: dNSName ""`
                // to forbid DNS names entirely (and a permitted `""` allows
                // them all). It is accepted with exactly those semantics
                // rather than making the certificate Malformed.
                out.dns.push(String::from(ia5_name(value)?));
            }
            // directoryName [4] EXPLICIT Name → constructed context 0xA4
            // wrapping the `Name` SEQUENCE. The Name must decode as an
            // RDNSequence so the RDN-prefix matcher never meets bytes it
            // cannot split; an empty Name is legal (it is a prefix of every
            // name, so it permits / excludes all distinguished names).
            0xA4 => out.directory.push(directory_name_tlv(value)?.to_vec()),
            // uniformResourceIdentifier [6] IMPLICIT IA5String → primitive
            // context 0x86. Constrains the host part of a URI (RFC 5280
            // §4.2.1.10); kept verbatim.
            0x86 => out.uri.push(String::from(ia5_name(value)?)),
            // iPAddress [7] IMPLICIT OCTET STRING → primitive context 0x87.
            // RFC 5280 §4.2.1.10: constraint is `address || mask`,
            // 8 bytes for IPv4 (4+4) or 32 bytes for IPv6 (16+16). The mask
            // MUST be in CIDR form — contiguous high-order 1-bits followed
            // by contiguous low-order 0-bits (RFC 5280 §4.2.1.10 cites
            // RFC 4632 for the CIDR notation). A non-contiguous mask such
            // as 0xff00ff00 is rejected; otherwise an issuing CA could
            // smuggle a constraint that matches in mask-space but rules
            // out hosts the operator never intended to forbid (or vice
            // versa).
            0x87 => match value.len() {
                8 | 32 => {
                    let half = value.len() / 2;
                    let mask = &value[half..];
                    if !is_contiguous_cidr_mask(mask) {
                        return Err(Error::Malformed);
                    }
                    out.ip.push((value[..half].to_vec(), mask.to_vec()));
                }
                _ => return Err(Error::Malformed),
            },
            // otherName [0], x400Address [3], ediPartyName [5] (all
            // constructed) and registeredID [8] (primitive OID): forms this
            // crate cannot match. Record the form; the validator rejects a
            // subordinate certificate that presents a name of that form
            // (which it could neither admit nor refuse correctly) and
            // ignores the subtree otherwise.
            0xA0 | 0xA3 | 0xA5 | 0x88 => out.unsupported_forms |= 1 << (t & 0x1f),
            // Not a GeneralName encoding (wrong constructed bit, or a
            // choice index above [8]).
            _ => return Err(Error::Malformed),
        }
        // RFC 5280 §4.2.1.10: minimum MUST be 0 (the DEFAULT, which DER
        // never encodes explicitly); maximum MUST be absent. Anything else is
        // non-conformant.
        if !subtree.is_empty() {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}

/// Decodes a `SkipCerts ::= INTEGER (0..MAX)` value body (the raw INTEGER
/// content octets) into a `u32`, applying strict-DER unsigned-integer rules
/// (no negative encodings, at most one leading `0x00`) and rejecting values
/// that don't fit in 32 bits. Used by `policyConstraints` and
/// `inhibitAnyPolicy` (RFC 5280 §4.2.1.11 / §4.2.1.14).
fn read_skipcerts(body: &[u8]) -> Result<u32, Error> {
    // `body` is the content octets of the INTEGER (the [0]/[1] IMPLICIT
    // context tag already stripped for policyConstraints, or the bare INTEGER
    // body for inhibitAnyPolicy). Strict-DER unsigned-integer rules:
    //   * non-empty,
    //   * a leading 0x00 is permitted only when the next byte's high bit is
    //     set (otherwise it's a non-canonical leading zero),
    //   * the top bit of the first octet must be clear (SkipCerts is a
    //     non-negative INTEGER (0..MAX); a set high bit is a negative
    //     two's-complement encoding).
    if body.is_empty() {
        return Err(Error::Malformed);
    }
    if body[0] & 0x80 != 0 {
        // Negative encoding — not allowed for SkipCerts.
        return Err(Error::Malformed);
    }
    let mag: &[u8] = match body {
        // A leading 0x00 followed by a byte whose high bit is set is the only
        // legitimate leading-zero (the sign byte); any other leading 0x00 is
        // non-canonical. (We already rejected body[0] & 0x80, so a lone 0x00
        // is the canonical encoding of zero and passes through.)
        [0x00] => body,
        [0x00, b, ..] if b & 0x80 != 0 => &body[1..],
        [0x00, ..] => return Err(Error::Malformed),
        other => other,
    };
    if mag.len() > 4 {
        return Err(Error::Malformed);
    }
    let mut v: u32 = 0;
    for &b in mag {
        v = (v << 8) | b as u32;
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::oid_tlv;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::x509::Time;
    use alloc::vec;

    fn validity() -> Validity {
        Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        )
    }

    /// `subject_public_key_matches` is a canonical-SPKI comparison: the
    /// certified key matches itself and not a different key of the same
    /// algorithm.
    /// An RSA private key's public half (`rsaEncryption`) belongs to a
    /// certificate that certifies the same modulus as an `id-RSASSA-PSS`
    /// key, and vice versa; a different RSA key never matches either form.
    #[test]
    fn subject_public_key_matches_across_rsa_forms() {
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::{AnyPublicKey, CertSigner, DistinguishedName, PssHash, PssRestriction};
        let key_a = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let key_b = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_b().to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("forms.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let pss_cert = Certificate::self_signed_general(
            &CertSigner::RsaPss(&key_a, PssHash::Sha256),
            &name,
            &validity,
            1,
            false,
            &[],
        )
        .unwrap();
        let rsa_cert = Certificate::self_signed_general(
            &CertSigner::Rsa(&key_a),
            &name,
            &validity,
            2,
            false,
            &[],
        )
        .unwrap();
        let a_rsa = AnyPublicKey::Rsa(key_a.public_key());
        let a_pss = AnyPublicKey::RsaPss(
            key_a.public_key(),
            PssRestriction::for_hash(PssHash::Sha384),
        );
        let b_rsa = AnyPublicKey::Rsa(key_b.public_key());
        for cert in [&pss_cert, &rsa_cert] {
            assert!(cert.subject_public_key_matches(&a_rsa).unwrap());
            assert!(!cert.subject_public_key_matches(&b_rsa).unwrap());
        }
        // An `rsaEncryption` certificate matches any PSS form of its key.
        assert!(rsa_cert.subject_public_key_matches(&a_pss).unwrap());
        // Two PSS forms of the same key with different restrictions are
        // compared as canonical SPKIs and differ.
        let a_pss256 = AnyPublicKey::RsaPss(
            key_a.public_key(),
            PssRestriction::for_hash(PssHash::Sha256),
        );
        assert!(pss_cert.subject_public_key_matches(&a_pss256).unwrap());
        assert!(!pss_cert.subject_public_key_matches(&a_pss).unwrap());
    }

    #[test]
    fn subject_public_key_matches_distinguishes_keys() {
        use crate::ec::Ed25519PrivateKey;
        use crate::x509::{AnyPublicKey, CertSigner};
        let key_a = Ed25519PrivateKey::from_bytes([0x11; 32]);
        let key_b = Ed25519PrivateKey::from_bytes([0x22; 32]);
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key_a),
            &DistinguishedName::common_name("match.example"),
            &validity(),
            1,
            false,
            &["match.example"],
        )
        .unwrap();
        assert!(
            cert.subject_public_key_matches(&AnyPublicKey::Ed25519(key_a.public_key()))
                .unwrap()
        );
        assert!(
            !cert
                .subject_public_key_matches(&AnyPublicKey::Ed25519(key_b.public_key()))
                .unwrap()
        );
    }

    /// Issue #25: `spki_der()` returns the certificate's on-the-wire
    /// SubjectPublicKeyInfo, and `SHA-256` of it equals the public-key pin that
    /// curl/OpenSSL compute (`--pinnedpubkey sha256//…`). Fixture cert + pin
    /// generated by OpenSSL 3.x.
    #[test]
    fn spki_der_matches_openssl_pin() {
        use crate::hash::Digest;
        const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBgTCCASegAwIBAgIUaMKOLEGL7hmOfuMyATVi+TgNxSIwCgYIKoZIzj0EAwIw\n\
FjEUMBIGA1UEAwwLcGluLmV4YW1wbGUwHhcNMjYwNjA4MDk1MTMxWhcNMzYwNjA1\n\
MDk1MTMxWjAWMRQwEgYDVQQDDAtwaW4uZXhhbXBsZTBZMBMGByqGSM49AgEGCCqG\n\
SM49AwEHA0IABGhf2FQmn+VA2jfcICCeVevaiFBlw7EwWpX69NE1DRxUlva+zITd\n\
OLZSDu3v3Yro/59okcjXp++BtPhGdcGbo0ajUzBRMB0GA1UdDgQWBBQ5i0J8evfA\n\
qxirsPn/c4VFmp6HdDAfBgNVHSMEGDAWgBQ5i0J8evfAqxirsPn/c4VFmp6HdDAP\n\
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQCVcvEwWVzOio4YkRpj\n\
Y1NEr6FN2fy1H0zXF9zOOKr4uwIgDxEtUqWUho9z6vzcpmKVCSk8QInuvwkVR40o\n\
tvee2FY=\n\
-----END CERTIFICATE-----\n";
        // `openssl x509 -pubkey | openssl pkey -pubin -outform DER |
        //  openssl dgst -sha256` — the exact value curl pins.
        let expected_pin: [u8; 32] = [
            0x56, 0x8b, 0x4e, 0x3b, 0x17, 0x91, 0x8f, 0x83, 0x05, 0xca, 0x99, 0x7a, 0x0e, 0x77,
            0xd8, 0x67, 0xb3, 0x48, 0x52, 0x00, 0x7d, 0xf5, 0xdb, 0xf2, 0x43, 0x1c, 0x04, 0x90,
            0x1a, 0xe6, 0x22, 0x39,
        ];

        let cert = Certificate::from_pem(CERT_PEM).unwrap();
        let spki = cert.spki_der().unwrap();
        // It is a well-formed SPKI TLV (SEQUENCE) that re-parses to the key.
        assert_eq!(spki[0], 0x30, "spki_der starts with the SEQUENCE tag");
        assert!(cert.subject_public_key().is_ok());
        // The authoritative interop check: SHA-256 of the on-wire SPKI equals
        // the OpenSSL/curl public-key pin, proving byte-exact agreement.
        assert_eq!(
            Sha256::digest(spki).as_ref(),
            &expected_pin,
            "SHA-256(spki_der) must match the OpenSSL/curl public-key pin",
        );
    }

    #[test]
    fn pem_iter_preserves_order_and_reports_incomplete_bundles() {
        let one = include_str!("../../testdata/rsa_pss_sha384_openssl.pem");
        let two = include_str!("../../testdata/rsa512_selfsigned_cert.pem");
        let pem = alloc::format!("bag attributes\n{one}\n# comment\n{two}").replace('\n', "\r\n");
        let certs = Certificate::pem_iter(pem.trim_end())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            certs,
            [
                Certificate::from_pem(one).unwrap(),
                Certificate::from_pem(two).unwrap()
            ]
        );
        assert!(Certificate::pem_iter("no cert here").next().is_none());
        assert!(Certificate::from_pem(&pem).is_err());

        for bad in [
            "-----BEGIN CERTIFICATE-----",
            "-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----unexpected",
        ] {
            let pem = alloc::format!("{one}\n{bad}\n");
            let mut iter = Certificate::pem_iter(&pem);
            let first = iter.next().unwrap().unwrap();
            let der = first.to_der().as_ptr();
            let owned = first.into_der();
            assert_eq!(owned.as_ptr(), der);
            assert!(iter.next().unwrap().is_err(), "{bad}");
            assert!(iter.next().is_none());
        }
    }

    /// `from_pem` must apply the same structural check as `from_der`: the
    /// decoded body is one SEQUENCE with nothing after it. Otherwise a PEM
    /// blob with appended junk would hash/pin differently from what a peer
    /// parsed out of it.
    #[test]
    fn from_pem_rejects_trailing_data() {
        let name = DistinguishedName::common_name("pem trailing data");
        let cert =
            Certificate::self_signed(&rsa_test_key_a(), &name, &validity(), 1, true).unwrap();
        assert_eq!(Certificate::from_pem(&cert.to_pem()).unwrap(), cert);
        let mut der = cert.to_der().to_vec();
        der.push(0x00);
        let pem = pem_encode(PEM_LABEL, &der);
        assert!(Certificate::from_pem(&pem).is_err());
        assert!(Certificate::from_der(der).is_err());
    }

    #[test]
    fn self_signed_roundtrip_and_verify() {
        let key = rsa_test_key_a();
        let name =
            DistinguishedName::common_name("purecrypto test CA").with_organization("Karpelès Lab");

        let cert = Certificate::self_signed(&key, &name, &validity(), 1, true).unwrap();

        // Structure round-trips through PEM.
        let pem = cert.to_pem();
        assert_eq!(Certificate::from_pem(&pem).unwrap(), cert);

        // Fields parse back.
        assert_eq!(cert.subject().unwrap(), name);
        assert_eq!(cert.issuer().unwrap(), name);
        let parsed_key = cert.public_key::<32>().unwrap();
        assert_eq!(parsed_key, key.public_key());

        // The self-signature verifies with the embedded key.
        cert.verify_signature::<32>(&parsed_key).unwrap();
    }

    #[test]
    fn ca_signs_leaf() {
        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("Root CA");
        let leaf_name = DistinguishedName::common_name("leaf.example");

        let leaf = Certificate::issue(
            &ca_key,
            &ca_name,
            &leaf_name,
            &leaf_key.public_key(),
            &validity(),
            2,
            false,
        )
        .unwrap();

        assert_eq!(leaf.subject().unwrap(), leaf_name);
        assert_eq!(leaf.issuer().unwrap(), ca_name);
        // Verifies under the CA key, not under the leaf's own key.
        leaf.verify_signature::<32>(&ca_key.public_key()).unwrap();
        assert!(leaf.verify_signature::<32>(&leaf_key.public_key()).is_err());
    }

    #[test]
    fn tampered_cert_fails_verification() {
        let key = rsa_test_key_a();
        let cert = Certificate::self_signed(
            &key,
            &DistinguishedName::common_name("x"),
            &validity(),
            1,
            true,
        )
        .unwrap();

        let mut der = cert.to_der().to_vec();
        // Flip a byte inside the TBS.
        let idx = der.len() / 3;
        der[idx] ^= 1;
        let bad = Certificate::from_der(der).unwrap();
        assert!(bad.verify_signature::<32>(&key.public_key()).is_err());
    }

    // A P-256 ECDSA self-signed certificate produced by OpenSSL
    // (`openssl req -x509`, ecdsa-with-SHA256).
    const OPENSSL_EC_CERT: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBjjCCATWgAwIBAgIUdDq5AMJ2buWe3Zp8FzA8x1IJ/I4wCgYIKoZIzj0EAwIw\n\
HTEbMBkGA1UEAwwScHVyZWNyeXB0byBlYyB0ZXN0MB4XDTI2MDUyNTE1NTcwMloX\n\
DTM2MDUyMjE1NTcwMlowHTEbMBkGA1UEAwwScHVyZWNyeXB0byBlYyB0ZXN0MFkw\n\
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEI/Rjb2Q5+virvsM30rQD4uAVpo5XDfzp\n\
6QEzGS5q032wAZMNKRyj79yAAFn9UwJzHjtFjQ8dexLQ+yFTHj994KNTMFEwHQYD\n\
VR0OBBYEFDkJ9uOVaokxPfzPjax49XgMM02PMB8GA1UdIwQYMBaAFDkJ9uOVaokx\n\
PfzPjax49XgMM02PMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIg\n\
RENTjAEB2yR6Dd5XY5jNxLqSJH4fJUKeGH8lMauQh7YCIGf8bBLXdk+nCnKjuiZw\n\
3sC6s2rrQa4gzDiVjwYM2ggX\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn parse_and_verify_openssl_ec_cert() {
        let cert = Certificate::from_pem(OPENSSL_EC_CERT).unwrap();
        assert_eq!(
            cert.subject().unwrap(),
            DistinguishedName::common_name("purecrypto ec test")
        );
        let key = cert.subject_public_key().unwrap();
        assert!(matches!(key, crate::x509::AnyPublicKey::Ecdsa(_)));
        // Self-signed: verifies under its own embedded key.
        cert.verify_signature_with(&key).unwrap();
    }

    /// Self-signed OpenSSL 3.5 certificates on binary curves (`openssl req
    /// -x509 -sha256`): the SPKI loads as a binary-curve key and the
    /// ecdsa-with-SHA256 signature verifies; a tampered TBS does not.
    #[cfg(feature = "legacy-ec")]
    #[test]
    fn parse_and_verify_openssl_binary_curve_certs() {
        use crate::ec::binary::BinaryCurveId;
        let certs: [(BinaryCurveId, &str); 4] = [
            (
                BinaryCurveId::Sect163k1,
                include_str!("../../testdata/ec-binary/cert-sect163k1.pem"),
            ),
            (
                BinaryCurveId::Sect571r1,
                include_str!("../../testdata/ec-binary/cert-sect571r1.pem"),
            ),
            (
                BinaryCurveId::C2pnb176v1,
                include_str!("../../testdata/ec-binary/cert-c2pnb176v1.pem"),
            ),
            (
                BinaryCurveId::Wtls1,
                include_str!("../../testdata/ec-binary/cert-wap-wsg-idm-ecid-wtls1.pem"),
            ),
        ];
        for (curve, pem) in certs {
            let cert = Certificate::from_pem(pem).unwrap();
            let key = cert.subject_public_key().unwrap();
            match &key {
                crate::x509::AnyPublicKey::EcBinary(k) => assert_eq!(k.curve(), curve),
                other => panic!("{curve}: {other:?}"),
            }
            assert_eq!(key.to_spki_der(), cert.spki_der().unwrap());
            cert.verify_signature_with(&key).unwrap();
            // Rename the subject ("purecrypto" -> "Purecrypto"): same
            // length, so the certificate still parses, but the TBS changed.
            let mut der = cert.to_der().to_vec();
            let at = der.windows(10).position(|w| w == b"purecrypto").unwrap();
            der[at] = b'P';
            let bad = Certificate::from_der(der).unwrap();
            assert!(bad.verify_signature_with(&key).is_err(), "{curve}");
        }
    }

    /// A binary-curve CA key signs certificates (`CertSigner::EcBinary`)
    /// whose signatures verify, through the registry, under its SPKI.
    #[cfg(feature = "legacy-ec")]
    #[test]
    fn binary_curve_self_signed() {
        use crate::ec::binary::{BinaryCurveId, BinaryPrivateKey};
        use crate::rng::HmacDrbg;
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"binary-ca", b"n", &[]);
        for curve in [
            BinaryCurveId::Sect233r1,
            BinaryCurveId::C2tnb359v1,
            BinaryCurveId::Sect571k1,
        ] {
            let key = BinaryPrivateKey::generate(curve, &mut rng);
            let signer = crate::x509::CertSigner::EcBinary(&key);
            let name = DistinguishedName::common_name("binary self-signed");
            let cert = Certificate::self_signed_general(&signer, &name, &validity(), 1, true, &[])
                .unwrap();
            let pk = cert.subject_public_key().unwrap();
            assert!(matches!(pk, crate::x509::AnyPublicKey::EcBinary(_)));
            cert.verify_signature_with(&pk).unwrap();
            cert.check_well_formed().unwrap();
            // The AnyPrivateKey path finds the same signer.
            let any = crate::x509::AnyPrivateKey::from_pkcs8_der(
                &key.to_pkcs8_der(),
                crate::x509::Pkcs8ReadOptions::new(),
            )
            .unwrap();
            assert!(matches!(any, crate::x509::AnyPrivateKey::EcBinary(_)));
        }
    }

    #[test]
    fn ec_self_signed_general() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ec-ca", b"n", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ec self-signed");

        let cert =
            Certificate::self_signed_general(&signer, &name, &validity(), 1, true, &[]).unwrap();

        assert_eq!(cert.subject().unwrap(), name);
        assert_eq!(cert.issuer().unwrap(), name);
        // The ecdsa-with-SHA256 self-signature verifies under the embedded key.
        let key = cert.subject_public_key().unwrap();
        assert!(matches!(key, crate::x509::AnyPublicKey::Ecdsa(_)));
        cert.verify_signature_with(&key).unwrap();
        cert.check_well_formed().unwrap();
    }

    // Finding 1 (RFC 5280 §4.1.1.2): the public verify entry point must reject
    // a certificate whose outer signatureAlgorithm differs from the inner
    // TBSCertificate.signature, even though the raw signature is valid over the
    // TBS. Previously the comparator existed but was only called by the TLS
    // orchestrator and tests; verify_signature_with now enforces it directly.
    #[test]
    fn verify_signature_with_rejects_inner_outer_algid_mismatch() {
        use crate::der::{encode_bit_string, encode_integer, encode_sequence};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("algid mismatch");
        let spki = rsa_spki(&key.public_key());

        // Inner algid = sha256WithRSAEncryption (what we actually sign with).
        let inner_algid = algorithm_identifier(oid::SHA256_WITH_RSA, true);
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&encode_integer(&1u64.to_be_bytes())); // serial
        body.extend_from_slice(&inner_algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();

        // Outer algid = sha1WithRSAEncryption — a *different* OID. The
        // signature itself still validates over the TBS bytes.
        let outer_algid = algorithm_identifier(oid::SHA1_WITH_RSA, true);
        let der = encode_sequence(&[tbs, outer_algid, encode_bit_string(&sig)].concat());
        let cert = Certificate::from_der(der).unwrap();

        // The cert embeds its own (signing) key, so verify against that.
        let pub_key = cert.subject_public_key().unwrap();

        assert!(matches!(
            cert.check_signature_algid_consistent(),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            cert.verify_signature_with(&pub_key),
            Err(Error::Malformed)
        ));
    }

    /// Assembles `Certificate { tbs, outer_algid, sig }` around a hand-built
    /// self-issued TBS for RSA test key A whose inner `signature` field is
    /// `inner_algid`; `sign` produces the signature over the TBS bytes.
    fn assemble_rsa_cert(
        inner_algid: &[u8],
        outer_algid: &[u8],
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Certificate {
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("pss params");
        let spki = rsa_spki(&key.public_key());
        let tbs = build_tbs_raw(1, &name, &name, &validity(), &spki, inner_algid, &[]);
        let sig = sign(&tbs);
        Certificate::from_der(encode_sequence(
            &[tbs, outer_algid.to_vec(), encode_bit_string(&sig)].concat(),
        ))
        .unwrap()
    }

    /// The `id-RSASSA-PSS` `AlgorithmIdentifier` naming `params`.
    fn pss_algid(params: crate::x509::PssParams) -> Vec<u8> {
        let params = crate::x509::PssRestriction::Restricted(params).encode_params();
        encode_sequence(&[oid_tlv(oid::ID_RSASSA_PSS), params].concat())
    }

    /// RFC 4055 §3.1: the digest of an `id-RSASSA-PSS` certificate signature
    /// is the one its `RSASSA-PSS-params` name. A CA certified as plain
    /// `rsaEncryption` issuing with PSS-SHA-384 / SHA-512 verifies (this
    /// used to be verified as SHA-256 and fail), the dispatch entry is the
    /// one for the signature's digest, the PSS forms of the issuer key apply
    /// their restriction to the same parameters, and two-phase issuance
    /// writes the identical identifier.
    #[test]
    fn pss_signature_params_select_the_verifier() {
        use crate::hash::{Sha384, Sha512};
        use crate::rng::HmacDrbg;
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::signature_registry::SignaturePolicy;
        use crate::x509::{
            AnyPublicKey, CertSigner, PssHash, PssParams, PssRestriction, SignatureAlgId,
            SignatureAlgorithmIdentifier,
        };
        let ca_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let leaf_key =
            BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_b().to_pkcs1_der()).unwrap();
        let ca_name = DistinguishedName::common_name("pss issuer");
        let leaf_name = DistinguishedName::common_name("pss leaf");
        let leaf_pub = AnyPublicKey::Rsa(leaf_key.public_key());
        let ca_rsa = AnyPublicKey::Rsa(ca_key.public_key());
        let policy = SignaturePolicy::modern();
        for (hash, id, alg_id) in [
            (
                PssHash::Sha256,
                "rsa-pss-pss-sha256",
                SignatureAlgId::RsaPssSha256,
            ),
            (
                PssHash::Sha384,
                "rsa-pss-pss-sha384",
                SignatureAlgId::RsaPssSha384,
            ),
            (
                PssHash::Sha512,
                "rsa-pss-pss-sha512",
                SignatureAlgId::RsaPssSha512,
            ),
        ] {
            let leaf = Certificate::issue_general(
                &CertSigner::RsaPss(&ca_key, hash),
                &ca_name,
                &leaf_name,
                &leaf_pub,
                &validity(),
                1,
                false,
                &["pss.example"],
            )
            .unwrap();
            let alg = leaf.signature_algorithm().unwrap();
            assert_eq!(
                alg,
                SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(hash))
            );
            assert_eq!(leaf.signature_algorithm_oid().unwrap(), oid::ID_RSASSA_PSS);
            leaf.check_signature_algid_consistent().unwrap();
            leaf.verify_signature_with(&ca_rsa).unwrap();
            let algo = ca_rsa.signature_algorithm(&alg).unwrap();
            assert_eq!(algo.id(), id);
            assert!(policy.permits(algo, &ca_rsa.to_spki_der()));
            // The PSS forms of the issuer key: unrestricted and pinned to
            // the signature's parameter set accept, pinned elsewhere refuses.
            leaf.verify_signature_with(&AnyPublicKey::RsaPss(
                ca_key.public_key(),
                PssRestriction::Unrestricted,
            ))
            .unwrap();
            leaf.verify_signature_with(&AnyPublicKey::RsaPss(
                ca_key.public_key(),
                PssRestriction::for_hash(hash),
            ))
            .unwrap();
            let other = if hash == PssHash::Sha256 {
                PssHash::Sha384
            } else {
                PssHash::Sha256
            };
            assert_eq!(
                leaf.verify_signature_with(&AnyPublicKey::RsaPss(
                    ca_key.public_key(),
                    PssRestriction::for_hash(other),
                ))
                .err(),
                Some(Error::UnsupportedAlgorithm)
            );
            // Tampering is caught through the same path.
            let mut der = leaf.to_der().to_vec();
            let i = der.len() / 3;
            der[i] ^= 0x01;
            if let Ok(bad) = Certificate::from_der(der) {
                assert!(bad.verify_signature_with(&ca_rsa).is_err());
            }
            // Two-phase issuance: the same identifier, an external PSS
            // signature over the named digest.
            let prepared =
                Certificate::prepare(alg_id, &ca_name, &leaf_name, &leaf_pub, &validity(), 2, &[]);
            let mut rng = HmacDrbg::<Sha256>::new(b"cert-pss-external", b"n", &[]);
            let sig = match hash {
                PssHash::Sha256 => ca_key.sign_pss::<Sha256, _>(prepared.tbs(), &mut rng),
                PssHash::Sha384 => ca_key.sign_pss::<Sha384, _>(prepared.tbs(), &mut rng),
                PssHash::Sha512 => ca_key.sign_pss::<Sha512, _>(prepared.tbs(), &mut rng),
            }
            .unwrap();
            let external = prepared.finish(&sig);
            assert_eq!(external.signature_algorithm().unwrap(), alg);
            external.verify_signature_with(&ca_rsa).unwrap();
        }
    }

    /// RFC 5280 §4.1.1.2 covers the parameters too: the same
    /// `id-RSASSA-PSS` OID inside and out, with the outer parameters
    /// naming the digest the signature was really made with and the inner
    /// ones another, is malformed — an outer-only verifier would accept it.
    #[test]
    fn pss_params_must_match_between_tbs_and_outer_algid() {
        use crate::hash::Sha384;
        use crate::rng::HmacDrbg;
        use crate::x509::{PssHash, PssParams};
        let key = rsa_test_key_a();
        let mut rng = HmacDrbg::<Sha256>::new(b"cert-pss-mismatch", b"n", &[]);
        let inner = pss_algid(PssParams::for_hash(PssHash::Sha256));
        let outer = pss_algid(PssParams::for_hash(PssHash::Sha384));
        let cert = assemble_rsa_cert(&inner, &outer, |tbs| {
            key.sign_pss::<Sha384, _>(tbs, &mut rng).unwrap()
        });
        let pub_key = cert.subject_public_key().unwrap();
        assert_eq!(cert.signature_algorithm_oid().unwrap(), oid::ID_RSASSA_PSS);
        assert_eq!(
            cert.signature_algorithm()
                .unwrap()
                .pss_params()
                .unwrap()
                .hash,
            PssHash::Sha384
        );
        assert!(matches!(
            cert.check_signature_algid_consistent(),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            cert.verify_signature_with(&pub_key),
            Err(Error::Malformed)
        ));
        // Consistent parameters: the same signature verifies.
        let cert = assemble_rsa_cert(&outer, &outer, |tbs| {
            key.sign_pss::<Sha384, _>(tbs, &mut rng).unwrap()
        });
        cert.verify_signature_with(&pub_key).unwrap();
    }

    /// The signature's `saltLength` is honoured rather than assumed equal to
    /// the digest length, and RFC 4055 §3.3 bounds it from below by a
    /// PSS-restricted issuer key's own `saltLength`: a salt-20 signature
    /// verifies under an `rsaEncryption` key or a key restricted to a salt
    /// of at most 20, and is refused under one restricted to 32.
    #[test]
    fn pss_salt_shorter_than_restricted_key_salt_is_refused() {
        use crate::rng::HmacDrbg;
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::{AnyPublicKey, PssHash, PssParams, PssRestriction};
        let key = rsa_test_key_a();
        let pk = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der())
            .unwrap()
            .public_key();
        let mut rng = HmacDrbg::<Sha256>::new(b"cert-pss-salt", b"n", &[]);
        let salt = |salt_len| PssParams {
            hash: PssHash::Sha256,
            mgf1_hash: PssHash::Sha256,
            salt_len,
            trailer_field: 1,
        };
        let algid20 = pss_algid(salt(20));
        let cert = assemble_rsa_cert(&algid20, &algid20, |tbs| {
            key.sign_pss_with_salt_len::<Sha256, _>(tbs, 20, &mut rng)
                .unwrap()
        });
        assert_eq!(
            cert.signature_algorithm().unwrap().pss_params(),
            Some(&salt(20))
        );
        cert.verify_signature_with(&AnyPublicKey::Rsa(pk.clone()))
            .unwrap();
        for restriction in [
            PssRestriction::Unrestricted,
            PssRestriction::Restricted(salt(20)),
            PssRestriction::Restricted(salt(16)),
            PssRestriction::Restricted(salt(0)),
        ] {
            cert.verify_signature_with(&AnyPublicKey::RsaPss(pk.clone(), restriction))
                .unwrap();
        }
        for restriction in [
            PssRestriction::for_hash(PssHash::Sha256),
            PssRestriction::Restricted(salt(21)),
        ] {
            assert_eq!(
                cert.verify_signature_with(&AnyPublicKey::RsaPss(pk.clone(), restriction))
                    .err(),
                Some(Error::UnsupportedAlgorithm)
            );
        }
        // The parameters are what is verified with: the same salt-20
        // signature labelled as salt 32 fails the RSA check (it is not
        // silently re-verified with the recovered salt).
        let algid32 = pss_algid(salt(32));
        let mislabelled = assemble_rsa_cert(&algid32, &algid32, |tbs| {
            key.sign_pss_with_salt_len::<Sha256, _>(tbs, 20, &mut rng)
                .unwrap()
        });
        assert!(matches!(
            mislabelled.verify_signature_with(&AnyPublicKey::Rsa(pk.clone())),
            Err(Error::Rsa(_))
        ));
    }

    /// An `id-RSASSA-PSS` signature `AlgorithmIdentifier` without
    /// parameters (or with an empty SEQUENCE) means the DER defaults —
    /// SHA-1 / MGF1-SHA-1 / salt 20 — which the crate does not implement:
    /// `UnsupportedAlgorithm`, never a silent SHA-256 assumption. The bare
    /// OID accessor still works for inspection.
    #[test]
    fn pss_signature_without_params_is_unsupported() {
        use crate::rng::HmacDrbg;
        let key = rsa_test_key_a();
        let mut rng = HmacDrbg::<Sha256>::new(b"cert-pss-noparams", b"n", &[]);
        let bare = encode_sequence(&oid_tlv(oid::ID_RSASSA_PSS));
        let empty = encode_sequence(&[oid_tlv(oid::ID_RSASSA_PSS), encode_sequence(&[])].concat());
        for algid in [bare, empty] {
            let cert = assemble_rsa_cert(&algid, &algid, |tbs| {
                key.sign_pss::<Sha256, _>(tbs, &mut rng).unwrap()
            });
            assert_eq!(cert.signature_algorithm_oid().unwrap(), oid::ID_RSASSA_PSS);
            assert_eq!(
                cert.signature_algorithm().err(),
                Some(Error::UnsupportedAlgorithm)
            );
            let pub_key = cert.subject_public_key().unwrap();
            assert_eq!(
                cert.verify_signature_with(&pub_key).err(),
                Some(Error::UnsupportedAlgorithm)
            );
            // The rest of the certificate remains inspectable.
            assert_eq!(
                cert.subject().unwrap(),
                DistinguishedName::common_name("pss params")
            );
        }
    }

    /// OpenSSL 3 fixtures (`openssl req -x509 -sha384 -sigopt
    /// rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48`): a self-signed
    /// certificate whose signature is `id-RSASSA-PSS` with SHA-384 /
    /// MGF1-SHA-384 / salt 48 over an `rsaEncryption` key, and one over an
    /// `RSA-PSS` key (`openssl genpkey -algorithm RSA-PSS -pkeyopt
    /// rsa_pss_keygen_md:sha384 ...`) whose SPKI restricts the key to the
    /// same parameters.
    #[test]
    fn openssl_pss_sha384_fixtures_verify() {
        use crate::x509::{
            AnyPublicKey, PssHash, PssParams, PssRestriction, SignatureAlgorithmIdentifier,
        };
        let want = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(PssHash::Sha384));
        let rsae = Certificate::from_pem(include_str!("../../testdata/rsa_pss_sha384_openssl.pem"))
            .unwrap();
        let pss = Certificate::from_pem(include_str!(
            "../../testdata/rsa_pss_pss_sha384_openssl.pem"
        ))
        .unwrap();
        let rsae_key = rsae.subject_public_key().unwrap();
        assert!(matches!(rsae_key, AnyPublicKey::Rsa(_)));
        let pss_key = pss.subject_public_key().unwrap();
        assert!(matches!(
            &pss_key,
            AnyPublicKey::RsaPss(_, r) if *r == PssRestriction::for_hash(PssHash::Sha384)
        ));
        for (cert, key) in [(&rsae, &rsae_key), (&pss, &pss_key)] {
            assert_eq!(cert.signature_algorithm().unwrap(), want);
            cert.check_signature_algid_consistent().unwrap();
            cert.verify_signature_with(key).unwrap();
            assert_eq!(
                key.signature_algorithm(&want).unwrap().id(),
                "rsa-pss-pss-sha384"
            );
            let mut der = cert.to_der().to_vec();
            let i = der.len() / 2;
            der[i] ^= 0x01;
            if let Ok(bad) = Certificate::from_der(der) {
                assert!(bad.verify_signature_with(key).is_err());
            }
        }
        // The two keys differ; neither verifies the other's certificate.
        assert!(rsae.verify_signature_with(&pss_key).is_err());
        assert!(pss.verify_signature_with(&rsae_key).is_err());
    }

    #[test]
    fn ed448_self_signed_and_chain() {
        use crate::ec::Ed448PrivateKey;
        use crate::rng::HmacDrbg;

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ed448-ca", b"n", &[]);

        // 1) An Ed448 self-signed CA root.
        let ca_key = Ed448PrivateKey::generate(&mut rng);
        let ca_signer = crate::x509::CertSigner::Ed448(&ca_key);
        let ca_name = DistinguishedName::common_name("ed448 root ca");
        let ca_cert =
            Certificate::self_signed_general(&ca_signer, &ca_name, &validity(), 1, true, &[])
                .unwrap();

        // The id-Ed448 self-signature verifies under the embedded key.
        let ca_pub = ca_cert.subject_public_key().unwrap();
        assert!(matches!(ca_pub, crate::x509::AnyPublicKey::Ed448(_)));
        ca_cert.verify_signature_with(&ca_pub).unwrap();
        ca_cert.check_well_formed().unwrap();
        // The outer signatureAlgorithm carries id-Ed448 (1.3.101.113).
        assert_eq!(
            ca_cert.signature_algorithm_oid().unwrap().as_slice(),
            oid::ID_ED448
        );

        // 2) An Ed448 leaf issued (signed) by the CA.
        let leaf_key = Ed448PrivateKey::generate(&mut rng);
        let leaf_name = DistinguishedName::common_name("ed448 leaf");
        let leaf_pub = crate::x509::AnyPublicKey::Ed448(leaf_key.public_key());
        let leaf_cert = Certificate::issue_general(
            &ca_signer,
            &ca_name,
            &leaf_name,
            &leaf_pub,
            &validity(),
            2,
            false,
            &["ed448.example"],
        )
        .unwrap();

        // The leaf chains to the CA: its signature verifies under the CA key.
        leaf_cert.verify_signature_with(&ca_pub).unwrap();
        leaf_cert.check_well_formed().unwrap();
        assert_eq!(leaf_cert.issuer().unwrap(), ca_name);
        assert_eq!(leaf_cert.subject().unwrap(), leaf_name);

        // A leaf signed by the CA must NOT verify under the leaf's own key.
        assert!(leaf_cert.verify_signature_with(&leaf_pub).is_err());
    }

    #[test]
    fn validity_and_well_formed() {
        let key = rsa_test_key_a();
        let cert = Certificate::self_signed(
            &key,
            &DistinguishedName::common_name("x"),
            &validity(),
            1,
            false,
        )
        .unwrap();
        cert.check_well_formed().unwrap();
        let v = cert.validity().unwrap();
        assert_eq!(v.not_before, Time::utc(2024, 1, 1, 0, 0, 0));
        assert!(v.accepts(&Time::utc(2026, 5, 26, 0, 0, 0)));
        // No SAN extension on a plain self-signed cert.
        assert!(cert.subject_alt_names().unwrap().is_empty());
    }

    #[test]
    fn subject_alt_name_roundtrip() {
        let key = AnyPrivateKey::Rsa(rsa_test_key_a().to_boxed());
        let cert = Certificate::self_signed_with_sans(
            &key,
            &DistinguishedName::common_name("ignored-cn"),
            &validity(),
            1,
            false,
            &["example.com", "*.example.com", "localhost"],
        )
        .unwrap();
        cert.check_well_formed().unwrap();
        assert_eq!(
            cert.subject_alt_names().unwrap(),
            ["example.com", "*.example.com", "localhost"]
        );
    }

    /// `self_signed_with_sans` now accepts any signing [`AnyPrivateKey`], not
    /// just RSA: an Ed25519 key issues a SAN certificate, while a key-agreement
    /// key (X25519) is rejected as it cannot sign.
    #[test]
    fn self_signed_with_sans_accepts_non_rsa_and_rejects_key_agreement() {
        use crate::ec::{Ed25519PrivateKey, X25519PrivateKey};
        use crate::hash::Sha256;
        use crate::rng::HmacDrbg;
        let mut rng = HmacDrbg::<Sha256>::new(b"cert-sans-nonrsa", b"nonce", &[]);

        let ed = AnyPrivateKey::Ed25519(Ed25519PrivateKey::generate(&mut rng));
        let cert = Certificate::self_signed_with_sans(
            &ed,
            &DistinguishedName::common_name("cn"),
            &validity(),
            1,
            false,
            &["ed.example"],
        )
        .unwrap();
        cert.check_well_formed().unwrap();
        assert_eq!(cert.subject_alt_names().unwrap(), ["ed.example"]);

        let x = AnyPrivateKey::X25519(X25519PrivateKey::generate(&mut rng));
        assert!(matches!(x.cert_signer(), Err(Error::UnsupportedAlgorithm)));
        assert!(matches!(
            Certificate::self_signed_with_sans(
                &x,
                &DistinguishedName::common_name("cn"),
                &validity(),
                1,
                false,
                &[],
            ),
            Err(Error::UnsupportedAlgorithm)
        ));
    }

    /// Issuing under a CA whose subject `DistinguishedName` cannot represent
    /// (here from OpenSSL: `ST`, two OUs, PrintableString values) must copy
    /// the CA's name as it is, or nothing it issues chains to it.
    #[test]
    fn issuer_der_is_copied_verbatim() {
        use crate::ec::Ed25519PrivateKey;
        let pem = include_str!("../../testdata/ca_openssl_printable_subject.pem");
        let ca = Certificate::from_pem(pem).unwrap();
        let key = Ed25519PrivateKey::from_pkcs8_pem(pem).unwrap();
        let signer = crate::x509::CertSigner::Ed25519(&key);
        let issuer = ca.subject_der().unwrap();
        // What the lossy path writes instead.
        assert_ne!(ca.subject().unwrap().to_der(), issuer);

        let leaf = DistinguishedName::common_name("leaf");
        let (pk, v) = (signer.public_key(), validity());
        let cert =
            Certificate::issue_with_issuer_der(&signer, issuer, &leaf, &pk, &v, 7, &[]).unwrap();
        assert_eq!(cert.issuer_der().unwrap(), issuer);
        assert_eq!(cert.subject().unwrap(), leaf);
        cert.check_well_formed().unwrap();
        cert.verify_signature_with(&ca.subject_public_key().unwrap())
            .unwrap();
        let prepare = |issuer: &[u8]| {
            let alg = SignatureAlgId::Ed25519;
            Certificate::prepare_with_issuer_der(alg, issuer, &leaf, &pk, &v, 7, &[])
        };
        let prepared = prepare(issuer).unwrap();
        assert_eq!(prepared.tbs(), cert.parts().unwrap().tbs);

        // Only a complete, well-formed Name is copied.
        for bad in [
            &[][..],
            &issuer[..issuer.len() - 1],
            &[issuer, &[0x05, 0x00]].concat(),
            &[0x30, 0x02, 0x31, 0x00],
            &[0x05, 0x00],
        ] {
            assert!(matches!(
                prepare(bad),
                Err(Error::Malformed | Error::Der(_))
            ));
            assert!(
                Certificate::issue_with_issuer_der(&signer, bad, &leaf, &pk, &v, 7, &[]).is_err()
            );
        }
    }

    // An OpenSSL-issued P-384 self-signed certificate (ecdsa-with-SHA384) —
    // covers the parse + ECDSA-P-384 verification path offline.
    const OPENSSL_P384_CERT: &str = "-----BEGIN CERTIFICATE-----\n\
MIIB0DCCAVagAwIBAgIUFfDkHLsaJs8XpNp/X26eBwaW0GwwCgYIKoZIzj0EAwMw\n\
HzEdMBsGA1UEAwwUcHVyZWNyeXB0byBwMzg0IHRlc3QwHhcNMjYwNTI1MTc0MTA2\n\
WhcNMzYwNTIyMTc0MTA2WjAfMR0wGwYDVQQDDBRwdXJlY3J5cHRvIHAzODQgdGVz\n\
dDB2MBAGByqGSM49AgEGBSuBBAAiA2IABAaRzx9xN0xEjH+XylpvGcNzgATGjcJ5\n\
EG6ZcuaFhG77H9Mt9FZkSDSgExkKfyw4Ux+FucZyuqi/R1HAhvZQbsfDESwSzKaX\n\
eta82AAFlW21rNICGPlnbgcBWHdPRW75T6NTMFEwHQYDVR0OBBYEFMcuZqhquDSL\n\
HxHY+LHcSb+Q7JhiMB8GA1UdIwQYMBaAFMcuZqhquDSLHxHY+LHcSb+Q7JhiMA8G\n\
A1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwMDaAAwZQIxANhANplvbyG3UYpPKRBw\n\
zonaqEOgq726vkmse4rPtI3e2qssKRgyBnJ7eK3aw/QtZAIwN67oHB6vv9uYce3C\n\
ychU4nzuraYi2jNpgZhSF+plk2mEygHvRKTdSsvVFUfuVRIu\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn issue_with_extensions_round_trip() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::extension::{
            KeyUsageBits, basic_constraints, extended_key_usage, key_usage,
        };

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ext-test", b"n", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ext-cert");

        let exts = [
            basic_constraints(true, Some(0)),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
        ];
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &exts)
            .unwrap();
        cert.check_well_formed().unwrap();

        // basic_constraints accessor reflects what we encoded.
        let bc = cert.basic_constraints().unwrap().unwrap();
        assert_eq!(bc, (true, Some(0)));
        // key_usage accessor sees the same wire mask.
        let ku = cert.key_usage().unwrap().unwrap();
        assert_eq!(ku, (KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).0);
        // EKU survives.
        let eku = cert.extended_key_usages().unwrap();
        assert_eq!(eku, vec![oid::ID_KP_SERVER_AUTH.to_vec()]);
        // extensions() lists all three.
        let all = cert.extensions().unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].oid, oid::BASIC_CONSTRAINTS);
        assert_eq!(all[1].oid, oid::KEY_USAGE);
        assert_eq!(all[2].oid, oid::EXT_KEY_USAGE);
        // Self-signature still verifies under the embedded key.
        let pk = cert.subject_public_key().unwrap();
        cert.verify_signature_with(&pk).unwrap();
    }

    #[test]
    fn two_phase_external_signing_matches_one_shot() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::SignatureAlgId;
        use crate::x509::extension::{KeyUsageBits, basic_constraints, key_usage};

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"two-phase", b"n", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let subject = DistinguishedName::common_name("two-phase-ca");
        let subject_key = signer.public_key();
        let exts = [
            basic_constraints(true, None),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
        ];

        // One-shot, in-process signing.
        let one_shot = Certificate::issue_with_extensions(
            &signer,
            &subject,
            &subject,
            &subject_key,
            &validity(),
            7,
            &exts,
        )
        .unwrap();

        // Two-phase: the CA key is invoked only on the prepared TBS — the
        // builder is handed a SignatureAlgId, not a key.
        let prepared = Certificate::prepare(
            SignatureAlgId::EcdsaSha256,
            &subject,
            &subject,
            &subject_key,
            &validity(),
            7,
            &exts,
        );
        let sig = signer.sign(prepared.tbs()).unwrap();
        let two_phase = prepared.finish(&sig);

        // ECDSA here is RFC 6979 deterministic → byte-identical to the one-shot.
        assert_eq!(one_shot.to_der(), two_phase.to_der());
        // The externally assembled certificate verifies under the CA key.
        two_phase.verify_signature_with(&subject_key).unwrap();
    }

    #[test]
    fn key_usage_rejects_invalid_unused_bits() {
        // BIT STRING `unused_bits` is in 0..=7 (X.690 §8.6.2.2). Forge a
        // keyUsage extension with unused = 0xFF and confirm the accessor
        // refuses it.
        use crate::der::{encode_tlv, tag};
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::extension::Extension;

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ku-bad", b"n", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ku-bad");

        // BIT STRING { unused=0xFF, bits=0x80 }: structurally a BIT STRING
        // (the parser reads the TLV), but `unused > 7` is illegal.
        let bad_bs = encode_tlv(tag::BIT_STRING, &[0xff, 0x80]);
        let ext = Extension {
            oid: oid::KEY_USAGE.to_vec(),
            critical: true,
            value: bad_bs,
        };
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
            .unwrap();
        assert!(matches!(cert.key_usage(), Err(Error::Malformed)));
    }

    #[test]
    fn key_usage_rejects_nonzero_unused_trailing_bits() {
        // DER §11.2.1: the declared `unused` trailing bits of the final
        // content octet MUST be zero. A keyUsage BIT STRING with unused=1 but
        // bit 0 of the last byte set (0x81 → low bit is an "unused" bit yet
        // it's 1) is non-canonical and must be rejected — not silently masked.
        use crate::der::{encode_tlv, tag};
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::extension::Extension;

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ku-trailing", b"n", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ku-trailing");

        // BIT STRING { unused=1, bits=0x81 }: declares 1 unused trailing bit,
        // but that bit (the LSB) is set — illegal per DER.
        let bad_bs = encode_tlv(tag::BIT_STRING, &[0x01, 0x81]);
        let ext = Extension {
            oid: oid::KEY_USAGE.to_vec(),
            critical: true,
            value: bad_bs,
        };
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
            .unwrap();
        assert!(matches!(cert.key_usage(), Err(Error::Malformed)));

        // Canonical counterpart { unused=1, bits=0x80 }: the unused LSB is 0,
        // so it parses and yields the expected mask (bit 0 set = 0x80).
        let good_bs = encode_tlv(tag::BIT_STRING, &[0x01, 0x80]);
        let ext = Extension {
            oid: oid::KEY_USAGE.to_vec(),
            critical: true,
            value: good_bs,
        };
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
            .unwrap();
        assert_eq!(cert.key_usage().unwrap(), Some(0x80));
    }

    #[test]
    fn parse_and_verify_openssl_p384_cert() {
        let cert = Certificate::from_pem(OPENSSL_P384_CERT).unwrap();
        cert.check_well_formed().unwrap();
        let key = cert.subject_public_key().unwrap();
        match &key {
            crate::x509::AnyPublicKey::Ecdsa(k) => {
                assert_eq!(k.curve(), crate::ec::CurveId::P384)
            }
            _ => panic!("expected ECDSA P-384"),
        }
        // Self-signed: the ecdsa-with-SHA384 signature verifies under its key.
        cert.verify_signature_with(&key).unwrap();
    }

    // H-6: strict DER (X.690 §11) — no trailing bytes inside the outer
    // SEQUENCE of a Certificate. Hand-build a cert wrapper that adds a
    // stray byte between the BIT STRING (signature) and the SEQUENCE
    // close; `from_der` lets it through (outer-only check) but `parts`,
    // which is what every accessor goes through, now rejects it.
    #[test]
    fn cert_rejects_intra_sequence_trailing_bytes() {
        use crate::der::{encode_sequence, encode_tlv};

        let key = rsa_test_key_a();
        let good = Certificate::self_signed(
            &key,
            &DistinguishedName::common_name("trail.example"),
            &validity(),
            1,
            false,
        )
        .unwrap();

        // Decompose the good cert's outer SEQUENCE into its three parts,
        // then re-encode with one extra (BOOLEAN false) TLV spliced in
        // before the close.
        let mut outer = Reader::new(good.to_der());
        let mut seq = outer.read_sequence().unwrap();
        let tbs = seq.read_element().unwrap();
        let algid = seq.read_element().unwrap();
        let sig_bit = seq.read_element().unwrap();
        // Stray trailer: a BOOLEAN(false). 0x01 / 0x01 / 0x00.
        let trailer = encode_tlv(0x01, &[0x00]);

        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(tbs);
        body.extend_from_slice(algid);
        body.extend_from_slice(sig_bit);
        body.extend_from_slice(&trailer);
        let tampered_der = encode_sequence(&body);

        // The outer SEQUENCE wrapper is well-formed, so from_der accepts —
        // but ANY accessor that goes through `parts()` now fails because
        // it calls `cert.finish()`.
        let tampered = Certificate::from_der(tampered_der).unwrap();
        assert!(tampered.subject().is_err());
        assert!(tampered.signature_algorithm_oid().is_err());
    }

    /// Builds a synthetic `SubjectAltName` extension body (the bytes that
    /// would sit inside the OCTET STRING wrapper of the v3 extension)
    /// containing a single dNSName entry with the supplied raw bytes.
    fn san_with_dns(value: &[u8]) -> alloc::vec::Vec<u8> {
        // GeneralName CHOICE [2] IMPLICIT IA5String  →  context tag 0x82.
        let mut entry = alloc::vec![0x82u8];
        // single-byte length (every test value is short).
        assert!(value.len() < 128, "test helper assumes short value");
        entry.push(value.len() as u8);
        entry.extend_from_slice(value);
        // Wrap in SEQUENCE.
        let mut seq = alloc::vec![0x30u8, entry.len() as u8];
        seq.extend_from_slice(&entry);
        seq
    }

    #[test]
    fn san_dns_parser_rejects_embedded_nul() {
        let der = san_with_dns(b"victim.example\x00attacker.example");
        let mut out = alloc::vec::Vec::new();
        assert!(super::parse_dns_names(&der, &mut out).is_err());
    }

    #[test]
    fn san_dns_parser_rejects_control_characters() {
        for bad in [
            b"victim.example\nattacker.example".as_slice(),
            b"victim.example\rinjection".as_slice(),
            b"victim.example\x01ctrl".as_slice(),
            b"victim.example\x7fdel".as_slice(),
        ] {
            let der = san_with_dns(bad);
            let mut out = alloc::vec::Vec::new();
            assert!(
                super::parse_dns_names(&der, &mut out).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn san_dns_parser_rejects_empty_entry() {
        let der = san_with_dns(b"");
        let mut out = alloc::vec::Vec::new();
        assert!(super::parse_dns_names(&der, &mut out).is_err());
    }

    #[test]
    fn san_dns_parser_rejects_ipv4_literal() {
        for bad in [
            b"10.0.0.1".as_slice(),
            b"127.0.0.1".as_slice(),
            b"255.255.255.255".as_slice(),
            b"0.0.0.0".as_slice(),
        ] {
            let der = san_with_dns(bad);
            let mut out = alloc::vec::Vec::new();
            assert!(
                super::parse_dns_names(&der, &mut out).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    /// Regression: every IPv4 spelling `inet_aton` accepts (short forms, a
    /// bare 32-bit number, hex, octal) is IP-shaped, not only the strict
    /// dotted quad — such a dNSName reached an IP while dodging iPAddress
    /// name constraints. Empty labels are refused too (`victim.com..`
    /// escaped an excluded `victim.com`).
    #[test]
    fn san_dns_parser_rejects_inet_aton_forms_and_empty_labels() {
        for bad in [
            b"10.1".as_slice(),
            b"127.1".as_slice(),
            b"2130706433".as_slice(),
            b"0x7f.1".as_slice(),
            b"0x7f000001".as_slice(),
            b"0X7F000001".as_slice(),
            b"017700000001".as_slice(),
            b"10.0.0.1.".as_slice(),
            b"1.2.3.4.5".as_slice(),
            b"victim.com..".as_slice(),
            b"a..victim.com".as_slice(),
            b".victim.com".as_slice(),
        ] {
            let der = san_with_dns(bad);
            let mut out = alloc::vec::Vec::new();
            assert!(
                super::parse_dns_names(&der, &mut out).is_err(),
                "should reject {bad:?}"
            );
        }
        assert!(!super::looks_like_ip_literal("1password.com"));
        assert!(!super::looks_like_ip_literal("123.example"));
        assert!(!super::looks_like_ip_literal("example.com."));
        assert!(!super::looks_like_ip_literal("0xg"));
        assert!(!super::has_empty_dns_label("example.com."));
        assert!(super::has_empty_dns_label("example.com.."));
        assert!(super::has_empty_dns_label(""));
    }

    #[test]
    fn san_dns_parser_rejects_ipv6_literal() {
        for bad in [
            b"::1".as_slice(),
            b"2001:db8::1".as_slice(),
            b"::ffff:10.0.0.1".as_slice(),
            b"fe80::1".as_slice(),
        ] {
            let der = san_with_dns(bad);
            let mut out = alloc::vec::Vec::new();
            assert!(
                super::parse_dns_names(&der, &mut out).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn san_dns_parser_accepts_normal_names() {
        for ok in [
            b"example.com".as_slice(),
            b"www.example.com".as_slice(),
            b"*.example.com".as_slice(),
            b"xn--bcher-kva.example.de".as_slice(), // IDN A-label
            // Numeric-looking labels are fine as long as they're not a full
            // IPv4 dotted-quad (e.g. AS-number-style labels).
            b"v6.example.com".as_slice(),
            b"10.example".as_slice(), // last label not numeric → not IP
            b"1password.com".as_slice(),
            b"123.example".as_slice(),
            b"0x7f.example".as_slice(),
            b"a.b.c.d.example.com.".as_slice(), // single trailing dot is fine
        ] {
            let der = san_with_dns(ok);
            let mut out = alloc::vec::Vec::new();
            super::parse_dns_names(&der, &mut out).expect("should accept");
            assert_eq!(
                out.last().map(String::as_str),
                Some(core::str::from_utf8(ok).unwrap())
            );
        }
    }

    /// Builds a synthetic `SubjectAltName` body containing a single
    /// iPAddress (tag 0x87) entry of the supplied length.
    fn san_with_ip(bytes: &[u8]) -> alloc::vec::Vec<u8> {
        let mut entry = alloc::vec![0x87u8, bytes.len() as u8];
        entry.extend_from_slice(bytes);
        let mut seq = alloc::vec![0x30u8, entry.len() as u8];
        seq.extend_from_slice(&entry);
        seq
    }

    #[test]
    fn san_ip_parser_accepts_v4_and_v6() {
        let v4_der = san_with_ip(&[10, 0, 0, 1]);
        let mut out = alloc::vec::Vec::new();
        super::parse_ip_addresses(&v4_der, &mut out).unwrap();
        assert_eq!(out, alloc::vec![super::SanIp::V4([10, 0, 0, 1])]);

        let mut v6 = [0u8; 16];
        v6[..2].copy_from_slice(&[0x20, 0x01]); // 2001:db8::1
        v6[2..4].copy_from_slice(&[0x0d, 0xb8]);
        v6[15] = 1;
        let v6_der = san_with_ip(&v6);
        let mut out = alloc::vec::Vec::new();
        super::parse_ip_addresses(&v6_der, &mut out).unwrap();
        assert_eq!(out, alloc::vec![super::SanIp::V6(v6)]);
    }

    #[test]
    fn san_ip_parser_rejects_ipv4_mapped_ipv6() {
        // ::ffff:10.0.0.1 — first 10 bytes zero, bytes 10-11 = 0xff 0xff,
        // bytes 12..16 = the IPv4. The host stack treats this as the
        // IPv4 address, but the SAN matcher compares 16 bytes — refuse.
        let mut bytes = [0u8; 16];
        bytes[10] = 0xff;
        bytes[11] = 0xff;
        bytes[12] = 10;
        bytes[13] = 0;
        bytes[14] = 0;
        bytes[15] = 1;
        let der = san_with_ip(&bytes);
        let mut out = alloc::vec::Vec::new();
        assert!(super::parse_ip_addresses(&der, &mut out).is_err());
    }

    #[test]
    fn san_ip_parser_rejects_wrong_length() {
        // 5 bytes is neither IPv4 nor IPv6.
        let der = san_with_ip(&[10, 0, 0, 1, 99]);
        let mut out = alloc::vec::Vec::new();
        assert!(super::parse_ip_addresses(&der, &mut out).is_err());
    }

    #[test]
    fn cidr_mask_accepts_canonical_and_rejects_non_contiguous() {
        // Every valid /n prefix length for IPv4 passes.
        for n in 0..=32u32 {
            let mut mask = [0u8; 4];
            let mut bits = n;
            for byte in mask.iter_mut() {
                let take = bits.min(8);
                *byte = if take == 0 { 0 } else { 0xffu8 << (8 - take) };
                bits -= take;
            }
            assert!(
                super::is_contiguous_cidr_mask(&mask),
                "rejected canonical /{n}: {mask:02x?}"
            );
        }
        // Classic non-CIDR shapes are rejected.
        assert!(!super::is_contiguous_cidr_mask(&[0xff, 0x00, 0xff, 0x00]));
        assert!(!super::is_contiguous_cidr_mask(&[0x80, 0x80, 0x00, 0x00]));
        assert!(!super::is_contiguous_cidr_mask(&[0xfe, 0xff, 0xff, 0xff])); // gap in MSB byte
        // A byte that is itself non-contiguous (0x0f, 0xa5, ...) fails.
        assert!(!super::is_contiguous_cidr_mask(&[0xff, 0xff, 0x0f, 0x00]));
    }

    #[test]
    fn name_constraints_rejects_non_contiguous_ip_mask() {
        use crate::der::encode_sequence;
        // Forge a permittedSubtrees containing a single GeneralSubtree whose
        // base is iPAddress [7] = addr (4) || mask (4), with the mask set to
        // a non-CIDR shape (0xff00ff00). The parser must reject this rather
        // than store it as a usable subtree.
        let bad = [10u8, 0, 0, 0, 0xff, 0x00, 0xff, 0x00];
        // iPAddress [7] IMPLICIT OCTET STRING — primitive context-specific 7.
        let mut ip_tlv = alloc::vec::Vec::new();
        ip_tlv.push(0x87);
        ip_tlv.push(bad.len() as u8);
        ip_tlv.extend_from_slice(&bad);
        let subtree = encode_sequence(&ip_tlv);
        // permittedSubtrees [0] IMPLICIT SEQUENCE OF GeneralSubtree
        let mut perm = alloc::vec::Vec::new();
        perm.push(0xA0); // context 0, constructed
        perm.push(subtree.len() as u8);
        perm.extend_from_slice(&subtree);
        let body = encode_sequence(&perm);
        assert!(super::parse_name_constraints(&body).is_err());
    }

    #[test]
    fn name_constraints_rejects_empty_sequence() {
        use crate::der::encode_sequence;
        // RFC 5280 §4.2.1.10: at least one of permittedSubtrees /
        // excludedSubtrees MUST be present. An empty NameConstraints SEQUENCE
        // constrains nothing and must be rejected, not parsed as a vacuous
        // (no-op) constraint.
        let body = encode_sequence(&[]);
        assert!(super::parse_name_constraints(&body).is_err());
        // A NameConstraints with one real subtree still parses.
        let dns = b"example.com";
        let mut dns_tlv = alloc::vec::Vec::new();
        dns_tlv.push(0x82); // dNSName [2] IMPLICIT IA5String
        dns_tlv.push(dns.len() as u8);
        dns_tlv.extend_from_slice(dns);
        let subtree = encode_sequence(&dns_tlv);
        let mut perm = alloc::vec::Vec::new();
        perm.push(0xA0);
        perm.push(subtree.len() as u8);
        perm.extend_from_slice(&subtree);
        let body = encode_sequence(&perm);
        let nc = super::parse_name_constraints(&body).unwrap();
        assert_eq!(nc.permitted.dns, alloc::vec![String::from("example.com")]);
    }

    /// Every `SEQUENCE SIZE (1..MAX)` extension body must be rejected when
    /// empty rather than read as "extension present but constrains nothing":
    /// an empty extKeyUsage would otherwise pass the chain validator's
    /// "no EKU ⇒ unconstrained" test, an empty permittedSubtrees would read
    /// as "everything permitted", and an empty subjectAltName /
    /// certificatePolicies is simply malformed (RFC 5280 §4.2.1.4, §4.2.1.6,
    /// §4.2.1.10, §4.2.1.12).
    #[test]
    fn empty_size_constrained_extension_bodies_are_rejected() {
        use crate::der::encode_sequence;
        let empty_seq = encode_sequence(&[]);
        let ext = |o: &[u64]| Extension {
            oid: o.to_vec(),
            critical: false,
            value: empty_seq.clone(),
        };

        let cert = forge_cert_with_version_and_exts(2, &[ext(oid::EXT_KEY_USAGE)]);
        assert!(matches!(cert.extended_key_usages(), Err(Error::Malformed)));

        let cert = forge_cert_with_version_and_exts(2, &[ext(oid::SUBJECT_ALT_NAME)]);
        assert!(matches!(cert.subject_alt_names(), Err(Error::Malformed)));
        assert!(matches!(cert.subject_alt_ips(), Err(Error::Malformed)));

        let cert = forge_cert_with_version_and_exts(2, &[ext(oid::CERTIFICATE_POLICIES)]);
        assert!(matches!(cert.certificate_policies(), Err(Error::Malformed)));

        // permittedSubtrees [0] present but empty.
        let body = encode_sequence(&[0xA0, 0x00]);
        assert!(super::parse_name_constraints(&body).is_err());
        // excludedSubtrees [1] present but empty, alongside a real permitted
        // entry — the empty list still poisons the whole extension.
        let mut perm = alloc::vec![0xA0u8];
        let subtree = encode_sequence(&[0x82, 0x01, b'a']);
        perm.push(subtree.len() as u8);
        perm.extend_from_slice(&subtree);
        perm.extend_from_slice(&[0xA1, 0x00]);
        assert!(super::parse_name_constraints(&encode_sequence(&perm)).is_err());
    }

    /// Forges a TBSCertificate with a caller-controlled `version` tag and an
    /// `[3] EXPLICIT extensions` block, signs it with the issuer key, and
    /// returns the resulting [`Certificate`]. Used by the v1/v2-extensions
    /// regression tests below.
    fn forge_cert_with_version_and_exts(version: u8, exts: &[Extension]) -> Certificate {
        use crate::der::{encode_bit_string, encode_context, encode_integer, encode_sequence};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("forged");
        let algid = algorithm_identifier(oid::SHA256_WITH_RSA, true);
        let spki = rsa_spki(&key.public_key());
        let mut body = alloc::vec::Vec::new();
        // version [0] EXPLICIT INTEGER. Only emit when caller asks for a non-default
        // version; a missing version tag means v1 per RFC 5280.
        body.extend_from_slice(&encode_context(0, &encode_integer(&[version])));
        body.extend_from_slice(&encode_integer(&1u64.to_be_bytes()));
        body.extend_from_slice(&algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        // Bypass the legitimate v3-only builder: encode the `[3] extensions`
        // block directly so the cert can carry extensions regardless of the
        // version field. This is the exact non-conformant shape the parser
        // must reject.
        body.extend_from_slice(&extension::encode_extensions_field(exts));
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
        Certificate { der }
    }

    // X509-1: RFC 5280 §4.1.2.1 forbids the `[3] extensions` field on v1
    // (version INTEGER 0) and v2 (version INTEGER 1) certificates. Two parsers
    // that disagree on whether to read those extensions for policy can be
    // steered to opposite trust decisions; reject the malformed shape outright.
    #[test]
    fn v1_cert_with_extensions_is_rejected() {
        let ext = extension::basic_constraints(true, None);
        let cert = forge_cert_with_version_and_exts(0, &[ext]);
        // Every accessor that goes through `walk_extensions` must reject.
        assert!(matches!(cert.subject_alt_names(), Err(Error::Malformed)));
        assert!(matches!(cert.basic_constraints(), Err(Error::Malformed)));
        assert!(matches!(cert.extensions(), Err(Error::Malformed)));
        assert!(matches!(cert.check_well_formed(), Err(Error::Malformed)));
    }

    #[test]
    fn v2_cert_with_extensions_is_rejected() {
        let ext = extension::basic_constraints(false, None);
        let cert = forge_cert_with_version_and_exts(1, &[ext]);
        assert!(matches!(cert.subject_alt_names(), Err(Error::Malformed)));
        assert!(matches!(cert.basic_constraints(), Err(Error::Malformed)));
        assert!(matches!(cert.extensions(), Err(Error::Malformed)));
        assert!(matches!(cert.check_well_formed(), Err(Error::Malformed)));
    }

    #[test]
    fn v3_cert_with_extensions_is_accepted() {
        // Same forge path, but with the version tag set to 2 (v3); this must
        // succeed so the prior two tests are not spuriously passing because
        // of an unrelated parse failure.
        let ext = extension::basic_constraints(true, None);
        let cert = forge_cert_with_version_and_exts(2, &[ext]);
        cert.check_well_formed().unwrap();
        let bc = cert.basic_constraints().unwrap().unwrap();
        assert_eq!(bc, (true, None));
    }

    /// Forges a signed v3 certificate whose TBSCertificate carries `before`
    /// spliced in after the SPKI (where the optional unique IDs live), then
    /// the `[3] extensions` block (omitted when `exts` is empty), then
    /// `after`.
    fn forge_v3_cert_with_splices(before: &[u8], exts: &[Extension], after: &[u8]) -> Certificate {
        use crate::der::{encode_bit_string, encode_context, encode_integer, encode_sequence};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("spliced");
        let algid = algorithm_identifier(oid::SHA256_WITH_RSA, true);
        let spki = rsa_spki(&key.public_key());
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&encode_context(0, &encode_integer(&[2])));
        body.extend_from_slice(&encode_integer(&1u64.to_be_bytes()));
        body.extend_from_slice(&algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        body.extend_from_slice(before);
        if !exts.is_empty() {
            body.extend_from_slice(&extension::encode_extensions_field(exts));
        }
        body.extend_from_slice(after);
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
        Certificate { der }
    }

    /// Regression: `walk_extensions` treated any tag other than `[3]` after
    /// the SPKI as "no extensions" and never checked that TBSCertificate
    /// ended after them. A `[4] NULL` spliced in before `[3]` silently
    /// dropped basicConstraints and the SAN while `check_well_formed`
    /// passed, and junk after `[3]` was accepted. Both must be rejected as
    /// structurally invalid: `Malformed` for an unexpected element where
    /// `[3]` belongs, the DER layer's `TrailingData` for bytes after it.
    #[test]
    fn tbs_certificate_is_parsed_to_the_end() {
        let exts = [
            extension::basic_constraints(true, None),
            extension::subject_alt_name(&[GeneralName::Dns("spliced.example".into())]),
        ];
        // `[4] { NULL }` — a constructed context tag no TBSCertificate
        // field uses — and a bare NULL as trailing junk.
        let stray = [0xA4u8, 0x02, 0x05, 0x00];
        let junk = [0x05u8, 0x00];
        fn structural<T>(r: Result<T, Error>) -> bool {
            matches!(
                r,
                Err(Error::Malformed | Error::Der(crate::der::Error::TrailingData))
            )
        }
        let assert_malformed = |cert: &Certificate, what: &str| {
            assert!(structural(cert.basic_constraints()), "{what}");
            assert!(structural(cert.subject_alt_names()), "{what}");
            assert!(structural(cert.critical_extension_oids()), "{what}");
            assert!(structural(cert.check_well_formed()), "{what}");
        };

        // Baseline: the same forge path without splices parses.
        let ok = forge_v3_cert_with_splices(&[], &exts, &[]);
        ok.check_well_formed().unwrap();
        assert_eq!(ok.basic_constraints().unwrap(), Some((true, None)));
        assert_eq!(ok.subject_alt_names().unwrap(), ["spliced.example"]);
        // Both unique IDs, once each and in order, are still legal in v3.
        let uids = [0x81u8, 0x02, 0x00, 0xAA, 0x82, 0x02, 0x00, 0xBB];
        let with_uids = forge_v3_cert_with_splices(&uids, &exts, &[]);
        assert_eq!(with_uids.basic_constraints().unwrap(), Some((true, None)));

        assert_malformed(
            &forge_v3_cert_with_splices(&stray, &exts, &[]),
            "[4] before [3]",
        );
        assert_malformed(
            &forge_v3_cert_with_splices(&[], &exts, &junk),
            "junk after [3]",
        );
        assert_malformed(
            &forge_v3_cert_with_splices(&[], &exts, &stray),
            "[4] after [3]",
        );
        // With no extensions at all the trailing element is just as stray.
        assert_malformed(
            &forge_v3_cert_with_splices(&stray, &[], &[]),
            "[4] with no [3]",
        );
        // A repeated or out-of-order unique ID is a stray element too.
        let repeated = [0x81u8, 0x02, 0x00, 0xAA, 0x81, 0x02, 0x00, 0xAA];
        assert_malformed(
            &forge_v3_cert_with_splices(&repeated, &exts, &[]),
            "repeated issuerUniqueID",
        );
        let swapped = [0x82u8, 0x02, 0x00, 0xBB, 0x81, 0x02, 0x00, 0xAA];
        assert_malformed(
            &forge_v3_cert_with_splices(&swapped, &exts, &[]),
            "subjectUniqueID before issuerUniqueID",
        );
    }

    // X509-2: RFC 5280 §4.1.2.2 — serial magnitude must fit in 20 octets.
    // Build a TBSCertificate with a 21-octet INTEGER body and confirm
    // `serial_bytes` rejects it. Negative serials are already rejected at the
    // DER layer by `Reader::read_unsigned_integer_bytes`, but exercise that
    // path here too so the check stays exercised.
    #[test]
    fn serial_with_21_octet_magnitude_is_rejected() {
        use crate::der::{encode_bit_string, encode_context, encode_integer, encode_sequence};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("serial-test");
        let algid = algorithm_identifier(oid::SHA256_WITH_RSA, true);
        let spki = rsa_spki(&key.public_key());

        // 21 magnitude bytes all = 0x01: high bit clear so no sign-byte pad
        // is added by encode_integer; the INTEGER body itself is 21 bytes.
        let serial_body = [0x01u8; 21];
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&encode_context(0, &encode_integer(&[2])));
        body.extend_from_slice(&encode_integer(&serial_body));
        body.extend_from_slice(&algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        body.extend_from_slice(&extension::encode_extensions_field(&[
            extension::basic_constraints(false, None),
        ]));
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
        let cert = Certificate { der };
        assert!(matches!(cert.serial_bytes(), Err(Error::Malformed)));
    }

    #[test]
    fn serial_with_20_octet_magnitude_and_leading_zero_is_accepted() {
        use crate::der::{encode_bit_string, encode_context, encode_integer, encode_sequence};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("serial-test");
        let algid = algorithm_identifier(oid::SHA256_WITH_RSA, true);
        let spki = rsa_spki(&key.public_key());

        // 20 magnitude bytes with the high bit set on the first; encode_integer
        // will prepend a 0x00 sign byte → 21-byte INTEGER body, of which 20 are
        // magnitude. RFC 5280 permits this.
        let mut serial_body = [0xCCu8; 20];
        serial_body[0] = 0x80;
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&encode_context(0, &encode_integer(&[2])));
        body.extend_from_slice(&encode_integer(&serial_body));
        body.extend_from_slice(&algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        body.extend_from_slice(&extension::encode_extensions_field(&[
            extension::basic_constraints(false, None),
        ]));
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
        let cert = Certificate { der };
        let bytes = cert.serial_bytes().unwrap();
        // The returned body still includes the leading 0x00 sign byte.
        assert_eq!(bytes.len(), 21);
        assert_eq!(bytes[0], 0x00);
        assert_eq!(bytes[1], 0x80);
    }

    #[test]
    fn negative_serial_is_rejected() {
        use crate::der::{encode_bit_string, encode_context, encode_sequence, encode_tlv, tag};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("neg-serial");
        let algid = algorithm_identifier(oid::SHA256_WITH_RSA, true);
        let spki = rsa_spki(&key.public_key());

        // Forge a negative INTEGER serial (high bit set, no leading 0x00).
        // `Reader::read_unsigned_integer_bytes` (called from `serial_bytes`)
        // must reject this as malformed per X.690.
        let neg = encode_tlv(tag::INTEGER, &[0xFF, 0x42]);
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&encode_context(0, &crate::der::encode_integer(&[2])));
        body.extend_from_slice(&neg);
        body.extend_from_slice(&algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        body.extend_from_slice(&extension::encode_extensions_field(&[
            extension::basic_constraints(false, None),
        ]));
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
        let cert = Certificate { der };
        assert!(cert.serial_bytes().is_err());
    }

    // X509-3: RFC 5280 §4.2 — at most one occurrence of any extension OID.
    // Forge a TBSCertificate carrying two basicConstraints extensions and
    // confirm every extension-walking accessor returns `Error::Malformed`.
    #[test]
    fn duplicate_extension_oid_is_rejected() {
        let dup_a = extension::basic_constraints(true, Some(0));
        let dup_b = extension::basic_constraints(false, None);
        // Version 2 (=v3) so the version check is satisfied and the duplicate
        // detection (not the version gate) is what fires.
        let cert = forge_cert_with_version_and_exts(2, &[dup_a, dup_b]);
        assert!(matches!(cert.basic_constraints(), Err(Error::Malformed)));
        assert!(matches!(cert.subject_alt_names(), Err(Error::Malformed)));
        assert!(matches!(cert.extensions(), Err(Error::Malformed)));
        assert!(matches!(cert.check_well_formed(), Err(Error::Malformed)));
    }

    #[test]
    fn distinct_extensions_are_accepted() {
        use crate::x509::extension::KeyUsageBits;
        let exts = [
            extension::basic_constraints(true, Some(0)),
            extension::key_usage(KeyUsageBits::KEY_CERT_SIGN),
        ];
        let cert = forge_cert_with_version_and_exts(2, &exts);
        cert.check_well_formed().unwrap();
        assert_eq!(cert.extensions().unwrap().len(), 2);
    }

    /// One distinct, non-critical private-arc extension per index, so a
    /// forged certificate can carry an arbitrary number of entries without
    /// tripping the duplicate-OID guard.
    fn distinct_private_extensions(n: usize) -> Vec<Extension> {
        (0..n)
            .map(|i| Extension {
                oid: alloc::vec![1, 3, 6, 1, 4, 1, 99_999, i as u64],
                critical: false,
                value: alloc::vec![0x05, 0x00], // NULL
            })
            .collect()
    }

    /// The per-certificate extension count is bounded: the duplicate-OID scan
    /// is quadratic and re-run by every accessor, so a peer must not be able
    /// to pack thousands of distinct extensions into one cert and turn chain
    /// validation into a CPU sink. Exactly the cap parses; one more is
    /// Malformed from every accessor, not only from `extensions()`.
    #[test]
    fn extension_count_is_capped() {
        let at_cap = forge_cert_with_version_and_exts(
            2,
            &distinct_private_extensions(super::MAX_CERT_EXTENSIONS),
        );
        assert_eq!(
            at_cap.extensions().unwrap().len(),
            super::MAX_CERT_EXTENSIONS
        );
        at_cap.check_well_formed().unwrap();

        let over = forge_cert_with_version_and_exts(
            2,
            &distinct_private_extensions(super::MAX_CERT_EXTENSIONS + 1),
        );
        assert!(matches!(over.extensions(), Err(Error::Malformed)));
        assert!(matches!(over.subject_alt_names(), Err(Error::Malformed)));
        assert!(matches!(over.basic_constraints(), Err(Error::Malformed)));
        assert!(matches!(over.check_well_formed(), Err(Error::Malformed)));
    }

    /// Wraps a dNSName byte string into a single `GeneralSubtree` SEQUENCE
    /// (`base` = dNSName `[2]`, tag 0x82), the unit `parse_subtrees` consumes.
    fn dns_subtree(name: &[u8]) -> alloc::vec::Vec<u8> {
        let mut base = alloc::vec![0x82u8, name.len() as u8];
        base.extend_from_slice(name);
        let mut seq = alloc::vec![0x30u8, base.len() as u8];
        seq.extend_from_slice(&base);
        seq
    }

    #[test]
    fn name_constraint_dns_subtree_rejects_control_chars() {
        // A nameConstraints dNSName subtree carrying an embedded NUL (or other
        // control char) must be rejected, mirroring the SAN dNSName parser.
        for bad in [b"evil\x00.example".as_slice(), b"evil\n.example".as_slice()] {
            let body = dns_subtree(bad);
            let mut out = NameSubtrees::default();
            assert!(
                super::parse_subtrees(&body, &mut out).is_err(),
                "should reject {bad:?}"
            );
        }
        // ...but an EMPTY dNSName is legal (RFC 5280 §4.2.1.10: it is a
        // left-extension of every name, so it matches all DNS names — the
        // CA/Browser Forum technically-constrained sub-CA form). It must parse
        // and be carried through to the matcher, not rejected as Malformed.
        let body = dns_subtree(b"");
        let mut out = NameSubtrees::default();
        super::parse_subtrees(&body, &mut out).unwrap();
        assert_eq!(out.dns, alloc::vec![alloc::string::String::new()]);
        assert_eq!(out.unsupported_forms, 0);
    }

    #[test]
    fn name_constraint_dns_subtree_accepts_normal_name() {
        let body = dns_subtree(b".example.com");
        let mut out = NameSubtrees::default();
        super::parse_subtrees(&body, &mut out).unwrap();
        assert_eq!(
            out.dns,
            alloc::vec![alloc::string::String::from(".example.com")]
        );
    }

    /// Wraps one raw `GeneralName` TLV into a `GeneralSubtree` SEQUENCE,
    /// optionally followed by raw trailing bytes (`minimum` / `maximum`).
    fn subtree_of(base: &[u8], trailing: &[u8]) -> alloc::vec::Vec<u8> {
        use crate::der::encode_sequence;
        encode_sequence(&[base, trailing].concat())
    }

    /// A raw DER `Name` with a single `O=` attribute of the given string tag.
    fn org_name(tag_byte: u8, value: &str) -> alloc::vec::Vec<u8> {
        use crate::der::{encode_sequence, encode_string, encode_tlv, tag};
        let atv =
            encode_sequence(&[oid_tlv(oid::ORGANIZATION), encode_string(tag_byte, value)].concat());
        encode_sequence(&encode_tlv(tag::SET, &atv))
    }

    /// Every evaluable form lands in its own list, verbatim; the forms the
    /// crate cannot evaluate are recorded as a bitmask over the CHOICE index.
    #[test]
    fn name_constraint_subtrees_split_by_form() {
        use crate::der::{encode_context, encode_sequence, encode_tlv, tag};
        let name = org_name(tag::UTF8_STRING, "Corp");
        let other_name = encode_context(
            0,
            &encode_sequence(
                &[
                    oid_tlv(&[1, 3, 6, 1, 4, 1, 311, 20, 2, 3]),
                    encode_context(0, &encode_tlv(tag::UTF8_STRING, b"u@corp")),
                ]
                .concat(),
            ),
        );
        let body = [
            subtree_of(&encode_tlv(0x81, b".Example.COM"), &[]),
            subtree_of(&encode_tlv(0x82, b"example.com"), &[]),
            subtree_of(&encode_tlv(0xA4, &name), &[]),
            subtree_of(&encode_tlv(0x86, b"host.example"), &[]),
            subtree_of(&encode_tlv(0x87, &[10, 0, 0, 0, 255, 0, 0, 0]), &[]),
            subtree_of(&other_name, &[]),
            subtree_of(&encode_tlv(0x88, &[0x2b, 0x06, 0x01]), &[]),
            subtree_of(&encode_context(3, &encode_sequence(&[])), &[]),
            subtree_of(&encode_context(5, &encode_sequence(&[])), &[]),
        ]
        .concat();
        let mut out = NameSubtrees::default();
        super::parse_subtrees(&body, &mut out).unwrap();
        assert_eq!(out.email, alloc::vec![String::from(".Example.COM")]);
        assert_eq!(out.dns, alloc::vec![String::from("example.com")]);
        assert_eq!(out.directory, alloc::vec![name]);
        assert_eq!(out.uri, alloc::vec![String::from("host.example")]);
        assert_eq!(
            out.ip,
            alloc::vec![(alloc::vec![10, 0, 0, 0], alloc::vec![255, 0, 0, 0])]
        );
        assert_eq!(
            out.unsupported_forms,
            (1 << 0) | (1 << 3) | (1 << 5) | (1 << 8)
        );
        // Through the extension body, into the two lists.
        let nc_body = encode_sequence(
            &[
                encode_context(0, &subtree_of(&encode_tlv(0x81, b"corp.example"), &[])),
                encode_context(1, &subtree_of(&other_name, &[])),
            ]
            .concat(),
        );
        let nc = super::parse_name_constraints(&nc_body).unwrap();
        assert_eq!(
            nc.permitted.email,
            alloc::vec![String::from("corp.example")]
        );
        assert_eq!(nc.permitted.unsupported_forms, 0);
        assert_eq!(nc.excluded.unsupported_forms, 1 << 0);
        assert_eq!(nc.unsupported_forms(), 1 << 0);
        // An empty directoryName (a prefix of every name) is legal.
        let mut out = NameSubtrees::default();
        super::parse_subtrees(
            &subtree_of(&encode_tlv(0xA4, &encode_sequence(&[])), &[]),
            &mut out,
        )
        .unwrap();
        assert_eq!(out.directory, alloc::vec![encode_sequence(&[])]);
    }

    /// RFC 5280 §4.2.1.10: `minimum` MUST be 0 and `maximum` MUST be absent.
    #[test]
    fn name_constraint_subtree_rejects_minimum_and_maximum() {
        use crate::der::encode_tlv;
        let base = encode_tlv(0x82, b"example.com");
        // minimum [0] = 1
        assert!(
            super::parse_subtrees(
                &subtree_of(&base, &[0x80, 0x01, 0x01]),
                &mut NameSubtrees::default()
            )
            .is_err()
        );
        // minimum [0] = 0, explicitly encoded (non-DER for a DEFAULT value)
        assert!(
            super::parse_subtrees(
                &subtree_of(&base, &[0x80, 0x01, 0x00]),
                &mut NameSubtrees::default()
            )
            .is_err()
        );
        // maximum [1] = 5
        assert!(
            super::parse_subtrees(
                &subtree_of(&base, &[0x81, 0x01, 0x05]),
                &mut NameSubtrees::default()
            )
            .is_err()
        );
        // Sanity: without either the same subtree parses.
        super::parse_subtrees(&subtree_of(&base, &[]), &mut NameSubtrees::default()).unwrap();
    }

    /// A directoryName subtree must wrap exactly one well-formed `Name`.
    #[test]
    fn name_constraint_subtree_rejects_malformed_directory_name() {
        use crate::der::{encode_sequence, encode_tlv, tag};
        let bad = [
            // Not a SEQUENCE at all.
            encode_tlv(0x04, b"x"),
            // Two Names.
            [
                org_name(tag::UTF8_STRING, "a"),
                org_name(tag::UTF8_STRING, "b"),
            ]
            .concat(),
            // An RDN that is not a SET.
            encode_sequence(&encode_sequence(&[])),
            // An empty SET (SIZE (1..MAX)).
            encode_sequence(&encode_tlv(tag::SET, &[])),
            // A value with an unsupported string tag (BOOLEAN).
            encode_sequence(&encode_tlv(
                tag::SET,
                &encode_sequence(&[oid_tlv(oid::ORGANIZATION), encode_tlv(0x01, &[0xff])].concat()),
            )),
            // A control character in the value.
            org_name(tag::UTF8_STRING, "Co\u{0}rp"),
            // Truncated.
            org_name(tag::UTF8_STRING, "Corp")[..5].to_vec(),
            // Nothing inside the [4].
            alloc::vec![],
        ];
        for name in bad {
            let body = subtree_of(&encode_tlv(0xA4, &name), &[]);
            assert!(
                super::parse_subtrees(&body, &mut NameSubtrees::default()).is_err(),
                "should reject {name:02x?}"
            );
        }
        // A primitive [4] is not how an EXPLICIT Name is encoded.
        let body = subtree_of(&encode_tlv(0x84, &org_name(tag::UTF8_STRING, "Corp")), &[]);
        assert!(super::parse_subtrees(&body, &mut NameSubtrees::default()).is_err());
    }

    /// rfc822Name / URI subtrees follow the dNSName byte rules; a tag that
    /// is not a GeneralName alternative is malformed rather than "unsupported".
    #[test]
    fn name_constraint_subtree_rejects_bad_ia5_and_unknown_tags() {
        use crate::der::encode_tlv;
        for t in [0x81u8, 0x86] {
            for bad in [
                b"a\x00@x".as_slice(),
                b"a\n".as_slice(),
                b"\xc3\xa9".as_slice(),
            ] {
                let body = subtree_of(&encode_tlv(t, bad), &[]);
                assert!(
                    super::parse_subtrees(&body, &mut NameSubtrees::default()).is_err(),
                    "tag {t:02x} should reject {bad:?}"
                );
            }
        }
        for t in [0x89u8, 0x80, 0xA1, 0xA2, 0xA6, 0xA7, 0xA8] {
            let body = subtree_of(&encode_tlv(t, b"x"), &[]);
            assert!(
                super::parse_subtrees(&body, &mut NameSubtrees::default()).is_err(),
                "tag {t:02x} should be malformed"
            );
        }
    }

    /// The SAN accessors for the rfc822Name / URI / directoryName forms and
    /// the presence bitmask.
    #[test]
    fn subject_alt_name_accessors_by_form() {
        use crate::der::{encode_sequence, encode_tlv, tag};
        let dn = DistinguishedName::common_name("alias").with_organization("Corp");
        let cert = forge_cert_with_version_and_exts(
            2,
            &[extension::subject_alt_name(&[
                GeneralName::Dns("host.example".into()),
                GeneralName::Email("a@example.com".into()),
                GeneralName::Uri("https://example.com/".into()),
                GeneralName::DirectoryName(dn.clone()),
                GeneralName::IpV4([10, 0, 0, 1]),
            ])],
        );
        assert_eq!(
            cert.subject_alt_names().unwrap(),
            vec![String::from("host.example")]
        );
        assert_eq!(
            cert.subject_alt_emails().unwrap(),
            vec![String::from("a@example.com")]
        );
        assert_eq!(
            cert.subject_alt_uris().unwrap(),
            vec![String::from("https://example.com/")]
        );
        assert_eq!(
            cert.subject_alt_directory_names().unwrap(),
            vec![dn.to_der()]
        );
        assert_eq!(
            cert.subject_alt_name_forms().unwrap(),
            (1 << 1) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7)
        );
        // No SAN at all: empty everything, zero mask.
        let bare =
            forge_cert_with_version_and_exts(2, &[extension::basic_constraints(false, None)]);
        assert!(bare.subject_alt_emails().unwrap().is_empty());
        assert!(bare.subject_alt_uris().unwrap().is_empty());
        assert!(bare.subject_alt_directory_names().unwrap().is_empty());
        assert_eq!(bare.subject_alt_name_forms().unwrap(), 0);
        // Malformed entries of each form make the accessor fail.
        let raw_san = |entries: &[alloc::vec::Vec<u8>]| Extension {
            oid: oid::SUBJECT_ALT_NAME.to_vec(),
            critical: false,
            value: encode_sequence(&entries.concat()),
        };
        let cert = forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0x81, b"")])]);
        assert!(matches!(cert.subject_alt_emails(), Err(Error::Malformed)));
        let cert = forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0x86, b"a\x00")])]);
        assert!(matches!(cert.subject_alt_uris(), Err(Error::Malformed)));
        let cert = forge_cert_with_version_and_exts(
            2,
            &[raw_san(&[encode_tlv(0xA4, &encode_tlv(tag::SET, &[]))])],
        );
        assert!(cert.subject_alt_directory_names().is_err());
        // ...while the other accessors on the same certificate are unaffected
        // by an entry of a different form.
        let cert = forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0x81, b"")])]);
        assert!(cert.subject_alt_names().unwrap().is_empty());
        assert_eq!(cert.subject_alt_name_forms().unwrap(), 1 << 1);
    }

    /// F5: `cA BOOLEAN DEFAULT FALSE` — DER forbids encoding the default,
    /// so an explicit `01 01 00` is rejected rather than read as `false`.
    #[test]
    fn basic_constraints_rejects_explicit_default_false() {
        use crate::der::{encode_boolean, encode_sequence};
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::extension::Extension;

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"bc-false", b"n", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("bc-false");
        let ext = Extension {
            oid: oid::BASIC_CONSTRAINTS.to_vec(),
            critical: true,
            value: encode_sequence(&encode_boolean(false)),
        };
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
            .unwrap();
        assert!(matches!(cert.basic_constraints(), Err(Error::Malformed)));
        // The canonical empty SEQUENCE still reads as CA:FALSE.
        let cert = Certificate::self_signed_with_extensions(
            &signer,
            &name,
            &validity(),
            1,
            &[extension::basic_constraints(false, None)],
        )
        .unwrap();
        assert_eq!(cert.basic_constraints().unwrap(), Some((false, None)));
    }

    /// F5: an `Extension` whose `critical` is an explicit `BOOLEAN FALSE`
    /// encodes its DEFAULT and is rejected by every accessor that walks the
    /// extensions; the `TRUE` counterpart parses.
    #[test]
    fn extension_explicit_critical_false_is_rejected() {
        use crate::der::{encode_boolean, encode_context, encode_octet_string, encode_sequence};
        let raw_ext = |critical: &[u8]| {
            encode_sequence(
                &[
                    oid_tlv(oid::BASIC_CONSTRAINTS),
                    critical.to_vec(),
                    encode_octet_string(&encode_sequence(&[])),
                ]
                .concat(),
            )
        };
        let field = |ext: Vec<u8>| encode_context(3, &encode_sequence(&ext));
        let bad = forge_v3_cert_with_splices(&[], &[], &field(raw_ext(&encode_boolean(false))));
        assert!(matches!(bad.extensions(), Err(Error::Malformed)));
        assert!(matches!(bad.check_well_formed(), Err(Error::Malformed)));
        let good = forge_v3_cert_with_splices(&[], &[], &field(raw_ext(&encode_boolean(true))));
        assert!(good.extensions().unwrap()[0].critical);
        let good = forge_v3_cert_with_splices(&[], &[], &field(raw_ext(&[])));
        assert!(!good.extensions().unwrap()[0].critical);
    }

    /// F5: a `keyUsage` BIT STRING is a named bit list, so DER §11.2.2
    /// trims trailing zero bits: a zero final octet (`03 03 07 80 00`) or
    /// more than the two octets RFC 5280's nine bits need is rejected
    /// instead of having the extra octets ignored.
    #[test]
    fn key_usage_rejects_non_minimal_bit_string() {
        use crate::der::{encode_tlv, tag};
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::extension::Extension;

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ku-minimal", b"n", &[]);
        let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ku-minimal");
        let with = |content: &[u8]| {
            let ext = Extension {
                oid: oid::KEY_USAGE.to_vec(),
                critical: true,
                value: encode_tlv(tag::BIT_STRING, content),
            };
            Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
                .unwrap()
                .key_usage()
        };
        // Trailing zero octet.
        assert!(matches!(with(&[0x07, 0x80, 0x00]), Err(Error::Malformed)));
        // Three content octets, even with a defined-looking pattern.
        assert!(matches!(
            with(&[0x07, 0x80, 0x80, 0x80]),
            Err(Error::Malformed)
        ));
        // Minimal encodings of the same usages parse.
        assert_eq!(with(&[0x07, 0x80]).unwrap(), Some(0x0080));
        assert_eq!(with(&[0x07, 0x80, 0x80]).unwrap(), Some(0x8080));
        // The canonical empty keyUsage (`03 01 00`) is still accepted.
        assert_eq!(with(&[0x00]).unwrap(), Some(0));
    }

    /// Every root in the embedded bundle must survive the strict-DER checks
    /// on the fields the trust store reads: `RootCertStore::add_embedded_roots`
    /// silently drops a root that fails to parse, so a tightening that
    /// rejected a real-world encoding would shrink the trust store without
    /// any test noticing.
    #[cfg(feature = "embedded-roots")]
    #[test]
    fn embedded_roots_parse_under_strict_der() {
        let mut failures = Vec::new();
        for ca in cacrt::all() {
            let der = ca.der();
            let outcome = Certificate::from_der(der.to_vec()).and_then(|cert| {
                cert.check_well_formed()?;
                cert.basic_constraints()?;
                cert.key_usage()?;
                cert.signature_algorithm()?;
                cert.extended_key_usages()?;
                Ok(())
            });
            if let Err(e) = outcome {
                failures.push(alloc::format!("{}: {e:?}", ca.label()));
            }
        }
        assert!(
            failures.is_empty(),
            "embedded roots rejected: {failures:#?}"
        );
    }
    /// A 512-bit RSA self-signed certificate made by OpenSSL 3.5
    /// (`testdata/rsa512_selfsigned_cert.pem`): the certificate parses, the
    /// default key parser refuses its key, the insecure one loads it, and
    /// the policy-gated verify rejects it under the default 2048-bit floor
    /// (and under 1024) but accepts it once the floor is lowered to 512.
    #[test]
    fn rsa512_certificate_needs_explicit_policy_opt_in() {
        use crate::signature_registry::SignaturePolicy;
        use crate::x509::AnyPublicKey;
        let cert = Certificate::from_pem(include_str!("../../testdata/rsa512_selfsigned_cert.pem"))
            .unwrap();
        assert!(cert.subject_public_key().is_err());
        let key = cert.subject_public_key_insecure().unwrap();
        match &key {
            AnyPublicKey::Rsa(k) => assert_eq!(k.modulus().bit_len(), 512),
            _ => panic!("expected an RSA key"),
        }
        let spki = cert.spki_der().unwrap();
        assert!(AnyPublicKey::from_spki_der(spki).is_err());
        assert!(AnyPublicKey::from_spki_der_insecure(spki).is_ok());
        assert!(cert.subject_public_key_matches(&key).unwrap());

        for policy in [
            SignaturePolicy::modern(),
            SignaturePolicy::modern().with_min_rsa_bits(1024),
        ] {
            assert_eq!(
                cert.verify_signature_with_policy(&key, &policy),
                Err(Error::Verification)
            );
        }
        let legacy = SignaturePolicy::modern().with_min_rsa_bits(512);
        cert.verify_signature_with_policy(&key, &legacy).unwrap();

        // A policy that does not whitelist the algorithm still refuses it,
        // whatever the key size.
        let narrow = SignaturePolicy::empty()
            .permit("ed25519")
            .with_min_rsa_bits(512);
        assert_eq!(
            cert.verify_signature_with_policy(&key, &narrow),
            Err(Error::Verification)
        );
        // A different key never verifies.
        let other = Certificate::self_signed(
            &rsa_test_key_a(),
            &DistinguishedName::common_name("x"),
            &validity(),
            1,
            false,
        )
        .unwrap()
        .subject_public_key()
        .unwrap();
        assert!(cert.verify_signature_with_policy(&other, &legacy).is_err());
    }
}
