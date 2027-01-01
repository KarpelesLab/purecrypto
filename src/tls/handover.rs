//! Export / import of an *established* TLS server connection, for live
//! process handover.
//!
//! A server doing a seamless binary upgrade hands its listening sockets and
//! its live connections to the replacement process (the socket file
//! descriptor travels over `SCM_RIGHTS`; everything else in a byte blob). For
//! a TLS connection the replacement must resume the record layer exactly
//! where the old process stopped: same traffic keys, same record sequence
//! numbers, same negotiated parameters. [`Connection::export_established`]
//! snapshots that state into an [`ExportedState`]; the other process rebuilds
//! the connection with [`Connection::import_established`]. The peer notices
//! nothing.
//!
//! # What is carried
//!
//! * protocol version, cipher suite and role (server only);
//! * TLS 1.3: the *current* client and server application traffic secrets
//!   (after any number of `KeyUpdate`s) and the exporter master secret, plus
//!   the `KeyUpdate` counters;
//! * TLS 1.2: the master secret, both randoms (the key block is re-derived),
//!   the extended-master-secret flag and the RFC 5746 `verify_data` pair, so
//!   secure renegotiation keeps working under the importer's [`Config`];
//! * the read and write record sequence numbers;
//! * the RFC 8449 record size limits in force in each direction;
//! * the negotiated ALPN protocol, SNI host name, key-exchange group, the
//!   client's certificate chain and signature scheme (mTLS), the certificate
//!   types (RFC 7250), and the resumption / PSK / HelloRetryRequest /
//!   0-RTT flags behind the introspection accessors.
//!
//! Not carried: ECH acceptance and certificate-compression statistics (the
//! corresponding accessors report `false` / `None` on an imported
//! connection), QUIC and DTLS connections (refused on export), and the TLS
//! 1.0 / 1.1 CBC suites of the `tls-legacy` feature (refused on export: the
//! TLS 1.0 chained IV is record-layer state beyond a sequence number). Nor
//! is the TLS 1.3 resumption master secret: it only serves to issue session
//! tickets, which happens as the handshake completes, and whoever held it
//! could resume as the client long after this connection is gone.
//!
//! # Wire format
//!
//! ```text
//! magic "PCTLSEST" (8) ‖ format_version u16 ‖ field*
//! field = tag u8 ‖ length u32 ‖ value[length]
//! ```
//!
//! All integers are big-endian. Fields appear in ascending tag order; only
//! the peer-certificate tag may repeat (once per certificate, leaf first).
//! An importer refuses an unknown `format_version` with
//! [`Error::UnsupportedExportFormat`], and anything malformed — an unknown
//! tag, a duplicate, a missing required field, a length that does not match
//! the suite, a value no handshake can have negotiated — with
//! [`Error::Decode`]. Either way the caller's fallback is to close the
//! connection.
//!
//! [`Connection::export_established`]: super::Connection::export_established
//! [`Connection::import_established`]: super::Connection::import_established
//! [`Config`]: super::Config

use crate::tls::codec::{cert_type, extension as ext};
use crate::tls::{Error, ProtocolVersion};
use crate::zeroize::Zeroizing;
use alloc::string::String;
use alloc::vec::Vec;

/// Leading magic of every exported blob.
const MAGIC: &[u8; 8] = b"PCTLSEST";

/// The format this build writes. Bump on any change an older importer could
/// misread; keep accepting every older version a supported exporter writes.
const FORMAT_VERSION: u16 = 1;

/// The role byte for a server connection (the only role exported today).
const ROLE_SERVER: u8 = 1;

// Field tags. Common fields first, then the TLS 1.3 block, then TLS 1.2.
const T_VERSION: u8 = 1;
const T_ROLE: u8 = 2;
const T_SUITE: u8 = 3;
const T_READ_SEQ: u8 = 4;
const T_WRITE_SEQ: u8 = 5;
const T_FLAGS: u8 = 6;
const T_ALPN: u8 = 7;
const T_SERVER_NAME: u8 = 8;
const T_GROUP: u8 = 9;
const T_PEER_CERT: u8 = 10;
const T_PEER_SIG_SCHEME: u8 = 11;
const T_PEER_RECORD_LIMIT: u8 = 12;
const T_INBOUND_RECORD_LIMIT: u8 = 13;
const T_CERT_TYPES: u8 = 14;

const T13_CLIENT_SECRET: u8 = 32;
const T13_SERVER_SECRET: u8 = 33;
const T13_EXPORTER_SECRET: u8 = 34;
/// The resumption master secret. No longer written — see the module docs —
/// but older exporters do, so importers accept and ignore it.
const T13_RESUMPTION_SECRET: u8 = 35;
const T13_KEY_UPDATES: u8 = 36;
const T13_PSK_MODE: u8 = 37;
const T13_EXTERNAL_PSK_ID: u8 = 38;

const T12_MASTER: u8 = 64;
const T12_CLIENT_RANDOM: u8 = 65;
const T12_SERVER_RANDOM: u8 = 66;
const T12_CLIENT_VERIFY: u8 = 67;
const T12_SERVER_VERIFY: u8 = 68;
const T12_RENEG_COUNTERS: u8 = 69;

// `T_FLAGS` bits.
const F_RESUMED: u32 = 1 << 0;
const F_EMS: u32 = 1 << 1;
const F_HRR: u32 = 1 << 2;
const F_EARLY_DATA_OFFERED: u32 = 1 << 3;
const F_EARLY_DATA_ACCEPTED: u32 = 1 << 4;
const F_RECORD_LIMIT_NEGOTIATED: u32 = 1 << 5;
const F_PEER_RENEG_INFO: u32 = 1 << 6;
const F_PSK_USED: u32 = 1 << 7;
const F_KNOWN: u32 = (1 << 8) - 1;

/// An established connection's exported state: an opaque, versioned byte
/// blob produced by [`Connection::export_established`] and consumed by
/// [`Connection::import_established`].
///
/// **The blob contains live traffic secrets.** Anyone holding it can decrypt
/// and forge the connection's records, so hand it only to the process taking
/// the connection over, over a channel you trust as much as the process
/// itself (a Unix socket between the old and the new binary). It is wiped
/// on drop and its [`Debug`](core::fmt::Debug) output is redacted.
///
/// [`Connection::export_established`]: super::Connection::export_established
/// [`Connection::import_established`]: super::Connection::import_established
pub struct ExportedState(Zeroizing<Vec<u8>>);

impl ExportedState {
    /// The serialized state, to transfer to the importing process.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The serialized length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false`: an exported state is never empty. Present for the
    /// `len` / `is_empty` convention.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for ExportedState {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for ExportedState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ExportedState([REDACTED; {} bytes])", self.0.len())
    }
}

/// The decoded state, version-independent part. Built by the engines'
/// `export_established` and consumed by their `import_established`.
pub(crate) struct Established {
    pub(crate) version: ProtocolVersion,
    pub(crate) suite: u16,
    /// Next inbound record's sequence number under the current read key.
    pub(crate) read_seq: u64,
    /// Next outbound record's sequence number under the current write key.
    pub(crate) write_seq: u64,
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) server_name: Option<String>,
    pub(crate) group: Option<u16>,
    pub(crate) peer_certificates: Vec<Vec<u8>>,
    pub(crate) peer_signature_scheme: Option<u16>,
    /// The peer's `record_size_limit`, bounding what we send.
    pub(crate) peer_record_size_limit: Option<u16>,
    /// Our `record_size_limit` in force on inbound records.
    pub(crate) inbound_record_size_limit: Option<u16>,
    /// The client offered `record_size_limit` (drives the
    /// `record_size_limit_negotiated` accessor).
    pub(crate) record_size_limit_negotiated: bool,
    pub(crate) resumed: bool,
    pub(crate) server_cert_type: u8,
    pub(crate) client_cert_type: u8,
    pub(crate) detail: VersionDetail,
}

/// The version-specific part of [`Established`].
pub(crate) enum VersionDetail {
    Tls13(Tls13Detail),
    Tls12(Tls12Detail),
}

/// TLS 1.3 key material and counters.
pub(crate) struct Tls13Detail {
    /// Current `client_application_traffic_secret_N`.
    pub(crate) client_secret: Zeroizing<Vec<u8>>,
    /// Current `server_application_traffic_secret_N`.
    pub(crate) server_secret: Zeroizing<Vec<u8>>,
    pub(crate) exporter_secret: Zeroizing<Vec<u8>>,
    pub(crate) peer_key_updates: u32,
    pub(crate) sent_key_updates: u32,
    pub(crate) consecutive_key_updates: u32,
    /// Ticket or external-PSK handshake.
    pub(crate) psk_used: bool,
    pub(crate) psk_mode: Option<u8>,
    pub(crate) external_psk_identity: Option<Vec<u8>>,
    pub(crate) hello_retry: bool,
    pub(crate) early_data_offered: bool,
    pub(crate) early_data_accepted: bool,
}

/// TLS 1.2 key material and renegotiation binding.
pub(crate) struct Tls12Detail {
    pub(crate) master: Zeroizing<[u8; 48]>,
    pub(crate) client_random: [u8; 32],
    pub(crate) server_random: [u8; 32],
    pub(crate) ems: bool,
    pub(crate) client_verify_data: Vec<u8>,
    pub(crate) server_verify_data: Vec<u8>,
    pub(crate) peer_offered_reneg_info: bool,
    pub(crate) renegotiations: u32,
    pub(crate) peer_renegotiation_requests: u32,
}

impl Established {
    /// Serializes into a fresh [`ExportedState`]. Two passes — size, then
    /// write — so the secret-bearing buffer is allocated once at its final
    /// size and never reallocated (a reallocation would leave a copy of the
    /// secrets in freed memory).
    pub(crate) fn encode(&self) -> ExportedState {
        let mut len = MAGIC.len() + 2;
        self.fields(&mut |_, v| len += 5 + v.len());
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        self.fields(&mut |tag, v| {
            out.push(tag);
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            out.extend_from_slice(v);
        });
        debug_assert_eq!(out.len(), len);
        ExportedState(out)
    }

    /// Visits every field in ascending tag order.
    fn fields(&self, f: &mut dyn FnMut(u8, &[u8])) {
        f(T_VERSION, &self.version.as_u16().to_be_bytes());
        f(T_ROLE, &[ROLE_SERVER]);
        f(T_SUITE, &self.suite.to_be_bytes());
        f(T_READ_SEQ, &self.read_seq.to_be_bytes());
        f(T_WRITE_SEQ, &self.write_seq.to_be_bytes());
        f(T_FLAGS, &self.flags().to_be_bytes());
        if let Some(a) = &self.alpn {
            f(T_ALPN, a);
        }
        if let Some(n) = &self.server_name {
            f(T_SERVER_NAME, n.as_bytes());
        }
        if let Some(g) = self.group {
            f(T_GROUP, &g.to_be_bytes());
        }
        for c in &self.peer_certificates {
            f(T_PEER_CERT, c);
        }
        if let Some(s) = self.peer_signature_scheme {
            f(T_PEER_SIG_SCHEME, &s.to_be_bytes());
        }
        if let Some(l) = self.peer_record_size_limit {
            f(T_PEER_RECORD_LIMIT, &l.to_be_bytes());
        }
        if let Some(l) = self.inbound_record_size_limit {
            f(T_INBOUND_RECORD_LIMIT, &l.to_be_bytes());
        }
        f(
            T_CERT_TYPES,
            &[self.server_cert_type, self.client_cert_type],
        );
        match &self.detail {
            VersionDetail::Tls13(d) => {
                f(T13_CLIENT_SECRET, &d.client_secret);
                f(T13_SERVER_SECRET, &d.server_secret);
                f(T13_EXPORTER_SECRET, &d.exporter_secret);
                let mut ku = [0u8; 12];
                ku[..4].copy_from_slice(&d.peer_key_updates.to_be_bytes());
                ku[4..8].copy_from_slice(&d.sent_key_updates.to_be_bytes());
                ku[8..].copy_from_slice(&d.consecutive_key_updates.to_be_bytes());
                f(T13_KEY_UPDATES, &ku);
                if let Some(m) = d.psk_mode {
                    f(T13_PSK_MODE, &[m]);
                }
                if let Some(id) = &d.external_psk_identity {
                    f(T13_EXTERNAL_PSK_ID, id);
                }
            }
            VersionDetail::Tls12(d) => {
                f(T12_MASTER, &d.master[..]);
                f(T12_CLIENT_RANDOM, &d.client_random);
                f(T12_SERVER_RANDOM, &d.server_random);
                f(T12_CLIENT_VERIFY, &d.client_verify_data);
                f(T12_SERVER_VERIFY, &d.server_verify_data);
                let mut rc = [0u8; 8];
                rc[..4].copy_from_slice(&d.renegotiations.to_be_bytes());
                rc[4..].copy_from_slice(&d.peer_renegotiation_requests.to_be_bytes());
                f(T12_RENEG_COUNTERS, &rc);
            }
        }
    }

    fn flags(&self) -> u32 {
        let mut fl = 0;
        let mut set = |b: bool, bit: u32| {
            if b {
                fl |= bit;
            }
        };
        set(self.resumed, F_RESUMED);
        set(self.record_size_limit_negotiated, F_RECORD_LIMIT_NEGOTIATED);
        match &self.detail {
            VersionDetail::Tls13(d) => {
                set(d.hello_retry, F_HRR);
                set(d.early_data_offered, F_EARLY_DATA_OFFERED);
                set(d.early_data_accepted, F_EARLY_DATA_ACCEPTED);
                set(d.psk_used, F_PSK_USED);
            }
            VersionDetail::Tls12(d) => {
                set(d.ems, F_EMS);
                set(d.peer_offered_reneg_info, F_PEER_RENEG_INFO);
            }
        }
        fl
    }

    /// Parses an exported blob. See the module docs for the error mapping.
    pub(crate) fn decode(blob: &[u8]) -> Result<Self, Error> {
        let rest = blob.strip_prefix(MAGIC).ok_or(Error::Decode)?;
        let (ver, mut rest) = split(rest, 2)?;
        if u16::from_be_bytes([ver[0], ver[1]]) != FORMAT_VERSION {
            return Err(Error::UnsupportedExportFormat);
        }

        let mut raw = RawFields::default();
        let mut last_tag = 0u8;
        while !rest.is_empty() {
            let (hdr, r) = split(rest, 5)?;
            let tag = hdr[0];
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let (value, r) = split(r, len)?;
            rest = r;
            // Ascending order; only a certificate may repeat.
            if tag < last_tag || (tag == last_tag && tag != T_PEER_CERT) {
                return Err(Error::Decode);
            }
            last_tag = tag;
            raw.set(tag, value)?;
        }
        raw.build()
    }
}

/// Splits `n` bytes off the front of `b`.
fn split(b: &[u8], n: usize) -> Result<(&[u8], &[u8]), Error> {
    if b.len() < n {
        return Err(Error::Decode);
    }
    Ok(b.split_at(n))
}

/// A required field's value.
fn req(v: Option<&[u8]>) -> Result<&[u8], Error> {
    v.ok_or(Error::Decode)
}

fn be_u16(v: &[u8]) -> Result<u16, Error> {
    let a: [u8; 2] = v.try_into().map_err(|_| Error::Decode)?;
    Ok(u16::from_be_bytes(a))
}

fn be_u32(v: &[u8]) -> Result<u32, Error> {
    let a: [u8; 4] = v.try_into().map_err(|_| Error::Decode)?;
    Ok(u32::from_be_bytes(a))
}

fn be_u64(v: &[u8]) -> Result<u64, Error> {
    let a: [u8; 8] = v.try_into().map_err(|_| Error::Decode)?;
    Ok(u64::from_be_bytes(a))
}

/// The `server_name` field, through the parser the ClientHello's own SNI
/// went through: only a name a handshake can have recorded is accepted.
fn server_name(v: &[u8]) -> Result<String, Error> {
    let name = core::str::from_utf8(v).map_err(|_| Error::Decode)?;
    // Room for the list's `name_type` and the name's own length prefix
    // within the `ServerNameList<1..2^16-1>` it is re-framed into.
    if name.len() > usize::from(u16::MAX) - 3 {
        return Err(Error::Decode);
    }
    let (_, body) = ext::server_name(name);
    ext::parse_server_name(&body)
        .ok()
        .flatten()
        .ok_or(Error::Decode)
}

/// A `record_size_limit` (RFC 8449 §4) as the handshake stores it: never
/// below 64 (`illegal_parameter` on the wire) nor above the protocol maximum
/// (clamped on receipt). The TLS 1.2 engine relies on the lower bound — it
/// splits outgoing data into chunks of this size.
///
/// The maximum is the TLS 1.3 one (2¹⁴ + 1) for both versions: a client
/// offering 1.2 and 1.3 states that value, and a TLS 1.2 server records it
/// as received.
fn record_limit(v: &[u8]) -> Result<u16, Error> {
    match be_u16(v)? {
        l @ 64..=ext::RECORD_SIZE_LIMIT_MAX => Ok(l),
        _ => Err(Error::Decode),
    }
}

/// A record sequence number. Past the key's record cap a connection is over
/// (only an alert can still be sent), so no snapshot worth importing has one.
/// `u64::MAX` is refused even where the cap is that high: the counter, and
/// with it the AEAD nonce, would wrap on the next record.
fn seq(v: Option<&[u8]>, cap: u64) -> Result<u64, Error> {
    match be_u64(req(v)?)? {
        s if s <= cap && s != u64::MAX => Ok(s),
        _ => Err(Error::Decode),
    }
}

/// The fields of a blob as borrowed slices, before validation.
#[derive(Default)]
struct RawFields<'a> {
    version: Option<&'a [u8]>,
    role: Option<&'a [u8]>,
    suite: Option<&'a [u8]>,
    read_seq: Option<&'a [u8]>,
    write_seq: Option<&'a [u8]>,
    flags: Option<&'a [u8]>,
    alpn: Option<&'a [u8]>,
    server_name: Option<&'a [u8]>,
    group: Option<&'a [u8]>,
    peer_certs: Vec<&'a [u8]>,
    peer_sig_scheme: Option<&'a [u8]>,
    peer_record_limit: Option<&'a [u8]>,
    inbound_record_limit: Option<&'a [u8]>,
    cert_types: Option<&'a [u8]>,
    t13_client: Option<&'a [u8]>,
    t13_server: Option<&'a [u8]>,
    t13_exporter: Option<&'a [u8]>,
    t13_resumption: Option<&'a [u8]>,
    t13_key_updates: Option<&'a [u8]>,
    t13_psk_mode: Option<&'a [u8]>,
    t13_external_psk_id: Option<&'a [u8]>,
    t12_master: Option<&'a [u8]>,
    t12_client_random: Option<&'a [u8]>,
    t12_server_random: Option<&'a [u8]>,
    t12_client_verify: Option<&'a [u8]>,
    t12_server_verify: Option<&'a [u8]>,
    t12_reneg_counters: Option<&'a [u8]>,
}

impl<'a> RawFields<'a> {
    fn set(&mut self, tag: u8, v: &'a [u8]) -> Result<(), Error> {
        let slot = match tag {
            T_PEER_CERT => {
                self.peer_certs.push(v);
                return Ok(());
            }
            T_VERSION => &mut self.version,
            T_ROLE => &mut self.role,
            T_SUITE => &mut self.suite,
            T_READ_SEQ => &mut self.read_seq,
            T_WRITE_SEQ => &mut self.write_seq,
            T_FLAGS => &mut self.flags,
            T_ALPN => &mut self.alpn,
            T_SERVER_NAME => &mut self.server_name,
            T_GROUP => &mut self.group,
            T_PEER_SIG_SCHEME => &mut self.peer_sig_scheme,
            T_PEER_RECORD_LIMIT => &mut self.peer_record_limit,
            T_INBOUND_RECORD_LIMIT => &mut self.inbound_record_limit,
            T_CERT_TYPES => &mut self.cert_types,
            T13_CLIENT_SECRET => &mut self.t13_client,
            T13_SERVER_SECRET => &mut self.t13_server,
            T13_EXPORTER_SECRET => &mut self.t13_exporter,
            T13_RESUMPTION_SECRET => &mut self.t13_resumption,
            T13_KEY_UPDATES => &mut self.t13_key_updates,
            T13_PSK_MODE => &mut self.t13_psk_mode,
            T13_EXTERNAL_PSK_ID => &mut self.t13_external_psk_id,
            T12_MASTER => &mut self.t12_master,
            T12_CLIENT_RANDOM => &mut self.t12_client_random,
            T12_SERVER_RANDOM => &mut self.t12_server_random,
            T12_CLIENT_VERIFY => &mut self.t12_client_verify,
            T12_SERVER_VERIFY => &mut self.t12_server_verify,
            T12_RENEG_COUNTERS => &mut self.t12_reneg_counters,
            _ => return Err(Error::Decode),
        };
        *slot = Some(v);
        Ok(())
    }

    fn has_tls13_fields(&self) -> bool {
        self.t13_client.is_some()
            || self.t13_server.is_some()
            || self.t13_exporter.is_some()
            || self.t13_resumption.is_some()
            || self.t13_key_updates.is_some()
            || self.t13_psk_mode.is_some()
            || self.t13_external_psk_id.is_some()
    }

    fn has_tls12_fields(&self) -> bool {
        self.t12_master.is_some()
            || self.t12_client_random.is_some()
            || self.t12_server_random.is_some()
            || self.t12_client_verify.is_some()
            || self.t12_server_verify.is_some()
            || self.t12_reneg_counters.is_some()
    }

    fn build(self) -> Result<Established, Error> {
        let version = ProtocolVersion::from_u16(be_u16(req(self.version)?)?);
        if req(self.role)? != [ROLE_SERVER] {
            return Err(Error::Decode);
        }
        let suite = be_u16(req(self.suite)?)?;
        let flags = be_u32(req(self.flags)?)?;
        if flags & !F_KNOWN != 0 {
            return Err(Error::Decode);
        }
        let flag = |bit: u32| flags & bit != 0;
        let opt_u16 = |v: Option<&[u8]>| v.map(be_u16).transpose();
        // RFC 7301 §3.1: `opaque ProtocolName<1..2^8-1>`.
        if self.alpn.is_some_and(|a| !(1..=255).contains(&a.len())) {
            return Err(Error::Decode);
        }
        let (server_cert_type, client_cert_type) = match req(self.cert_types)? {
            &[
                s @ (cert_type::X509 | cert_type::RAW_PUBLIC_KEY),
                c @ (cert_type::X509 | cert_type::RAW_PUBLIC_KEY),
            ] => (s, c),
            _ => return Err(Error::Decode),
        };

        // Each version's record caps, per direction: TLS 1.3 limits what a
        // key protects, not what it accepts; TLS 1.2 limits both.
        let (detail, read_cap, write_cap) = match version {
            ProtocolVersion::TLSv1_3 => {
                if self.has_tls12_fields() || flag(F_EMS) || flag(F_PEER_RENEG_INFO) {
                    return Err(Error::Decode);
                }
                let params =
                    crate::tls::crypto::lookup_suite(crate::tls::codec::CipherSuite(suite))
                        .ok_or(Error::Decode)?;
                let hash_len = params.hash.output_len();
                let secret = |v: Option<&[u8]>| -> Result<Zeroizing<Vec<u8>>, Error> {
                    let v = v.ok_or(Error::Decode)?;
                    if v.len() != hash_len {
                        return Err(Error::Decode);
                    }
                    Ok(Zeroizing::new(v.to_vec()))
                };
                if self.t13_resumption.is_some_and(|r| r.len() != hash_len) {
                    return Err(Error::Decode);
                }
                let ku = req(self.t13_key_updates)?;
                if ku.len() != 12 {
                    return Err(Error::Decode);
                }
                let psk_mode = match self.t13_psk_mode {
                    Some([m @ (0 | 1)]) => Some(*m),
                    Some(_) => return Err(Error::Decode),
                    None => None,
                };
                let detail = VersionDetail::Tls13(Tls13Detail {
                    client_secret: secret(self.t13_client)?,
                    server_secret: secret(self.t13_server)?,
                    exporter_secret: secret(self.t13_exporter)?,
                    peer_key_updates: be_u32(&ku[..4])?,
                    sent_key_updates: be_u32(&ku[4..8])?,
                    consecutive_key_updates: be_u32(&ku[8..])?,
                    psk_used: flag(F_PSK_USED),
                    psk_mode,
                    external_psk_identity: self.t13_external_psk_id.map(<[u8]>::to_vec),
                    hello_retry: flag(F_HRR),
                    early_data_offered: flag(F_EARLY_DATA_OFFERED),
                    early_data_accepted: flag(F_EARLY_DATA_ACCEPTED),
                });
                (detail, u64::MAX, crate::tls::crypto::MAX_RECORDS_PER_KEY)
            }
            ProtocolVersion::TLSv1_2 => {
                if self.has_tls13_fields()
                    || flag(F_HRR)
                    || flag(F_EARLY_DATA_OFFERED)
                    || flag(F_EARLY_DATA_ACCEPTED)
                    || flag(F_PSK_USED)
                {
                    return Err(Error::Decode);
                }
                let params =
                    crate::tls::conn::lookup_suite_12(crate::tls::codec::CipherSuite(suite))
                        .ok_or(Error::Decode)?;
                let cap = crate::tls::crypto::aead12::max_records_for(params.aead);
                let t12_master = req(self.t12_master)?;
                let mut master = Zeroizing::new([0u8; 48]);
                if t12_master.len() != master.len() {
                    return Err(Error::Decode);
                }
                master.copy_from_slice(t12_master);
                let random = |v: Option<&[u8]>| -> Result<[u8; 32], Error> {
                    v.ok_or(Error::Decode)?
                        .try_into()
                        .map_err(|_| Error::Decode)
                };
                // RFC 5246 §7.4.9: TLS 1.2 `verify_data` is 12 bytes.
                let verify = |v: Option<&[u8]>| -> Result<Vec<u8>, Error> {
                    let v = v.ok_or(Error::Decode)?;
                    if v.len() != 12 {
                        return Err(Error::Decode);
                    }
                    Ok(v.to_vec())
                };
                let rc = req(self.t12_reneg_counters)?;
                if rc.len() != 8 {
                    return Err(Error::Decode);
                }
                let detail = VersionDetail::Tls12(Tls12Detail {
                    master,
                    client_random: random(self.t12_client_random)?,
                    server_random: random(self.t12_server_random)?,
                    ems: flag(F_EMS),
                    client_verify_data: verify(self.t12_client_verify)?,
                    server_verify_data: verify(self.t12_server_verify)?,
                    peer_offered_reneg_info: flag(F_PEER_RENEG_INFO),
                    renegotiations: be_u32(&rc[..4])?,
                    peer_renegotiation_requests: be_u32(&rc[4..])?,
                });
                (detail, cap, cap)
            }
            _ => return Err(Error::Decode),
        };

        Ok(Established {
            version,
            suite,
            read_seq: seq(self.read_seq, read_cap)?,
            write_seq: seq(self.write_seq, write_cap)?,
            alpn: self.alpn.map(<[u8]>::to_vec),
            server_name: self.server_name.map(server_name).transpose()?,
            group: opt_u16(self.group)?,
            peer_certificates: self.peer_certs.iter().map(|c| c.to_vec()).collect(),
            peer_signature_scheme: opt_u16(self.peer_sig_scheme)?,
            peer_record_size_limit: self.peer_record_limit.map(record_limit).transpose()?,
            inbound_record_size_limit: self.inbound_record_limit.map(record_limit).transpose()?,
            record_size_limit_negotiated: flag(F_RECORD_LIMIT_NEGOTIATED),
            resumed: flag(F_RESUMED),
            server_cert_type,
            client_cert_type,
            detail,
        })
    }
}
