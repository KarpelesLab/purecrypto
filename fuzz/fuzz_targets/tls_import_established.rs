//! Fuzz `tls::Connection::import_established`, which rebuilds a live TLS
//! 1.2 / 1.3 server connection from the blob another process exported.
//!
//! The blob comes from the operator's own old process, but it crosses a
//! process boundary (and possibly a file or a supervisor) and the import
//! side promises `Error::Decode` for anything malformed. A blob that is
//! *accepted* must also leave a usable connection, so this target drives
//! what it imported: an out-of-range limit or sequence number that slipped
//! through only bites on the first `send`.
//!
//! The format is `"PCTLSEST" || version || (tag, u32 length, value)*`. Input
//! layout: `flags, body...`.
//!
//! * `flags & 1`: the body is the blob, behind a valid header unless
//!   `flags & 2` (then it is the whole blob).
//! * otherwise `flags >> 1` picks one of four genuine exported sessions
//!   (both versions, with and without a client certificate and record size
//!   limits), and the body is an edit list applied to its *fields* - patch
//!   a byte, fill, replace, drop or add one - so the lengths stay
//!   consistent and the validation behind them is one mutation away without
//!   a seed corpus.
//!
//! What follows the edit list is a script of operations on the imported
//! connection. The peer's records it can feed are genuine: captured from
//! the real client after the export, they authenticate for as long as the
//! edits left the read key and sequence number alone.
//!
//! Asserted beyond "no panic": an unedited blob imports and delivers the
//! client's data; whatever an imported connection exports can be imported
//! again and describes the same session.
//!
//! The genuine sessions come from a fixed DRBG, so an input replays to the
//! same keys.

#![no_main]
use libfuzzer_sys::fuzz_target;
use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use purecrypto::hash::Sha256;
use purecrypto::rng::{HmacDrbg, RngCore};
use purecrypto::tls::{
    ClientAuth, Config, Connection, EntropySource, ProtocolVersion, RenegotiationPolicy,
    RootCertStore, SigningKey,
};
use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use std::sync::{Arc, Mutex, OnceLock};

const HOST: &str = "fuzz.example";
const HEADER_LEN: usize = 10;
const MAX_INPUT: usize = 4096;
const MAX_OPS: usize = 32;

struct FuzzRng(Mutex<HmacDrbg<Sha256>>);

impl FuzzRng {
    fn fresh() -> HmacDrbg<Sha256> {
        HmacDrbg::<Sha256>::new(b"tls-import-fuzz-entropy-seed-000", b"nonce", &[])
    }
    fn reset(&self) {
        *self.0.lock().unwrap() = Self::fresh();
    }
}

impl EntropySource for FuzzRng {
    fn fill(&self, dest: &mut [u8]) {
        self.0.lock().unwrap().fill_bytes(dest);
    }
}

type Field = (u8, Vec<u8>);

/// A genuine session: what the server exported, and what its client sent
/// afterwards.
struct Session {
    blob: Vec<u8>,
    fields: Vec<Field>,
    records: Vec<Vec<u8>>,
}

struct Setup {
    rng: Arc<FuzzRng>,
    server: Config,
    sessions: [Session; 4],
}

static SETUP: OnceLock<Setup> = OnceLock::new();

fn key(seed: &[u8]) -> BoxedEcdsaPrivateKey {
    let mut rng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
    BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng)
}

fn leaf(key: &BoxedEcdsaPrivateKey) -> Vec<u8> {
    Certificate::self_signed_general(
        &CertSigner::Ecdsa(key),
        &DistinguishedName::common_name(HOST),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &[HOST],
    )
    .unwrap()
    .into_der()
}

fn trusting(der: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::new();
    roots.add_der(der.to_vec()).unwrap();
    roots
}

/// Moves bytes both ways until neither side has any.
fn pump(c: &mut Connection, s: &mut Connection) {
    loop {
        let to_server = c.pop().unwrap();
        s.feed(&to_server).unwrap();
        let to_client = s.pop().unwrap();
        c.feed(&to_client).unwrap();
        if to_server.is_empty() && to_client.is_empty() {
            return;
        }
    }
}

fn session(server: &Config, client: &Config) -> Session {
    let mut c = Connection::client(client).unwrap();
    let mut s = Connection::server(server).unwrap();
    let _ = c.handshake();
    pump(&mut c, &mut s);
    assert!(c.is_handshake_complete() && s.is_handshake_complete());
    c.send(b"before").unwrap();
    s.send(b"before").unwrap();
    pump(&mut c, &mut s);
    assert_eq!(s.recv().unwrap(), b"before");

    let blob = s.export_established().unwrap().as_bytes().to_vec();
    let mut records = Vec::new();
    c.send(b"after").unwrap();
    records.push(c.pop().unwrap());
    // A post-handshake message: KeyUpdate on TLS 1.3, a renegotiation
    // ClientHello on TLS 1.2 (after which nothing else can be sent).
    if c.request_key_update().is_ok() {
        records.push(c.pop().unwrap());
        c.send(b"rekeyed").unwrap();
        records.push(c.pop().unwrap());
        c.close().unwrap();
    } else {
        c.renegotiate().unwrap();
    }
    records.push(c.pop().unwrap());
    Session {
        fields: parse(&blob),
        blob,
        records,
    }
}

fn setup() -> &'static Setup {
    SETUP.get_or_init(|| {
        let rng = Arc::new(FuzzRng(Mutex::new(FuzzRng::fresh())));
        let now = || Time::utc(2030, 6, 1, 0, 0, 0);
        let server_cert = leaf(&key(b"tls-import-fuzz-server"));
        let client_cert = leaf(&key(b"tls-import-fuzz-client"));
        let server = Config::builder()
            .tls_only()
            .rng(rng.clone())
            .alpn(vec![b"h2".to_vec()])
            .identity(
                vec![server_cert.clone()],
                SigningKey::Ecdsa(key(b"tls-import-fuzz-server")),
            )
            .client_auth(ClientAuth::new(trusting(&client_cert), false))
            .verification_time(now())
            .record_size_limit(1024)
            .renegotiation(RenegotiationPolicy::enabled())
            .build();
        let client = |version, suite: u16, full: bool| {
            let mut b = Config::builder()
                .rng(rng.clone())
                .versions(version, version)
                .cipher_suites(&[suite])
                .roots(trusting(&server_cert))
                .server_name(HOST)
                .verification_time(now())
                .allow_renegotiation(true);
            if full {
                b = b
                    .alpn(vec![b"h2".to_vec()])
                    .record_size_limit(512)
                    .identity(
                        vec![client_cert.clone()],
                        SigningKey::Ecdsa(key(b"tls-import-fuzz-client")),
                    );
            }
            b.build()
        };
        let v12 = ProtocolVersion::TLSv1_2;
        let v13 = ProtocolVersion::TLSv1_3;
        let sessions = [
            session(&server, &client(v13, 0x1301, false)),
            session(&server, &client(v13, 0x1302, true)),
            session(&server, &client(v12, 0xC02B, false)),
            session(&server, &client(v12, 0xCCA9, true)),
        ];
        Setup {
            rng,
            server,
            sessions,
        }
    })
}

/// Splits a genuine blob into its fields.
fn parse(blob: &[u8]) -> Vec<Field> {
    let mut rest = &blob[HEADER_LEN..];
    let mut fields = Vec::new();
    while let [tag, a, b, c, d, tail @ ..] = rest {
        let (value, tail) = tail.split_at(u32::from_be_bytes([*a, *b, *c, *d]) as usize);
        fields.push((*tag, value.to_vec()));
        rest = tail;
    }
    fields
}

fn build(header: &[u8], fields: &[Field]) -> Vec<u8> {
    let mut blob = header.to_vec();
    for (tag, value) in fields {
        blob.push(*tag);
        blob.extend_from_slice(&(value.len() as u32).to_be_bytes());
        blob.extend_from_slice(value);
    }
    blob
}

/// Splits `n` bytes (or as many as remain) off the front of `data`.
fn take<'a>(data: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = data.split_at(n.min(data.len()));
    *data = tail;
    head
}

fn take_u8(data: &mut &[u8]) -> u8 {
    take(data, 1).first().copied().unwrap_or(0)
}

/// Applies up to four edits from the front of `script`.
fn edit(fields: &mut Vec<Field>, script: &mut &[u8]) {
    for _ in 0..take_u8(script) % 5 {
        let op = take_u8(script);
        let at = usize::from(take_u8(script)) % fields.len().max(1);
        if op % 5 == 4 {
            // Insert (or repeat) a field, in the ascending tag order the
            // format wants unless the op says otherwise.
            let tag = take_u8(script);
            let n = usize::from(take_u8(script) % 64);
            let value = take(script, n).to_vec();
            let at = if op & 0x80 == 0 {
                fields.iter().take_while(|(t, _)| *t <= tag).count()
            } else {
                at
            };
            fields.insert(at, (tag, value));
            continue;
        }
        let Some((_, value)) = fields.get_mut(at) else {
            continue;
        };
        match op % 5 {
            0 => {
                let pos = usize::from(take_u8(script));
                let xor = take_u8(script);
                let len = value.len();
                if len != 0 {
                    value[pos % len] ^= xor;
                }
            }
            1 => {
                let n = usize::from(take_u8(script) % 64);
                *value = take(script, n).to_vec();
            }
            // All zeroes and all ones are the boundary values of the
            // integer fields.
            2 => value.fill(take_u8(script)),
            _ => {
                fields.remove(at);
            }
        }
    }
}

/// What the accessors report, which a handover must preserve.
fn facts(conn: &Connection) -> String {
    let mut exporter = [0u8; 32];
    let exported = conn.tls_exporter(b"EXPORTER-fuzz", b"ctx", &mut exporter);
    format!(
        "{:?}",
        (
            (conn.is_handshake_complete(), conn.negotiated_version()),
            conn.negotiated_cipher_suite(),
            conn.negotiated_group(),
            conn.alpn_selected(),
            conn.peer_server_name(),
            conn.peer_certificates(),
            conn.peer_signature_scheme(),
            (conn.resumed(), conn.record_size_limit_negotiated()),
            (conn.peer_key_updates(), conn.sent_key_updates()),
            conn.renegotiation_count(),
            (exported, exporter),
        )
    )
}

/// An export, if the connection is quiescent, must be importable and
/// describe the same session.
fn reexport(conn: &Connection, cfg: &Config) {
    let before = facts(conn);
    let Ok(blob) = conn.export_established() else {
        return;
    };
    let again =
        Connection::import_established(blob.as_bytes(), cfg).expect("own export is importable");
    assert_eq!(facts(&again), before);
}

fn drive(conn: &mut Connection, cfg: &Config, records: &[Vec<u8>], mut script: &[u8]) {
    let mut records = records.iter();
    for _ in 0..MAX_OPS {
        if script.is_empty() {
            break;
        }
        match take_u8(&mut script) % 9 {
            0 | 1 => {
                if let Some(r) = records.next() {
                    let _ = conn.feed(r);
                }
            }
            2 => {
                let n = usize::from(take_u8(&mut script));
                let _ = conn.feed(take(&mut script, n));
            }
            3 => {
                let n = usize::from(take_u8(&mut script)) * 8;
                let _ = conn.send(&vec![0x61; n]);
            }
            4 => {
                let _ = conn.pop();
            }
            5 => {
                let _ = conn.recv();
            }
            6 => {
                let _ = conn.request_key_update();
            }
            7 => {
                let _ = conn.renegotiate();
            }
            _ => reexport(conn, cfg),
        }
    }
    // Every imported connection writes and closes at least once: that is
    // where a bad limit or sequence number shows.
    let _ = conn.send(b"reply");
    let _ = conn.close();
    let _ = conn.pop();
    let _ = conn.recv();
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let Some((&flags, mut body)) = data.split_first() else {
        return;
    };
    let s = setup();
    s.rng.reset();
    let session = &s.sessions[usize::from(flags >> 1) % s.sessions.len()];
    let header = &session.blob[..HEADER_LEN];
    let blob = match flags & 3 {
        1 => [header, body].concat(),
        3 => body.to_vec(),
        _ => {
            let mut fields = session.fields.clone();
            edit(&mut fields, &mut body);
            build(header, &fields)
        }
    };
    let genuine = blob == session.blob;
    let Ok(conn) = Connection::import_established(&blob, &s.server) else {
        assert!(!genuine, "own exported state was rejected");
        return;
    };
    // An exported connection is done for: drive a second import.
    reexport(&conn, &s.server);
    let mut conn =
        Connection::import_established(&blob, &s.server).expect("the same blob imports again");
    if genuine {
        conn.feed(&session.records[0]).expect("genuine record");
        assert_eq!(conn.recv().unwrap(), b"after");
        drive(&mut conn, &s.server, &session.records[1..], body);
    } else {
        drive(&mut conn, &s.server, &session.records, body);
    }
});
