//! Server-side bootstrap helpers.
//!
//! On the server, Initial keys can't be derived at construction time —
//! they depend on the client's chosen DCID, which the server learns from
//! the first inbound Initial packet (RFC 9001 §5.2). Phase 4's
//! simplification: the [`crate::quic::QuicConnection::server`]
//! constructor leaves `Endpoint::cids` unset and derives Initial keys
//! lazily inside `feed_datagram`.
//!
//! The TLS engine itself can be constructed eagerly — it doesn't depend
//! on the DCID. But because [`crate::tls::conn::ServerConnection<R>`] is
//! generic over the RNG type, we monomorphize to `OsRng` here for the
//! sans-I/O wrapper.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::quic::cid::{CidPair, ConnectionId, ConnectionIdGenerator, LocalCidSource};
use crate::quic::crypto::{AeadAlg, derive_dir_keys, derive_initial_secrets};
use crate::quic::endpoint::Endpoint;
use crate::quic::tls_glue::{HookHandle, build_hooks};
use crate::quic::transport_params::{PreferredAddress, TransportParameters};
use crate::quic::version::QuicVersion;
use crate::rng::OsRng;
use crate::tls::Error;
use crate::tls::conn::{ServerConfig, ServerConnection};
use crate::tls::quic_hooks::Level;

/// RFC 9000 §7.2 — the shortest Destination Connection ID a client may put on
/// an Initial it sends before hearing from the server ("MUST be at least 8
/// bytes in length"). An unrecognised Initial with a shorter DCID is
/// malformed and never accepted as a new connection.
const MIN_INITIAL_DCID_LEN: usize = 8;

/// Constructs the TLS engine in QUIC server mode and returns the engine
/// alongside the driver-side hook handle. The engine is *not* fed any
/// bytes yet — the first call to
/// [`crate::quic::QuicConnection::feed_datagram`] will feed the
/// reassembled ClientHello and `process_new_packets` will drive the
/// ServerHello.
pub(crate) fn build_tls_engine(
    tls_cfg: ServerConfig,
    transport_params: TransportParameters,
) -> Result<(ServerConnection<OsRng>, HookHandle), Error> {
    let (hooks, handle) = build_hooks(transport_params);
    let engine = ServerConnection::new_for_quic(tls_cfg, OsRng, hooks as Box<_>);
    Ok((engine, handle))
}

/// Installs the Initial-level AEAD keys on `endpoint`, keyed by the
/// client's chosen DCID. The client picked this DCID at random; per RFC
/// 9001 §5.2 both Initial keys derive from
/// `HKDF-Extract(initial_salt, client_dcid)`, with the salt and labels of
/// `version` — the version of the Initial the DCID came in (RFC 9369 §3.3).
///
/// `client_dcid` is the bytes the client wrote into the DCID slot of its
/// first Initial long header.
pub(crate) fn install_initial_keys(
    endpoint: &mut Endpoint,
    version: QuicVersion,
    client_dcid: &[u8],
) {
    let (tx, rx) = initial_keys(version, client_dcid);
    endpoint.crypto.levels[Level::Initial as usize].tx = Some(tx);
    endpoint.crypto.levels[Level::Initial as usize].rx = Some(rx);
}

/// The server's `(tx, rx)` Initial keys for a client DCID in `version`
/// (RFC 9001 §5.2: on the server, Tx = "server in"; Rx = "client in").
pub(crate) fn initial_keys(
    version: QuicVersion,
    client_dcid: &[u8],
) -> (crate::quic::crypto::DirKeys, crate::quic::crypto::DirKeys) {
    let (client_secret, server_secret) = derive_initial_secrets(version, client_dcid);
    (
        derive_dir_keys(version, AeadAlg::Aes128Gcm, &server_secret),
        derive_dir_keys(version, AeadAlg::Aes128Gcm, &client_secret),
    )
}

/// Derives just the *receive* direction of the Initial keys for a client
/// DCID, without installing anything (RFC 9001 §5.2). Lets a server open a
/// first Initial under keys it has not yet committed to, so a forged packet
/// cannot pin the connection's Initial keys to an attacker-chosen DCID —
/// see `QuicConnection::commit_first_initial`.
pub(crate) fn initial_rx_keys(
    version: QuicVersion,
    client_dcid: &[u8],
) -> crate::quic::crypto::DirKeys {
    let (client_secret, _server_secret) = derive_initial_secrets(version, client_dcid);
    derive_dir_keys(version, AeadAlg::Aes128Gcm, &client_secret)
}

/// Constructs a placeholder [`Endpoint`] with unset CIDs. The server's
/// CIDs are filled in by [`set_cids_from_first_initial`] on receipt of
/// the first client Initial.
pub(crate) fn build_pending_endpoint() -> Endpoint {
    Endpoint::new(CidPair::new(ConnectionId::empty(), ConnectionId::empty()))
}

/// Records the server's CID choice and the peer CID extracted from the
/// first client Initial. `peer_scid` is the SCID byte string from the
/// client's first long header (which becomes our DCID for outbound
/// packets per RFC 9000 §7.2). `our_local` is the server-chosen SCID we
/// will write back on every server long-header outbound — typically a
/// random 8-byte value.
pub(crate) fn set_cids_from_first_initial(
    endpoint: &mut Endpoint,
    peer_scid: ConnectionId,
    our_local: ConnectionId,
) {
    endpoint.cids = CidPair::new(peer_scid, our_local);
}

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::Instant;

use crate::quic::connection::{MIN_INITIAL_DATAGRAM, QuicConfig, QuicConnection};
use crate::quic::ecn::EcnCodepoint;
use crate::quic::pkt::{LongHeader, LongType, build_version_negotiation};
use crate::quic::reset::{MIN_STATELESS_RESET_LEN, build_stateless_reset, stateless_reset_token};
use crate::quic::version::SUPPORTED_VERSIONS;
use crate::rng::RngCore;

/// Parses the version-independent invariant fields of a long header
/// (RFC 8999 §5.1): `(version, dcid, scid)`. Returns `None` if the buffer is
/// truncated or a CID length exceeds 20. Used to answer unsupported versions
/// with Version Negotiation before committing to v1-specific parsing.
fn parse_long_invariant(buf: &[u8]) -> Option<(u32, &[u8], &[u8])> {
    if buf.len() < 6 {
        return None;
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let dcid_len = buf[5] as usize;
    if dcid_len > 20 {
        return None;
    }
    let dcid_end = 6 + dcid_len;
    let scid_len_pos = dcid_end;
    if buf.len() <= scid_len_pos {
        return None;
    }
    let scid_len = buf[scid_len_pos] as usize;
    if scid_len > 20 {
        return None;
    }
    let scid_start = scid_len_pos + 1;
    let scid_end = scid_start + scid_len;
    if buf.len() < scid_end {
        return None;
    }
    Some((version, &buf[6..dcid_end], &buf[scid_start..scid_end]))
}

/// Default value of [`QuicServer::max_connections`].
///
/// Accepting a connection means building a fresh [`QuicConfig`] (TLS config,
/// certificate chain, private key) and a full [`QuicConnection`], all before
/// the peer has proved anything. RFC 9000 §8.1 anti-amplification bounds the
/// *bytes* such a peer can draw out of us but not the *state*, so the count is
/// capped here as well.
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;

/// Default value of [`QuicServer::max_half_open`].
///
/// A connection is *half-open* until its peer proves it receives at the
/// source address it claimed — by sending a Handshake packet, or by
/// returning a Retry token (RFC 9000 §8.1). Everything a half-open
/// connection holds was allocated for an address that may not exist, so a
/// source-address flood otherwise fills the whole `max_connections` table
/// with state no legitimate peer will ever claim, and fills it faster than
/// the idle timer empties it. Half-open connections get their own, much
/// smaller budget, and the oldest is evicted to make room for a new arrival
/// — so a flood costs an attacker a continuous packet rate and still leaves
/// completed connections untouched.
pub const DEFAULT_MAX_HALF_OPEN: usize = 1024;

/// How long a connection may stay half-open before the server discards it.
///
/// Short by design: a real handshake finishes in a round trip or two. The
/// per-connection idle timeout (30 s when neither side advertised one) is
/// the wrong tool here — it is a *live connection's* timer, and waiting that
/// long lets a spoofing peer keep 30 seconds' worth of arrivals resident.
const HALF_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// How long any server connection may take to complete its handshake,
/// whether or not the peer's address has been validated.
///
/// [`HALF_OPEN_TIMEOUT`] only covers connections whose peer has proved
/// nothing. A peer that *has* validated its address (sent a Handshake packet
/// or returned a Retry token) but then never finishes the handshake would
/// otherwise hold a connection slot indefinitely: every authenticated packet
/// it sends — a retransmitted Initial included — re-arms the idle timer.
/// Generous on purpose (a slow, lossy handshake with a large certificate
/// chain still fits many times over), but finite.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Cap on [`QuicServer`]'s queue of connection-less responses (stateless
/// resets and Version Negotiation packets). The queue is fed by
/// unauthenticated inbound datagrams, so it needs an explicit bound; a host
/// that drains with [`QuicServer::poll_transmit`] after every
/// [`QuicServer::recv`] never comes close to it.
const MAX_PENDING_DATAGRAMS: usize = 256;

/// One hosted connection plus the peer address its outbound datagrams go to.
struct Hosted {
    conn: QuicConnection,
    addr: SocketAddr,
    /// The local connection IDs last seen on this connection, each routed to
    /// it or, should it duplicate an earlier connection's, waiting for that
    /// route (see `QuicServer::route_cid`). Kept so `by_cid` can drop the
    /// entries for CIDs the peer has retired instead of growing without bound
    /// (M-5).
    cids: Vec<ConnectionId>,
    /// The exact `by_initial` keys this connection owns: `addr` paired with
    /// each pre-handshake connection ID it answers to — the client's own
    /// first-Initial DCID and, after a Retry, the SCID it was redirected to.
    /// Routed as `(addr, cid)` pairs, never by address alone (M-3).
    initial_routes: Vec<(SocketAddr, ConnectionId)>,
    /// Whether this connection is counted in `QuicServer::half_open`. Set
    /// on accept and cleared the first time the router sees the peer's
    /// address validated (a connection never goes back to half-open).
    half_open: bool,
    /// The original DCID this connection holds in
    /// `QuicServer::original_dcids` (see `QuicServer::claim_original_dcid`).
    odcid: Option<ConnectionId>,
}

/// Cap on the IDs [`HandedOver`] remembers: several for each of far more
/// connections than [`DEFAULT_MAX_CONNECTIONS`].
const MAX_HANDED_OVER_CIDS: usize = 1 << 16;

/// The connection IDs (and original DCIDs) of connections another process
/// took over through [`QuicServer::export_connection`].
///
/// They match no routing table here, but they are very much in use: the
/// importer shares our reset key, so a stateless reset for one of them would
/// carry the token its client is waiting for. It would end the connection the
/// handover was meant to keep, and give the token away to anyone who had seen
/// the ID (RFC 9000 §21.11). Datagrams naming one are dropped instead.
#[derive(Default)]
struct HandedOver {
    /// Each ID, with its key in `order`.
    ids: HashMap<ConnectionId, u64>,
    /// The same IDs, oldest first: the first to be forgotten at the cap.
    order: BTreeMap<u64, ConnectionId>,
    next: u64,
}

impl HandedOver {
    fn contains(&self, cid: &ConnectionId) -> bool {
        self.ids.contains_key(cid)
    }

    fn insert(&mut self, cid: ConnectionId) {
        self.remove(&cid);
        if self.ids.len() >= MAX_HANDED_OVER_CIDS
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.ids.remove(&oldest);
        }
        self.ids.insert(cid, self.next);
        self.order.insert(self.next, cid);
        self.next += 1;
    }

    fn remove(&mut self, cid: &ConnectionId) {
        if let Some(at) = self.ids.remove(cid) {
            self.order.remove(&at);
        }
    }
}

/// A sans-I/O QUIC server that demultiplexes inbound UDP datagrams to per-peer
/// [`QuicConnection`]s by Destination Connection ID, accepts new connections on
/// unrecognised Initials, and emits the connection-less responses a single
/// connection cannot: **stateless resets** (RFC 9000 §10.3) for datagrams that
/// match no connection, and **Version Negotiation** (§6.1) for unsupported
/// versions.
///
/// Drive it like a connection: feed inbound datagrams with [`Self::recv`],
/// drain outbound datagrams with [`Self::poll_transmit`], and service timers
/// with [`Self::next_timeout`] / [`Self::on_timeout`]. The host owns one
/// unconnected `UdpSocket`; the `(SocketAddr, …)` pairs say where each datagram
/// came from and where each reply must go.
///
/// All hosted connections share one stateless-reset key, so a reset can be
/// regenerated for any connection ID the server ever issued — even after the
/// connection's own state has been dropped.
///
/// # Connection handles
///
/// [`QuicConnection::original_dcid`] is the handle a host keys its
/// per-connection state by, and no two connections of one server share it:
/// an Initial that would start a second connection under the original DCID of
/// a connection still hosted — or of a closed one still waiting to be
/// reported by [`Self::drain_closed`], or one handed over with
/// [`Self::export_connection`] — is dropped, whatever address it comes from.
/// [`Self::import_connection`] likewise refuses the original DCID of a hosted
/// or still unreported connection. The connection that is already there is
/// never disturbed.
///
/// Collect [`Self::drain_closed`] before looking up state by handle, so that
/// state left by a closed connection is not taken for a new one's. The client
/// chooses the value and sends it in clear: it identifies a connection, it
/// does not authenticate one.
pub struct QuicServer {
    make_config: Box<dyn FnMut() -> Result<QuicConfig, Error>>,
    reset_key: crate::tls::Secret32,
    /// Hard cap on hosted connections. An unrecognised Initial arriving while
    /// the table is full is dropped rather than accepted (H-2).
    max_connections: usize,
    /// Cap on connections whose peer address is still unvalidated (M-4).
    max_half_open: usize,
    /// Hosted connections by id. Ids are handed out in accept order, so
    /// this is also oldest-first; ordered so [`Self::poll_transmit`] can
    /// resume where it left off.
    conns: BTreeMap<u64, Hosted>,
    /// Where [`Self::poll_transmit`] resumes: the id of the connection that
    /// produced the last datagram.
    tx_cursor: u64,
    /// How many hosted connections are flagged `Hosted::half_open` — the
    /// number the M-4 budget is checked against on every unrecognised
    /// Initial, kept as a count so that check does not walk the table.
    half_open: usize,
    /// Ids of connections accepted while half-open, oldest first, for
    /// eviction. Entries are not removed when a connection validates or
    /// goes away; stale ones are skipped (and periodically swept).
    half_open_order: VecDeque<u64>,
    /// Test instrumentation: how many times [`Self::poll_transmit`] has
    /// asked a connection for a datagram.
    #[cfg(test)]
    tx_polls: u64,
    /// Our issued local CIDs → connection id (primary routing table).
    by_cid: HashMap<ConnectionId, u64>,
    /// Connections that list a CID `by_cid` routes to an earlier one, in
    /// accept order. Empty unless a [`ConnectionIdGenerator`] repeats itself.
    cid_waiters: HashMap<ConnectionId, BTreeSet<u64>>,
    /// Source address → connection id. Fallback for short-header packets
    /// whose DCID we no longer recognise.
    by_addr: HashMap<SocketAddr, u64>,
    /// `(source address, DCID)` → connection id, for the packets of a
    /// handshake that has not yet installed a server-issued CID: a
    /// retransmitted first Initial, a 0-RTT packet, or a retried Initial
    /// addressed to the SCID of our Retry.
    ///
    /// M-3: this used to be `by_addr` alone, which meant an attacker who got
    /// a forged Initial in first (or simply a second client behind the same
    /// NAT) had the genuine client's Initials delivered into the wrong
    /// connection. The DCID is part of the key, so a packet only reaches a
    /// connection that has actually seen that CID.
    by_initial: HashMap<(SocketAddr, ConnectionId), u64>,
    /// How many `by_initial` keys carry each connection ID, under any
    /// address. A pre-handshake CID is routed only for the address that
    /// introduced it, so the same CID from elsewhere looks like a packet for
    /// an unknown connection — but it is not unknown, and no stateless reset
    /// is ever issued for it (see `queue_reset`).
    initial_cid_refs: HashMap<ConnectionId, usize>,
    /// The original DCID of every hosted connection that has one. The client
    /// picks that value and sends it in clear, yet hosts key their state by
    /// it, so the router keeps it unique (see [`Self::claim_original_dcid`]).
    original_dcids: HashSet<ConnectionId>,
    /// IDs of connections handed over to another process.
    handed_over: HandedOver,
    /// Connection-less datagrams (resets, Version Negotiation) awaiting send.
    pending: VecDeque<(SocketAddr, EcnCodepoint, Vec<u8>)>,
    /// Connections dropped from the table after they closed, for
    /// [`Self::drain_closed`]; bounded by `MAX_RECENTLY_CLOSED`.
    recently_closed: VecDeque<ClosedConnection>,
    /// Version Negotiation packets queued so far (RFC 9000 §6.1).
    version_negotiations: u64,
    /// The QUIC versions this deployment offers, in preference order — the
    /// list a Version Negotiation packet advertises (RFC 9000 §6.1 / RFC
    /// 9368 §5) and the set of versions an Initial is accepted in. Defaults
    /// to [`SUPPORTED_VERSIONS`]; keep it consistent with the
    /// [`QuicConfig::versions`](crate::quic::QuicConfig::versions) the config
    /// factory produces.
    offered_versions: Vec<QuicVersion>,
    /// The generator installed on every accepted connection's config, and the
    /// fixed length at which short-header Destination Connection IDs are
    /// parsed (RFC 9000 §17.3 does not encode it on the wire).
    local_cids: LocalCidSource,
    next_id: u64,
    /// The clock Retry tokens are stamped with and checked against, in UNIX
    /// seconds: the host's ([`Self::set_now_secs`]) once it has supplied
    /// one, the system clock as of the last long-header datagram until then.
    now_secs: u64,
    /// True while `now_secs` is the host's and must be left alone.
    host_clock: bool,
}

/// The system clock in UNIX seconds, or 0 — the engine's "no clock" value —
/// when it reads earlier than the epoch.
fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Bound on the closed-connection reports kept for [`QuicServer::drain_closed`].
const MAX_RECENTLY_CLOSED: usize = 64;

/// A connection the [`QuicServer`] removed from its table after it closed,
/// reported through [`QuicServer::drain_closed`]. The connection itself is
/// gone: an idle timeout (RFC 9000 §10.1) or a stateless reset drops the
/// state in the same tick, so this is the only place its fate is recorded.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ClosedConnection {
    /// [`QuicConnection::original_dcid`] — the stable handle the host keyed
    /// its per-connection state by. The server accepts no new connection
    /// under it until this report has been collected.
    pub original_dcid: Vec<u8>,
    /// The peer address the connection was last using.
    pub peer: SocketAddr,
    /// Why it ended, when the engine recorded a reason.
    pub close: Option<crate::quic::CloseInfo>,
}

impl QuicServer {
    /// Builds a server. `make_config` is invoked once per accepted connection
    /// to produce its [`QuicConfig`] (typically the same TLS identity +
    /// transport parameters each time — the TLS [`Config`](crate::tls::Config)
    /// is not `Clone`, hence a factory). The server overrides `reset_key` on
    /// each config so every hosted connection shares one stateless-reset key.
    ///
    /// The same parameters each time are fine because the server also
    /// replaces the values RFC 9000 requires to be unique per connection: a
    /// `stateless_reset_token` the factory set is discarded (each connection
    /// derives its own), and of a `preferred_address` only the addresses are
    /// kept, paired with a fresh connection ID and its token.
    pub fn new<F>(make_config: F) -> Result<Self, Error>
    where
        F: FnMut() -> Result<QuicConfig, Error> + 'static,
    {
        let mut reset_key = [0u8; 32];
        OsRng.fill_bytes(&mut reset_key);
        Self::with_reset_key(crate::tls::Secret32::from(reset_key), make_config)
    }

    /// Like [`Self::new`] but with an explicit stateless-reset key (RFC 9000
    /// §10.3.1). Persist the key across restarts so a restarted server can
    /// still reset connections established by its previous instance.
    pub fn with_reset_key<F>(
        reset_key: impl Into<crate::tls::Secret32>,
        make_config: F,
    ) -> Result<Self, Error>
    where
        F: FnMut() -> Result<QuicConfig, Error> + 'static,
    {
        Ok(QuicServer {
            make_config: Box::new(make_config),
            reset_key: reset_key.into(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_half_open: DEFAULT_MAX_HALF_OPEN,
            conns: BTreeMap::new(),
            tx_cursor: 0,
            half_open: 0,
            half_open_order: VecDeque::new(),
            #[cfg(test)]
            tx_polls: 0,
            by_cid: HashMap::new(),
            cid_waiters: HashMap::new(),
            by_addr: HashMap::new(),
            by_initial: HashMap::new(),
            initial_cid_refs: HashMap::new(),
            original_dcids: HashSet::new(),
            handed_over: HandedOver::default(),
            pending: VecDeque::new(),
            recently_closed: VecDeque::new(),
            version_negotiations: 0,
            offered_versions: SUPPORTED_VERSIONS.to_vec(),
            local_cids: LocalCidSource::random(),
            next_id: 0,
            now_secs: 0,
            host_clock: false,
        })
    }

    /// Installs the [`ConnectionIdGenerator`] that supplies every connection
    /// ID this server issues — handshake SCIDs, Retry SCIDs and
    /// NEW_CONNECTION_ID CIDs (RFC 9000 §5.1) — for every connection it
    /// accepts from now on. It overrides
    /// [`QuicConfig::connection_id_generator`](crate::quic::QuicConfig::connection_id_generator)
    /// on each config the factory returns (as `reset_key` is overridden).
    ///
    /// The generator's [`cid_len`](ConnectionIdGenerator::cid_len) also
    /// becomes the length at which the router reads the Destination
    /// Connection ID of short-header packets, which carry no length on the
    /// wire (RFC 9000 §17.3). Without a generator that length is 8, and a
    /// config whose own generator disagrees is refused at accept time with
    /// [`Error::IllegalParameter`].
    ///
    /// Fails with [`Error::IllegalParameter`] when `cid_len` is outside
    /// `1..=20`, and with [`Error::InappropriateState`] once connections are
    /// hosted: their CIDs were issued at the old length and must stay
    /// routable.
    pub fn set_connection_id_generator(
        &mut self,
        generator: alloc::sync::Arc<dyn ConnectionIdGenerator>,
    ) -> Result<(), Error> {
        let source = LocalCidSource::new(Some(generator))?;
        if !self.conns.is_empty() {
            return Err(Error::InappropriateState);
        }
        self.local_cids = source;
        Ok(())
    }

    /// The fixed length of every connection ID this server issues — the
    /// installed generator's [`cid_len`](ConnectionIdGenerator::cid_len), or
    /// 8 without one. Pass it to
    /// [`peek_destination_cid`](crate::quic::peek_destination_cid) to route
    /// short-header datagrams before they reach the server.
    pub fn local_cid_len(&self) -> usize {
        self.local_cids.len()
    }

    /// Number of live connections currently hosted.
    pub fn connection_count(&self) -> usize {
        self.conns.len()
    }

    /// The cap on simultaneously hosted connections. Defaults to
    /// [`DEFAULT_MAX_CONNECTIONS`].
    pub fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Sets the cap on simultaneously hosted connections (H-2). While the
    /// table is full, an unrecognised Initial is dropped instead of allocating
    /// a whole new [`QuicConnection`] — including the TLS config, certificate
    /// chain and private key that `make_config` rebuilds per accept — for a
    /// peer that has proved nothing. Existing connections are never evicted.
    pub fn set_max_connections(&mut self, max: usize) {
        self.max_connections = max;
    }

    /// Sets the QUIC versions this router offers (RFC 9368 §5): the
    /// Version Negotiation packet's list, and the versions an inbound
    /// Initial is accepted in. Keep this the same as the
    /// [`QuicConfig::versions`](crate::quic::QuicConfig::versions) the config
    /// factory returns, so a client that clears an incompatible negotiation
    /// with a version this list advertises actually connects. An empty list
    /// is ignored (the default [`SUPPORTED_VERSIONS`] is kept), since a
    /// server that offers no version could never be reached.
    pub fn set_offered_versions(&mut self, versions: &[QuicVersion]) {
        if !versions.is_empty() {
            self.offered_versions = versions.to_vec();
        }
    }

    /// The QUIC versions this router offers (RFC 9368 §5).
    pub fn offered_versions(&self) -> &[QuicVersion] {
        &self.offered_versions
    }

    /// Number of hosted connections whose peer address is not yet validated
    /// (RFC 9000 §8.1) — the state a source-address flood can create.
    ///
    /// This recounts over every hosted connection. The router itself
    /// enforces the budget from a running count, which it updates as it
    /// routes datagrams; a connection the host feeds directly (through
    /// [`Self::connections_mut`]) until it validates stays counted until
    /// the next [`Self::on_timeout`], so the budget is then enforced
    /// slightly early rather than late.
    pub fn half_open_count(&self) -> usize {
        self.conns
            .values()
            .filter(|h| Self::is_half_open(h))
            .count()
    }

    /// The cap on simultaneously half-open connections. Defaults to
    /// [`DEFAULT_MAX_HALF_OPEN`].
    pub fn max_half_open(&self) -> usize {
        self.max_half_open
    }

    /// Sets the cap on simultaneously half-open connections (M-4). Once it is
    /// reached, accepting a new Initial evicts the *oldest* half-open
    /// connection rather than refusing the new one: a flood of spoofed
    /// Initials then costs an attacker a sustained packet rate and cannot
    /// lock legitimate peers out, while connections that completed their
    /// handshake are never touched.
    pub fn set_max_half_open(&mut self, max: usize) {
        self.max_half_open = max;
    }

    /// True while this connection's peer has proved nothing: no Handshake
    /// packet, no Retry token, no completed handshake.
    fn is_half_open(h: &Hosted) -> bool {
        !h.conn.is_handshake_complete() && !h.conn.is_address_validated()
    }

    /// The router-imposed deadline, measured from the connection's start, by
    /// which a still-handshaking connection is discarded: [`HALF_OPEN_TIMEOUT`]
    /// while the peer has proved nothing, [`HANDSHAKE_TIMEOUT`] once its
    /// address is validated, none once the handshake has completed.
    fn handshake_deadline(h: &Hosted) -> Option<Duration> {
        if h.conn.is_handshake_complete() {
            None
        } else if Self::is_half_open(h) {
            Some(HALF_OPEN_TIMEOUT)
        } else {
            Some(HANDSHAKE_TIMEOUT)
        }
    }

    /// Supplies the clock Retry tokens are stamped with and checked against
    /// (see [`QuicConnection::set_now_secs`]), propagated to every
    /// connection. Calling this is optional: by default the server reads the
    /// system clock for itself as datagrams arrive, which is what
    /// [`QuicConfig::require_retry`] needs.
    ///
    /// Once this has been called with a nonzero value the server uses that
    /// value, unchanged, until the next call. The host then has to keep two
    /// properties the system clock has by itself, or tokens are accepted
    /// again long after their 30 seconds: the value must be *absolute* (UNIX
    /// time, never seconds since process start, which repeat after a restart
    /// and across processes sharing the
    /// [`retry_secret`](crate::quic::QuicConfig::retry_secret)), and it must
    /// *advance*, i.e. be set again before every [`Self::recv`].
    ///
    /// Passing 0 hands the clock back to the server.
    pub fn set_now_secs(&mut self, secs: u64) {
        self.host_clock = secs != 0;
        self.now_secs = secs;
        for h in self.conns.values_mut() {
            h.conn.set_now_secs(secs);
        }
    }

    /// Feeds one inbound UDP datagram received from `from` carrying IP ECN
    /// codepoint `ecn`. Routes it to the matching connection, accepts a new
    /// connection on an unrecognised Initial, or queues a connection-less
    /// response (Version Negotiation / stateless reset).
    pub fn recv(
        &mut self,
        from: SocketAddr,
        ecn: EcnCodepoint,
        datagram: &[u8],
    ) -> Result<(), Error> {
        if datagram.is_empty() {
            return Ok(());
        }
        if datagram[0] & 0x80 != 0 {
            // Long header. Read only the version-independent invariant fields
            // (RFC 8999) first: the rest of the format is version-specific, so
            // we must answer an unsupported version from these alone.
            let (version, inv_dcid, inv_scid) = match parse_long_invariant(datagram) {
                Some(t) => t,
                None => return Ok(()),
            };
            // Version 0 *is* a Version Negotiation packet, which a server never
            // receives — drop. A version we do not offer draws a VN listing
            // the ones we do (RFC 9000 §6.1 / RFC 9368 §5); VN swaps the CIDs:
            // its DCID echoes the client's SCID and vice versa (§17.2.1).
            if version == 0 {
                return Ok(());
            }
            if QuicVersion::from_wire(version).is_none_or(|v| !self.offered_versions.contains(&v)) {
                // RFC 9000 §14.1: "Servers MUST drop smaller packets that
                // specify unsupported versions." M-3: without this a 7-byte
                // spoofed datagram draws an 11-byte Version Negotiation at an
                // arbitrary address — a small but free reflector.
                if datagram.len() < MIN_INITIAL_DATAGRAM {
                    return Ok(());
                }
                let versions: Vec<u32> = self.offered_versions.iter().map(|v| v.wire()).collect();
                let vn = build_version_negotiation(inv_scid, inv_dcid, &versions);
                self.push_pending(from, EcnCodepoint::NotEct, vn);
                self.version_negotiations = self.version_negotiations.saturating_add(1);
                return Ok(());
            }
            // Only an Initial (always a long header) reaches the Retry-token
            // checks, so this is where the clock behind them has to be
            // current; `accept` and `feed` hand it to the connection.
            if !self.host_clock {
                self.now_secs = unix_now_secs();
            }
            // A version we offer — the full type-aware parse is valid.
            let hdr = match LongHeader::parse(datagram) {
                Ok(h) => h,
                Err(_) => return Ok(()),
            };
            let dcid = match ConnectionId::from_slice(hdr.dcid) {
                Some(c) => c,
                None => return Ok(()),
            };
            if let Some(&id) = self.by_cid.get(&dcid) {
                self.feed(id, from, ecn, datagram);
            } else if let Some(&id) = self.by_initial.get(&(from, dcid)) {
                self.feed(id, from, ecn, datagram);
            } else if self.handed_over.contains(&dcid) {
                return Ok(());
            } else if hdr.typ == LongType::Initial {
                // RFC 9000 §14.1: "A server MUST discard an Initial packet
                // that is carried in a UDP datagram with a payload that is
                // smaller than the smallest allowed maximum datagram size of
                // 1200 bytes." The connection would discard it too — but only
                // *after* `accept` has rebuilt the TLS config, allocated a
                // `QuicConnection` and taken a half-open slot (evicting a
                // legitimate half-open handshake once over the M-4 budget).
                // A 40-byte forged Initial must cost nothing, so the check
                // runs here, before any state exists (mirrors the M-3 check
                // on the Version Negotiation path above).
                if datagram.len() < MIN_INITIAL_DATAGRAM {
                    return Ok(());
                }
                // RFC 9000 §7.2: "When an Initial packet is sent by a client
                // that has not previously received an Initial or Retry
                // packet from the server, the client populates the
                // Destination Connection ID field with an unpredictable
                // value. This Destination Connection ID MUST be at least 8
                // bytes in length." A retried Initial is addressed to the
                // SCID of one of our Retries instead, which is
                // `local_cids.len()` bytes; anything shorter than both is
                // malformed and cannot be accepted.
                if hdr.dcid.len() < MIN_INITIAL_DCID_LEN.min(self.local_cids.len()) {
                    return Ok(());
                }
                // This DCID is about to become the new connection's original
                // DCID, the handle the host will key it by, so it must not be
                // another connection's. Nothing is built or evicted for such
                // an Initial: a copy of an established client's first flight
                // (from a second address, or a straggler from its own once
                // the pre-handshake route is gone) costs nothing and reaches
                // no one. An Initial with a token may be a retried one,
                // addressed to the SCID of our Retry and not to its original
                // DCID; `feed` judges it once the token has been read.
                if hdr.token.is_empty() && self.original_dcid_in_use(&dcid) {
                    return Ok(());
                }
                self.accept(from, ecn, datagram)?;
            } else {
                // A Handshake/0-RTT packet for a connection we have no state
                // for — a stateless reset tells the peer to give up.
                self.queue_reset(from, &dcid, datagram.len());
            }
        } else {
            // Short header (1-RTT). Every CID we issue is `local_cids.len()`
            // bytes, so the DCID is the bytes immediately after the first byte.
            let Some(dcid) =
                crate::quic::peek::peek_destination_cid(datagram, self.local_cids.len())
                    .and_then(ConnectionId::from_slice)
            else {
                return Ok(());
            };
            if let Some(&id) = self.by_cid.get(&dcid) {
                self.feed(id, from, ecn, datagram);
            } else if self.handed_over.contains(&dcid) {
                // Not for another connection of the same peer either.
                return Ok(());
            } else if let Some(&id) = self.by_addr.get(&from) {
                self.feed(id, from, ecn, datagram);
            } else {
                self.queue_reset(from, &dcid, datagram.len());
            }
        }
        Ok(())
    }

    /// Drains one outbound datagram — a queued connection-less packet first,
    /// then whatever a hosted connection has to send (paired with its peer
    /// address). `None` when there is nothing to send right now.
    pub fn poll_transmit(&mut self) -> Option<(SocketAddr, EcnCodepoint, Vec<u8>)> {
        if let Some(p) = self.pending.pop_front() {
            return Some(p);
        }
        // Resume at the connection that produced the last datagram instead
        // of starting over: draining k datagrams then costs one lap of the
        // table (plus the lap that finds nothing left), not k laps. Every
        // connection is still asked before `None` is returned.
        fn poll_one(h: &mut Hosted) -> Option<(SocketAddr, EcnCodepoint, Vec<u8>)> {
            // RFC 9000 §8.2.2 — a PATH_RESPONSE for a path the peer is only
            // probing goes to that address, not the connection's current one.
            if let Some((to, dg)) = h.conn.pop_offpath_datagram() {
                return Some((to, h.conn.egress_ecn(), dg));
            }
            let dg = h.conn.pop_datagram();
            (!dg.is_empty()).then(|| (h.addr, h.conn.egress_ecn(), dg))
        }
        let cursor = self.tx_cursor;
        let mut out = None;
        #[cfg(test)]
        let mut polls = 0u64;
        for (&id, h) in self.conns.range_mut(cursor..) {
            #[cfg(test)]
            {
                polls += 1;
            }
            if let Some(dg) = poll_one(h) {
                out = Some((id, dg));
                break;
            }
        }
        if out.is_none() {
            for (&id, h) in self.conns.range_mut(..cursor) {
                #[cfg(test)]
                {
                    polls += 1;
                }
                if let Some(dg) = poll_one(h) {
                    out = Some((id, dg));
                    break;
                }
            }
        }
        #[cfg(test)]
        {
            self.tx_polls += polls;
        }
        let (id, datagram) = out?;
        self.tx_cursor = id;
        // Building a datagram may mint fresh local CIDs (NEW_CONNECTION_ID,
        // RFC 9000 §5.1.1). Route them *before* the datagram announcing them
        // leaves: otherwise a peer that switches to a just-issued CID (e.g.
        // when migrating, §9.5) lands on an unknown DCID and draws a valid
        // stateless reset for its own connection.
        self.refresh_cid_routes(id);
        Some(datagram)
    }

    /// The earliest pending timer across all hosted connections, as a duration
    /// from now. `None` if no connection has an armed timer.
    pub fn next_timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        self.conns
            .values()
            .filter_map(|h| {
                // M-4: a still-handshaking connection also has its own
                // router deadline — the host must be woken for it even when
                // the connection itself has no timer armed.
                let handshake = Self::handshake_deadline(h);
                let conn = h.conn.next_timeout();
                let deadline = match (conn, handshake) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, b) => b,
                }?;
                Some((h.conn.started_at() + deadline).saturating_duration_since(now))
            })
            .min()
    }

    /// Services timers on every hosted connection and reaps any that have
    /// closed (RFC 9002 PTO, RFC 9000 §10.1 idle timeout, …).
    pub fn on_timeout(&mut self) {
        let now = Instant::now();
        let mut validated = 0usize;
        for h in self.conns.values_mut() {
            let elapsed = now.saturating_duration_since(h.conn.started_at());
            h.conn.on_timeout(elapsed);
            // This walk visits every connection anyway, so it also brings
            // the half-open count back in line with any connection the
            // host drove itself through `connections_mut`.
            if h.half_open && !Self::is_half_open(h) {
                h.half_open = false;
                validated += 1;
            }
        }
        self.half_open -= validated;
        self.reap_closed();
        // M-4: half-open connections get a much shorter deadline than the
        // connection-level idle timeout, and no connection may stay in the
        // handshake forever.
        self.reap_stalled_handshakes(now);
    }

    /// Iterates the hosted connections mutably, each paired with its peer
    /// address — e.g. to read delivered application data, open/answer streams,
    /// or queue sends, and to key per-connection host state. Outbound bytes a
    /// connection produces are routed to its peer automatically by
    /// [`Self::poll_transmit`].
    pub fn connections_mut(&mut self) -> impl Iterator<Item = (SocketAddr, &mut QuicConnection)> {
        self.conns.values_mut().map(|h| (h.addr, &mut h.conn))
    }

    /// Exports the hosted connection whose [`QuicConnection::original_dcid`]
    /// is `original_dcid` (at most one is hosted, see [`QuicServer`]) for a
    /// live process handover, and on success removes it from this server:
    /// from then on its packets must go to the process that imports the blob
    /// (see [`QuicConnection::export_established`] for the quiescence
    /// conditions and the [`ExportedState`] format).
    ///
    /// Fails with [`Error::InappropriateState`] when no such connection is
    /// hosted or it is not quiescent yet — it then stays hosted, untouched,
    /// and the caller retries later. The removed connection is not reported
    /// by [`Self::drain_closed`]: it did not close.
    ///
    /// Datagrams for the connection that still reach this server are dropped.
    /// Forward them to the importing process, or the peer has to send them
    /// again. The server remembers the connection IDs in use at the time of
    /// the export (65536 in all, the oldest are forgotten first) and sends no
    /// stateless reset for them. It cannot know the IDs the importer issues
    /// later: with a shared reset key a datagram naming one of those draws a
    /// reset here that ends the connection, so they must not be fed to this
    /// server.
    ///
    /// If the other process cannot import the blob, take the connection back
    /// with [`Self::import_connection`], be it only to close it: nothing else
    /// tells the peer.
    ///
    /// [`ExportedState`]: crate::quic::ExportedState
    pub fn export_connection(
        &mut self,
        original_dcid: &[u8],
    ) -> Result<crate::quic::ExportedState, Error> {
        let id = self
            .conns
            .iter()
            .find(|(_, h)| h.conn.original_dcid() == Some(original_dcid))
            .map(|(&id, _)| id)
            .ok_or(Error::InappropriateState)?;
        let conn = &self.conns[&id].conn;
        let state = conn.export_established()?;
        let mut ids = conn.local_cid_snapshot();
        ids.extend(ConnectionId::from_slice(original_dcid));
        self.remove_conn(id);
        for cid in ids {
            self.handed_over.insert(cid);
        }
        Ok(state)
    }

    /// Hosts a connection exported by another process with
    /// [`QuicConnection::export_established`] /
    /// [`Self::export_connection`]: it is rebuilt with
    /// [`QuicConnection::import_established`] from a config produced by this
    /// server's factory (with the server's stateless-reset key, which should
    /// be the exporting process's too — see [`Self::with_reset_key`]), and
    /// datagrams for any of its connection IDs, or from its peer address, are
    /// routed to it from now on. Returns the connection's
    /// [`QuicConnection::original_dcid`], the handle the host keys it by,
    /// which no other connection of this server has.
    ///
    /// Import the connection before feeding this server any of its datagrams:
    /// until then its connection IDs are unknown here, and a datagram naming
    /// one draws a stateless reset that ends it.
    ///
    /// To advertise IDs from the importing server's generator, find the
    /// connection in [`Self::connections_mut`] and call
    /// [`QuicConnection::rotate_local_cids`]. The server updates its routes
    /// as [`Self::poll_transmit`] issues IDs and [`Self::recv`] retires them.
    ///
    /// Handed-over connections are admitted regardless of
    /// [`Self::max_connections`] — refusing one would drop a live connection
    /// — but count towards it afterwards.
    ///
    /// # Errors
    ///
    /// The [`QuicConnection::import_established`] errors —
    /// [`Error::IllegalParameter`] among them when the connection's CIDs do
    /// not have this server's [`Self::local_cid_len`] — and
    /// [`Error::InappropriateState`] when one of the connection's IDs is
    /// already routed to a hosted connection (the same blob imported twice),
    /// or when its original DCID is the handle of a connection this server
    /// hosts or has yet to report through [`Self::drain_closed`]. Two
    /// connections under one handle would share the host's state for it. The
    /// hosted connection is left alone and the blob stays good: import it
    /// again once the other connection is gone and reported. As the client
    /// chooses its original DCID and sends it in clear, an observer can bring
    /// such a collision about by connecting here first.
    pub fn import_connection(&mut self, state: &[u8]) -> Result<Vec<u8>, Error> {
        let mut cfg = (self.make_config)()?;
        cfg.reset_key = Some(self.reset_key.clone());
        // Same CID-length rule as `accept`: short headers are routed by a
        // fixed DCID length, which the imported connection's CIDs must have.
        if self.local_cids.is_custom() {
            cfg.connection_id_generator = self.local_cids.generator();
        } else if let Some(g) = &cfg.connection_id_generator
            && g.cid_len() != self.local_cids.len()
        {
            return Err(Error::IllegalParameter);
        }
        let mut conn = QuicConnection::import_established(state, &cfg, Instant::now())?;
        conn.set_now_secs(self.now_secs);
        let cids = conn.local_cid_snapshot();
        let odcid = conn
            .original_dcid()
            .and_then(ConnectionId::from_slice)
            .ok_or(Error::Decode)?;
        if cids.iter().any(|c| self.by_cid.contains_key(c)) || self.original_dcid_in_use(&odcid) {
            return Err(Error::InappropriateState);
        }
        let addr = conn.peer_address().ok_or(Error::Decode)?;
        let validated = conn.is_address_validated();
        let id = self.next_id;
        self.next_id += 1;
        self.conns.insert(
            id,
            Hosted {
                conn,
                addr,
                cids: Vec::new(),
                initial_routes: Vec::new(),
                half_open: false,
                odcid: None,
            },
        );
        self.set_original_dcid(id, Some(odcid));
        // Taken back from the process it was handed over to.
        for cid in cids.iter().chain([&odcid]) {
            self.handed_over.remove(cid);
        }
        if validated {
            self.by_addr.insert(addr, id);
        }
        self.refresh_cid_routes(id);
        Ok(odcid.as_slice().to_vec())
    }

    // ---- internals ----

    /// Queues a connection-less response, dropping it if the queue is already
    /// at [`MAX_PENDING_DATAGRAMS`]. The queue is driven by unauthenticated
    /// inbound datagrams, so it must not be allowed to grow without bound
    /// (M-3).
    fn push_pending(&mut self, to: SocketAddr, ecn: EcnCodepoint, datagram: Vec<u8>) {
        if self.pending.len() >= MAX_PENDING_DATAGRAMS {
            return;
        }
        self.pending.push_back((to, ecn, datagram));
    }

    fn feed(&mut self, id: u64, from: SocketAddr, ecn: EcnCodepoint, datagram: &[u8]) {
        if let Some(h) = self.conns.get_mut(&id) {
            if !self.host_clock {
                h.conn.set_now_secs(self.now_secs);
            }
            // Per-packet decode/auth errors are non-fatal: drop the bad
            // packet, keep the connection (RFC 9000 §5.2). A *fatal*
            // error — one raised by a packet that authenticated, so a
            // protocol violation or a TLS failure — has already put the
            // connection into the closing state and queued its
            // CONNECTION_CLOSE (see `QuicConnection::feed_datagram`), which
            // `poll_transmit` sends and `reap_closed` cleans up after; the
            // application observes it through
            // `connections_mut()` + `close_info()`.
            let _ = h.conn.feed_datagram_from_with_ecn(from, ecn, datagram);
            if h.half_open && !Self::is_half_open(h) {
                h.half_open = false;
                self.half_open -= 1;
            }
        }
        // Before any route is touched or any reply leaves: a connection whose
        // handle turns out to be another's is dropped without a trace, and so
        // is one whose handshake CID is, which its client could never reach
        // it by (the client's next Initial gets a new one).
        if !self.claim_original_dcid(id) || self.handshake_cid_taken(id) {
            self.remove_conn(id);
            return;
        }
        let (wanted, prev_routes) = match self.conns.get_mut(&id) {
            Some(h) => {
                // RFC 9000 §9 — the *connection* decides where replies go. It
                // follows the peer to a new address only after an
                // authenticated, non-probing, highest-numbered 1-RTT packet
                // arrives from there; copying `from` here unconditionally
                // would let anyone who can guess a Connection ID redirect our
                // output with a single spoofed datagram, valid or not.
                let addr = h.conn.peer_address().unwrap_or(from);
                if addr != h.addr {
                    if self.by_addr.get(&h.addr) == Some(&id) {
                        self.by_addr.remove(&h.addr);
                    }
                    h.addr = addr;
                }
                // Pre-handshake routing keys: the client's own first-Initial
                // DCID, plus the Retry SCID when one was issued. They drop
                // out once the handshake completes (M-3).
                let wanted: Vec<(SocketAddr, ConnectionId)> = h
                    .conn
                    .pre_handshake_cids()
                    .into_iter()
                    .map(|cid| (addr, cid))
                    .collect();
                let prev_routes = core::mem::replace(&mut h.initial_routes, wanted.clone());
                (wanted, prev_routes)
            }
            None => return,
        };
        let addr = self.conns[&id].addr;
        // The address fallback is only claimed by a connection whose peer
        // has proven it receives at that address (RFC 9000 §8.1). Every
        // unrecognised ≥1200-byte Initial creates a connection, so claiming
        // it on arrival let one spoofed junk Initial from an established
        // client's address take that address's routing away from it.
        if self.conns[&id].conn.is_address_validated() {
            self.by_addr.insert(addr, id);
        }
        if wanted != prev_routes {
            for old in prev_routes {
                if !wanted.contains(&old) {
                    self.unroute_initial(old, id);
                }
            }
            for key in wanted {
                self.route_initial(key, id);
            }
        }
        self.refresh_cid_routes(id);
    }

    /// Whether `odcid` is the handle of a connection the host still knows by
    /// it: a hosted one, or a closed one it has yet to be told about through
    /// [`Self::drain_closed`].
    fn original_dcid_in_use(&self, odcid: &ConnectionId) -> bool {
        self.original_dcids.contains(odcid)
            || self
                .recently_closed
                .iter()
                .any(|c| c.original_dcid == odcid.as_slice())
    }

    /// Brings `original_dcids` in step with the original DCID connection `id`
    /// reports after a datagram. That value is settled by the connection, not
    /// by the header the router saw: it is the DCID of the first Initial that
    /// authenticated or drew a Retry, and after a Retry the one sealed in the
    /// token of the retried Initial — which may reach a connection that never
    /// saw the first one.
    ///
    /// Returns `false` when it is already another connection's handle. `id`
    /// is then the later arrival and the caller drops it: whoever holds the
    /// handle keeps it, so replaying an observed original DCID (or a Retry
    /// token naming it) cannot dislodge the connection it was copied from.
    fn claim_original_dcid(&mut self, id: u64) -> bool {
        let Some(h) = self.conns.get(&id) else {
            return true;
        };
        let odcid = h.conn.original_dcid();
        if odcid == h.odcid.as_ref().map(ConnectionId::as_slice) {
            return true;
        }
        let odcid = odcid.and_then(ConnectionId::from_slice);
        if odcid
            .is_some_and(|cid| self.original_dcid_in_use(&cid) || self.handed_over.contains(&cid))
        {
            return false;
        }
        self.set_original_dcid(id, odcid);
        true
    }

    /// Records `odcid` as the original DCID of connection `id`, releasing the
    /// one it held before.
    fn set_original_dcid(&mut self, id: u64, odcid: Option<ConnectionId>) {
        let Some(h) = self.conns.get_mut(&id) else {
            return;
        };
        if let Some(prev) = core::mem::replace(&mut h.odcid, odcid) {
            self.original_dcids.remove(&prev);
        }
        if let Some(cid) = odcid {
            self.original_dcids.insert(cid);
        }
    }

    /// Points the pre-handshake route `key` at connection `id`, keeping
    /// `initial_cid_refs` in step with the keys of `by_initial`.
    fn route_initial(&mut self, key: (SocketAddr, ConnectionId), id: u64) {
        if self.by_initial.insert(key, id).is_none() {
            *self.initial_cid_refs.entry(key.1).or_insert(0) += 1;
        }
    }

    /// Drops the pre-handshake route `key` if it still points at `id` (a
    /// later connection may have taken the key over).
    fn unroute_initial(&mut self, key: (SocketAddr, ConnectionId), id: u64) {
        if self.by_initial.get(&key) != Some(&id) {
            return;
        }
        self.by_initial.remove(&key);
        if let Some(n) = self.initial_cid_refs.get_mut(&key.1) {
            *n -= 1;
            if *n == 0 {
                self.initial_cid_refs.remove(&key.1);
            }
        }
    }

    /// Re-syncs `by_cid` with the local CIDs connection `id` currently
    /// answers to (its SCID after the first Initial, plus any issued via
    /// NEW_CONNECTION_ID), dropping the ones it no longer does.
    fn refresh_cid_routes(&mut self, id: u64) {
        let Some(h) = self.conns.get_mut(&id) else {
            return;
        };
        let cids = h.conn.local_cid_snapshot();
        if cids == h.cids {
            return;
        }
        let prev_cids = core::mem::replace(&mut h.cids, cids.clone());
        // M-5: forget the CIDs this connection has stopped answering to. A
        // peer that spams RETIRE_CONNECTION_ID makes us mint a replacement
        // each time; inserting cumulatively left every superseded CID in the
        // routing table for the life of the process.
        for old in prev_cids {
            if !cids.contains(&old) {
                self.unroute_cid(&old, id);
            }
        }
        for cid in cids {
            self.route_cid(cid, id);
        }
    }

    /// Routes `cid` to connection `id` — unless an earlier connection answers
    /// to it already. The CIDs a [`ConnectionIdGenerator`] supplies are meant
    /// to be unique, but should one repeat, the route stays where it is:
    /// moving it would cut the earlier connection off, and once the later one
    /// retired the CID it would be routed nowhere, so that anyone naming it
    /// drew the earlier connection's live stateless-reset token. The later
    /// connection waits for the route instead.
    fn route_cid(&mut self, cid: ConnectionId, id: u64) {
        let owner = *self.by_cid.entry(cid).or_insert(id);
        if owner != id {
            self.cid_waiters.entry(cid).or_default().insert(id);
        }
    }

    /// Ends connection `id`'s claim on `cid`. The route passes to the next
    /// connection that lists the CID, if there is one; it is dropped only
    /// once nobody does.
    fn unroute_cid(&mut self, cid: &ConnectionId, id: u64) {
        let mut next = None;
        if let Some(waiters) = self.cid_waiters.get_mut(cid) {
            if self.by_cid.get(cid) == Some(&id) {
                next = waiters.pop_first();
            } else {
                waiters.remove(&id);
            }
            if waiters.is_empty() {
                self.cid_waiters.remove(cid);
            }
        }
        if let Some(next) = next {
            self.by_cid.insert(*cid, next);
        } else if self.by_cid.get(cid) == Some(&id) {
            self.by_cid.remove(cid);
        }
    }

    /// Whether the CID connection `id` has just adopted for its handshake
    /// (sequence 0, the first one it lists) is routed to another connection.
    fn handshake_cid_taken(&self, id: u64) -> bool {
        self.conns.get(&id).is_some_and(|h| {
            h.cids.is_empty()
                && h.conn
                    .local_cids()
                    .next()
                    .and_then(ConnectionId::from_slice)
                    .and_then(|cid| self.by_cid.get(&cid))
                    .is_some_and(|&owner| owner != id)
        })
    }

    fn accept(
        &mut self,
        from: SocketAddr,
        ecn: EcnCodepoint,
        datagram: &[u8],
    ) -> Result<(), Error> {
        // H-2: reap first, so a table full of connections that have already
        // closed (idle-timed-out or reset) does not lock out fresh peers, then
        // refuse to allocate above the cap. Building the connection is
        // expensive — `make_config` rebuilds the TLS config, certificate chain
        // and private key — and nothing about an unrecognised Initial is
        // authenticated, so the state it creates has to be bounded.
        if self.conns.len() >= self.max_connections {
            self.reap_closed();
            if self.conns.len() >= self.max_connections {
                return Ok(());
            }
        }
        // M-4: bound the *half-open* population separately. Nothing about
        // this Initial is authenticated — the source address may not even
        // exist — so a flood of them must not be able to fill the whole
        // connection table with state no peer will ever claim. Over the
        // budget, the oldest unvalidated connection makes way for the new
        // arrival; a validated or completed connection is never evicted.
        //
        // The check runs for every unrecognised Initial, so it reads a
        // running count and evicts from a queue rather than walking the
        // connection table.
        if self.half_open >= self.max_half_open && !self.evict_oldest_half_open() {
            return Ok(());
        }
        let mut cfg = (self.make_config)()?;
        cfg.reset_key = Some(self.reset_key.clone());
        // Short-header routing parses DCIDs at `local_cids.len()` bytes, so
        // every hosted connection must issue CIDs of exactly that length.
        if self.local_cids.is_custom() {
            cfg.connection_id_generator = self.local_cids.generator();
        } else if let Some(g) = &cfg.connection_id_generator
            && g.cid_len() != self.local_cids.len()
        {
            return Err(Error::IllegalParameter);
        }
        // RFC 9000 §10.3.2: "The same stateless reset token MUST NOT be used
        // for multiple connection IDs." The factory typically returns the
        // same parameters every time, so a token taken from them would be
        // shared by every client, and any one of them could reset all the
        // others. Cleared here, the connection derives its own; the
        // preferred address gets a connection ID and token of its own too.
        cfg.transport_params.stateless_reset_token = None;
        if let Some(raw) = cfg.transport_params.preferred_address.take() {
            let mut pa = PreferredAddress::decode(&raw).map_err(|_| Error::IllegalParameter)?;
            let cid = LocalCidSource::new(cfg.connection_id_generator.clone())?.mint();
            pa.connection_id = cid.as_slice().to_vec();
            pa.stateless_reset_token = stateless_reset_token(self.reset_key.as_bytes(), &cid);
            cfg.transport_params.preferred_address = Some(pa.encode());
        }
        let mut conn = QuicConnection::server(cfg)?;
        conn.set_peer_addr(from);
        conn.set_now_secs(self.now_secs);
        let id = self.next_id;
        self.next_id += 1;
        self.conns.insert(
            id,
            Hosted {
                conn,
                addr: from,
                cids: Vec::new(),
                initial_routes: Vec::new(),
                half_open: true,
                odcid: None,
            },
        );
        self.half_open += 1;
        // Sweep the eviction queue once stale ids outnumber live ones, so
        // it stays proportional to the half-open population (amortised
        // O(1) per accept).
        if self.half_open_order.len() > 2 * self.half_open + 64 {
            let conns = &self.conns;
            self.half_open_order
                .retain(|id| conns.get(id).is_some_and(|h| h.half_open));
        }
        self.half_open_order.push_back(id);
        self.feed(id, from, ecn, datagram);
        Ok(())
    }

    fn queue_reset(&mut self, from: SocketAddr, dcid: &ConnectionId, triggering_len: usize) {
        // RFC 9000 §10.3: a reset must be shorter than the packet that
        // triggered it (so two resets cannot loop) and large enough to be
        // mistaken for a 1-RTT packet. Skip resets for packets too small to be
        // worth one.
        if triggering_len <= MIN_STATELESS_RESET_LEN {
            return;
        }
        // A reset reveals the token of the CID it answers, so it is only
        // ever sent for a CID nothing here is using. A pre-handshake CID —
        // a client's first-Initial DCID, or the SCID of a Retry we sent — is
        // routed for the one address that introduced it, which makes the
        // same CID from any other address miss every routing table; it is
        // still in use, and gets no reset. (No CID a connection answers to
        // is ever one of these — a Retry SCID is not adopted as a connection
        // ID, see `QuicConnection::commit_first_initial` — so this is a
        // second line of defence: the token given out for such a CID resets
        // nothing.)
        if self.initial_cid_refs.contains_key(dcid) {
            return;
        }
        let token = stateless_reset_token(self.reset_key.as_bytes(), dcid);
        let len = (triggering_len - 1).max(MIN_STATELESS_RESET_LEN);
        let pkt = build_stateless_reset(&mut OsRng, &token, len);
        self.push_pending(from, EcnCodepoint::NotEct, pkt);
    }

    fn reap_closed(&mut self) {
        let dead: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, h)| h.conn.is_closed())
            .map(|(&id, _)| id)
            .collect();
        for id in dead {
            if let Some(h) = self.conns.get(&id) {
                if self.recently_closed.len() >= MAX_RECENTLY_CLOSED {
                    self.recently_closed.pop_front();
                }
                self.recently_closed.push_back(ClosedConnection {
                    original_dcid: h.conn.original_dcid().unwrap_or_default().to_vec(),
                    peer: h.addr,
                    close: h.conn.close_info().cloned(),
                });
            }
            self.remove_conn(id);
        }
    }

    /// Reports of the connections dropped since the last call, oldest first
    /// — the host's only view of a connection that ended without its
    /// involvement (idle timeout, stateless reset, a peer's CONNECTION_CLOSE
    /// whose draining period elapsed between two of its polls). At most the
    /// last 64 are kept.
    pub fn drain_closed(&mut self) -> Vec<ClosedConnection> {
        self.recently_closed.drain(..).collect()
    }

    /// How many Version Negotiation packets this server has queued (RFC 9000
    /// §6.1): one per long-header datagram of at least 1200 bytes that named
    /// a version other than 1. Lets a host log or meter them; the packets
    /// themselves leave through [`Self::poll_transmit`].
    pub fn version_negotiations_sent(&self) -> u64 {
        self.version_negotiations
    }

    /// M-4: drops every connection that has been half-open for longer than
    /// [`HALF_OPEN_TIMEOUT`]. A handshake takes a round trip or two; anything
    /// still unvalidated after ten seconds is a spoofed or abandoned
    /// arrival, and waiting for the (much longer) idle timer to reach it
    /// lets an attacker keep that many seconds of arrivals resident.
    ///
    /// Also drops any connection, validated or not, whose handshake has not
    /// completed within [`HANDSHAKE_TIMEOUT`]: a validated peer that keeps
    /// the idle timer alive without ever finishing would otherwise hold its
    /// slot indefinitely.
    fn reap_stalled_handshakes(&mut self, now: Instant) {
        let dead: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, h)| {
                Self::handshake_deadline(h).is_some_and(|limit| {
                    now.saturating_duration_since(h.conn.started_at()) >= limit
                })
            })
            .map(|(&id, _)| id)
            .collect();
        for id in dead {
            self.remove_conn(id);
        }
    }

    /// Evicts the oldest half-open connection(s) until the half-open count
    /// is back under `max_half_open`, returning whether it is. Oldest-first:
    /// it is the one whose peer has had the longest to prove itself and has
    /// not (and if any half-open connection has outlived
    /// [`HALF_OPEN_TIMEOUT`], the oldest has).
    ///
    /// Works from `half_open_order` instead of searching the table; ids of
    /// connections that have validated or gone since they were queued are
    /// discarded on the way.
    fn evict_oldest_half_open(&mut self) -> bool {
        while self.half_open >= self.max_half_open {
            let Some(id) = self.half_open_order.pop_front() else {
                return false;
            };
            let Some(h) = self.conns.get_mut(&id) else {
                continue;
            };
            if !h.half_open {
                continue;
            }
            if !Self::is_half_open(h) {
                // Validated without the router noticing (the host fed it
                // directly): not a candidate, and not half-open any more.
                h.half_open = false;
                self.half_open -= 1;
                continue;
            }
            self.remove_conn(id);
        }
        true
    }

    /// Removes a hosted connection and every routing entry pointing at it.
    fn remove_conn(&mut self, id: u64) {
        let Some(h) = self.conns.remove(&id) else {
            return;
        };
        if h.half_open {
            self.half_open -= 1;
        }
        // Each table is cleared by the keys this connection is known to
        // hold in it, not by a walk over every entry: `h.cids` is what
        // `refresh_cid_routes` last routed, `h.addr` the only address
        // `feed` leaves claimed, `h.initial_routes` the pre-handshake keys.
        // A key another connection has since taken over is left alone.
        for cid in &h.cids {
            self.unroute_cid(cid, id);
        }
        if self.by_addr.get(&h.addr) == Some(&id) {
            self.by_addr.remove(&h.addr);
        }
        for key in h.initial_routes {
            self.unroute_initial(key, id);
        }
        if let Some(odcid) = &h.odcid {
            self.original_dcids.remove(odcid);
        }
        #[cfg(test)]
        self.assert_tables_consistent(Some(id));
    }

    /// Test check of the bookkeeping the router keeps instead of walking
    /// its tables: no routing entry names a connection that is gone (in
    /// particular `removed`), the running half-open count matches a
    /// recount of the flags, and every flagged connection is queued for
    /// eviction.
    #[cfg(test)]
    fn assert_tables_consistent(&self, removed: Option<u64>) {
        let live = |id: &u64| self.conns.contains_key(id) && Some(*id) != removed;
        assert!(self.by_cid.values().all(live), "stale by_cid entry");
        for (id, h) in &self.conns {
            for cid in &h.cids {
                let waiting = self.cid_waiters.get(cid).is_some_and(|w| w.contains(id));
                assert_ne!(self.by_cid.get(cid) == Some(id), waiting);
            }
        }
        let listed: usize = self.conns.values().map(|h| h.cids.len()).sum();
        let waiting: usize = self.cid_waiters.values().map(BTreeSet::len).sum();
        assert_eq!(listed, self.by_cid.len() + waiting);
        assert!(self.by_addr.values().all(live), "stale by_addr entry");
        assert!(self.by_initial.values().all(live), "stale by_initial entry");
        for cid in self.by_initial.keys().map(|(_, c)| c) {
            let n = self.by_initial.keys().filter(|(_, c)| c == cid).count();
            assert_eq!(self.initial_cid_refs.get(cid), Some(&n));
        }
        assert_eq!(
            self.initial_cid_refs.values().sum::<usize>(),
            self.by_initial.len()
        );
        let held: Vec<&ConnectionId> = self
            .conns
            .values()
            .filter_map(|h| h.odcid.as_ref())
            .collect();
        assert!(held.iter().all(|c| self.original_dcids.contains(c)));
        assert_eq!(
            held.len(),
            self.original_dcids.len(),
            "one connection per original DCID"
        );
        let flagged = self.conns.values().filter(|h| h.half_open).count();
        assert_eq!(self.half_open, flagged, "half-open count drifted");
        for (id, h) in &self.conns {
            assert!(
                !Self::is_half_open(h) || h.half_open,
                "an unvalidated connection is always flagged"
            );
            assert!(!h.half_open || self.half_open_order.contains(id));
        }
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;
    use crate::ec::Ed25519PrivateKey;
    use crate::hash::Sha256;
    use crate::quic::pkt::QUIC_V1;
    use crate::quic::transport_params::TransportParameters;
    use crate::rng::HmacDrbg;
    use crate::tls::{Config, Identity, ProtocolVersion, RootCertStore, SigningKey};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use std::net::SocketAddr;

    /// Deterministic Ed25519 server identity for `loopback.example`. Rebuilt on
    /// each call (the TLS `Config` is not `Clone`), yielding the same key/cert.
    fn server_identity() -> (Config, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"quic-server-router-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut rng);
        let name = DistinguishedName::common_name("loopback.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(&key),
            &name,
            &validity,
            1,
            false,
            &["loopback.example"],
        )
        .unwrap();
        let der = cert.to_der().to_vec();
        let cfg = Config {
            identity: Some(Identity {
                cert_chain: alloc::vec![der.clone()],
                key: SigningKey::Ed25519(key),
            }),
            alpn_protocols: alloc::vec![b"test".to_vec()],
            max_version: ProtocolVersion::TLSv1_3,
            min_version: ProtocolVersion::TLSv1_3,
            ..Config::default()
        };
        (cfg, der)
    }

    fn client_config(cert_der: &[u8]) -> Config {
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.to_vec()).unwrap();
        Config {
            roots,
            alpn_protocols: alloc::vec![b"test".to_vec()],
            max_version: ProtocolVersion::TLSv1_3,
            min_version: ProtocolVersion::TLSv1_3,
            ..Config::default()
        }
    }

    fn tp() -> TransportParameters {
        TransportParameters {
            max_idle_timeout_ms: Some(30_000),
            max_udp_payload_size: Some(1500),
            initial_max_data: Some(1 << 20),
            initial_max_stream_data_bidi_local: Some(1 << 16),
            initial_max_stream_data_bidi_remote: Some(1 << 16),
            initial_max_stream_data_uni: Some(1 << 16),
            initial_max_streams_bidi: Some(100),
            initial_max_streams_uni: Some(3),
            ack_delay_exponent: Some(3),
            max_ack_delay_ms: Some(25),
            active_connection_id_limit: Some(2),
            ..TransportParameters::default()
        }
    }

    fn client(cert_der: &[u8]) -> QuicConnection {
        QuicConnection::client(
            QuicConfig {
                tls: client_config(cert_der),
                transport_params: tp(),
                ..QuicConfig::default()
            },
            "loopback.example",
        )
        .expect("client build")
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn server(reset_key: [u8; 32]) -> QuicServer {
        QuicServer::with_reset_key(reset_key, || {
            Ok(QuicConfig {
                tls: server_identity().0,
                transport_params: tp(),
                ..QuicConfig::default()
            })
        })
        .expect("server build")
    }

    /// H-2 — an unrecognised Initial used to allocate a whole `QuicConnection`
    /// (rebuilding the TLS config, certificate chain and key) with no cap at
    /// all, so a spoofed-source flood could exhaust memory. `max_connections`
    /// now bounds the table; over the cap the Initial is dropped.
    #[test]
    fn max_connections_bounds_accepted_state() {
        let (_, cert) = server_identity();
        let mut srv = server([0x31; 32]);
        srv.set_max_connections(2);
        assert_eq!(srv.max_connections(), 2);
        for i in 0..8u16 {
            let mut c = client(&cert);
            let dg = c.pop_datagram();
            assert!(dg.len() >= 1200);
            srv.recv(addr(41000 + i), EcnCodepoint::NotEct, &dg)
                .unwrap();
        }
        assert_eq!(
            srv.connection_count(),
            2,
            "the connection table must not grow past max_connections"
        );
    }

    /// H-2 — a connection accepted from a spoofed Initial never sees peer
    /// transport parameters, so before the fix `effective_idle_timeout()`
    /// returned `None` and the entry never expired. It must now age out and be
    /// reaped by `on_timeout`.
    #[test]
    fn half_open_connection_is_reaped_by_the_idle_timer() {
        let (_, cert) = server_identity();
        // Neither side advertises a `max_idle_timeout`: exactly the shape of a
        // connection accepted from a spoofed Initial that never progresses.
        let mut srv = QuicServer::with_reset_key([0x32; 32], || {
            Ok(QuicConfig {
                tls: server_identity().0,
                transport_params: TransportParameters::default(),
                ..QuicConfig::default()
            })
        })
        .expect("server build");
        let mut c = client(&cert);
        let dg = c.pop_datagram();
        srv.recv(addr(41100), EcnCodepoint::NotEct, &dg).unwrap();
        assert_eq!(srv.connection_count(), 1);
        // Drop everything the server wants to say; the "client" never answers.
        while srv.poll_transmit().is_some() {}
        // Rewind each hosted connection's clock so the idle deadline is in the
        // past without the test having to sleep.
        let past = Instant::now() - Duration::from_secs(600);
        for h in srv.conns.values_mut() {
            h.conn.set_start_for_test(past);
        }
        assert!(srv.drain_closed().is_empty());
        srv.on_timeout();
        assert_eq!(
            srv.connection_count(),
            0,
            "a half-open connection must expire on the idle timer"
        );
        assert!(srv.by_cid.is_empty(), "its routing entries must go too");
        // The host learns of the reaped connection exactly once.
        let gone = srv.drain_closed();
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].peer, addr(41100));
        assert!(
            !gone[0].original_dcid.is_empty(),
            "reported under the client's original DCID"
        );
        assert_eq!(
            gone[0].close.as_ref().map(|c| c.initiator),
            Some(crate::quic::CloseInitiator::IdleTimeout)
        );
        assert!(srv.drain_closed().is_empty());
    }

    /// M-3 — RFC 9000 §14.1: a server MUST drop packets specifying an
    /// unsupported version when they are carried in an undersized datagram.
    /// Otherwise a 7-byte spoofed datagram draws an 11-byte Version
    /// Negotiation at an address of the attacker's choosing.
    #[test]
    fn no_version_negotiation_for_undersized_datagram() {
        let mut srv = server([0x33; 32]);
        let mut pkt = alloc::vec![0xC0u8];
        pkt.extend_from_slice(&0x1a2a_3a4au32.to_be_bytes());
        pkt.push(0); // zero-length DCID
        pkt.push(0); // zero-length SCID
        assert!(pkt.len() < MIN_INITIAL_DATAGRAM);
        srv.recv(addr(50002), EcnCodepoint::NotEct, &pkt).unwrap();
        assert!(
            srv.poll_transmit().is_none(),
            "no reflected Version Negotiation for a tiny datagram"
        );
    }

    /// RFC 9000 §14.1 — an Initial in an undersized datagram is discarded
    /// *before* `accept` builds a connection for it. The connection used to
    /// discard it too, but only after the server had rebuilt the TLS config,
    /// allocated a `QuicConnection` and taken a half-open slot — so a 40-byte
    /// forged Initial cost a full allocation and, over the half-open budget,
    /// evicted a legitimate half-open handshake.
    #[test]
    fn undersized_initial_allocates_no_connection() {
        let mut srv = server([0x34; 32]);
        // 40-byte long-header Initial: v1, 8-byte DCID + SCID, empty token,
        // Length covering the remainder.
        let mut pkt = alloc::vec![0xC0u8];
        pkt.extend_from_slice(&QUIC_V1.to_be_bytes());
        pkt.push(8);
        pkt.extend_from_slice(&[0x11; 8]);
        pkt.push(8);
        pkt.extend_from_slice(&[0x22; 8]);
        pkt.push(0); // token length
        pkt.push(40 - 24);
        pkt.resize(40, 0x33);
        assert!(matches!(
            LongHeader::parse(&pkt),
            Ok(h) if h.typ == LongType::Initial && h.length == 16
        ));
        for i in 0..10u16 {
            pkt[6] = i as u8; // a fresh DCID per datagram
            srv.recv(addr(50100 + i), EcnCodepoint::NotEct, &pkt)
                .unwrap();
        }
        assert_eq!(
            srv.connection_count(),
            0,
            "a sub-1200-byte Initial must not allocate a connection"
        );
        assert!(srv.by_addr.is_empty() && srv.by_cid.is_empty());
        assert!(srv.poll_transmit().is_none(), "and draws no response");
    }

    /// RFC 9000 §7.2 — a client's first Initial carries a DCID of at least 8
    /// bytes; an unrecognised Initial with a shorter one is malformed and is
    /// dropped before any connection state is allocated for it.
    #[test]
    fn short_dcid_initial_allocates_no_connection() {
        let mut srv = server([0x35; 32]);
        let mut pkt = alloc::vec![0xC0u8];
        pkt.extend_from_slice(&QUIC_V1.to_be_bytes());
        pkt.push(4);
        pkt.extend_from_slice(&[0x11; 4]);
        pkt.push(8);
        pkt.extend_from_slice(&[0x22; 8]);
        pkt.push(0); // token length
        pkt.extend_from_slice(&[0x44, 0x00]); // Length = 1024 (2-byte varint)
        pkt.resize(MIN_INITIAL_DATAGRAM, 0x33);
        assert!(matches!(
            LongHeader::parse(&pkt),
            Ok(h) if h.typ == LongType::Initial && h.dcid.len() == 4
        ));
        srv.recv(addr(50200), EcnCodepoint::NotEct, &pkt).unwrap();
        assert_eq!(
            srv.connection_count(),
            0,
            "a <8-byte DCID Initial is dropped"
        );
        assert!(srv.poll_transmit().is_none());
    }

    /// M-4 — a spoofed-source Initial flood must not fill the connection
    /// table with state no peer will ever claim. Half-open connections have
    /// their own budget, and a new arrival evicts the oldest of them.
    #[test]
    fn half_open_connections_are_bounded_and_evicted_oldest_first() {
        let (_, cert) = server_identity();
        let mut srv = server([0x56; 32]);
        srv.set_max_half_open(3);
        assert_eq!(srv.max_half_open(), 3);
        for i in 0..16u16 {
            let mut c = client(&cert);
            let dg = c.pop_datagram();
            assert!(dg.len() >= MIN_INITIAL_DATAGRAM);
            srv.recv(addr(42000 + i), EcnCodepoint::NotEct, &dg)
                .unwrap();
            // Never let the server's own flight validate anything.
            while srv.poll_transmit().is_some() {}
        }
        assert_eq!(
            srv.half_open_count(),
            3,
            "half-open state must stay inside its budget"
        );
        assert_eq!(srv.connection_count(), 3);
    }

    /// M-4 — a validated connection is never evicted to make room, and a
    /// half-open one that goes quiet is reaped well before the idle timeout.
    #[test]
    fn half_open_eviction_spares_established_connections() {
        let (_, cert) = server_identity();
        let mut srv = server([0x57; 32]);
        srv.set_max_half_open(1);
        let (ca, sa) = (addr(42100), addr(443));
        let mut c = client(&cert);
        for _ in 0..64 {
            loop {
                let d = c.pop_datagram();
                if d.is_empty() {
                    break;
                }
                srv.recv(ca, EcnCodepoint::NotEct, &d).unwrap();
            }
            while let Some((to, _ecn, d)) = srv.poll_transmit() {
                if to == ca {
                    let _ = c.feed_datagram_from(sa, &d);
                }
            }
            let server_done = srv
                .connections_mut()
                .next()
                .is_some_and(|(_, conn)| conn.is_handshake_complete());
            if c.is_handshake_complete() && server_done {
                break;
            }
        }
        assert!(c.is_handshake_complete());
        assert_eq!(srv.half_open_count(), 0, "the handshake validated it");

        // A flood of spoofed Initials now churns only half-open state.
        for i in 0..8u16 {
            let mut spoof = client(&cert);
            let dg = spoof.pop_datagram();
            srv.recv(addr(42200 + i), EcnCodepoint::NotEct, &dg)
                .unwrap();
            while srv.poll_transmit().is_some() {}
        }
        assert_eq!(srv.connection_count(), 2, "one established + one half-open");
        assert!(
            srv.connections_mut()
                .any(|(a, conn)| a == ca && conn.is_handshake_complete()),
            "the established connection survives the flood"
        );

        // And the survivor of the flood ages out on the half-open timer,
        // long before the 30 s idle ceiling.
        let past = Instant::now() - Duration::from_secs(11);
        let ids: Vec<u64> = srv
            .conns
            .iter()
            .filter(|(_, h)| QuicServer::is_half_open(h))
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            srv.conns
                .get_mut(&id)
                .expect("hosted")
                .conn
                .set_start_for_test(past);
        }
        srv.on_timeout();
        assert_eq!(srv.half_open_count(), 0, "half-open state must age out");
        assert_eq!(srv.connection_count(), 1);
    }

    /// M-3 — a forged Initial from a spoofed source used to poison the
    /// address-keyed routing fallback: the connection it allocated then
    /// swallowed every later Initial from that address, so the genuine
    /// client's handshake (keyed to a different DCID) could never complete.
    /// Routing pre-handshake Initials by `(address, DCID)` keeps them apart.
    #[test]
    fn forged_initial_does_not_capture_a_later_client_from_the_same_address() {
        let (_, cert) = server_identity();
        let mut srv = server([0x55; 32]);
        let (ca, sa) = (addr(41300), addr(443));

        // An undecryptable Initial with an attacker-chosen DCID.
        let mut forged = alloc::vec![0xc3u8];
        forged.extend_from_slice(&QUIC_V1.to_be_bytes());
        forged.push(8);
        forged.extend_from_slice(&[0x77u8; 8]);
        forged.push(8);
        forged.extend_from_slice(&[0x88u8; 8]);
        forged.push(0);
        let body = MIN_INITIAL_DATAGRAM - (forged.len() + 2);
        crate::quic::varint::encode(body as u64, &mut forged);
        forged.extend(core::iter::repeat_n(0x5au8, body));
        srv.recv(ca, EcnCodepoint::NotEct, &forged).unwrap();

        // The genuine client, from the very same address.
        let mut c = client(&cert);
        for _ in 0..64 {
            loop {
                let d = c.pop_datagram();
                if d.is_empty() {
                    break;
                }
                srv.recv(ca, EcnCodepoint::NotEct, &d).unwrap();
            }
            while let Some((to, _ecn, d)) = srv.poll_transmit() {
                if to == ca {
                    let _ = c.feed_datagram_from(sa, &d);
                }
            }
            if c.is_handshake_complete() {
                break;
            }
        }
        assert!(
            c.is_handshake_complete(),
            "a forged Initial must not capture the genuine client's handshake"
        );
    }

    /// M-5 — retiring a connection ID must remove it from the router's `by_cid`
    /// table, not merely add its replacement.
    #[test]
    fn retired_cids_leave_the_routing_table() {
        let (_, cert) = server_identity();
        let mut srv = server([0x34; 32]);
        let mut c = client(&cert);
        let (ca, sa) = (addr(41200), addr(443));
        // Drive the handshake to completion so both sides issue extra CIDs.
        for _ in 0..64 {
            // The client's delayed 1-RTT ACKs (RFC 9000 §13.2) would wait
            // for max_ack_delay; stand in for the timer.
            c.expire_ack_delay();
            let dg = c.pop_datagram();
            if !dg.is_empty() {
                srv.recv(ca, EcnCodepoint::NotEct, &dg).unwrap();
            }
            match srv.poll_transmit() {
                Some((_, _, dg)) => c.feed_datagram_from(sa, &dg).unwrap(),
                None if dg.is_empty() => break,
                None => {}
            }
        }
        assert!(c.is_handshake_complete(), "handshake must complete");
        let before = srv.by_cid.len();
        assert!(before >= 2, "server should have issued a spare CID");
        // Retire the handshake CID, exactly as a peer's RETIRE_CONNECTION_ID
        // for sequence 0 would.
        let id = *srv.by_cid.values().next().expect("one connection");
        srv.conns
            .get_mut(&id)
            .expect("hosted")
            .conn
            .retire_local_cid_for_test(0);
        // Any subsequent feed refreshes the routing table.
        srv.feed(id, ca, EcnCodepoint::NotEct, &[]);
        assert_eq!(
            srv.by_cid.len(),
            before - 1,
            "the retired CID must be dropped from the routing table"
        );
    }

    /// Drives `c` ↔ `srv` (client at `ca`) until both sides finish the
    /// handshake and nothing is left to send.
    fn drive_router(srv: &mut QuicServer, c: &mut QuicConnection, ca: SocketAddr) {
        let sa = addr(443);
        for _ in 0..64 {
            c.expire_ack_delay();
            let mut moved = false;
            loop {
                let d = c.pop_datagram();
                if d.is_empty() {
                    break;
                }
                moved = true;
                srv.recv(ca, EcnCodepoint::NotEct, &d).unwrap();
            }
            while let Some((_, _, d)) = srv.poll_transmit() {
                moved = true;
                c.feed_datagram_from(sa, &d).unwrap();
            }
            if !moved && c.is_handshake_complete() {
                break;
            }
        }
        assert!(c.is_handshake_complete(), "handshake must complete");
    }

    /// RFC 9000 §10.3.2 — a reset token belongs to one connection ID. A
    /// config factory naturally returns the same transport parameters for
    /// every connection, so a `stateless_reset_token` or `preferred_address`
    /// it pins must not reach the wire as is: the first client to complete a
    /// handshake would learn the token that resets every other client, and
    /// every connection would claim the same sequence-1 CID in the router.
    #[test]
    fn factory_pinned_tokens_and_cids_are_not_shared_between_connections() {
        const KEY: [u8; 32] = [0x5a; 32];
        const PINNED: [u8; 16] = [0xA5; 16];
        let pinned = PreferredAddress {
            ipv4: Some(std::net::SocketAddrV4::new([192, 0, 2, 7].into(), 8443)),
            ipv6: None,
            // Another length than the router's 8: could never be routed.
            connection_id: alloc::vec![0xC1; 5],
            stateless_reset_token: PINNED,
        };
        let raw = pinned.encode();
        let (_, cert) = server_identity();
        let mut srv = QuicServer::with_reset_key(KEY, move || {
            Ok(QuicConfig {
                tls: server_identity().0,
                transport_params: TransportParameters {
                    stateless_reset_token: Some(PINNED),
                    preferred_address: Some(raw.clone()),
                    ..tp()
                },
                ..QuicConfig::default()
            })
        })
        .expect("server build");

        let mut seen_tokens: Vec<[u8; 16]> = Vec::new();
        let mut seen_cids: Vec<Vec<u8>> = Vec::new();
        let mut clients = Vec::new();
        for port in [43400u16, 43401] {
            let mut c = client(&cert);
            drive_router(&mut srv, &mut c, addr(port));
            let pa = c.server_preferred_address().expect("advertised");
            assert_eq!(pa.ipv4, pinned.ipv4, "the addresses are the factory's");
            assert_eq!(pa.ipv6, None);
            assert_eq!(pa.connection_id.len(), srv.local_cid_len());
            let cid = ConnectionId::from_slice(&pa.connection_id).unwrap();
            assert_eq!(
                pa.stateless_reset_token,
                stateless_reset_token(&KEY, &cid),
                "derived like every other token of this router"
            );
            assert!(srv.by_cid.contains_key(&cid), "and the CID is routed");
            let mut tokens = client_reset_tokens(&c);
            tokens.push(pa.stateless_reset_token);
            for t in tokens {
                assert_ne!(t, PINNED, "the pinned token never reaches a client");
                assert!(!seen_tokens.contains(&t), "token shared by two clients");
                seen_tokens.push(t);
            }
            assert!(!seen_cids.contains(&pa.connection_id));
            seen_cids.push(pa.connection_id);
            clients.push(c);
        }
        // Each preferred-address CID routes to its own connection.
        let owner = |raw: &[u8]| srv.by_cid[&ConnectionId::from_slice(raw).unwrap()];
        assert_ne!(owner(&seen_cids[0]), owner(&seen_cids[1]));
    }

    /// A `preferred_address` that does not decode (RFC 9000 §18.2) cannot be
    /// given a connection ID of its own, so the config is refused.
    #[test]
    fn malformed_factory_preferred_address_is_refused() {
        let (_, cert) = server_identity();
        let mut srv = QuicServer::with_reset_key([0x5b; 32], || {
            Ok(QuicConfig {
                tls: server_identity().0,
                transport_params: TransportParameters {
                    preferred_address: Some(alloc::vec![0u8; 7]),
                    ..tp()
                },
                ..QuicConfig::default()
            })
        })
        .expect("server build");
        let first = client(&cert).pop_datagram();
        assert!(matches!(
            srv.recv(addr(43410), EcnCodepoint::NotEct, &first),
            Err(Error::IllegalParameter)
        ));
        assert_eq!(srv.connection_count(), 0);
    }

    #[test]
    fn router_tracks_both_generations_during_local_cid_rotation() {
        let (_, cert) = server_identity();
        let mut srv = server([0x32; 32]);
        let mut params = tp();
        params.active_connection_id_limit = Some(4);
        let mut c = QuicConnection::client(
            QuicConfig {
                tls: client_config(&cert),
                transport_params: params,
                ..QuicConfig::default()
            },
            "loopback.example",
        )
        .unwrap();
        let ca = addr(41302);
        drive_router(&mut srv, &mut c, ca);
        let old = srv.by_cid.clone();
        assert_eq!(old.len(), 4);
        let (_, conn) = srv.connections_mut().next().unwrap();
        conn.rotate_local_cids().unwrap();
        assert_eq!(srv.by_cid, old);
        let (_, _, update) = srv.poll_transmit().unwrap();
        // The new routes exist before the client can learn them, alongside
        // all the original routes for packets still in flight.
        assert_eq!(srv.by_cid.len(), 8);
        assert!(old.iter().all(|(cid, id)| srv.by_cid.get(cid) == Some(id)));
        c.feed_datagram_from(addr(443), &update).unwrap();
        let sid = c.open_bidi().unwrap();
        c.write(sid, b"moved").unwrap();
        let response = c.pop_datagram();
        let cid = ConnectionId::from_slice(
            crate::quic::peek_destination_cid(&response, srv.local_cid_len()).unwrap(),
        )
        .unwrap();
        assert!(!old.contains_key(&cid));
        assert!(srv.by_cid.contains_key(&cid));
        srv.recv(ca, EcnCodepoint::NotEct, &response).unwrap();
        assert_eq!(srv.by_cid.len(), 4);
        assert!(old.keys().all(|cid| !srv.by_cid.contains_key(cid)));
        let (_, conn) = srv.connections_mut().next().unwrap();
        let mut data = [0; 5];
        assert_eq!(conn.read(sid, &mut data).unwrap().0, 5);
        assert_eq!(&data, b"moved");
    }

    /// RFC 9000 §5.1.1 / §9.5 — a CID minted while building an outbound
    /// datagram (NEW_CONNECTION_ID replacing one the peer retired) must be
    /// routable as soon as that datagram leaves. `by_cid` used to be refreshed
    /// only on inbound datagrams, so a client that switched onto the
    /// just-issued CID from a new address matched no route and drew a valid
    /// stateless reset that killed its own connection.
    #[test]
    fn cids_issued_on_transmit_are_routed_immediately() {
        let (_, cert) = server_identity();
        let mut srv = server([0x35; 32]);
        let mut c = client(&cert);
        let (ca, a_new, sa) = (addr(41300), addr(41301), addr(443));
        drive_router(&mut srv, &mut c, ca);

        // The client retires the CID in use (RETIRE_CONNECTION_ID); the server
        // mints a replacement while building its reply.
        c.switch_connection_id().expect("a spare CID");
        let d = c.pop_datagram();
        assert!(!d.is_empty());
        srv.recv(ca, EcnCodepoint::NotEct, &d).unwrap();
        while let Some((_, _, d)) = srv.poll_transmit() {
            c.feed_datagram_from(sa, &d).unwrap();
        }
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        let local = conn.local_cid_snapshot();
        for cid in &local {
            assert!(
                srv.by_cid.contains_key(cid),
                "every CID the connection answers to is routed"
            );
        }

        // The client moves onto the freshly issued CID, from a new address.
        c.switch_connection_id().expect("the replacement CID");
        let sid = c.open_bidi().unwrap();
        c.write(sid, b"moved").unwrap();
        let d = c.pop_datagram();
        assert!(!d.is_empty());
        srv.recv(a_new, EcnCodepoint::NotEct, &d).unwrap();
        assert!(
            srv.pending.is_empty(),
            "no stateless reset for a CID we issued"
        );
        let mut buf = [0u8; 16];
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        let (n, _) = conn.read(sid, &mut buf).expect("delivered");
        assert_eq!(&buf[..n], b"moved");
    }

    /// A spoofed junk Initial claiming an established client's source address
    /// creates a (half-open) connection — it must not take over that
    /// address's `by_addr` fallback route from the established connection.
    #[test]
    fn junk_initial_does_not_steal_the_address_route() {
        let (_, cert) = server_identity();
        let mut srv = server([0x36; 32]);
        let mut c = client(&cert);
        let ca = addr(41400);
        drive_router(&mut srv, &mut c, ca);
        let owner = *srv.by_addr.get(&ca).expect("validated peer is routed");

        let mut junk = alloc::vec![0xC0u8, 0x00, 0x00, 0x00, 0x01, 8];
        junk.extend_from_slice(&[0xAB; 8]);
        junk.push(8);
        junk.extend_from_slice(&[0xCD; 8]);
        junk.push(0x00); // token length
        junk.extend_from_slice(&[0x44, 0xB0]); // Length = 1200
        junk.resize(1200 + 32, 0x5A);
        srv.recv(ca, EcnCodepoint::NotEct, &junk).unwrap();
        assert_eq!(srv.conns.len(), 2, "the junk Initial was accepted");
        assert_eq!(
            srv.by_addr.get(&ca),
            Some(&owner),
            "the address route stays with the validated connection"
        );
    }

    /// A client whose first Initial is addressed to `dcid`.
    fn client_with_dcid(cert_der: &[u8], dcid: &[u8]) -> QuicConnection {
        QuicConnection::client_with_fixed_dcid(
            QuicConfig {
                tls: client_config(cert_der),
                transport_params: tp(),
                ..QuicConfig::default()
            },
            "loopback.example",
            ConnectionId::from_slice(dcid).unwrap(),
        )
        .expect("client build")
    }

    /// Sends `tag` from `c` and checks that it reaches the one connection
    /// hosted for the peer at `ca`.
    fn assert_still_served(
        srv: &mut QuicServer,
        c: &mut QuicConnection,
        ca: SocketAddr,
        tag: &[u8],
    ) {
        let sid = c.open_bidi().unwrap();
        c.write(sid, tag).unwrap();
        drive_router(srv, c, ca);
        let mut peers = srv.connections_mut().filter(|(a, _)| *a == ca);
        let (_, conn) = peers.next().expect("hosted");
        assert!(peers.next().is_none(), "one connection for {ca}");
        let mut buf = [0u8; 32];
        let (n, _) = conn.read(sid, &mut buf).expect("delivered");
        assert_eq!(&buf[..n], tag);
    }

    /// The original DCID travels in clear in a client's first Initial, and it
    /// is the handle the host keys its state by. Another connection opened
    /// with the same value — by someone who saw it go by — used to be hosted
    /// alongside the first under the same handle, and the two shared whatever
    /// the host stored for it. The first connection keeps the handle, whether
    /// it is mid-handshake or established, and the copy gets no reply.
    #[test]
    fn a_second_connection_cannot_reuse_a_live_original_dcid() {
        const DCID: [u8; 8] = [0xD1; 8];
        let (_, cert) = server_identity();
        let mut srv = server([0x37; 32]);
        let (ca, attacker) = (addr(41500), addr(41666));
        let copy = || client_with_dcid(&cert, &DCID).pop_datagram();

        // Mid-handshake: the server has answered nothing yet.
        let mut c = client_with_dcid(&cert, &DCID);
        let first = c.pop_datagram();
        srv.recv(ca, EcnCodepoint::NotEct, &first).unwrap();
        srv.recv(attacker, EcnCodepoint::NotEct, &copy()).unwrap();
        // The client's own Initial, seen again from another address.
        srv.recv(attacker, EcnCodepoint::NotEct, &first).unwrap();
        assert_eq!(srv.connection_count(), 1);
        while let Some((to, _, d)) = srv.poll_transmit() {
            assert_eq!(to, ca, "the copies are not answered");
            c.feed_datagram_from(addr(443), &d).unwrap();
        }
        drive_router(&mut srv, &mut c, ca);
        assert_still_served(&mut srv, &mut c, ca, b"one");

        // Established: from elsewhere, and from the client's own address,
        // where the pre-handshake route is gone by now.
        for from in [attacker, ca] {
            srv.recv(from, EcnCodepoint::NotEct, &copy()).unwrap();
            srv.recv(from, EcnCodepoint::NotEct, &first).unwrap();
            assert_eq!(srv.connection_count(), 1, "copy from {from}");
            assert!(srv.poll_transmit().is_none());
        }
        assert_still_served(&mut srv, &mut c, ca, b"two");

        // A full half-open budget evicts nobody for the sake of a copy.
        srv.set_max_half_open(1);
        let pending = client(&cert).pop_datagram();
        srv.recv(addr(41501), EcnCodepoint::NotEct, &pending)
            .unwrap();
        assert_eq!(srv.connection_count(), 2);
        srv.recv(attacker, EcnCodepoint::NotEct, &copy()).unwrap();
        assert!(srv.connections_mut().any(|(a, _)| a == addr(41501)));
        srv.assert_tables_consistent(None);

        // The handle is free again once the host has learned that the
        // connection is gone — and not before, or it would find the old
        // connection's state under the new one's handle.
        let past = Instant::now() - Duration::from_secs(600);
        for h in srv.conns.values_mut() {
            h.conn.set_start_for_test(past);
        }
        srv.on_timeout();
        while srv.poll_transmit().is_some() {}
        assert_eq!(srv.connection_count(), 0);
        srv.recv(attacker, EcnCodepoint::NotEct, &copy()).unwrap();
        assert_eq!(srv.connection_count(), 0, "closed but not yet reported");
        assert!(srv.drain_closed().iter().any(|g| g.original_dcid == DCID));
        srv.recv(attacker, EcnCodepoint::NotEct, &copy()).unwrap();
        assert_eq!(srv.connection_count(), 1);
    }

    /// After a Retry the original DCID is the one sealed in the token, not the
    /// one in the header, so a retried Initial reaching a server that has
    /// forgotten the Retry could still bring a second connection in under a
    /// live handle. Conversely its header DCID — the Retry SCID, visible on
    /// the wire — may meanwhile be another connection's original DCID, which
    /// must not lock the retrying client out.
    #[test]
    fn a_retry_token_cannot_reuse_a_live_original_dcid() {
        const DCID: [u8; 8] = [0xD2; 8];
        let (_, cert) = server_identity();
        let mut srv = retry_server();
        let (ca, attacker) = (addr(41700), addr(41766));

        // The attacker collects a token for DCID, and its connection ages out.
        let mut a = client_with_dcid(&cert, &DCID);
        exchange_retry(&mut srv, &mut a, attacker);
        let id = *srv.conns.keys().next().unwrap();
        srv.remove_conn(id);

        let mut c = client_with_dcid(&cert, &DCID);
        exchange_retry(&mut srv, &mut c, ca);
        drive_router(&mut srv, &mut c, ca);
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        assert!(conn.retry_used());
        assert_eq!(conn.original_dcid(), Some(&DCID[..]));

        let retried = a.pop_datagram();
        assert!(!retried.is_empty());
        srv.recv(attacker, EcnCodepoint::NotEct, &retried).unwrap();
        assert_eq!(srv.connection_count(), 1, "the handle is taken");
        assert!(srv.poll_transmit().is_none());
        srv.assert_tables_consistent(None);
        assert_still_served(&mut srv, &mut c, ca, b"retry");

        // Someone takes the Retry SCID of a pending client as its own
        // original DCID after the server dropped that client's state.
        let mut b = client(&cert);
        let cb = addr(41701);
        let retry_scid = exchange_retry(&mut srv, &mut b, cb);
        let id = *srv.conns.keys().next_back().unwrap();
        srv.remove_conn(id);
        let squat = client_with_dcid(&cert, retry_scid.as_slice()).pop_datagram();
        srv.recv(attacker, EcnCodepoint::NotEct, &squat).unwrap();
        assert!(srv.original_dcids.contains(&retry_scid));
        while srv.poll_transmit().is_some() {}
        drive_router(&mut srv, &mut b, cb);
        assert_still_served(&mut srv, &mut b, cb, b"squat");
    }

    /// Exports the connection whose handle is `dcid`, driving it with its
    /// client at `ca` until it is quiescent.
    fn export_from(
        srv: &mut QuicServer,
        c: &mut QuicConnection,
        ca: SocketAddr,
        dcid: &[u8],
    ) -> crate::quic::ExportedState {
        for _ in 0..8 {
            drive_router(srv, c, ca);
            if let Ok(state) = srv.export_connection(dcid) {
                return state;
            }
        }
        panic!("never became quiescent");
    }

    /// A handed-over connection keeps its handle, so the importer must not be
    /// hosting another connection under it. Refusing leaves both intact: the
    /// one already hosted carries on, and the blob is good for a later try.
    #[test]
    fn import_refuses_a_live_original_dcid() {
        const DCID: [u8; 8] = [0xD3; 8];
        let (_, cert) = server_identity();
        let (mut old, mut new) = (server([0x38; 32]), server([0x38; 32]));
        let (ca, other) = (addr(41800), addr(41801));
        let mut c = client_with_dcid(&cert, &DCID);
        let state = export_from(&mut old, &mut c, ca, &DCID);

        let mut o = client_with_dcid(&cert, &DCID);
        drive_router(&mut new, &mut o, other);
        assert_eq!(
            new.import_connection(state.as_bytes()).unwrap_err(),
            Error::InappropriateState
        );
        assert_eq!(new.connection_count(), 1);
        new.assert_tables_consistent(None);
        assert_still_served(&mut new, &mut o, other, b"other");

        let id = *new.conns.keys().next().unwrap();
        new.remove_conn(id);
        assert_eq!(new.import_connection(state.as_bytes()).unwrap(), DCID);
        assert_still_served(&mut new, &mut c, ca, b"imported");
        // From here on the imported connection holds the handle.
        let copy = client_with_dcid(&cert, &DCID).pop_datagram();
        new.recv(other, EcnCodepoint::NotEct, &copy).unwrap();
        assert_eq!(new.connection_count(), 1);
        assert!(new.poll_transmit().is_none());
    }

    /// The server a connection was exported from used to answer datagrams that
    /// still reached it with a stateless reset — carrying the very token the
    /// client holds for the CID in use, since both processes share the reset
    /// key. One straggler ended the migrated connection, and one probe with an
    /// observed CID bought the token.
    #[test]
    fn handed_over_connection_ids_draw_no_reset_from_the_exporter() {
        const DCID: [u8; 8] = [0xD4; 8];
        let (_, cert) = server_identity();
        let (mut old, mut new) = (server([0x3b; 32]), server([0x3b; 32]));
        let (ca, observer) = (addr(41900), addr(41966));
        let mut c = client_with_dcid(&cert, &DCID);
        drive_router(&mut old, &mut c, ca);
        // The same peer has a second connection from the same address, which
        // owns the address fallback route.
        let mut c2 = client(&cert);
        drive_router(&mut old, &mut c2, ca);
        let state = export_from(&mut old, &mut c, ca, &DCID);
        let cids: Vec<ConnectionId> = old.handed_over.ids.keys().copied().collect();
        assert!(cids.len() >= 3, "two CIDs and the original DCID");

        // A datagram sent before the client's packets were redirected.
        let sid = c.open_bidi().unwrap();
        c.write(sid, b"straggler").unwrap();
        let straggler = c.pop_datagram();
        for from in [ca, observer] {
            old.recv(from, EcnCodepoint::NotEct, &straggler).unwrap();
            for cid in &cids {
                old.recv(from, EcnCodepoint::NotEct, &short_header_for(cid))
                    .unwrap();
            }
            let copy = client_with_dcid(&cert, &DCID).pop_datagram();
            old.recv(from, EcnCodepoint::NotEct, &copy).unwrap();
        }
        assert!(old.pending.is_empty(), "no stateless reset");
        assert_eq!(old.connection_count(), 1, "and no second connection");
        assert!(old.poll_transmit().is_none());
        let unknown = ConnectionId::from_slice(&[0xEE; 8]).unwrap();
        old.recv(observer, EcnCodepoint::NotEct, &short_header_for(&unknown))
            .unwrap();
        assert_eq!(old.pending.len(), 1, "other unknown IDs still draw one");

        // The straggler is good at the importer.
        new.import_connection(state.as_bytes()).unwrap();
        new.recv(ca, EcnCodepoint::NotEct, &straggler).unwrap();
        let (_, conn) = new.connections_mut().next().unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = conn.read(sid, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"straggler");

        // Handed back, the connection is routed here again.
        let state = export_from(&mut new, &mut c, ca, &DCID);
        assert_eq!(old.import_connection(state.as_bytes()).unwrap(), DCID);
        assert!(old.handed_over.ids.is_empty() && old.handed_over.order.is_empty());
        old.pending.clear();
        let id = *old.conns.keys().next().unwrap();
        old.remove_conn(id);
        assert_still_served(&mut old, &mut c, ca, b"back");
    }

    /// The exporter's memory of handed-over IDs is bounded.
    #[test]
    fn handed_over_connection_ids_are_bounded() {
        let mut h = HandedOver::default();
        let cid = |i: usize| ConnectionId::from_slice(&(i as u64).to_be_bytes()).unwrap();
        for i in 0..MAX_HANDED_OVER_CIDS {
            h.insert(cid(i));
        }
        // Seen again: no longer the oldest.
        h.insert(cid(0));
        assert!(h.contains(&cid(1)));
        h.insert(cid(MAX_HANDED_OVER_CIDS));
        assert!(!h.contains(&cid(1)) && h.contains(&cid(0)) && h.contains(&cid(2)));
        assert_eq!(h.ids.len(), MAX_HANDED_OVER_CIDS);
        assert_eq!(h.order.len(), MAX_HANDED_OVER_CIDS);
    }

    /// Two clients sharing one `QuicServer` both complete the handshake (routed
    /// by Connection ID) and their stream data is delivered to the right
    /// connection — exercising demux, multi-connection acceptance, and routing.
    #[test]
    fn two_clients_multiplexed_with_stream_data() {
        let (_, cert) = server_identity();
        let mut srv = server([0x11; 32]);
        let mut c1 = client(&cert);
        let mut c2 = client(&cert);
        let (a1, a2, sa) = (addr(40001), addr(40002), addr(443));

        // Streams can only be opened once the handshake has surfaced the
        // peer's transport parameters, so open them mid-drive on completion.
        let mut opened = false;
        for _ in 0..128 {
            if !opened && c1.is_handshake_complete() && c2.is_handshake_complete() {
                let s1 = c1.open_bidi().unwrap();
                c1.write(s1, b"hello-from-client-1").unwrap();
                c1.finish(s1).unwrap();
                let s2 = c2.open_bidi().unwrap();
                c2.write(s2, b"hello-from-client-2").unwrap();
                c2.finish(s2).unwrap();
                opened = true;
            }
            for (c, a) in [(&mut c1, a1), (&mut c2, a2)] {
                loop {
                    let d = c.pop_datagram();
                    if d.is_empty() {
                        break;
                    }
                    srv.recv(a, EcnCodepoint::NotEct, &d).unwrap();
                }
            }
            while let Some((to, _ecn, d)) = srv.poll_transmit() {
                if to == a1 {
                    let _ = c1.feed_datagram_from(sa, &d);
                } else if to == a2 {
                    let _ = c2.feed_datagram_from(sa, &d);
                }
            }
        }

        assert!(c1.is_handshake_complete(), "client 1 handshake");
        assert!(c2.is_handshake_complete(), "client 2 handshake");
        assert_eq!(srv.connection_count(), 2, "server hosts both connections");

        // Collect the stream payloads delivered across all server connections.
        let mut got: Vec<Vec<u8>> = Vec::new();
        for (_addr, conn) in srv.connections_mut() {
            let ids: Vec<_> = conn.readable_streams().collect();
            for sid in ids {
                let mut buf = [0u8; 256];
                let (n, _fin) = conn.read(sid, &mut buf).unwrap();
                if n > 0 {
                    got.push(buf[..n].to_vec());
                }
            }
        }
        assert!(
            got.iter().any(|p| p == b"hello-from-client-1"),
            "client 1 payload delivered"
        );
        assert!(
            got.iter().any(|p| p == b"hello-from-client-2"),
            "client 2 payload delivered"
        );
    }

    /// RFC 9000 §9 through the router: when a client's address changes the
    /// server follows it — replies are addressed to the new address and the
    /// routing table moves with them — but *only* on an authenticated
    /// non-probing packet. A forged datagram claiming the same source must
    /// not redirect the connection's output.
    #[test]
    fn router_follows_client_migration_but_not_a_forged_source() {
        let (_, cert) = server_identity();
        let mut srv = server([0x44; 32]);
        let mut c = client(&cert);
        let (a_old, a_new, a_forged, sa) = (addr(41001), addr(41002), addr(41003), addr(443));

        for _ in 0..64 {
            loop {
                let d = c.pop_datagram();
                if d.is_empty() {
                    break;
                }
                srv.recv(a_old, EcnCodepoint::NotEct, &d).unwrap();
            }
            while let Some((to, _ecn, d)) = srv.poll_transmit() {
                assert_eq!(to, a_old, "pre-migration replies go to the old address");
                let _ = c.feed_datagram_from(sa, &d);
            }
            let server_done = srv
                .connections_mut()
                .next()
                .is_some_and(|(_, conn)| conn.is_handshake_complete());
            if c.is_handshake_complete() && server_done {
                break;
            }
        }
        assert!(c.is_handshake_complete());
        assert!(
            srv.connections_mut()
                .next()
                .is_some_and(|(_, conn)| conn.is_handshake_complete()),
            "server handshake complete — §9 forbids migrating before that"
        );

        // A datagram carrying the connection's real CID — which any observer
        // can read off the wire — but a payload that fails AEAD. It routes to
        // the connection, and must not redirect it.
        let cid = srv
            .connections_mut()
            .next()
            .expect("hosted connection")
            .1
            .local_cid_snapshot()[0];
        let mut forged = alloc::vec![0x40u8];
        forged.extend_from_slice(cid.as_slice());
        forged.extend_from_slice(&[0x5a; 64]);
        srv.recv(a_forged, EcnCodepoint::NotEct, &forged).unwrap();
        while let Some((to, _ecn, _d)) = srv.poll_transmit() {
            assert_ne!(
                to, a_forged,
                "an unauthenticated datagram must not redirect"
            );
        }
        assert_eq!(
            srv.connections_mut().next().unwrap().1.peer_address(),
            Some(a_old),
            "the connection stays on the address that authenticated"
        );

        // A genuine packet delivered from the new address migrates the
        // connection; every subsequent reply is addressed there.
        let sid = c.open_bidi().unwrap();
        c.write(sid, b"moved").unwrap();
        let d = c.pop_datagram();
        assert!(!d.is_empty());
        srv.recv(a_new, EcnCodepoint::NotEct, &d).unwrap();

        let (to, _ecn, probe) = srv.poll_transmit().expect("path challenge");
        assert_eq!(to, a_new, "§9.3: replies follow the peer immediately");
        // Complete the validation so the connection leaves the migrating state.
        c.feed_datagram_from(sa, &probe).unwrap();
        loop {
            let d = c.pop_datagram();
            if d.is_empty() {
                break;
            }
            srv.recv(a_new, EcnCodepoint::NotEct, &d).unwrap();
        }
        let (_, conn) = srv.connections_mut().next().expect("the hosted connection");
        assert_eq!(conn.peer_address(), Some(a_new));
        assert!(
            !conn.is_migrating(),
            "PATH_RESPONSE completed the migration"
        );
    }

    /// A long-header packet carrying an unsupported version draws a Version
    /// Negotiation packet (RFC 9000 §6.1): version field 0, CIDs swapped, the
    /// supported-versions list contains QUIC v1.
    #[test]
    fn version_negotiation_for_unsupported_version() {
        let mut srv = server([0x22; 32]);
        // Hand-crafted long header: form+fixed bits, a GREASE version, an
        // 8-byte DCID and 4-byte SCID, then filler.
        let dcid = [0xA1u8; 8];
        let scid = [0xB2u8; 4];
        let mut pkt = alloc::vec![0xC0u8];
        pkt.extend_from_slice(&0x1a2a_3a4au32.to_be_bytes()); // unsupported version
        pkt.push(dcid.len() as u8);
        pkt.extend_from_slice(&dcid);
        pkt.push(scid.len() as u8);
        pkt.extend_from_slice(&scid);
        // RFC 9000 §14.1 — a server only answers datagrams of at least 1200
        // bytes, so pad the filler out to a realistic size.
        pkt.extend_from_slice(&[0u8; 1200]);

        assert_eq!(srv.version_negotiations_sent(), 0);
        srv.recv(addr(50001), EcnCodepoint::NotEct, &pkt).unwrap();
        assert_eq!(srv.version_negotiations_sent(), 1);
        let (to, _ecn, vn) = srv.poll_transmit().expect("a Version Negotiation reply");
        assert_eq!(to, addr(50001));
        // VN: long header, version field == 0.
        assert!(vn[0] & 0x80 != 0);
        assert_eq!(&vn[1..5], &[0, 0, 0, 0]);
        // CIDs are swapped: VN.dcid == incoming scid, VN.scid == incoming dcid.
        assert_eq!(vn[5] as usize, scid.len());
        assert_eq!(&vn[6..6 + scid.len()], &scid);
        let scid_len_pos = 6 + scid.len();
        assert_eq!(vn[scid_len_pos] as usize, dcid.len());
        let echoed_dcid = &vn[scid_len_pos + 1..scid_len_pos + 1 + dcid.len()];
        assert_eq!(echoed_dcid, &dcid);
        // The supported-versions list (the trailing 4-byte words) includes v1.
        let versions = &vn[scid_len_pos + 1 + dcid.len()..];
        assert!(
            versions
                .chunks_exact(4)
                .any(|w| u32::from_be_bytes([w[0], w[1], w[2], w[3]]) == QUIC_V1),
            "VN advertises QUIC v1"
        );
    }

    const RETRY_RESET_KEY: [u8; 32] = [0x61; 32];

    /// A router whose connections require a Retry (RFC 9000 §8.1.2), on a
    /// host-supplied clock.
    fn retry_server() -> QuicServer {
        let mut srv = clockless_retry_server();
        srv.set_now_secs(1_000);
        srv
    }

    /// The same, from a host that supplies no clock.
    fn clockless_retry_server() -> QuicServer {
        QuicServer::with_reset_key(RETRY_RESET_KEY, || {
            Ok(QuicConfig {
                tls: server_identity().0,
                transport_params: tp(),
                require_retry: true,
                retry_secret: Some([0x62; 32].into()),
                ..QuicConfig::default()
            })
        })
        .expect("server build")
    }

    /// Sends the client's first Initial and hands it the Retry that comes
    /// back. Returns the Retry packet's Source Connection ID.
    fn exchange_retry(
        srv: &mut QuicServer,
        c: &mut QuicConnection,
        ca: SocketAddr,
    ) -> ConnectionId {
        let first = c.pop_datagram();
        srv.recv(ca, EcnCodepoint::NotEct, &first).unwrap();
        let (to, _, retry) = srv.poll_transmit().expect("a Retry");
        assert_eq!(to, ca);
        assert_eq!(retry[0] & 0xb0, 0xb0, "long header, type Retry");
        assert!(srv.poll_transmit().is_none());
        let (_, _, scid) = parse_long_invariant(&retry).expect("long header");
        let retry_scid = ConnectionId::from_slice(scid).unwrap();
        c.feed_datagram_from(addr(443), &retry).unwrap();
        assert!(c.retry_used());
        retry_scid
    }

    /// Without a clock from the host the router reads the system's, so
    /// `require_retry` is enforced and tokens age against real time. It used
    /// to stay at the "no clock" value, which silently turned Retry off.
    #[test]
    fn retry_tokens_use_the_system_clock_by_default() {
        let (_, cert) = server_identity();
        let mut srv = clockless_retry_server();
        let mut c = client(&cert);
        let ca = addr(43500);
        let before = unix_now_secs();
        let scid = exchange_retry(&mut srv, &mut c, ca);
        assert!((before..=unix_now_secs()).contains(&srv.now_secs));

        // Tokens minted at a given time, presented to the router now.
        let mut redeem = |minted_at: u64| {
            let token = crate::quic::retry::mint(
                &[0x62; 32],
                &crate::quic::retry::encode_addr(&ca),
                &[0x11; 8],
                scid.as_slice(),
                QUIC_V1,
                minted_at,
            );
            // The clock is read for this datagram, not kept from the last.
            srv.now_secs = minted_at;
            srv.recv(ca, EcnCodepoint::NotEct, &initial_with_token(&scid, &token))
                .unwrap();
            assert!(srv.now_secs >= before);
            srv.conns[&0].conn.is_address_validated()
        };
        assert!(!redeem(before - 60), "a minute old: expired");
        assert!(redeem(unix_now_secs()), "fresh");

        // And a whole handshake works with nothing configured.
        let mut srv = clockless_retry_server();
        let mut c = client(&cert);
        drive_router(&mut srv, &mut c, ca);
        assert!(c.retry_used());
    }

    /// A clock the host supplied is used as is, however far it is from the
    /// system's, until the host sets another value or hands it back.
    #[test]
    fn host_supplied_retry_clock_is_never_overridden() {
        let (_, cert) = server_identity();
        let mut srv = retry_server(); // at 1_000
        let mut c = client(&cert);
        let ca = addr(43510);
        // Minted at 1_000 and redeemed at 1_000: under the system clock the
        // token would be decades old.
        exchange_retry(&mut srv, &mut c, ca);
        drive_router(&mut srv, &mut c, ca);
        assert!(c.is_handshake_complete() && c.retry_used());
        assert_eq!(srv.now_secs, 1_000);

        // The host's clock is also the one that expires tokens.
        let mut srv = retry_server();
        let mut c = client(&cert);
        exchange_retry(&mut srv, &mut c, ca);
        srv.set_now_secs(1_000 + crate::quic::retry::MAX_TOKEN_AGE_SECS + 1);
        srv.recv(ca, EcnCodepoint::NotEct, &c.pop_datagram())
            .unwrap();
        assert!(srv.poll_transmit().is_none(), "expired token, no answer");

        // 0 gives the clock back to the router.
        srv.set_now_secs(0);
        srv.recv(ca, EcnCodepoint::NotEct, &client(&cert).pop_datagram())
            .unwrap();
        assert!(srv.now_secs > 1_000_000_000);
    }

    /// A 1200-byte datagram holding an Initial for `dcid` with `token` and
    /// an undecryptable payload: enough to reach the token check.
    fn initial_with_token(dcid: &ConnectionId, token: &[u8]) -> Vec<u8> {
        let payload = MIN_INITIAL_DATAGRAM;
        let (mut pkt, _) = crate::quic::pkt::build_long_header(
            LongType::Initial,
            QuicVersion::V1,
            dcid.as_slice(),
            &[0x22; 8],
            token,
            0,
            1,
            payload as u64 + 1,
        );
        pkt.resize(pkt.len() + payload, 0x33);
        pkt
    }

    /// A 1-RTT-shaped datagram addressed to `dcid`.
    fn short_header_for(dcid: &ConnectionId) -> Vec<u8> {
        let mut pkt = alloc::vec![0x42u8];
        pkt.extend_from_slice(dcid.as_slice());
        pkt.extend_from_slice(&[0u8; 40]);
        pkt
    }

    /// Every stateless-reset token `c` would act on (RFC 9000 §10.3.1).
    fn client_reset_tokens(c: &QuicConnection) -> Vec<[u8; 16]> {
        let tokens = c.peer_reset_tokens_for_test();
        assert!(!tokens.is_empty(), "the client holds the seq-0 token");
        tokens
    }

    /// The trailing 16 bytes of every queued connection-less datagram — the
    /// token of each stateless reset the router is about to send.
    fn queued_reset_tails(srv: &QuicServer) -> Vec<[u8; 16]> {
        srv.pending
            .iter()
            .map(|(_, _, d)| d[d.len() - 16..].try_into().unwrap())
            .collect()
    }

    /// A Retry puts its SCID on the wire in cleartext, and until the retried
    /// Initial is processed that CID is routed only for the client's own
    /// address. A short-header packet carrying it from anywhere else used to
    /// miss every routing table and draw a stateless reset whose token was
    /// `HMAC(reset_key, retry_scid)` — which, because the server adopted the
    /// Retry SCID as its connection ID, was the seq-0 reset token of the
    /// connection about to be established. One observed Retry and one probe
    /// bought the ability to kill that connection later.
    ///
    /// The Retry SCID is no longer a connection ID at all, and no reset is
    /// issued for a CID a pending handshake is using.
    #[test]
    fn retry_scid_reset_token_never_resets_the_connection() {
        let (_, cert) = server_identity();
        let mut srv = retry_server();
        let mut c = client(&cert);
        let (ca, attacker) = (addr(43100), addr(43666));
        let retry_scid = exchange_retry(&mut srv, &mut c, ca);
        let leaked = stateless_reset_token(&RETRY_RESET_KEY, &retry_scid);
        let probe = short_header_for(&retry_scid);

        // The race: the observer probes before the retried Initial arrives.
        srv.recv(attacker, EcnCodepoint::NotEct, &probe).unwrap();
        assert!(
            srv.pending.is_empty(),
            "no reset for a CID a pending handshake is routed by"
        );

        drive_router(&mut srv, &mut c, ca);
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        assert!(conn.is_handshake_complete() && conn.retry_used());
        assert!(
            !conn.local_cid_snapshot().contains(&retry_scid),
            "the Retry SCID is not a connection ID of the server"
        );
        // Whatever the router says about that CID from now on (it is a CID
        // nobody uses once the handshake is done) resets nothing.
        srv.recv(attacker, EcnCodepoint::NotEct, &probe).unwrap();
        let held = client_reset_tokens(&c);
        assert!(!held.contains(&leaked));
        for tail in queued_reset_tails(&srv) {
            assert!(
                !held.contains(&tail),
                "a queued reset carries a token the client would act on"
            );
        }
    }

    /// QUIC-2 — a peer that validates its address (here: by returning a
    /// Retry token) but never completes the handshake is no longer half-open,
    /// so the [`HALF_OPEN_TIMEOUT`] reaper used to skip it, and any
    /// authenticated packet it sent kept the idle timer alive: it held its
    /// slot indefinitely. It is now dropped at [`HANDSHAKE_TIMEOUT`], even
    /// when the idle timeout is far longer.
    #[test]
    fn validated_but_stalled_handshake_is_reaped() {
        let (_, cert) = server_identity();
        let long_idle = || TransportParameters {
            max_idle_timeout_ms: Some(600_000),
            ..tp()
        };
        let mut srv = QuicServer::with_reset_key(RETRY_RESET_KEY, move || {
            Ok(QuicConfig {
                tls: server_identity().0,
                transport_params: long_idle(),
                require_retry: true,
                retry_secret: Some([0x62; 32].into()),
                ..QuicConfig::default()
            })
        })
        .expect("server build");
        srv.set_now_secs(1_000);
        let mut c = QuicConnection::client(
            QuicConfig {
                tls: client_config(&cert),
                transport_params: long_idle(),
                ..QuicConfig::default()
            },
            "loopback.example",
        )
        .expect("client build");
        let ca = addr(43300);
        exchange_retry(&mut srv, &mut c, ca);
        // The token-bearing Initial validates the address; the server's
        // reply is dropped, so the handshake never progresses further.
        let retried = c.pop_datagram();
        srv.recv(ca, EcnCodepoint::NotEct, &retried).unwrap();
        while srv.poll_transmit().is_some() {}
        assert_eq!(srv.connection_count(), 1);
        {
            let h = srv.conns.values().next().unwrap();
            assert!(h.conn.is_address_validated());
            assert!(!h.conn.is_handshake_complete());
        }
        assert_eq!(srv.half_open_count(), 0, "validated: not half-open");
        // The router asks to be woken no later than the handshake deadline.
        assert!(srv.next_timeout().is_some_and(|t| t <= HANDSHAKE_TIMEOUT));

        // Past the half-open deadline but inside the handshake one: kept.
        let rewind = |srv: &mut QuicServer, by: Duration| {
            let at = Instant::now() - by;
            for h in srv.conns.values_mut() {
                h.conn.set_start_for_test(at);
            }
        };
        rewind(&mut srv, HALF_OPEN_TIMEOUT + Duration::from_secs(1));
        srv.on_timeout();
        assert_eq!(srv.connection_count(), 1);

        // Past the handshake deadline (still well inside the 600 s idle
        // timeout): dropped, with its routes.
        rewind(&mut srv, HANDSHAKE_TIMEOUT + Duration::from_secs(1));
        srv.on_timeout();
        assert_eq!(srv.connection_count(), 0);
        assert!(srv.by_cid.is_empty() && srv.by_initial.is_empty());
        srv.assert_tables_consistent(None);
    }

    /// The same race when the half-open connection that sent the Retry is
    /// gone before the retried Initial arrives (evicted, or reaped on the
    /// half-open timer): nothing routes the Retry SCID any more, so the probe
    /// does draw a reset. A new connection then accepts the token-bearing
    /// Initial — and must not answer to the CID that reset was derived from.
    #[test]
    fn retry_scid_reset_after_eviction_never_resets_the_connection() {
        let (_, cert) = server_identity();
        let mut srv = retry_server();
        let mut c = client(&cert);
        let (ca, attacker) = (addr(43200), addr(43777));
        let retry_scid = exchange_retry(&mut srv, &mut c, ca);
        let ids: Vec<u64> = srv.conns.keys().copied().collect();
        for id in ids {
            srv.remove_conn(id);
        }
        assert!(srv.by_initial.is_empty() && srv.initial_cid_refs.is_empty());

        srv.recv(
            attacker,
            EcnCodepoint::NotEct,
            &short_header_for(&retry_scid),
        )
        .unwrap();
        let leaked = queued_reset_tails(&srv);
        assert_eq!(
            leaked,
            [stateless_reset_token(&RETRY_RESET_KEY, &retry_scid)],
            "an unknown CID draws its derivable reset"
        );
        while srv.poll_transmit().is_some() {}

        drive_router(&mut srv, &mut c, ca);
        assert_eq!(srv.connection_count(), 1);
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        assert!(conn.is_handshake_complete() && conn.retry_used());
        assert!(!conn.local_cid_snapshot().contains(&retry_scid));
        assert!(
            !client_reset_tokens(&c).contains(&leaked[0]),
            "the token leaked for the Retry SCID resets the new connection"
        );
    }

    /// RFC 9000 §7.2 — after a Retry the client addresses (and keys) its
    /// Initials by the Retry SCID until the server's first packet tells it
    /// the server's real SCID. Both must keep working when packets are lost:
    /// a retried Initial that never arrived, and one retransmitted because
    /// the server's answer to it was lost.
    #[test]
    fn retry_handshake_survives_loss_of_the_retried_initial() {
        let (_, cert) = server_identity();
        let mut srv = retry_server();
        let mut c = client(&cert);
        let ca = addr(43300);
        let retry_scid = exchange_retry(&mut srv, &mut c, ca);

        // The retried Initial is lost on the way to the server.
        let lost = c.pop_datagram();
        assert_eq!(&lost[6..6 + retry_scid.len()], retry_scid.as_slice());
        while !c.pop_datagram().is_empty() {}
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        assert!(
            conn.local_cid_snapshot().is_empty(),
            "nothing committed yet"
        );

        // The client's PTO sends it again; this one arrives, but the
        // server's whole answer is lost.
        let deadline = c.next_timeout().expect("PTO armed");
        c.on_timeout(deadline);
        let again = c.pop_datagram();
        assert_eq!(again[0] & 0xb0, 0x80, "an Initial");
        assert_eq!(&again[6..6 + retry_scid.len()], retry_scid.as_slice());
        srv.recv(ca, EcnCodepoint::NotEct, &again).unwrap();
        while !c.pop_datagram().is_empty() {}
        let mut answered = false;
        while srv.poll_transmit().is_some() {
            answered = true;
        }
        assert!(answered, "the server answers the retried Initial");
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        let local = conn.local_cid_snapshot();
        assert!(!local.is_empty() && !local.contains(&retry_scid));

        // The client, having heard nothing, still addresses the Retry SCID.
        // Its retransmission must reach the same connection.
        let deadline = c.next_timeout().expect("PTO armed");
        c.on_timeout(deadline);
        let third = c.pop_datagram();
        assert_eq!(&third[6..6 + retry_scid.len()], retry_scid.as_slice());
        srv.recv(ca, EcnCodepoint::NotEct, &third).unwrap();
        assert_eq!(srv.connection_count(), 1, "routed, not accepted anew");
        assert!(srv.pending.is_empty());

        // From here on nothing is lost. Fire the timers of whichever side is
        // waiting on one until the handshake is through.
        let sa = addr(443);
        for _ in 0..64 {
            let mut moved = false;
            loop {
                let d = c.pop_datagram();
                if d.is_empty() {
                    break;
                }
                moved = true;
                srv.recv(ca, EcnCodepoint::NotEct, &d).unwrap();
            }
            while let Some((_, _, d)) = srv.poll_transmit() {
                moved = true;
                c.feed_datagram_from(sa, &d).unwrap();
            }
            let server_done = srv
                .connections_mut()
                .next()
                .is_some_and(|(_, conn)| conn.is_handshake_complete());
            if c.is_handshake_complete() && server_done {
                break;
            }
            if !moved {
                if let Some(t) = c.next_timeout() {
                    c.on_timeout(t);
                }
                for (_, conn) in srv.connections_mut() {
                    if let Some(t) = conn.next_timeout() {
                        conn.on_timeout(t);
                    }
                }
            }
        }
        assert!(c.is_handshake_complete(), "handshake completes after loss");
        assert_eq!(srv.connection_count(), 1);
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        assert!(conn.is_handshake_complete());
        let server_scid = conn.cid_pair_for_test().1;
        assert_eq!(c.cid_pair_for_test().0, server_scid);
        assert_ne!(server_scid, retry_scid);
    }

    /// `poll_transmit` used to walk the connection table from the start for
    /// every datagram it returned, so draining a burst cost (datagrams ×
    /// connections) polls. It resumes where it stopped: one lap to collect
    /// everything, one more to find nothing left — and it still asks every
    /// connection before reporting that there is nothing to send.
    #[test]
    fn poll_transmit_resumes_instead_of_rescanning() {
        const N: u64 = 48;
        let (_, cert) = server_identity();
        let mut srv = server([0x71; 32]);
        let mut first_client = None;
        for i in 0..N {
            let mut c = client(&cert);
            let dg = c.pop_datagram();
            srv.recv(addr(44000 + i as u16), EcnCodepoint::NotEct, &dg)
                .unwrap();
            first_client.get_or_insert(c);
        }
        let mut first_client = first_client.unwrap();
        assert_eq!(srv.connection_count() as u64, N);
        // Start somewhere in the middle of the table, as after earlier use.
        srv.tx_cursor = srv.next_id / 2;
        srv.tx_polls = 0;
        let mut datagrams = 0u64;
        let mut served = std::collections::HashSet::new();
        while let Some((to, _, d)) = srv.poll_transmit() {
            datagrams += 1;
            served.insert(to);
            if to == addr(44000) {
                first_client.feed_datagram_from(addr(443), &d).unwrap();
            }
        }
        assert_eq!(served.len() as u64, N, "every connection sent its flight");
        assert!(datagrams >= N);
        assert!(
            srv.tx_polls <= datagrams + 3 * N,
            "{} polls for {datagrams} datagrams over {N} connections",
            srv.tx_polls
        );
        // Nothing is skipped: a connection behind the cursor that gains
        // something to send is found by the very next call.
        let first = *srv.conns.keys().next().unwrap();
        assert!(srv.tx_cursor > first);
        loop {
            let d = first_client.pop_datagram();
            if d.is_empty() {
                break;
            }
            srv.recv(addr(44000), EcnCodepoint::NotEct, &d).unwrap();
        }
        let (to, _, _) = srv.poll_transmit().expect("the server's reply");
        assert_eq!(to, addr(44000));
        assert_eq!(srv.tx_cursor, first);
    }

    /// The half-open budget is checked on every unrecognised Initial. It
    /// used to recount (and, at the limit, search) the whole connection
    /// table each time; it now reads a running count and evicts from a
    /// queue. The count must track the truth through accepts, validation,
    /// eviction, reaping and removal, and the queue must stay bounded.
    #[test]
    fn half_open_count_tracks_without_recounting() {
        let (_, cert) = server_identity();
        let mut srv = server([0x72; 32]);
        srv.set_max_half_open(4);
        let check = |srv: &QuicServer| {
            srv.assert_tables_consistent(None);
            assert_eq!(srv.half_open, srv.half_open_count());
            assert!(srv.half_open <= srv.max_half_open());
            assert!(srv.half_open_order.len() <= 2 * srv.half_open + 65);
        };

        // One client completes its handshake: it stops counting.
        let (ca, sa) = (addr(45000), addr(443));
        let mut c = client(&cert);
        drive_router(&mut srv, &mut c, ca);
        check(&srv);
        assert_eq!(srv.half_open, 0);
        let established = *srv.conns.keys().next().unwrap();

        // A long flood of spoofed Initials: the count sits at the budget,
        // the oldest half-open connection makes way each time, the
        // established one is never touched.
        for i in 0..300u16 {
            let mut spoof = client(&cert);
            let dg = spoof.pop_datagram();
            srv.recv(addr(46000 + i), EcnCodepoint::NotEct, &dg)
                .unwrap();
            while srv.poll_transmit().is_some() {}
            check(&srv);
            assert_eq!(srv.half_open, (i as usize + 1).min(4));
            let oldest_half_open = srv
                .conns
                .iter()
                .find(|(_, h)| h.half_open)
                .map(|(&id, _)| id)
                .unwrap();
            assert_eq!(
                oldest_half_open,
                established + (i as u64 + 1).saturating_sub(3).max(1),
                "eviction is oldest-first"
            );
        }
        assert!(srv.conns.contains_key(&established));
        assert_eq!(srv.connection_count(), 5);

        // A half-open connection the host validates behind the router's
        // back is not evicted in place of a genuinely half-open one, and
        // the count catches up.
        let ids: Vec<u64> = srv
            .conns
            .keys()
            .copied()
            .filter(|&i| i != established)
            .collect();
        let mut c2 = client(&cert);
        let first = c2.pop_datagram();
        srv.recv(addr(47000), EcnCodepoint::NotEct, &first).unwrap();
        check(&srv);
        let newest = *srv.conns.keys().next_back().unwrap();
        assert!(!srv.conns.contains_key(&ids[0]), "the oldest made way");
        // Finish that handshake by feeding the connection directly.
        for _ in 0..16 {
            let conn = &mut srv.conns.get_mut(&newest).unwrap().conn;
            loop {
                let d = conn.pop_datagram();
                if d.is_empty() {
                    break;
                }
                c2.feed_datagram_from(sa, &d).unwrap();
            }
            loop {
                let d = c2.pop_datagram();
                if d.is_empty() {
                    break;
                }
                conn.feed_datagram_from(addr(47000), &d).unwrap();
            }
            if conn.is_handshake_complete() {
                break;
            }
        }
        assert!(srv.conns[&newest].conn.is_handshake_complete());
        // The router has not noticed yet: its count errs on the high side
        // (it would evict a little early, never admit too many) until the
        // next timer pass brings it back in line.
        assert_eq!(srv.half_open, 4);
        assert_eq!(srv.half_open_count(), 3);
        srv.on_timeout();
        check(&srv);
        assert_eq!(srv.half_open, 3);
        // So the next arrival needs no eviction.
        let before: Vec<u64> = srv.conns.keys().copied().collect();
        let mut spoof = client(&cert);
        let dg = spoof.pop_datagram();
        srv.recv(addr(47001), EcnCodepoint::NotEct, &dg).unwrap();
        check(&srv);
        assert!(before.iter().all(|id| srv.conns.contains_key(id)));
        assert_eq!(srv.half_open, 4);

        // The half-open timer reaps them all; the count returns to zero.
        let past = Instant::now() - Duration::from_secs(11);
        for h in srv.conns.values_mut().filter(|h| h.half_open) {
            h.conn.set_start_for_test(past);
        }
        srv.on_timeout();
        check(&srv);
        assert_eq!(srv.half_open, 0);
        assert_eq!(srv.connection_count(), 2);

        // With a budget of zero nothing unvalidated is ever accepted.
        srv.set_max_half_open(0);
        let mut spoof = client(&cert);
        let dg = spoof.pop_datagram();
        srv.recv(addr(47002), EcnCodepoint::NotEct, &dg).unwrap();
        check(&srv);
        assert_eq!(srv.connection_count(), 2);
    }

    /// A short-header (1-RTT-shaped) packet for a Connection ID the server has
    /// no state for draws a stateless reset (RFC 9000 §10.3): short-header form,
    /// at least 21 bytes, shorter than the trigger, and ending in the token
    /// derived from the server's reset key and that CID — exactly what a peer
    /// holding the CID would recognise.
    #[test]
    fn stateless_reset_for_unknown_short_header() {
        const KEY: [u8; 32] = [0x33; 32];
        let mut srv = server(KEY);
        let unknown = crate::quic::cid::ConnectionId::from_slice(&[0xCDu8; 8]).unwrap();
        // Short header: fixed bit set, then the 8-byte DCID, then filler.
        let mut pkt = alloc::vec![0x42u8];
        pkt.extend_from_slice(unknown.as_slice());
        pkt.extend_from_slice(&[0u8; 40]);
        let trigger_len = pkt.len();

        srv.recv(addr(60001), EcnCodepoint::NotEct, &pkt).unwrap();
        let (to, _ecn, reset) = srv.poll_transmit().expect("a stateless reset reply");
        assert_eq!(to, addr(60001));
        assert!(reset.len() >= MIN_STATELESS_RESET_LEN, "reset >= 21 bytes");
        assert!(reset.len() < trigger_len, "reset shorter than the trigger");
        assert_eq!(reset[0] & 0xc0, 0x40, "short-header form (0b01xxxxxx)");
        let token = &reset[reset.len() - 16..];
        let expected = stateless_reset_token(&KEY, &unknown);
        assert_eq!(
            token, &expected,
            "reset carries the derivable token for the CID"
        );
    }

    /// A QUIC-LB style generator: one routing byte, then random bytes.
    struct PrefixGen {
        prefix: u8,
        len: usize,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl PrefixGen {
        fn new(prefix: u8, len: usize) -> alloc::sync::Arc<Self> {
            alloc::sync::Arc::new(Self {
                prefix,
                len,
                calls: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn issued(&self, cid: &[u8]) -> bool {
            cid.len() == self.len && cid[0] == self.prefix
        }
    }

    impl ConnectionIdGenerator for PrefixGen {
        fn cid_len(&self) -> usize {
            self.len
        }

        fn generate(&self, out: &mut [u8]) {
            assert_eq!(out.len(), self.len, "the engine sizes the buffer");
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            out[0] = self.prefix;
            OsRng.fill_bytes(&mut out[1..]);
        }
    }

    /// A generator that breaks its contract on demand: it hands out the
    /// queued CIDs first, whatever they collide with, then random ones.
    #[derive(Default)]
    struct ScriptedGen(std::sync::Mutex<VecDeque<[u8; 8]>>);

    impl ScriptedGen {
        fn queue(&self, cids: &[[u8; 8]]) {
            self.0.lock().unwrap().extend(cids);
        }
    }

    impl ConnectionIdGenerator for ScriptedGen {
        fn cid_len(&self) -> usize {
            8
        }

        fn generate(&self, out: &mut [u8]) {
            match self.0.lock().unwrap().pop_front() {
                Some(cid) => out.copy_from_slice(&cid),
                None => OsRng.fill_bytes(out),
            }
        }
    }

    /// A CID minted twice used to move its route to the connection that got
    /// it last; once that one retired it the CID was routed nowhere, although
    /// the first connection still answered to it, and a probe naming it drew
    /// that connection's live stateless-reset token. The route now stays with
    /// the first connection, and is dropped only when nobody lists the CID.
    #[test]
    fn a_duplicate_cid_never_takes_or_drops_another_connections_route() {
        const SPARE: [u8; 8] = [0xA1; 8];
        let (_, cert) = server_identity();
        let mut srv = server([0x39; 32]);
        let cids = alloc::sync::Arc::new(ScriptedGen::default());
        srv.set_connection_id_generator(cids.clone()).unwrap();
        let spare = ConnectionId::from_slice(&SPARE).unwrap();
        // Each connection mints its handshake CID, then one spare.
        let connect = |srv: &mut QuicServer, n: u8, port: u16| {
            cids.queue(&[[0xA0 + 0x10 * n; 8], SPARE]);
            let mut c = client(&cert);
            drive_router(srv, &mut c, addr(port));
            assert!(c.switch_connection_id().is_ok(), "it was given the spare");
            (c, *srv.conns.keys().next_back().unwrap())
        };
        let retire_spare = |srv: &mut QuicServer, id: u64| {
            let h = srv.conns.get_mut(&id).unwrap();
            h.conn.retire_local_cid_for_test(1);
            let from = h.addr;
            srv.feed(id, from, EcnCodepoint::NotEct, &[]);
            srv.assert_tables_consistent(None);
        };
        let probe = |srv: &mut QuicServer| {
            srv.recv(addr(42766), EcnCodepoint::NotEct, &short_header_for(&spare))
                .unwrap();
            !srv.pending.is_empty()
        };

        let (_, first) = connect(&mut srv, 0, 42700);
        assert_eq!(srv.by_cid.get(&spare), Some(&first));
        let (_, second) = connect(&mut srv, 1, 42701);
        let (_, third) = connect(&mut srv, 2, 42702);
        let (_, fourth) = connect(&mut srv, 3, 42703);
        srv.assert_tables_consistent(None);
        assert_eq!(srv.by_cid.get(&spare), Some(&first), "first come");

        // A later holder retires it, another goes away: nothing changes.
        retire_spare(&mut srv, second);
        srv.remove_conn(third);
        assert_eq!(srv.by_cid.get(&spare), Some(&first));
        assert!(!probe(&mut srv), "the CID is still in use: no reset");

        // The owner lets go: the remaining holder takes the route over.
        retire_spare(&mut srv, first);
        assert_eq!(srv.by_cid.get(&spare), Some(&fourth));
        assert!(!probe(&mut srv));
        srv.remove_conn(fourth);
        assert!(!srv.by_cid.contains_key(&spare) && srv.cid_waiters.is_empty());
        assert!(probe(&mut srv), "nobody lists it any more");
    }

    /// A new connection whose handshake CID duplicates a live one could never
    /// be reached by it: every packet would be routed to the first owner. It
    /// is dropped unanswered, and the client's retransmission tries again.
    #[test]
    fn a_duplicate_handshake_cid_drops_the_new_connection() {
        const TAKEN: [u8; 8] = [0xB0; 8];
        let (_, cert) = server_identity();
        let mut srv = server([0x3a; 32]);
        let cids = alloc::sync::Arc::new(ScriptedGen::default());
        srv.set_connection_id_generator(cids.clone()).unwrap();
        let (ca, cb) = (addr(42800), addr(42801));
        cids.queue(&[TAKEN]);
        let mut a = client(&cert);
        drive_router(&mut srv, &mut a, ca);

        cids.queue(&[TAKEN]);
        let mut b = client(&cert);
        let initial = b.pop_datagram();
        srv.recv(cb, EcnCodepoint::NotEct, &initial).unwrap();
        assert_eq!(srv.connection_count(), 1);
        assert!(srv.poll_transmit().is_none());
        srv.assert_tables_consistent(None);

        srv.recv(cb, EcnCodepoint::NotEct, &initial).unwrap();
        drive_router(&mut srv, &mut b, cb);
        assert_still_served(&mut srv, &mut b, cb, b"b");
        assert_still_served(&mut srv, &mut a, ca, b"a");
    }

    /// #97 — with a [`ConnectionIdGenerator`] installed, every CID the server
    /// issues carries the generator's routing prefix and length: the SCID of
    /// its long-header packets (the handshake CID), and the spares it
    /// announces in NEW_CONNECTION_ID. Every datagram the client sends once
    /// it has heard from the server is addressed to such a CID — including
    /// after it rotates onto a spare — so a forwarder reading the shared
    /// socket can route them all with `peek_destination_cid`. The connection
    /// carries data both ways throughout.
    #[test]
    fn cid_generator_shapes_every_server_issued_cid() {
        let (_, cert) = server_identity();
        let cid_gen = PrefixGen::new(0xA5, 12);
        let mut srv = server([0x71; 32]);
        srv.set_connection_id_generator(cid_gen.clone()).unwrap();
        assert_eq!(srv.local_cid_len(), 12);
        let mut c = QuicConnection::client(
            QuicConfig {
                tls: client_config(&cert),
                transport_params: TransportParameters {
                    active_connection_id_limit: Some(4),
                    ..tp()
                },
                ..QuicConfig::default()
            },
            "loopback.example",
        )
        .expect("client build");
        let (ca, sa) = (addr(41500), addr(443));
        let cid_len = srv.local_cid_len();

        let mut heard_from_server = false;
        let mut handshake_cid: Option<Vec<u8>> = None;
        let mut sid = None;
        let mut echoed = Vec::new();
        let mut echo_fin = false;
        let mut server_rx = Vec::new();
        let mut server_done = false;
        for _ in 0..128 {
            c.expire_ack_delay();
            if c.is_handshake_complete() && sid.is_none() {
                let s = c.open_bidi().unwrap();
                c.write(s, b"ping").unwrap();
                c.finish(s).unwrap();
                sid = Some(s);
            }
            loop {
                let d = c.pop_datagram();
                if d.is_empty() {
                    break;
                }
                if heard_from_server {
                    let dcid = crate::quic::peek_destination_cid(&d, cid_len).unwrap();
                    assert!(cid_gen.issued(dcid), "client addresses a generated CID");
                }
                srv.recv(ca, EcnCodepoint::NotEct, &d).unwrap();
            }
            // The server application echoes the request once it is complete.
            for (_, conn) in srv.connections_mut() {
                let ids: Vec<_> = conn.readable_streams().collect();
                for s in ids {
                    let mut buf = [0u8; 64];
                    let (n, fin) = conn.read(s, &mut buf).unwrap();
                    server_rx.extend_from_slice(&buf[..n]);
                    if fin && !server_done {
                        conn.write(s, &server_rx).unwrap();
                        conn.finish(s).unwrap();
                        server_done = true;
                    }
                }
            }
            while let Some((_, _, d)) = srv.poll_transmit() {
                if d[0] & 0x80 != 0 {
                    let (_, _, scid) = parse_long_invariant(&d).expect("long header");
                    assert!(cid_gen.issued(scid), "server SCID is generated");
                    handshake_cid.get_or_insert_with(|| scid.to_vec());
                }
                heard_from_server = true;
                c.feed_datagram_from(sa, &d).unwrap();
            }
            if let Some(s) = sid {
                let mut buf = [0u8; 64];
                if let Ok((n, fin)) = c.read(s, &mut buf) {
                    echoed.extend_from_slice(&buf[..n]);
                    echo_fin |= fin;
                }
            }
            if echo_fin {
                break;
            }
        }
        assert!(c.is_handshake_complete(), "handshake must complete");
        assert_eq!(server_rx, b"ping");
        assert_eq!(echoed, b"ping", "the echo came back");
        let handshake_cid = handshake_cid.expect("the server sent a long header");

        // The handshake CID plus the NEW_CONNECTION_ID spares (the client
        // allows 4 active CIDs) all came from the generator.
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        let local = conn.local_cid_snapshot();
        assert!(local.len() >= 2, "spare CIDs were issued");
        for cid in &local {
            assert!(cid_gen.issued(cid.as_slice()), "{cid:?} is generated");
        }
        assert!(cid_gen.calls() >= local.len());

        // The client rotates onto a NEW_CONNECTION_ID-issued CID; the
        // forwarder still recognises it and the server still answers.
        c.switch_connection_id().expect("a spare CID");
        let s2 = c.open_bidi().unwrap();
        c.write(s2, b"rotated").unwrap();
        let d = c.pop_datagram();
        let dcid = crate::quic::peek_destination_cid(&d, cid_len)
            .unwrap()
            .to_vec();
        assert!(cid_gen.issued(&dcid));
        assert_ne!(
            dcid, handshake_cid,
            "the client moved off the handshake CID"
        );
        assert!(local.iter().any(|l| l.as_slice() == dcid.as_slice()));
        srv.recv(ca, EcnCodepoint::NotEct, &d).unwrap();
        assert!(srv.pending.is_empty(), "no stateless reset");
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        let mut buf = [0u8; 16];
        let (n, _) = conn.read(s2, &mut buf).expect("delivered");
        assert_eq!(&buf[..n], b"rotated");
    }

    /// #97 — a Retry's Source Connection ID (RFC 9000 §17.2.5), which the
    /// client then uses as the DCID of its retried Initial, also comes from
    /// the generator; the retried handshake completes.
    #[test]
    fn cid_generator_shapes_the_retry_scid() {
        let (_, cert) = server_identity();
        let cid_gen = PrefixGen::new(0x3C, 5);
        let mut srv = retry_server();
        srv.set_connection_id_generator(cid_gen.clone()).unwrap();
        let mut c = client(&cert);
        let ca = addr(41600);
        let retry_scid = exchange_retry(&mut srv, &mut c, ca);
        assert!(
            cid_gen.issued(retry_scid.as_slice()),
            "Retry SCID is generated"
        );
        // The retried Initial is addressed to it.
        let d = c.pop_datagram();
        assert_eq!(
            crate::quic::peek_destination_cid(&d, 5),
            Some(retry_scid.as_slice())
        );
        srv.recv(ca, EcnCodepoint::NotEct, &d).unwrap();
        drive_router(&mut srv, &mut c, ca);
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        for cid in conn.local_cid_snapshot() {
            assert!(cid_gen.issued(cid.as_slice()));
        }
    }

    /// RFC 9000 §17.2 — a generator length outside `1..=20` is refused by both
    /// the router and a standalone server connection; the boundaries pass.
    #[test]
    fn cid_generator_length_is_validated() {
        for bad in [0usize, 21, 255] {
            let mut srv = server([0x72; 32]);
            assert_eq!(
                srv.set_connection_id_generator(PrefixGen::new(1, bad)),
                Err(Error::IllegalParameter)
            );
            assert_eq!(srv.local_cid_len(), 8, "the default is untouched");
            let cfg = QuicConfig {
                tls: server_identity().0,
                transport_params: tp(),
                connection_id_generator: Some(PrefixGen::new(1, bad)),
                ..QuicConfig::default()
            };
            assert!(matches!(
                QuicConnection::server(cfg),
                Err(Error::IllegalParameter)
            ));
        }
        for good in [1usize, 20] {
            let mut srv = server([0x72; 32]);
            srv.set_connection_id_generator(PrefixGen::new(1, good))
                .unwrap();
            assert_eq!(srv.local_cid_len(), good);
            let cfg = QuicConfig {
                tls: server_identity().0,
                transport_params: tp(),
                connection_id_generator: Some(PrefixGen::new(1, good)),
                ..QuicConfig::default()
            };
            assert!(QuicConnection::server(cfg).is_ok());
        }
    }

    /// The router's short-header CID length cannot change under hosted
    /// connections, and a config whose own generator disagrees with the
    /// router's length is refused rather than hosted unroutably.
    #[test]
    fn cid_generator_length_stays_consistent_with_the_router() {
        let (_, cert) = server_identity();
        let mut srv = server([0x73; 32]);
        let mut c = client(&cert);
        drive_router(&mut srv, &mut c, addr(41700));
        assert_eq!(
            srv.set_connection_id_generator(PrefixGen::new(1, 8)),
            Err(Error::InappropriateState)
        );

        // No router generator (8-byte routing) but a 12-byte config one.
        let mut srv = QuicServer::new(|| {
            Ok(QuicConfig {
                tls: server_identity().0,
                transport_params: tp(),
                connection_id_generator: Some(PrefixGen::new(1, 12)),
                ..QuicConfig::default()
            })
        })
        .unwrap();
        let mut c = client(&cert);
        let d = c.pop_datagram();
        assert_eq!(
            srv.recv(addr(41701), EcnCodepoint::NotEct, &d),
            Err(Error::IllegalParameter)
        );
        assert_eq!(srv.connection_count(), 0);

        // The same length is accepted: the config's generator is used.
        let cid_gen = PrefixGen::new(0x99, 8);
        let g = cid_gen.clone();
        let mut srv = QuicServer::new(move || {
            Ok(QuicConfig {
                tls: server_identity().0,
                transport_params: tp(),
                connection_id_generator: Some(g.clone()),
                ..QuicConfig::default()
            })
        })
        .unwrap();
        let mut c = client(&cert);
        drive_router(&mut srv, &mut c, addr(41702));
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        for cid in conn.local_cid_snapshot() {
            assert!(cid_gen.issued(cid.as_slice()));
        }
    }

    /// Without a generator the server keeps issuing 8-byte CIDs.
    #[test]
    fn default_server_cids_are_eight_bytes() {
        let (_, cert) = server_identity();
        let mut srv = server([0x74; 32]);
        assert_eq!(srv.local_cid_len(), 8);
        let mut c = client(&cert);
        drive_router(&mut srv, &mut c, addr(41800));
        let (_, conn) = srv.connections_mut().next().expect("hosted");
        let local = conn.local_cid_snapshot();
        assert!(local.len() >= 2);
        assert!(local.iter().all(|c| c.len() == 8));
    }
}
