//! One room's network node: a libp2p swarm (its own identity, D19) carrying
//! cohort secure sessions (§10.3), chain sync (§10.4) and blob exchange (§10.5).

use crate::bao::{self, Assembler};
use crate::framing::{read_frame, recv_record, send_record, write_frame};
use crate::msg::Msg;
use cohort_proto::crypto;
use cohort_proto::peer::SignedPeerRecord;
use cohort_proto::entry::Entry;
use cohort_proto::session::{parse_reject, reject_msg, AcceptOutcome, Initiator, PeerClaim, RejectCode, Responder, Session};
use cohort_proto::types::{BlobId, EntryId};
use cohort_store::net_api::{NetIdentity, PeerAddrs};
use cohort_store::keystore::RoomPorts;
use cohort_store::Engine;
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::core::transport::ListenerId;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{behaviour::toggle::Toggle, dial_opts::DialOpts, ConnectionId, NetworkBehaviour, SwarmEvent};
use libp2p::{
    autonat, dcutr, identify, identity, mdns, noise, relay, tcp, upnp, yamux, Multiaddr, PeerId, Stream, StreamProtocol,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::time::timeout;

pub const SESSION_PROTOCOL: StreamProtocol = StreamProtocol::new("/cohort/1/session");
pub const DATA_PROTOCOL: StreamProtocol = StreamProtocol::new("/cohort/1/data");
/// Upper bound for one `entries` response (below the 4 MiB + 1 KiB record limit).
const MAX_RESPONSE: usize = 4_000_000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Blobs fetched in parallel.
const BLOB_PARALLEL: usize = 4;
/// Our own peer record is re-signed at least this often (§10.6).
const RECORD_REFRESH: Duration = Duration::from_secs(6 * 3600);
/// How often to dial cached peers we are not connected to.
const REDIAL_INTERVAL: Duration = Duration::from_secs(30);
/// Bootstrap redial interval while pending without a session.
const BOOTSTRAP_REDIAL: Duration = Duration::from_secs(10);
/// Cached peers dialed per round (newest records first).
const REDIAL_MAX: usize = 16;
/// Member relays to hold reservations on (D33).
const MEMBER_RELAYS: usize = 2;
/// Retry delay for a relay reservation that failed or closed.
const RELAY_RETRY: Duration = Duration::from_secs(60);
/// Retry delay for re-establishing a session on an existing connection.
const HEAL_RETRY: Duration = Duration::from_secs(30);

pub type SharedEngine = Arc<Mutex<Engine>>;

#[derive(NetworkBehaviour)]
struct Behaviour {
    stream: libp2p_stream::Behaviour,
    identify: identify::Behaviour,
    mdns: Toggle<mdns::tokio::Behaviour>,
    relay_client: relay::client::Behaviour,
    relay: Toggle<relay::Behaviour>,
    dcutr: dcutr::Behaviour,
    autonat: autonat::Behaviour,
    upnp: Toggle<upnp::tokio::Behaviour>,
}

/// Which room members to use as relays (D33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberRelays {
    /// When we are not known to be publicly reachable, reserve on members we
    /// reached directly at a public IP address.
    Auto,
    /// Reserve on any member we reached directly (LAN, tests).
    Always,
    Never,
}

#[derive(Clone, Debug)]
pub struct NodeConfig {
    /// Listen addresses (QUIC and TCP, D34). Port 0 means the stable per-room port if
    /// `stable_port` is set (falling back to a random one).
    pub listen: Vec<Multiaddr>,
    pub stable_port: bool,
    /// Transports to listen and dial on (D34). Both by default; turning one
    /// off is mainly for tests and diagnostics.
    pub quic: bool,
    pub tcp: bool,
    /// WebSocket over TLS (D36). Dialing is on by default; listening needs a
    /// `/tls/ws` address in `listen` (see [`NodeConfig::with_ports`]).
    pub wss: bool,
    /// Certificate for `/tls/ws` listeners: (PEM chain file, PEM key file).
    /// `None`: a fresh self-signed certificate per start.
    pub tls_cert: Option<(PathBuf, PathBuf)>,
    /// Addresses the owner declares to be ours, e.g. a DNS name or the public
    /// side of a 1:1 NAT. Published in our record and in invites.
    pub external: Vec<Multiaddr>,
    /// LAN discovery. libp2p mDNS announces the room node's peer id and
    /// addresses on the LAN; sessions with non-members fail silently (§10.2).
    pub mdns: bool,
    /// Map our port on the home router (UPnP IGD).
    pub upnp: bool,
    /// Serve as a Circuit Relay v2 for room members (§10.2, D33). Currently
    /// only effective together with `listen_is_public` (libp2p-relay bug,
    /// see `RoomNode::start`).
    pub relay_server: bool,
    pub member_relays: MemberRelays,
    /// Relays configured by the user: full multiaddrs ending in `/p2p/<id>`.
    pub relays: Vec<Multiaddr>,
    /// Treat our listen addresses as reachable from outside (a server with a
    /// public IP or a forwarded port). Otherwise AutoNAT or UPnP must confirm
    /// an external address, and only then do we serve as a relay.
    pub listen_is_public: bool,
    /// Publish our direct addresses in our peer record. When false, only relay
    /// addresses are published.
    pub announce_direct: bool,
    /// Inbound connections without a cohort session are closed after this,
    /// which keeps our relay and other services to room members.
    pub session_grace: Duration,
    pub poll_interval: Duration,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            listen: vec![
                "/ip4/0.0.0.0/udp/0/quic-v1".parse().unwrap(),
                "/ip6/::/udp/0/quic-v1".parse().unwrap(),
                "/ip4/0.0.0.0/tcp/0".parse().unwrap(),
                "/ip6/::/tcp/0".parse().unwrap(),
            ],
            stable_port: true,
            quic: true,
            tcp: true,
            wss: true,
            tls_cert: None,
            external: Vec::new(),
            mdns: true,
            upnp: true,
            relay_server: true,
            member_relays: MemberRelays::Auto,
            relays: Vec::new(),
            listen_is_public: false,
            announce_direct: true,
            session_grace: Duration::from_secs(60),
            poll_interval: Duration::from_millis(500),
        }
    }
}

impl NodeConfig {
    /// Listen on a room's configured ports (D35, D36).
    pub fn with_ports(mut self, ports: &RoomPorts) -> Self {
        let p = ports.port.unwrap_or(0);
        self.listen = ["/ip4/0.0.0.0", "/ip6/::"]
            .iter()
            .flat_map(|ip| {
                let mut v = vec![format!("{ip}/udp/{p}/quic-v1"), format!("{ip}/tcp/{p}")];
                v.extend(ports.https_port.map(|h| format!("{ip}/tcp/{h}/tls/ws")));
                v
            })
            .map(|a| a.parse().expect("valid multiaddr"))
            .collect();
        self
    }
}

/// Our addresses at a public host (IP address or DNS name) for a room.
pub fn host_addrs(host: &str, p2p_seed: &[u8; 32], ports: &RoomPorts) -> Result<Vec<Multiaddr>, String> {
    let port = ports.port.unwrap_or_else(|| stable_port(p2p_seed));
    let mut out = Vec::new();
    let base = match host.parse::<IpAddr>() {
        Ok(ip) => {
            let base = Multiaddr::from(ip);
            out.push(base.clone().with(Protocol::Udp(port)).with(Protocol::QuicV1));
            // On an equal port, TCP belongs to HTTPS.
            if ports.https_port != Some(port) {
                out.push(base.clone().with(Protocol::Tcp(port)));
            }
            base
        }
        // Only the WebSocket transport resolves names.
        Err(_) => {
            check_host(host)?;
            Multiaddr::empty().with(Protocol::Dns(host.to_string().into()))
        }
    };
    if let Some(h) = ports.https_port {
        out.push(base.with(Protocol::Tcp(h)).with(Protocol::Tls).with(Protocol::Ws("/".into())));
    }
    Ok(out)
}

/// Accept an IP address or a DNS name (no scheme, port or path).
pub fn check_host(host: &str) -> Result<(), String> {
    let label = |l: &str| {
        !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    // A last label of digits only would be a mistyped IPv4 address.
    let numeric = |l: &str| l.chars().all(|c| c.is_ascii_digit());
    let name = host.len() <= 200 && host.split('.').all(label) && !host.split('.').next_back().is_some_and(numeric);
    if name || host.parse::<IpAddr>().is_ok() {
        Ok(())
    } else {
        Err(format!("{host:?} is not an IP address or a DNS name"))
    }
}

/// Validate and save a room's ports. Two rooms must not share a port: libp2p
/// binds TCP with SO_REUSEPORT, so the system would accept that and hand each
/// connection to an arbitrary one of them.
pub fn set_room_ports(engine: &mut Engine, room: &str, ports: RoomPorts) -> Result<(), String> {
    if ports.port == Some(0) || ports.https_port == Some(0) {
        return Err("a port must be between 1 and 65535".into());
    }
    let used = |e: &Engine, r: &str, p: &RoomPorts| -> Result<Vec<u16>, String> {
        let main = match p.port {
            Some(p) => p,
            None => stable_port(&e.net_identity(r).map_err(err)?.p2p_seed),
        };
        Ok(std::iter::once(main).chain(p.https_port).collect())
    };
    let mine = used(engine, room, &ports)?;
    for r in engine.rooms().into_iter().filter(|r| r.id != room) {
        // A room without keys has no node, so it cannot conflict.
        let Ok(theirs) = engine.room_ports(&r.id).map_err(err).and_then(|p| used(engine, &r.id, &p)) else { continue };
        if let Some(p) = mine.iter().find(|p| theirs.contains(p)) {
            return Err(format!("port {p} is already used by the room {:?}", r.name));
        }
    }
    engine.set_room_ports(room, ports).map_err(err)
}

/// Snapshot of a node for the UI.
#[derive(Clone, Debug, Default)]
pub struct NodeStatus {
    pub peer_id: String,
    pub listen_addrs: Vec<Multiaddr>,
    /// Established secure sessions (all peers).
    pub sessions: usize,
    /// Distinct peers with a session that we have verified.
    pub peers: usize,
    pub syncing: bool,
    pub fetching_blobs: usize,
    pub fetched_blobs: u64,
    pub last_error: Option<String>,
    /// Listen addresses that could not be opened (port in use, no permission).
    pub listen_errors: Vec<String>,
    /// AutoNAT verdict: "public", "private" or "unknown".
    pub nat: String,
    /// Confirmed external addresses (AutoNAT, UPnP).
    pub external_addrs: Vec<Multiaddr>,
    /// Relays we hold an accepted reservation on.
    pub relays: Vec<PeerId>,
    /// Open connections that go through a relay.
    pub relayed_connections: usize,
    /// Relayed connections upgraded to direct ones by hole punching.
    pub hole_punches: u64,
}

enum Cmd {
    Dial(Multiaddr),
    /// Dial a peer at these addresses unless already connected.
    DialPeer(PeerId, Vec<Multiaddr>),
    Shutdown,
}

struct Sess {
    sid: [u8; 16],
    session: Session,
    claim: PeerClaim,
    /// Whether *we* have verified the peer (§10.3; false = provisional).
    verified: AtomicBool,
    tx: mpsc::UnboundedSender<Msg>,
    used_nonces: Mutex<HashSet<[u8; 32]>>,
    /// Peer records go only to peers we verified (§10.6); sent once per session.
    records_sent: AtomicBool,
    /// The heads the peer announced last.
    heads: Mutex<Vec<EntryId>>,
    /// Ends the session, e.g. once the peer is no longer a member.
    kill: tokio::sync::Notify,
    /// The peer failed a membership check once; the next failure ends the session.
    doomed: AtomicBool,
}

struct Shared {
    engine: SharedEngine,
    room: String,
    ident: Mutex<NetIdentity>,
    control: libp2p_stream::Control,
    sessions: Mutex<HashMap<PeerId, Vec<Arc<Sess>>>>,
    initiating: Mutex<HashSet<PeerId>>,
    syncing: Mutex<HashSet<PeerId>>,
    fetching: Mutex<HashSet<BlobId>>,
    status: Mutex<NodeStatus>,
    last_heads: Mutex<Vec<EntryId>>,
    polling: AtomicBool,
    ticks: Mutex<u64>,
    cmd: mpsc::UnboundedSender<Cmd>,
    /// Our last signed record: (addresses, when).
    own_record: Mutex<Option<(Vec<Multiaddr>, Instant)>>,
    /// Records received while the room was pending (no member keys yet).
    pending_records: Mutex<Vec<SignedPeerRecord>>,
    last_redial: Mutex<Option<Instant>>,
    announce_direct: bool,
    cfg: NodeConfig,
    /// Every task the node spawned, aborted on shutdown so no session keeps
    /// a connection (and the listening socket) alive.
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    stopping: AtomicBool,
    /// Set once the swarm is dropped.
    stopped: AtomicBool,
    /// UDP sockets we listen on, to know when they are free again.
    udp_sockets: Vec<std::net::SocketAddr>,
}

/// Handle to a running room node. Dropping it does not stop the node; call
/// [`RoomNode::shutdown`].
/// A handle to one room's node. Clones share the node; it stops on
/// [`RoomNode::shutdown`], not when a handle is dropped.
#[derive(Clone)]
pub struct RoomNode {
    pub peer_id: PeerId,
    cmd: mpsc::UnboundedSender<Cmd>,
    shared: Arc<Shared>,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Shared {
    fn spawn(&self, f: impl std::future::Future<Output = ()> + Send + 'static) -> tokio::task::AbortHandle {
        let h = tokio::spawn(f).abort_handle();
        if self.stopping.load(Ordering::Acquire) {
            h.abort();
            return h;
        }
        let mut t = self.tasks.lock().unwrap();
        t.retain(|h| !h.is_finished());
        t.push(h.clone());
        h
    }

    fn abort_all(&self) {
        self.stopping.store(true, Ordering::Release);
        for h in self.tasks.lock().unwrap().drain(..) {
            h.abort();
        }
    }

    async fn eng<T: Send + 'static>(self: &Arc<Self>, f: impl FnOnce(&mut Engine, &str) -> T + Send + 'static) -> T {
        let sh = self.clone();
        match tokio::task::spawn_blocking(move || {
            let mut e = sh.engine.lock().unwrap();
            f(&mut e, &sh.room)
        })
        .await
        {
            Ok(v) => v,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            // Cancelled: the runtime is shutting down; this task ends with it.
            Err(_) => std::future::pending().await,
        }
    }

    fn ident(&self) -> NetIdentity {
        self.ident.lock().unwrap().clone()
    }

    fn set_error(&self, e: impl Into<String>) {
        let e = e.into();
        if std::env::var_os("COHORT_NET_DEBUG").is_some() {
            eprintln!("[{}] error: {e}", self.status.lock().unwrap().peer_id);
        }
        self.status.lock().unwrap().last_error = Some(e);
    }

    async fn heads(self: &Arc<Self>) -> Option<(Vec<EntryId>, u64, u64)> {
        let room_id = self.ident().room_id;
        self.eng(move |e, _| e.heads(&room_id)).await
    }

    /// Check a peer's claim against our room state.
    async fn verify_claim(self: &Arc<Self>, claim: &PeerClaim) -> bool {
        let room_id = self.ident().room_id;
        let m = claim.member_id;
        match self.eng(move |e, _| e.member_key(&room_id, &m)).await {
            Some(pk) => claim.verify(&pk),
            None => false,
        }
    }

    fn verified_sessions(&self) -> Vec<(PeerId, Arc<Sess>)> {
        let s = self.sessions.lock().unwrap();
        s.iter()
            .flat_map(|(p, v)| v.iter().filter(|x| x.verified.load(Ordering::Relaxed)).map(move |x| (*p, x.clone())))
            .collect()
    }

    fn any_session(&self, peer: &PeerId) -> bool {
        self.sessions.lock().unwrap().get(peer).is_some_and(|v| !v.is_empty())
    }

    fn broadcast(&self, m: &Msg) {
        for v in self.sessions.lock().unwrap().values() {
            for s in v {
                let _ = s.tx.send(m.clone());
            }
        }
    }

    fn update_counts(&self) {
        let (sessions, peers) = {
            let s = self.sessions.lock().unwrap();
            let total = s.values().map(Vec::len).sum();
            let peers = s.values().filter(|v| v.iter().any(|x| x.verified.load(Ordering::Relaxed))).count();
            (total, peers)
        };
        let fetching = self.fetching.lock().unwrap().len();
        let syncing = !self.syncing.lock().unwrap().is_empty();
        let mut st = self.status.lock().unwrap();
        st.sessions = sessions;
        st.peers = peers;
        st.fetching_blobs = fetching;
        st.syncing = syncing;
    }

    /// One request/response over a fresh data stream (§11.2).
    async fn request(self: &Arc<Self>, peer: PeerId, sess: &Sess, m: &Msg) -> Result<Msg, String> {
        let mut s = timeout(REQUEST_TIMEOUT, self.control.clone().open_stream(peer, DATA_PROTOCOL))
            .await
            .map_err(|_| "opening a stream timed out".to_string())?
            .map_err(err)?;
        let nonce: [u8; 32] = crypto::random();
        let (mut send, mut recv) = sess.session.stream(&nonce, true);
        let fut = async {
            s.write_all(&sess.sid).await?;
            s.write_all(&nonce).await?;
            send_record(&mut s, &mut send, &m.encode()).await?;
            let pt = recv_record(&mut s, &mut recv).await?;
            let _ = s.close().await;
            Ok::<_, std::io::Error>(pt)
        };
        let pt = timeout(REQUEST_TIMEOUT, fut).await.map_err(|_| "request timed out".to_string())?.map_err(err)?;
        Msg::decode(&pt).map_err(err)
    }

    /// Send our cached peer records once to a session we verified.
    async fn send_records(self: &Arc<Self>, sess: &Sess) {
        if !sess.verified.load(Ordering::Relaxed) || sess.records_sent.swap(true, Ordering::AcqRel) {
            return;
        }
        let room_id = self.ident().room_id;
        let recs = self.eng(move |e, _| e.peer_records(&room_id)).await;
        if !recs.is_empty() {
            let _ = sess.tx.send(Msg::PeerRecords(recs));
        }
    }

    /// Mark a provisional session verified once the chain allows it.
    async fn reverify(self: &Arc<Self>, sess: &Sess) {
        if !sess.verified.load(Ordering::Relaxed) && self.verify_claim(&sess.claim).await {
            sess.verified.store(true, Ordering::Relaxed);
            self.send_records(sess).await;
        }
    }

    /// Whether our chain shows that the peer stopped being a member.
    async fn peer_inactive(self: &Arc<Self>, claim: &PeerClaim) -> bool {
        let room_id = self.ident().room_id;
        let m = claim.member_id;
        self.eng(move |e, _| e.member_inactive(&room_id, &m)).await
    }

    /// Store records, flood the new ones to our other peers (§10.6), and dial
    /// members we learned about.
    async fn take_records(self: &Arc<Self>, from: Option<&Sess>, recs: Vec<SignedPeerRecord>) {
        if self.ident().pending() {
            let mut p = self.pending_records.lock().unwrap();
            p.extend(recs);
            p.truncate(256);
            return;
        }
        let room_id = self.ident().room_id;
        let (accepted, fresh) = self.eng(move |e, _| e.add_peer_records(&room_id, recs)).await;
        if !accepted.is_empty() {
            for (_, s) in self.verified_sessions() {
                if from.is_none_or(|f| f.sid != s.sid) {
                    let _ = s.tx.send(Msg::PeerRecords(accepted.clone()));
                }
            }
        }
        self.dial_peers(fresh);
    }

    fn dial_peers(&self, peers: Vec<PeerAddrs>) {
        let me = self.status.lock().unwrap().peer_id.clone();
        for (pid, addrs) in peers {
            let Ok(pid) = PeerId::from_bytes(&pid) else { continue };
            if pid.to_string() == me {
                continue;
            }
            let addrs: Vec<Multiaddr> = addrs
                .into_iter()
                .filter_map(|a| Multiaddr::try_from(a).ok())
                .filter(is_usable)
                .filter(|a| transport_allowed(&self.cfg, a))
                // Never through a relay that is ourselves.
                .filter(|a| !(is_relayed(a) && a.iter().any(|p| matches!(p, Protocol::P2p(id) if id.to_string() == me))))
                .collect();
            if !addrs.is_empty() {
                let _ = self.cmd.send(Cmd::DialPeer(pid, addrs));
            }
        }
    }

    async fn ingest(self: &Arc<Self>, entries: Vec<Vec<u8>>) -> usize {
        if entries.is_empty() {
            return 0;
        }
        self.eng(move |e, room| match e.ingest_entries(room, &entries) {
            Ok(n) => n,
            Err(err) => {
                eprintln!("cohort-net: ingest: {err}");
                0
            }
        })
        .await
    }
}

/// The stable listen port of a room on this device (derived locally from the
/// room's libp2p seed, so it does not link rooms).
pub fn stable_port(p2p_seed: &[u8; 32]) -> u16 {
    let k = crypto::kdf("cohort/1 local p2p-port", p2p_seed);
    20_000 + u16::from_le_bytes([k[0], k[1]]) % 40_000
}

/// This device's libp2p peer id for a room.
pub fn room_peer_id(p2p_seed: &[u8; 32]) -> PeerId {
    identity::Keypair::ed25519_from_bytes(*p2p_seed).expect("32-byte seed").public().to_peer_id()
}

impl RoomNode {
    pub async fn start(engine: SharedEngine, room: &str, cfg: NodeConfig) -> Result<RoomNode, String> {
        let ident = engine.lock().unwrap().net_identity(room).map_err(err)?;
        let kp = identity::Keypair::ed25519_from_bytes(ident.p2p_seed).map_err(err)?;
        let peer_id = kp.public().to_peer_id();
        let c = cfg.clone();
        let tls = crate::wss::Tls::new(cfg.tls_cert.as_ref())?;
        let mut swarm = libp2p::SwarmBuilder::with_existing_identity(kp)
            .with_tokio()
            // TCP for networks that block UDP (D34). Noise + yamux, like
            // QUIC/TLS, is only an untrusted carrier for the cohort channel.
            .with_tcp(tcp::Config::default().nodelay(true), noise::Config::new, yamux::Config::default)
            .map_err(err)?
            .with_quic()
            // WebSocket over TLS for networks that only allow HTTPS (D36).
            .with_other_transport(|key| crate::wss::transport(key, tls))
            .map_err(err)?
            // Relayed connections are byte streams, secured by Noise + yamux.
            // Like QUIC/TLS, this layer is only an untrusted carrier (§10.1).
            .with_relay_client(noise::Config::new, yamux::Config::default)
            .map_err(err)?
            .with_behaviour(|key, relay_client| {
                let me = key.public().to_peer_id();
                let mdns = if c.mdns { mdns::tokio::Behaviour::new(mdns::Config::default(), me).ok() } else { None };
                // libp2p-relay 0.22 panics (handler/either.rs "unreachable") when
                // its status flips between disabled and enabled while relayed
                // connections are open: it notifies their dummy handlers. A
                // node's status flips when its first external address is
                // confirmed, which for a NAT'd node is its own relay address.
                // So only nodes declared reachable serve as relays; they have
                // external addresses from the start and never flip.
                let relay = (c.relay_server && c.listen_is_public).then(|| {
                    relay::Behaviour::new(
                        me,
                        relay::Config {
                            max_circuits: 32,
                            max_circuits_per_peer: 8,
                            // Members only (session_grace), so allow real transfers.
                            max_circuit_duration: Duration::from_secs(3600),
                            max_circuit_bytes: 0,
                            ..Default::default()
                        },
                    )
                });
                Ok(Behaviour {
                    stream: libp2p_stream::Behaviour::new(),
                    identify: identify::Behaviour::new(
                        identify::Config::new("/cohort/id/1.0.0".into(), key.public()).with_agent_version("cohort/1".into()),
                    ),
                    mdns: mdns.into(),
                    relay_client,
                    relay: relay.into(),
                    dcutr: dcutr::Behaviour::new(me),
                    autonat: autonat::Behaviour::new(me, autonat::Config::default()),
                    upnp: c.upnp.then(upnp::tokio::Behaviour::default).into(),
                })
            })
            .map_err(err)?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
            .build();
        // A stable port per room and device keeps cached peer records valid
        // across restarts. It derives from the room's libp2p seed, so it does
        // not link rooms.
        let stable_port = stable_port(&ident.p2p_seed);
        let resolve = |a: &Multiaddr| -> Multiaddr {
            a.iter()
                .map(|p| match p {
                    Protocol::Udp(0) => Protocol::Udp(stable_port),
                    Protocol::Tcp(0) if !is_wss(a) => Protocol::Tcp(stable_port),
                    p => p,
                })
                .collect()
        };
        let allowed: Vec<&Multiaddr> = cfg.listen.iter().filter(|a| transport_allowed(&cfg, a)).collect();
        let https_ports: HashSet<u16> =
            allowed.iter().filter(|a| is_wss(a)).filter_map(|a| port_of(a)).filter(|p| *p != 0).collect();
        let mut listening = 0;
        let mut udp_sockets = Vec::new();
        let mut listen_errors = Vec::new();
        for a in allowed {
            let fixed = if cfg.stable_port { resolve(a) } else { a.clone() };
            // HTTPS and plain TCP cannot share a port; HTTPS was asked for.
            let is_tcp = fixed.iter().any(|p| matches!(p, Protocol::Tcp(_)));
            if is_tcp && !is_wss(&fixed) && port_of(&fixed).is_some_and(|p| https_ports.contains(&p)) {
                continue;
            }
            let mut r = swarm.listen_on(fixed.clone());
            if r.is_ok() {
                udp_sockets.extend(udp_socket_addr(&fixed));
            }
            if r.is_err() && fixed != *a {
                r = swarm.listen_on(a.clone());
            }
            match r {
                Ok(_) => listening += 1,
                // Many hosts have no IPv6; that is not worth reporting.
                Err(_) if matches!(a.iter().next(), Some(Protocol::Ip6(_))) => {}
                Err(e) => listen_errors.push(format!("cannot listen on {fixed}: {}", error_chain(&e))),
            }
        }
        // Without any listener configured the node is outbound only.
        if listening == 0 && !listen_errors.is_empty() {
            return Err(format!("could not listen on any address: {}", listen_errors.join("; ")));
        }
        for a in &cfg.external {
            swarm.add_external_address(a.clone());
        }
        let control = swarm.behaviour().stream.new_control();
        let mut incoming_sessions = control.clone().accept(SESSION_PROTOCOL).map_err(err)?;
        let mut incoming_data = control.clone().accept(DATA_PROTOCOL).map_err(err)?;

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            engine,
            room: room.to_string(),
            ident: Mutex::new(ident),
            control,
            sessions: Mutex::new(HashMap::new()),
            initiating: Mutex::new(HashSet::new()),
            syncing: Mutex::new(HashSet::new()),
            fetching: Mutex::new(HashSet::new()),
            status: Mutex::new(NodeStatus {
                peer_id: peer_id.to_string(),
                nat: "unknown".into(),
                external_addrs: cfg.external.clone(),
                listen_errors,
                ..Default::default()
            }),
            last_heads: Mutex::new(Vec::new()),
            polling: AtomicBool::new(false),
            ticks: Mutex::new(0),
            cmd: cmd_tx.clone(),
            own_record: Mutex::new(None),
            pending_records: Mutex::new(Vec::new()),
            last_redial: Mutex::new(None),
            announce_direct: cfg.announce_direct,
            cfg: cfg.clone(),
            tasks: Mutex::new(Vec::new()),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            udp_sockets,
        });
        let sh = shared.clone();
        let mut net = NetState { cfg: cfg.clone(), ..Default::default() };
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(cfg.poll_interval);
            loop {
                tokio::select! {
                    ev = swarm.select_next_some() => handle_swarm_event(&sh, &mut swarm, &mut net, ev),
                    cmd = cmd_rx.recv() => match cmd {
                        Some(Cmd::Dial(a)) => { let _ = swarm.dial(a); }
                        Some(Cmd::DialPeer(p, addrs)) => {
                            // Default condition: only if not connected or dialing.
                            let _ = swarm.dial(DialOpts::peer_id(p).addresses(addrs).build());
                        }
                        Some(Cmd::Shutdown) | None => break,
                    },
                    Some((peer, s)) = incoming_sessions.next() => {
                        let sh2 = sh.clone();
                        sh.spawn(async move {
                            let sh = sh2;
                            if let Err(e) = run_responder(&sh, peer, s).await {
                                sh.set_error(format!("session with {peer}: {e}"));
                            }
                        });
                    }
                    Some((peer, s)) = incoming_data.next() => {
                        let sh2 = sh.clone();
                        sh.spawn(async move { let _ = serve_data(&sh2, peer, s).await; });
                    }
                    _ = tick.tick() => {
                        maintain(&sh, &mut swarm, &mut net);
                        if !sh.polling.swap(true, Ordering::AcqRel) {
                            let sh2 = sh.clone();
                            sh.spawn(async move { poll(&sh2).await; sh2.polling.store(false, Ordering::Release); });
                        }
                    }
                }
            }
            sh.abort_all();
            sh.sessions.lock().unwrap().clear();
            drop(swarm);
            sh.stopped.store(true, Ordering::Release);
        });
        // Invite bootstrap peers (pending rooms), then cached members (§10.6).
        shared.dial_peers(shared.ident().bootstrap);
        if !shared.ident().pending() {
            let room_id = shared.ident().room_id;
            let cached = shared.eng(move |e, _| e.cached_peers(&room_id)).await;
            shared.dial_peers(cached.into_iter().take(REDIAL_MAX).collect());
            *shared.last_redial.lock().unwrap() = Some(Instant::now());
        }
        Ok(RoomNode { peer_id, cmd: cmd_tx, shared })
    }

    pub fn dial(&self, addr: Multiaddr) {
        let _ = self.cmd.send(Cmd::Dial(addr));
    }

    pub fn shutdown(&self) {
        self.shared.abort_all();
        let _ = self.cmd.send(Cmd::Shutdown);
    }

    /// Shut down and wait (up to 5 s) until the swarm and its sockets are gone,
    /// so that a new node can listen on the same ports.
    pub async fn shutdown_and_wait(&self) {
        self.shutdown();
        for _ in 0..250 {
            // QUIC keeps its socket after the swarm is dropped, until the
            // closed connections have drained (three probe timeouts, so it
            // depends on the round-trip time). Nothing reports the end of
            // that, so try the ports.
            if self.shared.stopped.load(Ordering::Acquire)
                && self.shared.udp_sockets.iter().all(|a| !matches!(std::net::UdpSocket::bind(a), Err(e) if e.kind() == std::io::ErrorKind::AddrInUse))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub fn status(&self) -> NodeStatus {
        self.shared.update_counts();
        self.shared.status.lock().unwrap().clone()
    }

    /// Whether a verified peer has announced `entry` or a descendant of it
    /// among its heads, i.e. it has stored the entry.
    pub async fn acknowledged(&self, entry: EntryId) -> bool {
        let sh = &self.shared;
        let heads: Vec<EntryId> = sh.verified_sessions().iter().flat_map(|(_, s)| s.heads.lock().unwrap().clone()).collect();
        let room_id = sh.ident().room_id;
        sh.eng(move |e, _| heads.iter().any(|h| e.is_ancestor_or_self(&room_id, &entry, h))).await
    }

    /// Our peer id and addresses for an invite's bootstrap list (§9.3).
    /// Best addresses first, including declared and confirmed external ones.
    pub fn bootstrap_entry(&self) -> (Vec<u8>, Vec<Vec<u8>>) {
        let st = self.shared.status.lock().unwrap();
        (self.peer_id.to_bytes(), publishable_addrs(&st, self.shared.announce_direct).iter().map(|a| a.to_vec()).collect())
    }
}

/// Connection bookkeeping owned by the swarm task.
#[derive(Default)]
struct NetState {
    cfg: NodeConfig,
    /// Inbound connections still on probation (no session yet).
    inbound: HashMap<ConnectionId, (PeerId, Instant)>,
    relayed: HashSet<ConnectionId>,
    /// Addresses at which we reached a peer directly (our dial succeeded).
    direct: HashMap<PeerId, Multiaddr>,
    connected: HashMap<PeerId, usize>,
    /// Relay peer → (listener, when requested).
    reservations: HashMap<PeerId, ListenerId>,
    relay_backoff: HashMap<PeerId, Instant>,
    heal: HashMap<PeerId, Instant>,
    nat_public: bool,
}

/// Whether an address uses a transport this node is configured for. For relay
/// addresses this is the transport to the relay.
fn transport_allowed(cfg: &NodeConfig, a: &Multiaddr) -> bool {
    if is_wss(a) {
        return cfg.wss;
    }
    for p in a.iter() {
        match p {
            Protocol::QuicV1 | Protocol::Quic => return cfg.quic,
            Protocol::Tcp(_) => return cfg.tcp,
            _ => {}
        }
    }
    true
}

/// WebSocket addresses; for relay addresses, whether the relay is reached so.
fn is_wss(a: &Multiaddr) -> bool {
    a.iter().any(|p| matches!(p, Protocol::Ws(_) | Protocol::Wss(_)))
}

fn port_of(a: &Multiaddr) -> Option<u16> {
    a.iter().find_map(|p| match p {
        Protocol::Udp(n) | Protocol::Tcp(n) => Some(n),
        _ => None,
    })
}

/// The UDP socket a listen address binds, if its port is fixed.
fn udp_socket_addr(a: &Multiaddr) -> Option<std::net::SocketAddr> {
    let mut it = a.iter();
    let ip: std::net::IpAddr = match it.next()? {
        Protocol::Ip4(ip) => ip.into(),
        Protocol::Ip6(ip) => ip.into(),
        _ => return None,
    };
    match it.next()? {
        Protocol::Udp(port) if port != 0 => Some((ip, port).into()),
        _ => None,
    }
}

fn is_dns(a: &Multiaddr) -> bool {
    a.iter().any(|p| matches!(p, Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_)))
}

/// An error with its causes; libp2p's transport errors hide the reason there.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string().trim_matches([':', ' ']).to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let s = c.to_string();
        if !out.contains(&s) {
            out = if out.is_empty() { s } else { format!("{out}: {s}") };
        }
        cur = c.source();
    }
    out
}

fn is_relayed(a: &Multiaddr) -> bool {
    a.iter().any(|p| matches!(p, Protocol::P2pCircuit))
}

/// libp2p supports one relay hop; nested circuit addresses are useless.
fn is_usable(a: &Multiaddr) -> bool {
    a.iter().filter(|p| matches!(p, Protocol::P2pCircuit)).count() <= 1
}

/// Public IP addresses and DNS names.
fn is_global(a: &Multiaddr) -> bool {
    a.iter().any(|p| match p {
        Protocol::Ip4(ip) => !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)),
        Protocol::Ip6(ip) => {
            !(ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local() || ip.is_unicast_link_local())
        }
        Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) => true,
        _ => false,
    })
}

fn without_p2p(a: &Multiaddr) -> Multiaddr {
    a.iter().filter(|p| !matches!(p, Protocol::P2p(_))).collect()
}

fn relay_peer(a: &Multiaddr) -> Option<PeerId> {
    a.iter().filter_map(|p| if let Protocol::P2p(id) = p { Some(id) } else { None }).last()
}

fn spawn_initiator(sh: &Arc<Shared>, peer: PeerId) {
    if !sh.initiating.lock().unwrap().insert(peer) {
        return;
    }
    let sh2 = sh.clone();
    sh.spawn(async move {
        let sh = sh2;
        if let Err(e) = run_initiator(&sh, peer).await {
            sh.set_error(format!("session with {peer}: {e}"));
        }
        sh.initiating.lock().unwrap().remove(&peer);
    });
}

fn handle_swarm_event(sh: &Arc<Shared>, swarm: &mut libp2p::Swarm<Behaviour>, net: &mut NetState, ev: SwarmEvent<BehaviourEvent>) {
    match ev {
        SwarmEvent::NewListenAddr { address, .. } => {
            let mut st = sh.status.lock().unwrap();
            // Declared reachable: listen addresses count as external (the event
            // for manually added addresses does not come back to us).
            if net.cfg.listen_is_public && !is_relayed(&address) {
                swarm.add_external_address(address.clone());
                if !st.external_addrs.contains(&address) {
                    st.external_addrs.push(address.clone());
                }
            }
            st.listen_addrs.push(address)
        }
        SwarmEvent::ExpiredListenAddr { address, .. } => {
            let mut st = sh.status.lock().unwrap();
            st.listen_addrs.retain(|a| a != &address);
            if net.cfg.listen_is_public {
                st.external_addrs.retain(|a| a != &address || net.cfg.external.contains(a));
            }
        }
        // Declared reachable, but possibly behind a 1:1 NAT (cloud VMs): an
        // address a peer observed for us on one of our listen ports is real.
        SwarmEvent::NewExternalAddrCandidate { address } if net.cfg.listen_is_public && !is_relayed(&address) => {
            let ours = sh.status.lock().unwrap().listen_addrs.iter().any(|l| port_of(l) == port_of(&address) && !is_relayed(l));
            // Names only count when we declared them ourselves.
            if ours && is_global(&address) && !is_dns(&address) {
                swarm.add_external_address(address.clone());
                let mut st = sh.status.lock().unwrap();
                if !st.external_addrs.contains(&address) {
                    st.external_addrs.push(address);
                }
            }
        }
        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            let who = peer_id.map(|p| p.to_string()).unwrap_or_else(|| "peer".into());
            sh.set_error(format!("could not reach {who}: {error}"));
        }
        SwarmEvent::ListenerClosed { listener_id, addresses, .. } => {
            sh.status.lock().unwrap().listen_addrs.retain(|a| !addresses.contains(a));
            if let Some(relay) = net.reservations.iter().find(|(_, l)| **l == listener_id).map(|(p, _)| *p) {
                net.reservations.remove(&relay);
                net.relay_backoff.insert(relay, Instant::now());
                sh.status.lock().unwrap().relays.retain(|p| *p != relay);
            }
        }
        SwarmEvent::ExternalAddrConfirmed { address } => {
            let mut st = sh.status.lock().unwrap();
            if !st.external_addrs.contains(&address) {
                st.external_addrs.push(address);
            }
        }
        SwarmEvent::ExternalAddrExpired { address } => sh.status.lock().unwrap().external_addrs.retain(|a| a != &address),
        SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
            if std::env::var_os("COHORT_NET_DEBUG").is_some() {
                eprintln!("[{}] connected {peer_id} {connection_id:?} {endpoint:?}", swarm.local_peer_id());
            }
            *net.connected.entry(peer_id).or_default() += 1;
            let addr = endpoint.get_remote_address();
            // Inbound circuits carry the marker on our side of the connection.
            let inbound_circuit = matches!(&endpoint, libp2p::core::ConnectedPoint::Listener { local_addr, .. } if is_relayed(local_addr));
            if is_relayed(addr) || inbound_circuit {
                net.relayed.insert(connection_id);
            } else if endpoint.is_dialer() {
                net.direct.insert(peer_id, without_p2p(addr));
            }
            if !endpoint.is_dialer() {
                net.inbound.insert(connection_id, (peer_id, Instant::now()));
            }
            // The dialer starts the session (§10.3).
            if endpoint.is_dialer() && !sh.any_session(&peer_id) {
                spawn_initiator(sh, peer_id);
            }
        }
        SwarmEvent::ConnectionClosed { peer_id, connection_id, num_established, cause, .. } => {
            if std::env::var_os("COHORT_NET_DEBUG").is_some() {
                eprintln!("[{}] closed {peer_id} {connection_id:?} {cause:?}", swarm.local_peer_id());
            }
            net.inbound.remove(&connection_id);
            net.relayed.remove(&connection_id);
            if num_established == 0 {
                net.connected.remove(&peer_id);
                net.direct.remove(&peer_id);
            } else {
                net.connected.insert(peer_id, num_established as usize);
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(list))) => {
            for (peer, addr) in list {
                if !swarm.is_connected(&peer) {
                    let _ = swarm.dial(addr.with_p2p(peer).unwrap_or_else(|a| a));
                }
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::RelayClient(relay::client::Event::ReservationReqAccepted {
            relay_peer_id,
            ..
        })) => {
            let mut st = sh.status.lock().unwrap();
            if !st.relays.contains(&relay_peer_id) {
                st.relays.push(relay_peer_id);
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Dcutr(dcutr::Event { result: Ok(_), .. })) => {
            sh.status.lock().unwrap().hole_punches += 1;
        }
        SwarmEvent::Behaviour(BehaviourEvent::Autonat(autonat::Event::StatusChanged { new, .. })) => {
            net.nat_public = matches!(new, autonat::NatStatus::Public(_));
            sh.status.lock().unwrap().nat = match new {
                autonat::NatStatus::Public(_) => "public",
                autonat::NatStatus::Private => "private",
                autonat::NatStatus::Unknown => "unknown",
            }
            .into();
        }
        other => {
            if std::env::var_os("COHORT_NET_DEBUG").is_some() {
                eprintln!("[{}] {other:?}", swarm.local_peer_id());
            }
        }
    }
}

/// Periodic connection upkeep in the swarm task: member-only probation,
/// session healing, relay reservations (D33).
fn maintain(sh: &Arc<Shared>, swarm: &mut libp2p::Swarm<Behaviour>, net: &mut NetState) {
    // Inbound connections must carry a session within the grace period.
    let grace = net.cfg.session_grace;
    let expired: Vec<(ConnectionId, PeerId)> =
        net.inbound.iter().filter(|(_, (_, t))| t.elapsed() >= grace).map(|(c, (p, _))| (*c, *p)).collect();
    for (conn, peer) in expired {
        net.inbound.remove(&conn);
        if !sh.any_session(&peer) {
            swarm.close_connection(conn);
        }
    }

    // A connection without a session (e.g. after a relayed connection that
    // carried it was replaced by a hole-punched one): the lower peer id
    // starts a new session. A pending node cannot answer sessions, so it
    // always initiates.
    let me = *swarm.local_peer_id();
    let pending = sh.ident().pending();
    let configured: HashSet<PeerId> = net.cfg.relays.iter().filter_map(relay_peer).collect();
    let heal: Vec<PeerId> = net
        .connected
        .keys()
        .filter(|p| (pending || me < **p) && !configured.contains(p) && !sh.any_session(p))
        .filter(|p| net.heal.get(p).is_none_or(|t| t.elapsed() >= HEAL_RETRY))
        .copied()
        .collect();
    for p in heal {
        net.heal.insert(p, Instant::now());
        spawn_initiator(sh, p);
    }

    // Relay reservations: configured relays always; member relays when we
    // are not known to be reachable.
    if sh.ident().pending() {
        return;
    }
    let mut wanted: Vec<Multiaddr> = net.cfg.relays.clone();
    let use_members = match net.cfg.member_relays {
        _ if net.cfg.listen_is_public => false, // reachable: no need for a relay
        MemberRelays::Never => false,
        MemberRelays::Always => true,
        MemberRelays::Auto => !net.nat_public,
    };
    if use_members {
        let mut n = 0;
        for (peer, _) in sh.verified_sessions() {
            if n >= MEMBER_RELAYS || configured.contains(&peer) {
                continue;
            }
            if let Some(addr) = net.direct.get(&peer) {
                if net.cfg.member_relays == MemberRelays::Always || is_global(addr) {
                    wanted.push(addr.clone().with(Protocol::P2p(peer)));
                    n += 1;
                }
            }
        }
    }
    for addr in wanted.into_iter().filter(|a| transport_allowed(&net.cfg, a)) {
        let Some(relay) = relay_peer(&addr) else { continue };
        if net.reservations.contains_key(&relay) || net.relay_backoff.get(&relay).is_some_and(|t| t.elapsed() < RELAY_RETRY) {
            continue;
        }
        let r = swarm.listen_on(addr.clone().with(Protocol::P2pCircuit));
        if std::env::var_os("COHORT_NET_DEBUG").is_some() {
            eprintln!("[{}] reserve on {addr}: {r:?}", swarm.local_peer_id());
        }
        match r {
            Ok(id) => {
                net.reservations.insert(relay, id);
            }
            Err(_) => {
                net.relay_backoff.insert(relay, Instant::now());
            }
        }
    }
    sh.status.lock().unwrap().relayed_connections = net.relayed.len();
}

async fn run_initiator(sh: &Arc<Shared>, peer: PeerId) -> Result<(), String> {
    let mut s = sh.control.clone().open_stream(peer, SESSION_PROTOCOL).await.map_err(err)?;
    let ident = sh.ident();
    let (init, ini) = Initiator::start(&ident.swarm_keys[0]);
    let accept = timeout(HANDSHAKE_TIMEOUT, async {
        write_frame(&mut s, &init).await?;
        read_frame(&mut s).await
    })
    .await
    .map_err(|_| "handshake timed out (peer is probably not in this room)".to_string())?
    .map_err(|_| "no answer (peer is not in this room)".to_string())?;
    let signer = ident.signer();
    let (finish, claim, session) =
        ini.finish(&accept, &ident.room_id, &signer, &ident.member_id, ident.join.as_deref()).map_err(err)?;
    write_frame(&mut s, &finish).await.map_err(err)?;
    let verified = sh.verify_claim(&claim).await;
    if !verified && sh.peer_inactive(&claim).await {
        return Err("peer is no longer a member".into());
    }
    run_session(sh, peer, s, session, claim, verified).await
}

async fn run_responder(sh: &Arc<Shared>, peer: PeerId, mut s: Stream) -> Result<(), String> {
    let ident = sh.ident();
    if ident.pending() {
        return Ok(()); // cannot verify anyone before we have the chain
    }
    let init = timeout(HANDSHAKE_TIMEOUT, read_frame(&mut s)).await.map_err(err)?.map_err(err)?;
    let signer = ident.signer();
    let (accept, resp) = match Responder::accept(&init, &ident.swarm_keys, &ident.room_id, &signer, &ident.member_id)
        .map_err(err)?
    {
        AcceptOutcome::Silent => return Ok(()),
        AcceptOutcome::Reject(r) => {
            let _ = write_frame(&mut s, &r).await;
            return Ok(());
        }
        AcceptOutcome::Accept(a, r) => (a, r),
    };
    write_frame(&mut s, &accept).await.map_err(err)?;
    let fin = timeout(HANDSHAKE_TIMEOUT, read_frame(&mut s)).await.map_err(err)?.map_err(err)?;
    let (claim, session) = resp.finish(&fin).map_err(err)?;

    let verdict: Result<(), RejectCode> = if let Some(join) = claim.join.clone() {
        let room_id = ident.room_id;
        match sh.eng(move |e, _| e.accept_join(&room_id, &join)).await {
            Ok((mid, pk)) if mid == claim.member_id && claim.verify(&pk) => Ok(()),
            Ok(_) => Err(RejectCode::BadAuth),
            Err(code) => Err(code),
        }
    } else {
        let room_id = ident.room_id;
        let m = claim.member_id;
        match sh.eng(move |e, _| e.member_key(&room_id, &m)).await {
            Some(pk) if claim.verify(&pk) => Ok(()),
            Some(_) => Err(RejectCode::BadAuth),
            None => Err(RejectCode::NotAMember),
        }
    };
    if let Err(code) = verdict {
        let _ = write_frame(&mut s, &reject_msg(code)).await;
        return Err(format!("rejected peer ({code:?})"));
    }
    run_session(sh, peer, s, session, claim, true).await
}

async fn run_session(
    sh: &Arc<Shared>,
    peer: PeerId,
    stream: Stream,
    session: Session,
    claim: PeerClaim,
    verified: bool,
) -> Result<(), String> {
    let (mut send_c, mut recv_c) = session.session_stream();
    let (mut rd, mut wr) = stream.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Msg>();
    let sess = Arc::new(Sess {
        sid: session.id(),
        session,
        claim,
        verified: AtomicBool::new(verified),
        tx: tx.clone(),
        used_nonces: Mutex::new(HashSet::new()),
        records_sent: AtomicBool::new(false),
        heads: Mutex::new(Vec::new()),
        kill: tokio::sync::Notify::new(),
        doomed: AtomicBool::new(false),
    });
    sh.sessions.lock().unwrap().entry(peer).or_default().push(sess.clone());
    sh.update_counts();

    let writer = sh.spawn(async move {
        while let Some(m) = rx.recv().await {
            if send_record(&mut wr, &mut send_c, &m.encode()).await.is_err() {
                break;
            }
        }
        let _ = wr.close().await;
    });
    if let Some((heads, max_depth, count)) = sh.heads().await {
        let _ = tx.send(Msg::Heads { heads, max_depth, count });
    } else {
        // Pending room: nothing to announce; ask the peer for everything.
        spawn_sync(sh, peer, sess.clone(), (Vec::new(), 0, u64::MAX));
    }
    sh.send_records(&sess).await;

    let mut first = true;
    let res = loop {
        let frame = tokio::select! {
            f = read_frame(&mut rd) => match f {
                Ok(f) => f,
                Err(_) => break Ok(()),
            },
            _ = sess.kill.notified() => break Ok(()),
        };
        let pt = match recv_c.open(&frame) {
            Ok(p) => p,
            Err(_) => {
                if first {
                    if let Some(code) = parse_reject(&frame) {
                        break Err(format!("peer rejected us (code {code})"));
                    }
                }
                break Err("bad record".into());
            }
        };
        first = false;
        match Msg::decode(&pt) {
            Ok(Msg::Heads { heads, max_depth, count }) => {
                *sess.heads.lock().unwrap() = heads.clone();
                let room_id = sh.ident().room_id;
                let hs = heads.clone();
                let unknown = sh.eng(move |e, _| hs.iter().any(|h| !e.has_entry(&room_id, h))).await;
                if unknown || sh.ident().pending() {
                    spawn_sync(sh, peer, sess.clone(), (heads, max_depth, count));
                }
            }
            Ok(Msg::PeerRecords(recs)) => sh.take_records(Some(&sess), recs).await,
            Ok(Msg::Entries(es)) => {
                if sh.ingest(es).await > 0 {
                    let room_id = sh.ident().room_id;
                    if !sh.eng(move |e, _| e.missing_parents(&room_id).is_empty()).await {
                        spawn_sync(sh, peer, sess.clone(), (Vec::new(), 0, 0));
                    }
                }
            }
            _ => {}
        }
    };
    writer.abort();
    if let Some(v) = sh.sessions.lock().unwrap().get_mut(&peer) {
        v.retain(|s| !Arc::ptr_eq(s, &sess));
    }
    sh.update_counts();
    res
}

fn spawn_sync(sh: &Arc<Shared>, peer: PeerId, sess: Arc<Sess>, theirs: (Vec<EntryId>, u64, u64)) {
    if !sh.syncing.lock().unwrap().insert(peer) {
        return;
    }
    let sh2 = sh.clone();
    sh.spawn(async move {
        let sh = sh2;
        sh.update_counts();
        if let Err(e) = sync_with(&sh, peer, &sess, theirs).await {
            sh.set_error(format!("sync with {peer}: {e}"));
        }
        sh.syncing.lock().unwrap().remove(&peer);
        // A provisional peer may have become verifiable (§10.3).
        sh.reverify(&sess).await;
        sh.update_counts();
    });
}

fn entry_depth(bytes: &[u8]) -> Option<u64> {
    Entry::decode(bytes, 16 * 1024 * 1024).ok().map(|e| e.header.depth)
}

/// Chain catch-up (§10.4): bulk by depth when far behind, then targeted
/// fetches of unknown heads and missing parents.
async fn sync_with(sh: &Arc<Shared>, peer: PeerId, sess: &Sess, theirs: (Vec<EntryId>, u64, u64)) -> Result<(), String> {
    let mine = sh.heads().await;
    let far_behind = match &mine {
        None => true,
        Some((_, _, count)) => count.saturating_mul(2) < theirs.2,
    };
    if far_behind {
        let mut from = 0u64;
        for _ in 0..100_000 {
            let Msg::Entries(es) = sh.request(peer, sess, &Msg::GetRange { from_depth: from, limit: 1024 }).await? else {
                return Err("unexpected response".into());
            };
            if es.is_empty() {
                break;
            }
            let full = es.len() >= 1024;
            let max = es.iter().filter_map(|e| entry_depth(e)).max().unwrap_or(from);
            sh.ingest(es).await;
            let next = if full && max > from { max } else { max + 1 };
            if next <= from {
                break; // a single depth exceeds one response: fall back to parent walking
            }
            from = next;
        }
    }
    let room_id = sh.ident().room_id;
    let heads = theirs.0;
    let unknown: Vec<EntryId> = sh.eng(move |e, _| heads.into_iter().filter(|h| !e.has_entry(&room_id, h)).collect()).await;
    // Walk back: fetch unknown heads, then the parents still missing.
    // Entries whose parents are missing are parked by the DAG, so "nothing
    // added" is normal along the way.
    let mut want = unknown;
    let mut last: Vec<EntryId> = Vec::new();
    for _ in 0..100_000 {
        if want.is_empty() {
            let room_id = sh.ident().room_id;
            want = sh.eng(move |e, _| e.missing_parents(&room_id)).await;
            if want.is_empty() {
                break;
            }
        }
        want.truncate(256);
        if want == last {
            break; // no progress: the peer lacks what we miss; another peer may have it
        }
        last = want.clone();
        let Msg::Entries(es) = sh.request(peer, sess, &Msg::GetEntries(std::mem::take(&mut want))).await? else {
            return Err("unexpected response".into());
        };
        if es.is_empty() {
            break;
        }
        sh.ingest(es).await;
    }
    Ok(())
}

async fn serve_data(sh: &Arc<Shared>, peer: PeerId, mut s: Stream) -> Result<(), String> {
    let mut hdr = [0u8; 48];
    timeout(HANDSHAKE_TIMEOUT, s.read_exact(&mut hdr)).await.map_err(err)?.map_err(err)?;
    let sid: [u8; 16] = hdr[..16].try_into().unwrap();
    let nonce: [u8; 32] = hdr[16..].try_into().unwrap();
    // The opener may be a little ahead of us: it can send a request right
    // after its last handshake message, before we have registered the session.
    let mut sess = None;
    for _ in 0..50 {
        sess = sh.sessions.lock().unwrap().get(&peer).and_then(|v| v.iter().find(|x| x.sid == sid).cloned());
        if sess.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let sess = sess.ok_or("no such session")?;
    // A provisional session never serves (§10.3), and stream nonces are single use.
    if !sess.verified.load(Ordering::Relaxed) || !sess.used_nonces.lock().unwrap().insert(nonce) {
        return Err("refused".into());
    }
    let (mut send, mut recv) = sess.session.stream(&nonce, false);
    let req = timeout(REQUEST_TIMEOUT, recv_record(&mut s, &mut recv)).await.map_err(err)?.map_err(err)?;
    let room_id = sh.ident().room_id;
    let resp = match Msg::decode(&req).map_err(err)? {
        Msg::GetEntries(ids) => Msg::Entries(sh.eng(move |e, _| e.get_entries(&room_id, &ids, MAX_RESPONSE)).await),
        Msg::GetRange { from_depth, limit } => {
            Msg::Entries(sh.eng(move |e, _| e.get_range(&room_id, from_depth, limit as usize, MAX_RESPONSE)).await)
        }
        Msg::Get { blob, ranges } => {
            let data = sh.eng(move |e, _| e.blob(&room_id, &blob)).await;
            match (data, ranges.first()) {
                (Some(data), Some(&(start, end))) => {
                    let groups = bao::group_count(data.len() as u64);
                    let end = end.min(groups).min(start + bao::MAX_GROUPS);
                    if start >= end {
                        Msg::NotFound(blob)
                    } else {
                        let slice = tokio::task::spawn_blocking(move || {
                            bao::encode(&data, (start, end)).map(|sl| (sl, data.len() as u64))
                        })
                        .await
                        .map_err(err)?;
                        match slice {
                            Some((slice, size)) => Msg::Data { blob, ranges: vec![(start, end)], slice, size },
                            None => Msg::NotFound(blob),
                        }
                    }
                }
                _ => Msg::NotFound(blob),
            }
        }
        _ => return Err("unsupported request".into()),
    };
    send_record(&mut s, &mut send, &resp.encode()).await.map_err(err)?;
    let _ = s.close().await;
    Ok(())
}

/// Periodic work: identity refresh, head announcements, verification of
/// provisional peers, blob fetching.
async fn poll(sh: &Arc<Shared>) {
    let tick = {
        let mut t = sh.ticks.lock().unwrap();
        *t += 1;
        *t
    };
    // A pending room becomes active once its chain arrived: refresh keys and identity.
    if sh.ident().pending() {
        let room = sh.room.clone();
        if let Ok(id) = sh.eng(move |e, _| e.net_identity(&room)).await {
            if !id.pending() {
                *sh.ident.lock().unwrap() = id;
                let recs = std::mem::take(&mut *sh.pending_records.lock().unwrap());
                sh.take_records(None, recs).await;
                // Sessions verified while pending (responders) get our records now.
                for (_, s) in sh.verified_sessions() {
                    s.records_sent.store(false, Ordering::Release);
                    sh.send_records(&s).await;
                }
            }
        }
    } else if tick % 20 == 0 {
        // Swarm keys change with Rekey.
        let room = sh.room.clone();
        if let Ok(id) = sh.eng(move |e, _| e.net_identity(&room)).await {
            *sh.ident.lock().unwrap() = id;
        }
    }
    if let Some((heads, max_depth, count)) = sh.heads().await {
        let changed = {
            let mut last = sh.last_heads.lock().unwrap();
            if *last != heads {
                *last = heads.clone();
                true
            } else {
                false
            }
        };
        if changed {
            sh.broadcast(&Msg::Heads { heads, max_depth, count });
        }
    }
    // Sessions with peers that stopped being members (removed, left, or
    // equivocated) end (§6.6). Only on the second check, so that what we
    // queued for the peer (such as heads that confirm its Leave) goes out.
    // Provisional sessions end once our chain shows the peer is not a member
    // any more (§10.3).
    if tick % 5 == 0 {
        let all: Vec<Arc<Sess>> = sh.sessions.lock().unwrap().values().flatten().cloned().collect();
        for s in all {
            let gone = if s.verified.load(Ordering::Relaxed) {
                !sh.verify_claim(&s.claim).await
            } else {
                sh.peer_inactive(&s.claim).await
            };
            if gone && s.doomed.swap(true, Ordering::Relaxed) {
                s.kill.notify_one();
            }
        }
    }
    // Provisional sessions (initiator side) re-check the peer.
    let provisional: Vec<Arc<Sess>> = sh
        .sessions
        .lock()
        .unwrap()
        .values()
        .flatten()
        .filter(|s| !s.verified.load(Ordering::Relaxed))
        .cloned()
        .collect();
    for s in provisional {
        sh.reverify(&s).await;
    }
    if !sh.ident().pending() {
        refresh_own_record(sh).await;
        redial(sh).await;
    } else {
        redial_bootstrap(sh).await;
    }
    // Retry sync while we are pending or have gaps: a single failed request
    // must not leave us stuck until the peer's heads change.
    if tick % 10 == 0 {
        let room_id = sh.ident().room_id;
        let stuck = sh.ident().pending() || !sh.eng(move |e, _| e.missing_parents(&room_id).is_empty()).await;
        let sessions: Vec<(PeerId, Arc<Sess>)> =
            sh.sessions.lock().unwrap().iter().flat_map(|(p, v)| v.iter().map(move |x| (*p, x.clone()))).collect();
        if stuck {
            if !sessions.is_empty() {
                let (peer, sess) = sessions[(tick / 10) as usize % sessions.len()].clone();
                spawn_sync(sh, peer, sess, (Vec::new(), 0, u64::MAX));
            }
        } else {
            // A peer announced heads we still lack (its sync failed): try again.
            for (peer, sess) in sessions {
                let heads = sess.heads.lock().unwrap().clone();
                let hs = heads.clone();
                if !heads.is_empty() && sh.eng(move |e, _| hs.iter().any(|h| !e.has_entry(&room_id, h))).await {
                    spawn_sync(sh, peer, sess, (heads, 0, 0));
                }
            }
        }
    }
    if tick % 4 == 0 {
        start_blob_fetches(sh).await;
    }
    sh.update_counts();
}

/// Addresses worth publishing, best first: confirmed external addresses,
/// relay addresses, then direct listen addresses (non-loopback first).
fn publishable_addrs(st: &NodeStatus, announce_direct: bool) -> Vec<Multiaddr> {
    // Rank: 0 public, 1 relay, 2 private LAN, 3 loopback; link-local and
    // unspecified addresses are never published.
    let rank = |a: &Multiaddr| -> Option<u8> {
        if !is_usable(a) {
            return None;
        }
        if is_relayed(a) {
            return Some(1);
        }
        for p in a.iter() {
            match p {
                Protocol::Ip4(ip) if ip.is_unspecified() || ip.is_link_local() => return None,
                Protocol::Ip6(ip) if ip.is_unspecified() || ip.is_unicast_link_local() => return None,
                Protocol::Ip4(ip) if ip.is_loopback() => return Some(3),
                Protocol::Ip6(ip) if ip.is_loopback() => return Some(3),
                _ => {}
            }
        }
        Some(if is_global(a) { 0 } else { 2 })
    };
    let mut v: Vec<(u8, Multiaddr)> = Vec::new();
    for a in st.external_addrs.iter().chain(st.listen_addrs.iter()) {
        let a = without_p2p_suffix(a);
        if let Some(r) = rank(&a) {
            if r == 1 || announce_direct {
                v.push((r, a));
            }
        }
    }
    v.sort_by_key(|(r, _)| *r);
    let mut seen = HashSet::new();
    let mut out: Vec<Multiaddr> = v.into_iter().map(|(_, a)| a).filter(|a| seen.insert(a.clone())).collect();
    out.truncate(cohort_proto::peer::MAX_ADDRS);
    out
}

/// Drop a trailing `/p2p/<our id>` (confirmed external addresses carry it;
/// dialers add it back). Relay addresses keep their `/p2p/<relay>/p2p-circuit`.
fn without_p2p_suffix(a: &Multiaddr) -> Multiaddr {
    let mut a = a.clone();
    if matches!(a.iter().last(), Some(Protocol::P2p(_))) {
        a.pop();
    }
    a
}

/// Re-sign our record when our addresses change or it gets old, and push it
/// to verified peers (§10.6).
async fn refresh_own_record(sh: &Arc<Shared>) {
    let addrs = publishable_addrs(&sh.status.lock().unwrap(), sh.announce_direct);
    if addrs.is_empty() {
        return;
    }
    let due = match &*sh.own_record.lock().unwrap() {
        None => true,
        Some((a, at)) => *a != addrs || at.elapsed() >= RECORD_REFRESH,
    };
    if !due {
        return;
    }
    let room_id = sh.ident().room_id;
    let pid = sh.status.lock().unwrap().peer_id.parse::<PeerId>().map(|p| p.to_bytes()).unwrap_or_default();
    let raw: Vec<Vec<u8>> = addrs.iter().map(|a| a.to_vec()).collect();
    match sh.eng(move |e, _| e.sign_peer_record(&room_id, pid, raw)).await {
        Ok(rec) => {
            *sh.own_record.lock().unwrap() = Some((addrs, Instant::now()));
            for (_, s) in sh.verified_sessions() {
                let _ = s.tx.send(Msg::PeerRecords(vec![rec.clone()]));
            }
        }
        Err(e) => sh.set_error(format!("peer record: {e}")),
    }
}

/// While pending, keep dialing the invite's bootstrap peers until a session
/// exists (the first attempt may fail, e.g. while the inviter restarts).
async fn redial_bootstrap(sh: &Arc<Shared>) {
    if sh.sessions.lock().unwrap().values().any(|v| !v.is_empty()) {
        return;
    }
    {
        let mut last = sh.last_redial.lock().unwrap();
        if last.is_some_and(|t| t.elapsed() < BOOTSTRAP_REDIAL) {
            return;
        }
        *last = Some(Instant::now());
    }
    sh.dial_peers(sh.ident().bootstrap);
}

/// Periodically dial cached members we are not connected to.
async fn redial(sh: &Arc<Shared>) {
    {
        let mut last = sh.last_redial.lock().unwrap();
        if last.is_some_and(|t| t.elapsed() < REDIAL_INTERVAL) {
            return;
        }
        *last = Some(Instant::now());
    }
    let room_id = sh.ident().room_id;
    let cached = sh.eng(move |e, _| e.cached_peers(&room_id)).await;
    sh.dial_peers(cached.into_iter().take(REDIAL_MAX).collect());
}

async fn start_blob_fetches(sh: &Arc<Shared>) {
    if sh.ident().pending() {
        return;
    }
    let peers = sh.verified_sessions();
    if peers.is_empty() {
        return;
    }
    let room_id = sh.ident().room_id;
    let missing = sh.eng(move |e, _| e.missing_blobs(&room_id)).await;
    for (id, size) in missing {
        if sh.fetching.lock().unwrap().len() >= BLOB_PARALLEL {
            break;
        }
        if !sh.fetching.lock().unwrap().insert(id) {
            continue;
        }
        let sh2 = sh.clone();
        let peers = peers.clone();
        sh.spawn(async move {
            let sh = sh2;
            let start = (id[0] as usize) % peers.len();
            for i in 0..peers.len() {
                let (peer, sess) = &peers[(start + i) % peers.len()];
                match fetch_blob(&sh, *peer, sess, id, size).await {
                    Ok(true) => {
                        sh.status.lock().unwrap().fetched_blobs += 1;
                        break;
                    }
                    Ok(false) => continue,
                    Err(e) => sh.set_error(format!("blob from {peer}: {e}")),
                }
            }
            sh.fetching.lock().unwrap().remove(&id);
        });
    }
}

/// Fetch one blob from one peer in verified ranges. `Ok(false)`: peer lacks it.
async fn fetch_blob(sh: &Arc<Shared>, peer: PeerId, sess: &Sess, id: BlobId, size: u64) -> Result<bool, String> {
    let mut asm = if size > 0 { Some(Assembler::new(id, size).ok_or("bad blob size")?) } else { None };
    loop {
        let range = match &asm {
            Some(a) => match a.next_range() {
                Some(r) => r,
                None => break,
            },
            None => (0, bao::MAX_GROUPS),
        };
        match sh.request(peer, sess, &Msg::Get { blob: id, ranges: vec![range] }).await? {
            Msg::Data { blob, ranges, slice, size: sz } if blob == id && ranges.len() == 1 => {
                let a = match &mut asm {
                    Some(a) if a.size == sz => a,
                    Some(_) => return Err("size mismatch".into()),
                    None => asm.insert(Assembler::new(id, sz).ok_or("bad blob size")?),
                };
                let r = ranges[0];
                if r.0 != range.0 || r.1 > range.1 {
                    return Err("unrequested range".into());
                }
                let slice_ok = {
                    // Verification is CPU work, but slices are at most 256 KiB.
                    a.add(r, &slice)
                };
                if !slice_ok {
                    return Err("verification failed".into());
                }
            }
            Msg::NotFound(_) => return Ok(false),
            _ => return Err("unexpected response".into()),
        }
    }
    let data = asm.and_then(Assembler::finish).ok_or("incomplete blob")?;
    let room_id = sh.ident().room_id;
    sh.eng(move |e, _| e.put_blob_raw(&room_id, &id, &data)).await.map_err(err)?;
    Ok(true)
}
