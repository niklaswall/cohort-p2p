//! Engine operations used by the network layer (`cohort-net`). IDs here are
//! raw bytes, not hex: these calls never cross the UI boundary.

use crate::engine::{parse_room_id, Engine};
use crate::error::{Error, Result};
use crate::fsutil::now_ms;
use cohort_proto::cbor;
use cohort_proto::chain::Status;
use cohort_proto::crypto::{self, SigningKey};
use cohort_proto::entry::{Entry, Public};
use cohort_proto::invite::InvitePayload;
use cohort_proto::peer::{PeerRecord, SignedPeerRecord};
use cohort_proto::session::RejectCode;
use cohort_proto::types::{BlobId, EntryId, Id32, Kind, MemberId};

/// Grace period during which the previous epoch's swarm key still opens
/// sessions (spec §10.2).
const SWARM_KEY_GRACE_MS: u64 = 7 * 86_400_000;
/// Peer records are kept this long (spec §10.6: at least 90 days).
const PEER_RETENTION_MS: u64 = 90 * 86_400_000;
/// Records dated further in the future than this are refused.
const MAX_CLOCK_SKEW_MS: u64 = 10 * 60_000;
const PEER_CACHE_FILE: &str = "peers.bin";

/// (libp2p peer id bytes, multiaddr bytes) for dialing.
pub type PeerAddrs = (Vec<u8>, Vec<Vec<u8>>);

/// Everything a room's network node needs to know about this device.
#[derive(Clone)]
pub struct NetIdentity {
    pub room_id: Id32,
    /// Current swarm key first, then grace-period keys.
    pub swarm_keys: Vec<[u8; 32]>,
    pub signing_seed: [u8; 32],
    pub member_id: MemberId,
    /// Our signed `Join`, while the room is pending.
    pub join: Option<Vec<u8>>,
    /// Seed of this room's libp2p identity (one identity per room, D19). Derived
    /// locally from the room signing seed; never leaves the device.
    pub p2p_seed: [u8; 32],
    /// Bootstrap peers from the invite: (libp2p peer id bytes, multiaddr bytes).
    pub bootstrap: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
}

impl NetIdentity {
    pub fn signer(&self) -> SigningKey {
        SigningKey::from_seed(self.signing_seed)
    }
    pub fn pending(&self) -> bool {
        self.join.is_some()
    }
}

impl Engine {
    /// Whether to look for new releases (D41). On by default.
    pub fn update_check(&self) -> Result<bool> {
        Ok(!self.keystore_ref()?.data.no_update_check)
    }

    pub fn set_update_check(&mut self, on: bool) -> Result<()> {
        let ks = self.ks()?;
        ks.data.no_update_check = !on;
        ks.save()
    }

    /// Device-wide network settings (D33).
    pub fn net_settings(&self) -> Result<crate::keystore::NetSettings> {
        Ok(self.keystore_ref()?.data.net.clone())
    }

    pub fn set_net_settings(&mut self, settings: crate::keystore::NetSettings) -> Result<()> {
        let ks = self.ks()?;
        ks.data.net = settings;
        ks.save()
    }

    /// Listen ports of a room on this device (D35).
    pub fn room_ports(&self, room: &str) -> Result<crate::keystore::RoomPorts> {
        let id = parse_room_id(room)?;
        let ks = self.keystore_ref()?;
        Ok(ks.data.rooms.get(&id).ok_or_else(|| Error::msg("unknown room"))?.ports)
    }

    /// Store a room's ports. Callers should use `cohort_net::set_room_ports`,
    /// which also rejects ports that another room uses.
    pub fn set_room_ports(&mut self, room: &str, ports: crate::keystore::RoomPorts) -> Result<()> {
        let id = parse_room_id(room)?;
        let ks = self.ks()?;
        ks.data.rooms.get_mut(&id).ok_or_else(|| Error::msg("unknown room"))?.ports = ports;
        ks.save()
    }

    /// Rooms that should have a network node: active and pending.
    pub fn net_rooms(&self) -> Vec<String> {
        self.rooms().into_iter().map(|r| r.id).collect()
    }

    pub fn net_identity(&self, room: &str) -> Result<NetIdentity> {
        let id = parse_room_id(room)?;
        let ks = self.keystore_ref()?;
        let s = ks.data.rooms.get(&id).ok_or_else(|| Error::msg("unknown room"))?;
        let signer = SigningKey::from_seed(s.dsa_seed);
        let p2p_seed = crypto::kdf("cohort/1 local p2p-identity", &s.dsa_seed);
        if let Some(p) = &s.pending {
            let payload = cbor::decode(&p.invite_payload).and_then(|v| InvitePayload::from_value(&v))?;
            return Ok(NetIdentity {
                room_id: id,
                swarm_keys: vec![payload.swarm_key],
                signing_seed: s.dsa_seed,
                member_id: signer.member_id(),
                join: Some(p.join_entry.clone()),
                p2p_seed,
                bootstrap: payload.bootstrap.peers.iter().map(|b| (b.peer_id.clone(), b.addrs.clone())).collect(),
            });
        }
        let r = self.room_ref(&id)?;
        let mut swarm_keys = Vec::new();
        let epochs = &r.state.epochs;
        if let Some(cur) = epochs.last() {
            if let Some(k) = r.epochs.get(&cur.id).and_then(|e| e.swarm) {
                swarm_keys.push(k);
            }
            let opened = r.dag.get(&cur.entry).map(|e| e.header.time).unwrap_or(0);
            if epochs.len() >= 2 && opened + SWARM_KEY_GRACE_MS > now_ms() {
                if let Some(k) = r.epochs.get(&epochs[epochs.len() - 2].id).and_then(|e| e.swarm) {
                    swarm_keys.push(k);
                }
            }
        }
        if swarm_keys.is_empty() {
            return Err(Error::msg("no swarm key for this room"));
        }
        Ok(NetIdentity {
            room_id: id,
            swarm_keys,
            signing_seed: s.dsa_seed,
            member_id: signer.member_id(),
            join: None,
            p2p_seed,
            bootstrap: Vec::new(),
        })
    }

    /// Current ML-DSA key of an active member, for session verification.
    /// Equivocating members count as removed (§6.6).
    pub fn member_key(&self, room: &Id32, member: &MemberId) -> Option<Vec<u8>> {
        let r = self.room_ref(room).ok()?;
        let m = r.state.members.get(member)?;
        (m.status == Status::Active && !r.state.equivocators.contains(member)).then(|| m.keys.dsa_pk.clone())
    }

    /// Whether our chain shows that `member` was a member and is not any more
    /// (removed, left, or equivocated). Unknown members are not inactive: we
    /// may just be behind (§10.3).
    pub fn member_inactive(&self, room: &Id32, member: &MemberId) -> bool {
        self.room_ref(room).is_ok_and(|r| {
            r.state.members.get(member).is_some_and(|m| m.status != Status::Active || r.state.equivocators.contains(member))
        })
    }

    /// Whether `entry` is `head` or one of its ancestors (both known here).
    pub fn is_ancestor_or_self(&self, room: &Id32, entry: &EntryId, head: &EntryId) -> bool {
        self.room_ref(room).is_ok_and(|r| r.dag.contains(head) && r.dag.is_ancestor_or_self(entry, head))
    }

    /// Validate and commit a `Join` presented in a session (§10.3, §9.5).
    /// Returns the new member's id and ML-DSA key.
    pub fn accept_join(&mut self, room: &Id32, join: &[u8]) -> std::result::Result<(MemberId, Vec<u8>), RejectCode> {
        let e = Entry::decode(join, 16 * 1024 * 1024).map_err(|_| RejectCode::BadAuth)?;
        if e.header.kind != Kind::Join || e.header.room_id != *room {
            return Err(RejectCode::BadAuth);
        }
        let Ok(Public::Join { keys, .. }) = e.public() else { return Err(RejectCode::BadAuth) };
        if e.header.author != crypto::member_id(&keys.dsa_pk) {
            return Err(RejectCode::BadAuth);
        }
        let hex = hex::encode(room);
        let r = self.room_mut_ref(room).map_err(|_| RejectCode::UnknownInvite)?;
        if !r.dag.contains(&e.id) {
            r.ingest(join).map_err(|_| RejectCode::BadAuth)?;
            r.refresh();
        }
        if !r.dag.contains(&e.id) {
            return Err(RejectCode::UnknownInvite); // the invite entry is not known here yet
        }
        if !r.state.accepted.contains(&e.id) {
            return Err(if r.state.duplicate_joins.contains(&e.id) {
                RejectCode::InviteConsumed
            } else if e.header.time > now_ms() + 300_000 {
                RejectCode::BadAuth
            } else {
                RejectCode::InviteExpired
            });
        }
        // The Join is committed (stored durably). Deliver keys right away (§9.7).
        let _ = self.deliver_keys(&hex);
        Ok((e.header.author, keys.dsa_pk))
    }

    /// (heads, max depth, entry count)
    pub fn heads(&self, room: &Id32) -> Option<(Vec<EntryId>, u64, u64)> {
        let r = self.room_ref(room).ok()?;
        let heads = r.dag.heads();
        let max = heads.iter().filter_map(|h| r.dag.depth(h)).max().unwrap_or(0);
        Some((heads, max, r.dag.len() as u64))
    }

    pub fn has_entry(&self, room: &Id32, id: &EntryId) -> bool {
        self.room_ref(room).is_ok_and(|r| r.dag.contains(id))
    }

    /// Requested entries we have, as encoded bytes, up to `max_bytes` in total.
    pub fn get_entries(&self, room: &Id32, ids: &[EntryId], max_bytes: usize) -> Vec<Vec<u8>> {
        let Ok(r) = self.room_ref(room) else { return Vec::new() };
        let mut out = Vec::new();
        let mut size = 0;
        for id in ids {
            if let Some(e) = r.dag.get(id) {
                if size + e.bytes.len() > max_bytes && !out.is_empty() {
                    break;
                }
                size += e.bytes.len();
                out.push(e.bytes.clone());
            }
        }
        out
    }

    /// Entries with depth ≥ `from_depth` in total order, at most `limit`
    /// entries and about `max_bytes`.
    pub fn get_range(&self, room: &Id32, from_depth: u64, limit: usize, max_bytes: usize) -> Vec<Vec<u8>> {
        let Ok(r) = self.room_ref(room) else { return Vec::new() };
        let mut out = Vec::new();
        let mut size = 0;
        for e in r.dag.ordered().filter(|e| e.header.depth >= from_depth) {
            if out.len() >= limit || (size + e.bytes.len() > max_bytes && !out.is_empty()) {
                break;
            }
            size += e.bytes.len();
            out.push(e.bytes.clone());
        }
        out
    }

    pub fn missing_parents(&self, room: &Id32) -> Vec<EntryId> {
        self.room_ref(room).map(|r| r.dag.missing_parents()).unwrap_or_default()
    }

    /// A blob we hold and may serve (still required: not purged or collected).
    pub fn blob(&self, room: &Id32, id: &BlobId) -> Option<Vec<u8>> {
        let r = self.room_ref(room).ok()?;
        if !r.has_blob(id) || !r.state.required_blobs(now_ms()).contains_key(id) {
            return None;
        }
        r.read_blob(id).ok()
    }

    /// Required blobs that are not stored locally, with their announced size
    /// (0 if unknown).
    pub fn missing_blobs(&self, room: &Id32) -> Vec<(BlobId, u64)> {
        let Ok(r) = self.room_ref(room) else { return Vec::new() };
        let mut v: Vec<(BlobId, u64)> =
            r.state.required_blobs(now_ms()).into_iter().filter(|(id, _)| !r.has_blob(id)).collect();
        v.sort();
        v
    }

    pub fn put_blob_raw(&mut self, room: &Id32, id: &BlobId, data: &[u8]) -> Result<()> {
        self.room_mut_ref(room)?.put_blob(id, data)
    }

    // --- Peer records (§10.6) -------------------------------------------

    /// Local key for the peer cache file. Derived from the room signing seed,
    /// so the file is unreadable without the unlocked keystore.
    fn peer_cache_key(&self, room: &Id32) -> Result<[u8; 32]> {
        let ks = self.keystore_ref()?;
        let s = ks.data.rooms.get(room).ok_or_else(|| Error::msg("unknown room"))?;
        Ok(crypto::kdf("cohort/1 local peer-cache", &s.dsa_seed))
    }

    fn load_peers(&mut self, room: &Id32) -> Result<()> {
        if self.room_ref(room)?.peers.is_some() {
            return Ok(());
        }
        let key = self.peer_cache_key(room)?;
        let r = self.room_mut_ref(room)?;
        let mut map = std::collections::BTreeMap::new();
        if let Ok(raw) = std::fs::read(r.dir.join(PEER_CACHE_FILE)) {
            // A cache that does not decrypt (e.g. after a key change) is dropped.
            if raw.len() > 24 {
                let nonce: [u8; 24] = raw[..24].try_into().unwrap();
                if let Ok(pt) = crypto::aead_open(&key, &nonce, &raw[24..], b"cohort peer cache") {
                    if let Ok(v) = cbor::decode(&pt) {
                        for rec in cbor::as_array(&v).map(cohort_proto::peer::decode_list).unwrap_or_default() {
                            map.insert(rec.record.member_id, rec);
                        }
                    }
                }
            }
        }
        r.peers = Some(map);
        Ok(())
    }

    fn save_peers(&self, room: &Id32) -> Result<()> {
        let key = self.peer_cache_key(room)?;
        let r = self.room_ref(room)?;
        let Some(map) = &r.peers else { return Ok(()) };
        let recs: Vec<SignedPeerRecord> = map.values().cloned().collect();
        let pt = cbor::encode(&cohort_proto::peer::list_value(&recs));
        let nonce: [u8; 24] = crypto::random();
        let mut out = nonce.to_vec();
        out.extend(crypto::aead_seal(&key, &nonce, &pt, b"cohort peer cache"));
        crate::fsutil::write_atomic(&r.dir.join(PEER_CACHE_FILE), &out, true)
    }

    /// Whether a record may be used: from an active member, signed with
    /// their current key, and not expired or from the future.
    fn peer_record_valid(&self, room: &Id32, rec: &SignedPeerRecord, now: u64) -> bool {
        rec.record.issued_at + PEER_RETENTION_MS > now
            && rec.record.issued_at <= now + MAX_CLOCK_SKEW_MS
            && self.member_key(room, &rec.record.member_id).is_some_and(|pk| rec.verify(&pk))
    }

    /// Our cached records (including our own), for a new session. At most 256,
    /// newest first.
    pub fn peer_records(&mut self, room: &Id32) -> Vec<SignedPeerRecord> {
        if self.load_peers(room).is_err() {
            return Vec::new();
        }
        let now = now_ms();
        let Ok(r) = self.room_ref(room) else { return Vec::new() };
        let mut v: Vec<SignedPeerRecord> = r
            .peers
            .iter()
            .flat_map(|m| m.values())
            .filter(|rec| self.peer_record_valid(room, rec, now))
            .cloned()
            .collect();
        v.sort_by(|a, b| b.record.issued_at.cmp(&a.record.issued_at));
        v.truncate(256);
        v
    }

    /// Store received records that are valid and newer than what we have.
    /// Returns the accepted records (to flood on, §10.6) and the addresses of
    /// other members' peers among them (to dial).
    pub fn add_peer_records(&mut self, room: &Id32, recs: Vec<SignedPeerRecord>) -> (Vec<SignedPeerRecord>, Vec<PeerAddrs>) {
        if self.load_peers(room).is_err() {
            return (Vec::new(), Vec::new());
        }
        let now = now_ms();
        let mut accepted = Vec::new();
        let me = self.keystore_ref().ok().and_then(|k| k.data.rooms.get(room)).map(|s| SigningKey::from_seed(s.dsa_seed).member_id());
        let mut fresh = Vec::new();
        let mut changed = false;
        for rec in recs {
            let newer = self
                .room_ref(room)
                .ok()
                .and_then(|r| r.peers.as_ref())
                .is_some_and(|m| m.get(&rec.record.member_id).is_none_or(|old| old.record.issued_at < rec.record.issued_at));
            if !newer || !self.peer_record_valid(room, &rec, now) {
                continue;
            }
            if Some(rec.record.member_id) != me {
                fresh.push((rec.record.peer_id.clone(), rec.record.addrs.clone()));
            }
            if let Ok(r) = self.room_mut_ref(room) {
                r.peers.get_or_insert_default().insert(rec.record.member_id, rec.clone());
                accepted.push(rec);
                changed = true;
            }
        }
        if changed {
            let _ = self.save_peers(room);
        }
        (accepted, fresh)
    }

    /// Sign and store our own record for the given addresses.
    pub fn sign_peer_record(&mut self, room: &Id32, peer_id: Vec<u8>, mut addrs: Vec<Vec<u8>>) -> Result<SignedPeerRecord> {
        self.load_peers(room)?;
        addrs.truncate(cohort_proto::peer::MAX_ADDRS);
        if addrs.is_empty() {
            return Err(Error::msg("no addresses to publish"));
        }
        let ks = self.keystore_ref()?;
        let s = ks.data.rooms.get(room).ok_or_else(|| Error::msg("unknown room"))?;
        let signer = SigningKey::from_seed(s.dsa_seed);
        let rec = PeerRecord { member_id: signer.member_id(), peer_id, addrs, issued_at: now_ms() }.sign(&signer);
        self.room_mut_ref(room)?.peers.get_or_insert_default().insert(rec.record.member_id, rec.clone());
        self.save_peers(room)?;
        Ok(rec)
    }

    /// Other members' cached peers, newest first, for dialing on start and
    /// for an invite's bootstrap list.
    pub fn cached_peers(&mut self, room: &Id32) -> Vec<PeerAddrs> {
        let me = self.keystore_ref().ok().and_then(|k| k.data.rooms.get(room)).map(|s| SigningKey::from_seed(s.dsa_seed).member_id());
        self.peer_records(room)
            .into_iter()
            .filter(|r| Some(r.record.member_id) != me)
            .map(|r| (r.record.peer_id, r.record.addrs))
            .collect()
    }
}
