//! Client engine: keystore, rooms, and the operations the UI calls.
//!
//! IDs cross the UI boundary as lowercase hex strings.

use crate::error::{Error, Result};
use crate::files::{ExistingNode, ExportItem, ExportPlan, ImportTarget, Prepared, UpdateTarget};
use crate::fsutil::now_ms;
use crate::keystore::{EpochSecret, Keystore, PendingJoin, RoomSecrets};
use crate::room::Room;
use cohort_proto::cbor;
use cohort_proto::crypto::{self, Argon2Params, KemKey, SigningKey};
use cohort_proto::entry::{self, Entry, EpochKeys, GenesisPrivate, Header, KeyWrap, MemberKeys, Public, RekeyPrivate};
use cohort_proto::invite::{self, InvitePayload};
use cohort_proto::tree::{self, normalize_name, Node, Op, OpCtx, Tree};
use cohort_proto::types::{BlobId, EntryId, Id32, Kind, MemberId, NodeId, Role, RoomParams, VersionId, ROOT_NODE, ZERO32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Target size of one Content entry before splitting a large change.
const BATCH_BYTES: usize = 512 * 1024;

// ------------------------------------------------------------ UI types

#[derive(Serialize, Clone, Debug)]
pub struct RoomSummary {
    pub id: String,
    pub name: String,
    pub role: Option<String>,
    /// Accepted an invite but not synced yet (needs the network, milestone 2).
    pub pending: bool,
    pub members: usize,
    /// Alerts for this device that were not dismissed (D50).
    pub alerts: usize,
}

/// Something admins should know about a room (D50).
#[derive(Serialize, Clone, Debug)]
pub struct Alert {
    /// Stable ID, for dismissing.
    pub id: String,
    /// "leaked_invite" (an invite was used twice, §9.6), "equivocation"
    /// (conflicting key updates, §6.6), "rekey" (members who should not may
    /// hold the current keys, §6.3), or "joined" (a new member, §9.6).
    pub kind: &'static str,
    /// The member concerned: who used the invite, equivocated, or joined.
    pub member: Option<String>,
    pub member_name: Option<String>,
    pub role: Option<String>,
    /// The invite's label (leaked_invite, joined).
    pub label: Option<String>,
    pub time: u64,
    /// Members holding stale keys (rekey), or extra uses (leaked_invite).
    pub count: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct DirNode {
    pub id: String,
    pub name: String,
    pub children: Vec<DirNode>,
}

#[derive(Serialize, Clone, Debug)]
pub struct FileRow {
    pub id: String,
    pub name: String,
    pub is_dir: bool,
    pub size: Option<u64>,
    /// When the node was created in the room (ms).
    pub created: u64,
    /// When the current version was added in the room (ms).
    pub updated: u64,
    pub conflicts: usize,
    /// All blobs of the current version are stored locally.
    pub local: bool,
}

/// A room's settings (§6.10), visible to every member.
#[derive(Serialize, Clone, Debug)]
pub struct RoomSettingsInfo {
    /// False if this device has no content key (replicas): then name and
    /// description are unknown.
    pub readable: bool,
    pub name: String,
    pub description: Option<String>,
    pub retention_days: u64,
    pub invite_ttl_days: u64,
    pub cdc_min: u64,
    pub cdc_avg: u64,
    pub cdc_max: u64,
    pub max_entry_size: u64,
    pub can_edit: bool,
}

/// Settings an owner changes; `None` keeps the current value. An empty
/// description removes it.
#[derive(Deserialize, Clone, Debug, Default)]
pub struct RoomSettingsChange {
    pub name: Option<String>,
    pub description: Option<String>,
    pub retention_days: Option<u64>,
    pub invite_ttl_days: Option<u64>,
}

#[derive(Serialize, Clone, Debug)]
pub struct SearchHit {
    pub room_id: String,
    pub room_name: String,
    pub id: String,
    pub parent_id: String,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: Option<u64>,
    pub created: u64,
    pub updated: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct RoomStatus {
    pub room_id: String,
    pub required_blobs: usize,
    pub local_blobs: usize,
    pub required_bytes: u64,
    pub local_bytes: u64,
    /// Files (current versions) in the room, and how many are fully stored locally.
    pub files_total: usize,
    pub files_local: usize,
    /// Percentage of files fully stored locally (100 when the room has no files).
    pub local_percent: f64,
    pub entries: usize,
    pub pending_entries: usize,
    pub undecryptable_entries: usize,
    pub network: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct MemberRow {
    pub id: String,
    pub display_name: Option<String>,
    pub device_name: Option<String>,
    pub role: String,
    /// "active" | "removed" | "left"
    pub status: String,
    pub is_me: bool,
    pub recovery: bool,
    /// We may remove this member (§5.1).
    pub can_remove: bool,
    /// Roles we may give this member, including the current one; empty if
    /// we may not change it.
    pub assignable_roles: Vec<String>,
    /// May still hold the current keys although it should not: rotate keys (§6.3).
    pub stale_key: bool,
    /// Signed conflicting key updates (§6.6): treated as removed.
    pub equivocated: bool,
    /// Joined with an invite that someone else tried to use too (§9.6).
    pub invite_reused: bool,
}

/// An invite that has not been used, revoked, or expired yet (§9).
#[derive(Serialize, Clone, Debug)]
pub struct InviteRow {
    pub id: String,
    pub role: String,
    pub label: Option<String>,
    pub created: u64,
    pub expires_at: u64,
    pub created_by: String,
    pub created_by_name: Option<String>,
    /// We may revoke it (D49: the rights needed to create it).
    pub can_revoke: bool,
}

/// Result of a membership change.
#[derive(Serialize, Clone, Debug)]
pub struct MemberChange {
    /// Some members may still hold the current keys: the caller should offer
    /// to rotate them (D47).
    pub rekey_needed: bool,
    pub can_rekey: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct InviteInfo {
    pub room_id: String,
    pub room_name: Option<String>,
    pub role: String,
    pub expires_at: u64,
    pub already_member: bool,
}

pub struct CreatedInvite {
    pub bytes: Vec<u8>,
    pub words: String,
    pub expires_at: u64,
}

/// One version of a file, for the Versions dialog.
#[derive(Serialize, Clone, Debug)]
pub struct VersionRow {
    pub id: String,
    /// "current", "conflict" (§7.3), or "old": superseded or deleted, and
    /// still restorable within the retention period (§8.5).
    pub state: &'static str,
    pub author: String,
    pub author_name: Option<String>,
    /// When the version was added in the room (ms).
    pub time: u64,
    /// Modification time of the file it was made from (ms).
    pub mtime: u64,
    pub size: u64,
    /// All blobs of the version are stored locally.
    pub local: bool,
}

/// A deletion within the retention period: (target, delete context,
/// [(file node, version to restore)]).
type Deletion = (NodeId, tree::OpCtx, Vec<(NodeId, tree::Version)>);

/// A deletion that can be undone (D45).
#[derive(Serialize, Clone, Debug)]
pub struct DeletedRow {
    /// The deleted file or folder.
    pub id: String,
    pub name: String,
    pub is_dir: bool,
    /// Where it was, e.g. "/Reports/".
    pub folder: String,
    pub deleted_at: u64,
    pub deleted_by: String,
    pub deleted_by_name: Option<String>,
    /// Files that a restore brings back, and their size.
    pub files: usize,
    pub size: u64,
    pub can_restore: bool,
    pub can_purge: bool,
}

/// See [`Engine::open_plan`].
pub struct OpenPlan {
    pub name: String,
    pub version: VersionId,
    /// We may upload changes.
    pub writable: bool,
    pub files: ExportPlan,
}

// ------------------------------------------------------------ helpers

fn export_item(rel_path: PathBuf, v: &tree::Version) -> ExportItem {
    ExportItem {
        rel_path,
        version_id: v.id,
        file_key: v.file_key,
        manifest: v.manifest.clone(),
        size: v.size,
        mtime: v.mtime,
    }
}

pub fn id_hex(b: &[u8]) -> String {
    hex::encode(b)
}

pub fn parse_room_id(s: &str) -> Result<Id32> {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| Error::msg("bad room id"))
}

pub fn parse_entry_id(s: &str) -> Result<EntryId> {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| Error::msg("bad entry id"))
}

pub fn parse_node_id(s: &str) -> Result<NodeId> {
    if s.is_empty() || s == "root" {
        return Ok(ROOT_NODE);
    }
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| Error::msg("bad node id"))
}

fn fold(s: &str) -> String {
    s.nfkc().collect::<String>().to_lowercase()
}

fn require(role: Option<Role>, min: Role, what: &str) -> Result<()> {
    match role {
        Some(r) if r >= min => Ok(()),
        _ => Err(Error::msg(format!("you need at least the {} role to {what}", min.name()))),
    }
}

// ------------------------------------------------------------ engine

pub struct Engine {
    data_dir: PathBuf,
    keystore: Option<Keystore>,
    rooms: BTreeMap<Id32, Room>,
    argon: fn() -> Argon2Params,
    room_params: RoomParams,
}

impl Engine {
    /// `COHORT_DATA_DIR`, else `cohort` in the platform data dir
    /// (`~/.local/share`, on macOS `~/Library/Application Support`).
    pub fn default_data_dir() -> PathBuf {
        if let Some(d) = std::env::var_os("COHORT_DATA_DIR") {
            return PathBuf::from(d);
        }
        dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("cohort")
    }

    pub fn default_download_dir() -> PathBuf {
        dirs::download_dir().or_else(dirs::home_dir).unwrap_or_else(|| PathBuf::from("."))
    }

    pub fn new(data_dir: PathBuf) -> Engine {
        Engine { data_dir, keystore: None, rooms: BTreeMap::new(), argon: Argon2Params::default, room_params: RoomParams::default() }
    }

    /// Faster (insecure) Argon2 parameters, for tests only.
    #[doc(hidden)]
    pub fn with_test_kdf(mut self) -> Self {
        self.argon = || Argon2Params { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        self
    }

    /// Room parameters for newly created rooms (tests use tiny chunks).
    #[doc(hidden)]
    pub fn with_room_params(mut self, p: RoomParams) -> Self {
        self.room_params = p;
        self
    }

    fn keystore_path(&self) -> PathBuf {
        self.data_dir.join("keystore")
    }
    fn room_dir(&self, id: &Id32) -> PathBuf {
        self.data_dir.join("rooms").join(hex::encode(id))
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
    pub fn keystore_exists(&self) -> bool {
        Keystore::exists(&self.keystore_path())
    }
    pub fn is_unlocked(&self) -> bool {
        self.keystore.is_some()
    }

    pub fn create_keystore(&mut self, passphrase: &str) -> Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        self.keystore = Some(Keystore::create(&self.keystore_path(), passphrase, (self.argon)())?);
        self.rooms.clear();
        Ok(())
    }

    pub fn unlock(&mut self, passphrase: &str) -> Result<()> {
        let ks = Keystore::unlock(&self.keystore_path(), passphrase)?;
        let mut rooms = BTreeMap::new();
        let mut learned = false;
        for s in ks.data.rooms.values().filter(|s| s.pending.is_none()) {
            match Room::open(self.room_dir(&s.room_id), s) {
                Ok(r) => {
                    learned |= r.epochs != s.epochs;
                    rooms.insert(s.room_id, r);
                }
                Err(e) => eprintln!("cohort: cannot open room {}: {e}", hex::encode(s.room_id)),
            }
        }
        self.keystore = Some(ks);
        self.rooms = rooms;
        if learned {
            self.sync_keys()?;
        }
        Ok(())
    }

    pub fn lock(&mut self) {
        self.rooms.clear();
        self.keystore = None;
    }

    pub(crate) fn ks(&mut self) -> Result<&mut Keystore> {
        self.keystore.as_mut().ok_or_else(|| Error::msg("keystore is locked"))
    }

    /// Persist epoch keys learned by rooms into the keystore.
    fn sync_keys(&mut self) -> Result<()> {
        let updates: Vec<(Id32, BTreeMap<Id32, EpochSecret>)> = self.rooms.iter().map(|(id, r)| (*id, r.epochs.clone())).collect();
        let ks = self.ks()?;
        let mut changed = false;
        for (id, epochs) in updates {
            if let Some(s) = ks.data.rooms.get_mut(&id) {
                if s.epochs != epochs {
                    s.epochs = epochs;
                    changed = true;
                }
            }
        }
        if changed {
            ks.save()?;
        }
        Ok(())
    }

    pub(crate) fn keystore_ref(&self) -> Result<&Keystore> {
        self.keystore.as_ref().ok_or_else(|| Error::msg("keystore is locked"))
    }
    pub(crate) fn room_ref(&self, id: &Id32) -> Result<&Room> {
        self.rooms.get(id).ok_or_else(|| Error::msg("unknown room"))
    }
    pub(crate) fn room_mut_ref(&mut self, id: &Id32) -> Result<&mut Room> {
        self.rooms.get_mut(id).ok_or_else(|| Error::msg("unknown room"))
    }

    fn room(&self, id: &str) -> Result<&Room> {
        self.rooms.get(&parse_room_id(id)?).ok_or_else(|| Error::msg("unknown room"))
    }
    fn room_mut(&mut self, id: &str) -> Result<&mut Room> {
        let id = parse_room_id(id)?;
        self.rooms.get_mut(&id).ok_or_else(|| Error::msg("unknown room"))
    }

    // -------------------------------------------------------- rooms

    pub fn rooms(&self) -> Vec<RoomSummary> {
        let mut out: Vec<RoomSummary> = self
            .rooms
            .values()
            .map(|r| RoomSummary {
                id: id_hex(&r.id),
                name: r.name.clone(),
                role: r.state.role_of(&r.me).map(|x| x.name().to_string()),
                pending: false,
                members: r.state.members.values().filter(|m| m.status == cohort_proto::chain::Status::Active).count(),
                alerts: self.room_alerts(r).len(),
            })
            .collect();
        if let Some(ks) = &self.keystore {
            for s in ks.data.rooms.values() {
                if let Some(p) = &s.pending {
                    let payload = cbor::decode(&p.invite_payload).ok().and_then(|v| InvitePayload::from_value(&v).ok());
                    out.push(RoomSummary {
                        id: id_hex(&s.room_id),
                        name: payload
                            .as_ref()
                            .and_then(|p| p.room_name.clone())
                            .unwrap_or_else(|| format!("Room {}", &id_hex(&s.room_id)[..8])),
                        role: payload.map(|p| p.role.name().to_string()),
                        pending: true,
                        members: 0,
                        alerts: 0,
                    });
                }
            }
        }
        out
    }

    /// Create a room. Returns (room id, recovery phrase if requested).
    pub fn create_room(&mut self, name: &str, display_name: Option<&str>, with_recovery: bool) -> Result<(String, Option<String>)> {
        let name = name.trim();
        if name.is_empty() || name.len() > 255 {
            return Err(Error::msg("room name must be 1–255 bytes"));
        }
        self.ks()?;
        let dsa = SigningKey::generate();
        let kem = KemKey::generate();
        let recovery = with_recovery.then(invite::generate_recovery);
        let keys = EpochKeys { swarm_key: crypto::random(), content_key: Some(crypto::random()) };
        let rekey_nonce: [u8; 32] = crypto::random();
        let mut wraps = vec![KeyWrap::wrap(dsa.member_id(), kem.encapsulation_key(), &ZERO32, &rekey_nonce, &keys)?];
        if let Some(r) = &recovery {
            wraps.push(KeyWrap::wrap(r.dsa.member_id(), r.kem.encapsulation_key(), &ZERO32, &rekey_nonce, &keys)?);
        }
        let public = Public::Genesis {
            creator: MemberKeys { dsa_pk: dsa.public_key().to_vec(), kem_ek: kem.encapsulation_key().to_vec() },
            params: self.room_params.clone(),
            rekey_nonce,
            wraps,
            recovery: recovery.as_ref().map(|r| MemberKeys {
                dsa_pk: r.dsa.public_key().to_vec(),
                kem_ek: r.kem.encapsulation_key().to_vec(),
            }),
        };
        let mut h = Header {
            room_id: ZERO32,
            kind: Kind::Genesis,
            author: dsa.member_id(),
            seq: 0,
            parents: vec![],
            depth: 0,
            time: now_ms(),
            epoch_id: ZERO32,
            public: public.to_value(),
            private: None,
        };
        let gp = GenesisPrivate {
            room_name: name.to_string(),
            description: None,
            display_name: display_name.map(str::to_string),
            device_name: None,
        };
        entry::seal_private(&mut h, keys.content_key.as_ref().unwrap(), &gp.to_value());
        let genesis = Entry::sign(h, &dsa);
        let room_id = genesis.id;
        let secrets = RoomSecrets {
            room_id,
            dsa_seed: *dsa.seed(),
            kem_seeds: vec![*kem.seed()],
            epochs: [(room_id, EpochSecret { swarm: Some(keys.swarm_key), content: keys.content_key })].into(),
            display_name: display_name.map(str::to_string),
            pending: None,
            ports: Default::default(),
            dismissed: Default::default(),
        };
        // Save the keys before writing room data, so a crash cannot orphan the room.
        {
            let ks = self.ks()?;
            ks.data.rooms.insert(room_id, secrets.clone());
            ks.save()?;
        }
        let room = Room::create(self.room_dir(&room_id), genesis, &secrets)?;
        self.rooms.insert(room_id, room);
        Ok((id_hex(&room_id), recovery.map(|r| r.words)))
    }

    // -------------------------------------------------------- browsing

    pub fn dir_tree(&self, room: &str) -> Result<DirNode> {
        let r = self.room(room)?;
        fn build(t: &Tree, id: NodeId, name: String) -> DirNode {
            let children = t
                .display_names(&id)
                .into_iter()
                .filter(|(cid, _)| t.nodes[cid].is_dir)
                .map(|(cid, n)| build(t, cid, n))
                .collect();
            DirNode { id: id_hex(&id), name, children }
        }
        Ok(build(&r.tree, ROOT_NODE, r.name.clone()))
    }

    /// All blobs of the node's current version are stored locally. For index
    /// manifests only the index is checked here, its chunks need decryption.
    fn is_local(r: &Room, n: &Node) -> bool {
        n.current().is_none_or(|v| Self::version_local(r, &v.version))
    }

    fn version_local(r: &Room, v: &tree::Version) -> bool {
        match &v.manifest {
            tree::Manifest::Inline(c) => c.iter().all(|c| r.has_blob(&c.blob_id)),
            tree::Manifest::Index(id) => r
                .read_blob(id)
                .ok()
                .and_then(|b| cohort_proto::blob::decrypt_index(&v.file_key, &v.id, id, &b).ok())
                .is_some_and(|chunks| chunks.iter().all(|c| r.has_blob(&c.blob_id))),
        }
    }

    fn row(r: &Room, n: &Node, display: String) -> FileRow {
        let cur = n.current();
        let local = Self::is_local(r, n);
        FileRow {
            id: id_hex(&n.id),
            name: display,
            is_dir: n.is_dir,
            size: cur.map(|v| v.version.size),
            created: n.created.time,
            updated: cur.map(|v| v.ctx.time).unwrap_or(n.created.time),
            conflicts: n.conflicts().len(),
            local,
        }
    }

    pub fn list(&self, room: &str, dir: &str) -> Result<Vec<FileRow>> {
        let r = self.room(room)?;
        let dir = parse_node_id(dir)?;
        if dir != ROOT_NODE && !r.tree.is_visible(&dir) {
            return Err(Error::msg("folder not found"));
        }
        Ok(r.tree.display_names(&dir).into_iter().map(|(id, name)| Self::row(r, &r.tree.nodes[&id], name)).collect())
    }

    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        let q = fold(query.trim());
        if q.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for r in self.rooms.values() {
            for n in r.tree.nodes.values() {
                if !fold(&n.name).contains(&q) || !r.tree.is_visible(&n.id) {
                    continue;
                }
                let row = Self::row(r, n, n.name.clone());
                hits.push(SearchHit {
                    room_id: id_hex(&r.id),
                    room_name: r.name.clone(),
                    id: row.id,
                    parent_id: id_hex(&n.parent),
                    name: n.name.clone(),
                    path: format!("/{}", r.tree.path(&n.id).join("/")),
                    is_dir: n.is_dir,
                    size: row.size,
                    created: row.created,
                    updated: row.updated,
                });
                if hits.len() >= limit {
                    return hits;
                }
            }
        }
        hits
    }

    pub fn status(&self, room: &str) -> Result<RoomStatus> {
        let rid = parse_room_id(room)?;
        let Some(r) = self.rooms.get(&rid) else {
            // Pending rooms have nothing local yet.
            return Ok(RoomStatus {
                room_id: room.to_string(),
                required_blobs: 0,
                local_blobs: 0,
                required_bytes: 0,
                local_bytes: 0,
                local_percent: 0.0,
                entries: 0,
                pending_entries: 0,
                undecryptable_entries: 0,
                files_total: 0,
                files_local: 0,
                network: "waiting for a member to come online".into(),
            });
        };
        let (req, have, req_b, have_b) = r.local_coverage();
        let files: Vec<&Node> = r.tree.nodes.values().filter(|n| !n.is_dir && n.current().is_some() && r.tree.is_visible(&n.id)).collect();
        let files_local = files.iter().filter(|n| Self::is_local(r, n)).count();
        Ok(RoomStatus {
            room_id: room.to_string(),
            required_blobs: req,
            local_blobs: have,
            required_bytes: req_b,
            local_bytes: have_b,
            files_total: files.len(),
            files_local,
            local_percent: if files.is_empty() { 100.0 } else { files_local as f64 * 100.0 / files.len() as f64 },
            entries: r.dag.len(),
            pending_entries: r.dag.pending_count(),
            undecryptable_entries: r.undecryptable,
            network: String::new(),
        })
    }

    // -------------------------------------------------------- changes

    /// Append Content entries for `ops`, split into batches, with blob
    /// announcements and drops computed against a simulated tree.
    fn commit_ops(&mut self, room: &str, ops: Vec<Op>, adds: HashMap<usize, Vec<(BlobId, u64)>>) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let r = self.room_mut(room)?;
        require(r.state.role_of(&r.me), Role::Writer, "change files")?;
        let mut sim = r.tree.clone();
        let mut batch: Vec<Op> = Vec::new();
        let mut batch_adds: Vec<(BlobId, u64)> = Vec::new();
        let blob_dir = Room::blob_dir(&r.dir);
        let load = |v: &tree::Version| Room::index_chunks(&blob_dir, v);
        let mut before = sim.referenced_blobs(&load);
        let mut size = 0usize;
        let n = ops.len();
        for (i, op) in ops.into_iter().enumerate() {
            size += cbor::encode(&op.to_value()).len();
            if let Some(a) = adds.get(&i) {
                size += a.len() * 48;
                batch_adds.extend(a.iter().copied());
            }
            sim.apply(&op, OpCtx { entry: ZERO32, author: r.me, time: now_ms(), order: usize::MAX });
            batch.push(op);
            if size >= BATCH_BYTES || i + 1 == n {
                let after = sim.referenced_blobs(&load);
                // If some live index is not stored here, any chunk may still be
                // in use: then drop only index blobs, which belong to one version.
                let index_blobs: HashSet<BlobId> = if after.1 {
                    HashSet::new()
                } else {
                    sim.nodes
                        .values()
                        .flat_map(|n| n.versions.values())
                        .filter_map(|v| match &v.version.manifest {
                            tree::Manifest::Index(id) => Some(*id),
                            _ => None,
                        })
                        .collect()
                };
                let mut drop: Vec<BlobId> =
                    before.0.difference(&after.0).filter(|b| after.1 || index_blobs.contains(*b)).copied().collect();
                drop.sort();
                batch_adds.sort();
                batch_adds.dedup();
                let (add, add_list) = if batch_adds.len() > 4096 {
                    let (lid, lblob) = cohort_proto::blob::encode_list(&batch_adds);
                    crate::files::store_blob(&Room::blob_dir(&r.dir), &lid, &lblob)?;
                    r.mark_present([lid]);
                    (Vec::new(), Some(lid))
                } else {
                    (std::mem::take(&mut batch_adds), None)
                };
                let public = Public::Content { add, add_list, drop };
                r.append(Kind::Content, public, Some(tree::ops_to_value(&batch)))?;
                batch.clear();
                batch_adds.clear();
                before = after;
                size = 0;
            }
        }
        Ok(())
    }

    pub fn mkdir(&mut self, room: &str, parent: &str, name: &str) -> Result<String> {
        let parent = parse_node_id(parent)?;
        let name = normalize_name(name.trim())?;
        let r = self.room(room)?;
        if parent != ROOT_NODE && !r.tree.is_visible(&parent) {
            return Err(Error::msg("folder not found"));
        }
        if r.tree.children(&parent).iter().any(|n| n.name == name) {
            return Err(Error::msg(format!("“{name}” already exists here")));
        }
        let node: NodeId = crypto::random();
        self.commit_ops(room, vec![Op::Mkdir { node, parent, name }], HashMap::new())?;
        Ok(id_hex(&node))
    }

    pub fn rename(&mut self, room: &str, node: &str, new_name: &str) -> Result<()> {
        let node = parse_node_id(node)?;
        let name = normalize_name(new_name.trim())?;
        let r = self.room(room)?;
        let n = r.tree.nodes.get(&node).filter(|_| r.tree.is_visible(&node)).ok_or_else(|| Error::msg("not found"))?;
        if r.tree.children(&n.parent).iter().any(|c| c.name == name && c.id != node) {
            return Err(Error::msg(format!("“{name}” already exists here")));
        }
        let op = Op::Move { node, parent: n.parent, name };
        self.commit_ops(room, vec![op], HashMap::new())
    }

    /// Move files and folders into another folder of the same room, all in one
    /// change. Nothing is moved if any of them cannot be. Returns how many moved.
    pub fn move_nodes(&mut self, room: &str, nodes: &[String], new_parent: &str) -> Result<usize> {
        let parent = parse_node_id(new_parent)?;
        let r = self.room(room)?;
        if parent != ROOT_NODE && !r.tree.nodes.get(&parent).is_some_and(|p| p.is_dir && r.tree.is_visible(&parent)) {
            return Err(Error::msg("target folder not found"));
        }
        let ids = nodes.iter().map(|s| parse_node_id(s)).collect::<Result<HashSet<NodeId>>>()?;
        let mut taken: HashSet<&str> = r.tree.children(&parent).iter().map(|n| n.name.as_str()).collect();
        let mut ops = Vec::new();
        for node in &ids {
            let n = r.tree.nodes.get(node).filter(|_| *node != ROOT_NODE && r.tree.is_visible(node)).ok_or_else(|| Error::msg("not found"))?;
            if n.parent == parent {
                continue; // already there
            }
            // Items inside a folder that also moves go along with it.
            if ids.iter().any(|other| other != node && r.tree.is_ancestor_or_self(other, node)) {
                continue;
            }
            // Other clients would ignore such a move (spec §7.3).
            if r.tree.is_ancestor_or_self(node, &parent) {
                return Err(Error::msg(format!("“{}” cannot be moved into itself", n.name)));
            }
            if !taken.insert(&n.name) {
                return Err(Error::msg(format!("“{}” already exists in the target folder", n.name)));
            }
            ops.push(Op::Move { node: *node, parent, name: n.name.clone() });
        }
        let moved = ops.len();
        self.commit_ops(room, ops, HashMap::new())?;
        Ok(moved)
    }

    pub fn delete(&mut self, room: &str, nodes: &[String]) -> Result<()> {
        let r = self.room(room)?;
        let mut ops = Vec::new();
        for s in nodes {
            let node = parse_node_id(s)?;
            if node == ROOT_NODE || !r.tree.is_visible(&node) {
                continue;
            }
            let observed = r
                .tree
                .files_in_subtree(&node)
                .into_iter()
                .map(|f| (f.id, f.versions.iter().filter(|(_, v)| !v.deleted).map(|(id, _)| *id).collect()))
                .collect();
            ops.push(Op::Delete { node, observed });
        }
        self.commit_ops(room, ops, HashMap::new())
    }

    /// Snapshot for [`crate::files::prepare_import`] into `parent`.
    pub fn import_target(&self, room: &str, parent: &str) -> Result<ImportTarget> {
        let r = self.room(room)?;
        require(r.state.role_of(&r.me), Role::Writer, "add files")?;
        let parent = parse_node_id(parent)?;
        if parent != ROOT_NODE && !r.tree.is_visible(&parent) {
            return Err(Error::msg("folder not found"));
        }
        let cur_epoch = r.current_epoch();
        let mut existing = HashMap::new();
        for n in r.tree.nodes.values().filter(|n| r.tree.is_visible(&n.id)) {
            let heads: Vec<_> = n.versions.values().filter(|v| !v.deleted && !v.superseded).map(|v| v.version.id).collect();
            let reuse_key = n.current().and_then(|v| {
                let epoch = r.dag.get(&v.ctx.entry).map(|e| e.header.epoch_id);
                (epoch == Some(cur_epoch)).then_some(v.version.file_key)
            });
            existing.insert((n.parent, n.name.clone()), ExistingNode { id: n.id, is_dir: n.is_dir, reuse_key, heads });
        }
        Ok(ImportTarget { blob_dir: Room::blob_dir(&r.dir), params: r.state.params.clone(), parent, existing })
    }

    /// Commit prepared imports as Content entries.
    pub fn commit_import(&mut self, room: &str, parent: &str, prepared: Vec<Prepared>) -> Result<()> {
        let parent = parse_node_id(parent)?;
        let mut ops = Vec::new();
        let mut adds: HashMap<usize, Vec<(BlobId, u64)>> = HashMap::new();
        let mut new_blobs: Vec<BlobId> = Vec::new();
        fn walk(p: Prepared, parent: NodeId, ops: &mut Vec<Op>, adds: &mut HashMap<usize, Vec<(BlobId, u64)>>, nb: &mut Vec<BlobId>) {
            match p {
                Prepared::Dir { name, existing, children } => {
                    let id = existing.unwrap_or_else(|| {
                        let id: NodeId = crypto::random();
                        ops.push(Op::Mkdir { node: id, parent, name });
                        id
                    });
                    for c in children {
                        walk(c, id, ops, adds, nb);
                    }
                }
                Prepared::File { name, existing, version, attrs, blobs } => {
                    nb.extend(blobs.iter().map(|b| b.0));
                    adds.insert(ops.len(), blobs);
                    match existing {
                        Some(e) => ops.push(Op::PutVersion { node: e.id, version }),
                        None => ops.push(Op::Create { node: crypto::random(), parent, name, version, attrs: Some(attrs) }),
                    }
                }
            }
        }
        for p in prepared {
            walk(p, parent, &mut ops, &mut adds, &mut new_blobs);
        }
        self.room_mut(room)?.mark_present(new_blobs);
        self.commit_ops(room, ops, adds)
    }

    /// Plan opening a file with another application (see [`crate::opened`]).
    pub fn open_plan(&self, room: &str, node: &str) -> Result<OpenPlan> {
        let r = self.room(room)?;
        let id = parse_node_id(node)?;
        let n = r.tree.nodes.get(&id).filter(|n| !n.is_dir && r.tree.is_visible(&id)).ok_or_else(|| Error::msg("file not found"))?;
        let v = &n.current().ok_or_else(|| Error::msg("file not found"))?.version;
        // The real name, not the display name: a "(conflict …)" suffix would
        // hide the extension that selects the application.
        let local = crate::files::local_name(&n.name, cfg!(windows));
        Ok(OpenPlan {
            name: n.name.clone(),
            version: v.id,
            writable: r.state.role_of(&r.me) >= Some(Role::Writer),
            files: ExportPlan {
                blob_dir: Room::blob_dir(&r.dir),
                roots: vec![(local.clone(), false)],
                dirs: Vec::new(),
                items: vec![export_item(PathBuf::from(local), v)],
            },
        })
    }

    /// Snapshot for [`crate::files::prepare_update`]: a new version of a file,
    /// edited from version `base`. Only `base` is superseded, so versions that
    /// others added meanwhile are kept as conflicts, not silently replaced.
    pub fn update_target(&self, room: &str, node: &str, base: &VersionId) -> Result<UpdateTarget> {
        let r = self.room(room)?;
        require(r.state.role_of(&r.me), Role::Writer, "change files")?;
        let n = r.tree.nodes.get(&parse_node_id(node)?).filter(|n| !n.is_dir).ok_or_else(|| Error::msg("file not found"))?;
        let v = n.versions.get(base).ok_or_else(|| Error::msg("the version that was opened is gone"))?;
        let epoch = r.dag.get(&v.ctx.entry).map(|e| e.header.epoch_id);
        let reuse_key = (epoch == Some(r.current_epoch())).then_some(v.version.file_key);
        Ok(UpdateTarget {
            blob_dir: Room::blob_dir(&r.dir),
            params: r.state.params.clone(),
            name: n.name.clone(),
            node: ExistingNode { id: n.id, is_dir: false, reuse_key, heads: vec![*base] },
        })
    }

    /// Commit a [`crate::files::prepare_update`]. If the file was deleted in
    /// the meantime, this brings it back.
    pub fn commit_update(&mut self, room: &str, prepared: Prepared) -> Result<()> {
        self.commit_import(room, "root", vec![prepared])
    }

    // -------------------------------------------------------- versions

    /// A visible file node.
    fn file_node<'a>(r: &'a Room, node: &str) -> Result<&'a Node> {
        let id = parse_node_id(node)?;
        r.tree.nodes.get(&id).filter(|n| !n.is_dir && r.tree.is_visible(&id)).ok_or_else(|| Error::msg("file not found"))
    }

    /// The versions of a file: current, then conflicts (§7.3), then older
    /// versions that can still be restored (§8.5), each group newest first.
    pub fn versions(&self, room: &str, node: &str) -> Result<Vec<VersionRow>> {
        let r = self.room(room)?;
        let n = Self::file_node(r, node)?;
        let cur = n.current().map(|v| v.version.id);
        let mut conflicts = n.conflicts();
        conflicts.sort_by_key(|v| std::cmp::Reverse(v.ctx.order));
        let required = r.state.required_blobs(now_ms());
        let mut old: Vec<&tree::VersionState> = n
            .versions
            .values()
            .filter(|v| (v.deleted || v.superseded) && r.version_retained(&v.version, &required))
            .collect();
        old.sort_by_key(|v| std::cmp::Reverse(v.ctx.order));
        let live: HashSet<VersionId> = conflicts.iter().map(|v| v.version.id).chain(cur).collect();
        Ok(n.current()
            .into_iter()
            .chain(conflicts)
            .chain(old)
            .map(|v| VersionRow {
                id: id_hex(&v.version.id),
                state: if Some(v.version.id) == cur {
                    "current"
                } else if live.contains(&v.version.id) {
                    "conflict"
                } else {
                    "old"
                },
                author: id_hex(&v.ctx.author),
                author_name: r.names.get(&v.ctx.author).and_then(|n| n.0.clone()),
                time: v.ctx.time,
                mtime: v.version.mtime,
                size: v.version.size,
                local: Self::version_local(r, &v.version),
            })
            .collect())
    }

    /// A version of the node: live, or old but still retained (§8.5).
    fn version_of<'a>(r: &Room, n: &'a Node, version: &str) -> Result<&'a tree::VersionState> {
        let id: VersionId = hex::decode(version).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| Error::msg("bad version id"))?;
        n.versions
            .get(&id)
            .filter(|v| (!v.deleted && !v.superseded) || r.version_retained(&v.version, &r.state.required_blobs(now_ms())))
            .ok_or_else(|| Error::msg("this version is gone"))
    }

    /// Plan decrypting one version of a file. Conflict versions get the
    /// author's name in the file name.
    pub fn export_version_plan(&self, room: &str, node: &str, version: &str) -> Result<ExportPlan> {
        let r = self.room(room)?;
        let n = Self::file_node(r, node)?;
        let v = Self::version_of(r, n, version)?;
        let name = if n.current().is_some_and(|c| c.version.id == v.version.id) {
            n.name.clone()
        } else {
            Self::name_with_author(r, &n.name, &v.ctx.author)
        };
        let name = crate::files::local_name(&name, cfg!(windows));
        Ok(ExportPlan {
            blob_dir: Room::blob_dir(&r.dir),
            roots: vec![(name.clone(), false)],
            dirs: Vec::new(),
            items: vec![export_item(PathBuf::from(name), &v.version)],
        })
    }

    /// "report.docx" -> "report (Alice).docx", with a member ID prefix if the
    /// author has no name.
    fn name_with_author(r: &Room, name: &str, author: &MemberId) -> String {
        let who = r.names.get(author).and_then(|n| n.0.clone()).unwrap_or_else(|| hex::encode(&author[..4]));
        let who: String = who.chars().filter(|c| *c != '/').collect();
        match name.rfind('.') {
            Some(i) if i > 0 => format!("{} ({who}){}", &name[..i], &name[i..]),
            _ => format!("{name} ({who})"),
        }
    }

    /// A copy of `v` under a new version ID, superseding `prev`, with the
    /// blobs to announce. Chunks are reused as they are; an index blob is bound
    /// to its version (§8.3), so it is rewritten, which needs the old one locally.
    /// No new plaintext is encrypted, so the file key may be reused even from
    /// an earlier epoch (§7.4 is about new content).
    fn copy_version(r: &mut Room, v: &tree::Version, prev: Vec<VersionId>) -> Result<(tree::Version, Vec<(BlobId, u64)>)> {
        let id: VersionId = crypto::random();
        let size_of = |r: &Room, b: &BlobId| -> Result<u64> {
            r.state
                .blobs
                .get(b)
                .map(|s| s.1)
                .or_else(|| std::fs::metadata(Room::blob_path(&Room::blob_dir(&r.dir), b)).ok().map(|m| m.len()))
                .ok_or_else(|| Error::msg("a part of this version is unknown"))
        };
        let (manifest, mut adds) = match &v.manifest {
            tree::Manifest::Inline(c) => {
                let adds = c.iter().map(|c| Ok((c.blob_id, size_of(r, &c.blob_id)?))).collect::<Result<Vec<_>>>()?;
                (v.manifest.clone(), adds)
            }
            tree::Manifest::Index(old) => {
                let blob = r.read_blob(old).map_err(|_| Error::msg("this version is not stored on this device yet; wait until it is downloaded"))?;
                let chunks = cohort_proto::blob::decrypt_index(&v.file_key, &v.id, old, &blob)?;
                let mut adds = chunks.iter().map(|c| Ok((c.blob_id, size_of(r, &c.blob_id)?))).collect::<Result<Vec<_>>>()?;
                let (iid, iblob) = cohort_proto::blob::encrypt_index(&v.file_key, &id, &chunks);
                crate::files::store_blob(&Room::blob_dir(&r.dir), &iid, &iblob)?;
                r.mark_present([iid]);
                adds.push((iid, iblob.len() as u64));
                (tree::Manifest::Index(iid), adds)
            }
        };
        adds.sort();
        adds.dedup();
        Ok((tree::Version { id, prev, size: v.size, mtime: v.mtime, manifest, file_key: v.file_key }, adds))
    }

    /// Make `version` the current version, superseding the current and all
    /// conflict versions (D44).
    pub fn make_current(&mut self, room: &str, node: &str, version: &str) -> Result<()> {
        let r = self.room_mut(room)?;
        require(r.state.role_of(&r.me), Role::Writer, "change files")?;
        let n = Self::file_node(r, node)?;
        let node = n.id;
        let v = Self::version_of(r, n, version)?.version.clone();
        let heads: Vec<VersionId> = n.versions.values().filter(|v| !v.deleted && !v.superseded).map(|v| v.version.id).collect();
        if heads == [v.id] {
            return Ok(());
        }
        let (copy, adds) = Self::copy_version(r, &v, heads)?;
        self.commit_ops(room, vec![Op::PutVersion { node, version: copy }], [(0, adds)].into())
    }

    /// Turn a version into a new file next to the original, named after its
    /// author (D44). If it was a conflict version, it stops being one.
    /// Returns the new node's ID.
    pub fn save_version_as_file(&mut self, room: &str, node: &str, version: &str) -> Result<String> {
        let r = self.room_mut(room)?;
        require(r.state.role_of(&r.me), Role::Writer, "change files")?;
        let n = Self::file_node(r, node)?;
        let (parent, old_node) = (n.parent, n.id);
        let vs = Self::version_of(r, n, version)?;
        let v = vs.version.clone();
        let is_conflict = !vs.superseded && !vs.deleted && n.current().is_some_and(|c| c.version.id != v.id);
        let observed = vec![(old_node, vec![v.id])];
        let taken: HashSet<String> = r.tree.children(&parent).iter().map(|c| c.name.clone()).collect();
        let name = Self::name_with_author(r, &n.name, &vs.ctx.author);
        let name = normalize_name(&crate::files::unique_name(&name, |c| taken.contains(c)))?;
        let (copy, adds) = Self::copy_version(r, &v, Vec::new())?;
        let new_node: NodeId = crypto::random();
        let mut ops = vec![Op::Create { node: new_node, parent, name, version: copy, attrs: None }];
        if is_conflict {
            // Only the conflict version is deleted; the file stays (§7.3).
            ops.push(Op::Delete { node: old_node, observed });
        }
        self.commit_ops(room, ops, [(0, adds)].into())?;
        Ok(id_hex(&new_node))
    }

    // -------------------------------------------------------- deleted items and purge

    /// The latest deletion of each node within the retention period, with the
    /// files it removed that are still deleted and restorable: (target, delete
    /// context, [(file node, version to restore)]). Newest first.
    fn deletions(r: &Room) -> Vec<Deletion> {
        let now = now_ms();
        let retention = r.state.params.retention_days.saturating_mul(86_400_000);
        let required = r.state.required_blobs(now);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (target, ctx) in r.tree.deletions.iter().rev() {
            if !seen.insert(*target) || ctx.time.saturating_add(retention) <= now {
                continue;
            }
            let Some(t) = r.tree.nodes.get(target) else { continue };
            let mut files = Vec::new();
            for n in r.tree.nodes.values().filter(|n| !n.is_dir && !n.alive && r.tree.is_ancestor_or_self(target, &n.id)) {
                // The version that was current when this deletion removed it.
                let v = n
                    .versions
                    .values()
                    .filter(|v| v.deleted_by.is_some_and(|d| d.entry == ctx.entry) && !v.superseded)
                    .max_by_key(|v| v.ctx.order);
                if let Some(v) = v.filter(|v| r.version_retained(&v.version, &required)) {
                    files.push((n.id, v.version.clone()));
                }
            }
            // An empty folder can come back too; otherwise show it only while
            // something it removed is still deleted.
            // (It is restored as a new folder, so hide it once one with its name is back.)
            let empty_dir = t.is_dir
                && !r.tree.is_visible(target)
                && !r.tree.nodes.values().any(|n| n.parent == *target)
                && !r.tree.children(&t.parent).iter().any(|c| c.is_dir && c.name == t.name);
            if !files.is_empty() || empty_dir {
                out.push((*target, *ctx, files));
            }
        }
        out
    }

    /// Files and folders deleted within the retention period that can be
    /// restored (§8.5, D45).
    pub fn deleted_items(&self, room: &str) -> Result<Vec<DeletedRow>> {
        let r = self.room(room)?;
        let me = r.state.role_of(&r.me);
        Ok(Self::deletions(r)
            .into_iter()
            .map(|(target, ctx, files)| {
                let n = &r.tree.nodes[&target];
                let mut path = r.tree.path(&n.parent);
                path.insert(0, String::new());
                DeletedRow {
                    id: id_hex(&target),
                    name: n.name.clone(),
                    is_dir: n.is_dir,
                    folder: path.join("/") + "/",
                    deleted_at: ctx.time,
                    deleted_by: id_hex(&ctx.author),
                    deleted_by_name: r.names.get(&ctx.author).and_then(|n| n.0.clone()),
                    files: files.len(),
                    size: files.iter().map(|(_, v)| v.size).sum(),
                    can_restore: me >= Some(Role::Writer),
                    can_purge: me >= Some(Role::Admin),
                }
            })
            .collect())
    }

    /// Bring back what a deletion removed, where it was (D45). Deleted parent
    /// folders come back with their files (§7.3); an empty folder comes back
    /// as a new folder with the same name.
    pub fn restore_deleted(&mut self, room: &str, node: &str) -> Result<()> {
        let target = parse_node_id(node)?;
        let r = self.room_mut(room)?;
        require(r.state.role_of(&r.me), Role::Writer, "restore files")?;
        let (_, _, files) =
            Self::deletions(r).into_iter().find(|d| d.0 == target).ok_or_else(|| Error::msg("this item cannot be restored any more"))?;
        let mut ops = Vec::new();
        let mut adds = HashMap::new();
        for (file, v) in &files {
            let (copy, a) = Self::copy_version(r, v, vec![v.id])?;
            adds.insert(ops.len(), a);
            ops.push(Op::PutVersion { node: *file, version: copy });
        }
        if files.is_empty() {
            let t = &r.tree.nodes[&target];
            ops.push(Op::Mkdir { node: crypto::random(), parent: t.parent, name: t.name.clone() });
        }
        self.commit_ops(room, ops, adds)
    }

    /// Publish a `Purge` of `blobs`, minus those that live versions still use,
    /// and delete them here (§8.5, D46).
    fn purge(&mut self, room: &str, blobs: Vec<BlobId>) -> Result<()> {
        let r = self.room_mut(room)?;
        require(r.state.role_of(&r.me), Role::Admin, "delete files permanently")?;
        let (live, complete) = r.referenced_blobs();
        if !complete {
            return Err(Error::msg("some files are not stored on this device yet; try again when it has synced"));
        }
        let mut blobs: Vec<BlobId> = blobs
            .into_iter()
            .filter(|b| !live.contains(b) && !matches!(r.state.blobs.get(b), None | Some((cohort_proto::chain::BlobState::Purged, _))))
            .collect();
        blobs.sort();
        blobs.dedup();
        if blobs.is_empty() {
            return Ok(());
        }
        r.append(Kind::Purge, Public::Purge { blobs }, None)?;
        r.collect_garbage();
        Ok(())
    }

    /// Permanently delete an old version of a file (not current, not a
    /// conflict) for everyone (D46).
    pub fn purge_version(&mut self, room: &str, node: &str, version: &str) -> Result<()> {
        let r = self.room(room)?;
        let n = Self::file_node(r, node)?;
        let v = Self::version_of(r, n, version)?;
        if !v.deleted && !v.superseded {
            return Err(Error::msg("only older versions can be deleted permanently; delete the file first"));
        }
        let blobs = r.version_blobs(&v.version).ok_or_else(|| Error::msg("this version is not stored on this device yet"))?;
        self.purge(room, blobs)
    }

    /// Permanently delete everything a deletion removed (D46).
    pub fn purge_deleted(&mut self, room: &str, node: &str) -> Result<()> {
        let target = parse_node_id(node)?;
        let r = self.room(room)?;
        if !Self::deletions(r).iter().any(|d| d.0 == target) {
            return Err(Error::msg("this item is not in the deleted items any more"));
        }
        // Every version of every file under it that is no longer alive.
        let mut blobs = Vec::new();
        for n in r.tree.nodes.values().filter(|n| !n.is_dir && !n.alive && r.tree.is_ancestor_or_self(&target, &n.id)) {
            for v in n.versions.values() {
                blobs.extend(r.version_blobs(&v.version).ok_or_else(|| Error::msg("some versions are not stored on this device yet"))?);
            }
        }
        self.purge(room, blobs)
    }

    /// Plan an explicit decrypt of the given nodes (files or folders).
    pub fn export_plan(&self, room: &str, nodes: &[String]) -> Result<ExportPlan> {
        let r = self.room(room)?;
        let mut plan = ExportPlan { blob_dir: Room::blob_dir(&r.dir), roots: Vec::new(), dirs: Vec::new(), items: Vec::new() };
        let mut seen = HashSet::new();
        let mut roots = crate::files::UsedNames::local();
        fn add_node(t: &Tree, n: &Node, rel: PathBuf, plan: &mut ExportPlan) {
            if n.is_dir {
                plan.dirs.push(rel.clone());
                let mut names = crate::files::UsedNames::local();
                for (cid, name) in t.display_names(&n.id) {
                    add_node(t, &t.nodes[&cid], rel.join(names.pick(&name)), plan);
                }
            } else if let Some(v) = n.current() {
                plan.items.push(export_item(rel, &v.version));
            }
        }
        for s in nodes {
            let id = parse_node_id(s)?;
            let n = r.tree.nodes.get(&id).filter(|_| r.tree.is_visible(&id)).ok_or_else(|| Error::msg("not found"))?;
            if !seen.insert(id) {
                continue;
            }
            // Use the display name (disambiguated) as the exported name.
            let name = r
                .tree
                .display_names(&n.parent)
                .into_iter()
                .find(|(cid, _)| *cid == id)
                .map(|(_, name)| name)
                .unwrap_or_else(|| n.name.clone());
            let name = roots.pick(&name);
            plan.roots.push((name.clone(), n.is_dir));
            add_node(&r.tree, n, PathBuf::from(name), &mut plan);
        }
        Ok(plan)
    }

    // -------------------------------------------------------- invites

    /// `bootstrap`: this device's reachable addresses for the room, as
    /// (libp2p peer id bytes, [multiaddr bytes]) (§9.3).
    pub fn create_invite(
        &mut self,
        room: &str,
        role: Role,
        label: Option<&str>,
        ttl_days: Option<u64>,
        mut bootstrap: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
    ) -> Result<CreatedInvite> {
        // Our own addresses first, then recently seen members (§9.3, §10.6).
        let room_id = parse_room_id(room)?;
        for p in self.cached_peers(&room_id) {
            if !bootstrap.iter().any(|b| b.0 == p.0) {
                bootstrap.push(p);
            }
        }
        let r = self.room_mut(room)?;
        let my_role = r.state.role_of(&r.me);
        require(my_role, Role::Admin, "invite members")?;
        if role > Role::Writer && my_role != Some(Role::Owner) {
            return Err(Error::msg("only owners can invite admins or owners"));
        }
        let ttl = ttl_days.unwrap_or(r.state.params.invite_ttl_days).clamp(1, 365);
        let now = now_ms();
        let expires_at = now + ttl * 86_400_000;
        let invite_key = SigningKey::generate();
        let public = Public::Invite { invite_pk: invite_key.public_key().to_vec(), role, expires_at };
        let private = label.filter(|l| !l.trim().is_empty()).map(|l| entry::label_to_value(Some(l.trim())));
        let invite_entry = r.append(Kind::Invite, public, private)?;
        let epoch_id = r.current_epoch();
        let swarm_key = r.epochs.get(&epoch_id).and_then(|e| e.swarm).ok_or_else(|| Error::msg("no swarm key for the current epoch"))?;
        let payload = InvitePayload {
            room_id: r.id,
            room_name: Some(r.name.clone()),
            role,
            invite_entry,
            invite_depth: r.dag.depth(&invite_entry).unwrap_or(0),
            invite_seed: *invite_key.seed(),
            inviter: r.me,
            epoch_id,
            swarm_key,
            bootstrap: invite::Bootstrap {
                peers: bootstrap.into_iter().take(16).map(|(peer_id, addrs)| invite::BootPeer { peer_id, addrs }).collect(),
                ..Default::default()
            },
            created_at: now,
            expires_at,
        };
        let f = invite::seal_invite(&payload)?;
        Ok(CreatedInvite { bytes: f.bytes, words: f.words, expires_at })
    }

    pub fn inspect_invite(&self, file: &[u8], words: &str) -> Result<InviteInfo> {
        let p = invite::open_invite(file, words)?;
        let already = self.rooms.contains_key(&p.room_id)
            || self.keystore.as_ref().is_some_and(|k| k.data.rooms.contains_key(&p.room_id));
        Ok(InviteInfo {
            room_id: id_hex(&p.room_id),
            room_name: p.room_name.clone(),
            role: p.role.name().into(),
            expires_at: p.expires_at,
            already_member: already,
        })
    }

    /// Accept an invite: create this device's identity and the Join entry. The
    /// room stays pending until it can sync with a peer (milestone 2).
    pub fn accept_invite(&mut self, file: &[u8], words: &str, display_name: Option<&str>) -> Result<String> {
        let p = invite::open_invite(file, words)?;
        if self.ks()?.data.rooms.contains_key(&p.room_id) {
            return Err(Error::msg("you are already a member of this room on this device"));
        }
        if p.expires_at < now_ms() {
            return Err(Error::msg("this invite has expired"));
        }
        let dsa = SigningKey::generate();
        let kem = KemKey::generate();
        let keys = MemberKeys { dsa_pk: dsa.public_key().to_vec(), kem_ek: kem.encapsulation_key().to_vec() };
        let invite_key = SigningKey::from_seed(p.invite_seed);
        let msg = entry::invite_accept_msg(&p.room_id, &p.invite_entry, &keys);
        let invite_sig = invite_key.sign(&msg, crypto::ctx::INVITE_ACCEPT);
        let public = Public::Join { invite: p.invite_entry, keys, invite_sig };
        let h = Header {
            room_id: p.room_id,
            kind: Kind::Join,
            author: dsa.member_id(),
            seq: 0,
            parents: vec![p.invite_entry],
            depth: p.invite_depth + 1,
            time: now_ms(),
            epoch_id: p.epoch_id,
            public: public.to_value(),
            private: None,
        };
        let join = Entry::sign(h, &dsa);
        let secrets = RoomSecrets {
            room_id: p.room_id,
            dsa_seed: *dsa.seed(),
            kem_seeds: vec![*kem.seed()],
            epochs: [(p.epoch_id, EpochSecret { swarm: Some(p.swarm_key), content: None })].into(),
            display_name: display_name.map(str::to_string),
            pending: Some(PendingJoin { invite_payload: cbor::encode(&p.to_value()), join_entry: join.bytes }),
            ports: Default::default(),
            dismissed: Default::default(),
        };
        let ks = self.ks()?;
        ks.data.rooms.insert(p.room_id, secrets);
        ks.save()?;
        Ok(id_hex(&p.room_id))
    }

    pub fn room_settings(&self, room: &str) -> Result<RoomSettingsInfo> {
        let r = self.room(room)?;
        let p = &r.state.params;
        Ok(RoomSettingsInfo {
            readable: r.content_key(&r.current_epoch()).is_some(),
            name: r.name.clone(),
            description: r.description.clone(),
            retention_days: p.retention_days,
            invite_ttl_days: p.invite_ttl_days,
            cdc_min: p.cdc_min,
            cdc_avg: p.cdc_avg,
            cdc_max: p.cdc_max,
            max_entry_size: p.max_entry_size,
            can_edit: r.state.role_of(&r.me) == Some(Role::Owner),
        })
    }

    /// Change a room's settings for all its members (owner only, D43). Publishes
    /// one `RoomSettings` entry with all parameters and only the changed name
    /// and description (§6.10). Returns false if nothing changed.
    pub fn update_room_settings(&mut self, room: &str, change: &RoomSettingsChange) -> Result<bool> {
        let r = self.room_mut(room)?;
        require(r.state.role_of(&r.me), Role::Owner, "change the room's settings")?;
        let mut params = r.state.params.clone();
        if let Some(d) = change.retention_days {
            if d > 3650 {
                return Err(Error::msg("deleted content can be kept for at most 3650 days"));
            }
            params.retention_days = d;
        }
        if let Some(d) = change.invite_ttl_days {
            if !(1..=365).contains(&d) {
                return Err(Error::msg("invites can be valid for 1–365 days"));
            }
            params.invite_ttl_days = d;
        }
        let name = match &change.name {
            Some(n) => {
                let n = n.trim().nfc().collect::<String>();
                if !entry::valid_room_name(&n) {
                    return Err(Error::msg("room name must be 1–255 bytes, without control characters"));
                }
                (n != r.name).then_some(n)
            }
            None => None,
        };
        let description = match &change.description {
            Some(d) => {
                let d = d.trim().nfc().collect::<String>().replace("\r\n", "\n");
                if !entry::valid_room_description(&d) {
                    return Err(Error::msg("the description is limited to 1024 bytes"));
                }
                (d != r.description.clone().unwrap_or_default()).then_some(d)
            }
            None => None,
        };
        if params == r.state.params && name.is_none() && description.is_none() {
            return Ok(false);
        }
        let private = (name.is_some() || description.is_some()).then(|| entry::room_info_to_value(name.as_deref(), description.as_deref()));
        r.append(Kind::RoomSettings, Public::RoomSettings(params), private)?;
        Ok(true)
    }

    /// Remove local data of a room the user no longer wants on this device.
    /// This does not leave the room on the chain.
    ///
    /// Works for active, pending and unreadable rooms (D37). The keys go
    /// first: from then on the remaining files are useless, even if removing
    /// them fails. Stop the room's network node and running imports before.
    pub fn delete_room(&mut self, room: &str) -> Result<()> {
        let id = parse_room_id(room)?;
        let ks = self.ks()?;
        let secrets = ks.data.rooms.remove(&id).ok_or_else(|| Error::msg("unknown room"))?;
        if let Err(e) = ks.save() {
            ks.data.rooms.insert(id, secrets);
            return Err(e);
        }
        self.rooms.remove(&id);
        let dir = self.room_dir(&id);
        match std::fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::msg(format!(
                "the room's keys are deleted, but its encrypted files could not all be removed ({e}); delete {} yourself",
                dir.display()
            ))),
            _ => Ok(()),
        }
    }

    /// Like [`Engine::delete_room`], but only for a room still waiting to sync.
    pub fn forget_pending(&mut self, room: &str) -> Result<()> {
        let id = parse_room_id(room)?;
        let ks = self.ks()?;
        match ks.data.rooms.get(&id) {
            Some(s) if s.pending.is_some() => {
                ks.data.rooms.remove(&id);
                ks.save()
            }
            _ => Err(Error::msg("only pending rooms can be forgotten")),
        }
    }

    // -------------------------------------------------------- sync hooks (used by milestone 2)

    /// All entries of a room in total order, as encoded bytes.
    pub fn export_entries(&self, room: &str) -> Result<Vec<Vec<u8>>> {
        Ok(self.room(room)?.dag.ordered().map(|e| e.bytes.clone()).collect())
    }

    /// The signed Join of a pending room, to present to the first peer (§10.3).
    pub fn pending_join_entry(&self, room: &str) -> Result<Vec<u8>> {
        let id = parse_room_id(room)?;
        self.keystore
            .as_ref()
            .and_then(|k| k.data.rooms.get(&id))
            .and_then(|s| s.pending.as_ref())
            .map(|p| p.join_entry.clone())
            .ok_or_else(|| Error::msg("not a pending room"))
    }

    /// Ingest entries received from a peer. Activates a pending room once its
    /// genesis has arrived. Delivers keys to members who lack them (§9.7).
    /// Returns the number of entries added.
    pub fn ingest_entries(&mut self, room: &str, entries: &[Vec<u8>]) -> Result<usize> {
        let id = parse_room_id(room)?;
        if !self.rooms.contains_key(&id) {
            let secrets = self
                .ks()?
                .data
                .rooms
                .get(&id)
                .cloned()
                .ok_or_else(|| Error::msg("unknown room"))?;
            let pending = secrets.pending.clone().ok_or_else(|| Error::msg("room is not loaded"))?;
            let dir = self.room_dir(&id);
            std::fs::create_dir_all(dir.join("entries"))?;
            std::fs::create_dir_all(Room::blob_dir(&dir))?;
            let mut r = Room::open(dir, &secrets)?;
            let mut added = 0;
            for e in entries.iter().chain(std::iter::once(&pending.join_entry)) {
                added += r.ingest(e).unwrap_or(0);
            }
            if !r.dag.contains(&id) {
                return Err(Error::msg("the room's genesis entry has not arrived yet"));
            }
            r.refresh();
            self.rooms.insert(id, r);
            let ks = self.ks()?;
            if let Some(s) = ks.data.rooms.get_mut(&id) {
                s.pending = None;
            }
            ks.save()?;
            self.sync_keys()?;
            self.publish_profile(room)?;
            return Ok(added);
        }
        let r = self.rooms.get_mut(&id).unwrap();
        let mut added = 0;
        for e in entries {
            match r.ingest(e) {
                Ok(n) => added += n,
                Err(err) => eprintln!("cohort: rejected entry: {err}"),
            }
        }
        if added > 0 {
            r.refresh();
            self.sync_keys()?;
            self.deliver_keys(room)?;
            self.publish_profile(room)?;
        }
        Ok(added)
    }

    /// Store a blob received from a peer (hash-verified).
    pub fn put_blob(&mut self, room: &str, blob_id: &BlobId, data: &[u8]) -> Result<()> {
        self.room_mut(room)?.put_blob(blob_id, data)
    }

    /// Publish a KeyShare for active members without a wrap of the current
    /// epoch (§9.7). Returns the number of members served.
    pub fn deliver_keys(&mut self, room: &str) -> Result<usize> {
        let r = self.room_mut(room)?;
        let Some(my_role) = r.state.role_of(&r.me) else { return Ok(0) };
        let epoch = r.current_epoch();
        let Some(secret) = r.epochs.get(&epoch).cloned() else { return Ok(0) };
        let Some(swarm) = secret.swarm else { return Ok(0) };
        let have: HashSet<_> = r.state.wraps.iter().filter(|w| w.epoch_id == epoch).map(|w| w.wrap.recipient).collect();
        let nonce: [u8; 32] = crypto::random();
        let mut wraps = Vec::new();
        for m in r.state.members.values() {
            if m.status != cohort_proto::chain::Status::Active || have.contains(&m.id) || r.state.equivocators.contains(&m.id) {
                continue;
            }
            let content = if m.role >= Role::Reader && my_role >= Role::Reader { secret.content } else { None };
            if m.role >= Role::Reader && content.is_none() {
                continue; // someone holding the content key must serve this member
            }
            let keys = EpochKeys { swarm_key: swarm, content_key: content };
            wraps.push(KeyWrap::wrap(m.id, &m.keys.kem_ek, &r.id, &nonce, &keys)?);
        }
        if wraps.is_empty() {
            return Ok(0);
        }
        let n = wraps.len();
        r.append(Kind::KeyShare, Public::KeyShare { epoch_id: epoch, rekey_nonce: nonce, wraps }, None)?;
        Ok(n)
    }

    // -------------------------------------------------------- members and profiles

    pub fn members(&self, room: &str) -> Result<Vec<MemberRow>> {
        use cohort_proto::chain::Status;
        let r = self.room(room)?;
        let stale = r.stale_key_holders();
        let me = r.state.role_of(&r.me);
        // Invites used more than once, and the members whose Join used them.
        let reused: HashSet<EntryId> = r
            .state
            .duplicate_joins
            .iter()
            .filter_map(|d| match r.dag.get(d).map(|e| e.public()) {
                Some(Ok(Public::Join { invite, .. })) => Some(invite),
                _ => None,
            })
            .collect();
        let used_reused = |m: &cohort_proto::chain::Member| {
            matches!(r.dag.get(&m.joined_by).map(|e| e.public()), Some(Ok(Public::Join { invite, .. })) if reused.contains(&invite))
        };
        let mut out: Vec<MemberRow> = r
            .state
            .members
            .values()
            .map(|m| {
                let (display_name, device_name) = r.names.get(&m.id).cloned().unwrap_or_default();
                let equivocated = r.state.equivocators.contains(&m.id);
                let active = m.status == Status::Active && !equivocated;
                MemberRow {
                    id: id_hex(&m.id),
                    display_name,
                    device_name,
                    role: m.role.name().into(),
                    status: match m.status {
                        Status::Active => "active",
                        Status::Removed => "removed",
                        Status::Left => "left",
                    }
                    .into(),
                    is_me: m.id == r.me,
                    recovery: m.recovery,
                    can_remove: active
                        && m.id != r.me
                        && me >= Some(Role::Admin)
                        && (Some(m.role) < me || me == Some(Role::Owner)),
                    assignable_roles: if active && m.id != r.me {
                        Self::assignable(me, m.role).into_iter().map(|r| r.name().to_string()).collect()
                    } else {
                        Vec::new()
                    },
                    stale_key: stale.contains(&m.id),
                    equivocated,
                    invite_reused: used_reused(m),
                }
            })
            .collect();
        out.sort_by(|a, b| (a.status != "active", &a.id).cmp(&(b.status != "active", &b.id)));
        Ok(out)
    }

    /// Invites that can still be used: accepted, not consumed by a `Join`,
    /// not revoked, not expired. Newest first.
    pub fn open_invites(&self, room: &str) -> Result<Vec<InviteRow>> {
        let r = self.room(room)?;
        let accepted = |e: &&Entry| r.state.accepted.contains(&e.id);
        let mut closed: HashSet<EntryId> = HashSet::new();
        for e in r.dag.ordered().filter(accepted) {
            match e.public() {
                Ok(Public::Join { invite, .. }) | Ok(Public::InviteRevoke { invite }) => {
                    closed.insert(invite);
                }
                _ => {}
            }
        }
        let me = r.state.role_of(&r.me);
        let now = now_ms();
        let mut out = Vec::new();
        for e in r.dag.ordered().filter(accepted).filter(|e| !closed.contains(&e.id)) {
            let Ok(Public::Invite { role, expires_at, .. }) = e.public() else { continue };
            if expires_at < now {
                continue;
            }
            let label = r
                .content_key(&e.header.epoch_id)
                .and_then(|ck| e.open_private(&ck).ok().flatten())
                .and_then(|v| entry::label_from_value(&v).ok().flatten());
            out.push(InviteRow {
                id: id_hex(&e.id),
                role: role.name().into(),
                label,
                created: e.header.time,
                expires_at,
                created_by: id_hex(&e.header.author),
                created_by_name: r.names.get(&e.header.author).and_then(|n| n.0.clone()),
                can_revoke: me >= Some(Role::Admin) && (role <= Role::Writer || me == Some(Role::Owner)),
            });
        }
        out.reverse();
        Ok(out)
    }

    /// Revoke an unused invite (§9.6, D49).
    pub fn revoke_invite(&mut self, room: &str, invite: &str) -> Result<()> {
        let id = parse_entry_id(invite)?;
        let row = self.open_invites(room)?.into_iter().find(|i| i.id == invite).ok_or_else(|| Error::msg("this invite was already used, revoked, or has expired"))?;
        if !row.can_revoke {
            return Err(Error::msg(format!("you cannot revoke an invite for the {} role", row.role)));
        }
        self.room_mut(room)?.append(Kind::InviteRevoke, Public::InviteRevoke { invite: id }, None)?;
        Ok(())
    }

    // -------------------------------------------------------- alerts (D50)

    /// Alerts for admins and owners of a room, without the dismissed ones:
    /// security alerts first, then new members, newest first.
    pub fn alerts(&self, room: &str) -> Result<Vec<Alert>> {
        Ok(self.room_alerts(self.room(room)?))
    }

    fn room_alerts(&self, r: &Room) -> Vec<Alert> {
        if r.state.role_of(&r.me) < Some(Role::Admin) {
            return Vec::new();
        }
        let dismissed = self.keystore.as_ref().and_then(|k| k.data.rooms.get(&r.id)).map(|s| s.dismissed.clone()).unwrap_or_default();
        let name = |m: &MemberId| r.names.get(m).and_then(|n| n.0.clone());
        let label = |invite: &EntryId| {
            r.dag
                .get(invite)
                .and_then(|e| r.content_key(&e.header.epoch_id).and_then(|ck| e.open_private(&ck).ok().flatten()))
                .and_then(|v| entry::label_from_value(&v).ok().flatten())
        };
        let invite_role = |invite: &EntryId| match r.dag.get(invite).map(|e| e.public()) {
            Some(Ok(Public::Invite { role, .. })) => Some(role.name().to_string()),
            _ => None,
        };
        // Accepted Joins by invite.
        let mut joins: HashMap<EntryId, &Entry> = HashMap::new();
        for e in r.dag.ordered().filter(|e| e.kind() == Kind::Join && r.state.accepted.contains(&e.id)) {
            if let Ok(Public::Join { invite, .. }) = e.public() {
                joins.insert(invite, e);
            }
        }
        let mut out = Vec::new();
        // An invite used more than once: its file and words leaked (§9.6).
        let mut dups: BTreeMap<EntryId, (usize, u64)> = BTreeMap::new();
        for d in &r.state.duplicate_joins {
            let Some(e) = r.dag.get(d) else { continue };
            if let Ok(Public::Join { invite, .. }) = e.public() {
                let x = dups.entry(invite).or_insert((0, 0));
                x.0 += 1;
                x.1 = x.1.max(e.header.time);
            }
        }
        for (invite, (count, time)) in dups {
            let user = joins.get(&invite).map(|e| e.header.author);
            out.push(Alert {
                id: format!("dup:{}:{count}", id_hex(&invite)),
                kind: "leaked_invite",
                member: user.map(|m| id_hex(&m)),
                member_name: user.as_ref().and_then(name),
                role: invite_role(&invite),
                label: label(&invite),
                time,
                count,
            });
        }
        let mut equivocators: Vec<&MemberId> = r.state.equivocators.iter().collect();
        equivocators.sort();
        for m in equivocators {
            out.push(Alert {
                id: format!("equiv:{}", id_hex(m)),
                kind: "equivocation",
                member: Some(id_hex(m)),
                member_name: name(m),
                role: r.state.members.get(m).map(|x| x.role.name().to_string()),
                label: None,
                time: 0,
                count: 0,
            });
        }
        let stale = r.stale_key_holders();
        if !stale.is_empty() && r.content_key(&r.current_epoch()).is_some() {
            let mut h = blake3::Hasher::new();
            for m in &stale {
                h.update(m);
            }
            out.push(Alert {
                id: format!("rekey:{}", &h.finalize().to_hex()[..16]),
                kind: "rekey",
                member: (stale.len() == 1).then(|| id_hex(&stale[0])),
                member_name: (stale.len() == 1).then(|| name(&stale[0])).flatten(),
                role: None,
                label: None,
                time: 0,
                count: stale.len(),
            });
        }
        // New members since we joined, for 30 days.
        let since = r.state.members.get(&r.me).and_then(|m| r.dag.get(&m.joined_by)).map(|e| e.header.time).unwrap_or(0);
        let recent = now_ms().saturating_sub(30 * 86_400_000);
        let active = |m: &MemberId| r.state.role_of(m).is_some() && !r.state.equivocators.contains(m);
        let mut new: Vec<&&Entry> = joins
            .values()
            .filter(|e| e.header.author != r.me && e.header.time > since.max(recent) && active(&e.header.author))
            .collect();
        new.sort_by_key(|e| std::cmp::Reverse(e.header.time));
        for e in new {
            let Ok(Public::Join { invite, .. }) = e.public() else { continue };
            out.push(Alert {
                id: format!("join:{}", id_hex(&e.id)),
                kind: "joined",
                member: Some(id_hex(&e.header.author)),
                member_name: name(&e.header.author),
                role: r.state.members.get(&e.header.author).map(|m| m.role.name().to_string()),
                label: label(&invite),
                time: e.header.time,
                count: 0,
            });
        }
        out.retain(|a| !dismissed.contains(&a.id));
        out
    }

    /// Hide an alert on this device (D50).
    pub fn dismiss_alert(&mut self, room: &str, alert: &str) -> Result<()> {
        let id = parse_room_id(room)?;
        let ks = self.ks()?;
        let s = ks.data.rooms.get_mut(&id).ok_or_else(|| Error::msg("unknown room"))?;
        if s.dismissed.insert(alert.to_string()) {
            ks.save()?;
        }
        Ok(())
    }

    /// Roles that a member with role `me` may give to a member with role
    /// `target` (§5.1; the chain's grant and reduction rules).
    fn assignable(me: Option<Role>, target: Role) -> Vec<Role> {
        let Some(me) = me.filter(|r| *r >= Role::Admin) else { return Vec::new() };
        if !(target < me || me == Role::Owner) {
            return Vec::new();
        }
        [Role::Replica, Role::Reader, Role::Writer, Role::Admin, Role::Owner].into_iter().filter(|r| *r <= me).collect()
    }

    fn other_member(r: &Room, member: &str) -> Result<cohort_proto::chain::Member> {
        let id: MemberId = hex::decode(member).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| Error::msg("bad member id"))?;
        if id == r.me {
            return Err(Error::msg("use Leave to end your own membership"));
        }
        r.state
            .members
            .get(&id)
            .filter(|m| m.status == cohort_proto::chain::Status::Active && !r.state.equivocators.contains(&m.id))
            .cloned()
            .ok_or_else(|| Error::msg("not an active member"))
    }

    fn member_change(r: &Room) -> MemberChange {
        MemberChange {
            rekey_needed: !r.stale_key_holders().is_empty(),
            can_rekey: r.state.role_of(&r.me) >= Some(Role::Admin) && r.content_key(&r.current_epoch()).is_some(),
        }
    }

    /// Remove a member (§6.6). Keys are rotated separately (D47).
    pub fn remove_member(&mut self, room: &str, member: &str) -> Result<MemberChange> {
        let r = self.room_mut(room)?;
        let m = Self::other_member(r, member)?;
        let me = r.state.role_of(&r.me);
        if !(me >= Some(Role::Admin) && (Some(m.role) < me || me == Some(Role::Owner))) {
            return Err(Error::msg(format!("you cannot remove a member with the {} role", m.role.name())));
        }
        r.append(Kind::Remove, Public::Remove { target: m.id }, None)?;
        Ok(Self::member_change(r))
    }

    /// Give a member another role (§5.1, §6.6).
    pub fn set_member_role(&mut self, room: &str, member: &str, role: Role) -> Result<MemberChange> {
        let r = self.room_mut(room)?;
        let m = Self::other_member(r, member)?;
        if !Self::assignable(r.state.role_of(&r.me), m.role).contains(&role) {
            return Err(Error::msg(format!("you cannot give this member the {} role", role.name())));
        }
        if role != m.role {
            r.append(Kind::RoleChange, Public::RoleChange { target: m.id, role }, None)?;
        }
        Ok(Self::member_change(r))
    }

    /// Publish a `Leave` (§6.3) and return its entry ID. Refused for the last
    /// owner apart from the recovery owner (D48). The caller deletes the room's
    /// data once a peer has the entry.
    pub fn leave_room(&mut self, room: &str) -> Result<EntryId> {
        let r = self.room_mut(room)?;
        let me = r.state.members.get(&r.me).filter(|m| m.status == cohort_proto::chain::Status::Active);
        let Some(me) = me else { return Err(Error::msg("you are not a member of this room any more")) };
        let other_owners = r
            .state
            .members
            .values()
            .filter(|m| m.id != r.me && m.status == cohort_proto::chain::Status::Active && m.role == Role::Owner && !m.recovery)
            .count();
        if me.role == Role::Owner && !me.recovery && other_owners == 0 {
            return Err(Error::msg("you are the room's last owner: make another member owner before you leave"));
        }
        r.append(Kind::Leave, Public::Leave, None)
    }

    /// Open a new epoch with fresh keys for all active members (§6.3, D47).
    /// `history_link = false` is a clean rekey: members who join later cannot
    /// read older content (§4.2).
    pub fn rekey(&mut self, room: &str, history_link: bool) -> Result<()> {
        let r = self.room_mut(room)?;
        require(r.state.role_of(&r.me), Role::Admin, "rotate the room's keys")?;
        let old = r.current_epoch();
        let old_key = r.content_key(&old).ok_or_else(|| Error::msg("this device does not have the room's current key"))?;
        let keys = EpochKeys { swarm_key: crypto::random(), content_key: Some(crypto::random()) };
        let nonce: [u8; 32] = crypto::random();
        let mut wraps = Vec::new();
        for m in r.state.members.values() {
            if m.status != cohort_proto::chain::Status::Active || r.state.equivocators.contains(&m.id) {
                continue;
            }
            let k = EpochKeys { swarm_key: keys.swarm_key, content_key: keys.content_key.filter(|_| m.role >= Role::Reader) };
            wraps.push(KeyWrap::wrap(m.id, &m.keys.kem_ek, &r.id, &nonce, &k)?);
        }
        wraps.sort_by_key(|w| w.recipient);
        let private = RekeyPrivate { prev_epoch: old, prev_content_key: history_link.then_some(old_key) };
        let public = Public::Rekey { rekey_nonce: nonce, history_link, wraps };
        r.append_rekey(public, private.to_value(), keys.content_key.unwrap())?;
        // The new keys were learned from our own wrap; persist them.
        self.sync_keys()
    }

    /// Set this device's display name in a room and publish it (§6.9).
    pub fn set_display_name(&mut self, room: &str, name: &str) -> Result<()> {
        let name = name.trim().nfc().collect::<String>();
        if name.len() > 128 || name.chars().any(char::is_control) {
            return Err(Error::msg("names are limited to 128 bytes"));
        }
        let id = parse_room_id(room)?;
        let ks = self.ks()?;
        let s = ks.data.rooms.get_mut(&id).ok_or_else(|| Error::msg("unknown room"))?;
        s.display_name = (!name.is_empty()).then_some(name);
        ks.save()?;
        self.publish_profile(room).map(|_| ())
    }

    /// Publish a Profile if the stored display name differs from the one the
    /// room shows for us and we hold the content key. Returns true if published.
    pub fn publish_profile(&mut self, room: &str) -> Result<bool> {
        let id = parse_room_id(room)?;
        let wanted = self.keystore.as_ref().and_then(|k| k.data.rooms.get(&id)).and_then(|s| s.display_name.clone());
        let Some(r) = self.rooms.get_mut(&id) else { return Ok(false) };
        let current = r.names.get(&r.me).and_then(|n| n.0.clone());
        if current == wanted
            || r.state.role_of(&r.me).is_none_or(|x| x < Role::Reader)
            || r.content_key(&r.current_epoch()).is_none()
        {
            return Ok(false);
        }
        // Device name stays unset: never publish host details without the user choosing to.
        r.append(Kind::Profile, Public::Profile, Some(entry::profile_to_value(wanted.as_deref(), None)))?;
        Ok(true)
    }

    pub fn collect_garbage(&mut self) -> usize {
        self.rooms.values_mut().map(|r| r.collect_garbage()).sum()
    }
}
