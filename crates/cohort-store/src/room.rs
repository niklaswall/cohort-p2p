//! One room on disk: entries, encrypted blobs, and derived state.
//!
//! Layout under `<data>/rooms/<room-id-hex>/`:
//! - `entries/<entry-id-hex>.cbor`: signed entries as received
//! - `blobs/<first-2-hex>/<blob-id-hex>`: encrypted blobs
//! - `peers.bin`: peer-record cache, encrypted with a local key (§10.6)

use crate::error::{Error, Result};
use crate::fsutil::{now_ms, write_atomic};
use crate::keystore::{EpochSecret, RoomSecrets};
use cohort_proto::blob;
use cohort_proto::chain::{compute_state, Dag, Inserted, RoomState, Status};
use cohort_proto::crypto::{KemKey, SigningKey};
use cohort_proto::entry::{self, Entry, GenesisPrivate, Public, RekeyPrivate};
use cohort_proto::tree::{self, OpCtx, Tree};
use cohort_proto::types::{BlobId, EntryId, Id32, Kind, MemberId, Role, ZERO32};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct Room {
    pub id: Id32,
    pub dir: PathBuf,
    pub dag: Dag,
    pub state: RoomState,
    pub tree: Tree,
    pub name: String,
    /// Room description (genesis, then the latest RoomSettings that sets it).
    pub description: Option<String>,
    pub me: MemberId,
    signing: SigningKey,
    kems: Vec<KemKey>,
    pub epochs: BTreeMap<Id32, EpochSecret>,
    present: HashSet<BlobId>,
    /// Content entries we could not decrypt (missing epoch keys).
    pub undecryptable: usize,
    /// Display and device names by member (genesis creator name, then the
    /// latest decryptable Profile, §6.9).
    pub names: HashMap<MemberId, (Option<String>, Option<String>)>,
    /// Peer-record cache (§10.6), newest record per member. `None` until
    /// loaded from `peers.bin` (see `net_api`).
    pub peers: Option<BTreeMap<MemberId, cohort_proto::peer::SignedPeerRecord>>,
}

impl Room {
    pub fn blob_dir(dir: &Path) -> PathBuf {
        dir.join("blobs")
    }

    pub fn blob_path(blob_dir: &Path, id: &BlobId) -> PathBuf {
        let h = hex::encode(id);
        blob_dir.join(&h[..2]).join(h)
    }

    /// Create the on-disk room for a freshly signed genesis entry.
    pub fn create(dir: PathBuf, genesis: Entry, secrets: &RoomSecrets) -> Result<Room> {
        std::fs::create_dir_all(dir.join("entries"))?;
        std::fs::create_dir_all(Self::blob_dir(&dir))?;
        let mut room = Self::empty(dir, secrets)?;
        room.add_entry(genesis)?;
        room.refresh();
        Ok(room)
    }

    /// Load a room from disk.
    pub fn open(dir: PathBuf, secrets: &RoomSecrets) -> Result<Room> {
        let mut room = Self::empty(dir, secrets)?;
        let edir = room.dir.join("entries");
        let mut loaded = 0usize;
        if edir.exists() {
            for f in std::fs::read_dir(&edir)? {
                let path = f?.path();
                if path.extension().and_then(|e| e.to_str()) != Some("cbor") {
                    continue;
                }
                let bytes = std::fs::read(&path)?;
                match room.dag.insert_bytes(&bytes) {
                    Ok(_) => loaded += 1,
                    Err(e) => eprintln!("cohort: skipping invalid entry {}: {e}", path.display()),
                }
            }
        }
        let bdir = Self::blob_dir(&room.dir);
        if bdir.exists() {
            for shard in std::fs::read_dir(&bdir)? {
                let shard = shard?.path();
                if !shard.is_dir() {
                    continue;
                }
                for f in std::fs::read_dir(&shard)? {
                    let name = f?.file_name();
                    if let Some(id) = name.to_str().and_then(|n| hex::decode(n).ok()).and_then(|v| <[u8; 32]>::try_from(v).ok()) {
                        room.present.insert(id);
                    }
                }
            }
        }
        let _ = loaded;
        room.refresh();
        Ok(room)
    }

    fn empty(dir: PathBuf, secrets: &RoomSecrets) -> Result<Room> {
        let signing = SigningKey::from_seed(secrets.dsa_seed);
        let kems = secrets.kem_seeds.iter().map(|s| KemKey::from_seed(*s)).collect::<Vec<_>>();
        if kems.is_empty() {
            return Err(Error::msg("room secrets without ML-KEM key"));
        }
        Ok(Room {
            id: secrets.room_id,
            dag: Dag::new(Some(secrets.room_id)),
            dir,
            state: RoomState::default(),
            tree: Tree::new(),
            name: String::new(),
            description: None,
            me: signing.member_id(),
            signing,
            kems,
            epochs: secrets.epochs.clone(),
            present: HashSet::new(),
            undecryptable: 0,
            names: HashMap::new(),
            peers: None,
        })
    }

    /// Insert entries received from elsewhere (sync). Persists every entry that
    /// became part of the DAG, including previously pending ones.
    pub fn ingest(&mut self, bytes: &[u8]) -> Result<usize> {
        match self.dag.insert_bytes(bytes)? {
            Inserted::Added(ids) => {
                for id in &ids {
                    let data = self.dag.get(id).unwrap().bytes.clone();
                    write_atomic(&self.dir.join("entries").join(format!("{}.cbor", hex::encode(id))), &data, false)?;
                }
                Ok(ids.len())
            }
            Inserted::Pending | Inserted::Duplicate => Ok(0),
        }
    }

    /// Store a blob received from elsewhere after verifying its hash.
    pub fn put_blob(&mut self, id: &BlobId, data: &[u8]) -> Result<()> {
        if cohort_proto::crypto::h(data) != *id {
            return Err(Error::msg("blob hash mismatch"));
        }
        crate::files::store_blob(&Self::blob_dir(&self.dir), id, data)?;
        self.present.insert(*id);
        Ok(())
    }

    pub fn kem_ek(&self) -> &[u8] {
        self.kems.last().unwrap().encapsulation_key()
    }

    fn add_entry(&mut self, e: Entry) -> Result<()> {
        let bytes = e.bytes.clone();
        let id = e.id;
        match self.dag.insert(e)? {
            Inserted::Added(_) | Inserted::Duplicate => {}
            Inserted::Pending => return Err(Error::msg("entry parents missing")),
        }
        write_atomic(&self.dir.join("entries").join(format!("{}.cbor", hex::encode(id))), &bytes, false)
    }

    pub fn content_key(&self, epoch: &Id32) -> Option<[u8; 32]> {
        self.epochs.get(epoch).and_then(|e| e.content)
    }

    pub fn current_epoch(&self) -> Id32 {
        self.state.current_epoch()
    }

    /// Recompute state, learn new epoch keys, rebuild the file tree.
    /// Returns true if new epoch keys were learned (keystore must be saved).
    pub fn refresh(&mut self) -> bool {
        let blob_dir = Self::blob_dir(&self.dir);
        self.state = compute_state(&self.dag, &|id| {
            std::fs::read(Self::blob_path(&blob_dir, id)).ok().and_then(|b| blob::decode_list(id, &b).ok())
        });
        let mut learned = false;
        for w in self.state.wraps.iter().filter(|w| w.wrap.recipient == self.me) {
            let have = self.epochs.get(&w.epoch_id).cloned().unwrap_or_default();
            if have.content.is_some() && have.swarm.is_some() {
                continue;
            }
            for kem in self.kems.iter().rev() {
                if let Ok(k) = w.wrap.unwrap(kem, &w.wrap_room_id, &w.rekey_nonce) {
                    let e = self.epochs.entry(w.epoch_id).or_default();
                    if e.swarm.is_none() {
                        e.swarm = Some(k.swarm_key);
                        learned = true;
                    }
                    if e.content.is_none() && k.content_key.is_some() {
                        e.content = k.content_key;
                        learned = true;
                    }
                    break;
                }
            }
        }
        // Walk history links backwards (§4.2).
        loop {
            let mut progress = false;
            for ep in self.state.epochs.iter().filter(|e| e.history_link) {
                let Some(ck) = self.content_key(&ep.id) else { continue };
                let Some(e) = self.dag.get(&ep.entry) else { continue };
                let Ok(Some(v)) = e.open_private(&ck) else { continue };
                let Ok(rp) = RekeyPrivate::from_value(&v) else { continue };
                if let Some(prev) = rp.prev_content_key {
                    let slot = self.epochs.entry(rp.prev_epoch).or_default();
                    if slot.content.is_none() {
                        slot.content = Some(prev);
                        progress = true;
                        learned = true;
                    }
                }
            }
            if !progress {
                break;
            }
        }
        self.rebuild_tree();
        learned
    }

    fn rebuild_tree(&mut self) {
        let mut tree = Tree::new();
        let mut undecryptable = 0;
        for (order, id) in &self.state.content {
            let e = self.dag.get(id).expect("accepted entry is in the DAG");
            let ops = self
                .content_key(&e.header.epoch_id)
                .and_then(|ck| e.open_private(&ck).ok().flatten())
                .and_then(|v| tree::ops_from_value(&v).ok());
            let Some(ops) = ops else {
                undecryptable += 1;
                continue;
            };
            let ctx = OpCtx { entry: *id, author: e.header.author, time: e.header.time, order: *order };
            for op in &ops {
                tree.apply(op, ctx);
            }
        }
        self.tree = tree;
        self.undecryptable = undecryptable;
        (self.name, self.description) = self.compute_info();
        self.names = self.compute_member_names();
    }

    fn compute_member_names(&self) -> HashMap<MemberId, (Option<String>, Option<String>)> {
        let mut names = HashMap::new();
        if let (Some(g), Some(ck)) = (self.dag.get(&self.id), self.content_key(&self.id)) {
            if let Ok(Some(gp)) = g.open_private(&ck).map(|v| v.and_then(|v| GenesisPrivate::from_value(&v).ok())) {
                names.insert(g.header.author, (gp.display_name, gp.device_name));
            }
        }
        for id in &self.state.profiles {
            let e = self.dag.get(id).expect("accepted entry is in the DAG");
            let parsed = self
                .content_key(&e.header.epoch_id)
                .and_then(|ck| e.open_private(&ck).ok().flatten())
                .and_then(|v| entry::profile_from_value(&v).ok());
            if let Some(p) = parsed {
                names.insert(e.header.author, p);
            }
        }
        names
    }

    /// Room name and description (§6.10): genesis, then for each field the
    /// latest accepted RoomSettings that sets it.
    fn compute_info(&self) -> (String, Option<String>) {
        let (mut name, mut description) = (None, None);
        if let Some(g) = self.dag.get(&self.id) {
            if let Some(ck) = self.content_key(&self.id) {
                if let Ok(Some(v)) = g.open_private(&ck) {
                    if let Ok(p) = GenesisPrivate::from_value(&v) {
                        name = Some(p.room_name);
                        description = p.description;
                    }
                }
            }
        }
        for e in self.dag.ordered().filter(|e| e.kind() == Kind::RoomSettings && self.state.accepted.contains(&e.id)) {
            if let Some(ck) = self.content_key(&e.header.epoch_id) {
                if let Ok(Some(v)) = e.open_private(&ck) {
                    if let Ok((n, d)) = entry::room_info_from_value(&v) {
                        if let Some(n) = n.filter(|n| entry::valid_room_name(n)) {
                            name = Some(n);
                        }
                        if let Some(d) = d.filter(|d| entry::valid_room_description(d)) {
                            description = Some(d);
                        }
                    }
                }
            }
        }
        let name = name.unwrap_or_else(|| format!("Room {}", &hex::encode(self.id)[..8]));
        (name, description.filter(|d| !d.is_empty() && entry::valid_room_description(d)))
    }

    /// Members that may hold the current epoch's keys but should not (§6.3):
    /// removed, left or equivocating members with a wrap for the current
    /// epoch, and members lowered below reader by a reduction that the wrap's
    /// author had not seen. A `Rekey` fixes this.
    pub fn stale_key_holders(&self) -> Vec<MemberId> {
        let epoch = self.current_epoch();
        let lowered: Vec<(EntryId, MemberId)> = self
            .dag
            .ordered()
            .filter(|e| e.kind() == Kind::RoleChange && self.state.accepted.contains(&e.id))
            .filter_map(|e| match e.public() {
                Ok(Public::RoleChange { target, role }) if role < Role::Reader => Some((e.id, target)),
                _ => None,
            })
            .collect();
        let mut out: Vec<MemberId> = Vec::new();
        for w in self.state.wraps.iter().filter(|w| w.epoch_id == epoch) {
            let m = w.wrap.recipient;
            let Some(member) = self.state.members.get(&m) else { continue };
            let stale = member.status != Status::Active
                || self.state.equivocators.contains(&m)
                || (member.role < Role::Reader
                    && lowered.iter().any(|(l, t)| *t == m && !self.dag.is_ancestor_or_self(l, &w.entry)));
            if stale && !out.contains(&m) {
                out.push(m);
            }
        }
        out.sort();
        out
    }

    /// Sign and append a new entry on top of the current heads.
    pub fn append(&mut self, kind: Kind, public: Public, private: Option<cohort_proto::cbor::Value>) -> Result<EntryId> {
        let epoch = self.current_epoch();
        let key = match private {
            Some(body) => Some((body, self.content_key(&epoch).ok_or_else(|| Error::msg("no content key for the current epoch"))?)),
            None => None,
        };
        self.push(kind, public, key)
    }

    /// Append a `Rekey`: its private box is sealed under the content key of
    /// the epoch it opens (§6.3); the header names the epoch it replaces.
    pub fn append_rekey(&mut self, public: Public, body: cohort_proto::cbor::Value, new_content_key: [u8; 32]) -> Result<EntryId> {
        self.push(Kind::Rekey, public, Some((body, new_content_key)))
    }

    fn push(&mut self, kind: Kind, public: Public, private: Option<(cohort_proto::cbor::Value, [u8; 32])>) -> Result<EntryId> {
        let mut h = self.dag.next_header(&self.me, kind, &public, self.current_epoch(), now_ms());
        if let Some((body, key)) = private {
            entry::seal_private(&mut h, &key, &body);
        }
        let e = Entry::sign(h, &self.signing);
        if e.bytes.len() as u64 > self.state.params.max_entry_size {
            return Err(Error::msg("entry too large"));
        }
        let id = e.id;
        // Membership and other rare entries: make sure the room accepts the
        // entry before storing it, so a refused change is never sent to peers.
        if !matches!(kind, Kind::Content | Kind::Profile | Kind::KeyShare) {
            let mut dag = self.dag.clone();
            dag.insert(e.clone())?;
            let blob_dir = Self::blob_dir(&self.dir);
            let state = compute_state(&dag, &|id| {
                std::fs::read(Self::blob_path(&blob_dir, id)).ok().and_then(|b| blob::decode_list(id, &b).ok())
            });
            if !state.accepted.contains(&id) {
                return Err(Error::msg("the room would reject this change (insufficient permissions?)"));
            }
        }
        self.add_entry(e)?;
        self.refresh();
        if !self.state.accepted.contains(&id) {
            // Should not happen: callers check permissions first.
            return Err(Error::msg("the room rejected this change (insufficient permissions?)"));
        }
        Ok(id)
    }

    pub fn has_blob(&self, id: &BlobId) -> bool {
        self.present.contains(id)
    }

    pub fn mark_present(&mut self, ids: impl IntoIterator<Item = BlobId>) {
        self.present.extend(ids);
    }

    pub fn read_blob(&self, id: &BlobId) -> Result<Vec<u8>> {
        Ok(std::fs::read(Self::blob_path(&Self::blob_dir(&self.dir), id))?)
    }

    /// (required blob count, present, required bytes, present bytes)
    pub fn local_coverage(&self) -> (usize, usize, u64, u64) {
        let req = self.state.required_blobs(now_ms());
        let mut present = 0;
        let mut present_bytes = 0;
        let mut total_bytes = 0;
        for (id, sz) in &req {
            total_bytes += sz;
            if self.present.contains(id) {
                present += 1;
                present_bytes += sz;
            }
        }
        (req.len(), present, total_bytes, present_bytes)
    }

    /// The chunks listed in a version's index blob, if it is stored here.
    pub fn index_chunks(blob_dir: &Path, v: &tree::Version) -> Option<Vec<tree::ChunkRef>> {
        let tree::Manifest::Index(id) = &v.manifest else { return None };
        let b = std::fs::read(Self::blob_path(blob_dir, id)).ok()?;
        blob::decrypt_index(&v.file_key, &v.id, id, &b).ok()
    }

    /// All blobs of a version: chunks, and the index blob with its chunks.
    /// `None` if the version has an index that is not stored here.
    pub fn version_blobs(&self, v: &tree::Version) -> Option<Vec<BlobId>> {
        match &v.manifest {
            tree::Manifest::Inline(c) => Some(c.iter().map(|c| c.blob_id).collect()),
            tree::Manifest::Index(id) => {
                let mut out: Vec<BlobId> = Self::index_chunks(&Self::blob_dir(&self.dir), v)?.iter().map(|c| c.blob_id).collect();
                out.push(*id);
                Some(out)
            }
        }
    }

    /// Whether every blob of a version is still retained (§8.5), so it can
    /// be read or restored. An index that is not stored here counts as not.
    pub fn version_retained(&self, v: &tree::Version, required: &HashMap<BlobId, u64>) -> bool {
        self.version_blobs(v).is_some_and(|bs| bs.iter().all(|b| required.contains_key(b)))
    }

    /// Blobs referenced by current and conflict versions (see
    /// [`Tree::referenced_blobs`]).
    pub fn referenced_blobs(&self) -> (HashSet<BlobId>, bool) {
        let blob_dir = Self::blob_dir(&self.dir);
        self.tree.referenced_blobs(&|v| Self::index_chunks(&blob_dir, v))
    }

    /// Delete local blobs that are no longer required (§8.5 GC). Returns count.
    ///
    /// Only blobs the chain announced are deleted: blobs that an import has
    /// written but not committed yet are unknown to it. Blobs of live versions
    /// stay unless they were purged.
    pub fn collect_garbage(&mut self) -> usize {
        let req = self.state.required_blobs(now_ms());
        let blob_dir = Self::blob_dir(&self.dir);
        let stale: Vec<BlobId> =
            self.present.iter().filter(|id| self.state.blobs.contains_key(*id) && !req.contains_key(*id)).copied().collect();
        let (referenced, _) = self.referenced_blobs();
        let mut n = 0;
        for id in stale {
            let purged = matches!(self.state.blobs.get(&id), Some((cohort_proto::chain::BlobState::Purged, _)));
            if referenced.contains(&id) && !purged {
                continue;
            }
            if std::fs::remove_file(Self::blob_path(&blob_dir, &id)).is_ok() {
                self.present.remove(&id);
                n += 1;
            }
        }
        n
    }

    /// Wraps-room-id helper for building epoch-0 wraps.
    pub fn genesis_wrap_room_id() -> Id32 {
        ZERO32
    }
}
