//! Room chain: DAG storage, structural validation (§6.4 phase 1), and room
//! state with causal authorization (§6.4 phase 2, §6.6).
//!
//! State is recomputed from scratch by [`compute_state`]. That is simple and
//! deterministic; incremental computation is a later optimization.

use crate::crypto;
use crate::entry::{self, Entry, Header, KeyWrap, MemberKeys, Public};
use crate::error::{Error, Result};
use crate::types::{BlobId, EntryId, Id32, Kind, MemberId, Role, RoomParams, ZERO32};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

const MAX_PENDING: usize = 10_000;

#[derive(Clone, Debug)]
struct Meta {
    depth: u64,
    seq: u64,
    kind: Kind,
    /// The author's ML-DSA public key in effect after this entry.
    key_after: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Inserted {
    /// The entry and possibly previously pending entries were added.
    Added(Vec<EntryId>),
    /// Waiting for missing parents.
    Pending,
    Duplicate,
}

/// The entry DAG of one room. Only structurally valid entries are stored.
#[derive(Clone, Default)]
pub struct Dag {
    room_id: Option<Id32>,
    max_entry_size: usize,
    entries: HashMap<EntryId, Entry>,
    meta: HashMap<EntryId, Meta>,
    pending: HashMap<EntryId, Entry>,
    /// Sorted by (depth, id): the total order (§6.5).
    order: BTreeSet<(u64, EntryId)>,
    heads: BTreeSet<EntryId>,
    by_author: HashMap<MemberId, Vec<EntryId>>,
    /// Recovery owner's key and member ID from genesis, if any.
    recovery: Option<(MemberId, Vec<u8>)>,
}

impl Dag {
    /// `room_id` is known when joining from an invite; `None` when creating a room.
    pub fn new(room_id: Option<Id32>) -> Self {
        Self { room_id, max_entry_size: RoomParams::default().max_entry_size as usize, ..Default::default() }
    }

    pub fn room_id(&self) -> Option<Id32> {
        self.room_id
    }
    pub fn get(&self, id: &EntryId) -> Option<&Entry> {
        self.entries.get(id)
    }
    pub fn contains(&self, id: &EntryId) -> bool {
        self.entries.contains_key(id)
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn heads(&self) -> Vec<EntryId> {
        self.heads.iter().copied().collect()
    }
    pub fn depth(&self, id: &EntryId) -> Option<u64> {
        self.meta.get(id).map(|m| m.depth)
    }
    /// All entries in total order.
    pub fn ordered(&self) -> impl Iterator<Item = &Entry> {
        self.order.iter().map(|(_, id)| &self.entries[id])
    }
    /// Parents referenced by pending entries that are neither stored nor
    /// pending: what to fetch next during sync.
    pub fn missing_parents(&self) -> Vec<EntryId> {
        let mut out: Vec<EntryId> = self
            .pending
            .values()
            .flat_map(|e| e.header.parents.iter())
            .filter(|p| !self.entries.contains_key(*p) && !self.pending.contains_key(*p))
            .copied()
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// The next `seq` for `author`.
    pub fn next_seq(&self, author: &MemberId) -> u64 {
        self.by_author
            .get(author)
            .map(|ids| ids.iter().map(|id| self.meta[id].seq).max().unwrap_or(0) + 1)
            .unwrap_or(0)
    }

    /// The ML-DSA key `author` must sign their next entry with.
    pub fn current_key(&self, author: &MemberId) -> Option<&[u8]> {
        let ids = self.by_author.get(author)?;
        let last = ids.iter().max_by_key(|id| self.meta[*id].seq)?;
        Some(&self.meta[last].key_after)
    }

    /// Insert encoded entry bytes after structural validation.
    pub fn insert_bytes(&mut self, bytes: &[u8]) -> Result<Inserted> {
        let e = Entry::decode(bytes, self.max_entry_size)?;
        self.insert(e)
    }

    pub fn insert(&mut self, e: Entry) -> Result<Inserted> {
        if self.entries.contains_key(&e.id) || self.pending.contains_key(&e.id) {
            return Ok(Inserted::Duplicate);
        }
        if e.header.kind != Kind::Genesis && e.header.parents.iter().any(|p| !self.entries.contains_key(p)) {
            if self.pending.len() >= MAX_PENDING {
                return Err(Error::invalid("too many pending entries"));
            }
            self.pending.insert(e.id, e);
            return Ok(Inserted::Pending);
        }
        let mut added = vec![self.insert_ready(e)?];
        // Retry pending entries whose parents may now be present.
        loop {
            let ready: Vec<EntryId> = self
                .pending
                .iter()
                .filter(|(_, p)| p.header.parents.iter().all(|x| self.entries.contains_key(x)))
                .map(|(id, _)| *id)
                .collect();
            if ready.is_empty() {
                break;
            }
            for id in ready {
                let p = self.pending.remove(&id).unwrap();
                // Invalid pending entries are dropped silently.
                if let Ok(id) = self.insert_ready(p) {
                    added.push(id);
                }
            }
        }
        Ok(Inserted::Added(added))
    }

    fn insert_ready(&mut self, e: Entry) -> Result<EntryId> {
        let h = &e.header;
        let key_used: Vec<u8>;
        if h.kind == Kind::Genesis {
            if !self.entries.is_empty() {
                return Err(Error::invalid("second genesis"));
            }
            if !h.parents.is_empty() || h.depth != 0 || h.seq != 0 || h.room_id != ZERO32 || h.epoch_id != ZERO32 {
                return Err(Error::invalid("malformed genesis header"));
            }
            if let Some(rid) = self.room_id {
                if rid != e.id {
                    return Err(Error::invalid("genesis does not match room ID"));
                }
            }
            let Public::Genesis { creator, params, recovery, .. } = e.public()? else { unreachable!() };
            if crypto::member_id(&creator.dsa_pk) != h.author {
                return Err(Error::invalid("genesis author mismatch"));
            }
            key_used = creator.dsa_pk;
            self.max_entry_size = params.max_entry_size as usize;
            self.recovery = recovery.map(|r| (crypto::member_id(&r.dsa_pk), r.dsa_pk));
        } else {
            let Some(rid) = self.room_id else { return Err(Error::invalid("no genesis yet")) };
            if self.entries.is_empty() {
                return Err(Error::invalid("no genesis yet"));
            }
            if h.room_id != rid {
                return Err(Error::invalid("wrong room ID"));
            }
            if h.parents.is_empty() {
                return Err(Error::invalid("entry without parents"));
            }
            let max_parent = h.parents.iter().map(|p| self.meta[p].depth).max().unwrap();
            if h.depth != max_parent + 1 {
                return Err(Error::invalid("inconsistent depth"));
            }
            key_used = self.resolve_key(&e)?;
        }
        if !e.verify(&key_used) {
            return Err(Error::invalid("bad signature"));
        }
        let key_after = if h.kind == Kind::KeyUpdate {
            let Public::KeyUpdate { keys, pop_sig } = e.public()? else { unreachable!() };
            let msg = entry::key_update_pop_msg(&h.room_id, &h.author, &keys);
            if !crypto::verify(&keys.dsa_pk, &msg, crypto::ctx::KEY_UPDATE, &pop_sig) {
                return Err(Error::invalid("bad key-update proof of possession"));
            }
            keys.dsa_pk
        } else {
            key_used
        };
        // Public bodies must decode; otherwise the entry is malformed.
        e.public()?;

        let id = e.id;
        if h.kind == Kind::Genesis {
            self.room_id = Some(id);
        }
        for p in &h.parents {
            self.heads.remove(p);
        }
        self.heads.insert(id);
        self.order.insert((h.depth, id));
        self.by_author.entry(h.author).or_default().push(id);
        self.meta.insert(id, Meta { depth: h.depth, seq: h.seq, kind: h.kind, key_after });
        self.entries.insert(id, e);
        Ok(id)
    }

    /// Key for a non-genesis entry (§6.4 phase 1 step 4).
    fn resolve_key(&self, e: &Entry) -> Result<Vec<u8>> {
        let h = &e.header;
        if h.seq == 0 {
            if h.kind == Kind::Join {
                let Public::Join { keys, .. } = e.public()? else { unreachable!() };
                if crypto::member_id(&keys.dsa_pk) != h.author {
                    return Err(Error::invalid("join author mismatch"));
                }
                if self.by_author.contains_key(&h.author) {
                    return Err(Error::invalid("member already enrolled"));
                }
                return Ok(keys.dsa_pk);
            }
            if let Some((rid, pk)) = &self.recovery {
                if *rid == h.author {
                    return Ok(pk.clone());
                }
            }
            return Err(Error::invalid("seq 0 must be a Join"));
        }
        if h.kind == Kind::Join {
            return Err(Error::invalid("Join must have seq 0"));
        }
        let ids = self.by_author.get(&h.author).ok_or_else(|| Error::invalid("unknown author"))?;
        // The author's seq n-1 entry must be in the causal past (author chain).
        let prev = ids
            .iter()
            .filter(|id| self.meta[*id].seq + 1 == h.seq)
            .find(|id| self.is_ancestor_of_parents(id, &h.parents))
            .ok_or_else(|| Error::invalid("author chain broken"))?;
        Ok(self.meta[prev].key_after.clone())
    }

    fn is_ancestor_of_parents(&self, a: &EntryId, parents: &[EntryId]) -> bool {
        parents.iter().any(|p| self.is_ancestor_or_self(a, p))
    }

    /// True if `a` is `e` or an ancestor of `e`.
    pub fn is_ancestor_or_self(&self, a: &EntryId, e: &EntryId) -> bool {
        if a == e {
            return true;
        }
        let Some(da) = self.depth(a) else { return false };
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([*e]);
        while let Some(x) = q.pop_front() {
            for p in &self.entries[&x].header.parents {
                if p == a {
                    return true;
                }
                if self.meta[p].depth > da && seen.insert(*p) {
                    q.push_back(*p);
                }
            }
        }
        false
    }

    /// The full causal past of `e` (excluding `e`).
    pub fn ancestors(&self, e: &EntryId) -> HashSet<EntryId> {
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([*e]);
        while let Some(x) = q.pop_front() {
            for p in &self.entries[&x].header.parents {
                if seen.insert(*p) {
                    q.push_back(*p);
                }
            }
        }
        seen
    }

    /// Build the header for a new entry on top of the current heads.
    pub fn next_header(&self, author: &MemberId, kind: Kind, public: &Public, epoch_id: Id32, time: u64) -> Header {
        self.header_with_parents(author, kind, public, epoch_id, time, self.heads(), self.next_seq(author))
    }

    /// Like [`Dag::next_header`] with explicit parents and seq (tests, backdating scenarios).
    #[allow(clippy::too_many_arguments)]
    pub fn header_with_parents(
        &self,
        author: &MemberId,
        kind: Kind,
        public: &Public,
        epoch_id: Id32,
        time: u64,
        mut parents: Vec<EntryId>,
        seq: u64,
    ) -> Header {
        parents.sort();
        parents.dedup();
        parents.truncate(entry::MAX_PARENTS);
        let depth = parents.iter().filter_map(|p| self.depth(p)).max().map(|d| d + 1).unwrap_or(0);
        Header {
            room_id: if kind == Kind::Genesis { ZERO32 } else { self.room_id.unwrap_or(ZERO32) },
            kind,
            author: *author,
            seq,
            parents,
            depth,
            time,
            epoch_id,
            public: public.to_value(),
            private: None,
        }
    }
}

// ================================================================ state

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Active,
    Removed,
    Left,
}

#[derive(Clone, Debug)]
pub struct Member {
    pub id: MemberId,
    pub role: Role,
    pub status: Status,
    pub keys: MemberKeys,
    pub recovery: bool,
    pub joined_by: EntryId,
}

pub type Members = HashMap<MemberId, Member>;

fn active_role(m: &Members, id: &MemberId) -> Option<Role> {
    m.get(id).filter(|x| x.status == Status::Active).map(|x| x.role)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobState {
    Live,
    Dropped { at: u64 },
    Purged,
}

/// A key wrap addressed to some member, with what is needed to unwrap it.
#[derive(Clone, Debug)]
pub struct WrapRef {
    pub entry: EntryId,
    /// The epoch whose keys are wrapped.
    pub epoch_id: Id32,
    pub wrap_room_id: Id32,
    pub rekey_nonce: [u8; 32],
    pub wrap: KeyWrap,
}

#[derive(Clone, Debug)]
pub struct Epoch {
    pub id: Id32,
    /// The Rekey entry (or genesis) that opened it.
    pub entry: EntryId,
    pub history_link: bool,
}

#[derive(Debug, Default)]
pub struct RoomState {
    pub room_id: Id32,
    pub accepted: HashSet<EntryId>,
    pub rejected: HashSet<EntryId>,
    pub members: Members,
    pub params: RoomParams,
    /// Epochs in total order of their opening entry. The last one is current.
    pub epochs: Vec<Epoch>,
    pub wraps: Vec<WrapRef>,
    /// Accepted Content entries in total order (with their order index).
    pub content: Vec<(usize, EntryId)>,
    pub blobs: HashMap<BlobId, (BlobState, u64)>,
    /// Members with conflicting KeyUpdates or other equivocation evidence.
    pub equivocators: HashSet<MemberId>,
    /// Joins rejected because the invite had already been used (leaked invite).
    pub duplicate_joins: Vec<EntryId>,
    /// Accepted Profile entries in total order; the last per author wins (§6.9).
    pub profiles: Vec<EntryId>,
}

impl RoomState {
    pub fn current_epoch(&self) -> Id32 {
        self.epochs.last().map(|e| e.id).unwrap_or(self.room_id)
    }
    pub fn role_of(&self, m: &MemberId) -> Option<Role> {
        active_role(&self.members, m)
    }
    /// Blobs that peers must keep (§8.5).
    pub fn required_blobs(&self, now_ms: u64) -> HashMap<BlobId, u64> {
        let retention = self.params.retention_days * 86_400_000;
        self.blobs
            .iter()
            .filter(|(_, (st, _))| match st {
                BlobState::Live => true,
                BlobState::Dropped { at } => at.saturating_add(retention) > now_ms,
                BlobState::Purged => false,
            })
            .map(|(id, (_, sz))| (*id, *sz))
            .collect()
    }
}

/// Fixed-size bitset over membership-entry indices.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Bits(Vec<u64>);

impl Bits {
    fn new(n: usize) -> Self {
        Bits(vec![0; n.div_ceil(64)])
    }
    fn set(&mut self, i: usize) {
        self.0[i / 64] |= 1 << (i % 64);
    }
    fn get(&self, i: usize) -> bool {
        self.0[i / 64] & (1 << (i % 64)) != 0
    }
    fn or(&mut self, o: &Bits) {
        for (a, b) in self.0.iter_mut().zip(&o.0) {
            *a |= b;
        }
    }
    fn iter_ones(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(w, &x)| (0..64).filter(move |b| x & (1 << b) != 0).map(move |b| w * 64 + b))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RedKind {
    Remove(MemberId),
    Leave(MemberId),
    Lower(MemberId, Role),
}

impl RedKind {
    fn target(&self) -> MemberId {
        match self {
            RedKind::Remove(t) | RedKind::Leave(t) | RedKind::Lower(t, _) => *t,
        }
    }
    /// Role cap for an entry by the target: None = no role at all.
    fn cap(&self) -> Option<Role> {
        match self {
            RedKind::Lower(_, r) => Some(*r),
            _ => None,
        }
    }
}

struct Ctx<'a> {
    dag: &'a Dag,
    room_id: Id32,
    /// Entries in total order.
    order: Vec<EntryId>,
    pos: HashMap<EntryId, usize>,
    publics: HashMap<EntryId, Public>,
    /// Membership entries in total order; index = bit position.
    mem: Vec<EntryId>,
    mem_idx: HashMap<EntryId, usize>,
    /// For every entry: the set of membership entries in its causal past.
    manc: HashMap<EntryId, Bits>,
    /// Valid reductions: id -> (kind, full causal past).
    reductions: HashMap<EntryId, (RedKind, HashSet<EntryId>)>,
    /// Valid invite revocations: id -> (invite, full causal past) (§9.5, D49).
    revokes: HashMap<EntryId, (EntryId, HashSet<EntryId>)>,
    /// RoleChanges that are grants (not reductions), by L(anc) classification.
    grants: HashSet<EntryId>,
    /// RoleChange / Remove / Leave entries found invalid as reductions.
    invalid_reductions: HashSet<EntryId>,
    /// Members with concurrent KeyUpdates: (K1, K2).
    key_conflicts: HashMap<MemberId, (EntryId, EntryId)>,
    /// Whether an entry's author is a member in the entry's own causal past
    /// (confirmations of contested Joins, §9.5).
    member_cache: std::cell::RefCell<HashMap<EntryId, bool>>,
}

/// Compute the room state from the DAG (§6.4).
///
/// `load_list` resolves public list blobs (§8.4) referenced by Content entries.
pub fn compute_state(dag: &Dag, load_list: &dyn Fn(&BlobId) -> Option<Vec<(BlobId, u64)>>) -> RoomState {
    let Some(room_id) = dag.room_id() else { return RoomState::default() };
    if dag.is_empty() {
        return RoomState::default();
    }
    let mut cx = Ctx::new(dag, room_id);
    cx.classify_reductions();
    let accepted = cx.evaluate_all();
    cx.build_state(accepted, load_list)
}

impl<'a> Ctx<'a> {
    fn new(dag: &'a Dag, room_id: Id32) -> Self {
        let order: Vec<EntryId> = dag.order.iter().map(|(_, id)| *id).collect();
        let pos = order.iter().enumerate().map(|(i, id)| (*id, i)).collect();
        let publics: HashMap<EntryId, Public> =
            order.iter().filter_map(|id| dag.entries[id].public().ok().map(|p| (*id, p))).collect();
        let mem: Vec<EntryId> = order.iter().filter(|id| dag.meta[*id].kind.is_membership()).copied().collect();
        let mem_idx: HashMap<EntryId, usize> = mem.iter().enumerate().map(|(i, id)| (*id, i)).collect();
        let mut manc: HashMap<EntryId, Bits> = HashMap::with_capacity(order.len());
        for id in &order {
            let mut bits = Bits::new(mem.len());
            for p in &dag.entries[id].header.parents {
                bits.or(&manc[p]);
                if let Some(i) = mem_idx.get(p) {
                    bits.set(*i);
                }
            }
            manc.insert(*id, bits);
        }
        // Conflicting KeyUpdates (§6.6): two concurrent KeyUpdates by one author.
        let mut key_conflicts = HashMap::new();
        for (author, ids) in &dag.by_author {
            let kus: Vec<&EntryId> = ids.iter().filter(|id| dag.meta[*id].kind == Kind::KeyUpdate).collect();
            'outer: for (i, a) in kus.iter().enumerate() {
                for b in &kus[i + 1..] {
                    if !dag.is_ancestor_or_self(a, b) && !dag.is_ancestor_or_self(b, a) {
                        key_conflicts.insert(*author, (**a, **b));
                        break 'outer;
                    }
                }
            }
        }
        Ctx {
            dag,
            room_id,
            order,
            pos,
            publics,
            mem,
            mem_idx,
            manc,
            reductions: HashMap::new(),
            revokes: HashMap::new(),
            grants: HashSet::new(),
            invalid_reductions: HashSet::new(),
            key_conflicts,
            member_cache: Default::default(),
        }
    }

    fn header(&self, id: &EntryId) -> &Header {
        &self.dag.entries[id].header
    }

    /// Step 1: decide validity of every potential reduction and invite
    /// revocation, in total order. Each is judged in L(anc(R)), which only
    /// depends on earlier ones.
    fn classify_reductions(&mut self) {
        let candidates: Vec<EntryId> = self
            .mem
            .iter()
            .filter(|id| matches!(self.dag.meta[*id].kind, Kind::Remove | Kind::Leave | Kind::RoleChange | Kind::InviteRevoke))
            .copied()
            .collect();
        for r in candidates {
            let anc = self.dag.ancestors(&r);
            let accepted = self.evaluate_membership(Some(&anc));
            let members = self.replay(accepted.iter().filter(|(id, ok)| **ok && anc.contains(*id)).map(|(id, _)| *id));
            let h = self.header(&r);
            let author_role = active_role(&members, &h.author);
            // A revoke needs the rights to create the invite, which must be in
            // its causal past and accepted there (D49).
            if let Some(Public::InviteRevoke { invite }) = self.publics.get(&r) {
                let ok = accepted.get(invite) == Some(&true)
                    && matches!((self.publics.get(invite), author_role), (Some(Public::Invite { role: granted, .. }), Some(ar))
                        if ar >= Role::Admin && (*granted <= Role::Writer || ar == Role::Owner));
                if ok {
                    self.revokes.insert(r, (*invite, anc));
                }
                continue;
            }
            let red = match (&self.publics.get(&r), author_role) {
                (Some(Public::Leave), Some(_)) => Some(RedKind::Leave(h.author)),
                (Some(Public::Remove { target }), Some(ar)) => {
                    let tr = active_role(&members, target);
                    match tr {
                        Some(tr) if ar >= Role::Admin && (tr < ar || ar == Role::Owner) && *target != h.author => {
                            Some(RedKind::Remove(*target))
                        }
                        _ => None,
                    }
                }
                (Some(Public::RoleChange { target, role }), Some(ar)) => {
                    match active_role(&members, target) {
                        Some(tr) if *role < tr => {
                            // A lowering RoleChange is a reduction.
                            if ar >= Role::Admin && (tr < ar || ar == Role::Owner) && *target != h.author {
                                Some(RedKind::Lower(*target, *role))
                            } else {
                                None
                            }
                        }
                        Some(_) => {
                            self.grants.insert(r);
                            continue;
                        }
                        None => None,
                    }
                }
                _ => None,
            };
            match red {
                Some(k) => {
                    self.reductions.insert(r, (k, anc));
                }
                None => {
                    self.invalid_reductions.insert(r);
                }
            }
        }
    }

    /// Replay accepted membership entries (in total order) into a member table.
    fn replay(&self, accepted: impl Iterator<Item = EntryId>) -> Members {
        let mut ids: Vec<EntryId> = accepted.collect();
        ids.sort_by_key(|id| self.pos[id]);
        let mut m: Members = HashMap::new();
        for id in ids {
            let h = self.header(&id);
            match self.publics.get(&id) {
                Some(Public::Genesis { creator, recovery, .. }) => {
                    m.insert(h.author, member(h.author, Role::Owner, creator.clone(), false, id));
                    if let Some(r) = recovery {
                        let rid = crypto::member_id(&r.dsa_pk);
                        m.insert(rid, member(rid, Role::Owner, r.clone(), true, id));
                    }
                }
                Some(Public::Join { invite, keys, .. }) => {
                    let role = match self.publics.get(invite) {
                        Some(Public::Invite { role, .. }) => *role,
                        _ => continue,
                    };
                    m.entry(h.author).or_insert_with(|| member(h.author, role, keys.clone(), false, id));
                }
                Some(Public::RoleChange { target, role }) => {
                    if let Some(x) = m.get_mut(target).filter(|x| x.status == Status::Active) {
                        x.role = *role;
                    }
                }
                Some(Public::Remove { target }) => {
                    if let Some(x) = m.get_mut(target) {
                        x.status = Status::Removed;
                    }
                }
                Some(Public::Leave) => {
                    if let Some(x) = m.get_mut(&h.author) {
                        if x.status == Status::Active {
                            x.status = Status::Left;
                        }
                    }
                }
                Some(Public::KeyUpdate { keys, .. }) => {
                    if let Some(x) = m.get_mut(&h.author) {
                        x.keys = keys.clone();
                    }
                }
                _ => {}
            }
        }
        m
    }

    /// Effective role of `e`'s author: causal role from accepted membership
    /// ancestors, capped by concurrent valid reductions (§6.4 steps 2–3).
    /// `scope` restricts which reductions are considered.
    fn effective_role(&self, e: &EntryId, accepted: &HashMap<EntryId, bool>, scope: Option<&HashSet<EntryId>>) -> (Option<Role>, Members) {
        let anc_bits = &self.manc[e];
        let members = self.replay(anc_bits.iter_ones().map(|i| self.mem[i]).filter(|id| accepted.get(id) == Some(&true)));
        let author = self.header(e).author;
        let mut role = active_role(&members, &author);
        if role.is_none() {
            return (None, members);
        }
        // Conflicting key updates: only entries before both remain valid.
        if let Some((k1, k2)) = self.key_conflicts.get(&author) {
            let in_scope = scope.is_none_or(|s| s.contains(k1) && s.contains(k2));
            if in_scope && !(self.dag.is_ancestor_or_self(e, k1) && self.dag.is_ancestor_or_self(e, k2) && e != k1 && e != k2) {
                return (None, members);
            }
        }
        for (r, (kind, ranc)) in &self.reductions {
            if kind.target() != author || scope.is_some_and(|s| !s.contains(r)) {
                continue;
            }
            let r_before_e = anc_bits.get(self.mem_idx[r]);
            let e_before_r = ranc.contains(e);
            if !r_before_e && !e_before_r && r != e {
                role = match (role, kind.cap()) {
                    (Some(cur), Some(cap)) => Some(cur.min(cap)),
                    _ => None,
                };
            }
        }
        (role, members)
    }

    /// Evaluate membership entries within `scope` (None = whole DAG).
    fn evaluate_membership(&self, scope: Option<&HashSet<EntryId>>) -> HashMap<EntryId, bool> {
        let mut accepted: HashMap<EntryId, bool> = HashMap::new();
        let mut invites: HashMap<EntryId, (Vec<u8>, u64)> = HashMap::new();
        let mut consumed: HashSet<EntryId> = HashSet::new();
        for id in &self.mem {
            if scope.is_some_and(|s| !s.contains(id)) {
                continue;
            }
            let h = self.header(id);
            let Some(public) = self.publics.get(id) else {
                accepted.insert(*id, false);
                continue;
            };
            let ok = match public {
                Public::Genesis { .. } => true,
                Public::Remove { .. } | Public::Leave => self.reductions.contains_key(id),
                Public::RoleChange { target, role } if !self.grants.contains(id) => {
                    let _ = (target, role);
                    self.reductions.contains_key(id)
                }
                Public::InviteRevoke { .. } => self.revokes.contains_key(id),
                Public::Join { invite, keys, invite_sig } => {
                    // A valid revoke cancels every Join of its invite that the
                    // revoker had not seen, wherever it sorts (§9.5, D49).
                    let revoked = self.revokes.iter().any(|(r, (i, ranc))| {
                        i == invite && !ranc.contains(id) && scope.is_none_or(|s| s.contains(r))
                    });
                    let valid_invite = accepted.get(invite) == Some(&true) && self.manc[id].get(self.mem_idx[invite]) && !revoked;
                    match invites.get(invite) {
                        Some((pk, expires)) if valid_invite && h.time <= *expires => {
                            let msg = entry::invite_accept_msg(&self.room_id, invite, keys);
                            crypto::verify(pk, &msg, crypto::ctx::INVITE_ACCEPT, invite_sig)
                                && self.join_wins(id, invite, pk, *expires, scope)
                                && consumed.insert(*invite)
                        }
                        _ => false,
                    }
                }
                _ => {
                    let (role, members) = self.effective_role(id, &accepted, scope);
                    match (public, role) {
                        (_, None) => false,
                        (Public::Invite { role: granted, .. }, Some(r)) => r >= Role::Admin && (*granted <= Role::Writer || r == Role::Owner),
                        (Public::KeyUpdate { .. }, Some(_)) => true,
                        (Public::RoleChange { target, role: new }, Some(r)) => {
                            // A grant: raising or keeping a role.
                            match active_role(&members, target) {
                                Some(tr) => r >= Role::Admin && (tr < r || r == Role::Owner) && (*new <= r),
                                None => false,
                            }
                        }
                        _ => false,
                    }
                }
            };
            accepted.insert(*id, ok);
            if let (true, Public::Invite { invite_pk, expires_at, .. }) = (ok, public) {
                invites.insert(*id, (invite_pk.clone(), *expires_at));
            }
        }
        accepted
    }

    /// Whether Join `j` consumes `invite` (§9.5, D51). Without a contest it
    /// does. Otherwise the Join first *confirmed* wins: a confirmation is an
    /// entry by someone other than the contestants that has the Join in its
    /// causal past, by a member in that entry's own causal past. Members write
    /// them, so the holder of a leaked invite cannot grind them as it can
    /// grind entry IDs. Unconfirmed Joins lose to confirmed ones, and among
    /// themselves the first in total order wins.
    fn join_wins(&self, j: &EntryId, invite: &EntryId, pk: &[u8], expires: u64, scope: Option<&HashSet<EntryId>>) -> bool {
        let inv_bit = self.mem_idx[invite];
        let contestants: Vec<EntryId> = self
            .mem
            .iter()
            .filter(|o| scope.is_none_or(|s| s.contains(*o)) && self.manc[*o].get(inv_bit))
            .filter(|o| match self.publics.get(*o) {
                Some(Public::Join { invite: i, keys, invite_sig }) if i == invite => {
                    let revoked = self.revokes.iter().any(|(r, (ri, ranc))| {
                        ri == invite && !ranc.contains(*o) && scope.is_none_or(|s| s.contains(r))
                    });
                    !revoked
                        && self.header(o).time <= expires
                        && crypto::verify(pk, &entry::invite_accept_msg(&self.room_id, invite, keys), crypto::ctx::INVITE_ACCEPT, invite_sig)
                }
                _ => false,
            })
            .copied()
            .collect();
        if contestants.len() <= 1 {
            return true;
        }
        let authors: HashSet<MemberId> = contestants.iter().map(|c| self.header(c).author).collect();
        let key = |c: &EntryId| (self.confirmation(c, &authors, scope).unwrap_or(usize::MAX), self.pos[c]);
        contestants.iter().min_by_key(|c| key(c)) == Some(j)
    }

    /// Position of the first confirmation of Join `j` (see [`Ctx::join_wins`]).
    fn confirmation(&self, j: &EntryId, contestants: &HashSet<MemberId>, scope: Option<&HashSet<EntryId>>) -> Option<usize> {
        let bit = self.mem_idx[j];
        for c in &self.order[self.pos[j] + 1..] {
            if scope.is_some_and(|s| !s.contains(c)) || contestants.contains(&self.header(c).author) || !self.manc[c].get(bit) {
                continue;
            }
            if self.member_in_own_past(c) {
                return Some(self.pos[c]);
            }
        }
        None
    }

    /// Whether `c`'s author is an active member in `c`'s causal past. Judged
    /// in a strictly smaller DAG, so the recursion ends.
    fn member_in_own_past(&self, c: &EntryId) -> bool {
        if let Some(v) = self.member_cache.borrow().get(c) {
            return *v;
        }
        let anc = self.dag.ancestors(c);
        let accepted = self.evaluate_membership(Some(&anc));
        let members = self.replay(accepted.iter().filter(|(id, ok)| **ok && anc.contains(*id)).map(|(id, _)| *id));
        let v = active_role(&members, &self.header(c).author).is_some();
        self.member_cache.borrow_mut().insert(*c, v);
        v
    }

    /// Accept or reject every entry in the DAG.
    fn evaluate_all(&self) -> HashMap<EntryId, bool> {
        let mut accepted = self.evaluate_membership(None);
        for id in &self.order {
            if accepted.contains_key(id) {
                continue;
            }
            let Some(public) = self.publics.get(id) else {
                accepted.insert(*id, false);
                continue;
            };
            let (role, _) = self.effective_role(id, &accepted, None);
            let ok = match (public, role) {
                (_, None) => false,
                (Public::Content { .. }, Some(r)) => r >= Role::Writer,
                (Public::Rekey { .. }, Some(r)) => r >= Role::Admin,
                (Public::KeyShare { .. }, Some(_)) => true,
                (Public::RoomSettings(_), Some(r)) => r == Role::Owner,
                (Public::Purge { .. }, Some(r)) => r >= Role::Admin,
                // Self-authored by construction; needs the content key (§6.9).
                (Public::Profile, Some(r)) => r >= Role::Reader && self.dag.get(id).is_some_and(|e| e.header.private.is_some()),
                _ => false,
            };
            accepted.insert(*id, ok);
        }
        accepted
    }

    fn build_state(&self, accepted: HashMap<EntryId, bool>, load_list: &dyn Fn(&BlobId) -> Option<Vec<(BlobId, u64)>>) -> RoomState {
        let mut st = RoomState { room_id: self.room_id, ..Default::default() };
        for (id, ok) in &accepted {
            if *ok {
                st.accepted.insert(*id);
            } else {
                st.rejected.insert(*id);
            }
        }
        st.members = self.replay(self.mem.iter().filter(|id| st.accepted.contains(*id)).copied());
        st.equivocators = self.key_conflicts.keys().copied().collect();
        let mut purged_at: HashMap<BlobId, EntryId> = HashMap::new();
        for (i, id) in self.order.iter().enumerate() {
            let h = self.header(id);
            if !st.accepted.contains(id) {
                if h.kind == Kind::Join {
                    if let Some(Public::Join { invite, .. }) = self.publics.get(id) {
                        let used = self.mem.iter().any(|o| {
                            o != id
                                && st.accepted.contains(o)
                                && matches!(self.publics.get(o), Some(Public::Join { invite: i2, .. }) if i2 == invite)
                        });
                        if used {
                            st.duplicate_joins.push(*id);
                        }
                    }
                }
                continue;
            }
            match &self.publics[id] {
                Public::Genesis { params, rekey_nonce, wraps, .. } => {
                    st.params = params.clone();
                    st.epochs.push(Epoch { id: *id, entry: *id, history_link: false });
                    for w in wraps {
                        st.wraps.push(WrapRef { entry: *id, epoch_id: *id, wrap_room_id: ZERO32, rekey_nonce: *rekey_nonce, wrap: w.clone() });
                    }
                }
                Public::Rekey { rekey_nonce, history_link, wraps } => {
                    st.epochs.push(Epoch { id: *id, entry: *id, history_link: *history_link });
                    for w in wraps {
                        st.wraps.push(WrapRef { entry: *id, epoch_id: *id, wrap_room_id: self.room_id, rekey_nonce: *rekey_nonce, wrap: w.clone() });
                    }
                }
                Public::KeyShare { epoch_id, rekey_nonce, wraps } => {
                    for w in wraps {
                        st.wraps.push(WrapRef { entry: *id, epoch_id: *epoch_id, wrap_room_id: self.room_id, rekey_nonce: *rekey_nonce, wrap: w.clone() });
                    }
                }
                // max_entry_size is fixed by genesis (§6.10): entries are decoded with it.
                Public::RoomSettings(p) => st.params = RoomParams { max_entry_size: st.params.max_entry_size, ..p.clone() },
                Public::Content { add, add_list, drop } => {
                    st.content.push((i, *id));
                    let mut adds = add.clone();
                    if let Some(l) = add_list {
                        adds.extend(load_list(l).unwrap_or_default());
                        st.blobs.insert(*l, (BlobState::Live, 0));
                    }
                    for (b, sz) in adds {
                        if let Some(p) = purged_at.get(&b) {
                            if !self.dag.is_ancestor_or_self(p, id) {
                                continue; // purged, and this add did not see the purge
                            }
                            purged_at.remove(&b);
                        }
                        st.blobs.insert(b, (BlobState::Live, sz));
                    }
                    for b in drop {
                        if let Some((s, _)) = st.blobs.get_mut(b) {
                            if *s == BlobState::Live {
                                *s = BlobState::Dropped { at: h.time };
                            }
                        }
                    }
                }
                Public::Profile => st.profiles.push(*id),
                Public::Purge { blobs } => {
                    for b in blobs {
                        let sz = st.blobs.get(b).map(|x| x.1).unwrap_or(0);
                        st.blobs.insert(*b, (BlobState::Purged, sz));
                        purged_at.insert(*b, *id);
                    }
                }
                _ => {}
            }
        }
        st
    }
}

fn member(id: MemberId, role: Role, keys: MemberKeys, recovery: bool, joined_by: EntryId) -> Member {
    Member { id, role, status: Status::Active, keys, recovery, joined_by }
}

#[cfg(test)]
mod tests;
