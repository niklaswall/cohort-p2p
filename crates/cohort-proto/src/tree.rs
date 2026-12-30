//! Replicated file tree (spec §7, Appendix A.4).

use crate::cbor::{self, arr, b, t, u, MapBuilder, MapView, Value};
use crate::error::{Error, Result};
use crate::types::{BlobId, EntryId, MemberId, NodeId, VersionId, ROOT_NODE};
use std::collections::{BTreeMap, HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

pub const MAX_INLINE_CHUNKS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkRef {
    pub blob_id: BlobId,
    pub pt_hash: [u8; 32],
    pub pt_len: u64,
}

impl ChunkRef {
    pub fn to_value(&self) -> Value {
        arr(vec![b(&self.blob_id), b(&self.pt_hash), u(self.pt_len)])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let a = cbor::as_array(v)?;
        if a.len() != 3 {
            return Err(Error::decode("chunk-ref must have 3 items"));
        }
        Ok(Self { blob_id: cbor::as_fixed(&a[0])?, pt_hash: cbor::as_fixed(&a[1])?, pt_len: cbor::as_u64(&a[2])? })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Manifest {
    Inline(Vec<ChunkRef>),
    Index(BlobId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub id: VersionId,
    pub prev: Vec<VersionId>,
    pub size: u64,
    pub mtime: u64,
    pub manifest: Manifest,
    pub file_key: [u8; 32],
}

impl Version {
    fn to_value(&self) -> Value {
        let manifest = match &self.manifest {
            Manifest::Inline(c) => MapBuilder::new().put(0, arr(c.iter().map(ChunkRef::to_value).collect())).build(),
            Manifest::Index(id) => MapBuilder::new().put(1, b(id)).build(),
        };
        MapBuilder::new()
            .put(0, b(&self.id))
            .put(1, cbor::bytes_arr(&self.prev))
            .put(2, u(self.size))
            .put(3, u(self.mtime))
            .put(4, manifest)
            .put(5, b(&self.file_key))
            .build()
    }
    fn from_value(v: &Value) -> Result<Self> {
        let m = MapView::new(v, &[0, 1, 2, 3, 4, 5])?;
        let mv = MapView::new(m.req(4)?, &[0, 1])?;
        let manifest = match (mv.get(0), mv.get(1)) {
            (Some(c), None) => {
                let chunks: Vec<ChunkRef> = cbor::as_array(c)?.iter().map(ChunkRef::from_value).collect::<Result<_>>()?;
                if chunks.len() > MAX_INLINE_CHUNKS {
                    return Err(Error::decode("too many inline chunks"));
                }
                Manifest::Inline(chunks)
            }
            (None, Some(id)) => Manifest::Index(cbor::as_fixed(id)?),
            _ => return Err(Error::decode("manifest must be inline or index")),
        };
        Ok(Self {
            id: m.fixed(0)?,
            prev: m.fixed_list(1)?,
            size: m.u64(2)?,
            mtime: m.u64(3)?,
            manifest,
            file_key: m.fixed(5)?,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attrs {
    pub mtime: Option<u64>,
    pub mode: Option<u64>,
}

impl Attrs {
    fn to_value(&self) -> Value {
        cbor::sorted_map(
            [(0u64, self.mtime), (1, self.mode)]
                .into_iter()
                .filter_map(|(k, v)| v.map(|v| (u(k), u(v))))
                .collect(),
        )
    }
    fn from_value(v: &Value) -> Result<Self> {
        let Value::Map(entries) = v else { return Err(Error::decode("attrs must be a map")) };
        let mut a = Attrs::default();
        for (k, val) in entries {
            match k {
                Value::Integer(_) => match cbor::as_u64(k)? {
                    0 => a.mtime = Some(cbor::as_u64(val)?),
                    1 => a.mode = Some(cbor::as_u64(val)?),
                    16..=23 => {}
                    n => return Err(Error::decode(format!("unknown attrs key {n}"))),
                },
                Value::Text(_) => {} // client extensions are preserved on the wire, ignored here
                _ => return Err(Error::decode("bad attrs key")),
            }
        }
        Ok(a)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Mkdir { node: NodeId, parent: NodeId, name: String },
    Create { node: NodeId, parent: NodeId, name: String, version: Version, attrs: Option<Attrs> },
    PutVersion { node: NodeId, version: Version },
    Move { node: NodeId, parent: NodeId, name: String },
    /// `observed`: every file node in the deleted subtree with the versions the author saw.
    Delete { node: NodeId, observed: Vec<(NodeId, Vec<VersionId>)> },
    SetAttrs { node: NodeId, attrs: Attrs },
}

/// Validate and normalize a file/directory name (Appendix A.1 rule 4).
pub fn normalize_name(name: &str) -> Result<String> {
    let n: String = name.nfc().collect();
    if n.is_empty() || n.len() > 255 || n.contains('/') || n.contains('\0') || n == "." || n == ".." {
        return Err(Error::invalid(format!("invalid name {name:?}")));
    }
    Ok(n)
}

impl Op {
    pub fn to_value(&self) -> Value {
        match self {
            Op::Mkdir { node, parent, name } => {
                MapBuilder::new().put(0, u(0)).put(1, b(node)).put(2, b(parent)).put(3, t(name)).build()
            }
            Op::Create { node, parent, name, version, attrs } => MapBuilder::new()
                .put(0, u(1))
                .put(1, b(node))
                .put(2, b(parent))
                .put(3, t(name))
                .put(5, version.to_value())
                .opt(6, attrs.as_ref().map(Attrs::to_value))
                .build(),
            Op::PutVersion { node, version } => {
                MapBuilder::new().put(0, u(2)).put(1, b(node)).put(5, version.to_value()).build()
            }
            Op::Move { node, parent, name } => {
                MapBuilder::new().put(0, u(3)).put(1, b(node)).put(2, b(parent)).put(3, t(name)).build()
            }
            Op::Delete { node, observed } => MapBuilder::new()
                .put(0, u(4))
                .put(1, b(node))
                .put(7, arr(observed.iter().map(|(n, vs)| arr(vec![b(n), cbor::bytes_arr(vs)])).collect()))
                .build(),
            Op::SetAttrs { node, attrs } => MapBuilder::new().put(0, u(5)).put(1, b(node)).put(6, attrs.to_value()).build(),
        }
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let Value::Map(_) = v else { return Err(Error::decode("op must be a map")) };
        let ty = MapView::new(v, &[0, 1, 2, 3, 5, 6, 7])?.u64(0)?;
        let name = |m: &MapView| -> Result<String> {
            let n = m.text(3)?;
            let norm = normalize_name(n)?;
            if norm != n {
                return Err(Error::decode("name is not NFC-normalized"));
            }
            Ok(norm)
        };
        Ok(match ty {
            0 => {
                let m = MapView::new(v, &[0, 1, 2, 3])?;
                Op::Mkdir { node: m.fixed(1)?, parent: m.fixed(2)?, name: name(&m)? }
            }
            1 => {
                let m = MapView::new(v, &[0, 1, 2, 3, 5, 6])?;
                Op::Create {
                    node: m.fixed(1)?,
                    parent: m.fixed(2)?,
                    name: name(&m)?,
                    version: Version::from_value(m.req(5)?)?,
                    attrs: m.get(6).map(Attrs::from_value).transpose()?,
                }
            }
            2 => {
                let m = MapView::new(v, &[0, 1, 5])?;
                Op::PutVersion { node: m.fixed(1)?, version: Version::from_value(m.req(5)?)? }
            }
            3 => {
                let m = MapView::new(v, &[0, 1, 2, 3])?;
                Op::Move { node: m.fixed(1)?, parent: m.fixed(2)?, name: name(&m)? }
            }
            4 => {
                let m = MapView::new(v, &[0, 1, 7])?;
                let observed = m
                    .array(7)?
                    .iter()
                    .map(|e| {
                        let a = cbor::as_array(e)?;
                        if a.len() != 2 {
                            return Err(Error::decode("observed entry must have 2 items"));
                        }
                        let vs = cbor::as_array(&a[1])?.iter().map(cbor::as_fixed).collect::<Result<_>>()?;
                        Ok((cbor::as_fixed(&a[0])?, vs))
                    })
                    .collect::<Result<_>>()?;
                Op::Delete { node: m.fixed(1)?, observed }
            }
            5 => {
                let m = MapView::new(v, &[0, 1, 6])?;
                Op::SetAttrs { node: m.fixed(1)?, attrs: Attrs::from_value(m.req(6)?)? }
            }
            n => return Err(Error::decode(format!("unknown op type {n}"))),
        })
    }
}

pub fn ops_to_value(ops: &[Op]) -> Value {
    MapBuilder::new().put(0, arr(ops.iter().map(Op::to_value).collect())).build()
}

pub fn ops_from_value(v: &Value) -> Result<Vec<Op>> {
    let m = MapView::new(v, &[0])?;
    let ops: Vec<Op> = m.array(0)?.iter().map(Op::from_value).collect::<Result<_>>()?;
    if ops.is_empty() {
        return Err(Error::decode("content entry without operations"));
    }
    Ok(ops)
}

// ------------------------------------------------------------ state

/// Where an operation came from, for timestamps and ordering.
#[derive(Clone, Copy, Debug)]
pub struct OpCtx {
    pub entry: EntryId,
    pub author: MemberId,
    pub time: u64,
    /// Position of the entry in total order.
    pub order: usize,
}

#[derive(Clone, Debug)]
pub struct VersionState {
    pub version: Version,
    pub ctx: OpCtx,
    pub deleted: bool,
    /// The `Delete` that removed this version, if any.
    pub deleted_by: Option<OpCtx>,
    pub superseded: bool,
}

#[derive(Clone, Debug)]
pub struct Node {
    pub id: NodeId,
    pub is_dir: bool,
    pub parent: NodeId,
    pub name: String,
    pub created: OpCtx,
    pub moved_order: usize,
    pub alive: bool,
    pub attrs: Attrs,
    pub versions: BTreeMap<VersionId, VersionState>,
}

impl Node {
    fn live_versions(&self) -> impl Iterator<Item = &VersionState> {
        self.versions.values().filter(|v| !v.deleted)
    }
    /// The current version: last in total order among live, non-superseded versions (§7.3).
    pub fn current(&self) -> Option<&VersionState> {
        self.live_versions().filter(|v| !v.superseded).max_by_key(|v| v.ctx.order)
    }
    /// Live, non-superseded versions other than the current one.
    pub fn conflicts(&self) -> Vec<&VersionState> {
        let cur = self.current().map(|v| v.version.id);
        self.live_versions().filter(|v| !v.superseded && Some(v.version.id) != cur).collect()
    }
}

#[derive(Clone, Debug, Default)]
pub struct Tree {
    pub nodes: HashMap<NodeId, Node>,
    /// Applied `Delete` operations: (target node, context), in total order.
    pub deletions: Vec<(NodeId, OpCtx)>,
}

impl Tree {
    pub fn new() -> Self {
        Self::default()
    }

    fn is_live_dir(&self, id: &NodeId) -> bool {
        *id == ROOT_NODE || self.nodes.get(id).is_some_and(|n| n.is_dir && n.alive)
    }

    fn is_known_dir(&self, id: &NodeId) -> bool {
        *id == ROOT_NODE || self.nodes.get(id).is_some_and(|n| n.is_dir)
    }

    /// True if `anc` is `node` or one of its ancestors.
    pub fn is_ancestor_or_self(&self, anc: &NodeId, node: &NodeId) -> bool {
        let mut cur = *node;
        let mut guard = 0;
        loop {
            if cur == *anc {
                return true;
            }
            if cur == ROOT_NODE || guard > 10_000 {
                return false;
            }
            match self.nodes.get(&cur) {
                Some(n) => cur = n.parent,
                None => return false,
            }
            guard += 1;
        }
    }

    /// Make a node and all its ancestors alive again (a surviving descendant
    /// keeps its ancestors alive, §7.3).
    fn resurrect_ancestors(&mut self, mut id: NodeId) {
        while id != ROOT_NODE {
            let Some(n) = self.nodes.get_mut(&id) else { return };
            n.alive = true;
            id = n.parent;
        }
    }

    pub fn apply(&mut self, op: &Op, ctx: OpCtx) {
        match op {
            Op::Mkdir { node, parent, name } => {
                if *node == ROOT_NODE || self.nodes.contains_key(node) || !self.is_known_dir(parent) {
                    return;
                }
                self.nodes.insert(*node, new_node(*node, true, *parent, name, ctx, Attrs::default()));
                self.resurrect_ancestors(*node);
            }
            Op::Create { node, parent, name, version, attrs } => {
                if *node == ROOT_NODE || self.nodes.contains_key(node) || !self.is_known_dir(parent) {
                    return;
                }
                let mut n = new_node(*node, false, *parent, name, ctx, attrs.clone().unwrap_or_default());
                n.versions.insert(version.id, VersionState { version: version.clone(), ctx, deleted: false, deleted_by: None, superseded: false });
                self.nodes.insert(*node, n);
                self.resurrect_ancestors(*node);
            }
            Op::PutVersion { node, version } => {
                let Some(n) = self.nodes.get_mut(node) else { return };
                if n.is_dir || n.versions.contains_key(&version.id) {
                    return;
                }
                for p in &version.prev {
                    if let Some(pv) = n.versions.get_mut(p) {
                        pv.superseded = true;
                    }
                }
                n.versions.insert(version.id, VersionState { version: version.clone(), ctx, deleted: false, deleted_by: None, superseded: false });
                // Edit wins over a concurrent delete (§7.3).
                self.resurrect_ancestors(*node);
            }
            Op::Move { node, parent, name } => {
                if *node == ROOT_NODE || !self.nodes.contains_key(node) || !self.is_live_dir(parent) {
                    return;
                }
                if self.is_ancestor_or_self(node, parent) {
                    return; // would create a cycle
                }
                let n = self.nodes.get_mut(node).unwrap();
                n.parent = *parent;
                n.name = name.clone();
                n.moved_order = ctx.order;
            }
            Op::Delete { node, observed } => {
                if !self.nodes.contains_key(node) {
                    return;
                }
                self.deletions.push((*node, ctx));
                let observed: HashMap<&NodeId, HashSet<&VersionId>> =
                    observed.iter().map(|(n, vs)| (n, vs.iter().collect())).collect();
                let subtree: Vec<NodeId> = self
                    .nodes
                    .keys()
                    .filter(|id| self.is_ancestor_or_self(node, id))
                    .copied()
                    .collect();
                // Remove the observed versions of files.
                for id in &subtree {
                    let n = self.nodes.get_mut(id).unwrap();
                    if n.is_dir {
                        continue;
                    }
                    if let Some(vs) = observed.get(id) {
                        for (vid, st) in n.versions.iter_mut() {
                            if vs.contains(vid) && !st.deleted {
                                st.deleted = true;
                                st.deleted_by = Some(ctx);
                            }
                        }
                    }
                    n.alive = n.versions.values().any(|v| !v.deleted);
                }
                // Directories in the subtree die unless they still hold a live file.
                let mut keep: HashSet<NodeId> = HashSet::new();
                for id in &subtree {
                    let n = &self.nodes[id];
                    if !n.is_dir && n.alive {
                        let mut cur = n.parent;
                        while cur != ROOT_NODE && keep.insert(cur) {
                            cur = self.nodes.get(&cur).map(|p| p.parent).unwrap_or(ROOT_NODE);
                        }
                    }
                }
                for id in &subtree {
                    let n = self.nodes.get_mut(id).unwrap();
                    if n.is_dir {
                        n.alive = keep.contains(id);
                    }
                }
            }
            Op::SetAttrs { node, attrs } => {
                let Some(n) = self.nodes.get_mut(node) else { return };
                if attrs.mtime.is_some() {
                    n.attrs.mtime = attrs.mtime;
                }
                if attrs.mode.is_some() {
                    n.attrs.mode = attrs.mode;
                }
            }
        }
    }

    /// True if the node is alive and every ancestor is alive.
    pub fn is_visible(&self, id: &NodeId) -> bool {
        let mut cur = *id;
        let mut guard = 0;
        while cur != ROOT_NODE {
            match self.nodes.get(&cur) {
                Some(n) if n.alive && guard < 10_000 => cur = n.parent,
                _ => return false,
            }
            guard += 1;
        }
        true
    }

    /// Visible children of a directory.
    pub fn children(&self, dir: &NodeId) -> Vec<&Node> {
        self.nodes.values().filter(|n| n.parent == *dir && n.alive && self.is_visible(&n.id)).collect()
    }

    /// Display names for children, with deterministic disambiguation of name
    /// collisions: the node later in total order (creation or last move) gets a suffix.
    pub fn display_names(&self, dir: &NodeId) -> Vec<(NodeId, String)> {
        let mut kids = self.children(dir);
        kids.sort_by_key(|n| (n.name.clone(), n.moved_order.max(n.created.order), n.id));
        let mut out = Vec::with_capacity(kids.len());
        let mut seen: HashMap<String, usize> = HashMap::new();
        for n in kids {
            let c = seen.entry(n.name.clone()).or_insert(0);
            let display = if *c == 0 { n.name.clone() } else { format!("{} (conflict {})", n.name, hex::encode(&n.id[..3])) };
            *c += 1;
            out.push((n.id, display));
        }
        out
    }

    /// Path from the root, using raw names.
    pub fn path(&self, id: &NodeId) -> Vec<String> {
        let mut parts = Vec::new();
        let mut cur = *id;
        let mut guard = 0;
        while cur != ROOT_NODE && guard < 10_000 {
            let Some(n) = self.nodes.get(&cur) else { break };
            parts.push(n.name.clone());
            cur = n.parent;
            guard += 1;
        }
        parts.reverse();
        parts
    }

    /// Visible file nodes in the subtree rooted at `id` (inclusive).
    pub fn files_in_subtree(&self, id: &NodeId) -> Vec<&Node> {
        self.nodes
            .values()
            .filter(|n| !n.is_dir && self.is_visible(&n.id) && self.is_ancestor_or_self(id, &n.id))
            .collect()
    }

    /// Blobs referenced by current and conflict versions: chunks, index
    /// blobs, and the chunks listed in index blobs, which `load_index` reads.
    /// Superseded and deleted versions' blobs are droppable (§8.4). The flag
    /// is false if some index could not be read: the chunks it lists are
    /// then unknown.
    pub fn referenced_blobs(&self, load_index: &dyn Fn(&Version) -> Option<Vec<ChunkRef>>) -> (HashSet<BlobId>, bool) {
        let mut s = HashSet::new();
        let mut complete = true;
        for n in self.nodes.values() {
            for v in n.live_versions().filter(|v| !v.superseded) {
                match &v.version.manifest {
                    Manifest::Inline(c) => s.extend(c.iter().map(|c| c.blob_id)),
                    Manifest::Index(id) => {
                        s.insert(*id);
                        match load_index(&v.version) {
                            Some(c) => s.extend(c.iter().map(|c| c.blob_id)),
                            None => complete = false,
                        }
                    }
                }
            }
        }
        (s, complete)
    }
}

fn new_node(id: NodeId, is_dir: bool, parent: NodeId, name: &str, ctx: OpCtx, attrs: Attrs) -> Node {
    Node {
        id,
        is_dir,
        parent,
        name: name.to_string(),
        created: ctx,
        moved_order: ctx.order,
        alive: true,
        attrs,
        versions: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(order: usize) -> OpCtx {
        OpCtx { entry: [order as u8; 32], author: [1; 32], time: order as u64, order }
    }
    fn ver(id: u8, prev: &[u8]) -> Version {
        Version {
            id: [id; 16],
            prev: prev.iter().map(|p| [*p; 16]).collect(),
            size: 1,
            mtime: 0,
            manifest: Manifest::Inline(vec![]),
            file_key: [0; 32],
        }
    }

    #[test]
    fn op_roundtrip() {
        let ops = vec![
            Op::Mkdir { node: [1; 16], parent: ROOT_NODE, name: "dir".into() },
            Op::Create { node: [2; 16], parent: [1; 16], name: "f".into(), version: ver(9, &[]), attrs: Some(Attrs { mtime: Some(5), mode: None }) },
            Op::Delete { node: [1; 16], observed: vec![([2; 16], vec![[9; 16]])] },
        ];
        let v = ops_to_value(&ops);
        assert_eq!(ops_from_value(&cbor::decode(&cbor::encode(&v)).unwrap()).unwrap(), ops);
    }

    #[test]
    fn edit_wins_over_concurrent_delete() {
        let mut t = Tree::new();
        t.apply(&Op::Mkdir { node: [1; 16], parent: ROOT_NODE, name: "d".into() }, ctx(0));
        t.apply(&Op::Create { node: [2; 16], parent: [1; 16], name: "f".into(), version: ver(10, &[]), attrs: None }, ctx(1));
        // Concurrent: someone deletes the dir having seen version 10, someone else adds version 11.
        t.apply(&Op::PutVersion { node: [2; 16], version: ver(11, &[10]) }, ctx(2));
        t.apply(&Op::Delete { node: [1; 16], observed: vec![([2; 16], vec![[10; 16]])] }, ctx(3));
        assert!(t.is_visible(&[2; 16]));
        assert!(t.is_visible(&[1; 16]), "surviving file keeps its directory alive");
        assert_eq!(t.nodes[&[2; 16]].current().unwrap().version.id, [11; 16]);
    }

    #[test]
    fn delete_observed_removes() {
        let mut t = Tree::new();
        t.apply(&Op::Create { node: [2; 16], parent: ROOT_NODE, name: "f".into(), version: ver(10, &[]), attrs: None }, ctx(0));
        t.apply(&Op::Delete { node: [2; 16], observed: vec![([2; 16], vec![[10; 16]])] }, ctx(1));
        assert!(!t.is_visible(&[2; 16]));
    }

    #[test]
    fn concurrent_versions_conflict() {
        let mut t = Tree::new();
        t.apply(&Op::Create { node: [2; 16], parent: ROOT_NODE, name: "f".into(), version: ver(10, &[]), attrs: None }, ctx(0));
        t.apply(&Op::PutVersion { node: [2; 16], version: ver(11, &[10]) }, ctx(1));
        t.apply(&Op::PutVersion { node: [2; 16], version: ver(12, &[10]) }, ctx(2));
        let n = &t.nodes[&[2; 16]];
        assert_eq!(n.current().unwrap().version.id, [12; 16]);
        assert_eq!(n.conflicts().len(), 1);
    }

    #[test]
    fn move_cycle_ignored() {
        let mut t = Tree::new();
        t.apply(&Op::Mkdir { node: [1; 16], parent: ROOT_NODE, name: "a".into() }, ctx(0));
        t.apply(&Op::Mkdir { node: [2; 16], parent: [1; 16], name: "b".into() }, ctx(1));
        t.apply(&Op::Move { node: [1; 16], parent: [2; 16], name: "a".into() }, ctx(2));
        assert_eq!(t.nodes[&[1; 16]].parent, ROOT_NODE);
    }

    #[test]
    fn name_collision_disambiguated() {
        let mut t = Tree::new();
        t.apply(&Op::Mkdir { node: [1; 16], parent: ROOT_NODE, name: "x".into() }, ctx(0));
        t.apply(&Op::Mkdir { node: [2; 16], parent: ROOT_NODE, name: "x".into() }, ctx(1));
        let names = t.display_names(&ROOT_NODE);
        assert_eq!(names[0], ([1; 16], "x".to_string()));
        assert!(names[1].1.starts_with("x (conflict "));
    }
}
