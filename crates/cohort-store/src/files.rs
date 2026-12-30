//! Import (encrypt local files into blobs) and export (explicit decrypt to a
//! destination directory). Both run without holding the engine lock: the
//! engine hands out a plan, the work happens here, and the engine commits.

use crate::error::{Error, Result};
use crate::fsutil::write_atomic;
use crate::room::Room;
use cohort_proto::blob;
use cohort_proto::crypto;
use cohort_proto::tree::{normalize_name, Attrs, ChunkRef, Manifest, Version, MAX_INLINE_CHUNKS};
use cohort_proto::types::{BlobId, NodeId, RoomParams, VersionId};
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Debug)]
pub struct Progress {
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub current: String,
}

fn check_cancel(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::msg("cancelled"))
    } else {
        Ok(())
    }
}

// ------------------------------------------------------------ import

/// An existing node in the target tree, used to merge imports.
#[derive(Clone, Debug)]
pub struct ExistingNode {
    pub id: NodeId,
    pub is_dir: bool,
    /// File key to reuse (only if introduced in the current epoch, §7.4).
    pub reuse_key: Option<[u8; 32]>,
    /// Live, non-superseded versions; the new version supersedes them.
    pub heads: Vec<VersionId>,
}

/// Snapshot handed out by the engine for an import into `parent`.
pub struct ImportTarget {
    pub blob_dir: PathBuf,
    pub params: RoomParams,
    pub parent: NodeId,
    /// (parent, name) -> existing visible node
    pub existing: HashMap<(NodeId, String), ExistingNode>,
}

#[derive(Debug)]
pub enum Prepared {
    Dir { name: String, existing: Option<NodeId>, children: Vec<Prepared> },
    File { name: String, existing: Option<ExistingNode>, version: Version, attrs: Attrs, blobs: Vec<(BlobId, u64)> },
}

fn total_size(paths: &[PathBuf]) -> u64 {
    let mut total = 0;
    for p in paths {
        if let Ok(md) = std::fs::symlink_metadata(p) {
            if md.is_file() {
                total += md.len();
            } else if md.is_dir() {
                if let Ok(rd) = std::fs::read_dir(p) {
                    let kids: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
                    total += total_size(&kids);
                }
            }
        }
    }
    total
}

fn mtime_ms(md: &std::fs::Metadata) -> u64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Encrypt the given local files/directories into blobs. Symlinks and special
/// files are skipped.
pub fn prepare_import(
    target: &ImportTarget,
    paths: &[PathBuf],
    progress: &mut dyn FnMut(&Progress),
    cancel: &AtomicBool,
) -> Result<Vec<Prepared>> {
    let mut p = Progress { done_bytes: 0, total_bytes: total_size(paths), current: String::new() };
    progress(&p);
    let mut out = Vec::new();
    for path in paths {
        if let Some(prep) = prepare_path(target, target.parent, path, &mut p, progress, cancel)? {
            out.push(prep);
        }
    }
    Ok(out)
}

fn prepare_path(
    target: &ImportTarget,
    parent: NodeId,
    path: &Path,
    p: &mut Progress,
    progress: &mut dyn FnMut(&Progress),
    cancel: &AtomicBool,
) -> Result<Option<Prepared>> {
    check_cancel(cancel)?;
    let raw_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| Error::msg(format!("unsupported file name: {}", path.display())))?;
    let name = normalize_name(raw_name)?;
    let md = std::fs::symlink_metadata(path)?;
    let existing = target.existing.get(&(parent, name.clone())).cloned();
    if md.is_dir() {
        let existing_dir = existing.filter(|e| e.is_dir).map(|e| e.id);
        let mut kids: Vec<PathBuf> = std::fs::read_dir(path)?.filter_map(|e| e.ok().map(|e| e.path())).collect();
        kids.sort();
        let mut children = Vec::new();
        // Children of an existing directory merge into it; of a new one, are new.
        let child_parent = existing_dir.unwrap_or([0xff; 16]);
        for k in kids {
            if let Some(c) = prepare_path(target, child_parent, &k, p, progress, cancel)? {
                children.push(c);
            }
        }
        return Ok(Some(Prepared::Dir { name, existing: existing_dir, children }));
    }
    if !md.is_file() {
        return Ok(None);
    }
    let existing = existing.filter(|e| !e.is_dir);
    let (prepared, _) = prepare_file(&target.blob_dir, &target.params, path, name, existing, p, progress, cancel)?;
    Ok(Some(prepared))
}

/// Snapshot handed out by the engine for a new version of one file.
pub struct UpdateTarget {
    pub blob_dir: PathBuf,
    pub params: RoomParams,
    pub name: String,
    pub node: ExistingNode,
}

/// Encrypt `path` as the next version of an existing file, whatever its local
/// name is. Returns the new version's ID and the hash of the content read.
pub fn prepare_update(
    target: &UpdateTarget,
    path: &Path,
    progress: &mut dyn FnMut(&Progress),
    cancel: &AtomicBool,
) -> Result<(Prepared, VersionId, [u8; 32])> {
    let mut p = Progress { done_bytes: 0, total_bytes: std::fs::metadata(path)?.len(), current: String::new() };
    let (prepared, hash) =
        prepare_file(&target.blob_dir, &target.params, path, target.name.clone(), Some(target.node.clone()), &mut p, progress, cancel)?;
    let Prepared::File { version, .. } = &prepared else { unreachable!("prepare_file returns a file") };
    let id = version.id;
    Ok((prepared, id, hash))
}

/// Encrypt one file. Also returns the hash of the content that was read.
#[allow(clippy::too_many_arguments)]
fn prepare_file(
    blob_dir: &Path,
    params: &RoomParams,
    path: &Path,
    name: String,
    existing: Option<ExistingNode>,
    p: &mut Progress,
    progress: &mut dyn FnMut(&Progress),
    cancel: &AtomicBool,
) -> Result<(Prepared, [u8; 32])> {
    let md = std::fs::metadata(path)?;
    let mut hasher = blake3::Hasher::new();
    let file_key = existing.as_ref().and_then(|e| e.reuse_key).unwrap_or_else(crypto::random);
    let version_id: VersionId = crypto::random();
    p.current = name.clone();
    progress(p);

    let f = std::fs::File::open(path)?;
    let chunker = fastcdc::v2020::StreamCDC::new(
        BufReader::with_capacity(1 << 20, f),
        params.cdc_min as u32,
        params.cdc_avg as u32,
        params.cdc_max as u32,
    );
    let mut chunks: Vec<ChunkRef> = Vec::new();
    let mut blobs: Vec<(BlobId, u64)> = Vec::new();
    let mut size = 0u64;
    for c in chunker {
        check_cancel(cancel)?;
        let c = c.map_err(|e| Error::msg(format!("reading {}: {e}", path.display())))?;
        hasher.update(&c.data);
        let enc = blob::encrypt_chunk(&file_key, &c.data);
        store_blob(blob_dir, &enc.chunk_ref.blob_id, &enc.blob)?;
        blobs.push((enc.chunk_ref.blob_id, enc.blob.len() as u64));
        chunks.push(enc.chunk_ref);
        size += c.length as u64;
        p.done_bytes += c.length as u64;
        progress(p);
    }
    let manifest = if chunks.len() > MAX_INLINE_CHUNKS {
        let (iid, iblob) = blob::encrypt_index(&file_key, &version_id, &chunks);
        store_blob(blob_dir, &iid, &iblob)?;
        blobs.push((iid, iblob.len() as u64));
        Manifest::Index(iid)
    } else {
        Manifest::Inline(chunks)
    };
    blobs.sort();
    blobs.dedup();
    let mtime = mtime_ms(&md);
    let version = Version {
        id: version_id,
        prev: existing.as_ref().map(|e| e.heads.clone()).unwrap_or_default(),
        size,
        mtime,
        manifest,
        file_key,
    };
    let attrs = Attrs { mtime: Some(mtime), mode: None };
    Ok((Prepared::File { name, existing, version, attrs, blobs }, *hasher.finalize().as_bytes()))
}

pub fn store_blob(blob_dir: &Path, id: &BlobId, data: &[u8]) -> Result<()> {
    let path = Room::blob_path(blob_dir, id);
    if path.exists() {
        return Ok(());
    }
    write_atomic(&path, data, false)
}

// ------------------------------------------------------------ export

#[derive(Clone, Debug)]
pub struct ExportItem {
    /// Path relative to the destination directory.
    pub rel_path: PathBuf,
    pub version_id: VersionId,
    pub file_key: [u8; 32],
    pub manifest: Manifest,
    pub size: u64,
    pub mtime: u64,
}

#[derive(Clone, Debug)]
pub struct ExportPlan {
    pub blob_dir: PathBuf,
    /// Top-level names (files or directories) being exported.
    pub roots: Vec<(String, bool)>,
    /// Directories to create (relative), including empty ones.
    pub dirs: Vec<PathBuf>,
    pub items: Vec<ExportItem>,
}

/// Turn a node name into a file name that is safe on this system.
///
/// Names come from other members. The protocol only excludes `/`, NUL, `.`
/// and `..`, which is enough on Unix. On Windows a name could also leave the
/// destination folder (`..\\x`, `C:x`), open a device (`NUL`), write an
/// alternate data stream (`a:b`), or be changed silently (`a.`).
pub(crate) fn local_name(name: &str, windows: bool) -> String {
    if !windows {
        return name.to_string();
    }
    let mut s: String =
        name.chars().map(|c| if c.is_control() || r#"<>:"/\|?*"#.contains(c) { '_' } else { c }).collect();
    if s.ends_with(['.', ' ']) {
        s.pop();
        s.push('_');
    }
    let stem = s.split('.').next().unwrap_or("").trim_end().to_uppercase();
    let numbered = |p: &str| {
        stem.strip_prefix(p).is_some_and(|r| r.chars().count() == 1 && r.chars().all(|c| c.is_ascii_digit() || "¹²³".contains(c)))
    };
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str()) || numbered("COM") || numbered("LPT") {
        s.insert(0, '_');
    }
    s
}

/// File names already used in one output folder. Windows and macOS ignore case,
/// so `a.txt` and `A.txt` would overwrite each other there.
pub(crate) struct UsedNames {
    windows: bool,
    ignore_case: bool,
    used: HashSet<String>,
}

impl UsedNames {
    /// For the system this runs on.
    pub(crate) fn local() -> Self {
        Self::new(cfg!(windows), cfg!(any(windows, target_os = "macos")))
    }
    pub(crate) fn new(windows: bool, ignore_case: bool) -> Self {
        UsedNames { windows, ignore_case, used: HashSet::new() }
    }
    /// A safe name that was not handed out before.
    pub(crate) fn pick(&mut self, name: &str) -> String {
        let key = |n: &str| if self.ignore_case { n.to_lowercase() } else { n.to_string() };
        let n = unique_name(&local_name(name, self.windows), |n| self.used.contains(&key(n)));
        self.used.insert(key(&n));
        n
    }
}

/// The first of "name", "name (1).ext", ... that is not taken.
pub(crate) fn unique_name(name: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (1..)
        .map(|i| format!("{stem} ({i}){ext}"))
        .find(|n| !taken(n))
        .unwrap()
}

/// Decrypt the plan's files into `dest`. Returns the top-level paths written.
pub fn run_export(plan: &ExportPlan, dest: &Path, progress: &mut dyn FnMut(&Progress), cancel: &AtomicBool) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dest)?;
    // Map each exported root to a non-colliding name in dest.
    let mut rename: HashMap<String, String> = HashMap::new();
    let mut written: Vec<PathBuf> = Vec::new();
    for (name, _) in &plan.roots {
        let unique = unique_name(name, |n| {
            let p = dest.join(n);
            p.exists() || written.contains(&p)
        });
        written.push(dest.join(&unique));
        rename.insert(name.clone(), unique);
    }
    let map_path = |rel: &Path| -> PathBuf {
        let mut comps = rel.components();
        let first = comps.next().map(|c| c.as_os_str().to_string_lossy().to_string()).unwrap_or_default();
        let mut p = dest.join(rename.get(&first).cloned().unwrap_or(first));
        p.extend(comps);
        p
    };
    for d in &plan.dirs {
        std::fs::create_dir_all(map_path(d))?;
    }
    let mut p = Progress { done_bytes: 0, total_bytes: plan.items.iter().map(|i| i.size).sum(), current: String::new() };
    progress(&p);
    for item in &plan.items {
        check_cancel(cancel)?;
        let out_path = map_path(&item.rel_path);
        p.current = item.rel_path.to_string_lossy().to_string();
        progress(&p);
        let chunks = match &item.manifest {
            Manifest::Inline(c) => c.clone(),
            Manifest::Index(id) => {
                let b = read_blob(&plan.blob_dir, id)?;
                blob::decrypt_index(&item.file_key, &item.version_id, id, &b)?
            }
        };
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = out_path.with_file_name(format!(
            ".{}.cohort-partial",
            out_path.file_name().and_then(|n| n.to_str()).unwrap_or("file")
        ));
        let res = (|| -> Result<()> {
            let mut f = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
            for c in &chunks {
                check_cancel(cancel)?;
                let b = read_blob(&plan.blob_dir, &c.blob_id)?;
                let pt = blob::decrypt_chunk(&item.file_key, c, &b)?;
                f.write_all(&pt)?;
                p.done_bytes += pt.len() as u64;
                progress(&p);
            }
            f.flush()?;
            f.get_ref().sync_all()?;
            std::fs::rename(&tmp, &out_path)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res?;
        if item.mtime > 0 {
            let t = std::time::UNIX_EPOCH + std::time::Duration::from_millis(item.mtime);
            if let Ok(f) = std::fs::File::options().write(true).open(&out_path) {
                let _ = f.set_modified(t);
            }
        }
    }
    Ok(written)
}

fn read_blob(blob_dir: &Path, id: &BlobId) -> Result<Vec<u8>> {
    std::fs::read(Room::blob_path(blob_dir, id)).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::msg("file content is not available locally yet")
        } else {
            e.into()
        }
    })
}
