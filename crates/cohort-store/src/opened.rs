//! Files opened from a room with another application: decrypted into a private
//! temporary folder and watched until that application lets go of them.
//!
//! There is no portable "the editor was closed" event, so this looks at the
//! file: while a process has it open (or a lock file lies next to it) nothing
//! happens; once it is free and has settled, its content is compared with what
//! was decrypted. Editors that do not keep files open (most text editors) are
//! therefore noticed after each save, others (office suites) when they close.

use crate::error::{Error, Result};
use crate::files::{run_export, ExportPlan, Progress};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant, SystemTime};

const DIR_PREFIX: &str = "cohort-open-";
/// Holds the hash of the unmodified content, and a lock while we are running.
const RECORD: &str = "original";
const FILES: &str = "files";
/// Free and unchanged for this long: not just between two steps of a save.
const SETTLE: Duration = Duration::from_secs(2);
/// An application that held the file this long keeps it open while using it,
/// rather than only reading it into memory.
const HOLDS: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
}

fn stamp(path: &Path) -> Option<Stamp> {
    let md = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    Some(Stamp { len: md.len(), modified: md.modified().ok() })
}

fn hash_file(path: &Path) -> Result<[u8; 32]> {
    let mut h = blake3::Hasher::new();
    h.update_reader(File::open(path)?)?;
    Ok(*h.finalize().as_bytes())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Poll {
    /// In use, just written, or nothing new.
    Idle,
    /// The file is free and its content differs. Reported once per change.
    /// `closed`: the application is done with it, rather than only having saved.
    Changed { closed: bool },
    /// The application is done with the file and there is nothing to upload.
    Closed,
}

pub struct OpenedFile {
    path: PathBuf,
    /// Hash of the content the room already has.
    original: [u8; 32],
    /// The state whose content was last compared. `None`: compare again.
    checked: Option<Stamp>,
    /// Hash of the changed content that `poll` reported last.
    reported: Option<[u8; 32]>,
    last: Option<Stamp>,
    quiet_since: Instant,
    held_since: Option<Instant>,
    /// The application was seen keeping the file open, so when the file is
    /// free the application is done with it.
    holds: bool,
    // Dropped in this order: Windows cannot delete the folder with this open.
    record: File,
    _dir: tempfile::TempDir,
}

impl OpenedFile {
    /// Decrypt the single file of `plan` into a new folder only we can read.
    pub fn create(plan: &ExportPlan, writable: bool, progress: &mut dyn FnMut(&Progress), cancel: &AtomicBool) -> Result<OpenedFile> {
        let mut builder = tempfile::Builder::new();
        builder.prefix(DIR_PREFIX);
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let dir = builder.tempdir()?;
        let mut record = File::options().write(true).create_new(true).open(dir.path().join(RECORD))?;
        record.lock()?;
        let path = run_export(plan, &dir.path().join(FILES), progress, cancel)?.pop().ok_or_else(|| Error::msg("not a file"))?;
        let original = hash_file(&path)?;
        write_record(&mut record, &original)?;
        if !writable {
            let mut p = std::fs::metadata(&path)?.permissions();
            p.set_readonly(true);
            std::fs::set_permissions(&path, p)?;
        }
        let now = stamp(&path);
        Ok(OpenedFile {
            path,
            original,
            checked: now,
            reported: None,
            last: now,
            quiet_since: Instant::now(),
            held_since: None,
            holds: false,
            record,
            _dir: dir,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Look at the file; call this about once a second.
    pub fn poll(&mut self) -> Poll {
        self.poll_at(Instant::now())
    }

    fn poll_at(&mut self, now: Instant) -> Poll {
        let locked = has_lock_file(&self.path);
        if locked || is_open(&self.path) {
            let since = *self.held_since.get_or_insert(now);
            self.holds |= locked || now.duration_since(since) >= HOLDS;
            self.quiet_since = now;
            // Size and time do not reveal every change (coarse clocks, or an
            // application that restores the time), and the file may be deleted
            // after this: compare the content.
            self.checked = None;
            return Poll::Idle;
        }
        self.held_since = None;
        let current = stamp(&self.path);
        if current != self.last {
            self.last = current;
            self.quiet_since = now;
            return Poll::Idle;
        }
        if now.duration_since(self.quiet_since) < SETTLE {
            return Poll::Idle;
        }
        // A missing file has nothing to upload; it may also come back.
        if current.is_some() && current != self.checked {
            match hash_file(&self.path) {
                Ok(h) => {
                    self.checked = current;
                    let new = h != self.original && self.reported != Some(h);
                    self.reported = (h != self.original).then_some(h);
                    if new {
                        return Poll::Changed { closed: self.holds };
                    }
                }
                Err(_) => return Poll::Idle, // try again next time
            }
        }
        if self.holds { Poll::Closed } else { Poll::Idle }
    }

    /// The room now has the content with this hash.
    pub fn uploaded(&mut self, hash: [u8; 32]) {
        self.original = hash;
        // The file may have been saved again meanwhile: compare once more.
        self.checked = None;
        self.reported = None;
        let _ = write_record(&mut self.record, &hash);
    }

    /// Leave the decrypted file in place when this is dropped, as after a crash:
    /// `sweep_leftovers` reports it later.
    pub fn keep(&mut self) {
        self._dir.disable_cleanup(true);
    }

    pub fn in_use(&self) -> bool {
        has_lock_file(&self.path) || is_open(&self.path)
    }

    /// In use, or changed in a way `poll` has not reported yet.
    pub fn unsettled(&self) -> bool {
        let current = stamp(&self.path);
        self.in_use() || (current.is_some() && current != self.checked && hash_file(&self.path).map_or(true, |h| h != self.original && self.reported != Some(h)))
    }
}

impl Drop for OpenedFile {
    fn drop(&mut self) {
        make_deletable(&self.path);
    }
}

/// Windows does not delete read-only files.
fn make_deletable(path: &Path) {
    #[cfg(windows)]
    if let Ok(md) = std::fs::metadata(path) {
        let mut p = md.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        let _ = std::fs::set_permissions(path, p);
    }
    #[cfg(not(windows))]
    let _ = path;
}

fn write_record(f: &mut File, hash: &[u8; 32]) -> Result<()> {
    f.seek(SeekFrom::Start(0))?;
    f.write_all(hash)?;
    Ok(f.sync_all()?)
}

/// Lock files of LibreOffice, Microsoft Office and Vim.
fn has_lock_file(path: &Path) -> bool {
    let Some(entries) = path.parent().and_then(|d| std::fs::read_dir(d).ok()) else { return false };
    entries.flatten().any(|e| {
        let n = e.file_name();
        let n = n.to_string_lossy();
        e.path() != path && (n.starts_with(".~lock.") || n.starts_with("~$") || (n.starts_with('.') && n.ends_with(".swp")))
    })
}

/// Whether any process has the file open.
#[cfg(target_os = "linux")]
fn is_open(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    const F_SETSIG: libc::c_int = 10; // missing from libc for glibc targets
    let Ok(f) = File::open(path) else { return false };
    let fd = f.as_raw_fd();
    // An exclusive lease is only granted if nobody else has the file open, no
    // matter which user or container (or Windows, under WSL). It is released
    // at once. Someone opening the file right then only waits for that, but we
    // get a signal: make it SIGURG, since the default (SIGIO) would kill us.
    // SAFETY: plain fcntl calls on a descriptor owned by `f`.
    unsafe {
        if libc::fcntl(fd, F_SETSIG, libc::SIGURG) != 0 {
            return false;
        }
        if libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) == 0 {
            libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK);
            return false;
        }
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN)
}

#[cfg(windows)]
fn is_open(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    // Sharing nothing fails if anyone else has the file open.
    let res = File::options().read(true).share_mode(0).open(path);
    res.is_err_and(|e| e.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
}

#[cfg(target_os = "macos")]
fn is_open(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    // From libproc.h (part of libSystem), missing from the libc crate.
    unsafe extern "C" {
        fn proc_listpidspath(
            kind: u32,
            typeinfo: u32,
            path: *const libc::c_char,
            pathflags: u32,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }
    const PROC_ALL_PIDS: u32 = 1;
    /// Not the ones that only watch the file for changes, such as Finder.
    const PROC_LISTPIDSPATH_EXCLUDE_EVTONLY: u32 = 2;
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    // One process is enough, but leave some room.
    let mut pids = [0 as libc::pid_t; 64];
    // Only sees processes of the same user, which are the only ones that can
    // open the file: its folder is private. Returns the bytes written, or -1.
    // SAFETY: the path is NUL-terminated and the buffer has the given size.
    let n = unsafe {
        proc_listpidspath(
            PROC_ALL_PIDS,
            0,
            cpath.as_ptr(),
            PROC_LISTPIDSPATH_EXCLUDE_EVTONLY,
            pids.as_mut_ptr().cast(),
            std::mem::size_of_val(&pids) as libc::c_int,
        )
    };
    n > 0
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn is_open(_path: &Path) -> bool {
    false
}

/// Clean up after a crash: delete decrypted files nobody changed. Returns the
/// changed ones, which are kept because they may be someone's work.
pub fn sweep_leftovers() -> Vec<PathBuf> {
    sweep_in(&std::env::temp_dir())
}

fn sweep_in(tmp: &Path) -> Vec<PathBuf> {
    let mut kept = Vec::new();
    for e in std::fs::read_dir(tmp).into_iter().flatten().flatten() {
        if !e.file_name().to_string_lossy().starts_with(DIR_PREFIX) || !e.file_type().is_ok_and(|t| t.is_dir()) || !is_mine(&e) {
            continue;
        }
        let dir = e.path();
        let mut original = Vec::new();
        if let Ok(mut f) = File::open(dir.join(RECORD)) {
            // Locked: a running client is using it.
            if f.try_lock().is_err() || f.read_to_end(&mut original).is_err() {
                continue;
            }
        }
        let files: Vec<PathBuf> = std::fs::read_dir(dir.join(FILES)).into_iter().flatten().flatten().map(|f| f.path()).collect();
        // Without a complete record the file was never handed to an application.
        let changed = |p: &PathBuf| original.len() == 32 && p.is_file() && !hash_file(p).is_ok_and(|h| h[..] == original[..]);
        let changed: Vec<PathBuf> = files.iter().filter(|p| changed(p)).cloned().collect();
        if changed.is_empty() {
            files.iter().for_each(|p| make_deletable(p));
            let _ = std::fs::remove_dir_all(&dir);
        } else {
            kept.extend(changed);
        }
    }
    kept
}

#[cfg(unix)]
fn is_mine(e: &std::fs::DirEntry) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    e.metadata().is_ok_and(|m| m.uid() == unsafe { libc::geteuid() })
}

#[cfg(not(unix))]
fn is_mine(_: &std::fs::DirEntry) -> bool {
    true // the temporary folder belongs to the user
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An opened file with `content`, inside `tmp`.
    fn opened(tmp: &Path, content: &[u8]) -> OpenedFile {
        let dir = tempfile::Builder::new().prefix(DIR_PREFIX).tempdir_in(tmp).unwrap();
        std::fs::create_dir(dir.path().join(FILES)).unwrap();
        let path = dir.path().join(FILES).join("a.txt");
        std::fs::write(&path, content).unwrap();
        let mut record = File::create(dir.path().join(RECORD)).unwrap();
        record.lock().unwrap();
        let original = hash_file(&path).unwrap();
        write_record(&mut record, &original).unwrap();
        let now = stamp(&path);
        OpenedFile { path, original, checked: now, reported: None, last: now, quiet_since: Instant::now(), held_since: None, holds: false, record, _dir: dir }
    }

    /// Poll once a second for `secs` simulated seconds, or until something happens.
    fn run(o: &mut OpenedFile, clock: &mut Instant, secs: u64) -> Poll {
        for _ in 0..secs {
            *clock += Duration::from_secs(1);
            match o.poll_at(*clock) {
                Poll::Idle => {}
                p => return p,
            }
        }
        Poll::Idle
    }

    #[test]
    fn an_editor_that_does_not_hold_the_file_is_noticed_after_each_save() {
        let tmp = tempfile::tempdir().unwrap();
        let mut o = opened(tmp.path(), b"one");
        let mut t = Instant::now();
        assert_eq!(run(&mut o, &mut t, 20), Poll::Idle, "still open in the editor as far as we know");
        std::fs::write(o.path(), b"one two").unwrap();
        assert!(o.unsettled());
        assert_eq!(run(&mut o, &mut t, 5), Poll::Changed { closed: false });
        assert_eq!(run(&mut o, &mut t, 5), Poll::Idle, "reported once");
        assert!(!o.unsettled(), "already reported");
        // Saved by replacing the file.
        let new = o.path().with_file_name("new");
        std::fs::write(&new, b"one two three").unwrap();
        std::fs::rename(&new, o.path()).unwrap();
        assert_eq!(run(&mut o, &mut t, 5), Poll::Changed { closed: false });
        o.uploaded(hash_file(o.path()).unwrap());
        assert_eq!(run(&mut o, &mut t, 5), Poll::Idle);
        // Written again with the same content: nothing to upload.
        std::fs::write(o.path(), b"xxx").unwrap();
        std::fs::write(o.path(), b"one two three").unwrap();
        assert_eq!(run(&mut o, &mut t, 5), Poll::Idle);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn an_application_that_holds_the_file_is_noticed_when_it_closes() {
        let tmp = tempfile::tempdir().unwrap();
        let mut o = opened(tmp.path(), b"one");
        let mut t = Instant::now();
        let mut app = File::options().append(true).open(o.path()).unwrap();
        assert_eq!(run(&mut o, &mut t, 6), Poll::Idle);
        app.write_all(b" two").unwrap();
        assert_eq!(run(&mut o, &mut t, 6), Poll::Idle, "changed, but still open");
        assert!(o.in_use());
        drop(app);
        assert_eq!(run(&mut o, &mut t, 1), Poll::Idle, "not settled yet");
        assert_eq!(run(&mut o, &mut t, 2), Poll::Changed { closed: true });
        o.uploaded(hash_file(o.path()).unwrap());
        assert_eq!(run(&mut o, &mut t, 3), Poll::Closed);

        // Opened only for a moment, to read it into memory: not closed.
        let mut o = opened(tmp.path(), b"one");
        let app = File::open(o.path()).unwrap();
        run(&mut o, &mut t, 2);
        drop(app);
        assert_eq!(run(&mut o, &mut t, 20), Poll::Idle);
    }

    #[test]
    fn lock_files_count_as_open() {
        let tmp = tempfile::tempdir().unwrap();
        let mut o = opened(tmp.path(), b"one");
        let mut t = Instant::now();
        let lock = o.path().with_file_name(".~lock.a.txt#");
        std::fs::write(&lock, b"").unwrap();
        // Same size and time as before: only the content tells.
        let before = stamp(o.path());
        std::fs::write(o.path(), b"two").unwrap();
        File::options().write(true).open(o.path()).unwrap().set_modified(before.unwrap().modified.unwrap()).unwrap();
        assert_eq!(stamp(o.path()), before);
        assert_eq!(run(&mut o, &mut t, 5), Poll::Idle);
        std::fs::remove_file(&lock).unwrap();
        assert_eq!(run(&mut o, &mut t, 3), Poll::Changed { closed: true });
        // Not uploaded, then opened and closed again: not asked twice.
        std::fs::write(&lock, b"").unwrap();
        assert_eq!(run(&mut o, &mut t, 2), Poll::Idle);
        std::fs::remove_file(&lock).unwrap();
        assert!(!o.unsettled());
        assert_eq!(run(&mut o, &mut t, 5), Poll::Closed);
    }

    #[test]
    fn a_kept_file_is_reported_as_a_leftover() {
        let tmp = tempfile::tempdir().unwrap();
        let mut o = opened(tmp.path(), b"one");
        let path = o.path().to_path_buf();
        std::fs::write(&path, b"my work").unwrap();
        o.keep();
        drop(o);
        assert_eq!(sweep_in(tmp.path()), [path]);
    }

    #[test]
    fn leftovers_are_deleted_unless_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let leave = |o: OpenedFile| {
            // Like a crash: the lock is gone, the folder is not.
            let OpenedFile { path, record, _dir, .. } = &o;
            record.unlock().unwrap();
            let _ = _dir;
            let p = path.clone();
            std::mem::forget(o);
            p
        };
        let running = opened(tmp.path(), b"in use by another client");
        let clean = leave(opened(tmp.path(), b"one"));
        let dirty = leave(opened(tmp.path(), b"one"));
        std::fs::write(&dirty, b"my work").unwrap();
        assert_eq!(sweep_in(tmp.path()), [dirty.clone()]);
        assert!(!clean.parent().unwrap().parent().unwrap().exists());
        assert!(dirty.exists() && running.path().exists());
        let path = running.path().to_path_buf();
        drop(running);
        assert!(!path.exists());
    }
}
