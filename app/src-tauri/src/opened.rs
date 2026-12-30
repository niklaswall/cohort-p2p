//! Files opened with other applications: decrypt, launch, watch, and upload
//! the changes if the user agrees. The watching itself is in `cohort_store::opened`.

use crate::{err, finish, launch::launch, progress_reporter, AppState, CmdResult, Ops};
use cohort_proto::types::VersionId;
use cohort_store::files::prepare_update;
use cohort_store::opened::{sweep_leftovers, OpenedFile, Poll};
use cohort_store::Engine;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Stage {
    Open,
    /// Waiting for the user to decide about uploading.
    Changed,
    Uploading,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct OpenedInfo {
    id: u64,
    room_id: String,
    node: String,
    name: String,
    stage: Stage,
    /// The application closed the file, rather than only having saved it.
    closed: bool,
    /// Why the last upload failed.
    error: Option<String>,
}

struct Session {
    info: OpenedInfo,
    /// The version the file was decrypted from or last uploaded as.
    base: VersionId,
    writable: bool,
    file: Arc<Mutex<OpenedFile>>,
}

#[derive(Default)]
pub struct Opened {
    next: AtomicU64,
    list: Mutex<BTreeMap<u64, Session>>,
    /// (room, node) being decrypted right now.
    opening: Mutex<HashSet<(String, String)>>,
}

impl Opened {
    fn emit(&self, app: &AppHandle) {
        let infos: Vec<OpenedInfo> = self.list.lock().unwrap().values().map(|s| s.info.clone()).collect();
        let _ = app.emit("opened", infos);
    }

    fn files(&self, stage: Stage) -> Vec<(u64, Arc<Mutex<OpenedFile>>)> {
        self.list.lock().unwrap().iter().filter(|(_, s)| s.info.stage == stage).map(|(id, s)| (*id, s.file.clone())).collect()
    }

    /// Names of the files whose changes would be lost by closing them now, or
    /// that are still in use. `room`: only of this room.
    pub fn unsaved(&self, room: Option<&str>) -> Vec<String> {
        let list: Vec<_> = {
            let l = self.list.lock().unwrap();
            l.values()
                .filter(|s| room.is_none_or(|r| r == s.info.room_id))
                .map(|s| (s.info.name.clone(), s.info.stage, s.writable, s.file.clone()))
                .collect()
        };
        list.into_iter()
            .filter(|(_, stage, writable, file)| *writable && (*stage != Stage::Open || file.lock().unwrap().unsettled()))
            .map(|(name, ..)| name)
            .collect()
    }

    /// Delete the decrypted files (of one room).
    pub fn close(&self, app: &AppHandle, room: Option<&str>) {
        self.list.lock().unwrap().retain(|_, s| room.is_some_and(|r| r != s.info.room_id));
        self.emit(app);
    }

    /// The app is ending. Usually nothing is left to lose here: the user was
    /// asked, or nothing changed. But the system can also end the app without
    /// asking (quitting from the macOS Dock, logging out): then keep changed
    /// files, which the next unlock reports.
    pub fn close_on_exit(&self, app: &AppHandle) {
        for s in self.list.lock().unwrap().values() {
            let mut file = s.file.lock().unwrap();
            if s.writable && (s.info.stage != Stage::Open || file.unsettled()) {
                file.keep();
            }
        }
        self.close(app, None);
    }

    fn poll(&self, app: &AppHandle) {
        for (id, file) in self.files(Stage::Open) {
            let res = file.lock().unwrap().poll();
            let mut list = self.list.lock().unwrap();
            let Some(s) = list.get_mut(&id).filter(|s| s.info.stage == Stage::Open) else { continue };
            match res {
                Poll::Changed { closed } if s.writable => {
                    s.info.stage = Stage::Changed;
                    s.info.closed = closed;
                    s.info.error = None;
                    // The user is probably looking at the other application.
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.request_user_attention(Some(tauri::UserAttentionType::Informational));
                    }
                }
                Poll::Closed => {
                    list.remove(&id);
                }
                _ => continue,
            }
            drop(list);
            self.emit(app);
        }
    }
}

pub fn watch(app: AppHandle, opened: Arc<Opened>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        opened.poll(&app);
    });
}

/// Decrypt a file to a temporary folder and open it with its default application.
#[tauri::command]
pub async fn open_file(app: AppHandle, state: State<'_, AppState>, room: String, node: String) -> CmdResult<()> {
    let (engine, ops, opened) = (state.engine.clone(), state.ops.clone(), state.opened.clone());
    tauri::async_runtime::spawn_blocking(move || {
        let key = (room.clone(), node.clone());
        if !opened.opening.lock().unwrap().insert(key.clone()) {
            return Ok(()); // clicked again while it is being decrypted
        }
        let res = open_blocking(&app, &engine, &ops, &opened, &room, &node);
        opened.opening.lock().unwrap().remove(&key);
        res
    })
    .await
    .map_err(err)?
}

fn open_blocking(app: &AppHandle, engine: &Mutex<Engine>, ops: &Arc<Ops>, opened: &Opened, room: &str, node: &str) -> CmdResult<()> {
    let plan = engine.lock().unwrap().open_plan(room, node).map_err(err)?;
    // Already open: use the same file, unless the room has a newer version and
    // there is nothing to lose. An old copy stays, an editor may still show it.
    let open: Vec<_> = {
        let l = opened.list.lock().unwrap();
        l.values()
            .filter(|s| s.info.room_id == room && s.info.node == node)
            .map(|s| (s.base == plan.version || s.info.stage != Stage::Open, s.file.clone()))
            .collect()
    };
    for (current, file) in open.into_iter().rev() {
        let path = {
            let f = file.lock().unwrap();
            (f.path().exists() && (current || f.unsettled())).then(|| f.path().to_path_buf())
        };
        if let Some(p) = path {
            return launch(&p).map_err(|e| cannot_open(&plan.name, e));
        }
    }

    let (op, cancel) = ops.start(app, "open", format!("Opening {}", plan.name), room);
    let mut report = progress_reporter(app.clone(), ops.clone(), op);
    let res = OpenedFile::create(&plan.files, plan.writable, &mut report, &cancel).map_err(err);
    finish(app, ops, op, res.as_ref().map(|_| None).map_err(|e| e.clone()));
    let file = match res {
        Ok(f) => f,
        Err(e) if e == "cancelled" => return Ok(()),
        Err(e) => return Err(cannot_open(&plan.name, e)),
    };
    let path = file.path().to_path_buf();
    let id = opened.next.fetch_add(1, Ordering::Relaxed) + 1;
    {
        // Under the engine lock, so a concurrent "lock" or "delete room" either
        // is noticed here or closes this file too.
        let e = engine.lock().unwrap();
        e.open_plan(room, node).map_err(err)?;
        let info = OpenedInfo {
            id,
            room_id: room.into(),
            node: node.into(),
            name: plan.name.clone(),
            stage: Stage::Open,
            closed: false,
            error: None,
        };
        let session = Session { info, base: plan.version, writable: plan.writable, file: Arc::new(Mutex::new(file)) };
        opened.list.lock().unwrap().insert(id, session);
    }
    opened.emit(app);
    launch(&path).map_err(|e| {
        opened.list.lock().unwrap().remove(&id);
        opened.emit(app);
        cannot_open(&plan.name, e)
    })
}

fn cannot_open(name: &str, e: impl std::fmt::Display) -> String {
    format!("“{name}” could not be opened: {e}")
}

/// Upload the changes of an opened file as a new version. Runs in the background.
#[tauri::command]
pub fn upload_opened(app: AppHandle, state: State<AppState>, id: u64) -> CmdResult<()> {
    let (engine, ops, opened) = (state.engine.clone(), state.ops.clone(), state.opened.clone());
    let (info, base, file) = {
        let mut l = opened.list.lock().unwrap();
        let s = l.get_mut(&id).filter(|s| s.info.stage == Stage::Changed).ok_or("the file is not open any more")?;
        s.info.stage = Stage::Uploading;
        s.info.error = None;
        (s.info.clone(), s.base, s.file.clone())
    };
    opened.emit(&app);
    let (op, cancel) = ops.start(&app, "import", format!("Encrypting {}", info.name), &info.room_id);
    std::thread::spawn(move || {
        let mut report = progress_reporter(app.clone(), ops.clone(), op);
        let path = file.lock().unwrap().path().to_path_buf();
        let res = upload(&engine, &info, &base, &path, &mut report, &cancel);
        if let Some(s) = opened.list.lock().unwrap().get_mut(&id) {
            match &res {
                Ok((version, hash)) => {
                    s.base = *version;
                    s.info.stage = Stage::Open;
                    file.lock().unwrap().uploaded(*hash);
                }
                // Ask again, so the changes are not lost.
                Err(e) => {
                    s.info.stage = Stage::Changed;
                    s.info.error = Some(e.clone());
                }
            }
        }
        finish(&app, &ops, op, res.map(|_| None));
        opened.emit(&app);
        let _ = app.emit("room-changed", &info.room_id);
    });
    Ok(())
}

fn upload(
    engine: &Mutex<Engine>,
    info: &OpenedInfo,
    base: &VersionId,
    path: &std::path::Path,
    report: &mut dyn FnMut(&cohort_store::files::Progress),
    cancel: &AtomicBool,
) -> CmdResult<(VersionId, [u8; 32])> {
    let target = engine.lock().unwrap().update_target(&info.room_id, &info.node, base).map_err(err)?;
    let (prepared, version, hash) = prepare_update(&target, path, report, cancel).map_err(err)?;
    engine.lock().unwrap().commit_update(&info.room_id, prepared).map_err(err)?;
    Ok((version, hash))
}

/// Do not upload the current changes. The decrypted file is deleted if its
/// application is done with it; otherwise the next save asks again.
#[tauri::command]
pub fn discard_opened(app: AppHandle, state: State<AppState>, id: u64) {
    {
        let mut l = state.opened.list.lock().unwrap();
        let Some(s) = l.get_mut(&id).filter(|s| s.info.stage == Stage::Changed) else { return };
        // Not if it was opened again while the question was on screen.
        if s.info.closed && !s.file.lock().unwrap().in_use() {
            l.remove(&id);
        } else {
            s.info.stage = Stage::Open;
            s.info.error = None;
        }
    }
    state.opened.emit(&app);
}

#[tauri::command]
pub async fn unsaved_opened(state: State<'_, AppState>) -> CmdResult<Vec<String>> {
    let opened = state.opened.clone();
    tauri::async_runtime::spawn_blocking(move || opened.unsaved(None)).await.map_err(err)
}

/// Delete what a crash left behind; returns the changed files that were kept.
#[tauri::command]
pub async fn opened_leftovers() -> CmdResult<Vec<String>> {
    tauri::async_runtime::spawn_blocking(|| sweep_leftovers().into_iter().map(|p| p.display().to_string()).collect()).await.map_err(err)
}

/// Quit although files are still open or changed.
#[tauri::command]
pub fn quit(app: AppHandle, state: State<AppState>) {
    state.opened.close(&app, None);
    app.exit(0);
}

/// The window is being closed: quit now, or let the UI ask first.
pub fn close_requested(app: &AppHandle, api: &tauri::CloseRequestApi) {
    if !app.state::<AppState>().opened.list.lock().unwrap().is_empty() {
        api.prevent_close();
        request_quit(app);
    }
}

/// Quit, but let the UI ask first if changes would be lost.
pub fn request_quit(app: &AppHandle) {
    let opened = app.state::<AppState>().opened.clone();
    let app = app.clone();
    // Comparing files can take a while.
    std::thread::spawn(move || {
        let names = opened.unsaved(None);
        if names.is_empty() {
            app.exit(0);
        } else {
            // With the macOS menu, the window may be minimized.
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
            let _ = app.emit("quit-blocked", names);
        }
    });
}
