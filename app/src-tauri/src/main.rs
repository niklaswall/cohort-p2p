// Cohort desktop client: Tauri commands around `cohort_store::Engine`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use cohort_store::engine::{Alert, DeletedRow, DirNode, FileRow, InviteInfo, InviteRow, MemberChange, MemberRow, RoomSettingsChange, RoomSettingsInfo, RoomStatus, RoomSummary, SearchHit, VersionRow};
use cohort_store::files::{prepare_import, run_export, Progress};
use cohort_store::{Engine, Role};
use serde::Serialize;
use cohort_net::{NodeConfig, RoomNode};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};

mod launch;
#[cfg(target_os = "macos")]
mod menu;
mod opened;
mod update;

type CmdResult<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

// ------------------------------------------------------------ background ops

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct OpInfo {
    id: u64,
    kind: String,
    label: String,
    room_id: String,
    done_bytes: u64,
    total_bytes: u64,
    current: String,
    /// "running" | "done" | "failed" | "cancelled"
    state: String,
    message: Option<String>,
    started: u64,
}

#[derive(Default)]
struct Ops {
    next: AtomicU64,
    list: Mutex<BTreeMap<u64, (OpInfo, Arc<AtomicBool>)>>,
}

impl Ops {
    fn start(&self, app: &AppHandle, kind: &str, label: String, room_id: &str) -> (u64, Arc<AtomicBool>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let cancel = Arc::new(AtomicBool::new(false));
        let info = OpInfo {
            id,
            kind: kind.into(),
            label,
            room_id: room_id.into(),
            done_bytes: 0,
            total_bytes: 0,
            current: String::new(),
            state: "running".into(),
            message: None,
            started: now_ms(),
        };
        let mut l = self.list.lock().unwrap();
        // Keep only the most recent finished ops.
        let finished: Vec<u64> = l.iter().filter(|(_, (o, _))| o.state != "running").map(|(k, _)| *k).collect();
        for k in finished.iter().take(finished.len().saturating_sub(20)) {
            l.remove(k);
        }
        l.insert(id, (info, cancel.clone()));
        drop(l);
        self.emit(app);
        (id, cancel)
    }

    fn update(&self, id: u64, f: impl FnOnce(&mut OpInfo)) {
        if let Some((o, _)) = self.list.lock().unwrap().get_mut(&id) {
            f(o);
        }
    }

    fn snapshot(&self) -> Vec<OpInfo> {
        self.list.lock().unwrap().values().map(|(o, _)| o.clone()).collect()
    }

    /// Cancel a room's running operations and wait (up to 10 s) for them.
    async fn cancel_room(&self, room: &str) -> bool {
        for _ in 0..100 {
            let mut running = false;
            for (o, cancel) in self.list.lock().unwrap().values() {
                if o.room_id == room && o.state == "running" {
                    cancel.store(true, Ordering::Relaxed);
                    running = true;
                }
            }
            if !running {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    fn any_running(&self) -> bool {
        self.list.lock().unwrap().values().any(|(o, _)| o.state == "running")
    }

    fn forget_room(&self, app: &AppHandle, room: &str) {
        self.list.lock().unwrap().retain(|_, (o, _)| o.room_id != room);
        self.emit(app);
    }

    fn emit(&self, app: &AppHandle) {
        let _ = app.emit("ops", self.snapshot());
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

struct AppState {
    engine: Arc<Mutex<Engine>>,
    ops: Arc<Ops>,
    /// One network node per room (milestone 2), keyed by room id hex.
    net: Arc<Mutex<HashMap<String, RoomNode>>>,
    opened: Arc<opened::Opened>,
    updates: update::Updates,
}

/// Parse a relay address; it must name the relay's peer id.
fn parse_relay(s: &str) -> Result<cohort_net::Multiaddr, String> {
    let a: cohort_net::Multiaddr = s.trim().parse().map_err(|e| format!("{s}: {e}"))?;
    match a.iter().last() {
        Some(cohort_net::Protocol::P2p(_)) => Ok(a),
        _ => Err(format!("{s}: must end with /p2p/<peer id>")),
    }
}

fn node_config(engine: &Engine, room: &str) -> NodeConfig {
    let settings = engine.net_settings().unwrap_or_default();
    let ports = engine.room_ports(room).unwrap_or_default();
    let external = match (&settings.host, engine.net_identity(room)) {
        (Some(h), Ok(ident)) => cohort_net::host_addrs(h, &ident.p2p_seed, &ports).unwrap_or_default(),
        _ => Vec::new(),
    };
    NodeConfig {
        relays: settings.relays.iter().filter_map(|r| parse_relay(r).ok()).collect(),
        listen_is_public: settings.public || settings.host.is_some(),
        external,
        ..NodeConfig::default()
    }
    .with_ports(&ports)
}

/// Start network nodes for rooms that do not have one yet.
async fn ensure_nodes(engine: &Arc<Mutex<Engine>>, net: &Arc<Mutex<HashMap<String, RoomNode>>>) {
    let rooms: Vec<(String, NodeConfig)> = {
        let e = engine.lock().unwrap();
        e.net_rooms().into_iter().map(|r| (r.clone(), node_config(&e, &r))).collect()
    };
    for (room, cfg) in rooms {
        if net.lock().unwrap().contains_key(&room) {
            continue;
        }
        match RoomNode::start(engine.clone(), &room, cfg).await {
            Ok(node) => {
                net.lock().unwrap().insert(room, node);
            }
            Err(e) => eprintln!("cohort: network for room {room}: {e}"),
        }
    }
}

fn stop_nodes(net: &Mutex<HashMap<String, RoomNode>>) {
    for (_, n) in net.lock().unwrap().drain() {
        n.shutdown();
    }
}

async fn stop_nodes_and_wait(net: &Mutex<HashMap<String, RoomNode>>) {
    let nodes: Vec<RoomNode> = net.lock().unwrap().drain().map(|(_, n)| n).collect();
    for n in &nodes {
        n.shutdown_and_wait().await;
    }
}

#[derive(Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetSettingsDto {
    relays: Vec<String>,
    public: bool,
    host: Option<String>,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoomPortsDto {
    port: Option<u16>,
    https_port: Option<u16>,
    /// The port used when `port` is not set (informational).
    #[serde(default)]
    auto_port: u16,
}

#[tauri::command]
fn get_room_ports(state: State<AppState>, room: String) -> CmdResult<RoomPortsDto> {
    let e = state.engine.lock().unwrap();
    let p = e.room_ports(&room).map_err(err)?;
    let ident = e.net_identity(&room).map_err(err)?;
    Ok(RoomPortsDto { port: p.port, https_port: p.https_port, auto_port: cohort_net::stable_port(&ident.p2p_seed) })
}

/// Save a room's ports and restart its node with them.
#[tauri::command]
async fn set_room_ports(state: State<'_, AppState>, room: String, ports: RoomPortsDto) -> CmdResult<()> {
    let ports = cohort_net::RoomPorts { port: ports.port, https_port: ports.https_port };
    cohort_net::set_room_ports(&mut state.engine.lock().unwrap(), &room, ports)?;
    let old = state.net.lock().unwrap().remove(&room);
    if let Some(n) = old {
        n.shutdown_and_wait().await;
    }
    ensure_nodes(&state.engine, &state.net).await;
    Ok(())
}

#[tauri::command]
fn get_net_settings(state: State<AppState>) -> CmdResult<NetSettingsDto> {
    let s = state.engine.lock().unwrap().net_settings().map_err(err)?;
    Ok(NetSettingsDto { relays: s.relays, public: s.public, host: s.host })
}

/// Save network settings and restart all room nodes with them.
#[tauri::command]
async fn set_net_settings(state: State<'_, AppState>, settings: NetSettingsDto) -> CmdResult<()> {
    let relays: Vec<String> = settings.relays.iter().map(|r| r.trim()).filter(|r| !r.is_empty()).map(String::from).collect();
    for r in &relays {
        parse_relay(r)?;
    }
    let host = settings.host.map(|h| h.trim().to_string()).filter(|h| !h.is_empty());
    if let Some(h) = &host {
        cohort_net::check_host(h)?;
    }
    state
        .engine
        .lock()
        .unwrap()
        .set_net_settings(cohort_store::keystore::NetSettings { relays, public: settings.public, host })
        .map_err(err)?;
    stop_nodes_and_wait(&state.net).await;
    ensure_nodes(&state.engine, &state.net).await;
    Ok(())
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct NetInfo {
    room_id: String,
    peers: usize,
    sessions: usize,
    syncing: bool,
    fetching_blobs: usize,
    listen_addrs: Vec<String>,
    last_error: Option<String>,
    listen_errors: Vec<String>,
    peer_id: String,
    nat: String,
    external_addrs: Vec<String>,
    relays: Vec<String>,
    relayed_connections: usize,
    hole_punches: u64,
}

fn net_infos(net: &Mutex<HashMap<String, RoomNode>>) -> Vec<NetInfo> {
    net.lock()
        .unwrap()
        .iter()
        .map(|(room, n)| {
            let s = n.status();
            NetInfo {
                room_id: room.clone(),
                peers: s.peers,
                sessions: s.sessions,
                syncing: s.syncing,
                fetching_blobs: s.fetching_blobs,
                listen_addrs: s.listen_addrs.iter().map(|a| a.to_string()).collect(),
                last_error: s.last_error,
                listen_errors: s.listen_errors,
                peer_id: s.peer_id,
                nat: s.nat,
                external_addrs: s.external_addrs.iter().map(|a| a.to_string()).collect(),
                relays: s.relays.iter().map(|p| p.to_string()).collect(),
                relayed_connections: s.relayed_connections,
                hole_punches: s.hole_punches,
            }
        })
        .collect()
}

#[tauri::command]
fn net_status(state: State<AppState>) -> Vec<NetInfo> {
    net_infos(&state.net)
}

#[tauri::command]
fn dial(state: State<AppState>, room: String, addr: String) -> CmdResult<()> {
    let addr: cohort_net::Multiaddr = addr.trim().parse().map_err(err)?;
    let net = state.net.lock().unwrap();
    net.get(&room).ok_or("room has no network node")?.dial(addr);
    Ok(())
}

/// Progress callback that updates an op and emits at most ~10 events/s.
fn progress_reporter(app: AppHandle, ops: Arc<Ops>, id: u64) -> impl FnMut(&Progress) {
    let mut last = Instant::now() - Duration::from_secs(1);
    move |p: &Progress| {
        ops.update(id, |o| {
            o.done_bytes = p.done_bytes;
            o.total_bytes = p.total_bytes;
            o.current = p.current.clone();
        });
        if last.elapsed() >= Duration::from_millis(100) {
            last = Instant::now();
            ops.emit(&app);
        }
    }
}

fn finish(app: &AppHandle, ops: &Ops, id: u64, res: Result<Option<String>, String>) {
    ops.update(id, |o| match res {
        Ok(msg) => {
            o.state = "done".into();
            o.done_bytes = o.total_bytes;
            o.message = msg;
        }
        Err(e) if e == "cancelled" => o.state = "cancelled".into(),
        Err(e) => {
            o.state = "failed".into();
            o.message = Some(e);
        }
    });
    ops.emit(app);
}

// ------------------------------------------------------------ commands

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    keystore_exists: bool,
    unlocked: bool,
    data_dir: String,
    download_dir: String,
}

#[tauri::command]
fn app_info(state: State<AppState>) -> AppInfo {
    let e = state.engine.lock().unwrap();
    AppInfo {
        keystore_exists: e.keystore_exists(),
        unlocked: e.is_unlocked(),
        data_dir: e.data_dir().display().to_string(),
        download_dir: Engine::default_download_dir().display().to_string(),
    }
}

#[tauri::command]
async fn create_keystore(state: State<'_, AppState>, passphrase: String) -> CmdResult<()> {
    let engine = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || engine.lock().unwrap().create_keystore(&passphrase).map_err(err))
        .await
        .map_err(err)?
}

#[tauri::command]
async fn unlock(state: State<'_, AppState>, passphrase: String) -> CmdResult<()> {
    let engine = state.engine.clone();
    let e2 = engine.clone();
    tauri::async_runtime::spawn_blocking(move || e2.lock().unwrap().unlock(&passphrase).map_err(err)).await.map_err(err)??;
    ensure_nodes(&engine, &state.net).await;
    Ok(())
}

#[tauri::command]
fn lock(app: AppHandle, state: State<AppState>) {
    stop_nodes(&state.net);
    state.engine.lock().unwrap().lock();
    state.opened.close(&app, None);
}

#[tauri::command]
fn list_rooms(state: State<AppState>) -> Vec<RoomSummary> {
    state.engine.lock().unwrap().rooms()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedRoom {
    room_id: String,
    recovery_words: Option<String>,
}

#[tauri::command]
async fn create_room(state: State<'_, AppState>, name: String, display_name: Option<String>, with_recovery: bool) -> CmdResult<CreatedRoom> {
    let engine = state.engine.clone();
    let created = tauri::async_runtime::spawn_blocking(move || {
        let (room_id, recovery_words) = engine
            .lock()
            .unwrap()
            .create_room(&name, display_name.as_deref().filter(|s| !s.trim().is_empty()), with_recovery)
            .map_err(err)?;
        Ok::<_, String>(CreatedRoom { room_id, recovery_words })
    })
    .await
    .map_err(err)??;
    ensure_nodes(&state.engine, &state.net).await;
    Ok(created)
}

#[tauri::command]
fn dir_tree(state: State<AppState>, room: String) -> CmdResult<DirNode> {
    state.engine.lock().unwrap().dir_tree(&room).map_err(err)
}

#[tauri::command]
fn list_dir(state: State<AppState>, room: String, dir: String) -> CmdResult<Vec<FileRow>> {
    state.engine.lock().unwrap().list(&room, &dir).map_err(err)
}

#[tauri::command]
fn search(state: State<AppState>, query: String) -> Vec<SearchHit> {
    state.engine.lock().unwrap().search(&query, 1000)
}

#[tauri::command]
fn room_status(state: State<AppState>, room: String) -> CmdResult<RoomStatus> {
    state.engine.lock().unwrap().status(&room).map_err(err)
}

#[tauri::command]
fn mkdir(app: AppHandle, state: State<AppState>, room: String, parent: String, name: String) -> CmdResult<String> {
    let id = state.engine.lock().unwrap().mkdir(&room, &parent, &name).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(id)
}

#[tauri::command]
fn rename(app: AppHandle, state: State<AppState>, room: String, node: String, name: String) -> CmdResult<()> {
    state.engine.lock().unwrap().rename(&room, &node, &name).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(())
}

#[tauri::command]
fn move_nodes(app: AppHandle, state: State<AppState>, room: String, nodes: Vec<String>, parent: String) -> CmdResult<()> {
    state.engine.lock().unwrap().move_nodes(&room, &nodes, &parent).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(())
}

#[tauri::command]
fn delete_nodes(app: AppHandle, state: State<AppState>, room: String, nodes: Vec<String>) -> CmdResult<()> {
    state.engine.lock().unwrap().delete(&room, &nodes).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(())
}

/// Encrypt local files/folders into the room. Runs in the background.
#[tauri::command]
fn import_paths(app: AppHandle, state: State<AppState>, room: String, parent: String, paths: Vec<String>) -> CmdResult<u64> {
    if paths.is_empty() {
        return Err("nothing to add".into());
    }
    let target = state.engine.lock().unwrap().import_target(&room, &parent).map_err(err)?;
    let label = if paths.len() == 1 {
        format!("Encrypting {}", PathBuf::from(&paths[0]).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default())
    } else {
        format!("Encrypting {} items", paths.len())
    };
    let (id, cancel) = state.ops.start(&app, "import", label, &room);
    let (engine, ops) = (state.engine.clone(), state.ops.clone());
    std::thread::spawn(move || {
        let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let mut report = progress_reporter(app.clone(), ops.clone(), id);
        let res = prepare_import(&target, &paths, &mut report, &cancel)
            .and_then(|prepared| engine.lock().unwrap().commit_import(&room, &parent, prepared))
            .map(|_| None)
            .map_err(err);
        finish(&app, &ops, id, res);
        let _ = app.emit("room-changed", &room);
    });
    Ok(id)
}

/// Explicitly decrypt files/folders to `dest` (Downloads by default).
#[tauri::command]
fn export_nodes(app: AppHandle, state: State<AppState>, room: String, nodes: Vec<String>, dest: Option<String>) -> CmdResult<u64> {
    let plan = state.engine.lock().unwrap().export_plan(&room, &nodes).map_err(err)?;
    start_export(app, &state, &room, plan, dest)
}

/// Decrypt one version of a file (D44).
#[tauri::command]
fn export_version(app: AppHandle, state: State<AppState>, room: String, node: String, version: String, dest: Option<String>) -> CmdResult<u64> {
    let plan = state.engine.lock().unwrap().export_version_plan(&room, &node, &version).map_err(err)?;
    start_export(app, &state, &room, plan, dest)
}

fn start_export(app: AppHandle, state: &AppState, room: &str, plan: cohort_store::files::ExportPlan, dest: Option<String>) -> CmdResult<u64> {
    let dest = dest.map(PathBuf::from).unwrap_or_else(Engine::default_download_dir);
    let label = match plan.roots.as_slice() {
        [(name, _)] => format!("Decrypting {name}"),
        r => format!("Decrypting {} items", r.len()),
    };
    let (id, cancel) = state.ops.start(&app, "export", label, room);
    let ops = state.ops.clone();
    std::thread::spawn(move || {
        let mut report = progress_reporter(app.clone(), ops.clone(), id);
        let res = run_export(&plan, &dest, &mut report, &cancel)
            .map(|written| {
                Some(match written.as_slice() {
                    [one] => format!("Saved to {}", one.display()),
                    many => format!("Saved {} items to {}", many.len(), dest.display()),
                })
            })
            .map_err(err);
        finish(&app, &ops, id, res);
    });
    Ok(id)
}

#[tauri::command]
fn list_versions(state: State<AppState>, room: String, node: String) -> CmdResult<Vec<VersionRow>> {
    state.engine.lock().unwrap().versions(&room, &node).map_err(err)
}

#[tauri::command]
fn make_current(app: AppHandle, state: State<AppState>, room: String, node: String, version: String) -> CmdResult<()> {
    state.engine.lock().unwrap().make_current(&room, &node, &version).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(())
}

#[tauri::command]
fn save_version_as_file(app: AppHandle, state: State<AppState>, room: String, node: String, version: String) -> CmdResult<String> {
    let id = state.engine.lock().unwrap().save_version_as_file(&room, &node, &version).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(id)
}

#[tauri::command]
fn deleted_items(state: State<AppState>, room: String) -> CmdResult<Vec<DeletedRow>> {
    state.engine.lock().unwrap().deleted_items(&room).map_err(err)
}

#[tauri::command]
fn restore_deleted(app: AppHandle, state: State<AppState>, room: String, node: String) -> CmdResult<()> {
    state.engine.lock().unwrap().restore_deleted(&room, &node).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(())
}

#[tauri::command]
fn purge_deleted(app: AppHandle, state: State<AppState>, room: String, node: String) -> CmdResult<()> {
    state.engine.lock().unwrap().purge_deleted(&room, &node).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(())
}

#[tauri::command]
fn purge_version(app: AppHandle, state: State<AppState>, room: String, node: String, version: String) -> CmdResult<()> {
    state.engine.lock().unwrap().purge_version(&room, &node, &version).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(())
}

#[tauri::command]
fn list_ops(state: State<AppState>) -> Vec<OpInfo> {
    state.ops.snapshot()
}

#[tauri::command]
fn cancel_op(state: State<AppState>, id: u64) {
    if let Some((_, c)) = state.ops.list.lock().unwrap().get(&id) {
        c.store(true, Ordering::Relaxed);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InviteResult {
    words: String,
    expires_at: u64,
    path: String,
}

#[tauri::command]
fn create_invite(
    state: State<AppState>,
    room: String,
    role: String,
    label: Option<String>,
    ttl_days: Option<u64>,
    save_path: String,
) -> CmdResult<InviteResult> {
    let role = parse_role(&role)?;
    // Our current addresses go into the invite so the invitee can reach us (§9.3).
    let bootstrap: Vec<_> = state.net.lock().unwrap().get(&room).map(|n| n.bootstrap_entry()).into_iter().collect();
    let inv = state.engine.lock().unwrap().create_invite(&room, role, label.as_deref(), ttl_days, bootstrap).map_err(err)?;
    let mut path = PathBuf::from(save_path);
    if path.extension().is_none() {
        path.set_extension("cohort");
    }
    std::fs::write(&path, &inv.bytes).map_err(err)?;
    Ok(InviteResult { words: inv.words, expires_at: inv.expires_at, path: path.display().to_string() })
}

#[tauri::command]
async fn inspect_invite(state: State<'_, AppState>, path: String, words: String) -> CmdResult<InviteInfo> {
    let engine = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let bytes = std::fs::read(&path).map_err(err)?;
        engine.lock().unwrap().inspect_invite(&bytes, &words).map_err(err)
    })
    .await
    .map_err(err)?
}

#[tauri::command]
async fn accept_invite(state: State<'_, AppState>, path: String, words: String, display_name: Option<String>) -> CmdResult<String> {
    let engine = state.engine.clone();
    let room = tauri::async_runtime::spawn_blocking(move || {
        let bytes = std::fs::read(&path).map_err(err)?;
        engine
            .lock()
            .unwrap()
            .accept_invite(&bytes, &words, display_name.as_deref().filter(|s| !s.trim().is_empty()))
            .map_err(err)
    })
    .await
    .map_err(err)??;
    ensure_nodes(&state.engine, &state.net).await;
    Ok(room)
}

#[tauri::command]
fn list_members(state: State<AppState>, room: String) -> CmdResult<Vec<MemberRow>> {
    state.engine.lock().unwrap().members(&room).map_err(err)
}

#[tauri::command]
fn set_display_name(state: State<AppState>, room: String, name: String) -> CmdResult<()> {
    state.engine.lock().unwrap().set_display_name(&room, &name).map_err(err)
}

#[tauri::command]
fn room_settings(state: State<AppState>, room: String) -> CmdResult<RoomSettingsInfo> {
    state.engine.lock().unwrap().room_settings(&room).map_err(err)
}

#[tauri::command]
fn update_room_settings(app: AppHandle, state: State<AppState>, room: String, change: RoomSettingsChange) -> CmdResult<()> {
    if state.engine.lock().unwrap().update_room_settings(&room, &change).map_err(err)? {
        let _ = app.emit("room-changed", &room);
    }
    Ok(())
}

#[tauri::command]
fn forget_pending(state: State<AppState>, room: String) -> CmdResult<()> {
    if let Some(n) = state.net.lock().unwrap().remove(&room) {
        n.shutdown();
    }
    state.engine.lock().unwrap().forget_pending(&room).map_err(err)
}

fn parse_role(role: &str) -> CmdResult<Role> {
    Ok(match role {
        "replica" => Role::Replica,
        "reader" => Role::Reader,
        "writer" => Role::Writer,
        "admin" => Role::Admin,
        "owner" => Role::Owner,
        _ => return Err("unknown role".into()),
    })
}

#[tauri::command]
fn list_alerts(state: State<AppState>, room: String) -> CmdResult<Vec<Alert>> {
    state.engine.lock().unwrap().alerts(&room).map_err(err)
}

#[tauri::command]
fn dismiss_alert(state: State<AppState>, room: String, alert: String) -> CmdResult<()> {
    state.engine.lock().unwrap().dismiss_alert(&room, &alert).map_err(err)
}

#[tauri::command]
fn list_invites(state: State<AppState>, room: String) -> CmdResult<Vec<InviteRow>> {
    state.engine.lock().unwrap().open_invites(&room).map_err(err)
}

#[tauri::command]
fn revoke_invite(app: AppHandle, state: State<AppState>, room: String, invite: String) -> CmdResult<()> {
    state.engine.lock().unwrap().revoke_invite(&room, &invite).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(())
}

#[tauri::command]
fn remove_member(app: AppHandle, state: State<AppState>, room: String, member: String) -> CmdResult<MemberChange> {
    let c = state.engine.lock().unwrap().remove_member(&room, &member).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(c)
}

#[tauri::command]
fn set_member_role(app: AppHandle, state: State<AppState>, room: String, member: String, role: String) -> CmdResult<MemberChange> {
    let c = state.engine.lock().unwrap().set_member_role(&room, &member, parse_role(&role)?).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(c)
}

#[tauri::command]
async fn rekey(app: AppHandle, state: State<'_, AppState>, room: String, history_link: bool) -> CmdResult<()> {
    let (engine, id) = (state.engine.clone(), room.clone());
    tauri::async_runtime::spawn_blocking(move || engine.lock().unwrap().rekey(&id, history_link).map_err(err)).await.map_err(err)??;
    let _ = app.emit("room-changed", &room);
    Ok(())
}

/// Publish a Leave (D48). Returns its entry ID; the UI then waits for
/// [`leave_acknowledged`] and deletes the room's data with [`delete_room`].
#[tauri::command]
async fn leave_room(app: AppHandle, state: State<'_, AppState>, room: String) -> CmdResult<String> {
    let (opened, id) = (state.opened.clone(), room.clone());
    let unsaved = tauri::async_runtime::spawn_blocking(move || opened.unsaved(Some(&id))).await.map_err(err)?;
    if let Some(name) = unsaved.first() {
        return Err(format!("“{name}” from this room is still open or has changes that were not uploaded; close it first"));
    }
    let entry = state.engine.lock().unwrap().leave_room(&room).map_err(err)?;
    let _ = app.emit("room-changed", &room);
    Ok(cohort_store::engine::id_hex(&entry))
}

/// Whether a member's device has stored our Leave.
#[tauri::command]
async fn leave_acknowledged(state: State<'_, AppState>, room: String, entry: String) -> CmdResult<bool> {
    let entry = cohort_store::engine::parse_entry_id(&entry).map_err(err)?;
    let node = state.net.lock().unwrap().get(&room).cloned();
    match node {
        Some(n) => Ok(n.acknowledged(entry).await),
        None => Ok(false),
    }
}

/// Delete a room from this device: stop everything that uses it, then remove
/// its keys and encrypted data.
#[tauri::command]
async fn delete_room(app: AppHandle, state: State<'_, AppState>, room: String) -> CmdResult<()> {
    let (opened, id) = (state.opened.clone(), room.clone());
    let unsaved = tauri::async_runtime::spawn_blocking(move || opened.unsaved(Some(&id))).await.map_err(err)?;
    if let Some(name) = unsaved.first() {
        return Err(format!("“{name}” from this room is still open or has changes that were not uploaded; close it first"));
    }
    if !state.ops.cancel_room(&room).await {
        return Err("files of this room are still being processed; try again in a moment".into());
    }
    let node = state.net.lock().unwrap().remove(&room);
    if let Some(n) = node {
        n.shutdown_and_wait().await;
    }
    let engine = state.engine.clone();
    let id = room.clone();
    let res = tauri::async_runtime::spawn_blocking(move || engine.lock().unwrap().delete_room(&id).map_err(err)).await.map_err(err)?;
    if res.is_ok() {
        state.opened.close(&app, Some(&room));
    }
    // The labels of finished operations contain file names.
    state.ops.forget_room(&app, &room);
    if res.is_err() {
        // Nothing was deleted if the room is still there: bring it back online.
        ensure_nodes(&state.engine, &state.net).await;
    }
    res
}

fn main() {
    let engine = Arc::new(Mutex::new(Engine::new(Engine::default_data_dir())));
    let net: Arc<Mutex<HashMap<String, RoomNode>>> = Arc::default();
    let (watch_engine, watch_net) = (engine.clone(), net.clone());
    let opened: Arc<opened::Opened> = Arc::default();
    let watch_opened = opened.clone();
    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = menu::add(builder);
    builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().pubkey(cohort_update::MINISIGN_PUB.trim()).build())
        .manage(AppState { engine, ops: Arc::new(Ops::default()), net, opened, updates: update::Updates::default() })
        .on_window_event(|w, e| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = e {
                opened::close_requested(w.app_handle(), api);
            }
        })
        .setup(move |app| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.set_title("Cohort");
            }
            // Tell the UI when sync changed a room, and report peer status.
            let handle = app.handle().clone();
            opened::watch(handle.clone(), watch_opened);
            tauri::async_runtime::spawn(async move {
                let mut last: HashMap<String, (usize, Vec<[u8; 32]>, bool)> = HashMap::new();
                // Delete blobs that are no longer retained (§8.5): after each unlock, then every 6 h.
                let mut last_gc: Option<std::time::Instant> = None;
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if !watch_engine.lock().unwrap().is_unlocked() {
                        last_gc = None;
                    } else if last_gc.is_none_or(|t| t.elapsed() >= Duration::from_secs(6 * 3600)) {
                        last_gc = Some(std::time::Instant::now());
                        let e = watch_engine.clone();
                        tauri::async_runtime::spawn_blocking(move || e.lock().unwrap().collect_garbage());
                    }
                    let rooms: Vec<String> = watch_net.lock().unwrap().keys().cloned().collect();
                    for room in rooms {
                        let snapshot = {
                            let e = watch_engine.lock().unwrap();
                            let Ok(id) = cohort_store::engine::parse_room_id(&room) else { continue };
                            let local = e.status(&room).map(|s| s.local_blobs).unwrap_or(0);
                            (local, e.heads(&id).map(|h| h.0).unwrap_or_default(), e.rooms().iter().any(|r| r.id == room && r.pending))
                        };
                        if last.get(&room) != Some(&snapshot) {
                            last.insert(room.clone(), snapshot);
                            let _ = handle.emit("room-changed", &room);
                        }
                    }
                    let _ = handle.emit("net", net_infos(&watch_net));
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            create_keystore,
            unlock,
            lock,
            list_rooms,
            create_room,
            dir_tree,
            list_dir,
            search,
            room_status,
            mkdir,
            rename,
            move_nodes,
            delete_nodes,
            import_paths,
            export_nodes,
            export_version,
            list_versions,
            make_current,
            save_version_as_file,
            deleted_items,
            restore_deleted,
            purge_deleted,
            purge_version,
            list_ops,
            cancel_op,
            create_invite,
            inspect_invite,
            accept_invite,
            forget_pending,
            delete_room,
            room_settings,
            update_room_settings,
            list_alerts,
            dismiss_alert,
            list_invites,
            revoke_invite,
            remove_member,
            set_member_role,
            rekey,
            leave_room,
            leave_acknowledged,
            list_members,
            set_display_name,
            net_status,
            dial,
            get_net_settings,
            set_net_settings,
            get_room_ports,
            set_room_ports,
            opened::open_file,
            opened::upload_opened,
            opened::discard_opened,
            opened::unsaved_opened,
            opened::opened_leftovers,
            opened::quit,
            update::update_settings,
            update::set_update_check,
            update::check_update,
            update::install_update,
            update::open_releases,
        ])
        .build(tauri::generate_context!())
        .expect("error while running Cohort")
        .run(|app, event| {
            // Do not leave decrypted files behind.
            if let tauri::RunEvent::Exit = event {
                app.state::<AppState>().opened.close_on_exit(app);
            }
        });
}
