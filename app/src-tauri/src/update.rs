//! Application updates from GitHub releases (D41). The app asks before it
//! downloads or installs anything. Tauri's updater downloads and installs;
//! what is offered and installed must also match the manifest that is signed
//! with our ML-DSA key (`cohort_update`).

use crate::{ensure_nodes, err, finish, stop_nodes_and_wait, AppState, CmdResult};
use cohort_update::Manifest;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::utils::{config::BundleType, platform::bundle_type};
use tauri::{AppHandle, State};
use tauri_plugin_updater::{Update, UpdaterExt};

#[derive(Default)]
pub struct Updates {
    /// The newest release found by the last check.
    found: Mutex<Option<(Update, Manifest)>>,
    installing: AtomicBool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettings {
    version: String,
    check: bool,
    supported: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    version: String,
    notes: String,
    installable: bool,
}

/// The updater target of this package, and whether the app can replace it.
/// `None`: not started from one of our packages (e.g. a development build).
fn target() -> Option<(&'static str, bool)> {
    match bundle_type()? {
        BundleType::Nsis => Some(("windows-x86_64-nsis", true)),
        BundleType::AppImage => Some(("linux-x86_64-appimage", true)),
        // Belongs to the package manager and needs root.
        BundleType::Deb => Some(("linux-x86_64-deb", false)),
        // Tauri reports this for every macOS build.
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        BundleType::App => {
            let exe = std::env::current_exe().ok()?;
            let exe = exe.to_str()?;
            // Started from the disk image, or not moved out of the downloads:
            // macOS then runs it from a read-only place.
            let read_only = exe.starts_with("/Volumes/") || exe.contains("/AppTranslocation/");
            exe.contains(".app/Contents/MacOS/").then_some(("macos-aarch64-app", !read_only))
        }
        _ => None,
    }
}

fn endpoint() -> String {
    // For testing the whole update; never in release builds.
    #[cfg(debug_assertions)]
    if let Ok(url) = std::env::var("COHORT_UPDATE_URL") {
        return url;
    }
    cohort_update::ENDPOINT.into()
}

#[tauri::command]
pub fn update_settings(app: AppHandle, state: State<AppState>) -> CmdResult<UpdateSettings> {
    Ok(UpdateSettings {
        version: app.package_info().version.to_string(),
        check: state.engine.lock().unwrap().update_check().map_err(err)?,
        supported: cohort_update::configured() && target().is_some(),
    })
}

#[tauri::command]
pub fn set_update_check(state: State<AppState>, on: bool) -> CmdResult<()> {
    state.engine.lock().unwrap().set_update_check(on).map_err(err)
}

/// Look for a newer release. The caller decides whether the user allows it.
#[tauri::command]
pub async fn check_update(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Option<UpdateInfo>> {
    let Some((target, installable)) = target().filter(|_| cohort_update::configured()) else { return Ok(None) };
    let update = app
        .updater_builder()
        .target(target)
        .endpoints(vec![endpoint().parse().map_err(err)?])
        .map_err(err)?
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(err)?
        .check()
        .await
        .map_err(|e| format!("Could not look for updates: {e}"))?;
    let Some(update) = update else {
        *state.updates.found.lock().unwrap() = None;
        return Ok(None);
    };
    let manifest = cohort_update::verify_latest(&update.raw_json, cohort_update::ML_DSA_PUB)?;
    let info = UpdateInfo { version: manifest.version.clone(), notes: manifest.notes.clone(), installable };
    *state.updates.found.lock().unwrap() = Some((update, manifest));
    Ok(Some(info))
}

/// Why the app cannot be restarted now.
async fn busy(state: &AppState) -> CmdResult<()> {
    let opened = state.opened.clone();
    let unsaved = tauri::async_runtime::spawn_blocking(move || opened.unsaved(None)).await.map_err(err)?;
    if let Some(name) = unsaved.first() {
        return Err(format!("“{name}” is still open or has changes that were not uploaded. Close it first."));
    }
    if state.ops.any_running() {
        return Err("Files are still being processed. Try again when that is done.".into());
    }
    Ok(())
}

/// Download, verify and install the update found by the last check, then restart.
#[tauri::command]
pub async fn install_update(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    let (target, true) = target().ok_or("this build cannot be updated")? else {
        return Err("this package cannot update itself".into());
    };
    if state.updates.installing.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let res = install(&app, &state, target).await;
    state.updates.installing.store(false, Ordering::Release);
    res?;
    // Runs the exit handler, which deletes decrypted files.
    app.request_restart();
    Ok(())
}

async fn install(app: &AppHandle, state: &AppState, target: &str) -> CmdResult<()> {
    let (mut update, manifest) = state.updates.found.lock().unwrap().clone().ok_or("there is no update to install")?;
    busy(state).await?;
    let bytes = download(app, state, &mut update, &manifest, target).await?;
    // The user may have started something during the download.
    busy(state).await?;

    stop_nodes_and_wait(&state.net).await;
    // On Windows, `install` ends this process: nothing may be half written,
    // and no decrypted file may stay behind.
    state.opened.close(app, None);
    let engine = state.engine.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        let _idle = engine.lock().unwrap();
        update.install(bytes).map_err(|e| format!("The update could not be installed: {e}"))
    })
    .await
    .map_err(err)?;
    if res.is_err() {
        ensure_nodes(&state.engine, &state.net).await;
    }
    res
}

async fn download(app: &AppHandle, state: &AppState, update: &mut Update, manifest: &Manifest, target: &str) -> CmdResult<Vec<u8>> {
    let (op, cancel) = state.ops.start(app, "update", format!("Downloading Cohort {}", manifest.version), "");
    let total = manifest.platforms.get(target).and_then(|n| manifest.files.get(n)).map_or(0, |p| p.size);
    state.ops.update(op, |o| o.total_bytes = total);
    update.timeout = Some(Duration::from_secs(3600));
    let (mut done, mut last) = (0, Instant::now());
    let transfer = update.download(
        |n, _| {
            done += n as u64;
            if last.elapsed() >= Duration::from_millis(100) {
                last = Instant::now();
                state.ops.update(op, |o| o.done_bytes = done);
                state.ops.emit(app);
            }
        },
        || {},
    );
    let cancelled = async {
        while !cancel.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    let res = tokio::select! {
        r = transfer => r.map_err(|e| format!("The update could not be downloaded: {e}")),
        _ = cancelled => Err("cancelled".into()),
    };
    let res = res.and_then(|b| manifest.check_package(target, &b).map(|_| b));
    finish(app, &state.ops, op, res.as_ref().map(|_| None).map_err(|e| e.clone()));
    res
}

/// Show the releases in the browser, for packages that are updated by hand.
#[tauri::command]
pub async fn open_releases() -> CmdResult<()> {
    tauri::async_runtime::spawn_blocking(|| crate::launch::launch(std::path::Path::new(cohort_update::RELEASES_URL)).map_err(err)).await.map_err(err)?
}
