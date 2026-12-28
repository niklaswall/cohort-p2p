//! Hand a file to the default application of the desktop.

use std::io;
use std::path::Path;

#[cfg(not(unix))]
pub fn launch(path: &Path) -> io::Result<()> {
    open::that_detached(path)
}

/// Try the desktop's openers in turn (Windows' own first under WSL).
#[cfg(unix)]
pub fn launch(path: &Path) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let mut failure = None;
    for mut cmd in open::commands(path) {
        let name = cmd.get_program().to_string_lossy().to_string();
        host_env(&mut cmd);
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0);
        let Ok(mut child) = cmd.spawn() else { continue };
        // Some openers only exit when the application does.
        for _ in 0..100 {
            match child.try_wait()? {
                Some(s) if s.success() => return Ok(()),
                Some(s) => {
                    failure.get_or_insert(format!("{name}: {s}"));
                    break;
                }
                None => std::thread::sleep(std::time::Duration::from_millis(100)),
            }
        }
        if child.try_wait()?.is_none() {
            std::thread::spawn(move || child.wait());
            return Ok(());
        }
    }
    Err(io::Error::other(failure.unwrap_or_else(|| "no opener such as xdg-open is installed".into())))
}

/// Inside an AppImage, some variables point at our bundled libraries, which
/// would break other applications.
#[cfg(unix)]
fn host_env(cmd: &mut std::process::Command) {
    let Some(appdir) = std::env::var("APPDIR").ok().filter(|d| !d.is_empty()) else { return };
    for (key, value) in std::env::vars_os() {
        let Some(value) = value.to_str().filter(|v| v.contains(&appdir)) else { continue };
        let rest: Vec<&str> = value.split(':').filter(|p| !p.contains(&appdir) && !p.is_empty()).collect();
        if rest.is_empty() {
            cmd.env_remove(key);
        } else {
            cmd.env(key, rest.join(":"));
        }
    }
}
