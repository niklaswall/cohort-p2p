//! Release tooling (D41): signing keys, version bump and tag, and signing and
//! publishing the draft release that GitHub Actions builds. The private keys
//! stay on this computer; GitHub never has them.

mod keys;

use cohort_update::{Manifest, Package, LATEST_JSON};
use keys::{ask_passphrase, verify_package, write_private, Keys};
use semver::Version;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const KEY_DIR: &str = "release-keys";
const KEY_FILE: &str = "release-keys/cohort-release.key";
const ML_DSA_PUB: &str = "crates/cohort-update/keys/ml-dsa-65.pub";
const MINISIGN_PUB: &str = "crates/cohort-update/keys/minisign.pub";
const SUMS: &str = "SHA256SUMS.txt";

const HELP: &str = "\
Usage: tools/release.sh COMMAND

  keygen               Create the signing keys in release-keys/ (do this once, then back them up)
  check-keys [FILE]    Test a key file (or a backup of it) and its passphrase
  prepare VERSION      Set the version, commit, tag, and push: GitHub then builds a draft release
  publish VERSION      Download the draft's packages, sign them here, and publish the release
  sign VERSION DIR     Only sign the packages in DIR (writes DIR/latest.json)

Options:
  --notes FILE         Release notes for `sign`
  --yes                Do not ask for confirmation

`publish` needs the GitHub CLI (https://cli.github.com), logged in with `gh auth login`.
The passphrase is asked for, or read from COHORT_RELEASE_PASSPHRASE.";

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Res<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let yes = args.iter().position(|a| a == "--yes").map(|i| args.remove(i)).is_some();
    let notes = match args.iter().position(|a| a == "--notes") {
        Some(i) if i + 1 < args.len() => {
            args.remove(i);
            std::fs::read_to_string(args.remove(i))?
        }
        Some(_) => return Err("--notes needs a file".into()),
        None => String::new(),
    };
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen"] => keygen(),
        ["check-keys"] => check_keys(Path::new(KEY_FILE)),
        ["check-keys", file] => check_keys(Path::new(file)),
        ["prepare", v] => prepare(&version(v)?, yes),
        ["publish", v] => publish(&version(v)?, yes),
        ["sign", v, dir] => sign(&version(v)?, Path::new(dir), &notes, &load_keys(Path::new(KEY_FILE))?).map(|_| ()),
        [] | ["help" | "--help" | "-h"] => {
            println!("{HELP}");
            Ok(())
        }
        _ => Err(format!("unknown arguments\n\n{HELP}").into()),
    }
}

fn version(s: &str) -> Res<Version> {
    Ok(Version::parse(s.trim_start_matches('v')).map_err(|e| format!("{s}: {e}"))?)
}

// ---------------------------------------------------------------- helpers

fn output(cmd: &str, args: &[&str]) -> Res<String> {
    let o = Command::new(cmd).args(args).output().map_err(|e| format!("cannot run {cmd}: {e}"))?;
    if !o.status.success() {
        return Err(format!("`{cmd} {}` failed: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()).into());
    }
    Ok(String::from_utf8(o.stdout)?.trim().to_string())
}

fn git(args: &[&str]) -> Res<String> {
    output("git", args)
}

fn confirm(question: &str, yes: bool) -> Res<bool> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        return Err("run this in a terminal, or add --yes".into());
    }
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(matches!(s.trim(), "y" | "Y" | "yes"))
}

fn public_keys() -> Res<(String, String)> {
    let read = |p: &str| -> Res<String> { Ok(std::fs::read_to_string(p)?.trim().to_string()) };
    let (a, b) = (read(ML_DSA_PUB)?, read(MINISIGN_PUB)?);
    if a.is_empty() || b.is_empty() {
        return Err("there are no release keys yet; run `tools/release.sh keygen` first".into());
    }
    Ok((a, b))
}

// ------------------------------------------------------------------- keys

fn keygen() -> Res<()> {
    let file = Path::new(KEY_FILE);
    if file.exists() {
        return Err(format!("{KEY_FILE} already exists. Installed apps only accept updates signed with it, so it is not replaced.").into());
    }
    if public_keys().is_ok() {
        return Err("this project already has release keys. Restore your backup to release-keys/ instead: \
            installed apps would reject updates signed with new keys."
            .into());
    }
    // Do not rely on .gitignore alone.
    if git(&["check-ignore", KEY_FILE]).is_err() {
        return Err(format!("{KEY_DIR}/ is not ignored by git; add it to .gitignore first").into());
    }
    println!("These keys decide which updates installed apps accept. Choose a strong passphrase;\nit cannot be recovered.\n");
    let pass = ask_passphrase(true)?;
    let k = Keys::generate()?;
    let sealed = k.seal(&pass)?;
    std::fs::create_dir_all(KEY_DIR)?;
    #[cfg(unix)]
    std::fs::set_permissions(KEY_DIR, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    write_private(file, &sealed)?;
    // Read it back before anything depends on it.
    let k = Keys::open(&std::fs::read(file)?, &pass)?;
    std::fs::write(ML_DSA_PUB, k.ml_dsa_public() + "\n")?;
    std::fs::write(MINISIGN_PUB, k.minisign_public()? + "\n")?;
    println!(
        "Created:\n  {KEY_FILE}  private keys, encrypted (not in git)\n  {ML_DSA_PUB}\n  {MINISIGN_PUB}\n\n\
        Next:\n  1. Back up {KEY_FILE} to at least one other place, and keep the passphrase separately.\n     \
        Without them, installed apps can never be updated automatically again.\n  \
        2. Test the backup: tools/release.sh check-keys /path/to/backup\n  \
        3. Commit the two .pub files. Apps built after that accept your updates."
    );
    Ok(())
}

fn load_keys(file: &Path) -> Res<Keys> {
    let raw = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let (ml_dsa, mini) = public_keys()?;
    let k = Keys::open(&raw, &*ask_passphrase(false)?)?;
    if k.ml_dsa_public() != ml_dsa || k.minisign_public()? != mini {
        return Err("these keys do not belong to the public keys in crates/cohort-update/keys".into());
    }
    Ok(k)
}

fn check_keys(file: &Path) -> Res<()> {
    load_keys(file)?;
    println!("{}: the passphrase is right, and the keys match the public keys in this project.", file.display());
    Ok(())
}

// ---------------------------------------------------------------- prepare

fn current_version() -> Res<Version> {
    let conf: Value = serde_json::from_str(&std::fs::read_to_string("app/src-tauri/tauri.conf.json")?)?;
    version(conf["version"].as_str().ok_or("no version in tauri.conf.json")?)
}

/// Replace the first `count` occurrences of `from`; all of them must exist.
fn replace(path: &Path, from: &str, to: &str, count: usize) -> Res<()> {
    let s = std::fs::read_to_string(path)?;
    if s.matches(from).count() < count {
        return Err(format!("{}: expected {from}", path.display()).into());
    }
    Ok(std::fs::write(path, s.replacen(from, to, count))?)
}

fn set_version(old: &Version, new: &Version) -> Res<()> {
    let (from, to) = (format!("\"version\": \"{old}\""), format!("\"version\": \"{new}\""));
    replace(Path::new("app/src-tauri/tauri.conf.json"), &from, &to, 1)?;
    replace(Path::new("app/package.json"), &from, &to, 1)?;
    replace(Path::new("app/package-lock.json"), &from, &to, 2)?;
    let mut manifests = vec![PathBuf::from("app/src-tauri/Cargo.toml"), "tools/release/Cargo.toml".into()];
    for d in std::fs::read_dir("crates")? {
        manifests.push(d?.path().join("Cargo.toml"));
    }
    for m in manifests {
        replace(&m, &format!("\nversion = \"{old}\""), &format!("\nversion = \"{new}\""), 1)?;
    }
    output("cargo", &["update", "--workspace", "--offline"])?;
    Ok(())
}

fn prepare(new: &Version, yes: bool) -> Res<()> {
    public_keys()?;
    let tag = format!("v{new}");
    let old = current_version()?;
    if *new <= old {
        return Err(format!("the current version is {old}; the new one must be higher").into());
    }
    if git(&["branch", "--show-current"])? != "main" {
        return Err("switch to the main branch first".into());
    }
    if !git(&["status", "--porcelain"])?.is_empty() {
        return Err("commit or remove your changes first (see `git status`)".into());
    }
    git(&["fetch", "--quiet", "origin"])?;
    if git(&["merge-base", "--is-ancestor", "origin/main", "HEAD"]).is_err() {
        return Err("main is behind origin/main; run `git pull` first".into());
    }
    if git(&["rev-parse", "--verify", "--quiet", &format!("refs/tags/{tag}")]).is_ok()
        || !git(&["ls-remote", "origin", &format!("refs/tags/{tag}")])?.is_empty()
    {
        return Err(format!("the tag {tag} already exists").into());
    }
    let ahead = git(&["log", "--oneline", "origin/main..HEAD"])?;
    if !ahead.is_empty() {
        println!("These commits are pushed too:\n{ahead}\n");
    }
    if !confirm(&format!("Set the version from {old} to {new}, commit, tag {tag}, and push it to GitHub?"), yes)? {
        return Err("cancelled; nothing was changed".into());
    }
    set_version(&old, new)?;
    git(&["commit", "--quiet", "--all", "--message", &format!("Release {new}")])?;
    git(&["tag", &tag])?;
    if let Err(e) = git(&["push", "--quiet", "--atomic", "origin", "main", &format!("refs/tags/{tag}")]) {
        return Err(format!("{e}\nThe commit and the tag exist locally. Push them with: git push --atomic origin main {tag}").into());
    }
    println!("Pushed {tag}. When the build on GitHub is done, run: tools/release.sh publish {new}");
    Ok(())
}

// ------------------------------------------------------------------- sign

fn package_names(v: &Version) -> [(Option<&'static str>, String); 8] {
    [
        (Some("windows-x86_64-nsis"), format!("cohort-{v}-windows-x86_64-setup.exe")),
        (Some("linux-x86_64-appimage"), format!("cohort-{v}-linux-x86_64.AppImage")),
        (Some("linux-x86_64-deb"), format!("cohort-{v}-linux-x86_64.deb")),
        // The .dmg is for installing; the app updates itself from the archive.
        (Some("macos-aarch64-app"), format!("cohort-{v}-macos-aarch64.app.tar.gz")),
        (None, format!("cohort-{v}-macos-aarch64.dmg")),
        (None, format!("cohort-cli-{v}-linux-x86_64.tar.gz")),
        (None, format!("cohort-cli-{v}-windows-x86_64.zip")),
        (None, format!("cohort-cli-{v}-macos-aarch64.tar.gz")),
    ]
}

fn read_packages(v: &Version, dir: &Path) -> Res<Vec<(Option<&'static str>, String, Vec<u8>)>> {
    package_names(v)
        .into_iter()
        .map(|(target, name)| {
            let bytes = std::fs::read(dir.join(&name)).map_err(|e| format!("{name}: {e}"))?;
            Ok((target, name, bytes))
        })
        .collect()
}

/// Write `latest.json` for the packages in `dir`, then check it with the
/// public keys the way the app does.
fn sign(v: &Version, dir: &Path, notes: &str, k: &Keys) -> Res<Vec<u8>> {
    let packages = read_packages(v, dir)?;
    let mut m = Manifest {
        format: 1,
        version: v.to_string(),
        notes: notes.trim().replace("\r\n", "\n"),
        files: BTreeMap::new(),
        platforms: BTreeMap::new(),
    };
    let mut platforms = serde_json::Map::new();
    for (target, name, bytes) in &packages {
        m.files.insert(name.clone(), Package::of(bytes));
        if let Some(target) = target {
            m.platforms.insert(target.to_string(), name.clone());
            platforms.insert(
                target.to_string(),
                json!({
                    "url": format!("{}/download/v{v}/{name}", cohort_update::RELEASES_URL),
                    "signature": k.sign_package(name, &v.to_string(), bytes)?,
                }),
            );
        }
    }
    let latest = json!({ "version": m.version, "notes": m.notes, "platforms": platforms, "cohort": m.sign(&k.ml_dsa) });
    let out = serde_json::to_vec_pretty(&latest)?;

    let (ml_dsa, mini) = public_keys()?;
    let read: Value = serde_json::from_slice(&out)?;
    let checked = cohort_update::verify_latest(&read, &ml_dsa)?;
    for (target, name, bytes) in &packages {
        if let Some(t) = target {
            checked.check_package(t, bytes)?;
            verify_package(&mini, read["platforms"][t]["signature"].as_str().unwrap_or_default(), bytes)?;
        }
        println!("  signed {name}  ({} bytes, blake3 {})", bytes.len(), &checked.files[name].blake3[..16]);
    }
    std::fs::write(dir.join(LATEST_JSON), &out)?;
    Ok(out)
}

// ---------------------------------------------------------------- publish

fn publish(v: &Version, yes: bool) -> Res<()> {
    let tag = format!("v{v}");
    public_keys()?;
    if output("gh", &["--version"]).is_err() {
        return Err("the GitHub CLI is missing: install `gh` (https://cli.github.com), then run `gh auth login`".into());
    }
    let info: Value = serde_json::from_str(
        &output("gh", &["release", "view", &tag, "--json", "isDraft,isPrerelease,body"])
            .map_err(|e| format!("{e}\nIs the build of {tag} on GitHub finished, and are you logged in (`gh auth status`)?"))?,
    )?;
    if info["isDraft"] != json!(true) {
        return Err(format!("{tag} is already published").into());
    }
    // The packages must come from the commit that was tagged here.
    let local = git(&["rev-parse", &format!("refs/tags/{tag}^{{commit}}")]).map_err(|_| format!("there is no local tag {tag}; run `git fetch --tags`"))?;
    let object = git(&["rev-parse", &format!("refs/tags/{tag}")])?;
    let remote = git(&["ls-remote", "origin", &format!("refs/tags/{tag}")])?;
    if remote.split_whitespace().next() != Some(object.as_str()) {
        return Err(format!("the tag {tag} on GitHub is not the same as the local one; do not publish this before you know why").into());
    }

    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().to_str().ok_or("bad temporary folder")?;
    println!("Downloading the packages of {tag} (commit {})…", &local[..12]);
    output("gh", &["release", "download", &tag, "--dir", dir])?;
    let mut sums = Command::new("sha256sum");
    if !sums.args(["--check", "--strict", "--quiet", SUMS]).current_dir(tmp.path()).status()?.success() {
        return Err(format!("the packages do not match {SUMS}").into());
    }
    let mut expected: Vec<String> = package_names(v).into_iter().map(|(_, n)| n).collect();
    expected.extend([SUMS.to_string(), LATEST_JSON.to_string()]);
    for f in std::fs::read_dir(tmp.path())? {
        let name = f?.file_name().to_string_lossy().to_string();
        if !expected.contains(&name) {
            return Err(format!("the draft has an unexpected file: {name}").into());
        }
    }

    let k = load_keys(Path::new(KEY_FILE))?;
    let notes = info["body"].as_str().unwrap_or_default();
    let latest = sign(v, tmp.path(), notes, &k)?;
    drop(k);
    println!("\nRelease notes (users see them in the app):\n{}\n", if notes.trim().is_empty() { "(none)" } else { notes.trim() });
    let pre = !v.pre.is_empty() || info["isPrerelease"] == json!(true);
    let question = if pre {
        format!("Publish pre-release {v}? Installed apps are not offered pre-releases.")
    } else {
        format!("Publish {v}? Installed apps will offer it to their users.")
    };
    if !confirm(&question, yes)? {
        return Err("cancelled; the release is still a draft".into());
    }
    let file = tmp.path().join(LATEST_JSON);
    output("gh", &["release", "upload", &tag, file.to_str().ok_or("bad path")?, "--clobber"])?;
    // Check what GitHub stored before anyone can see it.
    let back = tempfile::tempdir()?;
    output("gh", &["release", "download", &tag, "--dir", back.path().to_str().ok_or("bad path")?, "--pattern", LATEST_JSON])?;
    if std::fs::read(back.path().join(LATEST_JSON))? != latest {
        return Err("GitHub returned a different latest.json; the release is still a draft".into());
    }
    let (p, l) = if pre { ("--prerelease=true", "--latest=false") } else { ("--prerelease=false", "--latest=true") };
    output("gh", &["release", "edit", &tag, "--draft=false", p, l])?;
    println!("Published: {}/tag/{tag}", cohort_update::RELEASES_URL);
    Ok(())
}
