//! End-to-end engine tests: two devices exchanging entries and blobs the way
//! milestone 2's network sync will.

use crate::engine::Engine;
use crate::files::{prepare_import, prepare_update, run_export};
use crate::opened::OpenedFile;
use cohort_proto::types::{Role, RoomParams};
use std::path::Path;
use std::sync::atomic::AtomicBool;

fn engine(dir: &Path) -> Engine {
    Engine::new(dir.to_path_buf()).with_test_kdf().with_room_params(RoomParams {
        cdc_min: 64,
        cdc_avg: 256,
        cdc_max: 1024,
        ..RoomParams::default()
    })
}

fn import(e: &mut Engine, room: &str, parent: &str, paths: &[std::path::PathBuf]) {
    let target = e.import_target(room, parent).unwrap();
    let prepared = prepare_import(&target, paths, &mut |_| {}, &AtomicBool::new(false)).unwrap();
    e.commit_import(room, parent, prepared).unwrap();
}

fn export(e: &Engine, room: &str, node: &str, dest: &Path) -> Vec<std::path::PathBuf> {
    let plan = e.export_plan(room, &[node.to_string()]).unwrap();
    run_export(&plan, dest, &mut |_| {}, &AtomicBool::new(false)).unwrap()
}

fn find<'a>(rows: &'a [crate::engine::FileRow], name: &str) -> &'a crate::engine::FileRow {
    rows.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("{name} not found"))
}

#[test]
fn single_device_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("photos/2026")).unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    std::fs::write(src.join("big.bin"), &big).unwrap();
    std::fs::write(src.join("photos/2026/a.txt"), b"hello").unwrap();
    std::fs::write(src.join("photos/empty.txt"), b"").unwrap();

    let data = tmp.path().join("data");
    let mut e = engine(&data);
    assert!(!e.keystore_exists());
    e.create_keystore("correct horse battery").unwrap();
    let (room, words) = e.create_room("Project X", Some("Alice"), true).unwrap();
    assert_eq!(words.unwrap().split(' ').count(), 24);
    assert_eq!(e.rooms()[0].name, "Project X");
    assert_eq!(e.rooms()[0].role.as_deref(), Some("owner"));

    let docs = e.mkdir(&room, "root", "Docs").unwrap();
    assert!(e.mkdir(&room, "root", "Docs").is_err(), "duplicate names are refused");
    import(&mut e, &room, &docs, &[src.join("big.bin"), src.join("photos")]);

    let rows = e.list(&room, &docs).unwrap();
    assert_eq!(rows.len(), 2);
    let bigrow = find(&rows, "big.bin");
    assert_eq!(bigrow.size, Some(200_000));
    assert!(bigrow.local);
    let tree = e.dir_tree(&room).unwrap();
    assert_eq!(tree.children[0].name, "Docs");
    assert_eq!(tree.children[0].children[0].name, "photos");

    // Search across rooms (case-insensitive).
    let hits = e.search("A.TXT", 10);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "/Docs/photos/2026/a.txt");

    // Explicit decrypt reproduces the original bytes (big file uses an index blob).
    let out = tmp.path().join("out");
    let written = export(&e, &room, &bigrow.id, &out);
    assert_eq!(std::fs::read(&written[0]).unwrap(), big);
    // Exporting again does not overwrite.
    let written2 = export(&e, &room, &bigrow.id, &out);
    assert_eq!(written2[0].file_name().unwrap(), "big (1).bin");
    // Folder export.
    let photos = find(&rows, "photos").id.clone();
    let w = export(&e, &room, &photos, &out);
    assert_eq!(std::fs::read(w[0].join("2026/a.txt")).unwrap(), b"hello");
    assert!(w[0].join("empty.txt").exists());

    // New version of an existing file: same node, new content.
    std::fs::write(src.join("big.bin"), b"replaced").unwrap();
    import(&mut e, &room, &docs, &[src.join("big.bin")]);
    let rows = e.list(&room, &docs).unwrap();
    assert_eq!(rows.len(), 2);
    let bigrow = find(&rows, "big.bin");
    assert_eq!(bigrow.size, Some(8));
    let w = export(&e, &room, &bigrow.id, &out);
    assert_eq!(std::fs::read(&w[0]).unwrap(), b"replaced");

    // Rename, delete.
    e.rename(&room, &bigrow.id, "renamed.bin").unwrap();
    assert!(e.list(&room, &docs).unwrap().iter().any(|r| r.name == "renamed.bin"));
    e.delete(&room, &[photos.clone()]).unwrap();
    assert!(e.search("a.txt", 10).is_empty());
    let st = e.status(&room).unwrap();
    assert_eq!(st.local_percent, 100.0);

    // Everything on disk stays encrypted: no plaintext of the small file anywhere.
    for entry in walk(&data) {
        let bytes = std::fs::read(&entry).unwrap();
        assert!(!contains(&bytes, b"Project X"), "room name leaked in {}", entry.display());
        assert!(!contains(&bytes, b"renamed.bin"), "file name leaked in {}", entry.display());
    }

    // Lock and unlock: state is rebuilt from disk.
    e.lock();
    assert!(e.unlock("wrong passphrase").is_err());
    e.unlock("correct horse battery").unwrap();
    let rows = e.list(&room, &docs).unwrap();
    let r = find(&rows, "renamed.bin");
    let w = export(&e, &room, &r.id, &out);
    assert_eq!(std::fs::read(&w[0]).unwrap(), b"replaced");
}

#[test]
fn invite_join_keyshare_and_blob_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("f.txt");
    std::fs::write(&src, b"shared secret content").unwrap();

    let mut alice = engine(&tmp.path().join("a"));
    alice.create_keystore("alice passphrase").unwrap();
    let (room, _) = alice.create_room("Shared", None, false).unwrap();
    import(&mut alice, &room, "root", &[src.clone()]);
    let inv = alice.create_invite(&room, Role::Writer, Some("for Bob"), None, Vec::new()).unwrap();
    assert_eq!(inv.words.split(' ').count(), 12);

    let mut bob = engine(&tmp.path().join("b"));
    bob.create_keystore("bob passphrase!").unwrap();
    let info = bob.inspect_invite(&inv.bytes, &inv.words).unwrap();
    assert_eq!(info.room_name.as_deref(), Some("Shared"));
    assert_eq!(info.role, "writer");
    assert!(bob.inspect_invite(&inv.bytes, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").is_err());
    bob.accept_invite(&inv.bytes, &inv.words, Some("Bob")).unwrap();
    assert!(bob.rooms()[0].pending);
    assert!(bob.accept_invite(&inv.bytes, &inv.words, None).is_err());

    // "Network": Bob presents his Join; Alice commits it and delivers keys.
    let join = bob.pending_join_entry(&room).unwrap();
    let before = alice.export_entries(&room).unwrap().len();
    assert_eq!(alice.ingest_entries(&room, &[join]).unwrap(), 1);
    assert_eq!(alice.export_entries(&room).unwrap().len(), before + 2, "Join plus Alice's KeyShare");
    // Bob syncs the chain.
    let entries = alice.export_entries(&room).unwrap();
    bob.ingest_entries(&room, &entries).unwrap();
    let br = &bob.rooms()[0];
    assert!(!br.pending);
    assert_eq!(br.role.as_deref(), Some("writer"));
    assert_eq!(br.name, "Shared");
    let rows = bob.list(&room, "root").unwrap();
    let f = find(&rows, "f.txt");
    assert!(!f.local, "metadata synced, content not yet");
    let st = bob.status(&room).unwrap();
    assert_eq!((st.files_local, st.files_total), (0, 1));
    assert_eq!(st.local_percent, 0.0);

    // Blob sync, then Bob can decrypt.
    let plan = alice.export_plan(&room, &[f.id.clone()]).unwrap();
    let cohort_proto::tree::Manifest::Inline(chunks) = &plan.items[0].manifest else { panic!() };
    for c in chunks {
        let p = crate::room::Room::blob_path(&plan.blob_dir, &c.blob_id);
        bob.put_blob(&room, &c.blob_id, &std::fs::read(p).unwrap()).unwrap();
    }
    assert!(bob.put_blob(&room, &[0; 32], b"junk").is_err(), "hash-checked");
    assert_eq!(bob.status(&room).unwrap().local_percent, 100.0);
    let w = export(&bob, &room, &f.id, &tmp.path().join("bob-out"));
    assert_eq!(std::fs::read(&w[0]).unwrap(), b"shared secret content");

    // Bob published his display name once he had the content key (§6.9).
    let me = bob.members(&room).unwrap().into_iter().find(|m| m.is_me).unwrap();
    assert_eq!(me.display_name.as_deref(), Some("Bob"));

    // Bob writes; Alice receives it (and learns Bob's name).
    bob.mkdir(&room, "root", "From Bob").unwrap();
    let bob_entries = bob.export_entries(&room).unwrap();
    alice.ingest_entries(&room, &bob_entries).unwrap();
    assert!(alice.list(&room, "root").unwrap().iter().any(|r| r.name == "From Bob" && r.is_dir));
    let names: Vec<_> = alice.members(&room).unwrap().into_iter().filter_map(|m| m.display_name).collect();
    assert!(names.contains(&"Bob".to_string()));
    alice.set_display_name(&room, "Alice").unwrap();
    let me = alice.members(&room).unwrap().into_iter().find(|m| m.is_me).unwrap();
    assert_eq!(me.display_name.as_deref(), Some("Alice"));

    // A second use of the same invite is rejected and does not give access.
    let mut eve = engine(&tmp.path().join("e"));
    eve.create_keystore("eve passphrase").unwrap();
    eve.accept_invite(&inv.bytes, &inv.words, None).unwrap();
    let ej = eve.pending_join_entry(&room).unwrap();
    alice.ingest_entries(&room, &[ej]).unwrap();
    let members = alice.rooms()[0].members;
    assert_eq!(members, 2);
}

fn walk(p: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn net_settings_persist_encrypted() {
    let tmp = tempfile::tempdir().unwrap();
    let mut e = Engine::new(tmp.path().to_path_buf()).with_test_kdf();
    e.create_keystore("settings passphrase").unwrap();
    assert_eq!(e.net_settings().unwrap(), crate::keystore::NetSettings::default());
    let s = crate::keystore::NetSettings {
        relays: vec!["/dns4/relay.example/udp/4001/quic-v1/p2p/12D3KooWExampleExampleExample".into()],
        public: true,
        host: Some("files.example".into()),
    };
    e.set_net_settings(s.clone()).unwrap();
    let (room, _) = e.create_room("Ports", None, false).unwrap();
    assert_eq!(e.room_ports(&room).unwrap(), crate::keystore::RoomPorts::default());
    let ports = crate::keystore::RoomPorts { port: Some(40123), https_port: Some(443) };
    e.set_room_ports(&room, ports).unwrap();
    e.lock();
    assert!(e.net_settings().is_err(), "locked");
    e.unlock("settings passphrase").unwrap();
    assert_eq!(e.net_settings().unwrap(), s);
    assert_eq!(e.room_ports(&room).unwrap(), ports);
    // Looking for updates is on until it is turned off.
    assert!(e.update_check().unwrap());
    e.set_update_check(false).unwrap();
    e.lock();
    e.unlock("settings passphrase").unwrap();
    assert!(!e.update_check().unwrap());
    // Nothing readable on disk.
    for f in walk(tmp.path()) {
        let raw = std::fs::read(&f).unwrap();
        assert!(!raw.windows(13).any(|w| w == b"relay.example" || w == b"files.example"), "{f:?} leaks settings");
    }
}

#[test]
fn delete_room_removes_keys_and_data_of_that_room_only() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("f.txt");
    std::fs::write(&src, b"some content").unwrap();
    let data = tmp.path().join("data");
    let mut e = engine(&data);
    e.create_keystore("delete passphrase").unwrap();
    let (gone, _) = e.create_room("Gone", None, false).unwrap();
    let (kept, _) = e.create_room("Kept", None, false).unwrap();
    for r in [&gone, &kept] {
        import(&mut e, r, "root", &[src.clone()]);
    }
    let dir = |r: &str| data.join("rooms").join(r);
    assert!(dir(&gone).exists() && dir(&kept).exists());

    e.delete_room(&gone).unwrap();
    assert!(!dir(&gone).exists());
    assert!(e.list(&gone, "root").is_err() && e.net_identity(&gone).is_err());
    assert!(e.delete_room(&gone).is_err(), "already deleted");
    assert!(e.delete_room("../kept").is_err(), "not a room id");

    // Still so after a restart, and the other room is intact.
    e.lock();
    assert!(e.delete_room(&kept).is_err(), "locked");
    e.unlock("delete passphrase").unwrap();
    assert_eq!(e.rooms().iter().map(|r| r.id.clone()).collect::<Vec<_>>(), [kept.clone()]);
    let id = e.list(&kept, "root").unwrap()[0].id.clone();
    let out = export(&e, &kept, &id, &tmp.path().join("out"));
    assert_eq!(std::fs::read(&out[0]).unwrap(), b"some content");

    // A pending room can be deleted too, and joined again with the invite.
    let inv = e.create_invite(&kept, Role::Reader, None, None, vec![]).unwrap();
    let mut b = engine(&tmp.path().join("b"));
    b.create_keystore("other passphrase").unwrap();
    b.accept_invite(&inv.bytes, &inv.words, None).unwrap();
    b.delete_room(&kept).unwrap();
    assert!(b.rooms().is_empty());
    b.accept_invite(&inv.bytes, &inv.words, None).unwrap();
}

/// If the keystore cannot be written, nothing is deleted.
#[cfg(unix)]
#[test]
fn delete_room_keeps_everything_if_the_keystore_cannot_be_saved() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let mut e = engine(tmp.path());
    e.create_keystore("delete passphrase").unwrap();
    let (room, _) = e.create_room("Room", None, false).unwrap();
    let mode = |m| std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    let writable = std::fs::write(tmp.path().join("probe"), b"").is_ok(); // root ignores modes
    let r = e.delete_room(&room);
    mode(0o700);
    if !writable {
        assert!(r.is_err());
        assert!(e.list(&room, "root").is_ok());
        assert!(tmp.path().join("rooms").join(&room).exists());
    }
}

#[test]
fn exported_names_are_safe_on_windows() {
    use crate::files::{local_name, UsedNames};
    for (name, want) in [
        ("report.txt", "report.txt"),
        ("..\\..\\evil.exe", ".._.._evil.exe"),
        ("C:\\Windows\\x", "C__Windows_x"),
        ("C:x", "C_x"),
        ("a.txt:stream", "a.txt_stream"),
        ("\\\\host\\share", "__host_share"),
        ("dots...", "dots.._"),
        ("space ", "space_"),
        ("nul", "_nul"),
        ("Con.txt", "_Con.txt"),
        ("COM1 .log", "_COM1 .log"),
        ("lpt\u{b9}", "_lpt\u{b9}"),
        ("console.txt", "console.txt"),
        ("tab\there", "tab_here"),
        ("Åäö 日本.pdf", "Åäö 日本.pdf"),
    ] {
        assert_eq!(local_name(name, true), want, "{name:?}");
        assert_eq!(local_name(name, false), name);
    }
    let mut w = UsedNames::new(true, true);
    assert_eq!([w.pick("a.txt"), w.pick("A.txt"), w.pick("a:b"), w.pick("a_b")], ["a.txt", "A (1).txt", "a_b", "a_b (1)"]);
    let mut m = UsedNames::new(false, true);
    assert_eq!([m.pick("a.txt"), m.pick("A.txt"), m.pick("a:b")], ["a.txt", "A (1).txt", "a:b"], "macOS");
    let mut u = UsedNames::new(false, false);
    assert_eq!([u.pick("a.txt"), u.pick("A.txt")], ["a.txt", "A.txt"]);
}

/// A hostile name in a room, exported for real on whichever system runs this.
#[test]
fn export_stays_inside_the_destination() {
    let tmp = tempfile::tempdir().unwrap();
    let mut e = engine(&tmp.path().join("data"));
    e.create_keystore("export passphrase").unwrap();
    let (room, _) = e.create_room("Room", None, false).unwrap();
    let dir = e.mkdir(&room, "root", "folder").unwrap();
    let sub = e.mkdir(&room, "root", "sub").unwrap();
    let src = tmp.path().join("f.txt");
    std::fs::write(&src, b"x").unwrap();
    import(&mut e, &room, &dir, &[src.clone()]);
    import(&mut e, &room, &sub, &[src]);
    let id = |e: &Engine, d: &str| e.list(&room, d).unwrap()[0].id.clone();
    // Two files with the same name from different folders: both are written.
    let plan = e.export_plan(&room, &[id(&e, &dir), id(&e, &sub)]).unwrap();
    let out = tmp.path().join("same");
    run_export(&plan, &out, &mut |_| {}, &AtomicBool::new(false)).unwrap();
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2);

    let f = id(&e, &dir);
    e.rename(&room, &f, "..\\..\\escaped.txt").unwrap();
    let out = tmp.path().join("a").join("b");
    export(&e, &room, &dir, &out);
    export(&e, &room, &f, &out);
    let escaped: Vec<_> = walk(tmp.path()).into_iter().filter(|p| p.to_string_lossy().contains("escaped")).collect();
    assert_eq!(escaped.len(), 2);
    assert!(escaped.iter().all(|p| p.starts_with(&out) && !p.components().any(|c| c.as_os_str() == "..")), "{escaped:?}");
}

#[test]
fn move_nodes_in_one_change() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    for n in ["a.txt", "b.txt"] {
        std::fs::write(src.join(n), n).unwrap();
    }
    let mut e = engine(&tmp.path().join("data"));
    e.create_keystore("correct horse battery").unwrap();
    let (room, _) = e.create_room("R", None, false).unwrap();
    let docs = e.mkdir(&room, "root", "Docs").unwrap();
    let sub = e.mkdir(&room, &docs, "Sub").unwrap();
    import(&mut e, &room, "root", &[src.join("a.txt"), src.join("b.txt")]);
    let names = |e: &Engine, dir: &str| {
        let mut v: Vec<String> = e.list(&room, dir).unwrap().into_iter().map(|r| r.name).collect();
        v.sort();
        v
    };
    let rows = e.list(&room, "root").unwrap();
    let (a, b) = (find(&rows, "a.txt").id.clone(), find(&rows, "b.txt").id.clone());
    let entries = |e: &Engine| e.status(&room).unwrap().entries;

    // Several items in, as one chain entry.
    let before = entries(&e);
    assert_eq!(e.move_nodes(&room, &[a.clone(), b.clone()], &sub).unwrap(), 2);
    assert_eq!(entries(&e), before + 1);
    assert_eq!(names(&e, &sub), ["a.txt", "b.txt"]);
    assert_eq!(names(&e, "root"), ["Docs"]);

    // Content survives the move.
    let w = export(&e, &room, &a, &tmp.path().join("out"));
    assert_eq!(std::fs::read(&w[0]).unwrap(), b"a.txt");

    // Moving to where it already is changes nothing; a folder never goes into itself.
    let before = entries(&e);
    assert_eq!(e.move_nodes(&room, std::slice::from_ref(&a), &sub).unwrap(), 0);
    assert!(e.move_nodes(&room, std::slice::from_ref(&docs), &sub).is_err());
    assert!(e.move_nodes(&room, std::slice::from_ref(&docs), &docs).is_err());
    assert!(e.move_nodes(&room, std::slice::from_ref(&b), &a).is_err(), "a file is not a folder");

    // A name clash refuses the whole move.
    import(&mut e, &room, "root", &[src.join("a.txt")]);
    let clash = before + 1;
    assert_eq!(entries(&e), clash);
    assert!(e.move_nodes(&room, &[a.clone(), b.clone()], "root").is_err());
    assert_eq!(entries(&e), clash);
    assert_eq!(names(&e, &sub), ["a.txt", "b.txt"]);

    // Out again. An item inside a folder that also moves stays in that folder.
    assert_eq!(e.move_nodes(&room, &[sub.clone(), b.clone()], "root").unwrap(), 1);
    assert_eq!(names(&e, "root"), ["Docs", "Sub", "a.txt"]);
    assert_eq!(names(&e, &sub), ["a.txt", "b.txt"]);
}

#[test]
fn edit_an_opened_file_and_upload_it() {
    let tmp = tempfile::tempdir().unwrap();
    let mut e = engine(&tmp.path().join("data"));
    e.create_keystore("correct horse battery").unwrap();
    let (room, _) = e.create_room("R", None, false).unwrap();
    let dir = e.mkdir(&room, "root", "d").unwrap();
    let src = tmp.path().join("a.txt");
    std::fs::write(&src, b"one").unwrap();
    import(&mut e, &room, &dir, &[src.clone()]);
    let node = e.list(&room, &dir).unwrap()[0].id.clone();
    let no = AtomicBool::new(false);

    let plan = e.open_plan(&room, &node).unwrap();
    assert!(plan.writable);
    let o = OpenedFile::create(&plan.files, true, &mut |_| {}, &no).unwrap();
    assert_eq!(o.path().file_name().unwrap(), "a.txt");
    assert_eq!(std::fs::read(o.path()).unwrap(), b"one");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let private = o.path().parent().unwrap().parent().unwrap();
        assert_eq!(std::fs::metadata(private).unwrap().permissions().mode() & 0o777, 0o700);
    }

    // The upload follows the file even if it was renamed and moved meanwhile.
    e.rename(&room, &node, "b.txt").unwrap();
    e.move_nodes(&room, &[node.clone()], "root").unwrap();
    std::fs::write(o.path(), b"two").unwrap();
    let update = |e: &mut Engine, base| {
        let target = e.update_target(&room, &node, base).unwrap();
        let (prepared, version, hash) = prepare_update(&target, o.path(), &mut |_| {}, &no).unwrap();
        e.commit_update(&room, prepared).unwrap();
        assert_eq!(hash, *blake3::hash(&std::fs::read(o.path()).unwrap()).as_bytes());
        version
    };
    let v2 = update(&mut e, &plan.version);
    assert_eq!(e.open_plan(&room, &node).unwrap().version, v2);
    let rows = e.list(&room, "root").unwrap();
    let row = find(&rows, "b.txt");
    assert_eq!((row.id.as_str(), row.conflicts), (node.as_str(), 0));
    assert_eq!(std::fs::read(&export(&e, &room, &node, &tmp.path().join("out"))[0]).unwrap(), b"two");

    // Someone else uploads a version while ours is being edited: both are kept.
    std::fs::write(tmp.path().join("b.txt"), b"theirs").unwrap();
    import(&mut e, &room, "root", &[tmp.path().join("b.txt")]);
    std::fs::write(o.path(), b"three").unwrap();
    let v3 = update(&mut e, &v2);
    assert_eq!(e.list(&room, "root").unwrap().iter().find(|r| r.id == node).unwrap().conflicts, 1);

    // Deleted while being edited: uploading brings it back.
    e.delete(&room, &[node.clone()]).unwrap();
    assert!(e.open_plan(&room, &node).is_err());
    update(&mut e, &v3);
    assert!(e.open_plan(&room, &node).is_ok());
}

#[test]
fn an_opened_file_can_be_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    let mut e = engine(&tmp.path().join("data"));
    e.create_keystore("correct horse battery").unwrap();
    let (room, _) = e.create_room("R", None, false).unwrap();
    let src = tmp.path().join("a.txt");
    std::fs::write(&src, b"one").unwrap();
    import(&mut e, &room, "root", &[src]);
    let plan = e.open_plan(&room, &e.list(&room, "root").unwrap()[0].id).unwrap();
    let o = OpenedFile::create(&plan.files, false, &mut |_| {}, &AtomicBool::new(false)).unwrap();
    let path = o.path().to_path_buf();
    assert!(std::fs::metadata(&path).unwrap().permissions().readonly());
    drop(o);
    assert!(!path.exists());
}

#[test]
fn owner_changes_room_settings_for_all_members() {
    use crate::engine::RoomSettingsChange;
    let name = |n: &str| RoomSettingsChange { name: Some(n.into()), ..Default::default() };
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = engine(&tmp.path().join("a"));
    alice.create_keystore("alice passphrase").unwrap();
    let (room, _) = alice.create_room("Old name", None, false).unwrap();
    let inv = alice.create_invite(&room, Role::Admin, None, None, Vec::new()).unwrap();
    let mut bob = engine(&tmp.path().join("b"));
    bob.create_keystore("bob passphrase!").unwrap();
    bob.accept_invite(&inv.bytes, &inv.words, None).unwrap();
    alice.ingest_entries(&room, &[bob.pending_join_entry(&room).unwrap()]).unwrap();
    bob.ingest_entries(&room, &alice.export_entries(&room).unwrap()).unwrap();
    let s = bob.room_settings(&room).unwrap();
    assert_eq!((s.name.as_str(), s.description.as_deref(), s.retention_days, s.can_edit), ("Old name", None, 30, false));
    assert!(alice.room_settings(&room).unwrap().can_edit);

    // Only an owner may change settings; an admin is refused and nothing is published.
    let before = bob.export_entries(&room).unwrap().len();
    assert!(bob.update_room_settings(&room, &name("Bob's name")).is_err());
    assert_eq!(bob.export_entries(&room).unwrap().len(), before);

    for bad in [
        name("  "),
        name("a\nb"),
        RoomSettingsChange { invite_ttl_days: Some(0), ..Default::default() },
        RoomSettingsChange { retention_days: Some(3651), ..Default::default() },
        RoomSettingsChange { description: Some("x".repeat(1025)), ..Default::default() },
    ] {
        assert!(alice.update_room_settings(&room, &bad).is_err(), "{bad:?}");
    }
    assert!(alice.update_room_settings(&room, &name("  New name ")).unwrap());
    assert_eq!(alice.rooms()[0].name, "New name");
    let n = alice.export_entries(&room).unwrap().len();
    assert!(!alice.update_room_settings(&room, &name("New name")).unwrap());
    assert!(!alice.update_room_settings(&room, &RoomSettingsChange { retention_days: Some(30), ..Default::default() }).unwrap());
    assert_eq!(alice.export_entries(&room).unwrap().len(), n, "no change: nothing published");

    // Parameters and the description change; the name stays.
    let change = RoomSettingsChange {
        description: Some("Line one\r\nline two".into()),
        retention_days: Some(7),
        invite_ttl_days: Some(3),
        ..Default::default()
    };
    assert!(alice.update_room_settings(&room, &change).unwrap());
    bob.ingest_entries(&room, &alice.export_entries(&room).unwrap()).unwrap();
    let s = bob.room_settings(&room).unwrap();
    assert_eq!(s.name, "New name");
    assert_eq!(s.description.as_deref(), Some("Line one\nline two"));
    assert_eq!((s.retention_days, s.invite_ttl_days), (7, 3));
    assert_eq!((s.cdc_min, s.cdc_avg, s.cdc_max), (64, 256, 1024), "chunking is kept");
    let inv2 = alice.create_invite(&room, Role::Reader, None, None, Vec::new()).unwrap();
    let mut carol = engine(&tmp.path().join("c"));
    carol.create_keystore("carol passphrase").unwrap();
    let info = carol.inspect_invite(&inv2.bytes, &inv2.words).unwrap();
    assert_eq!(info.room_name.as_deref(), Some("New name"));
    let days = (info.expires_at - crate::fsutil::now_ms()) as f64 / 86_400_000.0;
    assert!((2.9..=3.0).contains(&days), "invites use the room's default validity");

    // An empty description removes it.
    alice.update_room_settings(&room, &RoomSettingsChange { description: Some(" ".into()), ..Default::default() }).unwrap();
    assert_eq!(alice.room_settings(&room).unwrap().description, None);
}

/// Two versions uploaded from the same base: a conflict (§7.3).
fn make_conflict(e: &mut Engine, room: &str, node: &str, dir: &Path, ours: &[u8], theirs: &[u8]) {
    let no = AtomicBool::new(false);
    let base = e.open_plan(room, node).unwrap().version;
    for (i, data) in [ours, theirs].into_iter().enumerate() {
        let p = dir.join(format!("upload{i}"));
        std::fs::write(&p, data).unwrap();
        let target = e.update_target(room, node, &base).unwrap();
        let (prepared, _, _) = prepare_update(&target, &p, &mut |_| {}, &no).unwrap();
        e.commit_update(room, prepared).unwrap();
    }
}

#[test]
fn conflict_versions_can_be_read_and_resolved() {
    let tmp = tempfile::tempdir().unwrap();
    let mut e = engine(&tmp.path().join("data"));
    e.create_keystore("correct horse battery").unwrap();
    let (room, _) = e.create_room("R", Some("Alice"), false).unwrap();
    // Big enough for an index blob (> 64 chunks with the test chunk sizes).
    let mut big = vec![0u8; 200_000];
    blake3::Hasher::new().update(b"seed").finalize_xof().fill(&mut big);
    for (name, data) in [("a.txt", b"one".to_vec()), ("big.bin", big.clone())] {
        let src = tmp.path().join(name);
        std::fs::write(&src, &data).unwrap();
        import(&mut e, &room, "root", &[src]);
    }
    let rows = e.list(&room, "root").unwrap();
    let (small, large) = (find(&rows, "a.txt").id.clone(), find(&rows, "big.bin").id.clone());
    assert!(matches!(e.export_plan(&room, std::slice::from_ref(&large)).unwrap().items[0].manifest, cohort_proto::tree::Manifest::Index(_)));

    let mut big2 = big.clone();
    big2[..5].copy_from_slice(b"BIG 2");
    make_conflict(&mut e, &room, &small, tmp.path(), b"ours", b"theirs");
    make_conflict(&mut e, &room, &large, tmp.path(), &big, &big2);
    let rows = e.list(&room, "root").unwrap();
    assert_eq!(find(&rows, "a.txt").conflicts, 1);

    let vs: Vec<_> = e.versions(&room, &small).unwrap().into_iter().filter(|v| v.state != "old").collect();
    assert_eq!(vs.iter().map(|v| v.state).collect::<Vec<_>>(), ["current", "conflict"]);
    assert!(vs.iter().all(|v| v.local && v.author_name.as_deref() == Some("Alice")));
    let read = |e: &Engine, node: &str, v: &str, out: &str| {
        let plan = e.export_version_plan(&room, node, v).unwrap();
        let written = run_export(&plan, &tmp.path().join(out), &mut |_| {}, &AtomicBool::new(false)).unwrap();
        (written[0].file_name().unwrap().to_string_lossy().to_string(), std::fs::read(&written[0]).unwrap())
    };
    let (current, conflict) = (read(&e, &small, &vs[0].id, "o1"), read(&e, &small, &vs[1].id, "o2"));
    assert_eq!(current.0, "a.txt");
    assert_eq!(conflict.0, "a (Alice).txt");
    let mut contents = [current.1, conflict.1];
    contents.sort();
    assert_eq!(contents, [b"ours".to_vec(), b"theirs".to_vec()]);

    // Save the conflict version as its own file: the original has no conflict any more.
    let conflict_data = read(&e, &small, &vs[1].id, "o3").1;
    let copy = e.save_version_as_file(&room, &small, &vs[1].id).unwrap();
    let rows = e.list(&room, "root").unwrap();
    assert_eq!(find(&rows, "a.txt").conflicts, 0);
    assert_eq!(find(&rows, "a (Alice).txt").id, copy);
    assert_eq!(std::fs::read(&export(&e, &room, &copy, &tmp.path().join("o4"))[0]).unwrap(), conflict_data);
    // A second copy gets a free name.
    e.save_version_as_file(&room, &small, &e.versions(&room, &small).unwrap()[0].id).unwrap();
    assert!(e.list(&room, "root").unwrap().iter().any(|r| r.name == "a (Alice) (1).txt"));

    // Make the conflict version of the indexed file current.
    let vs = e.versions(&room, &large).unwrap();
    assert_eq!(vs[1].state, "conflict");
    let wanted = read(&e, &large, &vs[1].id, "o5").1;
    e.make_current(&room, &large, &vs[1].id).unwrap();
    let vs = e.versions(&room, &large).unwrap();
    assert!(vs.iter().all(|v| v.state != "conflict"), "no conflict left");
    assert_eq!(std::fs::read(&export(&e, &room, &large, &tmp.path().join("o6"))[0]).unwrap(), wanted);
    assert!(e.list(&room, "root").unwrap().iter().all(|r| r.local));
    // Making the only version current again publishes nothing.
    let n = e.export_entries(&room).unwrap().len();
    e.make_current(&room, &large, &vs[0].id).unwrap();
    assert_eq!(e.export_entries(&room).unwrap().len(), n);
}

/// A new device joins `room` through `inviter` and both are synced.
fn join_room(inviter: &mut Engine, room: &str, role: Role, dir: &Path, name: &str) -> Engine {
    let inv = inviter.create_invite(room, role, None, None, Vec::new()).unwrap();
    let mut e = engine(dir);
    e.create_keystore("some passphrase").unwrap();
    e.accept_invite(&inv.bytes, &inv.words, Some(name)).unwrap();
    inviter.ingest_entries(room, &[e.pending_join_entry(room).unwrap()]).unwrap();
    sync(inviter, &mut e, room);
    e
}

/// Exchange all entries both ways (and key shares they trigger).
fn sync(a: &mut Engine, b: &mut Engine, room: &str) {
    for _ in 0..2 {
        b.ingest_entries(room, &a.export_entries(room).unwrap()).unwrap();
        a.ingest_entries(room, &b.export_entries(room).unwrap()).unwrap();
    }
}

fn member_id(e: &Engine, room: &str) -> String {
    e.members(room).unwrap().into_iter().find(|m| m.is_me).unwrap().id
}

#[test]
fn remove_rekey_role_change_and_leave() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = engine(&tmp.path().join("a"));
    alice.create_keystore("alice passphrase").unwrap();
    let (room, _) = alice.create_room("R", Some("Alice"), false).unwrap();
    let mut bob = join_room(&mut alice, &room, Role::Writer, &tmp.path().join("b"), "Bob");
    let mut carol = join_room(&mut alice, &room, Role::Reader, &tmp.path().join("c"), "Carol");
    let (bob_id, carol_id) = (member_id(&bob, &room), member_id(&carol, &room));
    alice.mkdir(&room, "root", "old").unwrap();
    sync(&mut alice, &mut bob, &room);
    sync(&mut alice, &mut carol, &room);
    let row = |e: &Engine, id: &str| e.members(&room).unwrap().into_iter().find(|m| m.id == id).unwrap();
    assert!(row(&alice, &carol_id).can_remove);
    assert_eq!(row(&alice, &bob_id).assignable_roles, ["replica", "reader", "writer", "admin", "owner"]);
    assert!(!row(&bob, &carol_id).can_remove && row(&bob, &carol_id).assignable_roles.is_empty());

    // A writer cannot remove anyone, and nothing is stored when the room would refuse.
    let n = bob.export_entries(&room).unwrap().len();
    assert!(bob.remove_member(&room, &carol_id).is_err());
    assert_eq!(bob.export_entries(&room).unwrap().len(), n);
    assert!(alice.remove_member(&room, &member_id(&alice, &room)).is_err(), "not yourself");

    // Removing Carol leaves her with the current keys until a rekey.
    let change = alice.remove_member(&room, &carol_id).unwrap();
    assert!(change.rekey_needed && change.can_rekey);
    assert!(row(&alice, &carol_id).stale_key);
    alice.rekey(&room, true).unwrap();
    assert!(!row(&alice, &carol_id).stale_key);
    alice.mkdir(&room, "root", "new").unwrap();
    sync(&mut alice, &mut bob, &room);
    sync(&mut alice, &mut carol, &room);
    let names = |e: &Engine| e.list(&room, "root").unwrap().into_iter().map(|r| r.name).collect::<Vec<_>>();
    let mut b = names(&bob);
    b.sort();
    assert_eq!(b, ["new", "old"], "Bob has the new key and the history");
    assert_eq!(names(&carol), ["old"], "Carol cannot read what came after her removal");
    // The keys survive a restart (they were learned from our own wrap).
    let mut alice = {
        alice.lock();
        alice.unlock("alice passphrase").unwrap();
        alice
    };
    assert_eq!(names(&alice).len(), 2);

    // A member who joins after a normal rekey reads the history too.
    let eve = join_room(&mut alice, &room, Role::Reader, &tmp.path().join("e"), "Eve");
    assert_eq!(names(&eve).len(), 2);

    // Role changes: Bob becomes admin, cannot touch the owner, and is lowered to replica.
    alice.set_member_role(&room, &bob_id, Role::Admin).unwrap();
    sync(&mut alice, &mut bob, &room);
    assert_eq!(bob.rooms()[0].role.as_deref(), Some("admin"));
    assert!(bob.remove_member(&room, &member_id(&alice, &room)).is_err());
    assert!(alice.leave_room(&room).is_err(), "the last owner cannot leave");
    let change = alice.set_member_role(&room, &bob_id, Role::Replica).unwrap();
    assert!(change.rekey_needed, "a replica must not keep the content key");
    alice.rekey(&room, false).unwrap();
    assert!(!alice.members(&room).unwrap().iter().any(|m| m.stale_key));
    alice.mkdir(&room, "root", "after clean rekey").unwrap();

    // A member who joins after the clean rekey cannot read older content.
    let mut dave = join_room(&mut alice, &room, Role::Reader, &tmp.path().join("d"), "Dave");
    assert_eq!(names(&dave), ["after clean rekey"]);

    // Dave leaves: his entry ends his membership, and his keys are stale for the others.
    let dave_id = member_id(&dave, &room);
    dave.leave_room(&room).unwrap();
    assert_eq!(dave.rooms()[0].role, None);
    sync(&mut alice, &mut dave, &room);
    assert_eq!(row(&alice, &dave_id).status, "left");
    assert!(row(&alice, &dave_id).stale_key);
}

#[test]
fn open_invites_can_be_revoked() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = engine(&tmp.path().join("a"));
    alice.create_keystore("alice passphrase").unwrap();
    let (room, _) = alice.create_room("R", Some("Alice"), false).unwrap();
    let mut bob = join_room(&mut alice, &room, Role::Admin, &tmp.path().join("b"), "Bob");
    let for_writer = alice.create_invite(&room, Role::Writer, Some("for Carol"), None, Vec::new()).unwrap();
    let for_owner = alice.create_invite(&room, Role::Owner, Some("for Olga"), None, Vec::new()).unwrap();
    sync(&mut alice, &mut bob, &room);

    let open = bob.open_invites(&room).unwrap();
    assert_eq!(open.iter().map(|i| (i.label.as_deref(), i.role.as_str(), i.can_revoke)).collect::<Vec<_>>(),
        [(Some("for Olga"), "owner", false), (Some("for Carol"), "writer", true)], "used invites are not listed");
    assert_eq!(open[0].created_by_name.as_deref(), Some("Alice"));
    assert!(bob.revoke_invite(&room, &open[0].id).is_err(), "an admin cannot revoke an owner invite");
    bob.revoke_invite(&room, &open[1].id).unwrap();
    assert_eq!(bob.open_invites(&room).unwrap().len(), 1);
    assert!(bob.revoke_invite(&room, &open[1].id).is_err(), "already revoked");

    // The revoked invite no longer lets anyone in.
    sync(&mut alice, &mut bob, &room);
    let mut carol = engine(&tmp.path().join("c"));
    carol.create_keystore("carol passphrase").unwrap();
    carol.accept_invite(&for_writer.bytes, &for_writer.words, None).unwrap();
    let n = alice.rooms()[0].members;
    let _ = alice.ingest_entries(&room, &[carol.pending_join_entry(&room).unwrap()]);
    assert_eq!(alice.rooms()[0].members, n);
    let _ = for_owner;
}

#[test]
fn restore_old_versions_and_deleted_items_then_purge_and_collect() {
    use crate::engine::RoomSettingsChange;
    let tmp = tempfile::tempdir().unwrap();
    let mut e = engine(&tmp.path().join("data"));
    e.create_keystore("correct horse battery").unwrap();
    let (room, _) = e.create_room("R", Some("Alice"), false).unwrap();
    let id = crate::engine::parse_room_id(&room).unwrap();
    let blob_files = |e: &mut Engine| walk(&e.room_mut_ref(&id).unwrap().dir.join("blobs")).len();
    let rand = |seed: &str, n: usize| {
        let mut v = vec![0u8; n];
        blake3::Hasher::new().update(seed.as_bytes()).finalize_xof().fill(&mut v);
        v
    };
    let read = |e: &Engine, node: &str, out: &str| std::fs::read(&export(e, &room, node, &tmp.path().join(out))[0]).unwrap();

    // Old versions: an indexed file with two versions.
    let src = tmp.path().join("big.bin");
    std::fs::write(&src, rand("v1", 100_000)).unwrap();
    import(&mut e, &room, "root", std::slice::from_ref(&src));
    std::fs::write(&src, rand("v2", 100_000)).unwrap();
    import(&mut e, &room, "root", std::slice::from_ref(&src));
    let big = find(&e.list(&room, "root").unwrap(), "big.bin").id.clone();
    let vs = e.versions(&room, &big).unwrap();
    assert_eq!(vs.iter().map(|v| v.state).collect::<Vec<_>>(), ["current", "old"]);
    e.make_current(&room, &big, &vs[1].id).unwrap();
    assert_eq!(read(&e, &big, "o1"), rand("v1", 100_000), "the old version is back");
    // v2 is old now; delete it permanently. Its chunks were dropped when it was
    // superseded (they are in its index), and now they are purged and deleted.
    let vs = e.versions(&room, &big).unwrap();
    let v2 = vs.iter().find(|v| v.state == "old" && v.size == 100_000 && v.id != vs[0].id).cloned();
    let before = blob_files(&mut e);
    let v2 = v2.into_iter().find(|v| {
        let p = e.export_version_plan(&room, &big, &v.id).unwrap();
        run_export(&p, &tmp.path().join("o2"), &mut |_| {}, &AtomicBool::new(false)).map(|w| std::fs::read(&w[0]).unwrap() == rand("v2", 100_000)).unwrap()
    }).unwrap();
    e.purge_version(&room, &big, &v2.id).unwrap();
    assert!(blob_files(&mut e) < before, "purged blobs are deleted here");
    assert!(e.versions(&room, &big).unwrap().iter().all(|v| v.id != v2.id));
    assert_eq!(read(&e, &big, "o3"), rand("v1", 100_000), "the current version is untouched");

    // Deleted items: a folder with two files, one of them deleted on its own first.
    let d = e.mkdir(&room, "root", "D").unwrap();
    for name in ["a.txt", "b.txt"] {
        let p = tmp.path().join(name);
        std::fs::write(&p, name).unwrap();
        import(&mut e, &room, &d, &[p]);
    }
    let a = find(&e.list(&room, &d).unwrap(), "a.txt").id.clone();
    e.delete(&room, std::slice::from_ref(&a)).unwrap();
    e.delete(&room, std::slice::from_ref(&d)).unwrap();
    let rows = e.deleted_items(&room).unwrap();
    assert_eq!(rows.iter().map(|r| (r.name.as_str(), r.files, r.folder.as_str())).collect::<Vec<_>>(), [("D", 1, "/"), ("a.txt", 1, "/D/")]);
    assert_eq!(rows[0].deleted_by_name.as_deref(), Some("Alice"));
    // Restoring a.txt brings its folder back, but b.txt stays deleted until D is restored.
    e.restore_deleted(&room, &a).unwrap();
    assert_eq!(e.list(&room, &d).unwrap().iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["a.txt"]);
    assert_eq!(e.deleted_items(&room).unwrap().iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["D"]);
    e.restore_deleted(&room, &d).unwrap();
    let mut names: Vec<String> = e.list(&room, &d).unwrap().into_iter().map(|r| r.name).collect();
    names.sort();
    assert_eq!(names, ["a.txt", "b.txt"]);
    assert_eq!(read(&e, &find(&e.list(&room, &d).unwrap(), "b.txt").id, "o4"), b"b.txt");
    assert!(e.deleted_items(&room).unwrap().is_empty(), "{:?}", e.deleted_items(&room).unwrap());

    // An empty folder comes back as a folder of the same name.
    let empty = e.mkdir(&room, "root", "Empty").unwrap();
    e.delete(&room, std::slice::from_ref(&empty)).unwrap();
    e.restore_deleted(&room, &empty).unwrap();
    assert!(e.list(&room, "root").unwrap().iter().any(|r| r.name == "Empty" && r.is_dir));

    // Delete permanently: gone from the list and from disk.
    e.delete(&room, std::slice::from_ref(&d)).unwrap();
    let before = blob_files(&mut e);
    e.purge_deleted(&room, &d).unwrap();
    assert!(e.deleted_items(&room).unwrap().is_empty());
    assert!(blob_files(&mut e) < before);

    // GC never deletes blobs of an import that is not committed yet.
    std::fs::write(&src, rand("v3", 50_000)).unwrap();
    let target = e.import_target(&room, "root").unwrap();
    let prepared = prepare_import(&target, std::slice::from_ref(&src), &mut |_| {}, &AtomicBool::new(false)).unwrap();
    e.update_room_settings(&room, &RoomSettingsChange { retention_days: Some(0), ..Default::default() }).unwrap();
    e.collect_garbage();
    e.commit_import(&room, "root", prepared).unwrap();
    assert_eq!(read(&e, &big, "o5"), rand("v3", 50_000));
    // With no retention, superseded versions are gone after GC, chunks of indexed files included.
    e.collect_garbage();
    assert!(e.versions(&room, &big).unwrap().iter().all(|v| v.state != "old"));
    let id = crate::engine::parse_room_id(&room).unwrap();
    let r = e.room_mut_ref(&id).unwrap();
    let required = r.state.required_blobs(crate::fsutil::now_ms());
    let on_disk = walk(&r.dir.join("blobs")).len();
    assert_eq!(on_disk, required.len(), "only required blobs are left");
    let mut live = std::collections::HashSet::new();
    for n in r.tree.nodes.values().filter(|n| !n.is_dir && n.alive) {
        for v in n.current().into_iter().chain(n.conflicts()) {
            live.extend(r.version_blobs(&v.version).unwrap());
        }
    }
    assert_eq!(required.len(), live.len(), "chunks of superseded indexed versions were dropped too");
}

#[test]
fn alerts_for_admins() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = engine(&tmp.path().join("a"));
    alice.create_keystore("alice passphrase").unwrap();
    let (room, _) = alice.create_room("R", Some("Alice"), false).unwrap();
    let inv = alice.create_invite(&room, Role::Writer, Some("for Bob"), None, Vec::new()).unwrap();
    let mut bob = engine(&tmp.path().join("b"));
    bob.create_keystore("bob passphrase!").unwrap();
    bob.accept_invite(&inv.bytes, &inv.words, Some("Bob")).unwrap();
    alice.ingest_entries(&room, &[bob.pending_join_entry(&room).unwrap()]).unwrap();
    sync(&mut alice, &mut bob, &room);
    let kinds = |e: &Engine| e.alerts(&room).unwrap().into_iter().map(|a| a.kind).collect::<Vec<_>>();

    // A new member, until dismissed (also after a restart); writers get no alerts.
    let a = alice.alerts(&room).unwrap();
    assert_eq!((a.len(), a[0].kind, a[0].label.as_deref(), a[0].member_name.as_deref()), (1, "joined", Some("for Bob"), Some("Bob")));
    assert_eq!(alice.rooms()[0].alerts, 1);
    assert!(bob.alerts(&room).unwrap().is_empty());
    alice.dismiss_alert(&room, &a[0].id).unwrap();
    alice.lock();
    alice.unlock("alice passphrase").unwrap();
    assert!(alice.alerts(&room).unwrap().is_empty());

    // The same invite used again: a leaked invite, naming who used it first.
    let mut eve = engine(&tmp.path().join("e"));
    eve.create_keystore("eve passphrase").unwrap();
    eve.accept_invite(&inv.bytes, &inv.words, None).unwrap();
    let _ = alice.ingest_entries(&room, &[eve.pending_join_entry(&room).unwrap()]);
    let a = alice.alerts(&room).unwrap();
    assert_eq!((a[0].kind, a[0].member_name.as_deref(), a[0].count), ("leaked_invite", Some("Bob"), 1));
    let bob_id = member_id(&bob, &room);
    assert!(alice.members(&room).unwrap().iter().any(|m| m.id == bob_id && m.invite_reused));
    // The duplicate Join travels with the chain, so other admins see it too.
    alice.set_member_role(&room, &bob_id, Role::Admin).unwrap();
    sync(&mut alice, &mut bob, &room);
    assert_eq!(kinds(&bob), ["leaked_invite"]);

    // Removing Bob asks for a rekey until it happens.
    alice.dismiss_alert(&room, &a[0].id).unwrap();
    let eve2 = join_room(&mut alice, &room, Role::Reader, &tmp.path().join("e2"), "Eve");
    assert_eq!(kinds(&alice), ["joined"]);
    alice.remove_member(&room, &member_id(&eve2, &room)).unwrap();
    alice.remove_member(&room, &bob_id).unwrap();
    assert_eq!(kinds(&alice), ["rekey"], "no notice for members who are gone");
    alice.rekey(&room, true).unwrap();
    assert!(alice.alerts(&room).unwrap().is_empty());
}
