//! Two devices over localhost QUIC: invite → join → key delivery → chain
//! sync → verified blob transfer → decrypt, and propagation back.

use cohort_net::{NodeConfig, RoomNode};
use cohort_proto::types::{Role, RoomParams};
use cohort_store::files::{prepare_import, run_export};
use cohort_store::Engine;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn engine(dir: &Path) -> Engine {
    Engine::new(dir.to_path_buf()).with_test_kdf().with_room_params(RoomParams {
        cdc_min: 4096,
        cdc_avg: 16384,
        cdc_max: 65536,
        ..RoomParams::default()
    })
}

fn cfg() -> NodeConfig {
    NodeConfig { listen: vec!["/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap()], mdns: false, upnp: false, ..Default::default() }
}

async fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(secs), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invite_join_sync_and_blobs() {
    let tmp = tempfile::tempdir().unwrap();
    // A multi-chunk file (> 64 inline chunks at this test's tiny CDC sizes, so an index blob too).
    let content: Vec<u8> = (0..1_500_000u32).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
    let src = tmp.path().join("big.bin");
    std::fs::write(&src, &content).unwrap();

    // Alice: room with a file.
    let mut a = engine(&tmp.path().join("a"));
    a.create_keystore("alice passphrase").unwrap();
    let (room, _) = a.create_room("Net room", Some("Alice"), false).unwrap();
    let target = a.import_target(&room, "root").unwrap();
    let prepared = prepare_import(&target, &[src.clone()], &mut |_| {}, &AtomicBool::new(false)).unwrap();
    a.commit_import(&room, "root", prepared).unwrap();
    let alice = Arc::new(Mutex::new(a));
    let an = RoomNode::start(alice.clone(), &room, cfg()).await.unwrap();
    wait_for("alice listening", 10, || !an.status().listen_addrs.is_empty()).await;

    let inv = alice.lock().unwrap().create_invite(&room, Role::Writer, None, None, vec![an.bootstrap_entry()]).unwrap();

    // Bob: accepts the invite (offline), then his node bootstraps from it.
    let mut b = engine(&tmp.path().join("b"));
    b.create_keystore("bob passphrase!").unwrap();
    b.accept_invite(&inv.bytes, &inv.words, Some("Bob")).unwrap();
    let bob = Arc::new(Mutex::new(b));
    let bn = RoomNode::start(bob.clone(), &room, cfg()).await.unwrap();

    wait_for("bob's room to activate", 30, || bob.lock().unwrap().rooms().iter().any(|r| r.id == room && !r.pending)).await;
    wait_for("bob to get the content key and file list", 30, || {
        bob.lock().unwrap().list(&room, "root").map(|r| r.len() == 1).unwrap_or(false)
    })
    .await;
    wait_for("all blobs at bob", 60, || bob.lock().unwrap().status(&room).map(|s| s.local_percent == 100.0).unwrap_or(false))
        .await;
    {
        let b = bob.lock().unwrap();
        let rows = b.list(&room, "root").unwrap();
        assert_eq!(rows[0].name, "big.bin");
        assert_eq!(b.rooms()[0].role.as_deref(), Some("writer"));
        let plan = b.export_plan(&room, &[rows[0].id.clone()]).unwrap();
        let out = run_export(&plan, &tmp.path().join("bob-out"), &mut |_| {}, &AtomicBool::new(false)).unwrap();
        assert_eq!(std::fs::read(&out[0]).unwrap(), content, "decrypted content matches");
    }
    println!("bob status: {:?}", bn.status());
    assert!(bn.status().peers >= 1);

    // Bob writes; Alice receives it via a heads announcement; Bob's name arrives too.
    bob.lock().unwrap().mkdir(&room, "root", "From Bob").unwrap();
    wait_for("alice to see bob's folder", 30, || {
        alice.lock().unwrap().list(&room, "root").map(|r| r.iter().any(|x| x.name == "From Bob")).unwrap_or(false)
    })
    .await;
    let names: Vec<String> =
        alice.lock().unwrap().members(&room).unwrap().into_iter().filter_map(|m| m.display_name).collect();
    assert!(names.contains(&"Bob".to_string()), "names: {names:?}");

    // Bob goes offline; Alice makes a chain of changes; Bob comes back (found
    // through his peer cache) and walks back over the whole gap.
    bn.shutdown_and_wait().await;
    for i in 0..5 {
        alice.lock().unwrap().mkdir(&room, "root", &format!("Offline {i}")).unwrap();
    }
    let bn = RoomNode::start(bob.clone(), &room, cfg()).await.unwrap();
    wait_for("bob to catch up on a 5-entry gap", 30, || {
        bob.lock().unwrap().list(&room, "root").map(|r| r.iter().filter(|x| x.name.starts_with("Offline")).count() == 5).unwrap_or(false)
    })
    .await;

    // A stranger with the wrong swarm key gets no answer.
    let mut c = engine(&tmp.path().join("c"));
    c.create_keystore("carol passphrase").unwrap();
    let (other_room, _) = c.create_room("Other", None, false).unwrap();
    let carol = Arc::new(Mutex::new(c));
    let cn = RoomNode::start(carol.clone(), &other_room, cfg()).await.unwrap();
    for a in an.status().listen_addrs {
        cn.dial(a);
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(cn.status().peers, 0);
    assert_eq!(an.status().peers, 1, "alice has only bob");

    an.shutdown();
    bn.shutdown();
    cn.shutdown();
}
