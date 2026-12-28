//! TCP only (D34): a network without UDP still carries cohort sessions.

use cohort_net::{NodeConfig, RoomNode};
use cohort_proto::types::{Role, RoomParams};
use cohort_store::Engine;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn engine(dir: &Path) -> Engine {
    Engine::new(dir.to_path_buf()).with_test_kdf().with_room_params(RoomParams::default())
}

fn cfg() -> NodeConfig {
    NodeConfig {
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        stable_port: false,
        mdns: false,
        upnp: false,
        ..Default::default()
    }
}

async fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(secs), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_and_sync_over_tcp_only() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = engine(&tmp.path().join("a"));
    a.create_keystore("alice passphrase").unwrap();
    let (room, _) = a.create_room("TCP", Some("Alice"), false).unwrap();
    a.mkdir(&room, "root", "over tcp").unwrap();
    let alice = Arc::new(Mutex::new(a));
    let an = RoomNode::start(alice.clone(), &room, cfg()).await.unwrap();
    wait_for("alice listening", 10, || !an.status().listen_addrs.is_empty()).await;
    assert!(an.status().listen_addrs.iter().all(|a| a.to_string().contains("/tcp/")));

    let inv = alice.lock().unwrap().create_invite(&room, Role::Writer, None, None, vec![an.bootstrap_entry()]).unwrap();
    let mut b = engine(&tmp.path().join("b"));
    b.create_keystore("bob passphrase!").unwrap();
    b.accept_invite(&inv.bytes, &inv.words, Some("Bob")).unwrap();
    let bob = Arc::new(Mutex::new(b));
    let bn = RoomNode::start(bob.clone(), &room, cfg()).await.unwrap();
    wait_for("bob synced over tcp", 30, || {
        bob.lock().unwrap().list(&room, "root").map(|r| r.iter().any(|x| x.name == "over tcp")).unwrap_or(false)
    })
    .await;
    wait_for("bob verified alice", 30, || bn.status().peers >= 1).await;
    an.shutdown_and_wait().await;
    bn.shutdown_and_wait().await;
}
