//! Membership changes over the network: a removed member loses its sessions
//! and does not get the new keys; a member that leaves learns when a peer has
//! its Leave (D47, D48).

use cohort_net::{NodeConfig, RoomNode};
use cohort_proto::types::Role;
use cohort_store::Engine;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

type Shared = Arc<Mutex<Engine>>;

async fn join(alice: &Shared, an: &RoomNode, room: &str, role: Role, dir: &Path) -> (Shared, RoomNode) {
    let inv = alice.lock().unwrap().create_invite(room, role, None, None, vec![an.bootstrap_entry()]).unwrap();
    let mut e = Engine::new(dir.to_path_buf()).with_test_kdf();
    e.create_keystore("some passphrase").unwrap();
    e.accept_invite(&inv.bytes, &inv.words, None).unwrap();
    let e = Arc::new(Mutex::new(e));
    let n = RoomNode::start(e.clone(), room, cfg()).await.unwrap();
    wait_for("the content key", 30, || e.lock().unwrap().list(room, "root").is_ok_and(|l| !l.is_empty())).await;
    (e, n)
}

fn me(e: &Shared, room: &str) -> String {
    e.lock().unwrap().members(room).unwrap().into_iter().find(|m| m.is_me).unwrap().id
}

fn names(e: &Shared, room: &str) -> Vec<String> {
    let mut v: Vec<String> = e.lock().unwrap().list(room, "root").unwrap().into_iter().map(|r| r.name).collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_rekey_and_leave_over_the_network() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = Engine::new(tmp.path().join("a")).with_test_kdf();
    a.create_keystore("alice passphrase").unwrap();
    let (room, _) = a.create_room("Members", Some("Alice"), false).unwrap();
    a.mkdir(&room, "root", "before").unwrap();
    let alice = Arc::new(Mutex::new(a));
    let an = RoomNode::start(alice.clone(), &room, cfg()).await.unwrap();
    wait_for("alice listening", 10, || !an.status().listen_addrs.is_empty()).await;

    let (bob, bn) = join(&alice, &an, &room, Role::Writer, &tmp.path().join("b")).await;
    let (carol, cn) = join(&alice, &an, &room, Role::Reader, &tmp.path().join("c")).await;
    wait_for("carol's session", 30, || cn.status().peers >= 1).await;

    // Alice removes Carol and rotates the keys.
    let carol_id = me(&carol, &room);
    {
        let mut a = alice.lock().unwrap();
        assert!(a.remove_member(&room, &carol_id).unwrap().rekey_needed);
        a.rekey(&room, true).unwrap();
        a.mkdir(&room, "root", "after").unwrap();
    }
    wait_for("bob to read new content", 30, || names(&bob, &room) == ["after", "before"]).await;
    wait_for("carol's sessions to end", 30, || cn.status().sessions == 0).await;
    assert_eq!(names(&carol, &room), ["before"], "carol never gets the new key");

    // Bob leaves and learns when a peer has stored his Leave.
    let leave = bob.lock().unwrap().leave_room(&room).unwrap();
    let start = Instant::now();
    while !bn.acknowledged(leave).await {
        assert!(start.elapsed() < Duration::from_secs(30), "timed out waiting for the Leave to be acknowledged");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let bob_id = me(&bob, &room);
    let left = alice.lock().unwrap().members(&room).unwrap().into_iter().find(|m| m.id == bob_id).unwrap();
    assert_eq!(left.status, "left");
    for n in [&an, &bn, &cn] {
        n.shutdown();
    }
}
