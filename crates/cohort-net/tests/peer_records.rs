//! Peer records (§10.6): members learn each other's addresses through a
//! third member, and find each other again from the cache after a restart.

use cohort_net::{NodeConfig, RoomNode};
use cohort_proto::types::{Role, RoomParams};
use cohort_store::Engine;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn engine(dir: &Path) -> Engine {
    Engine::new(dir.to_path_buf()).with_test_kdf().with_room_params(RoomParams::default())
}

fn cfg_port(port: u16) -> NodeConfig {
    NodeConfig { listen: vec![format!("/ip4/127.0.0.1/udp/{port}/quic-v1").parse().unwrap()], mdns: false, upnp: false, ..Default::default() }
}

fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(secs), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn active(e: &Arc<Mutex<Engine>>, room: &str) -> bool {
    e.lock().unwrap().rooms().iter().any(|r| r.id == room && !r.pending)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_find_each_other_via_records_and_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = engine(&tmp.path().join("a"));
    a.create_keystore("alice passphrase").unwrap();
    let (room, _) = a.create_room("Records", Some("Alice"), false).unwrap();
    let alice = Arc::new(Mutex::new(a));
    let an = RoomNode::start(alice.clone(), &room, cfg_port(0)).await.unwrap();
    wait_for("alice listening", 10, || !an.status().listen_addrs.is_empty()).await;

    let mut joiners = Vec::new();
    for (name, dir) in [("Bob", "b"), ("Carol", "c")] {
        let inv = alice.lock().unwrap().create_invite(&room, Role::Writer, None, None, vec![an.bootstrap_entry()]).unwrap();
        let mut e = engine(&tmp.path().join(dir));
        e.create_keystore("joiner passphrase").unwrap();
        e.accept_invite(&inv.bytes, &inv.words, Some(name)).unwrap();
        joiners.push((Arc::new(Mutex::new(e)), free_port()));
    }
    let (bob, bob_port) = joiners[0].clone();
    let (carol, carol_port) = joiners[1].clone();
    let bn = RoomNode::start(bob.clone(), &room, cfg_port(bob_port)).await.unwrap();
    let cn = RoomNode::start(carol.clone(), &room, cfg_port(carol_port)).await.unwrap();
    wait_for("both rooms active", 30, || active(&bob, &room) && active(&carol, &room)).await;

    // Bob and Carol only knew Alice; records relayed by Alice connect them.
    wait_for("bob and carol connected directly", 60, || bn.status().peers >= 2 && cn.status().peers >= 2).await;

    // The cache is encrypted: no peer id bytes in the file.
    let room_dir = tmp.path().join("b").join("rooms").join(&room);
    let raw = std::fs::read(room_dir.join("peers.bin")).expect("peer cache written");
    let cn_id = cn.peer_id.to_bytes();
    assert!(!raw.windows(cn_id.len()).any(|w| w == cn_id.as_slice()), "peer cache must be encrypted");

    // Restart Bob and Carol without Alice and without any bootstrap: the cache finds the way.
    an.shutdown_and_wait().await;
    bn.shutdown_and_wait().await;
    // The port is free at once, although QUIC drains its connections for a while.
    std::net::UdpSocket::bind(("127.0.0.1", bob_port)).expect("port free after shutdown");
    cn.shutdown_and_wait().await;
    let bn = RoomNode::start(bob.clone(), &room, cfg_port(bob_port)).await.unwrap();
    let cn = RoomNode::start(carol.clone(), &room, cfg_port(carol_port)).await.unwrap();
    wait_for("bob and carol reconnect from the cache", 60, || bn.status().peers >= 1 && cn.status().peers >= 1).await;

    // And they sync with each other: Carol's new folder reaches Bob.
    carol.lock().unwrap().mkdir(&room, "root", "Carol was here").unwrap();
    wait_for("bob sees carol's folder", 30, || {
        bob.lock().unwrap().list(&room, "root").map(|r| r.iter().any(|x| x.name == "Carol was here")).unwrap_or(false)
    })
    .await;
    bn.shutdown();
    cn.shutdown();
}
