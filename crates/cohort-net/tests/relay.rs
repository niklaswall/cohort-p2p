//! Relays run by members (D33): a member that publishes only a relay address
//! is reachable through another member's relay, and non-members cannot keep
//! a reservation.

use cohort_net::{MemberRelays, NodeConfig, RoomNode};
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
        listen: vec!["/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap()],
        stable_port: false,
        mdns: false,
        upnp: false,
        session_grace: Duration::from_secs(3),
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
async fn member_reachable_only_through_relay() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = engine(&tmp.path().join("a"));
    a.create_keystore("alice passphrase").unwrap();
    let (room, _) = a.create_room("Relay", Some("Alice"), false).unwrap();
    let alice = Arc::new(Mutex::new(a));
    let an = RoomNode::start(alice.clone(), &room, NodeConfig { listen_is_public: true, ..cfg() }).await.unwrap();
    wait_for("alice listening", 10, || !an.status().listen_addrs.is_empty()).await;

    let mut joiners = Vec::new();
    for (name, dir) in [("Bob", "b"), ("Carol", "c")] {
        let inv = alice.lock().unwrap().create_invite(&room, Role::Writer, None, None, vec![an.bootstrap_entry()]).unwrap();
        let mut e = engine(&tmp.path().join(dir));
        e.create_keystore("joiner passphrase").unwrap();
        e.accept_invite(&inv.bytes, &inv.words, Some(name)).unwrap();
        joiners.push(Arc::new(Mutex::new(e)));
    }
    // Bob is "behind NAT": he publishes only his relay address, reserved on Alice.
    let bn = RoomNode::start(
        joiners[0].clone(),
        &room,
        NodeConfig { member_relays: MemberRelays::Always, announce_direct: false, ..cfg() },
    )
    .await
    .unwrap();
    wait_for("bob reserved on alice", 30, || {
        let s = bn.status();
        eprintln!("bob: peers={} relays={:?} listen={:?} err={:?}", s.peers, s.relays, s.listen_addrs, s.last_error);
        s.relays.contains(&an.peer_id)
    })
    .await;

    // Carol publishes nothing, so Bob cannot dial her; she must reach him through Alice.
    let cn = RoomNode::start(
        joiners[1].clone(),
        &room,
        NodeConfig { member_relays: MemberRelays::Never, announce_direct: false, ..cfg() },
    )
    .await
    .unwrap();
    let mut relayed_seen = false;
    wait_for("carol and bob connected", 60, || {
        let s = cn.status();
        relayed_seen |= s.relayed_connections > 0 || s.hole_punches > 0;
        s.peers >= 2
    })
    .await;
    // Make sure the connection is still there after a moment, and was relayed.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let s = cn.status();
    relayed_seen |= s.relayed_connections > 0 || s.hole_punches > 0;
    println!("carol: {s:?}");
    assert!(relayed_seen, "carol reached bob through the relay");

    // Carol's write reaches Bob over that path.
    joiners[1].lock().unwrap().mkdir(&room, "root", "via relay").unwrap();
    let mut n = 0;
    wait_for("bob sees carol's folder", 30, || {
        n += 1;
        if n % 50 == 0 {
            for (who, x) in [("alice", &an), ("bob", &bn), ("carol", &cn)] {
                let s = x.status();
                eprintln!("{who}: sessions={} peers={} syncing={} relayed={} err={:?}", s.sessions, s.peers, s.syncing, s.relayed_connections, s.last_error);
            }
            for (who, e) in [("alice", &alice), ("bob", &joiners[0]), ("carol", &joiners[1])] {
                let id = cohort_store::engine::parse_room_id(&room).unwrap();
                eprintln!("{who} heads: {:?}", e.lock().unwrap().heads(&id).map(|h| (h.1, h.2)));
            }
        }
        joiners[0].lock().unwrap().list(&room, "root").map(|r| r.iter().any(|x| x.name == "via relay")).unwrap_or(false)
    })
    .await;

    // A non-member cannot hold a reservation on Alice: no session, connection closed.
    let mut d = engine(&tmp.path().join("d"));
    d.create_keystore("dave passphrase").unwrap();
    let (other, _) = d.create_room("Other", None, false).unwrap();
    let alice_addr = an.status().listen_addrs[0].clone().with_p2p(an.peer_id).unwrap();
    let dn = RoomNode::start(
        Arc::new(Mutex::new(d)),
        &other,
        NodeConfig { relays: vec![alice_addr], member_relays: MemberRelays::Never, ..cfg() },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(dn.status().relays.is_empty(), "dave's reservation was dropped: {:?}", dn.status());

    for n in [&an, &bn, &cn, &dn] {
        n.shutdown_and_wait().await;
    }
}
