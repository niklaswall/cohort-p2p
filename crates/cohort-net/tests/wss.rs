//! WebSocket over TLS (D36) and configured ports (D35): a client whose network
//! only allows HTTPS joins and syncs through a server with a self-signed
//! certificate.

use cohort_net::{host_addrs, room_peer_id, set_room_ports, stable_port, NodeConfig, RoomNode, RoomPorts};
use cohort_proto::types::{Role, RoomParams};
use cohort_store::Engine;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn engine(dir: &Path) -> Engine {
    let mut e = Engine::new(dir.to_path_buf()).with_test_kdf().with_room_params(RoomParams::default());
    e.create_keystore("a test passphrase").unwrap();
    e
}

fn cfg() -> NodeConfig {
    NodeConfig { mdns: false, upnp: false, ..Default::default() }
}

/// Only outgoing HTTPS, as behind a strict office firewall.
fn https_only() -> NodeConfig {
    NodeConfig { quic: false, tcp: false, listen: vec![], ..cfg() }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(secs), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Join through `host`, sync, then restart and reconnect from the peer cache.
async fn join_over_https(host: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = engine(&tmp.path().join("a"));
    let (room, _) = a.create_room("HTTPS", Some("Server"), false).unwrap();
    a.mkdir(&room, "root", "over https").unwrap();
    // The same number for both: QUIC on UDP, HTTPS on TCP.
    let p = free_port();
    let ports = RoomPorts { port: Some(p), https_port: Some(p) };
    set_room_ports(&mut a, &room, ports).unwrap();
    let seed = a.net_identity(&room).unwrap().p2p_seed;
    let external = host_addrs(host, &seed, &ports).unwrap();
    let https = external.last().unwrap().clone();
    let server = Arc::new(Mutex::new(a));
    let sc = NodeConfig { listen_is_public: true, external: external.clone(), ..cfg() }.with_ports(&ports);
    let sn = RoomNode::start(server.clone(), &room, sc).await.unwrap();
    assert_eq!(sn.status().listen_errors, Vec::<String>::new());
    wait_for("server listening", 10, || sn.status().listen_addrs.iter().any(|a| a.to_string().ends_with("/tls/ws"))).await;
    assert!(!sn.status().listen_addrs.iter().any(|a| a.to_string().ends_with(&format!("/tcp/{p}"))), "HTTPS owns TCP");
    let (_, boot) = sn.bootstrap_entry();
    assert!(boot.contains(&https.to_vec()), "invites carry the HTTPS address");

    let inv = server
        .lock()
        .unwrap()
        .create_invite(&room, Role::Writer, None, None, vec![(room_peer_id(&seed).to_bytes(), vec![https.to_vec()])])
        .unwrap();
    let mut b = engine(&tmp.path().join("b"));
    b.accept_invite(&inv.bytes, &inv.words, Some("Office")).unwrap();
    let office = Arc::new(Mutex::new(b));
    let bn = RoomNode::start(office.clone(), &room, https_only()).await.unwrap();
    let has = |name: &'static str| {
        let office = office.clone();
        let room = room.clone();
        move || office.lock().unwrap().list(&room, "root").map(|r| r.iter().any(|x| x.name == name)).unwrap_or(false)
    };
    wait_for("office synced over https", 30, has("over https")).await;
    wait_for("office has the server's record", 30, || {
        let mut e = office.lock().unwrap();
        let id = e.net_identity(&room).unwrap().room_id;
        e.cached_peers(&id).iter().any(|(_, addrs)| addrs.contains(&https.to_vec()))
    })
    .await;
    bn.shutdown_and_wait().await;

    server.lock().unwrap().mkdir(&room, "root", "after restart").unwrap();
    let bn = RoomNode::start(office.clone(), &room, https_only()).await.unwrap();
    wait_for("office reconnected from its cache", 30, has("after restart")).await;
    sn.shutdown_and_wait().await;
    bn.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_over_https_by_ip() {
    join_over_https("127.0.0.1").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_over_https_by_name() {
    join_over_https("localhost").await;
}

#[test]
fn rooms_cannot_share_ports() {
    let tmp = tempfile::tempdir().unwrap();
    let mut e = engine(tmp.path());
    let (r1, _) = e.create_room("One", None, false).unwrap();
    let (r2, _) = e.create_room("Two", None, false).unwrap();
    let ports = |port, https_port| RoomPorts { port, https_port };
    set_room_ports(&mut e, &r1, ports(Some(443), Some(443))).unwrap();
    assert!(set_room_ports(&mut e, &r2, ports(None, Some(443))).unwrap_err().contains("One"));
    assert!(set_room_ports(&mut e, &r2, ports(Some(443), None)).is_err());
    assert!(set_room_ports(&mut e, &r2, ports(Some(0), None)).is_err());
    // The derived port of another room counts too.
    let auto2 = stable_port(&e.net_identity(&r2).unwrap().p2p_seed);
    assert!(set_room_ports(&mut e, &r1, ports(Some(auto2), None)).unwrap_err().contains("Two"));
    assert_eq!(e.room_ports(&r1).unwrap(), ports(Some(443), Some(443)), "a rejected change is not saved");
    set_room_ports(&mut e, &r2, ports(None, Some(8443))).unwrap();
}

#[test]
fn addresses_at_a_host() {
    let seed = [7; 32];
    let s = |h: &str, p: Option<u16>, w: Option<u16>| {
        host_addrs(h, &seed, &RoomPorts { port: p, https_port: w }).map(|v| v.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    };
    assert_eq!(
        s("192.0.2.1", Some(4000), Some(443)).unwrap(),
        ["/ip4/192.0.2.1/udp/4000/quic-v1", "/ip4/192.0.2.1/tcp/4000", "/ip4/192.0.2.1/tcp/443/tls/ws"]
    );
    assert_eq!(s("192.0.2.1", Some(443), Some(443)).unwrap(), ["/ip4/192.0.2.1/udp/443/quic-v1", "/ip4/192.0.2.1/tcp/443/tls/ws"]);
    assert_eq!(s("files.example", None, Some(443)).unwrap(), ["/dns/files.example/tcp/443/tls/ws"]);
    assert!(s("files.example", None, None).unwrap().is_empty());
    for bad in ["https://files.example", "files.example:443", "192.0.2.300", "", "a..b"] {
        assert!(s(bad, None, Some(443)).is_err(), "{bad}");
    }
}
