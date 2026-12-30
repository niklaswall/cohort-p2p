//! `cohort`: a headless client for servers and network tests.
//!
//! The passphrase comes from `COHORT_PASSPHRASE`. Only one process may use a
//! data directory at a time.

use cohort_net::{MemberRelays, Multiaddr, NodeConfig, RoomNode, RoomPorts};
use cohort_proto::types::Role;
use cohort_store::files::{prepare_import, run_export};
use cohort_store::engine::RoomSettingsChange;
use cohort_store::Engine;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: cohort --data DIR [--fast-kdf] COMMAND

  init                              create the keystore (COHORT_PASSPHRASE)
  rooms                             list rooms
  create-room NAME [--name YOU]     create a room
  invite ROOM OUT [--host HOST|--addr MULTIADDR]... [--role ROLE]
                                    write an invite file and print its words
                                    (default addresses: the configured host)
  config [ROOM] [options]           show or change saved network settings
      --host HOST      public IP or DNS name of this device (none: clear it)
      --port P         ROOM's UDP and TCP port (auto: derived from the room)
      --https-port P   ROOM's port for WebSocket over TLS (off: disable it)
  join FILE WORDS [--name YOU]      accept an invite
  room-settings ROOM [options]      show or change a room's settings (owners only)
      --name NAME      --description TEXT (empty removes it)
      --retention DAYS how long deleted content stays restorable
      --invite-days D  default validity of new invites
  delete-room ROOM --yes            delete a room's keys and data from this device
                                    (stop `run` first; members are not told)
  ls ROOM                           list the root folder
  mkdir ROOM NAME                   create a folder in the root
  add ROOM FILE...                  encrypt and add files to the root
  get ROOM NAME OUTDIR              decrypt a root item to OUTDIR
  run [options]                     run the network for all rooms
      --port P, --https-port P
                       override the saved ports for this run (one room only)
      --tls-cert FILE --tls-key FILE
                       PEM certificate for HTTPS (default: new self-signed one)
      --public         listen addresses are reachable from the internet
      --relay ADDR     extra relay (repeatable)
      --member-relays auto|always|never
      --no-mdns --no-upnp --hide-ip --no-quic --no-tcp --no-wss
      --for SECS       stop after SECS (default: run until killed)
      --mkdir NAME     create a root folder once a peer is connected
      --status SECS    status interval (default 10)

--fast-kdf uses weak Argon2 parameters: for throwaway test data only.";

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("cohort: {msg}");
    std::process::exit(1)
}

struct Args(Vec<String>);

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        match self.0.iter().position(|a| a == name) {
            Some(i) => {
                self.0.remove(i);
                true
            }
            None => false,
        }
    }
    fn opt(&mut self, name: &str) -> Option<String> {
        let i = self.0.iter().position(|a| a == name)?;
        if i + 1 >= self.0.len() {
            die(format!("{name} needs a value"));
        }
        self.0.remove(i);
        Some(self.0.remove(i))
    }
    fn opts(&mut self, name: &str) -> Vec<String> {
        let mut v = Vec::new();
        while let Some(x) = self.opt(name) {
            v.push(x);
        }
        v
    }
    fn pos(&mut self, what: &str) -> String {
        if self.0.is_empty() {
            die(format!("missing {what}\n\n{USAGE}"));
        }
        self.0.remove(0)
    }
}

fn passphrase() -> String {
    std::env::var("COHORT_PASSPHRASE").unwrap_or_else(|_| die("set COHORT_PASSPHRASE"))
}

/// Room id from an id or a unique name.
fn room_id(e: &Engine, s: &str) -> String {
    let rooms = e.rooms();
    if let Some(r) = rooms.iter().find(|r| r.id == s) {
        return r.id.clone();
    }
    let m: Vec<_> = rooms.iter().filter(|r| r.name == s).collect();
    match m.as_slice() {
        [r] => r.id.clone(),
        [] => die(format!("no room named {s:?}")),
        _ => die(format!("several rooms are named {s:?}; use the id")),
    }
}

fn root_item(e: &Engine, room: &str, name: &str) -> String {
    let rows = e.list(room, "root").unwrap_or_else(|err| die(err));
    rows.into_iter().find(|r| r.name == name).map(|r| r.id).unwrap_or_else(|| die(format!("no item {name:?}")))
}

fn main() {
    let mut a = Args(std::env::args().skip(1).collect());
    if a.0.is_empty() || a.flag("--help") || a.flag("-h") {
        println!("{USAGE}");
        return;
    }
    let data = a.opt("--data").map(PathBuf::from).unwrap_or_else(|| die(format!("--data is required\n\n{USAGE}")));
    let mut e = Engine::new(data);
    if a.flag("--fast-kdf") {
        e = e.with_test_kdf();
    }
    let cmd = a.pos("command");
    if cmd == "init" {
        e.create_keystore(&passphrase()).unwrap_or_else(|err| die(err));
        println!("keystore created");
        return;
    }
    e.unlock(&passphrase()).unwrap_or_else(|err| die(err));
    match cmd.as_str() {
        "rooms" => {
            for r in e.rooms() {
                let st = e.status(&r.id).ok();
                println!(
                    "{}  {:<20} role={:<7} members={} {}{}",
                    r.id,
                    r.name,
                    r.role.as_deref().unwrap_or("-"),
                    r.members,
                    if r.pending { "PENDING " } else { "" },
                    st.map(|s| format!("local {}/{} files ({:.0}%)", s.files_local, s.files_total, s.local_percent))
                        .unwrap_or_default()
                );
            }
        }
        "create-room" => {
            let name = a.pos("room name");
            let you = a.opt("--name");
            let (id, _) = e.create_room(&name, you.as_deref(), false).unwrap_or_else(|err| die(err));
            println!("{id}");
        }
        "invite" => {
            let room = room_id(&e, &a.pos("room"));
            let out = a.pos("output file");
            let role = match a.opt("--role").as_deref().unwrap_or("writer") {
                "replica" => Role::Replica,
                "reader" => Role::Reader,
                "writer" => Role::Writer,
                "admin" => Role::Admin,
                other => die(format!("unknown role {other}")),
            };
            let ident = e.net_identity(&room).unwrap_or_else(|err| die(err));
            let ports = e.room_ports(&room).unwrap_or_else(|err| die(err));
            let mut hosts = a.opts("--host");
            let extra = a.opts("--addr");
            if hosts.is_empty() && extra.is_empty() {
                hosts.extend(e.net_settings().unwrap_or_else(|err| die(err)).host);
            }
            let mut addrs: Vec<Multiaddr> = hosts.iter().flat_map(|h| host_addrs(h, &ident.p2p_seed, &ports)).collect();
            addrs.extend(extra.iter().map(|s| s.parse::<Multiaddr>().unwrap_or_else(|err| die(err))));
            let pid = cohort_net::room_peer_id(&ident.p2p_seed);
            let boot = if addrs.is_empty() { vec![] } else { vec![(pid.to_bytes(), addrs.iter().map(|a| a.to_vec()).collect())] };
            let inv = e.create_invite(&room, role, None, None, boot).unwrap_or_else(|err| die(err));
            std::fs::write(&out, &inv.bytes).unwrap_or_else(|err| die(err));
            eprintln!("invite written to {out} (bootstrap: {addrs:?} /p2p/{pid})");
            println!("{}", inv.words);
        }
        "join" => {
            let file = a.pos("invite file");
            let words = a.pos("words");
            let you = a.opt("--name");
            let bytes = std::fs::read(&file).unwrap_or_else(|err| die(err));
            let id = e.accept_invite(&bytes, &words, you.as_deref()).unwrap_or_else(|err| die(err));
            println!("{id} (pending until a member is reached: run `cohort run`)");
        }
        "room-settings" => {
            let room = room_id(&e, &a.pos("room"));
            let days = |s: Option<String>| s.map(|d| d.parse::<u64>().unwrap_or_else(|_| die(format!("bad number of days {d:?}"))));
            let change = RoomSettingsChange {
                name: a.opt("--name"),
                description: a.opt("--description"),
                retention_days: days(a.opt("--retention")),
                invite_ttl_days: days(a.opt("--invite-days")),
            };
            let RoomSettingsChange { name, description, retention_days, invite_ttl_days } = &change;
            if name.is_some() || description.is_some() || retention_days.is_some() || invite_ttl_days.is_some() {
                e.update_room_settings(&room, &change).unwrap_or_else(|err| die(err));
            }
            let s = e.room_settings(&room).unwrap_or_else(|err| die(err));
            if s.readable {
                println!("name: {}\ndescription: {}", s.name, s.description.as_deref().unwrap_or("-"));
            }
            println!(
                "retention: {} days\ninvite validity: {} days\nchunks: {}/{}/{} bytes (min/avg/max)\nmax entry size: {} bytes",
                s.retention_days, s.invite_ttl_days, s.cdc_min, s.cdc_avg, s.cdc_max, s.max_entry_size
            );
        }
        "delete-room" => {
            let yes = a.flag("--yes");
            let room = room_id(&e, &a.pos("room"));
            if !yes {
                die("this deletes the room's keys and files from this device for good; add --yes to confirm");
            }
            e.delete_room(&room).unwrap_or_else(|err| die(err));
            println!("deleted {room}");
        }
        "ls" => {
            let room = room_id(&e, &a.pos("room"));
            for r in e.list(&room, "root").unwrap_or_else(|err| die(err)) {
                println!("{:>12}  {}{}", r.size.map(|s| s.to_string()).unwrap_or_else(|| "<dir>".into()), r.name, if r.is_dir { "/" } else { "" });
            }
        }
        "mkdir" => {
            let room = room_id(&e, &a.pos("room"));
            e.mkdir(&room, "root", &a.pos("name")).unwrap_or_else(|err| die(err));
        }
        "add" => {
            let room = room_id(&e, &a.pos("room"));
            let files: Vec<PathBuf> = a.0.drain(..).map(PathBuf::from).collect();
            if files.is_empty() {
                die("no files");
            }
            let target = e.import_target(&room, "root").unwrap_or_else(|err| die(err));
            let prepared = prepare_import(&target, &files, &mut |_| {}, &AtomicBool::new(false)).unwrap_or_else(|err| die(err));
            e.commit_import(&room, "root", prepared).unwrap_or_else(|err| die(err));
            println!("added {} item(s)", files.len());
        }
        "get" => {
            let room = room_id(&e, &a.pos("room"));
            let item = root_item(&e, &room, &a.pos("name"));
            let out = PathBuf::from(a.pos("output dir"));
            let plan = e.export_plan(&room, &[item]).unwrap_or_else(|err| die(err));
            let files = run_export(&plan, &out, &mut |_| {}, &AtomicBool::new(false)).unwrap_or_else(|err| die(err));
            for f in files {
                println!("{}", f.display());
            }
        }
        "config" => config(e, a),
        "run" => run(e, a),
        other => die(format!("unknown command {other}\n\n{USAGE}")),
    }
}

/// Our addresses at a host; a DNS name is only usable with an HTTPS port.
fn host_addrs(host: &str, p2p_seed: &[u8; 32], ports: &RoomPorts) -> Vec<Multiaddr> {
    let v = cohort_net::host_addrs(host, p2p_seed, ports).unwrap_or_else(|err| die(err));
    if v.is_empty() {
        die(format!("{host}: a DNS name needs an HTTPS port (cohort config ROOM --https-port 443); otherwise use the IP address"));
    }
    v
}

fn parse_port(s: &str) -> u16 {
    match s.parse() {
        Ok(p) if p != 0 => p,
        _ => die(format!("bad port {s:?}")),
    }
}

fn config(mut e: Engine, mut a: Args) {
    let host = a.opt("--host");
    let port = a.opt("--port");
    let https = a.opt("--https-port");
    let room = (!a.0.is_empty()).then(|| room_id(&e, &a.pos("room")));
    if !a.0.is_empty() {
        die(format!("unexpected arguments {:?}", a.0));
    }
    if let Some(h) = host {
        let mut s = e.net_settings().unwrap_or_else(|err| die(err));
        s.host = if h == "none" {
            None
        } else {
            cohort_net::check_host(&h).unwrap_or_else(|err| die(err));
            Some(h)
        };
        e.set_net_settings(s).unwrap_or_else(|err| die(err));
    }
    if port.is_some() || https.is_some() {
        let room = room.as_deref().unwrap_or_else(|| die("ports belong to a room: cohort config ROOM --port P"));
        let mut p = e.room_ports(room).unwrap_or_else(|err| die(err));
        if let Some(s) = port {
            p.port = (s != "auto").then(|| parse_port(&s));
        }
        if let Some(s) = https {
            p.https_port = (s != "off").then(|| parse_port(&s));
        }
        cohort_net::set_room_ports(&mut e, room, p).unwrap_or_else(|err| die(err));
    }
    let s = e.net_settings().unwrap_or_else(|err| die(err));
    println!("host: {}", s.host.as_deref().unwrap_or("none"));
    for r in e.rooms().iter().filter(|r| room.as_ref().is_none_or(|id| *id == r.id)) {
        let (Ok(p), Ok(ident)) = (e.room_ports(&r.id), e.net_identity(&r.id)) else { continue };
        println!(
            "{}  {:<20} port={}{} https-port={}",
            r.id,
            r.name,
            p.port.unwrap_or_else(|| cohort_net::stable_port(&ident.p2p_seed)),
            if p.port.is_none() { " (auto)" } else { "" },
            p.https_port.map(|p| p.to_string()).unwrap_or_else(|| "off".into())
        );
    }
}

fn run(e: Engine, mut a: Args) {
    let mut cfg = NodeConfig::default();
    let port = a.opt("--port").map(|p| parse_port(&p));
    let https = a.opt("--https-port").map(|p| parse_port(&p));
    let settings = e.net_settings().unwrap_or_else(|err| die(err));
    cfg.tls_cert = match (a.opt("--tls-cert"), a.opt("--tls-key")) {
        (Some(c), Some(k)) => Some((c.into(), k.into())),
        (None, None) => None,
        _ => die("--tls-cert and --tls-key belong together"),
    };
    cfg.listen_is_public = a.flag("--public") || settings.public || settings.host.is_some();
    cfg.mdns = !a.flag("--no-mdns");
    cfg.quic = !a.flag("--no-quic");
    cfg.tcp = !a.flag("--no-tcp");
    cfg.wss = !a.flag("--no-wss");
    if !cfg.quic && !cfg.tcp && !cfg.wss {
        die("no transport left");
    }
    cfg.upnp = !a.flag("--no-upnp");
    cfg.announce_direct = !a.flag("--hide-ip");
    cfg.relays = settings.relays.iter().cloned().chain(a.opts("--relay")).collect::<Vec<_>>().iter().map(|r| r.parse().unwrap_or_else(|err| die(format!("{r}: {err}")))).collect();
    if let Some(m) = a.opt("--member-relays") {
        cfg.member_relays = match m.as_str() {
            "auto" => MemberRelays::Auto,
            "always" => MemberRelays::Always,
            "never" => MemberRelays::Never,
            _ => die("--member-relays auto|always|never"),
        };
    }
    let for_secs: Option<u64> = a.opt("--for").map(|s| s.parse().unwrap_or_else(|_| die("bad --for")));
    let every: u64 = a.opt("--status").map(|s| s.parse().unwrap_or_else(|_| die("bad --status"))).unwrap_or(10);
    let mut mkdir = a.opt("--mkdir");
    if !a.0.is_empty() {
        die(format!("unexpected arguments {:?}", a.0));
    }
    let engine = Arc::new(Mutex::new(e));
    let rt = tokio::runtime::Runtime::new().unwrap_or_else(|err| die(err));
    rt.block_on(async move {
        let rooms = engine.lock().unwrap().net_rooms();
        if rooms.is_empty() {
            die("no rooms");
        }
        if rooms.len() > 1 && (port.is_some() || https.is_some()) {
            die("rooms cannot share a port; save one per room with `cohort config ROOM --port P --https-port P`");
        }
        let mut nodes = Vec::new();
        for room in &rooms {
            let cfg = {
                let e = engine.lock().unwrap();
                let mut ports = e.room_ports(room).unwrap_or_default();
                ports.port = port.or(ports.port);
                ports.https_port = https.or(ports.https_port);
                let mut cfg = cfg.clone().with_ports(&ports);
                if let (Some(h), Ok(ident)) = (&settings.host, e.net_identity(room)) {
                    cfg.external = cohort_net::host_addrs(h, &ident.p2p_seed, &ports).unwrap_or_else(|err| die(err));
                    if cfg.external.is_empty() {
                        eprintln!("room {room}: not announced at {h}, because a DNS name needs an HTTPS port");
                    }
                }
                cfg
            };
            match RoomNode::start(engine.clone(), room, cfg).await {
                Ok(n) => {
                    println!("room {room}: peer id {}", n.peer_id);
                    for e in n.status().listen_errors {
                        eprintln!("room {room}: {e}");
                    }
                    nodes.push((room.clone(), n));
                }
                Err(err) => eprintln!("room {room}: {err}"),
            }
        }
        let start = Instant::now();
        let mut last = Instant::now() - Duration::from_secs(every);
        let mut last_gc: Option<Instant> = None;
        loop {
            if for_secs.is_some_and(|s| start.elapsed() >= Duration::from_secs(s)) {
                break;
            }
            // Delete blobs that are no longer retained (§8.5), at start and every 6 h.
            if last_gc.is_none_or(|t| t.elapsed() >= Duration::from_secs(6 * 3600)) {
                last_gc = Some(Instant::now());
                let n = engine.lock().unwrap().collect_garbage();
                if n > 0 {
                    println!("[{:>5}s] deleted {n} blob(s) that are no longer retained", start.elapsed().as_secs());
                }
            }
            if let Some(name) = &mkdir {
                if let Some((room, _)) = nodes.iter().find(|(_, n)| n.status().peers > 0) {
                    let r = engine.lock().unwrap().mkdir(room, "root", name);
                    println!("[{:>5}s] mkdir {name:?}: {}", start.elapsed().as_secs(), r.map(|_| "ok".into()).unwrap_or_else(|e| e.to_string()));
                    mkdir = None;
                }
            }
            if last.elapsed() >= Duration::from_secs(every) {
                last = Instant::now();
                for (room, n) in &nodes {
                    let s = n.status();
                    let (summary, local) = {
                        let e = engine.lock().unwrap();
                        let r = e.rooms().into_iter().find(|r| &r.id == room);
                        let st = e.status(room).ok();
                        (
                            r.map(|r| format!("{} members={}{}", r.name, r.members, if r.pending { " PENDING" } else { "" }))
                                .unwrap_or_default(),
                            st.map(|s| format!("{}/{} files", s.files_local, s.files_total)).unwrap_or_default(),
                        )
                    };
                    println!(
                        "[{:>5}s] {summary} | peers={} sessions={} nat={} ext={:?} relays={} relayed={} punches={} syncing={} fetching={} local={local}{}",
                        start.elapsed().as_secs(),
                        s.peers,
                        s.sessions,
                        s.nat,
                        s.external_addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                        s.relays.len(),
                        s.relayed_connections,
                        s.hole_punches,
                        s.syncing,
                        s.fetching_blobs,
                        s.last_error.map(|e| format!(" | last error: {e}")).unwrap_or_default()
                    );
                    if every_listen_print(start) {
                        println!("         listen: {:?}", s.listen_addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>());
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        for (_, n) in &nodes {
            n.shutdown_and_wait().await;
        }
    });
}

/// Print listen addresses in the first status lines and then once a minute.
fn every_listen_print(start: Instant) -> bool {
    let s = start.elapsed().as_secs();
    s < 25 || s % 60 < 10
}
