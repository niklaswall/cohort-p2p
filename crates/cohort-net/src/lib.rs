//! Cohort networking (spec §10, milestone 2): vanilla rust-libp2p as an
//! untrusted carrier for the cohort secure channel (D32).

pub mod bao;
pub mod framing;
pub mod msg;
pub mod node;
mod wss;

pub use cohort_store::keystore::RoomPorts;
pub use node::{check_host, host_addrs, room_peer_id, set_room_ports, stable_port, MemberRelays, NodeConfig, NodeStatus, RoomNode, SharedEngine};
pub use libp2p::multiaddr::Protocol;
pub use libp2p::{Multiaddr, PeerId};
