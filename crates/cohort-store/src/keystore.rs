//! Passphrase-protected keystore (decision D27).
//!
//! File layout: `"COHORTKS" | v=1 | m_cost u32 BE | t_cost u32 BE | p_cost u8 |
//! salt[16] | nonce[24] | XChaCha20-Poly1305(key, nonce, canon(KeystoreData), aad = header)`
//! with `key = Argon2id(passphrase, salt)`.

use crate::error::{Error, Result};
use cohort_proto::cbor::{self, arr, b, t, u, MapBuilder, MapView, Value};
use cohort_proto::crypto::{self, Argon2Params};
use cohort_proto::types::Id32;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"COHORTKS";
const HEADER_LEN: usize = 8 + 1 + 4 + 4 + 1 + 16 + 24;

/// An accepted invite whose room has not been synced yet (needs the network).
#[derive(Clone, Debug)]
pub struct PendingJoin {
    /// canon(InvitePayload), kept for bootstrap info.
    pub invite_payload: Vec<u8>,
    /// The signed Join entry to present to the first peer (§10.3).
    pub join_entry: Vec<u8>,
}

/// Keys of one epoch as far as this member knows them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EpochSecret {
    pub swarm: Option<[u8; 32]>,
    pub content: Option<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct RoomSecrets {
    pub room_id: Id32,
    pub dsa_seed: [u8; 32],
    /// All ML-KEM seeds this member has used; the last one is current.
    pub kem_seeds: Vec<[u8; 64]>,
    pub epochs: BTreeMap<Id32, EpochSecret>,
    pub display_name: Option<String>,
    pub pending: Option<PendingJoin>,
    pub ports: RoomPorts,
    /// Alerts the user dismissed in this room (D50), by alert ID.
    pub dismissed: BTreeSet<String>,
}

/// Listen ports of one room on this device (D35). Local settings, never sent
/// to anyone except as part of our addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoomPorts {
    /// UDP (QUIC) and TCP port. `None`: the stable port derived for the room.
    pub port: Option<u16>,
    /// TCP port for WebSocket over TLS (D36). `None`: do not listen for it.
    pub https_port: Option<u16>,
}

/// Device-wide network settings (D33). Kept in the keystore so they are
/// encrypted at rest like everything else.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetSettings {
    /// Relays configured by the user (multiaddrs ending in `/p2p/<id>`).
    pub relays: Vec<String>,
    /// This device is reachable from outside at its listen addresses.
    pub public: bool,
    /// Public IP address or DNS name of this device. Our addresses at this
    /// host are published and put into invites; it implies `public` (D35).
    pub host: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct KeystoreData {
    pub rooms: BTreeMap<Id32, RoomSecrets>,
    pub net: NetSettings,
    /// Do not look for new releases on GitHub (D41).
    pub no_update_check: bool,
}

fn epoch_secret_value(k: &EpochSecret) -> Value {
    MapBuilder::new().opt(0, k.swarm.map(|c| b(&c))).opt(1, k.content.map(|c| b(&c))).build()
}

fn opt_port(m: &MapView, key: u64) -> Result<Option<u16>> {
    match m.get(key) {
        None => Ok(None),
        Some(_) => u16::try_from(m.u64(key)?).map(Some).map_err(|_| Error::msg("bad port in keystore")),
    }
}

impl KeystoreData {
    fn to_value(&self) -> Value {
        let rooms = self
            .rooms
            .values()
            .map(|r| {
                let epochs = arr(r
                    .epochs
                    .iter()
                    .map(|(id, k)| MapBuilder::new().put(0, b(id)).put(1, epoch_secret_value(k)).build())
                    .collect());
                let pending = r
                    .pending
                    .as_ref()
                    .map(|p| MapBuilder::new().put(0, b(&p.invite_payload)).put(1, b(&p.join_entry)).build());
                MapBuilder::new()
                    .put(0, b(&r.room_id))
                    .put(1, b(&r.dsa_seed))
                    .put(2, arr(r.kem_seeds.iter().map(|s| b(s)).collect()))
                    .put(3, epochs)
                    .opt(4, r.display_name.as_deref().map(t))
                    .opt(5, pending)
                    .opt(6, r.ports.port.map(|p| u(p.into())))
                    .opt(7, r.ports.https_port.map(|p| u(p.into())))
                    // Only written if set: versions before 0.4 do not know this key.
                    .opt(8, (!r.dismissed.is_empty()).then(|| arr(r.dismissed.iter().map(|d| t(d)).collect())))
                    .build()
            })
            .collect();
        let net = MapBuilder::new()
            .put(0, arr(self.net.relays.iter().map(|r| t(r)).collect()))
            .put(1, Value::Bool(self.net.public))
            .opt(2, self.net.host.as_deref().map(t))
            .build();
        // Only written if set: versions before 0.3 do not know this key.
        let no_update_check = self.no_update_check.then_some(Value::Bool(true));
        MapBuilder::new().put(0, u(1)).put(1, arr(rooms)).put(2, net).opt(3, no_update_check).build()
    }

    fn from_value(v: &Value) -> Result<Self> {
        let m = MapView::new(v, &[0, 1, 2, 3])?;
        if m.u64(0)? != 1 {
            return Err(Error::msg("unsupported keystore version"));
        }
        let mut rooms = BTreeMap::new();
        for rv in m.array(1)? {
            let r = MapView::new(rv, &[0, 1, 2, 3, 4, 5, 6, 7, 8])?;
            let mut epochs = BTreeMap::new();
            for ev in r.array(3)? {
                let e = MapView::new(ev, &[0, 1])?;
                let k = MapView::new(e.req(1)?, &[0, 1])?;
                epochs.insert(e.fixed(0)?, EpochSecret { swarm: k.opt_fixed(0)?, content: k.opt_fixed(1)? });
            }
            let pending = match r.get(5) {
                None => None,
                Some(pv) => {
                    let p = MapView::new(pv, &[0, 1])?;
                    Some(PendingJoin { invite_payload: p.bytes(0)?.to_vec(), join_entry: p.bytes(1)?.to_vec() })
                }
            };
            let secrets = RoomSecrets {
                room_id: r.fixed(0)?,
                dsa_seed: r.fixed(1)?,
                kem_seeds: r.array(2)?.iter().map(cbor::as_fixed).collect::<cohort_proto::Result<_>>()?,
                epochs,
                display_name: r.opt_text(4)?,
                pending,
                ports: RoomPorts { port: opt_port(&r, 6)?, https_port: opt_port(&r, 7)? },
                dismissed: match r.get(8) {
                    None => BTreeSet::new(),
                    Some(_) => r.array(8)?.iter().map(|v| cbor::as_text(v).map(str::to_string)).collect::<cohort_proto::Result<_>>()?,
                },
            };
            rooms.insert(secrets.room_id, secrets);
        }
        let net = match m.get(2) {
            None => NetSettings::default(),
            Some(nv) => {
                let n = MapView::new(nv, &[0, 1, 2])?;
                NetSettings {
                    relays: n.array(0)?.iter().map(|x| cbor::as_text(x).map(str::to_string)).collect::<cohort_proto::Result<_>>()?,
                    public: n.bool(1)?,
                    host: n.opt_text(2)?,
                }
            }
        };
        let no_update_check = m.get(3).is_some() && m.bool(3)?;
        Ok(Self { rooms, net, no_update_check })
    }
}

/// An unlocked keystore. Keeps the derived key in memory to re-save without
/// re-running Argon2id.
pub struct Keystore {
    path: PathBuf,
    header: Vec<u8>,
    key: [u8; 32],
    pub data: KeystoreData,
}

impl Keystore {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    pub fn create(path: &Path, passphrase: &str, params: Argon2Params) -> Result<Keystore> {
        if passphrase.chars().count() < 8 {
            return Err(Error::msg("passphrase must be at least 8 characters"));
        }
        if path.exists() {
            return Err(Error::msg("a keystore already exists"));
        }
        let salt: [u8; 16] = crypto::random();
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.push(1);
        header.extend(params.m_cost_kib.to_be_bytes());
        header.extend(params.t_cost.to_be_bytes());
        header.push(params.p_cost);
        header.extend_from_slice(&salt);
        let key = crypto::argon2id(passphrase.as_bytes(), &salt, &params)?;
        let ks = Keystore { path: path.to_path_buf(), header, key, data: KeystoreData::default() };
        ks.save()?;
        Ok(ks)
    }

    pub fn unlock(path: &Path, passphrase: &str) -> Result<Keystore> {
        let raw = std::fs::read(path)?;
        if raw.len() < HEADER_LEN + 16 || &raw[..8] != MAGIC || raw[8] != 1 {
            return Err(Error::msg("not a cohort keystore"));
        }
        let params = Argon2Params {
            m_cost_kib: u32::from_be_bytes(raw[9..13].try_into().unwrap()),
            t_cost: u32::from_be_bytes(raw[13..17].try_into().unwrap()),
            p_cost: raw[17],
        };
        let salt = &raw[18..34];
        let nonce: [u8; 24] = raw[34..58].try_into().unwrap();
        let key = crypto::argon2id(passphrase.as_bytes(), salt, &params)?;
        let pt = crypto::aead_open(&key, &nonce, &raw[HEADER_LEN..], &raw[..HEADER_LEN])
            .map_err(|_| Error::msg("wrong passphrase"))?;
        let data = KeystoreData::from_value(&cbor::decode(&pt)?)?;
        Ok(Keystore { path: path.to_path_buf(), header: raw[..HEADER_LEN - 24].to_vec(), key, data })
    }

    /// Atomically rewrite the keystore with a fresh nonce.
    pub fn save(&self) -> Result<()> {
        let nonce: [u8; 24] = crypto::random();
        let mut out = self.header.clone();
        out.extend_from_slice(&nonce);
        let aad = out.clone();
        out.extend(crypto::aead_seal(&self.key, &nonce, &cbor::encode(&self.data.to_value()), &aad));
        crate::fsutil::write_atomic(&self.path, &out, true)
    }
}

impl Drop for Keystore {
    fn drop(&mut self) {
        self.key = [0; 32];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_unlock_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("keystore");
        let fast = || Argon2Params { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        let mut ks = Keystore::create(&p, "correct horse", fast()).unwrap();
        ks.data.rooms.insert(
            [1; 32],
            RoomSecrets {
                room_id: [1; 32],
                dsa_seed: [2; 32],
                kem_seeds: vec![[3; 64]],
                epochs: [([1; 32], EpochSecret { swarm: Some([4; 32]), content: Some([5; 32]) })].into(),
                display_name: Some("me".into()),
                pending: None,
                ports: RoomPorts::default(),
                dismissed: ["join:ab".to_string()].into(),
            },
        );
        ks.save().unwrap();
        assert!(Keystore::unlock(&p, "wrong pass").is_err());
        let ks2 = Keystore::unlock(&p, "correct horse").unwrap();
        let r = &ks2.data.rooms[&[1; 32]];
        assert_eq!(r.kem_seeds, vec![[3u8; 64]]);
        assert_eq!(r.epochs[&[1; 32]].content, Some([5; 32]));
        assert_eq!(r.dismissed.iter().collect::<Vec<_>>(), ["join:ab"]);
        // Saving again after unlock keeps it readable.
        ks2.save().unwrap();
        assert!(Keystore::unlock(&p, "correct horse").is_ok());
    }
}
