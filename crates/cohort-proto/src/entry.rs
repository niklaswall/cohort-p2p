//! Chain entries (spec §6, Appendix A.3).

use crate::cbor::{self, arr, b, t, u, MapBuilder, MapView, Value};
use crate::crypto::{self, ctx, KemKey, SigningKey, DSA_PK_LEN, DSA_SIG_LEN, KEM_CT_LEN, KEM_EK_LEN};
use crate::error::{Error, Result};
use crate::types::{BlobId, EntryId, Id32, Kind, MemberId, Role, RoomParams, PROTOCOL, ZERO32};

pub const MAX_PARENTS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateBox {
    pub nonce: [u8; 24],
    pub ct: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Header {
    pub room_id: Id32,
    pub kind: Kind,
    pub author: MemberId,
    pub seq: u64,
    pub parents: Vec<EntryId>,
    pub depth: u64,
    pub time: u64,
    pub epoch_id: Id32,
    pub public: Value,
    pub private: Option<PrivateBox>,
}

impl Header {
    fn to_value(&self, private_ct_override: Option<&[u8]>) -> Value {
        let private = self.private.as_ref().map(|p| {
            MapBuilder::new()
                .put(0, b(&p.nonce))
                .put(1, b(private_ct_override.unwrap_or(&p.ct)))
                .build()
        });
        MapBuilder::new()
            .put(0, u(1))
            .put(1, b(&self.room_id))
            .put(2, u(self.kind.as_u64()))
            .put(3, b(&self.author))
            .put(4, u(self.seq))
            .put(5, cbor::bytes_arr(&self.parents))
            .put(6, u(self.depth))
            .put(7, u(self.time))
            .put(8, b(&self.epoch_id))
            .put(9, self.public.clone())
            .opt(10, private)
            .build()
    }

    fn from_value(v: &Value) -> Result<Header> {
        let m = MapView::new(v, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10])?;
        if m.u64(0)? != 1 {
            return Err(Error::decode("unsupported entry version"));
        }
        let parents: Vec<EntryId> = m.fixed_list(5)?;
        if parents.len() > MAX_PARENTS || parents.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::decode("parents must be strictly ascending, at most 32"));
        }
        let private = match m.get(10) {
            None => None,
            Some(pv) => {
                let pm = MapView::new(pv, &[0, 1])?;
                Some(PrivateBox { nonce: pm.fixed(0)?, ct: pm.bytes(1)?.to_vec() })
            }
        };
        Ok(Header {
            room_id: m.fixed(1)?,
            kind: Kind::from_u64(m.u64(2)?),
            author: m.fixed(3)?,
            seq: m.u64(4)?,
            parents,
            depth: m.u64(6)?,
            time: m.u64(7)?,
            epoch_id: m.fixed(8)?,
            public: m.req(9)?.clone(),
            private,
        })
    }

    /// AAD for the private box: the header with the private ciphertext replaced by h''.
    fn private_aad(&self) -> Vec<u8> {
        cbor::encode(&self.to_value(Some(&[])))
    }
}

/// A signed, validated-for-encoding entry together with its raw bytes and ID.
#[derive(Clone, Debug)]
pub struct Entry {
    pub header: Header,
    pub sig: Vec<u8>,
    header_bytes: Vec<u8>,
    pub bytes: Vec<u8>,
    pub id: EntryId,
}

impl Entry {
    pub fn decode(bytes: &[u8], max_size: usize) -> Result<Entry> {
        if bytes.len() > max_size {
            return Err(Error::decode("entry exceeds max_entry_size"));
        }
        let v = cbor::decode(bytes)?;
        let m = MapView::new(&v, &[0, 1])?;
        let hv = m.req(0)?;
        let header = Header::from_value(hv)?;
        let sig = m.bytes(1)?.to_vec();
        if sig.len() != DSA_SIG_LEN {
            return Err(Error::decode("bad signature length"));
        }
        Ok(Entry {
            header,
            sig,
            header_bytes: cbor::encode(hv),
            bytes: bytes.to_vec(),
            id: crypto::h(bytes),
        })
    }

    pub fn sign(header: Header, key: &SigningKey) -> Entry {
        let hv = header.to_value(None);
        let header_bytes = cbor::encode(&hv);
        let sig = key.sign(&header_bytes, ctx::ENTRY_SIG);
        Self::assemble(header, hv, header_bytes, sig)
    }

    /// Deterministic signing for reproducible test vectors only.
    pub fn sign_deterministic(header: Header, key: &SigningKey) -> Entry {
        let hv = header.to_value(None);
        let header_bytes = cbor::encode(&hv);
        let sig = key.sign_deterministic(&header_bytes, ctx::ENTRY_SIG);
        Self::assemble(header, hv, header_bytes, sig)
    }

    fn assemble(header: Header, hv: Value, header_bytes: Vec<u8>, sig: Vec<u8>) -> Entry {
        let bytes = cbor::encode(&MapBuilder::new().put(0, hv).put(1, b(&sig)).build());
        Entry { id: crypto::h(&bytes), header, sig, header_bytes, bytes }
    }

    pub fn verify(&self, pk: &[u8]) -> bool {
        crypto::verify(pk, &self.header_bytes, ctx::ENTRY_SIG, &self.sig)
    }

    pub fn kind(&self) -> Kind {
        self.header.kind
    }

    pub fn public(&self) -> Result<Public> {
        Public::decode(self.header.kind, &self.header.public)
    }

    /// Decrypt the private box with the content key of the entry's epoch.
    pub fn open_private(&self, content_key: &[u8; 32]) -> Result<Option<Value>> {
        let Some(pb) = &self.header.private else { return Ok(None) };
        let key = crypto::kdf(ctx::ENTRY_PRIVATE, content_key);
        let pt = crypto::aead_open(&key, &pb.nonce, &pb.ct, &self.header.private_aad())?;
        Ok(Some(cbor::decode(&pt)?))
    }
}

/// Fill in `header.private` by encrypting `body` under `content_key`.
pub fn seal_private(header: &mut Header, content_key: &[u8; 32], body: &Value) {
    let nonce: [u8; 24] = crypto::random();
    seal_private_with_nonce(header, content_key, body, nonce)
}

pub fn seal_private_with_nonce(header: &mut Header, content_key: &[u8; 32], body: &Value, nonce: [u8; 24]) {
    header.private = Some(PrivateBox { nonce, ct: Vec::new() });
    let aad = header.private_aad();
    let key = crypto::kdf(ctx::ENTRY_PRIVATE, content_key);
    let ct = crypto::aead_seal(&key, &nonce, &cbor::encode(body), &aad);
    header.private.as_mut().unwrap().ct = ct;
}

// ------------------------------------------------------------ key wraps (§6.3)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochKeys {
    pub swarm_key: [u8; 32],
    pub content_key: Option<[u8; 32]>,
}

impl EpochKeys {
    fn to_value(&self) -> Value {
        MapBuilder::new()
            .put(0, b(&self.swarm_key))
            .opt(1, self.content_key.map(|k| b(&k)))
            .build()
    }
    fn from_value(v: &Value) -> Result<Self> {
        let m = MapView::new(v, &[0, 1])?;
        Ok(Self { swarm_key: m.fixed(0)?, content_key: m.opt_fixed(1)? })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyWrap {
    pub recipient: MemberId,
    pub kem_ct: Vec<u8>,
    pub nonce: [u8; 24],
    pub ct: Vec<u8>,
}

impl KeyWrap {
    /// `room_id` is all zero for genesis wraps.
    pub fn wrap(recipient: MemberId, ek: &[u8], room_id: &Id32, rekey_nonce: &[u8; 32], keys: &EpochKeys) -> Result<KeyWrap> {
        let (kem_ct, ss) = crypto::encapsulate(ek)?;
        Ok(Self::wrap_with(recipient, kem_ct, ss, room_id, rekey_nonce, keys, crypto::random()))
    }

    pub fn wrap_with(
        recipient: MemberId,
        kem_ct: Vec<u8>,
        ss: [u8; 32],
        room_id: &Id32,
        rekey_nonce: &[u8; 32],
        keys: &EpochKeys,
        nonce: [u8; 24],
    ) -> KeyWrap {
        let kek = Self::kek(&ss, &kem_ct, &recipient, room_id, rekey_nonce);
        let aad = [room_id.as_slice(), rekey_nonce, &recipient].concat();
        let ct = crypto::aead_seal(&kek, &nonce, &cbor::encode(&keys.to_value()), &aad);
        KeyWrap { recipient, kem_ct, nonce, ct }
    }

    fn kek(ss: &[u8; 32], kem_ct: &[u8], recipient: &MemberId, room_id: &Id32, rekey_nonce: &[u8; 32]) -> [u8; 32] {
        let ikm = [ss.as_slice(), kem_ct, recipient, room_id, rekey_nonce].concat();
        crypto::kdf(ctx::KEY_WRAP, &ikm)
    }

    pub fn unwrap(&self, kem: &KemKey, room_id: &Id32, rekey_nonce: &[u8; 32]) -> Result<EpochKeys> {
        let ss = kem.decapsulate(&self.kem_ct)?;
        let kek = Self::kek(&ss, &self.kem_ct, &self.recipient, room_id, rekey_nonce);
        let aad = [room_id.as_slice(), rekey_nonce, &self.recipient].concat();
        let pt = crypto::aead_open(&kek, &self.nonce, &self.ct, &aad)?;
        EpochKeys::from_value(&cbor::decode(&pt)?)
    }

    fn to_value(&self) -> Value {
        MapBuilder::new()
            .put(0, b(&self.recipient))
            .put(1, b(&self.kem_ct))
            .put(2, b(&self.nonce))
            .put(3, b(&self.ct))
            .build()
    }
    fn from_value(v: &Value) -> Result<Self> {
        let m = MapView::new(v, &[0, 1, 2, 3])?;
        let kem_ct = m.bytes(1)?.to_vec();
        if kem_ct.len() != KEM_CT_LEN {
            return Err(Error::decode("bad ML-KEM ciphertext length"));
        }
        Ok(Self { recipient: m.fixed(0)?, kem_ct, nonce: m.fixed(2)?, ct: m.bytes(3)?.to_vec() })
    }
}

fn wraps_to_value(mut wraps: Vec<KeyWrap>) -> Value {
    wraps.sort_by(|a, b| a.recipient.cmp(&b.recipient));
    arr(wraps.iter().map(KeyWrap::to_value).collect())
}

fn wraps_from_value(v: &[Value]) -> Result<Vec<KeyWrap>> {
    let wraps: Vec<KeyWrap> = v.iter().map(KeyWrap::from_value).collect::<Result<_>>()?;
    if wraps.windows(2).any(|w| w[0].recipient >= w[1].recipient) {
        return Err(Error::decode("key wraps must be sorted by recipient without duplicates"));
    }
    Ok(wraps)
}

// ------------------------------------------------------------ public bodies

fn check_len(x: &[u8], n: usize, what: &str) -> Result<()> {
    if x.len() == n {
        Ok(())
    } else {
        Err(Error::decode(format!("bad {what} length")))
    }
}

pub fn params_to_value(p: &RoomParams) -> Value {
    MapBuilder::new()
        .put(0, u(p.cdc_min))
        .put(1, u(p.cdc_avg))
        .put(2, u(p.cdc_max))
        .put(3, u(p.retention_days))
        .put(4, u(p.max_entry_size))
        .put(5, u(p.invite_ttl_days))
        .build()
}

pub fn params_from_value(v: &Value) -> Result<RoomParams> {
    let m = MapView::new(v, &[0, 1, 2, 3, 4, 5])?;
    let p = RoomParams {
        cdc_min: m.u64(0)?,
        cdc_avg: m.u64(1)?,
        cdc_max: m.u64(2)?,
        retention_days: m.u64(3)?,
        max_entry_size: m.u64(4)?,
        invite_ttl_days: m.u64(5)?,
    };
    // Bounds from Appendix A.3 room-params (FastCDC 2020 limits).
    let ok = (64..=1_048_576).contains(&p.cdc_min)
        && (256..=4_194_304).contains(&p.cdc_avg)
        && (1024..=16_777_216).contains(&p.cdc_max)
        && p.cdc_min <= p.cdc_avg
        && p.cdc_avg <= p.cdc_max;
    if !ok {
        return Err(Error::decode("invalid chunking parameters"));
    }
    if p.max_entry_size < 64 * 1024 {
        return Err(Error::decode("max_entry_size too small"));
    }
    Ok(p)
}

#[derive(Clone, Debug)]
pub struct MemberKeys {
    pub dsa_pk: Vec<u8>,
    pub kem_ek: Vec<u8>,
}

#[derive(Clone, Debug)]
pub enum Public {
    Genesis {
        creator: MemberKeys,
        params: RoomParams,
        rekey_nonce: [u8; 32],
        wraps: Vec<KeyWrap>,
        recovery: Option<MemberKeys>,
    },
    Invite { invite_pk: Vec<u8>, role: Role, expires_at: u64 },
    Join { invite: EntryId, keys: MemberKeys, invite_sig: Vec<u8> },
    RoleChange { target: MemberId, role: Role },
    Remove { target: MemberId },
    Leave,
    Rekey { rekey_nonce: [u8; 32], history_link: bool, wraps: Vec<KeyWrap> },
    KeyShare { epoch_id: Id32, rekey_nonce: [u8; 32], wraps: Vec<KeyWrap> },
    Content { add: Vec<(BlobId, u64)>, add_list: Option<BlobId>, drop: Vec<BlobId> },
    RoomSettings(RoomParams),
    InviteRevoke { invite: EntryId },
    KeyUpdate { keys: MemberKeys, pop_sig: Vec<u8> },
    Purge { blobs: Vec<BlobId> },
    /// Public body is empty; the private box holds `profile-private` (§6.9).
    Profile,
    Unknown,
}

fn keys_checked(dsa_pk: &[u8], kem_ek: &[u8]) -> Result<MemberKeys> {
    check_len(dsa_pk, DSA_PK_LEN, "ML-DSA public key")?;
    check_len(kem_ek, KEM_EK_LEN, "ML-KEM key")?;
    Ok(MemberKeys { dsa_pk: dsa_pk.to_vec(), kem_ek: kem_ek.to_vec() })
}

impl Public {
    pub fn to_value(&self) -> Value {
        match self {
            Public::Genesis { creator, params, rekey_nonce, wraps, recovery } => MapBuilder::new()
                .put(0, t(PROTOCOL))
                .put(1, b(&creator.dsa_pk))
                .put(2, b(&creator.kem_ek))
                .put(3, params_to_value(params))
                .put(4, b(rekey_nonce))
                .put(5, wraps_to_value(wraps.clone()))
                .opt(
                    6,
                    recovery
                        .as_ref()
                        .map(|r| MapBuilder::new().put(0, b(&r.dsa_pk)).put(1, b(&r.kem_ek)).build()),
                )
                .build(),
            Public::Invite { invite_pk, role, expires_at } => MapBuilder::new()
                .put(0, b(invite_pk))
                .put(1, u(role.as_u64()))
                .put(2, u(*expires_at))
                .build(),
            Public::Join { invite, keys, invite_sig } => MapBuilder::new()
                .put(0, b(invite))
                .put(1, b(&keys.dsa_pk))
                .put(2, b(&keys.kem_ek))
                .put(3, b(invite_sig))
                .build(),
            Public::RoleChange { target, role } => MapBuilder::new().put(0, b(target)).put(1, u(role.as_u64())).build(),
            Public::Remove { target } => MapBuilder::new().put(0, b(target)).build(),
            Public::Leave | Public::Profile | Public::Unknown => MapBuilder::new().build(),
            Public::Rekey { rekey_nonce, history_link, wraps } => MapBuilder::new()
                .put(0, b(rekey_nonce))
                .put(1, Value::Bool(*history_link))
                .put(2, wraps_to_value(wraps.clone()))
                .build(),
            Public::KeyShare { epoch_id, rekey_nonce, wraps } => MapBuilder::new()
                .put(0, b(epoch_id))
                .put(1, b(rekey_nonce))
                .put(2, wraps_to_value(wraps.clone()))
                .build(),
            Public::Content { add, add_list, drop } => MapBuilder::new()
                .opt(
                    0,
                    (!add.is_empty()).then(|| arr(add.iter().map(|(id, sz)| arr(vec![b(id), u(*sz)])).collect())),
                )
                .opt(1, add_list.map(|id| b(&id)))
                .opt(2, (!drop.is_empty()).then(|| cbor::bytes_arr(drop)))
                .build(),
            Public::RoomSettings(p) => params_to_value(p),
            Public::InviteRevoke { invite } => MapBuilder::new().put(0, b(invite)).build(),
            Public::KeyUpdate { keys, pop_sig } => MapBuilder::new()
                .put(0, b(&keys.dsa_pk))
                .put(1, b(&keys.kem_ek))
                .put(2, b(pop_sig))
                .build(),
            Public::Purge { blobs } => MapBuilder::new().put(0, cbor::bytes_arr(blobs)).build(),
        }
    }

    pub fn decode(kind: Kind, v: &Value) -> Result<Public> {
        Ok(match kind {
            Kind::Genesis => {
                let m = MapView::new(v, &[0, 1, 2, 3, 4, 5, 6])?;
                if m.text(0)? != PROTOCOL {
                    return Err(Error::decode("unsupported protocol"));
                }
                let recovery = match m.get(6) {
                    None => None,
                    Some(rv) => {
                        let rm = MapView::new(rv, &[0, 1])?;
                        Some(keys_checked(rm.bytes(0)?, rm.bytes(1)?)?)
                    }
                };
                Public::Genesis {
                    creator: keys_checked(m.bytes(1)?, m.bytes(2)?)?,
                    params: params_from_value(m.req(3)?)?,
                    rekey_nonce: m.fixed(4)?,
                    wraps: wraps_from_value(m.array(5)?)?,
                    recovery,
                }
            }
            Kind::Invite => {
                let m = MapView::new(v, &[0, 1, 2])?;
                let invite_pk = m.bytes(0)?.to_vec();
                check_len(&invite_pk, DSA_PK_LEN, "invite key")?;
                Public::Invite { invite_pk, role: Role::from_u64(m.u64(1)?)?, expires_at: m.u64(2)? }
            }
            Kind::Join => {
                let m = MapView::new(v, &[0, 1, 2, 3])?;
                let invite_sig = m.bytes(3)?.to_vec();
                check_len(&invite_sig, DSA_SIG_LEN, "invite signature")?;
                Public::Join { invite: m.fixed(0)?, keys: keys_checked(m.bytes(1)?, m.bytes(2)?)?, invite_sig }
            }
            Kind::RoleChange => {
                let m = MapView::new(v, &[0, 1])?;
                Public::RoleChange { target: m.fixed(0)?, role: Role::from_u64(m.u64(1)?)? }
            }
            Kind::Remove => Public::Remove { target: MapView::new(v, &[0])?.fixed(0)? },
            Kind::Leave => {
                MapView::new(v, &[])?;
                Public::Leave
            }
            Kind::Rekey => {
                let m = MapView::new(v, &[0, 1, 2])?;
                Public::Rekey { rekey_nonce: m.fixed(0)?, history_link: m.bool(1)?, wraps: wraps_from_value(m.array(2)?)? }
            }
            Kind::KeyShare => {
                let m = MapView::new(v, &[0, 1, 2])?;
                Public::KeyShare { epoch_id: m.fixed(0)?, rekey_nonce: m.fixed(1)?, wraps: wraps_from_value(m.array(2)?)? }
            }
            Kind::Content => {
                let m = MapView::new(v, &[0, 1, 2])?;
                let add = match m.get(0) {
                    None => Vec::new(),
                    Some(a) => cbor::as_array(a)?
                        .iter()
                        .map(|e| {
                            let pair = cbor::as_array(e)?;
                            if pair.len() != 2 {
                                return Err(Error::decode("blob-ann must have 2 items"));
                            }
                            Ok((cbor::as_fixed(&pair[0])?, cbor::as_u64(&pair[1])?))
                        })
                        .collect::<Result<_>>()?,
                };
                let add_list = m.opt_fixed(1)?;
                if add_list.is_some() && !add.is_empty() {
                    return Err(Error::decode("content add and add_list are exclusive"));
                }
                let drop = if m.get(2).is_some() { m.fixed_list(2)? } else { Vec::new() };
                Public::Content { add, add_list, drop }
            }
            Kind::RoomSettings => Public::RoomSettings(params_from_value(v)?),
            Kind::InviteRevoke => Public::InviteRevoke { invite: MapView::new(v, &[0])?.fixed(0)? },
            Kind::KeyUpdate => {
                let m = MapView::new(v, &[0, 1, 2])?;
                let pop_sig = m.bytes(2)?.to_vec();
                check_len(&pop_sig, DSA_SIG_LEN, "pop signature")?;
                Public::KeyUpdate { keys: keys_checked(m.bytes(0)?, m.bytes(1)?)?, pop_sig }
            }
            Kind::Purge => Public::Purge { blobs: MapView::new(v, &[0])?.fixed_list(0)? },
            Kind::Profile => {
                MapView::new(v, &[])?;
                Public::Profile
            }
            Kind::Unknown(_) => Public::Unknown,
        })
    }
}

/// Message signed by the invite key in a `Join` (Appendix A.3 `invite-accept`).
pub fn invite_accept_msg(room_id: &Id32, invite: &EntryId, keys: &MemberKeys) -> Vec<u8> {
    cbor::encode(
        &MapBuilder::new()
            .put(0, b(room_id))
            .put(1, b(invite))
            .put(2, b(&crypto::h(&keys.dsa_pk)))
            .put(3, b(&crypto::h(&keys.kem_ek)))
            .build(),
    )
}

/// Message signed by the new key in a `KeyUpdate` (Appendix A.3 `key-update-pop`).
pub fn key_update_pop_msg(room_id: &Id32, member: &MemberId, keys: &MemberKeys) -> Vec<u8> {
    cbor::encode(
        &MapBuilder::new()
            .put(0, b(room_id))
            .put(1, b(member))
            .put(2, b(&crypto::h(&keys.dsa_pk)))
            .put(3, b(&crypto::h(&keys.kem_ek)))
            .build(),
    )
}

// ------------------------------------------------------------ private bodies

pub struct GenesisPrivate {
    pub room_name: String,
    pub description: Option<String>,
    pub display_name: Option<String>,
    pub device_name: Option<String>,
}

impl GenesisPrivate {
    pub fn to_value(&self) -> Value {
        MapBuilder::new()
            .put(0, t(&self.room_name))
            .opt(1, self.description.as_deref().map(t))
            .opt(2, self.display_name.as_deref().map(t))
            .opt(3, self.device_name.as_deref().map(t))
            .build()
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = MapView::new(v, &[0, 1, 2, 3])?;
        Ok(Self {
            room_name: m.text(0)?.to_string(),
            description: m.opt_text(1)?,
            display_name: m.opt_text(2)?,
            device_name: m.opt_text(3)?,
        })
    }
}

/// Room name/description in a `RoomSettings` private body. An absent field
/// keeps the previous value (§6.10).
pub fn room_info_to_value(name: Option<&str>, description: Option<&str>) -> Value {
    MapBuilder::new().opt(0, name.map(t)).opt(1, description.map(t)).build()
}
/// A room name is 1–255 bytes of NFC text without control characters (§6.10).
pub fn valid_room_name(s: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;
    !s.is_empty() && s.len() <= 255 && !s.chars().any(char::is_control) && s.nfc().eq(s.chars())
}
/// A room description is at most 1024 bytes of NFC text without control
/// characters other than line feeds. Empty means none (§6.10).
pub fn valid_room_description(s: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;
    s.len() <= 1024 && !s.chars().any(|c| c.is_control() && c != '\n') && s.nfc().eq(s.chars())
}
pub fn room_info_from_value(v: &Value) -> Result<(Option<String>, Option<String>)> {
    let m = MapView::new(v, &[0, 1])?;
    Ok((m.opt_text(0)?, m.opt_text(1)?))
}

/// Private body of a `Profile` entry (§6.9): display name and device name.
/// Each is at most 128 bytes after NFC normalization.
pub fn profile_to_value(display: Option<&str>, device: Option<&str>) -> Value {
    MapBuilder::new().opt(0, display.map(t)).opt(1, device.map(t)).build()
}
pub fn profile_from_value(v: &Value) -> Result<(Option<String>, Option<String>)> {
    let m = MapView::new(v, &[0, 1])?;
    let (a, b) = (m.opt_text(0)?, m.opt_text(1)?);
    for s in [&a, &b].into_iter().flatten() {
        if s.len() > 128 || s.chars().any(char::is_control) {
            return Err(Error::decode("profile name too long or has control characters"));
        }
    }
    Ok((a, b))
}

pub fn label_to_value(label: Option<&str>) -> Value {
    MapBuilder::new().opt(0, label.map(t)).build()
}
pub fn label_from_value(v: &Value) -> Result<Option<String>> {
    MapView::new(v, &[0])?.opt_text(0)
}

pub struct RekeyPrivate {
    pub prev_epoch: Id32,
    pub prev_content_key: Option<[u8; 32]>,
}

impl RekeyPrivate {
    pub fn to_value(&self) -> Value {
        MapBuilder::new()
            .put(0, b(&self.prev_epoch))
            .opt(1, self.prev_content_key.map(|k| b(&k)))
            .build()
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = MapView::new(v, &[0, 1])?;
        Ok(Self { prev_epoch: m.fixed(0)?, prev_content_key: m.opt_fixed(1)? })
    }
}

/// Genesis wraps use an all-zero room ID (§6.3).
pub fn wrap_room_id(kind: Kind, room_id: &Id32) -> Id32 {
    if kind == Kind::Genesis {
        ZERO32
    } else {
        *room_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KemKey;
    use crate::invite::recovery_from_entropy;

    fn seq(n: usize, start: u8) -> Vec<u8> {
        (0..n).map(|i| start.wrapping_add(i as u8)).collect()
    }
    fn s32(start: u8) -> [u8; 32] {
        seq(32, start).try_into().unwrap()
    }

    /// Reproduces spec Appendix B.10 byte for byte.
    #[test]
    fn vector_b10_genesis() {
        let creator = SigningKey::from_seed(s32(0));
        let creator_kem = KemKey::from_seed(seq(64, 0x40).try_into().unwrap());
        let rec = recovery_from_entropy(&s32(0x55));
        let keys = EpochKeys { swarm_key: s32(0x10), content_key: Some(s32(0x30)) };
        let nonce = s32(0x70);
        let wrap_for = |id: MemberId, ek: &[u8], m: u8, n: u8| {
            let (ct, ss) = crypto::encapsulate_with(ek, &s32(m)).unwrap();
            KeyWrap::wrap_with(id, ct, ss, &ZERO32, &nonce, &keys, seq(24, n).try_into().unwrap())
        };
        let public = Public::Genesis {
            creator: MemberKeys { dsa_pk: creator.public_key().to_vec(), kem_ek: creator_kem.encapsulation_key().to_vec() },
            params: RoomParams::default(),
            rekey_nonce: nonce,
            wraps: vec![
                wrap_for(creator.member_id(), creator_kem.encapsulation_key(), 0x91, 0x60),
                wrap_for(rec.dsa.member_id(), rec.kem.encapsulation_key(), 0x92, 0x61),
            ],
            recovery: Some(MemberKeys { dsa_pk: rec.dsa.public_key().to_vec(), kem_ek: rec.kem.encapsulation_key().to_vec() }),
        };
        let mut h = Header {
            room_id: ZERO32,
            kind: Kind::Genesis,
            author: creator.member_id(),
            seq: 0,
            parents: vec![],
            depth: 0,
            time: 1_766_448_000_000,
            epoch_id: ZERO32,
            public: public.to_value(),
            private: None,
        };
        let gp = GenesisPrivate {
            room_name: "Test room".into(),
            description: None,
            display_name: Some("Alice".into()),
            device_name: Some("laptop".into()),
        };
        seal_private_with_nonce(&mut h, &s32(0x30), &gp.to_value(), seq(24, 0x80).try_into().unwrap());
        let e = Entry::sign_deterministic(h, &creator);
        assert_eq!(e.bytes.len(), 12377);
        assert_eq!(hex::encode(e.id), "d75484ba67649550e41c5f218ca60a64cd7ac2a1a3f88e9de47e55cd1f9edfb4");
        // Decode, verify and open the private part.
        let d = Entry::decode(&e.bytes, 1 << 20).unwrap();
        assert!(d.verify(creator.public_key()));
        let gp2 = GenesisPrivate::from_value(&d.open_private(&s32(0x30)).unwrap().unwrap()).unwrap();
        assert_eq!(gp2.display_name.as_deref(), Some("Alice"));
    }
}
