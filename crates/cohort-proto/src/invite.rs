//! Invite files (spec §9.2–9.3, Appendix A.6) and recovery phrases (§5.3).

use crate::cbor::{self, arr, b, t, u, MapBuilder, MapView, Value};
use crate::crypto::{self, ctx, Argon2Params, KemKey, SigningKey};
use crate::error::{Error, Result};
use crate::types::{EntryId, Id32, MemberId, Role};
use zeroize::Zeroize;

const MAGIC: &[u8; 8] = b"COHORTIV";
const HEADER_LEN: usize = 8 + 1 + 1 + 4 + 4 + 1 + 16 + 24;
const ARMOR_BEGIN: &str = "-----BEGIN COHORT INVITE-----";
const ARMOR_END: &str = "-----END COHORT INVITE-----";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootPeer {
    pub peer_id: Vec<u8>,
    pub addrs: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bootstrap {
    pub peers: Vec<BootPeer>,
    pub dht: Vec<Vec<u8>>,
    pub rendezvous: Vec<Vec<u8>>,
    pub relays: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitePayload {
    pub room_id: Id32,
    pub room_name: Option<String>,
    pub role: Role,
    pub invite_entry: EntryId,
    /// Depth of the invite entry, so the invitee can build its Join offline.
    pub invite_depth: u64,
    pub invite_seed: [u8; 32],
    pub inviter: MemberId,
    pub epoch_id: Id32,
    pub swarm_key: [u8; 32],
    pub bootstrap: Bootstrap,
    pub created_at: u64,
    pub expires_at: u64,
}

fn addr_list(v: &[Vec<u8>]) -> Option<Value> {
    (!v.is_empty()).then(|| arr(v.iter().map(|a| b(a)).collect()))
}

fn addr_list_from(m: &MapView, k: u64) -> Result<Vec<Vec<u8>>> {
    match m.get(k) {
        None => Ok(Vec::new()),
        Some(v) => cbor::as_array(v)?.iter().map(|a| cbor::as_bytes(a).map(<[u8]>::to_vec)).collect(),
    }
}

impl InvitePayload {
    pub fn to_value(&self) -> Value {
        let bs = &self.bootstrap;
        let peers = (!bs.peers.is_empty()).then(|| {
            arr(bs
                .peers
                .iter()
                .map(|p| MapBuilder::new().put(0, b(&p.peer_id)).put(1, arr(p.addrs.iter().map(|a| b(a)).collect())).build())
                .collect())
        });
        let bootstrap = MapBuilder::new()
            .opt(0, peers)
            .opt(1, addr_list(&bs.dht))
            .opt(2, addr_list(&bs.rendezvous))
            .opt(3, addr_list(&bs.relays))
            .build();
        MapBuilder::new()
            .put(0, u(1))
            .put(1, b(&self.room_id))
            .opt(2, self.room_name.as_deref().map(t))
            .put(3, u(self.role.as_u64()))
            .put(4, b(&self.invite_entry))
            .put(5, b(&self.invite_seed))
            .put(6, b(&self.inviter))
            .put(7, b(&self.epoch_id))
            .put(8, b(&self.swarm_key))
            .put(10, bootstrap)
            .put(11, u(self.created_at))
            .put(12, u(self.expires_at))
            .put(13, u(self.invite_depth))
            .build()
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = MapView::new(v, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13])?;
        if m.u64(0)? != 1 {
            return Err(Error::decode("unsupported invite payload version"));
        }
        let bm = MapView::new(m.req(10)?, &[0, 1, 2, 3])?;
        let peers = match bm.get(0) {
            None => Vec::new(),
            Some(pv) => cbor::as_array(pv)?
                .iter()
                .map(|p| {
                    let pm = MapView::new(p, &[0, 1])?;
                    Ok(BootPeer { peer_id: pm.bytes(0)?.to_vec(), addrs: addr_list_from(&pm, 1)? })
                })
                .collect::<Result<_>>()?,
        };
        Ok(Self {
            room_id: m.fixed(1)?,
            room_name: m.opt_text(2)?,
            role: Role::from_u64(m.u64(3)?)?,
            invite_entry: m.fixed(4)?,
            invite_depth: m.u64(13)?,
            invite_seed: m.fixed(5)?,
            inviter: m.fixed(6)?,
            epoch_id: m.fixed(7)?,
            swarm_key: m.fixed(8)?,
            bootstrap: Bootstrap {
                peers,
                dht: addr_list_from(&bm, 1)?,
                rendezvous: addr_list_from(&bm, 2)?,
                relays: addr_list_from(&bm, 3)?,
            },
            created_at: m.u64(11)?,
            expires_at: m.u64(12)?,
        })
    }
}

impl Drop for InvitePayload {
    fn drop(&mut self) {
        self.invite_seed.zeroize();
        self.swarm_key.zeroize();
    }
}

// ------------------------------------------------------------ word phrases

pub fn entropy_to_words(entropy: &[u8]) -> String {
    bip39::Mnemonic::from_entropy(entropy).expect("16 or 32 bytes of entropy").to_string()
}

/// Parse a BIP-39 phrase (English wordlist, checksum verified) into its entropy.
pub fn words_to_entropy(words: &str, expected_words: usize) -> Result<Vec<u8>> {
    let normalized = words.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" ");
    if normalized.split(' ').count() != expected_words {
        return Err(Error::invalid(format!("expected {expected_words} words")));
    }
    let m = bip39::Mnemonic::parse_in(bip39::Language::English, &normalized)
        .map_err(|e| Error::invalid(format!("invalid word phrase: {e}")))?;
    Ok(m.to_entropy())
}

// ------------------------------------------------------------ invite file

pub struct InviteFile {
    pub bytes: Vec<u8>,
    pub words: String,
}

/// Encrypt an invite payload with a fresh 12-word phrase.
pub fn seal_invite(payload: &InvitePayload) -> Result<InviteFile> {
    let entropy: [u8; 16] = crypto::random();
    let bytes = seal_invite_with(payload, &entropy, &crypto::random(), &crypto::random(), &Argon2Params::default())?;
    Ok(InviteFile { bytes, words: entropy_to_words(&entropy) })
}

pub fn seal_invite_with(
    payload: &InvitePayload,
    entropy: &[u8; 16],
    salt: &[u8; 16],
    nonce: &[u8; 24],
    p: &Argon2Params,
) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(1);
    header.push(1);
    header.extend(p.m_cost_kib.to_be_bytes());
    header.extend(p.t_cost.to_be_bytes());
    header.push(p.p_cost);
    header.extend_from_slice(salt);
    header.extend_from_slice(nonce);
    let mut key = crypto::argon2id(entropy, salt, p)?;
    let ct = crypto::aead_seal(&key, nonce, &cbor::encode(&payload.to_value()), &header);
    key.zeroize();
    header.extend(ct);
    Ok(header)
}

/// Decrypt an invite file (binary or ASCII-armored) with its 12-word phrase.
pub fn open_invite(file: &[u8], words: &str) -> Result<InvitePayload> {
    let raw = dearmor(file)?;
    if raw.len() < HEADER_LEN + 16 || &raw[..8] != MAGIC {
        return Err(Error::decode("not a cohort invite file"));
    }
    if raw[8] != 1 || raw[9] != 1 {
        return Err(Error::decode("unsupported invite file version or KDF"));
    }
    let p = Argon2Params {
        m_cost_kib: u32::from_be_bytes(raw[10..14].try_into().unwrap()),
        t_cost: u32::from_be_bytes(raw[14..18].try_into().unwrap()),
        p_cost: raw[18],
    };
    let salt = &raw[19..35];
    let nonce: [u8; 24] = raw[35..59].try_into().unwrap();
    let mut entropy = words_to_entropy(words, 12)?;
    let mut key = crypto::argon2id(&entropy, salt, &p)?;
    entropy.zeroize();
    let pt = crypto::aead_open(&key, &nonce, &raw[HEADER_LEN..], &raw[..HEADER_LEN]);
    key.zeroize();
    let pt = pt.map_err(|_| Error::invalid("wrong words or corrupted invite file"))?;
    InvitePayload::from_value(&cbor::decode(&pt)?)
}

pub fn armor(bytes: &[u8]) -> String {
    let b64 = base64_encode(bytes);
    let mut out = String::from(ARMOR_BEGIN);
    out.push('\n');
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(ARMOR_END);
    out.push('\n');
    out
}

fn dearmor(file: &[u8]) -> Result<Vec<u8>> {
    if file.starts_with(MAGIC) {
        return Ok(file.to_vec());
    }
    let text = std::str::from_utf8(file).map_err(|_| Error::decode("not a cohort invite file"))?;
    let start = text.find(ARMOR_BEGIN).ok_or_else(|| Error::decode("not a cohort invite file"))? + ARMOR_BEGIN.len();
    let end = text[start..].find(ARMOR_END).ok_or_else(|| Error::decode("unterminated armor"))? + start;
    base64_decode(&text[start..end])
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

fn base64_decode(s: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err(Error::decode("bad base64 length"));
    }
    let val = |c: u8| -> Result<u32> {
        B64.iter().position(|&x| x == c).map(|p| p as u32).ok_or_else(|| Error::decode("bad base64 character"))
    };
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for q in clean.chunks(4) {
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 {
            return Err(Error::decode("bad base64 padding"));
        }
        let mut n = 0u32;
        for (i, &c) in q.iter().enumerate() {
            n |= if c == b'=' { 0 } else { val(c)? } << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ recovery (§5.3)

pub struct RecoveryIdentity {
    pub words: String,
    pub dsa: SigningKey,
    pub kem: KemKey,
}

pub fn recovery_from_entropy(entropy: &[u8; 32]) -> RecoveryIdentity {
    let dsa_seed = crypto::kdf(ctx::RECOVERY_DSA, entropy);
    let mut kem_seed = [0u8; 64];
    kem_seed[..32].copy_from_slice(&crypto::kdf(ctx::RECOVERY_KEM_D, entropy));
    kem_seed[32..].copy_from_slice(&crypto::kdf(ctx::RECOVERY_KEM_Z, entropy));
    RecoveryIdentity { words: entropy_to_words(entropy), dsa: SigningKey::from_seed(dsa_seed), kem: KemKey::from_seed(kem_seed) }
}

pub fn generate_recovery() -> RecoveryIdentity {
    recovery_from_entropy(&crypto::random())
}

pub fn recovery_from_words(words: &str) -> Result<RecoveryIdentity> {
    let e = words_to_entropy(words, 24)?;
    Ok(recovery_from_entropy(&e.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq(n: usize, start: u8) -> Vec<u8> {
        (0..n).map(|i| start.wrapping_add(i as u8)).collect()
    }

    fn vector_payload() -> InvitePayload {
        // /ip4/192.0.2.1/udp/4001/quic-v1
        let addr = vec![0x04, 192, 0, 2, 1, 0x91, 0x02, 0x0f, 0xa1, 0xcc, 0x03];
        InvitePayload {
            room_id: seq(32, 0xc0).try_into().unwrap(),
            room_name: Some("Test room".into()),
            role: Role::Writer,
            invite_entry: seq(32, 0xa0).try_into().unwrap(),
            invite_depth: 5,
            invite_seed: seq(32, 0xb0).try_into().unwrap(),
            inviter: SigningKey::from_seed(seq(32, 0).try_into().unwrap()).member_id(),
            epoch_id: seq(32, 0xd0).try_into().unwrap(),
            swarm_key: seq(32, 0x10).try_into().unwrap(),
            bootstrap: Bootstrap { peers: vec![BootPeer { peer_id: seq(38, 0), addrs: vec![addr] }], ..Default::default() },
            created_at: 1_766_448_000_000,
            expires_at: 1_769_040_000_000,
        }
    }

    #[test]
    fn vector_b8_invite_file() {
        let p = vector_payload();
        let entropy: [u8; 16] = seq(16, 0).try_into().unwrap();
        assert_eq!(entropy_to_words(&entropy), "abandon amount liar amount expire adjust cage candy arch gather drum buyer");
        let file = seal_invite_with(
            &p,
            &entropy,
            &seq(16, 0x80).try_into().unwrap(),
            &seq(24, 0x40).try_into().unwrap(),
            &Argon2Params::default(),
        )
        .unwrap();
        assert_eq!(file.len(), 383);
        assert_eq!(hex::encode(crypto::h(&file)), "a88dad9e8b79be334663f6700b805474fc884562942076c4e922bdb0bd90bb4b");
        let words = entropy_to_words(&entropy);
        assert_eq!(open_invite(&file, &words).unwrap(), p);
        assert_eq!(open_invite(armor(&file).as_bytes(), &words.to_uppercase()).unwrap(), p);
        assert!(open_invite(&file, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").is_err());
    }

    #[test]
    fn vector_b9_recovery() {
        let r = recovery_from_entropy(&seq(32, 0x55).try_into().unwrap());
        assert_eq!(hex::encode(r.dsa.member_id()), "7720a8c15a659b5a610b2e71a3cae0b3214db043fd9da87b767b46efbf19f171");
        assert_eq!(recovery_from_words(&r.words).unwrap().dsa.member_id(), r.dsa.member_id());
    }
}
