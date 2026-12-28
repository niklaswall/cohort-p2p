//! Signed peer records (spec §10.6, A.7 `signed-peer-record`).

use crate::cbor::{self, as_bytes, b, u, MapBuilder, MapView, Value};
use crate::crypto::{self, ctx, SigningKey};
use crate::error::{Error, Result};
use crate::types::MemberId;

/// At most this many addresses per record, each at most `MAX_ADDR_LEN` bytes.
pub const MAX_ADDRS: usize = 16;
pub const MAX_ADDR_LEN: usize = 256;
/// libp2p peer IDs are multihashes, well below this.
pub const MAX_PEER_ID_LEN: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    pub member_id: MemberId,
    pub peer_id: Vec<u8>,
    pub addrs: Vec<Vec<u8>>,
    pub issued_at: u64,
}

impl PeerRecord {
    pub fn to_value(&self) -> Value {
        MapBuilder::new()
            .put(0, b(&self.member_id))
            .put(1, b(&self.peer_id))
            .put(2, cbor::bytes_arr(&self.addrs))
            .put(3, u(self.issued_at))
            .build()
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = MapView::new(v, &[0, 1, 2, 3])?;
        let peer_id = m.bytes(1)?.to_vec();
        let addrs: Vec<Vec<u8>> = m.array(2)?.iter().map(|a| as_bytes(a).map(<[u8]>::to_vec)).collect::<Result<_>>()?;
        if peer_id.is_empty() || peer_id.len() > MAX_PEER_ID_LEN {
            return Err(Error::decode("bad peer id"));
        }
        if addrs.is_empty() || addrs.len() > MAX_ADDRS || addrs.iter().any(|a| a.is_empty() || a.len() > MAX_ADDR_LEN) {
            return Err(Error::decode("bad multiaddr list"));
        }
        Ok(PeerRecord { member_id: m.fixed(0)?, peer_id, addrs, issued_at: m.u64(3)? })
    }

    /// Sign with the member's current ML-DSA key (ctx `cohort/1/peer-record`).
    pub fn sign(&self, key: &SigningKey) -> SignedPeerRecord {
        let body = cbor::encode(&self.to_value());
        let sig = key.sign(&body, ctx::PEER_RECORD);
        SignedPeerRecord { record: self.clone(), sig }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPeerRecord {
    pub record: PeerRecord,
    pub sig: Vec<u8>,
}

impl SignedPeerRecord {
    pub fn to_value(&self) -> Value {
        MapBuilder::new().put(0, self.record.to_value()).put(1, b(&self.sig)).build()
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&self.to_value())
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = MapView::new(v, &[0, 1])?;
        let sig = m.bytes(1)?.to_vec();
        if sig.len() != crypto::DSA_SIG_LEN {
            return Err(Error::decode("bad signature length"));
        }
        Ok(SignedPeerRecord { record: PeerRecord::from_value(m.req(0)?)?, sig })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let v = cbor::decode(bytes)?;
        Self::from_value(&v)
    }

    /// Check the signature against the member's current ML-DSA key.
    pub fn verify(&self, dsa_pk: &[u8]) -> bool {
        crypto::member_id(dsa_pk) == self.record.member_id
            && crypto::verify(dsa_pk, &cbor::encode(&self.record.to_value()), ctx::PEER_RECORD, &self.sig)
    }
}

/// Decode a `peer-records` list, skipping malformed items.
pub fn decode_list(items: &[Value]) -> Vec<SignedPeerRecord> {
    items.iter().filter_map(|v| SignedPeerRecord::from_value(v).ok()).collect()
}

/// Encode signed records as array items.
pub fn list_value(recs: &[SignedPeerRecord]) -> Value {
    cbor::arr(recs.iter().map(SignedPeerRecord::to_value).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let k = SigningKey::from_seed([7; 32]);
        let other = SigningKey::from_seed([8; 32]);
        let r = PeerRecord {
            member_id: k.member_id(),
            peer_id: vec![0, 36, 8, 1],
            addrs: vec![vec![4, 127, 0, 0, 1], vec![41]],
            issued_at: 1_700_000_000_000,
        };
        let s = r.sign(&k);
        let d = SignedPeerRecord::decode(&s.encode()).unwrap();
        assert_eq!(d, s);
        assert!(d.verify(k.public_key()));
        assert!(!d.verify(other.public_key()));
        let mut t = d.clone();
        t.record.issued_at += 1;
        assert!(!t.verify(k.public_key()));
        let mut empty = r.clone();
        empty.addrs.clear();
        assert!(SignedPeerRecord::decode(&empty.sign(&k).encode()).is_err());
    }
}
