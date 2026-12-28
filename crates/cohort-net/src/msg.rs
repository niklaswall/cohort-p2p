//! Messages carried in records (spec Appendix A.7).

use cohort_proto::cbor::{self, as_array, as_bytes, as_fixed, as_u64, b, bytes_arr, u, MapBuilder, MapView, Value};
use cohort_proto::error::{Error, Result};
use cohort_proto::peer::{self, SignedPeerRecord};
use cohort_proto::types::{BlobId, EntryId};

/// Half-open range of 16 KiB chunk groups.
pub type GroupRange = (u64, u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg {
    Heads { heads: Vec<EntryId>, max_depth: u64, count: u64 },
    GetEntries(Vec<EntryId>),
    Entries(Vec<Vec<u8>>),
    GetRange { from_depth: u64, limit: u64 },
    /// Signed peer records (§10.6), at most 256. Malformed items are dropped.
    PeerRecords(Vec<SignedPeerRecord>),
    Get { blob: BlobId, ranges: Vec<GroupRange> },
    Data { blob: BlobId, ranges: Vec<GroupRange>, slice: Vec<u8>, size: u64 },
    NotFound(BlobId),
    /// A message type this implementation does not handle (ignored).
    Other(u64),
}

fn ranges_to(r: &[GroupRange]) -> Value {
    cbor::arr(r.iter().map(|(s, e)| cbor::arr(vec![u(*s), u(*e)])).collect())
}

fn ranges_from(v: &Value) -> Result<Vec<GroupRange>> {
    as_array(v)?
        .iter()
        .map(|p| {
            let p = as_array(p)?;
            if p.len() != 2 {
                return Err(Error::decode("group-range must have 2 items"));
            }
            let (s, e) = (as_u64(&p[0])?, as_u64(&p[1])?);
            if s >= e {
                return Err(Error::decode("empty group range"));
            }
            Ok((s, e))
        })
        .collect()
}

impl Msg {
    pub fn encode(&self) -> Vec<u8> {
        let v = match self {
            Msg::Heads { heads, max_depth, count } => {
                MapBuilder::new().put(0, u(0)).put(1, bytes_arr(heads)).put(2, u(*max_depth)).put(3, u(*count)).build()
            }
            Msg::GetEntries(ids) => MapBuilder::new().put(0, u(1)).put(1, bytes_arr(ids)).build(),
            Msg::Entries(es) => MapBuilder::new().put(0, u(2)).put(1, cbor::arr(es.iter().map(|e| b(e)).collect())).build(),
            Msg::GetRange { from_depth, limit } => MapBuilder::new().put(0, u(3)).put(1, u(*from_depth)).put(2, u(*limit)).build(),
            Msg::PeerRecords(r) => MapBuilder::new().put(0, u(4)).put(1, peer::list_value(r)).build(),
            Msg::Get { blob, ranges } => MapBuilder::new().put(0, u(20)).put(1, b(blob)).put(2, ranges_to(ranges)).build(),
            Msg::Data { blob, ranges, slice, size } => MapBuilder::new()
                .put(0, u(21))
                .put(1, b(blob))
                .put(2, ranges_to(ranges))
                .put(3, b(slice))
                .put(4, u(*size))
                .build(),
            Msg::NotFound(blob) => MapBuilder::new().put(0, u(22)).put(1, b(blob)).build(),
            Msg::Other(t) => MapBuilder::new().put(0, u(*t)).build(),
        };
        cbor::encode(&v)
    }

    pub fn decode(bytes: &[u8]) -> Result<Msg> {
        let v = cbor::decode(bytes)?;
        let t = as_u64(MapView::new(&v, &(0..16).collect::<Vec<_>>())?.req(0)?)?;
        Ok(match t {
            0 => {
                let m = MapView::new(&v, &[0, 1, 2, 3])?;
                Msg::Heads { heads: m.fixed_list(1)?, max_depth: m.u64(2)?, count: m.u64(3)? }
            }
            1 => {
                let ids: Vec<EntryId> = MapView::new(&v, &[0, 1])?.fixed_list(1)?;
                if ids.len() > 256 {
                    return Err(Error::decode("too many ids"));
                }
                Msg::GetEntries(ids)
            }
            2 => Msg::Entries(
                MapView::new(&v, &[0, 1])?.array(1)?.iter().map(|e| as_bytes(e).map(<[u8]>::to_vec)).collect::<Result<_>>()?,
            ),
            3 => {
                let m = MapView::new(&v, &[0, 1, 2])?;
                Msg::GetRange { from_depth: m.u64(1)?, limit: m.u64(2)?.min(1024) }
            }
            4 => {
                let items = MapView::new(&v, &[0, 1])?.array(1)?;
                if items.len() > 256 {
                    return Err(Error::decode("too many peer records"));
                }
                Msg::PeerRecords(peer::decode_list(items))
            }
            20 => {
                let m = MapView::new(&v, &[0, 1, 2])?;
                Msg::Get { blob: m.fixed(1)?, ranges: ranges_from(m.req(2)?)? }
            }
            21 => {
                let m = MapView::new(&v, &[0, 1, 2, 3, 4])?;
                Msg::Data { blob: m.fixed(1)?, ranges: ranges_from(m.req(2)?)?, slice: m.bytes(3)?.to_vec(), size: m.u64(4)? }
            }
            22 => Msg::NotFound(as_fixed(MapView::new(&v, &[0, 1])?.req(1)?)?),
            other => Msg::Other(other),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for m in [
            Msg::Heads { heads: vec![[1; 32], [2; 32]], max_depth: 7, count: 9 },
            Msg::GetEntries(vec![[3; 32]]),
            Msg::Entries(vec![vec![1, 2, 3], vec![]]),
            Msg::GetRange { from_depth: 4, limit: 100 },
            Msg::Get { blob: [5; 32], ranges: vec![(0, 16)] },
            Msg::Data { blob: [5; 32], ranges: vec![(0, 2)], slice: vec![9; 40], size: 20_000 },
            Msg::NotFound([6; 32]),
        ] {
            assert_eq!(Msg::decode(&m.encode()).unwrap(), m);
        }
    }
}
