//! Verified blob transfer with Bao, 16 KiB chunk groups (spec §10.5.1).

use crate::msg::GroupRange;
use bao_tree::io::outboard::PreOrderMemOutboard;
use bao_tree::io::sync::{decode_ranges, encode_ranges_validated};
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use cohort_proto::types::BlobId;

pub const GROUP: u64 = 16 * 1024;
/// Groups per `get` (256 KiB, Appendix A.7).
pub const MAX_GROUPS: u64 = 16;
/// Largest blob we accept: a max-size chunk (16 MiB room maximum) with padding.
pub const MAX_BLOB: u64 = 20 * 1024 * 1024;

fn block_size() -> BlockSize {
    BlockSize::from_chunk_log(4)
}

pub fn group_count(size: u64) -> u64 {
    size.div_ceil(GROUP).max(1)
}

fn chunk_range(tree: &BaoTree, (s, e): GroupRange) -> ChunkRanges {
    let end = (e * 16).min(tree.chunks().0.max(1));
    ChunkRanges::from(ChunkNum(s * 16)..ChunkNum(end))
}

/// Encode a verified slice for one contiguous group range.
pub fn encode(blob: &[u8], range: GroupRange) -> Option<Vec<u8>> {
    let ob = PreOrderMemOutboard::create(blob, block_size());
    let mut out = Vec::new();
    encode_ranges_validated(blob, &ob, &chunk_range(&ob.tree, range), &mut out).ok()?;
    Some(out)
}

/// Receives verified ranges of one blob.
pub struct Assembler {
    pub id: BlobId,
    pub size: u64,
    data: Vec<u8>,
    ob: PreOrderMemOutboard,
    have: Vec<bool>,
}

impl Assembler {
    pub fn new(id: BlobId, size: u64) -> Option<Assembler> {
        if size == 0 || size > MAX_BLOB {
            return None;
        }
        let tree = BaoTree::new(size, block_size());
        let ob = PreOrderMemOutboard { root: blake3::Hash::from(id), tree, data: vec![0u8; tree.outboard_size() as usize] };
        Some(Assembler { id, size, data: Vec::with_capacity(size as usize), ob, have: vec![false; group_count(size) as usize] })
    }

    /// The next range to request, at most [`MAX_GROUPS`] groups.
    pub fn next_range(&self) -> Option<GroupRange> {
        let s = self.have.iter().position(|h| !h)? as u64;
        let mut e = s;
        while e < self.have.len() as u64 && !self.have[e as usize] && e - s < MAX_GROUPS {
            e += 1;
        }
        Some((s, e))
    }

    /// Verify and store a slice. Any failure means the peer sent bad data.
    pub fn add(&mut self, range: GroupRange, slice: &[u8]) -> bool {
        if range.1 > self.have.len() as u64 || range.0 >= range.1 {
            return false;
        }
        let cr = chunk_range(&self.ob.tree, range);
        if decode_ranges(slice, &cr, &mut self.data, &mut self.ob).is_err() {
            return false;
        }
        for g in range.0..range.1 {
            self.have[g as usize] = true;
        }
        true
    }

    pub fn is_complete(&self) -> bool {
        self.have.iter().all(|h| *h)
    }

    /// The complete, verified blob.
    pub fn finish(mut self) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        self.data.truncate(self.size as usize);
        (blake3::hash(&self.data).as_bytes() == &self.id).then_some(self.data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_in_ranges() {
        for size in [4096usize, 16 * 1024, 16 * 1024 + 1, 300_000, 1_100_000] {
            let blob: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
            let id = *blake3::hash(&blob).as_bytes();
            let mut a = Assembler::new(id, size as u64).unwrap();
            let mut rounds = 0;
            while let Some(r) = a.next_range() {
                let slice = encode(&blob, r).unwrap();
                assert!(a.add(r, &slice), "size {size} range {r:?}");
                rounds += 1;
            }
            assert_eq!(rounds as u64, group_count(size as u64).div_ceil(MAX_GROUPS));
            assert_eq!(a.finish().unwrap(), blob);
        }
    }

    #[test]
    fn tampered_slice_rejected() {
        let blob = vec![1u8; 100_000];
        let id = *blake3::hash(&blob).as_bytes();
        let mut a = Assembler::new(id, blob.len() as u64).unwrap();
        let r = a.next_range().unwrap();
        let mut slice = encode(&blob, r).unwrap();
        let n = slice.len();
        slice[n - 1] ^= 1;
        assert!(!a.add(r, &slice));
        // Wrong claimed size: the root commits to the length.
        let mut b = Assembler::new(id, blob.len() as u64 + 1).unwrap();
        let r = b.next_range().unwrap();
        assert!(!b.add(r, &encode(&blob, r).unwrap()));
    }
}
