//! Blob formats (spec §8, Appendix A.5).

use crate::cbor::{self, arr, b, u, Value};
use crate::crypto::{self, ctx};
use crate::error::{Error, Result};
use crate::tree::ChunkRef;
use crate::types::{BlobId, VersionId};

pub const PREFIX_CHUNK: u8 = 0x01;
pub const PREFIX_INDEX: u8 = 0x02;
pub const PREFIX_LIST: u8 = 0x03;

const AAD_CHUNK: &[u8] = b"cohort/1/blob";
const AAD_INDEX: &[u8] = b"cohort/1/index";

pub fn chunk_key(file_key: &[u8; 32], pt_hash: &[u8; 32]) -> [u8; 32] {
    crypto::mac(file_key, &[ctx::CHUNK_KEY, pt_hash.as_slice()].concat())
}

pub fn index_key(file_key: &[u8; 32], version: &VersionId) -> [u8; 32] {
    crypto::mac(file_key, &[ctx::INDEX_KEY, version.as_slice()].concat())
}

pub struct EncryptedChunk {
    pub blob: Vec<u8>,
    pub chunk_ref: ChunkRef,
}

/// Encrypt one plaintext chunk (§8.2). Deterministic for a given file key.
pub fn encrypt_chunk(file_key: &[u8; 32], plaintext: &[u8]) -> EncryptedChunk {
    let pt_hash = crypto::h(plaintext);
    let key = chunk_key(file_key, &pt_hash);
    let mut blob = Vec::with_capacity(crypto::padded_len(plaintext.len() as u64 + 1) as usize + 17);
    blob.push(PREFIX_CHUNK);
    blob.extend(crypto::aead_seal(&key, &[0u8; 24], &crypto::pad(plaintext), AAD_CHUNK));
    let blob_id = crypto::h(&blob);
    EncryptedChunk { blob, chunk_ref: ChunkRef { blob_id, pt_hash, pt_len: plaintext.len() as u64 } }
}

/// Decrypt a chunk blob and verify it against its `ChunkRef`.
pub fn decrypt_chunk(file_key: &[u8; 32], r: &ChunkRef, blob: &[u8]) -> Result<Vec<u8>> {
    if crypto::h(blob) != r.blob_id {
        return Err(Error::Crypto("blob hash mismatch"));
    }
    if blob.first() != Some(&PREFIX_CHUNK) {
        return Err(Error::decode("not a chunk blob"));
    }
    let key = chunk_key(file_key, &r.pt_hash);
    let pt = crypto::unpad(crypto::aead_open(&key, &[0u8; 24], &blob[1..], AAD_CHUNK)?)?;
    if pt.len() as u64 != r.pt_len || crypto::h(&pt) != r.pt_hash {
        return Err(Error::Crypto("chunk plaintext mismatch"));
    }
    Ok(pt)
}

/// Encrypt an index blob holding a version's chunk list (§8.3).
pub fn encrypt_index(file_key: &[u8; 32], version: &VersionId, chunks: &[ChunkRef]) -> (BlobId, Vec<u8>) {
    let key = index_key(file_key, version);
    let nonce: [u8; 24] = crypto::random();
    let pt = cbor::encode(&arr(chunks.iter().map(ChunkRef::to_value).collect()));
    let mut blob = vec![PREFIX_INDEX];
    blob.extend_from_slice(&nonce);
    blob.extend(crypto::aead_seal(&key, &nonce, &crypto::pad(&pt), AAD_INDEX));
    (crypto::h(&blob), blob)
}

pub fn decrypt_index(file_key: &[u8; 32], version: &VersionId, blob_id: &BlobId, blob: &[u8]) -> Result<Vec<ChunkRef>> {
    if crypto::h(blob) != *blob_id {
        return Err(Error::Crypto("blob hash mismatch"));
    }
    if blob.len() < 1 + 24 || blob[0] != PREFIX_INDEX {
        return Err(Error::decode("not an index blob"));
    }
    let nonce: [u8; 24] = blob[1..25].try_into().unwrap();
    let pt = crypto::unpad(crypto::aead_open(&index_key(file_key, version), &nonce, &blob[25..], AAD_INDEX)?)?;
    cbor::as_array(&cbor::decode(&pt)?)?.iter().map(ChunkRef::from_value).collect()
}

/// Public list blob of announced blobs (§8.4, prefix 0x03).
pub fn encode_list(adds: &[(BlobId, u64)]) -> (BlobId, Vec<u8>) {
    let v: Value = arr(adds.iter().map(|(id, sz)| arr(vec![b(id), u(*sz)])).collect());
    let mut blob = vec![PREFIX_LIST];
    blob.extend(cbor::encode(&v));
    (crypto::h(&blob), blob)
}

pub fn decode_list(blob_id: &BlobId, blob: &[u8]) -> Result<Vec<(BlobId, u64)>> {
    if crypto::h(blob) != *blob_id {
        return Err(Error::Crypto("blob hash mismatch"));
    }
    if blob.first() != Some(&PREFIX_LIST) {
        return Err(Error::decode("not a list blob"));
    }
    cbor::as_array(&cbor::decode(&blob[1..])?)?
        .iter()
        .map(|e| {
            let p = cbor::as_array(e)?;
            if p.len() != 2 {
                return Err(Error::decode("blob-ann must have 2 items"));
            }
            Ok((cbor::as_fixed(&p[0])?, cbor::as_u64(&p[1])?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq(n: usize, start: u8) -> Vec<u8> {
        (0..n).map(|i| start.wrapping_add(i as u8)).collect()
    }

    #[test]
    fn vector_b6_chunk() {
        let fk: [u8; 32] = seq(32, 0x20).try_into().unwrap();
        let c = encrypt_chunk(&fk, b"The quick brown fox jumps over the lazy dog");
        assert_eq!(c.blob.len(), 4113);
        assert_eq!(hex::encode(c.chunk_ref.blob_id), "9a761165254d65f3c8cf7cf4188d2c1e91758cfacdf753af270e735cde4da678");
        let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let c2 = encrypt_chunk(&fk, &big);
        assert_eq!(hex::encode(c2.chunk_ref.blob_id), "f5d53f06f7ec4acb218430072f5bcb7f3cb091df0b2ca7056170f1ba5b62bc8e");
        assert_eq!(decrypt_chunk(&fk, &c2.chunk_ref, &c2.blob).unwrap(), big);
    }

    #[test]
    fn index_roundtrip() {
        let fk = [7u8; 32];
        let refs = vec![ChunkRef { blob_id: [1; 32], pt_hash: [2; 32], pt_len: 3 }];
        let (id, blob) = encrypt_index(&fk, &[9; 16], &refs);
        assert_eq!(decrypt_index(&fk, &[9; 16], &id, &blob).unwrap(), refs);
        assert!(decrypt_index(&fk, &[8; 16], &id, &blob).is_err());
    }
}
