//! Cryptographic primitives (spec §3).

use crate::error::{Error, Result};
use crate::types::{Id32, MemberId};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, VerifyingKey};
use ml_kem::{ml_kem_768, Decapsulate, KeyExport};
use zeroize::Zeroize;

pub const DSA_PK_LEN: usize = 1952;
pub const DSA_SIG_LEN: usize = 3309;
pub const KEM_EK_LEN: usize = 1184;
pub const KEM_CT_LEN: usize = 1088;

pub mod ctx {
    pub const ENTRY_SIG: &[u8] = b"cohort/1/entry";
    pub const INVITE_ACCEPT: &[u8] = b"cohort/1/invite-accept";
    pub const SESSION: &[u8] = b"cohort/1/session";
    pub const KEY_UPDATE: &[u8] = b"cohort/1/key-update";
    pub const PEER_RECORD: &[u8] = b"cohort/1/peer-record";

    pub const ENTRY_PRIVATE: &str = "cohort/1 entry-private";
    pub const KEY_WRAP: &str = "cohort/1 key-wrap";
    pub const DHT_TOPIC: &str = "cohort/1 dht-topic";
    pub const MEMBER_ID: &[u8] = b"cohort/1 member-id";
    pub const CHUNK_KEY: &[u8] = b"cohort/1 chunk-key";
    pub const INDEX_KEY: &[u8] = b"cohort/1 index-key";
    pub const RECOVERY_DSA: &str = "cohort/1 recovery-dsa";
    pub const RECOVERY_KEM_D: &str = "cohort/1 recovery-kem-d";
    pub const RECOVERY_KEM_Z: &str = "cohort/1 recovery-kem-z";
}

pub fn h(x: &[u8]) -> Id32 {
    *blake3::hash(x).as_bytes()
}
pub fn kdf(context: &str, ikm: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, ikm)
}
pub fn mac(k: &[u8; 32], m: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(k, m).as_bytes()
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random number generator failed");
    b
}

pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 24], pt: &[u8], aad: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(nonce), Payload { msg: pt, aad })
        .expect("XChaCha20-Poly1305 encryption cannot fail")
}

pub fn aead_open(key: &[u8; 32], nonce: &[u8; 24], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| Error::Crypto("authentication failed"))
}

pub fn member_id(dsa_pk: &[u8]) -> MemberId {
    let mut hs = blake3::Hasher::new();
    hs.update(ctx::MEMBER_ID);
    hs.update(dsa_pk);
    *hs.finalize().as_bytes()
}

// ------------------------------------------------------------ ML-DSA-65

/// An ML-DSA-65 signing key, kept as its 32-byte seed.
pub struct SigningKey {
    seed: [u8; 32],
    sk: ExpandedSigningKey<MlDsa65>,
    pk: Vec<u8>,
}

impl SigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk = ExpandedSigningKey::<MlDsa65>::from_seed(&seed.into());
        let pk = sk.verifying_key().encode().to_vec();
        Self { seed, sk, pk }
    }
    pub fn generate() -> Self {
        Self::from_seed(random())
    }
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }
    pub fn member_id(&self) -> MemberId {
        member_id(&self.pk)
    }

    /// Hedged ML-DSA.Sign (FIPS 204 Algorithm 2) with context string `ctx`.
    pub fn sign(&self, msg: &[u8], context: &[u8]) -> Vec<u8> {
        assert!(context.len() <= 255);
        let rnd: [u8; 32] = random();
        // M' = 0 || len(ctx) || ctx || M
        let prefix = [0u8, context.len() as u8];
        let sig = self.sk.sign_internal(&[&prefix, context, msg], &rnd.into());
        sig.encode().to_vec()
    }

    /// Deterministic variant, used only for reproducible test vectors.
    pub fn sign_deterministic(&self, msg: &[u8], context: &[u8]) -> Vec<u8> {
        self.sk
            .sign_deterministic(msg, context)
            .expect("context <= 255 bytes")
            .encode()
            .to_vec()
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

pub fn verify(pk: &[u8], msg: &[u8], context: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_enc) = EncodedVerifyingKey::<MlDsa65>::try_from(pk) else {
        return false;
    };
    let Ok(sig_enc) = EncodedSignature::<MlDsa65>::try_from(sig) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&sig_enc) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&pk_enc).verify_with_context(msg, context, &sig)
}

// ------------------------------------------------------------ ML-KEM-768

/// An ML-KEM-768 decapsulation key, kept as its 64-byte seed.
pub struct KemKey {
    seed: [u8; 64],
    dk: ml_kem_768::DecapsulationKey,
    ek: Vec<u8>,
}

impl KemKey {
    pub fn from_seed(seed: [u8; 64]) -> Self {
        let dk = ml_kem_768::DecapsulationKey::from_seed(seed.into());
        let ek = dk.encapsulation_key().to_bytes().to_vec();
        Self { seed, dk, ek }
    }
    pub fn generate() -> Self {
        Self::from_seed(random())
    }
    pub fn seed(&self) -> &[u8; 64] {
        &self.seed
    }
    pub fn encapsulation_key(&self) -> &[u8] {
        &self.ek
    }
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32]> {
        let ct = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(ct)
            .map_err(|_| Error::Crypto("bad ML-KEM ciphertext length"))?;
        Ok(self.dk.decapsulate(&ct).into())
    }
}

impl Drop for KemKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// ML-KEM-768.Encaps with fresh randomness. Returns (ciphertext, shared secret).
pub fn encapsulate(ek: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    encapsulate_with(ek, &random())
}

/// Encaps with caller-provided randomness `m` (FIPS 203 Encaps_internal). Tests only.
pub fn encapsulate_with(ek: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32])> {
    let key = ml_kem::Key::<ml_kem_768::EncapsulationKey>::try_from(ek)
        .map_err(|_| Error::Crypto("bad ML-KEM key length"))?;
    let ek = ml_kem_768::EncapsulationKey::new(&key).map_err(|_| Error::Crypto("invalid ML-KEM key"))?;
    let (ct, ss) = ek.encapsulate_deterministic(&(*m).into());
    Ok((ct.to_vec(), ss.into()))
}

// ------------------------------------------------------------ padding (§8.2.1)

pub fn padme(l: u64) -> u64 {
    if l <= 2 {
        return l;
    }
    let e = 63 - l.leading_zeros() as u64;
    let s = (63 - e.leading_zeros() as u64) + 1;
    let mask = (1u64 << (e - s)) - 1;
    (l + mask) & !mask
}

pub fn padded_len(l: u64) -> u64 {
    padme(l).max(4096)
}

pub fn pad(x: &[u8]) -> Vec<u8> {
    let target = padded_len(x.len() as u64 + 1) as usize;
    let mut v = Vec::with_capacity(target);
    v.extend_from_slice(x);
    v.push(0x80);
    v.resize(target, 0);
    v
}

pub fn unpad(mut x: Vec<u8>) -> Result<Vec<u8>> {
    let end = x
        .iter()
        .rposition(|&c| c != 0)
        .ok_or_else(|| Error::decode("padding marker missing"))?;
    if x[end] != 0x80 {
        return Err(Error::decode("bad padding marker"));
    }
    x.truncate(end);
    Ok(x)
}

// ------------------------------------------------------------ Argon2id

pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u8,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self { m_cost_kib: 65_536, t_cost: 3, p_cost: 1 }
    }
}

pub fn argon2id(password: &[u8], salt: &[u8], p: &Argon2Params) -> Result<[u8; 32]> {
    // Guard against hostile parameters in files we are asked to open.
    if p.m_cost_kib > 4 * 1024 * 1024 || p.t_cost > 64 || p.p_cost == 0 || p.p_cost > 16 {
        return Err(Error::invalid("unreasonable Argon2id parameters"));
    }
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost as u32, Some(32))
        .map_err(|_| Error::invalid("bad Argon2id parameters"))?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut out)
        .map_err(|_| Error::Crypto("argon2id failed"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq(n: usize, start: u8) -> Vec<u8> {
        (0..n).map(|i| start.wrapping_add(i as u8)).collect()
    }

    #[test]
    fn vector_b1_kdf() {
        assert_eq!(
            hex::encode(kdf(ctx::ENTRY_PRIVATE, &seq(32, 0))),
            "01207dbf405023ef3b44deedf5fbab1966257a3016427c28d1065b076110852e"
        );
    }

    #[test]
    fn vector_b2_padding() {
        for (l, p) in [(0u64, 4096u64), (4095, 4096), (4096, 4352), (100_000, 100_352), (4_194_304, 4_325_376)] {
            assert_eq!(padded_len(l + 1), p, "len {l}");
        }
        let x = b"hello".to_vec();
        assert_eq!(unpad(pad(&x)).unwrap(), x);
        let x = vec![0u8; 10]; // plaintext ending in zeros must survive
        assert_eq!(unpad(pad(&x)).unwrap(), x);
    }

    #[test]
    fn vector_b3_identity() {
        let sk = SigningKey::from_seed(seq(32, 0).try_into().unwrap());
        assert_eq!(
            hex::encode(sk.member_id()),
            "3c4ead28797449ec04442d71226fe19c811fac4a72bfdb45f1e0e303f108f751"
        );
        let kem = KemKey::from_seed(seq(64, 0x40).try_into().unwrap());
        assert_eq!(
            hex::encode(h(kem.encapsulation_key())),
            "5965bf9e174adf53b441abdc24cdf49a59e3343f7e9e8162faad570c6ace0c9b"
        );
    }

    #[test]
    fn hedged_signature_verifies() {
        let sk = SigningKey::generate();
        let sig = sk.sign(b"msg", ctx::ENTRY_SIG);
        assert_eq!(sig.len(), DSA_SIG_LEN);
        assert!(verify(sk.public_key(), b"msg", ctx::ENTRY_SIG, &sig));
        assert!(!verify(sk.public_key(), b"msg", ctx::SESSION, &sig));
        assert!(!verify(sk.public_key(), b"other", ctx::ENTRY_SIG, &sig));
    }

    #[test]
    fn kem_roundtrip() {
        let k = KemKey::generate();
        let (ct, ss) = encapsulate(k.encapsulation_key()).unwrap();
        assert_eq!(k.decapsulate(&ct).unwrap(), ss);
    }
}
