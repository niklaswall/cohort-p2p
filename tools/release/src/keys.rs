//! The release signing keys (D41): one ML-DSA-65 key, and the Ed25519
//! (minisign) key that Tauri's updater requires. Both private keys are in one
//! file, encrypted with a passphrase like the app's keystore:
//! `"COHORTRK" | v=1 | m_cost u32 BE | t_cost u32 BE | p_cost u8 | salt[16] |
//! nonce[24] | XChaCha20-Poly1305(Argon2id(passphrase, salt), nonce,
//! ml_dsa_seed[32] | minisign secret key, aad = header)`.

use crate::Res;
use base64::{engine::general_purpose::STANDARD, Engine};
use cohort_proto::crypto::{self, Argon2Params, SigningKey};
use minisign::{KeyPair, PublicKey, SecretKey};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"COHORTRK";
const HEADER_LEN: usize = 8 + 1 + 4 + 4 + 1 + 16 + 24;
/// Stronger than the app's keystore: rarely used, and worth more to an attacker.
const PARAMS: Argon2Params = Argon2Params { m_cost_kib: 262_144, t_cost: 4, p_cost: 1 };
const MIN_PASSPHRASE: usize = 12;

pub struct Keys {
    pub ml_dsa: SigningKey,
    minisign: SecretKey,
}

impl Keys {
    pub fn generate() -> Res<Keys> {
        Ok(Keys { ml_dsa: SigningKey::generate(), minisign: KeyPair::generate_unencrypted_keypair()?.sk })
    }

    pub fn seal(&self, passphrase: &str) -> Res<Vec<u8>> {
        self.seal_with(passphrase, PARAMS)
    }

    fn seal_with(&self, passphrase: &str, params: Argon2Params) -> Res<Vec<u8>> {
        if passphrase.chars().count() < MIN_PASSPHRASE {
            return Err(format!("the passphrase must have at least {MIN_PASSPHRASE} characters").into());
        }
        let salt: [u8; 16] = crypto::random();
        let nonce: [u8; 24] = crypto::random();
        let mut out = MAGIC.to_vec();
        out.push(1);
        out.extend(params.m_cost_kib.to_be_bytes());
        out.extend(params.t_cost.to_be_bytes());
        out.push(params.p_cost);
        out.extend(salt);
        out.extend(nonce);
        let key = Zeroizing::new(crypto::argon2id(passphrase.as_bytes(), &salt, &params)?);
        let mut secret = Zeroizing::new(self.ml_dsa.seed().to_vec());
        secret.extend(self.minisign.to_bytes());
        let sealed = crypto::aead_seal(&key, &nonce, &secret, &out);
        out.extend(sealed);
        Ok(out)
    }

    pub fn open(raw: &[u8], passphrase: &str) -> Res<Keys> {
        if raw.len() < HEADER_LEN + 16 || &raw[..8] != MAGIC || raw[8] != 1 {
            return Err("this is not a Cohort release key file".into());
        }
        let params = Argon2Params {
            m_cost_kib: u32::from_be_bytes(raw[9..13].try_into()?),
            t_cost: u32::from_be_bytes(raw[13..17].try_into()?),
            p_cost: raw[17],
        };
        let key = Zeroizing::new(crypto::argon2id(passphrase.as_bytes(), &raw[18..34], &params)?);
        let secret = crypto::aead_open(&key, &raw[34..58].try_into()?, &raw[HEADER_LEN..], &raw[..HEADER_LEN])
            .map_err(|_| "wrong passphrase, or the key file is damaged")?;
        let secret = Zeroizing::new(secret);
        let seed: [u8; 32] = secret.get(..32).ok_or("the key file is damaged")?.try_into()?;
        Ok(Keys { ml_dsa: SigningKey::from_seed(seed), minisign: SecretKey::from_bytes(&secret[32..])? })
    }

    /// Hex, as in `cohort-update/keys/ml-dsa-65.pub`.
    pub fn ml_dsa_public(&self) -> String {
        hex::encode(self.ml_dsa.public_key())
    }

    /// The format Tauri expects: base64 of a minisign public key file.
    pub fn minisign_public(&self) -> Res<String> {
        Ok(STANDARD.encode(PublicKey::from_secret_key(&self.minisign)?.to_box()?.into_string()))
    }

    /// Sign a package for Tauri's updater. The version in the trusted comment
    /// is what its `requireSignedVersion` checks.
    pub fn sign_package(&self, file: &str, version: &str, bytes: &[u8]) -> Res<String> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        let comment = format!("timestamp:{now}\tfile:{file}\tversion:{version}");
        let sig = minisign::sign(None, &self.minisign, bytes, Some(&comment), Some("signature from Cohort release key"))?;
        Ok(STANDARD.encode(sig.into_string()))
    }
}

pub fn verify_package(public: &str, signature: &str, bytes: &[u8]) -> Res<()> {
    let text = |s: &str| -> Res<String> { Ok(String::from_utf8(STANDARD.decode(s.trim())?)?) };
    let pk = minisign::PublicKeyBox::from_string(&text(public)?)?.into_public_key()?;
    let sig = minisign::SignatureBox::from_string(&text(signature)?)?;
    Ok(minisign::verify(&pk, &sig, std::io::Cursor::new(bytes), true, false, false)?)
}

/// Ask for a passphrase without showing it.
pub fn ask_passphrase(confirm: bool) -> Res<Zeroizing<String>> {
    if let Ok(p) = std::env::var("COHORT_RELEASE_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    let p = Zeroizing::new(rpassword::prompt_password("Passphrase of the release keys: ")?);
    if confirm && *p != *Zeroizing::new(rpassword::prompt_password("Repeat the passphrase: ")?) {
        return Err("the passphrases differ".into());
    }
    Ok(p)
}

/// Create a private file; never replaces an existing one.
pub fn write_private(path: &Path, data: &[u8]) -> Res<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    f.write_all(data)?;
    Ok(f.sync_all()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_file_and_signatures() {
        let fast = Argon2Params { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        let k = Keys::generate().unwrap();
        assert!(k.seal_with("too short", Argon2Params { ..fast }).is_err());
        let raw = k.seal_with("a long passphrase", fast).unwrap();
        assert!(!raw.windows(32).any(|w| w == k.ml_dsa.seed()));
        assert!(Keys::open(&raw, "another passphrase").is_err());
        let k2 = Keys::open(&raw, "a long passphrase").unwrap();
        assert_eq!(k.ml_dsa_public(), k2.ml_dsa_public());
        assert_eq!(k.minisign_public().unwrap(), k2.minisign_public().unwrap());
        let sig = k2.sign_package("a.exe", "1.2.3", b"data").unwrap();
        verify_package(&k.minisign_public().unwrap(), &sig, b"data").unwrap();
        assert!(verify_package(&k.minisign_public().unwrap(), &sig, b"date").is_err());
    }
}
