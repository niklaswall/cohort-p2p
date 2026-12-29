//! Signed release manifests (decision D41).
//!
//! A release has a `latest.json` that Tauri's updater reads. Its packages carry
//! the Ed25519 (minisign) signatures the updater requires. In addition, the
//! field `cohort` holds a manifest with the version, the notes and the hash of
//! every package, signed with ML-DSA-65. The app trusts nothing in
//! `latest.json` that this manifest does not confirm.

use base64::{engine::general_purpose::STANDARD, Engine};
use cohort_proto::crypto::{self, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// ML-DSA context string, so a signature is valid for nothing else.
pub const CONTEXT: &[u8] = b"cohort/1 release-manifest";
/// Name of the update file in a release.
pub const LATEST_JSON: &str = "latest.json";
/// Where installed apps look for the newest release (never a draft or pre-release).
pub const ENDPOINT: &str = "https://github.com/niklaswall/cohort-p2p/releases/latest/download/latest.json";
pub const RELEASES_URL: &str = "https://github.com/niklaswall/cohort-p2p/releases";

/// Public keys of official releases, written by `tools/release.sh keygen`.
/// Empty until the keys exist; updates are then turned off.
pub const ML_DSA_PUB: &str = include_str!("../keys/ml-dsa-65.pub");
pub const MINISIGN_PUB: &str = include_str!("../keys/minisign.pub");

/// Whether this build knows the release keys.
pub fn configured() -> bool {
    !ML_DSA_PUB.trim().is_empty() && !MINISIGN_PUB.trim().is_empty()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub size: u64,
    /// BLAKE3, hex.
    pub blake3: String,
}

impl Package {
    pub fn of(bytes: &[u8]) -> Self {
        Self { size: bytes.len() as u64, blake3: blake3::hash(bytes).to_hex().to_string() }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Format version, 1.
    pub format: u32,
    pub version: String,
    pub notes: String,
    /// All packages of the release by file name.
    pub files: BTreeMap<String, Package>,
    /// Updater target (`windows-x86_64-nsis`, …) to file name.
    pub platforms: BTreeMap<String, String>,
}

/// The `cohort` field of `latest.json`. The manifest is kept as the exact
/// bytes that were signed.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Signed {
    /// Base64 of the manifest's JSON.
    pub manifest: String,
    /// Base64 of the ML-DSA-65 signature over that JSON.
    pub signature: String,
}

impl Manifest {
    pub fn sign(&self, key: &SigningKey) -> Signed {
        let json = serde_json::to_vec(self).expect("manifest is serializable");
        Signed { signature: STANDARD.encode(key.sign(&json, CONTEXT)), manifest: STANDARD.encode(json) }
    }

    /// Check `bytes` against the package for `target`.
    pub fn check_package(&self, target: &str, bytes: &[u8]) -> Result<(), String> {
        let name = self.platforms.get(target).ok_or_else(|| format!("the release has no package for {target}"))?;
        let expected = self.files.get(name).ok_or("the release manifest is incomplete")?;
        if *expected != Package::of(bytes) {
            return Err("the downloaded package does not match the signed release".into());
        }
        Ok(())
    }
}

/// Decode a public key file (hex).
pub fn parse_public_key(hex_key: &str) -> Result<Vec<u8>, String> {
    let pk = hex::decode(hex_key.trim()).map_err(|_| "invalid release key")?;
    if pk.len() != crypto::DSA_PK_LEN {
        return Err("invalid release key".into());
    }
    Ok(pk)
}

/// Verify the signed manifest inside a parsed `latest.json`.
pub fn verify_latest(latest: &serde_json::Value, ml_dsa_pub: &str) -> Result<Manifest, String> {
    let bad = |_| "the release has no valid Cohort signature".to_string();
    let field = latest.get("cohort").ok_or("the release has no Cohort signature")?;
    let signed: Signed = serde_json::from_value(field.clone()).map_err(|e| bad(e.to_string()))?;
    let json = STANDARD.decode(&signed.manifest).map_err(|e| bad(e.to_string()))?;
    let sig = STANDARD.decode(&signed.signature).map_err(|e| bad(e.to_string()))?;
    // Nothing is parsed before the signature is checked.
    if !crypto::verify(&parse_public_key(ml_dsa_pub)?, &json, CONTEXT, &sig) {
        return Err(bad(String::new()));
    }
    let m: Manifest = serde_json::from_slice(&json).map_err(|_| "the release manifest cannot be read")?;
    if m.format != 1 {
        return Err("the release manifest needs a newer version of Cohort".into());
    }
    if latest.get("version").and_then(|v| v.as_str()) != Some(m.version.as_str()) {
        return Err("the release announces another version than it was signed for".into());
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manifest(pkg: &[u8]) -> Manifest {
        Manifest {
            format: 1,
            version: "1.2.3".into(),
            notes: "Fixes".into(),
            files: [("a.exe".to_string(), Package::of(pkg))].into(),
            platforms: [("windows-x86_64-nsis".to_string(), "a.exe".to_string())].into(),
        }
    }

    #[test]
    fn signed_manifest() {
        let key = SigningKey::generate();
        let pk = hex::encode(key.public_key());
        let m = manifest(b"package");
        let latest = json!({ "version": "1.2.3", "cohort": m.sign(&key) });
        assert_eq!(verify_latest(&latest, &pk).unwrap(), m);
        m.check_package("windows-x86_64-nsis", b"package").unwrap();
        assert!(m.check_package("windows-x86_64-nsis", b"packagf").is_err());
        assert!(m.check_package("linux-x86_64-appimage", b"package").is_err());
    }

    #[test]
    fn forgeries_are_rejected() {
        let key = SigningKey::generate();
        let pk = hex::encode(key.public_key());
        let good = manifest(b"package").sign(&key);
        // Another key, a missing signature, a changed manifest, another version.
        let other = manifest(b"package").sign(&SigningKey::generate());
        assert!(verify_latest(&json!({ "version": "1.2.3", "cohort": other }), &pk).is_err());
        assert!(verify_latest(&json!({ "version": "1.2.3" }), &pk).is_err());
        let mixed = Signed { manifest: manifest(b"malware").sign(&key).manifest, signature: good.signature.clone() };
        assert!(verify_latest(&json!({ "version": "1.2.3", "cohort": mixed }), &pk).is_err());
        assert!(verify_latest(&json!({ "version": "9.0.0", "cohort": good }), &pk).is_err());
        // The right key, but signed for another purpose.
        let json = serde_json::to_vec(&manifest(b"package")).unwrap();
        let wrong = Signed { signature: STANDARD.encode(key.sign(&json, b"cohort/1 entry")), manifest: STANDARD.encode(json) };
        assert!(verify_latest(&json!({ "version": "1.2.3", "cohort": wrong }), &pk).is_err());
        assert!(verify_latest(&json!({ "version": "1.2.3", "cohort": good }), "").is_err());
    }
}
