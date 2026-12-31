use crate::aead::{open, seal, Key32};
use crate::kdf::Argon2Params;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use horizon_core::config::HorizonPaths;
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_core::time::now_unix;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rand_core::{OsRng, RngCore};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyRecord {
    id: String,
    purpose: String,
    version: u32,
    active: bool,
    created_at: i64,
    nonce_b64: String,
    wrapped_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct KeystoreDoc {
    version: u32,
    keys: Vec<KeyRecord>,
}

/// Encrypted key store: every data key is wrapped by a master key with
/// XChaCha20-Poly1305. The master key is read from `HORIZON_MASTER_KEY_B64`
/// (automation/tests) or from a 0600 file in the registry directory.
pub struct KeyStore {
    path: PathBuf,
    master: Key32,
    doc: KeystoreDoc,
}

/// Plain data key plus its identifier, resolved for a specific store.
#[derive(Clone)]
pub struct StoreCrypto {
    pub key_id: String,
    pub key: Key32,
}

impl std::fmt::Debug for StoreCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreCrypto")
            .field("key_id", &self.key_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

pub fn parse_master_key_env() -> Option<Key32> {
    let raw = env::var("HORIZON_MASTER_KEY_B64").ok()?;
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let bytes = B64
        .decode(raw)
        .or_else(|_| hex::decode(raw))
        .ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Key32(arr))
}

fn parse_key_file(raw: &[u8]) -> Result<Key32> {
    // Raw 32-byte keys may legitimately start or end with whitespace bytes, so
    // check the exact length before trying the trimmed text encodings.
    if raw.len() == 32 {
        return Key32::from_slice(raw);
    }
    let trimmed = raw.trim_ascii();
    if trimmed.len() == 32 {
        return Key32::from_slice(trimmed);
    }
    // Accept base64/hex encoded 32-byte keys too.
    if let Ok(bytes) = B64.decode(trimmed) {
        if bytes.len() == 32 {
            return Key32::from_slice(&bytes);
        }
    }
    if let Ok(bytes) = hex::decode(trimmed) {
        if bytes.len() == 32 {
            return Key32::from_slice(&bytes);
        }
    }
    Err(HorizonError::Crypto(format!(
        "invalid master key file (expected 32 raw bytes): {} bytes",
        raw.len()
    )))
}

fn restrict_permissions(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).ctx(path)?;
        }
    }
    Ok(())
}

fn wrap_aad(purpose: &str, version: u32) -> Vec<u8> {
    format!("horizon-keystore:v1:{purpose}:v{version}").into_bytes()
}

impl KeyStore {
    pub fn open(paths: &HorizonPaths) -> Result<Self> {
        Self::open_at(&paths.registry_dir())
    }

    pub fn open_at(registry_dir: &Path) -> Result<Self> {
        fsutil::ensure_private_dir(registry_dir)?;
        let master = Self::load_or_create_master_key_at(registry_dir)?;
        let path = registry_dir.join("keystore.json");
        let doc = if path.exists() {
            let data = fs::read(&path).ctx(&path)?;
            let doc: KeystoreDoc = serde_json::from_slice(&data).map_err(|e| {
                HorizonError::Crypto(format!("corrupted keystore {}: {e}", path.display()))
            })?;
            if doc.version != 1 {
                return Err(HorizonError::Crypto(format!(
                    "unsupported keystore version {}",
                    doc.version
                )));
            }
            doc
        } else {
            KeystoreDoc {
                version: 1,
                keys: Vec::new(),
            }
        };
        let ks = Self { path, master, doc };
        if !ks.path.exists() {
            ks.persist()?;
        }
        Ok(ks)
    }

    fn load_or_create_master_key_at(registry_dir: &Path) -> Result<Key32> {
        if let Some(k) = parse_master_key_env() {
            return Ok(k);
        }
        let file = registry_dir.join("master.key");
        if file.exists() {
            let raw = fs::read(&file).ctx(&file)?;
            let key = parse_key_file(&raw)?;
            restrict_permissions(&file)?;
            return Ok(key);
        }
        fsutil::ensure_private_dir(registry_dir)?;
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        fsutil::write_private_file(&file, &raw)?;
        Ok(Key32(raw))
    }

    fn persist(&self) -> Result<()> {
        let data = serde_json::to_vec_pretty(&self.doc)?;
        fsutil::write_private_file(&self.path, &data)
    }

    pub fn key_ids(&self) -> Vec<String> {
        self.doc.keys.iter().map(|k| k.id.clone()).collect()
    }

    pub fn create_key(&mut self, purpose: &str) -> Result<(String, Key32)> {
        if purpose.is_empty() || purpose.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(HorizonError::InvalidInput(format!(
                "invalid key purpose: {purpose:?}"
            )));
        }
        let version = self
            .doc
            .keys
            .iter()
            .filter(|k| k.purpose == purpose)
            .map(|k| k.version)
            .max()
            .unwrap_or(0)
            + 1;
        for rec in self.doc.keys.iter_mut().filter(|k| k.purpose == purpose) {
            rec.active = false;
        }
        let id = format!("{purpose}:v{version}");
        let key = Key32::generate();
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let aad = wrap_aad(purpose, version);
        let wrapped = seal(&self.master, &nonce, &aad, key.as_bytes())?;
        self.doc.keys.push(KeyRecord {
            id: id.clone(),
            purpose: purpose.to_string(),
            version,
            active: true,
            created_at: now_unix(),
            nonce_b64: B64.encode(nonce),
            wrapped_b64: B64.encode(wrapped),
        });
        self.persist()?;
        Ok((id, key))
    }

    pub fn active_key(&self, purpose: &str) -> Result<Option<(String, Key32)>> {
        let Some(rec) = self
            .doc
            .keys
            .iter()
            .find(|k| k.purpose == purpose && k.active)
        else {
            return Ok(None);
        };
        Ok(Some((rec.id.clone(), self.unwrap(rec)?)))
    }

    pub fn ensure_active_key(&mut self, purpose: &str) -> Result<(String, Key32)> {
        if let Some(found) = self.active_key(purpose)? {
            return Ok(found);
        }
        self.create_key(purpose)
    }

    pub fn get_key(&self, key_id: &str) -> Result<Key32> {
        let rec = self
            .doc
            .keys
            .iter()
            .find(|k| k.id == key_id)
            .ok_or_else(|| HorizonError::Crypto(format!("unknown key id: {key_id}")))?;
        self.unwrap(rec)
    }

    pub fn rotate(&mut self, purpose: &str) -> Result<(String, Key32)> {
        self.create_key(purpose)
    }

    fn unwrap(&self, rec: &KeyRecord) -> Result<Key32> {
        let nonce_vec = B64
            .decode(&rec.nonce_b64)
            .map_err(|e| HorizonError::Crypto(format!("invalid keystore nonce: {e}")))?;
        let nonce: [u8; 24] = nonce_vec
            .try_into()
            .map_err(|_| HorizonError::Crypto("invalid keystore nonce length".into()))?;
        let wrapped = B64
            .decode(&rec.wrapped_b64)
            .map_err(|e| HorizonError::Crypto(format!("invalid wrapped key: {e}")))?;
        let aad = wrap_aad(&rec.purpose, rec.version);
        let raw = open(&self.master, &nonce, &aad, &wrapped).map_err(|_| {
            HorizonError::Crypto(format!(
                "failed to unwrap key {} (wrong master key or tampered keystore)",
                rec.id
            ))
        })?;
        Key32::from_slice(&raw)
    }

    /// Resolve the key for a store, creating it on first use.
    pub fn store_crypto(&mut self, purpose: &str, key_id: Option<&str>) -> Result<StoreCrypto> {
        match key_id {
            Some(id) => Ok(StoreCrypto {
                key_id: id.to_string(),
                key: self.get_key(id)?,
            }),
            None => {
                let (id, key) = self.ensure_active_key(purpose)?;
                Ok(StoreCrypto {
                    key_id: id,
                    key,
                })
            }
        }
    }

    pub fn parse_key_version(id: &str) -> Option<u32> {
        id.rsplit_once(":v").and_then(|(_, v)| v.parse().ok())
    }

    /// Export metadata about keys without exposing secrets (for `horizon doctor`).
    pub fn describe(&self) -> Vec<(String, String, u32, bool)> {
        self.doc
            .keys
            .iter()
            .map(|k| (k.id.clone(), k.purpose.clone(), k.version, k.active))
            .collect()
    }
}

/// Hash a password into a verifier string. Used for optional password wrapping of exports.
pub fn derive_password_key(password: &str, salt: &[u8], params: &Argon2Params) -> Result<Key32> {
    crate::kdf::derive_key(password.as_bytes(), salt, params)
}

/// Serialize a map of key metadata for debugging.
pub fn keystore_summary(ks: &KeyStore) -> BTreeMap<String, String> {
    ks.describe()
        .into_iter()
        .map(|(id, purpose, version, active)| {
            (
                id,
                format!("purpose={purpose} version={version} active={active}"),
            )
        })
        .collect()
}
