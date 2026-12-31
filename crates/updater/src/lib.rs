//! Signed, verified and atomic self-updates.
//!
//! Update manifests are Ed25519-signed envelopes (`horizon-update-v1`) created
//! by `horizon-license-server sign-update-manifest`. The client verifies the
//! signature with the configured update public key, compares versions, downloads
//! the asset for linux/x86_64, verifies its SHA-256 against the signed payload
//! and replaces the running binary atomically (temp file + rename).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_crypto::hash::sha256_file;
use horizon_crypto::sign::{parse_public_key, Keypair, PublicKey};
use horizon_downloader::{validate_url, DownloadSpec, Downloader};
use horizon_storage::ObjectStore;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const ENVELOPE_FORMAT: &str = "horizon-update-v1";
pub const PAYLOAD_FORMAT: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub os: String,
    pub arch: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePayload {
    pub format: u32,
    pub version: String,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub published_at: i64,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub assets: Vec<UpdateAsset>,
}

fn default_channel() -> String {
    "stable".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedUpdateEnvelope {
    pub format: String,
    pub alg: String,
    #[serde(default)]
    pub key_id: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheck {
    pub available: bool,
    pub current_version: String,
    pub latest_version: String,
    pub channel: String,
    pub notes: String,
    pub asset: Option<UpdateAsset>,
    pub reason: String,
}

pub fn make_signed_envelope(keypair: &Keypair, payload: &UpdatePayload) -> Result<SignedUpdateEnvelope> {
    let payload_json = serde_json::to_vec(payload)?;
    let payload_b64 = B64.encode(&payload_json);
    let signature = B64.encode(keypair.sign(payload_b64.as_bytes()));
    Ok(SignedUpdateEnvelope {
        format: ENVELOPE_FORMAT.into(),
        alg: "Ed25519".into(),
        key_id: format!("ed25519:{}", &keypair.public().to_base64()[..12]),
        payload: payload_b64,
        signature,
    })
}

pub fn verify_update_envelope(envelope: &SignedUpdateEnvelope, public_key: &PublicKey) -> Result<UpdatePayload> {
    if envelope.format != ENVELOPE_FORMAT {
        return Err(HorizonError::Security(format!(
            "unsupported update envelope format '{}'",
            envelope.format
        )));
    }
    if envelope.alg != "Ed25519" {
        return Err(HorizonError::Security(format!(
            "unsupported update signature algorithm '{}'",
            envelope.alg
        )));
    }
    public_key
        .verify_base64(envelope.payload.as_bytes(), &envelope.signature)
        .map_err(|_| HorizonError::Security("update manifest signature is invalid".into()))?;
    let payload_bytes = B64
        .decode(&envelope.payload)
        .map_err(|e| HorizonError::Security(format!("invalid update payload encoding: {e}")))?;
    let payload: UpdatePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| HorizonError::Security(format!("invalid update payload JSON: {e}")))?;
    if payload.format != PAYLOAD_FORMAT {
        return Err(HorizonError::Security(format!(
            "unsupported update payload format {}",
            payload.format
        )));
    }
    if payload.version.trim().is_empty() {
        return Err(HorizonError::Security("update payload has an empty version".into()));
    }
    for asset in &payload.assets {
        validate_url(&asset.url)?;
        if asset.sha256.len() != 64 || !asset.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(HorizonError::Security(format!(
                "update asset {} has an invalid sha256",
                asset.url
            )));
        }
    }
    Ok(payload)
}

pub fn configured_update_public_key(config: &horizon_core::config::HorizonConfig) -> Result<PublicKey> {
    if let Ok(env_key) = std::env::var("HORIZON_UPDATE_PUBKEY") {
        if !env_key.trim().is_empty() {
            return parse_public_key(&env_key);
        }
    }
    let raw = config.updates.public_key.as_deref().ok_or_else(|| {
        HorizonError::Security(
            "update public key is not configured (set `updates.public_key` or HORIZON_UPDATE_PUBKEY)"
                .into(),
        )
    })?;
    parse_public_key(raw)
}

pub fn configured_update_url(config: &horizon_core::config::HorizonConfig) -> Result<String> {
    if let Ok(env_url) = std::env::var("HORIZON_UPDATE_URL") {
        if !env_url.trim().is_empty() {
            return Ok(env_url);
        }
    }
    config.updates.manifest_url.clone().filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        HorizonError::Security("update manifest URL is not configured (set `updates.manifest_url` or HORIZON_UPDATE_URL)".into())
    })
}

pub async fn fetch_update_envelope(dl: &Downloader, url: &str) -> Result<SignedUpdateEnvelope> {
    let bytes = dl.get_bytes(url, 2 * 1024 * 1024).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| HorizonError::Network(format!("invalid update envelope JSON: {e}")))
}

pub fn select_asset(payload: &UpdatePayload, os: &str, arch: &str) -> Option<UpdateAsset> {
    payload
        .assets
        .iter()
        .find(|a| a.os == os && a.arch == arch)
        .cloned()
}

pub fn check_update(
    current_version: &str,
    requested_channel: &str,
    payload: &UpdatePayload,
) -> UpdateCheck {
    let mut check = UpdateCheck {
        available: false,
        current_version: current_version.to_string(),
        latest_version: payload.version.clone(),
        channel: payload.channel.clone(),
        notes: payload.notes.clone(),
        asset: select_asset(payload, "linux", std::env::consts::ARCH),
        reason: String::new(),
    };
    if payload.channel != requested_channel {
        check.reason = format!(
            "latest release is on channel '{}', you are tracking '{}'",
            payload.channel, requested_channel
        );
        return check;
    }
    let ord = horizon_mods::version::compare_versions(&payload.version, current_version);
    if ord != Ordering::Greater {
        check.reason = "already up to date".into();
        return check;
    }
    if let Some(min) = &payload.min_version {
        if horizon_mods::version::compare_versions(current_version, min) == Ordering::Less {
            check.reason = format!(
                "this update requires at least version {min} (current {current_version}); update through your package manager or an intermediate release"
            );
            return check;
        }
    }
    if check.asset.is_none() {
        check.reason = format!(
            "no update asset for linux/{} in the signed manifest",
            std::env::consts::ARCH
        );
        return check;
    }
    check.available = true;
    check.reason = "update available".into();
    check
}

/// Download and SHA-256-verify the selected update asset into the object pool.
pub async fn download_update_asset(dl: &Downloader, objects: &ObjectStore, asset: &UpdateAsset) -> Result<PathBuf> {
    let spec = DownloadSpec::new(asset.url.clone())
        .sha256(asset.sha256.clone())
        .size(asset.size);
    let obj = dl.download_to_object(&spec, objects).await?;
    Ok(obj.object_path)
}

/// Atomically replace the current executable with the verified new binary.
/// `HORIZON_UPDATE_TARGET` overrides the target path (used by tests).
pub fn apply_update(new_binary: &Path, expected_sha256: &str) -> Result<PathBuf> {
    let target = if let Ok(t) = std::env::var("HORIZON_UPDATE_TARGET") {
        if !t.trim().is_empty() {
            PathBuf::from(t)
        } else {
            std::env::current_exe().map_err(|e| HorizonError::Process(format!("cannot determine current executable: {e}")))?
        }
    } else {
        std::env::current_exe().map_err(|e| HorizonError::Process(format!("cannot determine current executable: {e}")))?
    };
    let actual = sha256_file(new_binary)?;
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(HorizonError::Integrity(format!(
            "update binary sha256 mismatch: expected {expected_sha256}, got {actual}"
        )));
    }
    let parent = target
        .parent()
        .ok_or_else(|| HorizonError::InvalidInput("update target has no parent directory".into()))?;
    let tmp = parent.join(format!(
        ".{}.horizon-update-{}-{}",
        target.file_name().and_then(|s| s.to_str()).unwrap_or("horizon"),
        std::process::id(),
        horizon_core::time::now_millis()
    ));
    let copy_result = (|| -> Result<()> {
        let mut input = File::open(new_binary).ctx(new_binary)?;
        let mut output = File::create(&tmp).ctx(&tmp)?;
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = input.read(&mut buf).ctx(new_binary)?;
            if n == 0 {
                break;
            }
            use sha2::Digest;
            hasher.update(&buf[..n]);
            output.write_all(&buf[..n]).ctx(&tmp)?;
        }
        output.sync_all().ctx(&tmp)?;
        use sha2::Digest;
        let copied = hex::encode(hasher.finalize());
        if !copied.eq_ignore_ascii_case(expected_sha256) {
            let _ = fs::remove_file(&tmp);
            return Err(HorizonError::Integrity(
                "copied update binary failed sha256 verification".into(),
            ));
        }
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).ctx(&tmp)?;
        Ok(())
    })();
    if let Err(e) = copy_result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(HorizonError::Process(format!(
            "cannot replace {}: {e} (is the installation directory writable? package-managed installs should update through the package manager)",
            target.display()
        )));
    }
    let _ = fsutil::sync_dir(parent);
    Ok(target)
}

#[allow(dead_code)]
fn _read_all(path: &Path) -> Result<Vec<u8>> {
    let mut f = File::open(path).ctx(path)?;
    let mut v = Vec::new();
    f.read_to_end(&mut v).ctx(path)?;
    Ok(v)
}
