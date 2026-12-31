use crate::version::VersionJson;
use horizon_core::error::{HorizonError, Result};
use horizon_crypto::hash::sha1_hex;
use horizon_downloader::Downloader;
use serde::{Deserialize, Serialize};

pub const MOJANG_MANIFEST_URL: &str = "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatestVersions {
    pub release: String,
    pub snapshot: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionEntry {
    pub id: String,
    #[serde(rename = "type")]
    pub version_type: String,
    pub url: String,
    pub time: String,
    #[serde(rename = "releaseTime")]
    pub release_time: String,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default, rename = "complianceLevel")]
    pub compliance_level: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionManifest {
    pub latest: LatestVersions,
    pub versions: Vec<VersionEntry>,
}

pub fn manifest_url() -> String {
    std::env::var("HORIZON_MOJANG_MANIFEST_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| MOJANG_MANIFEST_URL.to_string())
}

pub async fn fetch_manifest(dl: &Downloader, refresh: bool) -> Result<VersionManifest> {
    let key = "mojang-version-manifest-v2";
    let url = manifest_url();
    let bytes = if refresh {
        dl.refresh_bytes_cached(&url, key).await?
    } else {
        dl.get_bytes_cached(&url, key).await?
    };
    serde_json::from_slice(&bytes)
        .map_err(|e| HorizonError::Network(format!("invalid Mojang version manifest: {e}")))
}

/// Resolve a version id or the aliases `latest-release` / `latest-snapshot`.
pub fn resolve_version_entry<'a>(
    manifest: &'a VersionManifest,
    id: &str,
) -> Option<&'a VersionEntry> {
    match id {
        "latest" | "latest-release" | "release" => manifest
            .versions
            .iter()
            .find(|v| v.id == manifest.latest.release),
        "latest-snapshot" | "snapshot" => manifest
            .versions
            .iter()
            .find(|v| v.id == manifest.latest.snapshot),
        other => manifest.versions.iter().find(|v| v.id == other),
    }
}

/// Fetch and verify the version JSON for an entry.
pub async fn fetch_version_json(dl: &Downloader, entry: &VersionEntry) -> Result<VersionJson> {
    let key = format!("mojang-version-{}", sanitize_key(&entry.id));
    let bytes = dl.get_bytes_cached(&entry.url, &key).await?;
    if let Some(expected) = &entry.sha1 {
        let actual = sha1_hex(&bytes);
        if !actual.eq_ignore_ascii_case(expected) {
            // Stale cache or tampered response: retry once unconditionally.
            let bytes2 = dl.refresh_bytes_cached(&entry.url, &key).await?;
            let actual2 = sha1_hex(&bytes2);
            if !actual2.eq_ignore_ascii_case(expected) {
                return Err(HorizonError::Integrity(format!(
                    "version JSON sha1 mismatch for {}: expected {expected}, got {actual2}",
                    entry.id
                )));
            }
            return VersionJson::parse(&bytes2);
        }
    }
    VersionJson::parse(&bytes)
}

pub fn sanitize_key(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
        .collect()
}
