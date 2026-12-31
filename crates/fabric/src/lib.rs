//! Fabric Loader engine: Fabric Meta API client, loader selection,
//! profile installation and library verification.

use horizon_core::error::{HorizonError, Result};
use horizon_core::fsutil;
use horizon_core::time::now_unix;
use horizon_crypto::hash::sha256_hex;
use horizon_downloader::{DownloadSpec, Downloader};
use horizon_minecraft::maven::{resolve_libraries, LibraryRole};
use horizon_minecraft::{FeatureFlags, FabricProfileJson, OsInfo};
use horizon_registry::{FabricProfileRecord, Registry};
use horizon_storage::ObjectStore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const FABRIC_META_BASE: &str = "https://meta.fabricmc.net";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FabricLoaderVersion {
    pub version: String,
    pub stable: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct LoaderWrapper {
    loader: LoaderInfo,
}

#[derive(Debug, Clone, Deserialize)]
struct LoaderInfo {
    version: String,
    #[serde(default)]
    stable: bool,
}

pub struct FabricClient<'a> {
    pub dl: &'a Downloader,
    pub base_url: String,
}

impl<'a> FabricClient<'a> {
    pub fn new(dl: &'a Downloader) -> Self {
        let base = std::env::var("HORIZON_FABRIC_META_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| FABRIC_META_BASE.to_string());
        Self {
            dl,
            base_url: base.trim_end_matches('/').to_string(),
        }
    }

    pub fn with_base(dl: &'a Downloader, base_url: impl Into<String>) -> Self {
        Self {
            dl,
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    fn check_token(s: &str, what: &str) -> Result<()> {
        if s.is_empty()
            || !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-_+".contains(c))
        {
            return Err(HorizonError::InvalidInput(format!("invalid {what}: {s:?}")));
        }
        Ok(())
    }

    /// List loaders compatible with a Minecraft version (newest first as returned by Fabric).
    pub async fn loader_versions(&self, mc_version: &str) -> Result<Vec<FabricLoaderVersion>> {
        Self::check_token(mc_version, "Minecraft version")?;
        let url = format!(
            "{}/v2/versions/loader/{}",
            self.base_url, mc_version
        );
        let bytes = self
            .dl
            .get_bytes_cached(&url, &format!("fabric-loaders-{}", mc_version))
            .await?;
        let wrappers: Vec<LoaderWrapper> = serde_json::from_slice(&bytes)
            .map_err(|e| HorizonError::Network(format!("invalid Fabric loader list: {e}")))?;
        Ok(wrappers
            .into_iter()
            .map(|w| FabricLoaderVersion {
                version: w.loader.version,
                stable: w.loader.stable,
            })
            .collect())
    }

    /// Resolve `latest` (prefer stable) or validate an explicit loader version.
    pub async fn resolve_loader(&self, mc_version: &str, requested: &str) -> Result<String> {
        let loaders = self.loader_versions(mc_version).await?;
        if loaders.is_empty() {
            return Err(HorizonError::Unsupported(format!(
                "Fabric Loader does not support Minecraft {mc_version} (no compatible loader releases)"
            )));
        }
        let req = requested.trim();
        if req.is_empty() || req.eq_ignore_ascii_case("latest") {
            if let Some(stable) = loaders.iter().find(|l| l.stable) {
                return Ok(stable.version.clone());
            }
            return Ok(loaders[0].version.clone());
        }
        if let Some(found) = loaders.iter().find(|l| l.version == req) {
            return Ok(found.version.clone());
        }
        Err(HorizonError::NotFound(format!(
            "Fabric Loader {req} is not available for Minecraft {mc_version}"
        )))
    }

    /// Fetch the Fabric profile JSON for an exact (mc, loader) pair.
    pub async fn profile(&self, mc_version: &str, loader_version: &str) -> Result<FabricProfileJson> {
        Self::check_token(mc_version, "Minecraft version")?;
        Self::check_token(loader_version, "Fabric loader version")?;
        let url = format!(
            "{}/v2/versions/loader/{}/{}/profile/json",
            self.base_url, mc_version, loader_version
        );
        let key = format!("fabric-profile-{}-{}", mc_version, loader_version);
        let bytes = self.dl.get_bytes_cached(&url, &key).await?;
        let profile = FabricProfileJson::parse(&bytes)?;
        if profile.main_class.is_empty() {
            return Err(HorizonError::Integrity(
                "Fabric profile has no mainClass".into(),
            ));
        }
        if let Some(inherits) = &profile.inherits_from {
            if inherits != mc_version {
                return Err(HorizonError::Integrity(format!(
                    "Fabric profile inherits from {inherits}, expected {mc_version}"
                )));
            }
        }
        Ok(profile)
    }
}

#[derive(Debug, Clone)]
pub struct FabricInstallDirs<'a> {
    /// Instance libraries store path (logical `libraries/`).
    pub libraries_dir: &'a Path,
    /// Instance fabric store path.
    pub fabric_dir: &'a Path,
}

#[derive(Debug, Clone)]
pub struct InstalledFabric {
    pub mc_version: String,
    pub loader_version: String,
    pub profile: FabricProfileJson,
    pub profile_hash: String,
    pub profile_rel_path: String,
    pub classpath_rel: Vec<String>,
    pub downloaded_files: usize,
    pub cached_files: usize,
}

pub fn profile_rel_path(mc_version: &str, loader_version: &str) -> String {
    format!("profiles/{mc_version}/{loader_version}.json")
}

/// Download and install Fabric loader profile + libraries into the instance
/// stores, persist the profile in the fabric store and register it.
pub async fn install_fabric(
    client: &FabricClient<'_>,
    objects: &ObjectStore,
    registry: Option<&Registry>,
    dirs: &FabricInstallDirs<'_>,
    mc_version: &str,
    loader_version: &str,
) -> Result<InstalledFabric> {
    let resolved_loader = client.resolve_loader(mc_version, loader_version).await?;
    let profile = client.profile(mc_version, &resolved_loader).await?;
    fs::create_dir_all(dirs.libraries_dir)
        .map_err(|e| HorizonError::io(dirs.libraries_dir, e))?;
    fs::create_dir_all(dirs.fabric_dir).map_err(|e| HorizonError::io(dirs.fabric_dir, e))?;

    let os = OsInfo::current();
    let features = FeatureFlags::default();
    let resolved = resolve_libraries(&profile.libraries, &os, &features)?;
    let mut specs: Vec<DownloadSpec> = Vec::new();
    let mut rels: Vec<String> = Vec::new();
    for lib in &resolved {
        if lib.role != LibraryRole::Classpath {
            continue;
        }
        match &lib.download {
            Some(spec) => {
                specs.push(spec.clone());
                rels.push(lib.rel_path.clone());
            }
            None => {
                let existing = dirs.libraries_dir.join(&lib.rel_path);
                if !existing.is_file() {
                    return Err(HorizonError::Integrity(format!(
                        "Fabric library {} has no download URL and is missing at {}",
                        lib.name,
                        existing.display()
                    )));
                }
            }
        }
    }
    let results = client
        .dl
        .download_many(&specs, objects, 6)
        .await;
    let mut downloaded = 0usize;
    let mut cached = 0usize;
    let mut errors = Vec::new();
    for (rel, res) in rels.iter().zip(results.into_iter()) {
        match res {
            Ok(obj) => {
                if obj.from_cache {
                    cached += 1;
                } else {
                    downloaded += 1;
                }
                let dest = dirs.libraries_dir.join(rel);
                objects.materialize(&obj.sha256, &dest, true)?;
            }
            Err(e) => errors.push(format!("{rel}: {e}")),
        }
    }
    if !errors.is_empty() {
        return Err(HorizonError::Network(format!(
            "failed to download Fabric libraries: {}",
            errors.join("; ")
        )));
    }

    // Persist the profile JSON in the fabric store (non-logical area under profiles/).
    let profile_value = serde_json::to_value(&profile)?;
    let profile_bytes = serde_json::to_vec_pretty(&profile_value)?;
    let profile_hash = sha256_hex(&profile_bytes);
    let rel_profile = profile_rel_path(mc_version, &resolved_loader);
    let profile_dest = dirs.fabric_dir.join(&rel_profile);
    if let Some(parent) = profile_dest.parent() {
        fs::create_dir_all(parent).map_err(|e| HorizonError::io(parent, e))?;
    }
    fsutil::atomic_write(&profile_dest, &profile_bytes)?;

    if horizon_storage::store::manifest_exists(dirs.libraries_dir) {
        horizon_storage::refresh_manifest(dirs.libraries_dir)?;
    }
    if horizon_storage::store::manifest_exists(dirs.fabric_dir) {
        horizon_storage::refresh_manifest(dirs.fabric_dir)?;
    }
    if let Some(reg) = registry {
        reg.upsert_fabric_profile(&FabricProfileRecord {
            mc_version: mc_version.to_string(),
            loader_version: resolved_loader.clone(),
            profile_hash: profile_hash.clone(),
            created_at: now_unix(),
        })?;
    }
    Ok(InstalledFabric {
        mc_version: mc_version.to_string(),
        loader_version: resolved_loader,
        profile,
        profile_hash,
        profile_rel_path: rel_profile,
        classpath_rel: rels,
        downloaded_files: downloaded,
        cached_files: cached,
    })
}

/// Load a previously persisted Fabric profile from the fabric store.
pub fn load_saved_profile(fabric_dir: &Path, mc_version: &str, loader_version: &str) -> Result<FabricProfileJson> {
    let path = fabric_dir.join(profile_rel_path(mc_version, loader_version));
    let data = fs::read(&path).map_err(|e| HorizonError::io(&path, e))?;
    FabricProfileJson::parse(&data)
}
