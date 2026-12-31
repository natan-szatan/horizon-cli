use crate::assets::{asset_object_url, AssetIndex};
use crate::manifest::sanitize_key;
use crate::maven::{resolve_libraries, LibraryRole};
use crate::rules::{evaluate_rules, FeatureFlags, OsInfo};
use crate::version::VersionJson;
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_crypto::hash::sha1_hex;
use horizon_downloader::{DownloadSpec, Downloader};
use horizon_storage::ObjectStore;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub const DEFAULT_CONCURRENCY: usize = 6;

#[derive(Debug, Clone)]
pub struct InstallDirs<'a> {
    /// Physical root of the instance libraries store (logical `libraries/`).
    pub libraries_dir: &'a Path,
    /// Physical root of the instance assets store (logical `assets/`).
    pub assets_dir: &'a Path,
    /// Physical root of the instance runtime store.
    pub runtime_dir: &'a Path,
    /// Physical metadata store root (used only for legacy `map_to_resources` assets).
    pub metadata_store_dir: Option<&'a Path>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct InstalledVanilla {
    pub version_id: String,
    pub main_class: String,
    pub classpath_rel: Vec<String>,
    pub client_jar_rel: String,
    pub asset_index_id: Option<String>,
    pub asset_index: Option<AssetIndex>,
    pub java_major: u32,
    pub legacy_natives_extracted: usize,
    pub downloaded_files: usize,
    pub cached_files: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
enum Target {
    LibraryClasspath { rel: String },
    LibraryLegacyNative { rel: String, exclude: Vec<String> },
    ClientJar { rel: String },
    AssetObject { hash: String },
}

fn safe_version_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
        || id.contains('\0')
    {
        return Err(HorizonError::Security(format!("unsafe version id: {id:?}")));
    }
    Ok(())
}

/// Extract native libraries from a legacy native JAR into `dest`.
pub fn extract_natives(
    jar_path: &Path,
    dest: &Path,
    exclude: &[String],
) -> Result<usize> {
    fs::create_dir_all(dest).ctx(dest)?;
    let file = File::open(jar_path).ctx(jar_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| HorizonError::Integrity(format!("native jar {} is invalid: {e}", jar_path.display())))?;
    let mut exclude_prefixes: Vec<String> = vec!["META-INF/".to_string()];
    exclude_prefixes.extend(exclude.iter().cloned());
    let mut extracted = 0usize;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| HorizonError::Integrity(format!("zip entry error in {}: {e}", jar_path.display())))?;
        if entry.is_dir() {
            continue;
        }
        let raw_name = entry.name().to_string();
        if exclude_prefixes.iter().any(|p| {
            if p.ends_with('/') {
                raw_name.starts_with(p)
            } else {
                raw_name == *p || raw_name.starts_with(&format!("{p}/"))
            }
        }) {
            continue;
        }
        let rel = match fsutil::validate_relative_path(&raw_name) {
            Ok(r) => r,
            Err(_) => {
                // Never follow archive paths outside the natives directory.
                return Err(HorizonError::Security(format!(
                    "unsafe path in native jar {}: {raw_name:?}",
                    jar_path.display()
                )));
            }
        };
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).ctx(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                fs::remove_file(&target).ctx(&target)?;
            } else if meta.is_file() && meta.len() == entry.size() {
                continue;
            }
        }
        let mut out = File::create(&target).ctx(&target)?;
        io::copy(&mut entry, &mut out).ctx(&target)?;
        out.flush().ctx(&target)?;
        let name_lower = raw_name.to_ascii_lowercase();
        let is_exec = name_lower.ends_with(".so")
            || name_lower.contains(".so.")
            || entry
                .unix_mode()
                .map(|m| m & 0o111 != 0)
                .unwrap_or(false);
        let mode = if is_exec { 0o755 } else { 0o644 };
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode));
        extracted += 1;
    }
    Ok(extracted)
}

/// Install a vanilla Minecraft version into the given independent stores:
/// libraries (client jar, libraries, legacy natives jars), assets (index,
/// objects, virtual/legacy mappings) and runtime (extracted legacy natives).
pub async fn install_vanilla(
    dl: &Downloader,
    objects: &ObjectStore,
    version_id: &str,
    version: &VersionJson,
    dirs: &InstallDirs<'_>,
    os: &OsInfo,
    features: &FeatureFlags,
    concurrency: usize,
) -> Result<InstalledVanilla> {
    safe_version_id(version_id)?;
    fs::create_dir_all(dirs.libraries_dir).ctx(dirs.libraries_dir)?;
    fs::create_dir_all(dirs.assets_dir).ctx(dirs.assets_dir)?;
    fs::create_dir_all(dirs.runtime_dir).ctx(dirs.runtime_dir)?;

    let mut installed = InstalledVanilla {
        version_id: version_id.to_string(),
        main_class: version.main_class.clone(),
        java_major: version.java_version.as_ref().map(|j| j.major_version).unwrap_or(8),
        ..Default::default()
    };

    // ---- resolve libraries ----
    let resolved = resolve_libraries(&version.libraries, os, features)?;
    let mut specs: Vec<DownloadSpec> = Vec::new();
    let mut targets: Vec<Target> = Vec::new();
    for lib in &resolved {
        match lib.role {
            LibraryRole::Classpath => {
                installed.classpath_rel.push(lib.rel_path.clone());
                match &lib.download {
                    Some(spec) => {
                        specs.push(spec.clone());
                        targets.push(Target::LibraryClasspath { rel: lib.rel_path.clone() });
                    }
                    None => {
                        // No download info: the file must already exist and be non-empty.
                        let existing = dirs.libraries_dir.join(&lib.rel_path);
                        if !existing.is_file() {
                            return Err(HorizonError::Integrity(format!(
                                "library {} has no download URL and is not installed at {}",
                                lib.name,
                                existing.display()
                            )));
                        }
                    }
                }
            }
            LibraryRole::LegacyNativeJar => {
                let spec = lib.download.clone().ok_or_else(|| {
                    HorizonError::Integrity(format!("legacy native library {} has no download info", lib.name))
                })?;
                specs.push(spec);
                targets.push(Target::LibraryLegacyNative {
                    rel: lib.rel_path.clone(),
                    exclude: lib.extract_exclude.clone(),
                });
            }
        }
    }

    // ---- client jar ----
    let client = version.downloads.client.as_ref().ok_or_else(|| {
        HorizonError::InvalidInput(format!("version {version_id} JSON has no client download"))
    })?;
    let client_url = client
        .url
        .clone()
        .filter(|u| !u.is_empty())
        .ok_or_else(|| HorizonError::InvalidInput("client download has no URL".into()))?;
    let mut client_spec = DownloadSpec::new(client_url);
    client_spec.sha1 = client.sha1.clone();
    client_spec.size = client.size;
    let client_rel = format!("versions/{version_id}/{version_id}.jar");
    specs.push(client_spec);
    targets.push(Target::ClientJar { rel: client_rel.clone() });
    installed.client_jar_rel = client_rel;

    // ---- asset index ----
    let mut asset_objects_for_download: BTreeMap<String, u64> = BTreeMap::new();
    if let Some(ai_ref) = &version.asset_index {
        let key = format!("mojang-asset-index-{}", sanitize_key(&ai_ref.id));
        let bytes = dl.get_bytes_cached(&ai_ref.url, &key).await?;
        let bytes = if let Some(expected) = &ai_ref.sha1 {
            if !sha1_hex(&bytes).eq_ignore_ascii_case(expected) {
                let fresh = dl.refresh_bytes_cached(&ai_ref.url, &key).await?;
                if !sha1_hex(&fresh).eq_ignore_ascii_case(expected) {
                    return Err(HorizonError::Integrity(format!(
                        "asset index {} sha1 mismatch",
                        ai_ref.id
                    )));
                }
                fresh
            } else {
                bytes
            }
        } else {
            bytes
        };
        let index = AssetIndex::parse(&bytes)?;
        let idx_dir = dirs.assets_dir.join("indexes");
        fs::create_dir_all(&idx_dir).ctx(&idx_dir)?;
        fsutil::atomic_write(idx_dir.join(format!("{}.json", ai_ref.id)), &bytes)?;
        for obj in index.objects.values() {
            asset_objects_for_download
                .entry(obj.hash.clone())
                .or_insert(obj.size);
        }
        installed.asset_index_id = Some(ai_ref.id.clone());
        installed.asset_index = Some(index);
    } else if let Some(assets) = &version.assets {
        // Very old versions may reference a fixed index name without an assetIndex object.
        installed.asset_index_id = Some(assets.clone());
        installed.warnings.push(format!(
            "version JSON has no assetIndex URL; asset index '{assets}' was not downloaded"
        ));
    }

    for (hash, size) in &asset_objects_for_download {
        let mut spec = DownloadSpec::new(asset_object_url(hash));
        spec.sha1 = Some(hash.clone());
        spec.size = Some(*size);
        specs.push(spec);
        targets.push(Target::AssetObject { hash: hash.clone() });
    }

    // ---- download everything concurrently ----
    let results = dl
        .download_many(&specs, objects, concurrency.max(1))
        .await;
    if results.len() != targets.len() {
        return Err(HorizonError::Other("internal: download result count mismatch".into()));
    }

    // Maps Mojang asset SHA-1 (asset index hash) -> pool SHA-256 for virtual/legacy copies.
    let mut asset_pool_hash: BTreeMap<String, String> = BTreeMap::new();
    for (target, result) in targets.iter().zip(results.into_iter()) {
        let dl_obj = result?;
        if dl_obj.from_cache {
            installed.cached_files += 1;
        } else {
            installed.downloaded_files += 1;
        }
        match target {
            Target::LibraryClasspath { rel } => {
                let dest = dirs.libraries_dir.join(rel);
                objects.materialize(&dl_obj.sha256, &dest, true)?;
            }
            Target::LibraryLegacyNative { rel, exclude } => {
                let dest = dirs.libraries_dir.join(rel);
                objects.materialize(&dl_obj.sha256, &dest, true)?;
                let natives_dir = dirs.runtime_dir.join("natives");
                // Jars are read-only (0444) but readable; extraction only reads.
                let n = extract_natives(&dest, &natives_dir, exclude)?;
                installed.legacy_natives_extracted += n;
            }
            Target::ClientJar { rel } => {
                let dest = dirs.libraries_dir.join(rel);
                objects.materialize(&dl_obj.sha256, &dest, true)?;
            }
            Target::AssetObject { hash } => {
                let rel = format!("objects/{}/{}", &hash[..2], hash);
                let dest = dirs.assets_dir.join(&rel);
                objects.materialize(&dl_obj.sha256, &dest, true)?;
                asset_pool_hash.insert(hash.clone(), dl_obj.sha256.clone());
            }
        }
    }

    // ---- virtual / legacy asset mappings ----
    if let (Some(index), Some(index_id)) = (&installed.asset_index, &installed.asset_index_id) {
        if index.is_virtual {
            let vroot = dirs.assets_dir.join("virtual").join(index_id);
            for (name, obj) in &index.objects {
                let pool_hash = asset_pool_hash.get(&obj.hash).ok_or_else(|| {
                    HorizonError::Integrity(format!("asset object {} was not downloaded", obj.hash))
                })?;
                let dest = vroot.join(name);
                objects.materialize(pool_hash, &dest, true)?;
            }
        }
        if index.map_to_resources {
            if let Some(meta) = dirs.metadata_store_dir {
                let rroot = meta.join("root").join("resources");
                for (name, obj) in &index.objects {
                    let pool_hash = asset_pool_hash.get(&obj.hash).ok_or_else(|| {
                        HorizonError::Integrity(format!("asset object {} was not downloaded", obj.hash))
                    })?;
                    let dest = rroot.join(name);
                    objects.materialize(pool_hash, &dest, true)?;
                }
            } else {
                installed.warnings.push(
                    "asset index uses map_to_resources but no metadata store path was provided".into(),
                );
            }
        }
        // Old "legacy" index (pre-1.7) has no per-object index: not supported without metadata.
    }

    // ---- refresh manifests of touched stores ----
    for dir in [dirs.libraries_dir, dirs.assets_dir, dirs.runtime_dir] {
        if horizon_storage::store::manifest_exists(dir) {
            horizon_storage::refresh_manifest(dir)?;
        }
    }
    Ok(installed)
}

/// Resolve the effective Java requirement for a version, considering a manual
/// override from the instance profile.
pub fn effective_java_major(version: &VersionJson, override_major: Option<u32>) -> u32 {
    override_major
        .or_else(|| version.java_version.as_ref().map(|j| j.major_version))
        .unwrap_or(8)
}

/// Collect the options values of argument entries that pass their rules.
pub fn collect_arguments(
    entries: &[serde_json::Value],
    os: &OsInfo,
    features: &FeatureFlags,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in entries {
        match entry {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Object(_) => {
                let arg: crate::version::ArgumentValue =
                    serde_json::from_value(entry.clone()).map_err(|e| {
                        HorizonError::InvalidInput(format!("invalid argument entry: {e}"))
                    })?;
                if !evaluate_rules(&arg.rules, os, features) {
                    continue;
                }
                match arg.value {
                    serde_json::Value::String(s) => out.push(s),
                    serde_json::Value::Array(arr) => {
                        for v in arr {
                            if let Some(s) = v.as_str() {
                                out.push(s.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

#[allow(dead_code)]
fn _hash_set_unused(_: BTreeSet<String>, _: &VersionJson) {}
