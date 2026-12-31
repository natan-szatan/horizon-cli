//! Modrinth `.mrpack` import and export.
//!
//! Import validates the archive structure and index, rejects Zip Slip / path
//! traversal / symlink entries, checks hashes (SHA-1 + SHA-512), resolves
//! Minecraft + Fabric dependencies, downloads external files, distributes every
//! file into the appropriate independent component store, writes snapshots and
//! commits the instance. Any failure rolls the partially created instance back.
//!
//! Export writes a valid Modrinth-format archive without internal keys, tokens,
//! logs, worlds (unless explicitly requested) or launcher-private files.

use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_core::time::{file_timestamp, now_unix};
use horizon_core::ComponentKind;
use horizon_crypto::hash::{sha1_hex, sha512_hex};
use horizon_downloader::DownloadSpec;
use horizon_instances::manager::{validate_instance_name, CreateOptions};
use horizon_instances::InstanceManager;
use horizon_mods::manager::{check_dependencies, ModManager, ModSource};
use horizon_mods::parse_mod_jar;
use horizon_registry::{InstanceRecord, StoreRecord};
use horizon_storage::store::list_store_files;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAX_INDEX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 50_000;
const MAX_ARCHIVE_UNCOMPRESSED: u64 = 20 * 1024 * 1024 * 1024;
const INDEX_NAME: &str = "modrinth.index.json";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MrpackHashes {
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub sha512: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MrpackEnv {
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub server: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MrpackFile {
    pub path: String,
    #[serde(default)]
    pub hashes: MrpackHashes,
    #[serde(default)]
    pub env: Option<MrpackEnv>,
    #[serde(default)]
    pub downloads: Vec<String>,
    #[serde(rename = "fileSize", default)]
    pub file_size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MrpackIndex {
    #[serde(rename = "formatVersion")]
    pub format_version: u32,
    pub game: String,
    #[serde(rename = "versionId")]
    pub version_id: String,
    pub name: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub files: Vec<MrpackFile>,
    #[serde(default)]
    pub dependencies: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MrpackImportResult {
    pub instance: String,
    pub minecraft_version: String,
    pub loader_version: String,
    pub files_installed: usize,
    pub overrides_installed: usize,
    pub skipped_files: usize,
    pub warnings: Vec<String>,
    pub dependency_issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MrpackExportResult {
    pub path: PathBuf,
    pub external_files: usize,
    pub overrides: usize,
    pub worlds_included: bool,
    pub excluded: Vec<String>,
    pub size_bytes: u64,
}

fn derive_instance_name(index: &MrpackIndex) -> String {
    let raw = if index.name.trim().is_empty() {
        index.version_id.trim()
    } else {
        index.name.trim()
    };
    let mut out = String::new();
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    let out = out.trim_matches(|c| c == '-' || c == '.').to_string();
    if out.is_empty() || !out.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false) {
        "modpack".to_string()
    } else {
        out
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn check_archive_entry_name(name: &str) -> Result<()> {
    // Let directory entries pass validation of their trimmed path.
    let trimmed = name.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(HorizonError::Security("empty entry name in mrpack".into()));
    }
    fsutil::validate_relative_path(trimmed)?;
    Ok(())
}

struct ArchivePlan {
    index: MrpackIndex,
    /// override entries (client-overrides applied after overrides): archive name -> target rel
    overrides: Vec<(String, String)>,
    server_overrides: usize,
    skipped: usize,
    warnings: Vec<String>,
}

fn validate_archive(file: &File) -> Result<ArchivePlan> {
    let mut archive = zip::ZipArchive::new(file.try_clone().ctx("<mrpack>")?)
        .map_err(|e| HorizonError::InvalidInput(format!("not a valid .mrpack zip archive: {e}")))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(HorizonError::Security("mrpack has too many entries".into()));
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut total_uncompressed = 0u64;
    let mut override_entries: Vec<(usize, String, String)> = Vec::new(); // priority, archive name, target
    let mut index_bytes: Option<Vec<u8>> = None;
    let mut server_overrides = 0usize;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| HorizonError::InvalidInput(format!("invalid mrpack entry: {e}")))?;
        let name = entry.name().to_string();
        if name.contains('\\') || name.contains('\0') {
            return Err(HorizonError::Security(format!("unsafe character in mrpack entry: {name:?}")));
        }
        check_archive_entry_name(&name)?;
        if entry.unix_mode().map(|m| m & 0o170000 == 0o120000).unwrap_or(false) {
            return Err(HorizonError::Security(format!(
                "mrpack contains a symlink entry: {name}"
            )));
        }
        let trimmed = name.trim_end_matches('/').to_string();
        if !seen.insert(trimmed.clone()) {
            return Err(HorizonError::Security(format!(
                "duplicate entry in mrpack: {trimmed}"
            )));
        }
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED {
            return Err(HorizonError::Security("mrpack exceeds maximum unpacked size".into()));
        }
        if entry.is_dir() {
            continue;
        }
        if trimmed == INDEX_NAME {
            if entry.size() > MAX_INDEX_BYTES {
                return Err(HorizonError::Security("modrinth.index.json is too large".into()));
            }
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut buf).ctx("<mrpack>")?;
            index_bytes = Some(buf);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("client-overrides/") {
            if rest.is_empty() {
                return Err(HorizonError::Security("empty client-overrides entry".into()));
            }
            let target = fsutil::validate_relative_path(rest)?;
            override_entries.push((2, trimmed.clone(), target.to_string_lossy().replace('\\', "/")));
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("overrides/") {
            if rest.is_empty() {
                return Err(HorizonError::Security("empty overrides entry".into()));
            }
            let target = fsutil::validate_relative_path(rest)?;
            override_entries.push((1, trimmed.clone(), target.to_string_lossy().replace('\\', "/")));
            continue;
        }
        if trimmed.starts_with("server-overrides/") {
            server_overrides += 1;
            continue;
        }
        return Err(HorizonError::Security(format!(
            "unexpected entry outside mrpack structure: {trimmed}"
        )));
    }
    let index_bytes = index_bytes.ok_or_else(|| {
        HorizonError::InvalidInput("mrpack is missing modrinth.index.json".into())
    })?;
    let index: MrpackIndex = serde_json::from_slice(&index_bytes)
        .map_err(|e| HorizonError::InvalidInput(format!("invalid modrinth.index.json: {e}")))?;
    if index.format_version != 1 {
        return Err(HorizonError::Unsupported(format!(
            "unsupported mrpack formatVersion {} (expected 1)",
            index.format_version
        )));
    }
    if index.game != "minecraft" {
        return Err(HorizonError::Unsupported(format!(
            "unsupported mrpack game '{}' (expected minecraft)",
            index.game
        )));
    }
    if !index.dependencies.contains_key("minecraft") {
        return Err(HorizonError::InvalidInput(
            "mrpack dependencies are missing 'minecraft'".into(),
        ));
    }
    for unsupported in ["forge", "neoforge", "quilt-loader"] {
        if index.dependencies.contains_key(unsupported) {
            return Err(HorizonError::Unsupported(format!(
                "mrpack requires unsupported loader '{unsupported}'; HORIZON supports Fabric"
            )));
        }
    }
    if !index.dependencies.contains_key("fabric-loader") {
        return Err(HorizonError::Unsupported(
            "mrpack does not specify a 'fabric-loader' dependency; only Fabric modpacks can be imported"
                .into(),
        ));
    }
    let mut skipped = 0usize;
    let mut warnings = Vec::new();
    for f in &index.files {
        fsutil::validate_relative_path(&f.path).map_err(|e| {
            HorizonError::Security(format!("unsafe path in mrpack index: {:?} ({e})", f.path))
        })?;
        if f.env.as_ref().map(|e| e.client.as_str() == "unsupported").unwrap_or(false) {
            skipped += 1;
            continue;
        }
        let sha1_ok = f.hashes.sha1.as_deref().map(|h| is_hex(h, 40)).unwrap_or(false);
        let sha512_ok = f.hashes.sha512.as_deref().map(|h| is_hex(h, 128)).unwrap_or(false);
        if !sha1_ok || !sha512_ok {
            return Err(HorizonError::InvalidInput(format!(
                "mrpack file {} must provide valid SHA-1 and SHA-512 hashes",
                f.path
            )));
        }
        if f.downloads.is_empty() {
            return Err(HorizonError::InvalidInput(format!(
                "mrpack file {} has no download URLs",
                f.path
            )));
        }
        for url in &f.downloads {
            horizon_downloader::validate_url(url).map_err(|e| {
                HorizonError::Security(format!("unsafe download URL for {}: {e}", f.path))
            })?;
        }
        if f.path.starts_with("libraries/") || f.path.starts_with("assets/") || f.path.starts_with("logs/") {
            return Err(HorizonError::Security(format!(
                "mrpack file path targets protected location: {}",
                f.path
            )));
        }
    }
    // Stable sort: overrides (1) before client-overrides (2), then archive order.
    override_entries.sort_by_key(|(prio, _, _)| *prio);
    let overrides = override_entries
        .into_iter()
        .map(|(_, archive_name, target)| (archive_name, target))
        .collect();
    if server_overrides > 0 {
        warnings.push(format!(
            "{server_overrides} server-overrides entr(ies) ignored on client"
        ));
    }
    Ok(ArchivePlan {
        index,
        overrides,
        server_overrides,
        skipped,
        warnings,
    })
}

fn read_zip_entry(archive: &mut zip::ZipArchive<File>, name: &str) -> Result<Vec<u8>> {
    let mut entry = archive
        .by_name(name)
        .map_err(|e| HorizonError::InvalidInput(format!("missing archive entry {name}: {e}")))?;
    if entry.size() > 2 * 1024 * 1024 * 1024 {
        return Err(HorizonError::Security(format!("override entry too large: {name}")));
    }
    let mut buf = Vec::with_capacity(entry.size() as usize);
    entry.read_to_end(&mut buf).ctx(name)?;
    Ok(buf)
}

fn target_store_for_path(path: &str) -> (ComponentKind, String) {
    if let Some(rest) = path.strip_prefix("mods/") {
        return (ComponentKind::Mods, rest.to_string());
    }
    if let Some(rest) = path.strip_prefix("config/") {
        return (ComponentKind::Config, rest.to_string());
    }
    if let Some(rest) = path.strip_prefix("resourcepacks/") {
        return (ComponentKind::ResourcePacks, rest.to_string());
    }
    if let Some(rest) = path.strip_prefix("shaderpacks/") {
        return (ComponentKind::Shaders, rest.to_string());
    }
    if let Some(rest) = path.strip_prefix("saves/") {
        return (ComponentKind::Worlds, rest.to_string());
    }
    if path.starts_with("libraries/") || path.starts_with("assets/") || path.starts_with("runtime/") {
        return (ComponentKind::Libraries, String::new()); // sentinel: forbidden for overrides
    }
    (ComponentKind::Metadata, format!("root/{path}"))
}

fn cleanup_failed_import(im: &mut InstanceManager, instance_name: &str) {
    if let Ok(inst) = im.get(instance_name) {
        if let Ok(stores) = im.registry.delete_instance_rows(&inst.id) {
            for s in stores {
                let _ = fsutil::remove_dir_all_force(&s.path);
            }
        }
    }
}

/// Import a Modrinth `.mrpack` archive as a new distributed instance.
pub async fn import_mrpack(
    im: &mut InstanceManager,
    mrpack: &Path,
    name_override: Option<&str>,
) -> Result<MrpackImportResult> {
    let file = File::open(mrpack).ctx(mrpack)?;
    let plan = validate_archive(&file)?;
    let index = plan.index.clone();
    let mc_version = index
        .dependencies
        .get("minecraft")
        .cloned()
        .ok_or_else(|| HorizonError::InvalidInput("missing minecraft dependency".into()))?;
    let loader_version = index
        .dependencies
        .get("fabric-loader")
        .cloned()
        .ok_or_else(|| HorizonError::Unsupported("missing fabric-loader dependency".into()))?;

    // Choose a unique instance name.
    let base_name = match name_override {
        Some(n) => {
            validate_instance_name(n)?;
            n.to_string()
        }
        None => derive_instance_name(&index),
    };
    let mut instance_name = base_name.clone();
    let mut suffix = 1;
    while im.registry.get_instance_by_name(&instance_name)?.is_some() {
        suffix += 1;
        instance_name = format!("{base_name}-{suffix}");
    }

    // Create the instance skeleton (stores + registry row).
    im.create(
        &instance_name,
        CreateOptions {
            minecraft_version: None,
            loader: Some("fabric".into()),
            loader_version: loader_version.clone(),
            ram_mb: 4096,
            ..Default::default()
        },
    )?;

    let outcome: Result<MrpackImportResult> = async {
        // Install Minecraft + Fabric into the new store set.
        im.install_version(&instance_name, &mc_version, Some("fabric"), &loader_version)
            .await?;
        let inst = im.get(&instance_name)?;
        let stores = im.stores(&instance_name)?;
        let store_of = |kind: ComponentKind| -> Result<StoreRecord> {
            stores
                .iter()
                .find(|s| s.kind == kind)
                .cloned()
                .ok_or_else(|| HorizonError::Storage(format!("missing store {kind}")))
        };
        let dl = im.downloader()?;
        let warnings: Vec<String> = plan.warnings.clone();

        // --- Download external files (verified SHA-1 + SHA-512) ---
        let mut specs: Vec<DownloadSpec> = Vec::new();
        let mut file_indices: Vec<usize> = Vec::new();
        for (i, f) in index.files.iter().enumerate() {
            if f.env.as_ref().map(|e| e.client.as_str() == "unsupported").unwrap_or(false) {
                continue;
            }
            let mut spec = DownloadSpec::new(f.downloads[0].clone());
            spec.sha1 = f.hashes.sha1.clone();
            spec.sha512 = f.hashes.sha512.clone();
            spec.size = f.file_size;
            specs.push(spec);
            file_indices.push(i);
        }
        let downloads = dl
            .download_many(
                &specs,
                im.storage.objects(),
                im.config.network.max_download_concurrency.max(1),
            )
            .await;
        let workdir = im.paths.downloads_tmp_dir().join(format!(
            "mrpack-{}-{}",
            std::process::id(),
            horizon_core::time::now_millis()
        ));
        fsutil::ensure_private_dir(&workdir)?;
        let apply_result: Result<(usize, usize, Vec<String>)> = (|| {
            let mut files_installed = 0usize;
            for (idx, res) in file_indices.iter().zip(downloads.into_iter()) {
                let f = &index.files[*idx];
                let dl_obj = res?;
                let data = fs::read(&dl_obj.object_path).ctx(&dl_obj.object_path.clone())?;
                distribute_file(
                    im,
                    &instance_name,
                    &store_of,
                    &f.path,
                    &data,
                    Some(&dl_obj.object_path),
                    &workdir,
                    "mrpack",
                    Some(f.downloads[0].clone()),
                )?;
                files_installed += 1;
            }
            // --- Overrides: overrides first, client-overrides last (precedence) ---
            let mut archive = zip::ZipArchive::new(File::open(mrpack).ctx(mrpack)?)
                .map_err(|e| HorizonError::InvalidInput(format!("cannot reopen mrpack: {e}")))?;
            let mut overrides_installed = 0usize;
            for (archive_name, target) in &plan.overrides {
                let data = read_zip_entry(&mut archive, archive_name)?;
                if target.starts_with("libraries/") || target.starts_with("assets/") || target.starts_with("logs/") {
                    return Err(HorizonError::Security(format!(
                        "override targets protected location: {target}"
                    )));
                }
                distribute_file(
                    im,
                    &instance_name,
                    &store_of,
                    target,
                    &data,
                    None,
                    &workdir,
                    "override",
                    None,
                )?;
                overrides_installed += 1;
            }
            // Refresh metadata snapshots after all stores were populated.
            let meta = store_of(ComponentKind::Metadata)?;
            let latest = im.get(&instance_name)?;
            horizon_storage::manager::write_instance_descriptor(&meta.path, &latest)?;
            horizon_storage::manager::snapshot_mod_items(&im.registry, &meta.path, &inst.id)?;
            horizon_storage::manager::snapshot_content_items(&im.registry, &meta.path, &inst.id)?;
            horizon_storage::manager::snapshot_dependencies(&im.registry, &meta.path, &inst.id)?;
            let _ = im.storage.refresh_manifest(&meta);

            // Verify every store.
            for s in &stores {
                let rep = horizon_storage::store::verify_store(&s.path);
                if !rep.ok {
                    return Err(HorizonError::Integrity(format!(
                        "store {} failed verification after import: missing={:?} mismatched={:?}",
                        s.kind, rep.missing_files, rep.mismatched_files
                    )));
                }
            }
            let mut dependency_issues = Vec::new();
            let report = check_dependencies(im, &instance_name)?;
            for issue in &report.issues {
                dependency_issues.push(issue.message.clone());
            }
            let mut rec = im.get(&instance_name)?;
            rec.state = "installed".into();
            rec.updated_at = now_unix();
            im.registry.update_instance(&rec)?;
            horizon_storage::manager::write_instance_descriptor(&meta.path, &rec)?;
            let _ = im.storage.refresh_manifest(&meta);
            let _ = im.registry.audit(
                "modpack",
                "import",
                &json!({
                    "instance": instance_name,
                    "source": mrpack.to_string_lossy(),
                    "minecraft": mc_version,
                    "loader_version": loader_version,
                    "files": files_installed,
                    "overrides": overrides_installed,
                    "skipped": plan.skipped,
                }),
            );
            Ok((files_installed, overrides_installed, dependency_issues))
        })();
        let _ = fsutil::remove_dir_all_force(&workdir);
        let (files_installed, overrides_installed, dependency_issues) = apply_result?;
        Ok(MrpackImportResult {
            instance: instance_name.clone(),
            minecraft_version: mc_version,
            loader_version,
            files_installed,
            overrides_installed,
            skipped_files: plan.skipped,
            warnings,
            dependency_issues,
        })
    }
    .await;

    match outcome {
        Ok(result) => Ok(result),
        Err(e) => {
            cleanup_failed_import(im, &instance_name);
            Err(e)
        }
    }
}

/// Distribute one logical file into the correct independent store, registering
/// mods and resource/shader packs in their managers.
#[allow(clippy::too_many_arguments)]
fn distribute_file(
    im: &mut InstanceManager,
    instance: &str,
    store_of: &dyn Fn(ComponentKind) -> Result<StoreRecord>,
    path: &str,
    data: &[u8],
    object_path: Option<&Path>,
    workdir: &Path,
    origin: &str,
    download_url: Option<String>,
) -> Result<()> {
    let rel = fsutil::validate_relative_path(path)?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    let (kind, inner) = target_store_for_path(&rel_str);
    if kind == ComponentKind::Libraries || inner.is_empty() {
        return Err(HorizonError::Security(format!(
            "path is not allowed in a modpack: {rel_str}"
        )));
    }
    let store = store_of(kind)?;
    match kind {
        ComponentKind::Mods => {
            if inner.ends_with(".jar.disabled") {
                // Keep disabled mods physically disabled and registered as disabled? Simplest:
                // store as disabled file without registry item.
                im.storage.put_store_bytes(&im.keystore, &store, &inner, data)?;
                return Ok(());
            }
            if !inner.ends_with(".jar") {
                im.storage.put_store_bytes(&im.keystore, &store, &inner, data)?;
                return Ok(());
            }
            // Parse from a real file (object path or temp file).
            let parsed_path: PathBuf = if let Some(op) = object_path {
                op.to_path_buf()
            } else {
                let tmp = workdir.join(format!(
                    "mod-{}-{}",
                    std::process::id(),
                    horizon_core::time::now_millis()
                ));
                fs::write(&tmp, data).ctx(&tmp)?;
                tmp
            };
            let meta = parse_mod_jar(&parsed_path)?;
            // Remove an existing item with the same file name (override semantics).
            let filename = Path::new(&inner)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("mod.jar")
                .to_string();
            {
                let mut mm = ModManager::new(im);
                let existing = mm.list(instance)?;
                if let Some(old) = existing.iter().find(|i| i.filename == filename || i.mod_id == meta.mod_id) {
                    if old.sha256 != horizon_crypto::hash::sha256_hex(data) {
                        mm.remove(instance, old.id.as_str())?;
                    } else {
                        return Ok(());
                    }
                }
            }
            let mut mm = ModManager::new(im);
            mm.install_prefetched(
                instance,
                &filename,
                data,
                &meta,
                if origin == "mrpack" { ModSource::Local } else { ModSource::Local },
                None,
                None,
                download_url,
            )?;
        }
        ComponentKind::ResourcePacks | ComponentKind::Shaders => {
            let is_zip = inner.to_ascii_lowercase().ends_with(".zip") && !inner.contains('/');
            if is_zip {
                let tmp_dir = workdir.join(format!(
                    "pack-{}",
                    horizon_core::time::now_millis()
                ));
                fsutil::ensure_private_dir(&tmp_dir)?;
                let tmp_zip = tmp_dir.join(Path::new(&inner).file_name().unwrap());
                fs::write(&tmp_zip, data).ctx(&tmp_zip)?;
                let res = if kind == ComponentKind::ResourcePacks {
                    horizon_content::install_resource(im, instance, &tmp_zip)
                } else {
                    horizon_content::install_shader(im, instance, &tmp_zip)
                };
                let _ = fsutil::remove_dir_all_force(&tmp_dir);
                res?;
            } else {
                im.storage.put_store_bytes(&im.keystore, &store, &inner, data)?;
            }
        }
        _ => {
            im.storage.put_store_bytes(&im.keystore, &store, &inner, data)?;
        }
    }
    Ok(())
}

// ============================ EXPORT ============================

fn export_skip_metadata_root(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("logs")
        || lower == ".horizon-quickplay.log"
        || lower == "usercache.json"
        || lower == "launcher_profiles.json"
        || lower == "launcher_accounts.json"
        || lower == "servers.dat"
        || lower == "servers.dat_old"
        || lower == "realms_persistence.json"
        || lower.starts_with("crash-reports")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("session")
}

/// Export an instance as a Modrinth `.mrpack` archive.
pub fn export_mrpack(
    im: &InstanceManager,
    instance: &str,
    dest: &Path,
    include_worlds: bool,
) -> Result<MrpackExportResult> {
    let inst = im.get(instance)?;
    let mc = inst.minecraft_version.clone().ok_or_else(|| {
        HorizonError::InvalidInput(format!("instance '{instance}' has no Minecraft version installed"))
    })?;
    let stores = im.stores(instance)?;
    let store_of = |kind: ComponentKind| -> Result<&StoreRecord> {
        stores
            .iter()
            .find(|s| s.kind == kind)
            .ok_or_else(|| HorizonError::Storage(format!("missing store {kind}")))
    };
    let fabric_loader = if inst.loader.as_deref() == Some("fabric") {
        inst.loader_version.clone().ok_or_else(|| {
            HorizonError::Integrity(format!("instance '{instance}' has loader=fabric without loader_version"))
        })?
    } else {
        return Err(HorizonError::Unsupported(
            "mrpack export requires a Fabric instance".into(),
        ));
    };

    let mut result = MrpackExportResult {
        path: dest.to_path_buf(),
        worlds_included: include_worlds,
        ..Default::default()
    };
    let mut index_files: Vec<MrpackFile> = Vec::new();
    // overrides: archive path -> bytes source
    enum OverrideSource {
        Bytes(Vec<u8>),
        StorePlain { store: PathBuf, rel: String },
    }
    let mut overrides: Vec<(String, OverrideSource)> = Vec::new();

    // --- mods ---
    let mod_store = store_of(ComponentKind::Mods)?;
    let mod_items = im.registry.list_mod_items(&inst.id)?;
    for item in &mod_items {
        let phys = if item.enabled {
            item.filename.clone()
        } else {
            format!("{}.disabled", item.filename)
        };
        let path = mod_store.path.join(&phys);
        if !path.is_file() {
            result.excluded.push(format!("missing mod file {}", path.display()));
            continue;
        }
        let data = fs::read(&path).ctx(&path)?;
        let archive_path = format!("mods/{}", item.filename);
        let downloadable = item.download_url.is_some() && item.enabled;
        if downloadable {
            index_files.push(MrpackFile {
                path: archive_path,
                hashes: MrpackHashes {
                    sha1: Some(sha1_hex(&data)),
                    sha512: Some(sha512_hex(&data)),
                },
                env: Some(MrpackEnv {
                    client: "required".into(),
                    server: "optional".into(),
                }),
                downloads: vec![item.download_url.clone().unwrap()],
                file_size: Some(data.len() as u64),
            });
            result.external_files += 1;
        } else {
            overrides.push((archive_path, OverrideSource::Bytes(data)));
            result.overrides += 1;
        }
    }

    // --- plain content stores: config, resourcepacks, shaders ---
    for (kind, prefix) in [
        (ComponentKind::Config, "config"),
        (ComponentKind::ResourcePacks, "resourcepacks"),
        (ComponentKind::Shaders, "shaderpacks"),
    ] {
        let store = store_of(kind)?;
        for (rel, path) in list_store_files(&store.path)? {
            let meta = fs::symlink_metadata(&path).ctx(&path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let data = fs::read(&path).ctx(&path)?;
            overrides.push((
                format!("{prefix}/{rel}"),
                OverrideSource::Bytes(data),
            ));
            result.overrides += 1;
        }
    }

    // --- metadata root (generic game files, filtered for private data) ---
    let meta_store = store_of(ComponentKind::Metadata)?;
    let root_dir = meta_store.path.join("root");
    if root_dir.is_dir() {
        for (rel, path) in list_store_files(&root_dir)? {
            if export_skip_metadata_root(&rel) {
                result.excluded.push(format!("private/ignored root file: {rel}"));
                continue;
            }
            let meta = fs::symlink_metadata(&path).ctx(&path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let data = fs::read(&path).ctx(&path)?;
            overrides.push((rel, OverrideSource::Bytes(data)));
            result.overrides += 1;
        }
    }

    // --- worlds (optional, decrypted into overrides) ---
    if include_worlds {
        let worlds_store = store_of(ComponentKind::Worlds)?;
        let crypto = im.storage.store_crypto(&im.keystore, worlds_store)?;
        for (rel, path) in list_store_files(&worlds_store.path)? {
            let meta = fs::symlink_metadata(&path).ctx(&path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let data = if let Some(c) = &crypto {
                horizon_crypto::file::EncryptedFile::open(&path, c)?.read_all()?
            } else {
                fs::read(&path).ctx(&path)?
            };
            overrides.push((format!("saves/{rel}"), OverrideSource::Bytes(data)));
            result.overrides += 1;
        }
    } else {
        result.excluded.push("worlds (saves/) excluded by default".into());
    }
    result.excluded.push("logs, backups, libraries, assets, runtime and internal metadata excluded".into());

    // --- build the archive atomically ---
    let index = MrpackIndex {
        format_version: 1,
        game: "minecraft".into(),
        version_id: format!("{}-{}", inst.name, file_timestamp()),
        name: inst.name.clone(),
        summary: Some("Exported by HORIZON CLI".into()),
        files: index_files,
        dependencies: BTreeMap::from([
            ("minecraft".to_string(), mc.clone()),
            ("fabric-loader".to_string(), fabric_loader.clone()),
        ]),
    };
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).ctx(parent)?;
    }
    let tmp = dest.with_extension(format!("tmp-{}", std::process::id()));
    {
        let file = File::create(&tmp).ctx(&tmp)?;
        let mut writer = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let index_bytes = serde_json::to_vec_pretty(&index)?;
        writer
            .start_file(INDEX_NAME, options)
            .map_err(|e| HorizonError::Other(format!("zip error: {e}")))?;
        writer.write_all(&index_bytes).ctx(&tmp)?;
        // Stable order: sort overrides by archive path; client-overrides take precedence
        // because only one final file per path is written (dedupe last wins).
        let mut by_path: BTreeMap<String, OverrideSource> = BTreeMap::new();
        for (p, src) in overrides {
            by_path.insert(p, src);
        }
        for (p, src) in by_path {
            // Modrinth .mrpack requires non-index files to live under overrides/.
            let archive_path = format!("overrides/{p}");
            writer
                .start_file(&archive_path, options)
                .map_err(|e| HorizonError::Other(format!("zip error for {archive_path}: {e}")))?;
            match src {
                OverrideSource::Bytes(data) => writer.write_all(&data).ctx(&tmp)?,
                OverrideSource::StorePlain { store, rel } => {
                    let data = fs::read(store.join(rel)).ctx(&tmp)?;
                    writer.write_all(&data).ctx(&tmp)?;
                }
            }
        }
        let file = writer
            .finish()
            .map_err(|e| HorizonError::Other(format!("zip finalize error: {e}")))?;
        file.sync_all().ctx(&tmp)?;
    }
    fs::rename(&tmp, dest).ctx(dest)?;
    result.size_bytes = fs::metadata(dest).ctx(dest)?.len();
    result.path = dest.to_path_buf();
    let _ = im.registry.audit(
        "modpack",
        "export",
        &json!({
            "instance": instance,
            "destination": dest.to_string_lossy(),
            "external_files": result.external_files,
            "overrides": result.overrides,
            "worlds_included": include_worlds,
        }),
    );
    Ok(result)
}

#[allow(dead_code)]
fn _unused(_: InstanceRecord, _: &str) {}
