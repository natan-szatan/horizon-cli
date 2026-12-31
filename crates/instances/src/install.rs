use crate::manager::InstanceManager;
use horizon_core::error::{HorizonError, Result};
use horizon_core::time::now_unix;
use horizon_core::ComponentKind;
use horizon_fabric::{install_fabric, load_saved_profile, FabricClient, FabricInstallDirs};
use horizon_minecraft::install::{
    effective_java_major, install_vanilla, InstalledVanilla, InstallDirs,
};
use horizon_minecraft::java::{check_explicit_java, ensure_java};
use horizon_minecraft::launch::{
    build_launch_command, AuthSession, LaunchCommand, LaunchExtras, LaunchOptions, LaunchPaths,
};
use horizon_minecraft::log4j::write_log4j_config;
use horizon_minecraft::{
    fetch_manifest, fetch_version_json, resolve_version_entry, FabricProfileJson, FeatureFlags,
    OsInfo, VersionJson,
};
use horizon_registry::{
    ComponentRecord, DependencyRecord, FabricProfileRecord, InstanceRecord, StoreRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FabricInstallRecord {
    pub mc_version: String,
    pub loader_version: String,
    pub profile_hash: String,
    pub profile_rel_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledManifest {
    pub format: u32,
    pub version_id: String,
    pub vanilla: InstalledVanilla,
    pub fabric: Option<FabricInstallRecord>,
    pub installed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstallSummary {
    pub instance: String,
    pub minecraft_version: String,
    pub loader: Option<String>,
    pub loader_version: Option<String>,
    pub java_major: u32,
    pub downloaded_files: usize,
    pub cached_files: usize,
    pub legacy_natives_extracted: usize,
    pub warnings: Vec<String>,
}

pub const INSTALLED_MANIFEST_FILE: &str = "installed.json";
pub const VERSION_JSON_FILE: &str = "version.json";

pub fn read_installed_manifest(metadata_store_path: &Path) -> Result<Option<InstalledManifest>> {
    let path = metadata_store_path.join(INSTALLED_MANIFEST_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let m: InstalledManifest = horizon_core::fsutil::read_json(&path)?;
    if m.format != 1 {
        return Err(HorizonError::Integrity(format!(
            "unsupported installed.json format {}",
            m.format
        )));
    }
    Ok(Some(m))
}

pub fn read_saved_version_json(metadata_store_path: &Path) -> Result<Option<VersionJson>> {
    let path = metadata_store_path.join(VERSION_JSON_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read(&path).map_err(|e| HorizonError::io(&path, e))?;
    Ok(Some(VersionJson::parse(&data)?))
}

pub fn write_installed_manifest(metadata_store_path: &Path, manifest: &InstalledManifest) -> Result<()> {
    horizon_core::fsutil::atomic_write_json(metadata_store_path.join(INSTALLED_MANIFEST_FILE), manifest)
}

/// Full install/migrate pipeline for an existing instance: vanilla Minecraft
/// version + optional Fabric loader, stored in independent component stores.
pub async fn install_version_inner(
    manager: &mut InstanceManager,
    name: &str,
    mc_version_request: &str,
    loader: Option<&str>,
    loader_version_request: &str,
) -> Result<InstallSummary> {
    let mut instance = manager.get(name)?;
    let stores = manager.stores(name)?;
    let store_of = |kind: ComponentKind| -> Result<&StoreRecord> {
        stores
            .iter()
            .find(|s| s.kind == kind)
            .ok_or_else(|| HorizonError::Storage(format!("instance '{name}' lacks component {kind}")))
    };
    let libraries = store_of(ComponentKind::Libraries)?.clone();
    let assets = store_of(ComponentKind::Assets)?.clone();
    let runtime = store_of(ComponentKind::Runtime)?.clone();
    let fabric_store = store_of(ComponentKind::Fabric)?.clone();
    let metadata = store_of(ComponentKind::Metadata)?.clone();

    let dl = manager.downloader()?;
    let manifest = fetch_manifest(&dl, false).await?;
    let entry = resolve_version_entry(&manifest, mc_version_request).ok_or_else(|| {
        HorizonError::NotFound(format!(
            "Minecraft version '{mc_version_request}' not found in Mojang version manifest"
        ))
    })?;
    let mc_id = entry.id.clone();
    let version_json = fetch_version_json(&dl, entry).await?;

    let os = OsInfo::current();
    let features = FeatureFlags::default();
    let vanilla = install_vanilla(
        &dl,
        manager.storage.objects(),
        &mc_id,
        &version_json,
        &InstallDirs {
            libraries_dir: &libraries.path,
            assets_dir: &assets.path,
            runtime_dir: &runtime.path,
            metadata_store_dir: Some(&metadata.path),
        },
        &os,
        &features,
        manager.config.network.max_download_concurrency.max(1),
    )
    .await?;

    // Determine effective loader: explicit argument, else keep existing instance loader.
    let effective_loader: Option<String> = match loader {
        Some(l) if l.eq_ignore_ascii_case("none") || l.eq_ignore_ascii_case("vanilla") => None,
        Some(l) => Some(l.to_ascii_lowercase()),
        None => instance.loader.clone(),
    };
    if let Some(l) = &effective_loader {
        if l != "fabric" {
            return Err(HorizonError::Unsupported(format!(
                "unsupported loader '{l}' (HORIZON supports Fabric)"
            )));
        }
    }

    let mut fabric_record: Option<FabricInstallRecord> = None;
    let mut fabric_downloaded = 0usize;
    let mut fabric_cached = 0usize;
    let mut loader_version: Option<String> = None;
    if effective_loader.as_deref() == Some("fabric") {
        let client = FabricClient::new(&dl);
        let installed_fabric = install_fabric(
            &client,
            manager.storage.objects(),
            Some(&manager.registry),
            &FabricInstallDirs {
                libraries_dir: &libraries.path,
                fabric_dir: &fabric_store.path,
            },
            &mc_id,
            loader_version_request,
        )
        .await?;
        fabric_downloaded = installed_fabric.downloaded_files;
        fabric_cached = installed_fabric.cached_files;
        loader_version = Some(installed_fabric.loader_version.clone());
        fabric_record = Some(FabricInstallRecord {
            mc_version: mc_id.clone(),
            loader_version: installed_fabric.loader_version.clone(),
            profile_hash: installed_fabric.profile_hash.clone(),
            profile_rel_path: installed_fabric.profile_rel_path.clone(),
        });
        let _ = FabricProfileRecord {
            mc_version: mc_id.clone(),
            loader_version: installed_fabric.loader_version.clone(),
            profile_hash: installed_fabric.profile_hash.clone(),
            created_at: now_unix(),
        };
    } else {
        // Vanilla: ensure stale Fabric profile reference does not linger.
        loader_version = None;
    }

    let java_major = effective_java_major(&version_json, instance.java_major);
    let now = now_unix();
    let installed_manifest = InstalledManifest {
        format: 1,
        version_id: mc_id.clone(),
        vanilla: vanilla.clone(),
        fabric: fabric_record.clone(),
        installed_at: now,
    };
    write_installed_manifest(&metadata.path, &installed_manifest)?;
    // Persist the version JSON in metadata store for offline launches.
    let version_bytes = serde_json::to_vec_pretty(&serde_json::to_value(&version_json)?)?;
    horizon_core::fsutil::atomic_write(metadata.path.join(VERSION_JSON_FILE), &version_bytes)?;

    // Update dependencies snapshot.
    let mut deps: Vec<DependencyRecord> = Vec::new();
    deps.push(DependencyRecord {
        id: 0,
        instance_id: instance.id.clone(),
        kind: "minecraft".into(),
        ref_name: mc_id.clone(),
        version_req: None,
        resolved_version: Some(mc_id.clone()),
        source: Some("mojang".into()),
    });
    if let Some(lv) = &loader_version {
        deps.push(DependencyRecord {
            id: 0,
            instance_id: instance.id.clone(),
            kind: "fabric-loader".into(),
            ref_name: lv.clone(),
            version_req: Some(loader_version_request.to_string()),
            resolved_version: Some(lv.clone()),
            source: Some("fabric-meta".into()),
        });
    }

    instance.minecraft_version = Some(mc_id.clone());
    instance.loader = effective_loader.clone();
    instance.loader_version = loader_version.clone();
    instance.java_major = Some(java_major);
    instance.state = "installed".into();
    instance.updated_at = now;

    // Write instance descriptor + snapshots, refresh metadata manifest.
    horizon_storage::manager::write_instance_descriptor(&metadata.path, &instance)?;
    horizon_storage::manager::write_metadata_snapshot(
        &metadata.path,
        "dependencies.json",
        &serde_json::to_value(&deps)?,
    )?;
    let _ = manager.storage.refresh_manifest(&metadata);

    // Transactional registry update.
    manager.registry.run_tx(|conn| {
        horizon_registry::db::update_instance(conn, &instance)?;
        horizon_registry::db::replace_dependencies(conn, &instance.id, &deps)?;
        for (kind, version) in [
            (ComponentKind::Libraries, mc_id.clone()),
            (ComponentKind::Assets, mc_id.clone()),
            (
                ComponentKind::Fabric,
                loader_version.clone().unwrap_or_else(|| "none".into()),
            ),
            (ComponentKind::Runtime, format!("java{java_major}")),
        ] {
            if let Some(s) = stores.iter().find(|s| s.kind == kind) {
                let comp = ComponentRecord {
                    id: horizon_storage::manager::component_id(&instance.id, kind),
                    instance_id: instance.id.clone(),
                    kind,
                    store_id: s.id.clone(),
                    version: Some(version),
                    checksum: None,
                    state: "installed".into(),
                    metadata: json!({"encrypted": s.encrypted}),
                    updated_at: now,
                };
                horizon_registry::db::upsert_component(conn, &comp)?;
            }
        }
        Ok(())
    })?;
    let _ = manager.registry.audit(
        "installer",
        "install_version",
        &json!({
            "instance": name,
            "minecraft": mc_id,
            "loader": effective_loader,
            "loader_version": loader_version,
            "java_major": java_major,
        }),
    );

    let mut warnings = vanilla.warnings.clone();
    if effective_loader.is_none() && loader.is_some() && loader.map(|l| l.eq_ignore_ascii_case("fabric")).unwrap_or(false) {
        warnings.push("Fabric was requested but not installed".into());
    }

    Ok(InstallSummary {
        instance: name.to_string(),
        minecraft_version: mc_id,
        loader: effective_loader,
        loader_version,
        java_major,
        downloaded_files: vanilla.downloaded_files + fabric_downloaded,
        cached_files: vanilla.cached_files + fabric_cached,
        legacy_natives_extracted: vanilla.legacy_natives_extracted,
        warnings,
    })
}

/// Everything needed to construct a launch command after the VFS is mounted.
#[derive(Debug, Clone)]
pub struct LaunchPlan {
    pub instance: InstanceRecord,
    pub stores: Vec<StoreRecord>,
    pub java_bin: PathBuf,
    pub java_version: String,
    pub version: VersionJson,
    pub installed: InstalledManifest,
    pub fabric: Option<FabricProfileJson>,
    pub log4j_path: PathBuf,
    pub hlog_dir: PathBuf,
    pub notes: Vec<String>,
}

impl LaunchPlan {
    pub fn build_command(&self, game_dir: &Path, auth: &AuthSession) -> Result<LaunchCommand> {
        self.build_command_with_options(game_dir, auth, &LaunchOptions::default())
    }

    pub fn build_command_with_options(
        &self,
        game_dir: &Path,
        auth: &AuthSession,
        options: &LaunchOptions,
    ) -> Result<LaunchCommand> {
        let libs_dir = game_dir.join("libraries");
        let natives_dir = game_dir.join("natives");
        let assets_dir = game_dir.join("assets");
        let mut features = FeatureFlags::default();
        if let Some((w, h)) = options.resolution {
            features.has_custom_resolution = true;
            features.custom_resolution_width = Some(w);
            features.custom_resolution_height = Some(h);
        }
        let extras = LaunchExtras {
            fabric: self.fabric.clone(),
            launcher_name: "horizon".into(),
            launcher_version: env!("CARGO_PKG_VERSION").into(),
            features,
            os: OsInfo::current(),
            extra_jvm_args: self.instance.jvm_args.clone(),
            ram_mb: self.instance.ram_mb,
            version_type: None,
            quick_play_path: None,
            quick_play_singleplayer: options.quick_play_singleplayer.clone(),
            client_id: auth.client_id.clone(),
            resolution: options.resolution,
        };
        build_launch_command(
            &self.java_bin,
            &self.version,
            &self.installed.vanilla,
            self.fabric.as_ref(),
            auth,
            &LaunchPaths {
                game_dir: game_dir.to_path_buf(),
                libraries_dir: libs_dir,
                natives_dir,
                assets_dir,
                log4j_config: Some(self.log4j_path.clone()),
            },
            &extras,
        )
    }
}

/// Verify stores and prepare Java/Fabric/Log4j for launching an instance.
pub async fn prepare_launch_plan(manager: &mut InstanceManager, name: &str) -> Result<LaunchPlan> {
    let instance = manager.get(name)?;
    let stores = manager.stores(name)?;
    let store_of = |kind: ComponentKind| -> Result<StoreRecord> {
        stores
            .iter()
            .find(|s| s.kind == kind)
            .cloned()
            .ok_or_else(|| HorizonError::Storage(format!("instance '{name}' lacks component {kind}")))
    };
    // Fast pre-check for required metadata before touching the network.
    let mc_version = instance.minecraft_version.clone().ok_or_else(|| {
        HorizonError::InvalidInput(format!(
            "instance '{name}' has no Minecraft version installed; install one with `horizon instance migrate {name} --minecraft <version>` or `horizon fabric install <version> --instance {name}`"
        ))
    })?;
    let mut notes: Vec<String> = Vec::new();
    for store in &stores {
        if !store.path.is_dir() {
            return Err(HorizonError::Storage(format!(
                "store for component {} ({}) is unavailable at {}",
                store.kind,
                store.id,
                store.path.display()
            )));
        }
        let sv = manager
            .storage
            .verify_store_record(&manager.registry, &manager.keystore, store);
        if !sv.ok {
            return Err(HorizonError::Integrity(format!(
                "store for component {} failed verification ({}): missing={:?} mismatched={:?} error={:?}",
                store.kind,
                store.id,
                sv.report.missing_files,
                sv.report.mismatched_files,
                sv.error
            )));
        }
    }
    let metadata = store_of(ComponentKind::Metadata)?;
    let runtime = store_of(ComponentKind::Runtime)?;
    let fabric_store = store_of(ComponentKind::Fabric)?;
    let logs_store = store_of(ComponentKind::Logs)?;

    let installed = read_installed_manifest(&metadata.path)?.ok_or_else(|| {
        HorizonError::NotFound(format!(
            "instance '{name}' has no installed.json manifest; run installation first"
        ))
    })?;
    let version = read_saved_version_json(&metadata.path)?.ok_or_else(|| {
        HorizonError::NotFound(format!(
            "instance '{name}' has no saved version.json; reinstall the Minecraft version"
        ))
    })?;
    if installed.version_id != mc_version {
        return Err(HorizonError::Integrity(format!(
            "instance '{name}' metadata says Minecraft {mc_version} but installed manifest says {}",
            installed.version_id
        )));
    }
    let java_major = instance.java_major.unwrap_or(installed.vanilla.java_major);
    let (java_bin, java_version) = if let Some(jp) = &instance.java_path {
        let p = PathBuf::from(jp);
        let text = check_explicit_java(&p, Some(java_major))?;
        (p, text.lines().next().unwrap_or("").to_string())
    } else {
        let dl = manager.downloader()?;
        let bin = ensure_java(&dl, &runtime, manager.storage.objects(), java_major).await?;
        let text = horizon_minecraft::java::run_java_version(&bin)?;
        // Refresh runtime manifest after JRE extraction.
        let _ = manager.storage.refresh_manifest(&runtime);
        (bin, text.lines().next().unwrap_or("").to_string())
    };

    let fabric = if instance.loader.as_deref() == Some("fabric") {
        let lv = instance.loader_version.clone().ok_or_else(|| {
            HorizonError::Integrity(format!("instance '{name}' has loader=fabric but no loader_version"))
        })?;
        let profile = load_saved_profile(&fabric_store.path, &mc_version, &lv).map_err(|e| {
            HorizonError::Integrity(format!(
                "Fabric profile {lv} for {mc_version} missing from fabric store: {e}"
            ))
        })?;
        if let Some(rec) = &installed.fabric {
            if rec.loader_version != lv {
                notes.push(format!(
                    "instance loader_version {lv} differs from installed manifest {}",
                    rec.loader_version
                ));
            }
        }
        Some(profile)
    } else {
        None
    };
    let log4j_path = write_log4j_config(&metadata.path)?;
    let hlog_dir = logs_store.path.join("hlog");
    Ok(LaunchPlan {
        instance,
        stores,
        java_bin,
        java_version,
        version,
        installed,
        fabric,
        log4j_path,
        hlog_dir,
        notes,
    })
}
