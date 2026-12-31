use crate::compat::CompatWorkspace;
use crate::fuse_fs::{mount_fuse, unmount_fuse_path, MountedFuse};
use crate::mapping::LayoutMap;
use horizon_core::config::HorizonPaths;
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_core::time::now_unix;
use horizon_crypto::keystore::KeyStore;
use horizon_registry::Registry;
use horizon_storage::StorageManager;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountInfo {
    pub instance_id: String,
    pub instance_name: String,
    pub session_id: String,
    pub mode: String,
    pub game_dir: PathBuf,
    pub created_at: i64,
    pub pid: u32,
    pub warnings: Vec<String>,
}

pub enum ActiveMount {
    Fuse {
        mounted: MountedFuse,
        info: MountInfo,
        warnings: Vec<String>,
    },
    Compat {
        workspace: CompatWorkspace,
        info: MountInfo,
        warnings: Vec<String>,
    },
}

impl ActiveMount {
    pub fn mode(&self) -> &str {
        match self {
            ActiveMount::Fuse { info, .. } => &info.mode,
            ActiveMount::Compat { info, .. } => &info.mode,
        }
    }

    pub fn game_dir(&self) -> &Path {
        match self {
            ActiveMount::Fuse { info, .. } => &info.game_dir,
            ActiveMount::Compat { workspace, .. } => workspace.game_dir(),
        }
    }

    pub fn info(&self) -> &MountInfo {
        match self {
            ActiveMount::Fuse { info, .. } => info,
            ActiveMount::Compat { info, .. } => info,
        }
    }

    pub fn warnings(&self) -> &[String] {
        match self {
            ActiveMount::Fuse { warnings, .. } => warnings,
            ActiveMount::Compat { warnings, .. } => warnings,
        }
    }

    /// Tear down the mount/workspace and synchronize manifests. Returns
    /// human-readable notes (including compatibility-mode sync results).
    pub fn finish(
        self,
        paths: &HorizonPaths,
        storage: &StorageManager,
        registry: &Registry,
    ) -> Result<Vec<String>> {
        let mut notes = Vec::new();
        let (info, refresh_needed) = match self {
            ActiveMount::Fuse { mounted, info, .. } => {
                let mount_path = mounted.mount_path.clone();
                let _ = unmount_fuse_path(&mount_path);
                drop(mounted);
                (info, true)
            }
            ActiveMount::Compat { workspace, info, .. } => {
                let report = workspace.finish()?;
                notes.push(format!(
                    "compat sync: {} encrypted file(s) updated, {} root file(s) updated, {} file(s) removed",
                    report.synced_encrypted, report.synced_fallback, report.removed_files
                ));
                if !report.observed_log_files.is_empty() {
                    notes.push(format!(
                        "observed game/mod log files in logs store: {}",
                        report.observed_log_files.join(", ")
                    ));
                }
                for w in report.warnings {
                    notes.push(format!("warning: {w}"));
                }
                (info, true)
            }
        };
        if refresh_needed {
            if let Err(e) = refresh_instance_manifests(storage, registry, &info.instance_name) {
                notes.push(format!("warning: manifest refresh failed: {e}"));
            }
        }
        remove_mount_info(paths, &info.session_id)?;
        Ok(notes)
    }
}

pub fn mount_info_path(paths: &HorizonPaths, session_id: &str) -> PathBuf {
    paths.vfs_dir().join(format!("{session_id}.json"))
}

pub fn write_mount_info(paths: &HorizonPaths, info: &MountInfo) -> Result<()> {
    fsutil::atomic_write_json(mount_info_path(paths, &info.session_id), info)
}

pub fn remove_mount_info(paths: &HorizonPaths, session_id: &str) -> Result<()> {
    let p = mount_info_path(paths, session_id);
    if p.exists() {
        fs::remove_file(&p).ctx(&p)?;
    }
    Ok(())
}

pub fn list_mounts(paths: &HorizonPaths) -> Vec<MountInfo> {
    let dir = paths.vfs_dir();
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(info) = fsutil::read_json::<MountInfo>(&p) {
                    out.push(info);
                }
            }
        }
    }
    out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
    out
}

pub fn find_mount_info(paths: &HorizonPaths, selector: &str) -> Option<MountInfo> {
    list_mounts(paths)
        .into_iter()
        .find(|m| m.session_id == selector || m.instance_name == selector || m.session_id.starts_with(selector))
}

/// Refresh store manifests for all stores of an instance (after game writes).
pub fn refresh_instance_manifests(
    storage: &StorageManager,
    registry: &Registry,
    instance_name: &str,
) -> Result<()> {
    let instance = registry
        .get_instance_by_name(instance_name)?
        .ok_or_else(|| HorizonError::NotFound(format!("instance not found: {instance_name}")))?;
    let stores = registry.list_stores_for_instance(&instance.id)?;
    for s in stores {
        if s.path.is_dir() {
            let _ = storage.refresh_manifest(&s);
        }
    }
    Ok(())
}

/// Mount (or prepare compatibility workspace for) an instance session.
/// `requested_mode` is one of `auto`, `fuse`, `compat`.
pub fn mount_instance(
    paths: &HorizonPaths,
    registry: &Registry,
    keystore: &KeyStore,
    instance_name: &str,
    session_id: &str,
    requested_mode: &str,
) -> Result<ActiveMount> {
    paths.ensure_runtime()?;
    let map = LayoutMap::build(registry, instance_name)?;
    map.prepare_backing_dirs()?;
    let cryptos = map.resolve_cryptos(keystore)?;
    let mode = requested_mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "auto" | "fuse" | "compat") {
        return Err(HorizonError::InvalidInput(format!(
            "unknown VFS mode '{requested_mode}' (expected auto, fuse or compat)"
        )));
    }

    let mut warnings: Vec<String> = Vec::new();
    let mount_path = paths.mount_dir(instance_name, session_id);
    let logs_store = map
        .mounts
        .iter()
        .find(|m| m.top == "logs")
        .map(|m| m.store_path.clone());
    let observed_log = logs_store.map(|p| p.join(".horizon").join("observed-events.jsonl"));

    let try_fuse = || -> Result<MountedFuse> {
        mount_fuse(map.clone(), cryptos.clone(), &mount_path, observed_log.clone())
    };

    match mode.as_str() {
        "fuse" => {
            let mounted = try_fuse()?;
            let info = MountInfo {
                instance_id: map.instance_id.to_string(),
                instance_name: map.instance_name.clone(),
                session_id: session_id.to_string(),
                mode: "fuse".into(),
                game_dir: mount_path.clone(),
                created_at: now_unix(),
                pid: std::process::id(),
                warnings: warnings.clone(),
            };
            write_mount_info(paths, &info)?;
            Ok(ActiveMount::Fuse {
                mounted,
                info,
                warnings,
            })
        }
        "compat" => {
            warnings.push("compatibility mode requested explicitly (VFS mode = compat)".into());
            let staging = paths.staging_dir(session_id);
            if let Some(parent) = staging.parent() {
                fsutil::ensure_private_dir(parent)?;
            }
            let workspace = CompatWorkspace::prepare(&staging, session_id, &map, cryptos)?;
            warnings.extend(workspace.warnings.clone());
            let info = MountInfo {
                instance_id: map.instance_id.to_string(),
                instance_name: map.instance_name.clone(),
                session_id: session_id.to_string(),
                mode: "compat".into(),
                game_dir: workspace.game_dir().to_path_buf(),
                created_at: now_unix(),
                pid: std::process::id(),
                warnings: warnings.clone(),
            };
            write_mount_info(paths, &info)?;
            Ok(ActiveMount::Compat {
                workspace,
                info,
                warnings,
            })
        }
        _ => {
            match try_fuse() {
                Ok(mounted) => {
                    let info = MountInfo {
                        instance_id: map.instance_id.to_string(),
                        instance_name: map.instance_name.clone(),
                        session_id: session_id.to_string(),
                        mode: "fuse".into(),
                        game_dir: mount_path.clone(),
                        created_at: now_unix(),
                        pid: std::process::id(),
                        warnings: warnings.clone(),
                    };
                    write_mount_info(paths, &info)?;
                    Ok(ActiveMount::Fuse {
                        mounted,
                        info,
                        warnings,
                    })
                }
                Err(e) => {
                    warnings.push(format!(
                        "FUSE unavailable or failed ({e}); falling back to compatibility mode"
                    ));
                    let staging = paths.staging_dir(session_id);
                    if let Some(parent) = staging.parent() {
                        fsutil::ensure_private_dir(parent)?;
                    }
                    let workspace = CompatWorkspace::prepare(&staging, session_id, &map, cryptos)?;
                    warnings.extend(workspace.warnings.clone());
                    let info = MountInfo {
                        instance_id: map.instance_id.to_string(),
                        instance_name: map.instance_name.clone(),
                        session_id: session_id.to_string(),
                        mode: "compat".into(),
                        game_dir: workspace.game_dir().to_path_buf(),
                        created_at: now_unix(),
                        pid: std::process::id(),
                        warnings: warnings.clone(),
                    };
                    write_mount_info(paths, &info)?;
                    Ok(ActiveMount::Compat {
                        workspace,
                        info,
                        warnings,
                    })
                }
            }
        }
    }
}

/// Recover a stale mount/workspace left behind by a crashed supervisor.
/// Returns notes describing what was done.
pub fn recover_stale_mount(
    paths: &HorizonPaths,
    registry: &Registry,
    keystore: &KeyStore,
    storage: &StorageManager,
    selector: &str,
) -> Result<Vec<String>> {
    let info = find_mount_info(paths, selector).ok_or_else(|| {
        HorizonError::NotFound(format!("no active or stale VFS mount matches '{selector}'"))
    })?;
    let mut notes = Vec::new();
    if info.mode == "fuse" {
        unmount_fuse_path(&info.game_dir)?;
        remove_mount_info(paths, &info.session_id)?;
        notes.push(format!(
            "unmounted stale FUSE mount {} ({})",
            info.game_dir.display(),
            info.session_id
        ));
    } else {
        let workspace = CompatWorkspace::recover(&info.game_dir, registry, keystore)?;
        let report = workspace.finish()?;
        remove_mount_info(paths, &info.session_id)?;
        notes.push(format!(
            "recovered compatibility workspace {}: {} encrypted file(s), {} root file(s) synchronized, {} observed log file(s)",
            info.game_dir.display(),
            report.synced_encrypted,
            report.synced_fallback,
            report.observed_log_files.len()
        ));
        for w in report.warnings {
            notes.push(format!("warning: {w}"));
        }
    }
    let _ = refresh_instance_manifests(storage, registry, &info.instance_name);
    Ok(notes)
}

/// Scan for orphaned compatibility staging workspaces (state file present)
/// even when their mount info file was already removed.
pub fn find_orphan_staging(paths: &HorizonPaths) -> Result<Vec<PathBuf>> {
    let base = paths.runtime_dir.join("staging");
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(&base) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() && p.join(crate::compat::STATE_FILE).is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}
