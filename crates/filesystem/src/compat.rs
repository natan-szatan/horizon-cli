//! Compatibility mode ("compat"): when FUSE is unavailable or explicitly
//! disabled, HORIZON prepares an ephemeral workspace. Plain stores are exposed
//! through symlinks (data stays in its independent store), while encrypted
//! stores (worlds, observed logs) and generic root files are materialized in
//! the ephemeral runtime directory and synchronized back on session end.
//! Every use of this mode is reported.

use crate::mapping::{LayoutMap, StoreMount};
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_core::ids::{InstanceId, StoreId};
use horizon_core::ComponentKind;
use horizon_crypto::hash::sha256_file;
use horizon_crypto::keystore::{KeyStore, StoreCrypto};
use horizon_crypto::EncryptedFile;
use horizon_registry::Registry;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const STATE_FILE: &str = ".horizon-compat.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineEntry {
    pub size: u64,
    pub mtime_ns: i128,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatMountState {
    pub top: String,
    pub kind: ComponentKind,
    pub store_id: StoreId,
    pub store_path: PathBuf,
    pub subdir: String,
    pub files: BTreeMap<String, BaselineEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatState {
    pub format: u32,
    pub session_id: String,
    pub instance_id: InstanceId,
    pub instance_name: String,
    pub encrypted_mounts: Vec<CompatMountState>,
    pub fallback_files: BTreeMap<String, BaselineEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CompatFinishReport {
    pub observed_log_files: Vec<String>,
    pub synced_encrypted: usize,
    pub synced_fallback: usize,
    pub removed_files: usize,
    pub warnings: Vec<String>,
}

pub struct CompatWorkspace {
    pub root: PathBuf,
    pub map: LayoutMap,
    pub cryptos: HashMap<StoreId, StoreCrypto>,
    pub state: CompatState,
    pub warnings: Vec<String>,
}

fn mtime_ns(meta: &fs::Metadata) -> i128 {
    meta.mtime() as i128 * 1_000_000_000i128 + meta.mtime_nsec() as i128
}

fn walk_files(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    if !root.exists() {
        return Ok(out);
    }
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .filter_entry(|e| e.file_name() != ".horizon" && e.file_name() != STATE_FILE)
    {
        let e = entry.map_err(|e| HorizonError::Filesystem(format!("walk error: {e}")))?;
        if e.file_type().is_symlink() {
            continue;
        }
        if e.file_type().is_file() {
            let rel = e
                .path()
                .strip_prefix(root)
                .map_err(|e| HorizonError::Other(e.to_string()))?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| HorizonError::Filesystem("non-UTF-8 file name in workspace".into()))?
                .replace('\\', "/");
            out.push((rel_str, e.path().to_path_buf()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn baseline_entry(path: &Path) -> Result<BaselineEntry> {
    let meta = fs::metadata(path).ctx(path)?;
    let sha256 = sha256_file(path)?;
    Ok(BaselineEntry {
        size: meta.len(),
        mtime_ns: mtime_ns(&meta),
        sha256,
    })
}

fn write_encrypted_file(dest: &Path, crypto: &StoreCrypto, data: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).ctx(parent)?;
    }
    let tmp = dest.with_file_name(format!(
        ".{}.tmp-{}-{}",
        dest.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        std::process::id(),
        horizon_core::time::now_millis()
    ));
    let mut ef = EncryptedFile::create(&tmp, crypto)?;
    ef.write_all_at(0, data)?;
    ef.sync_all()?;
    drop(ef);
    fs::rename(&tmp, dest).ctx(dest)?;
    Ok(())
}

fn read_encrypted_file(src: &Path, crypto: &StoreCrypto) -> Result<Vec<u8>> {
    let ef = EncryptedFile::open(src, crypto)?;
    ef.read_all()
}

fn record_observed_event(logs_store: &Path, path: &str) -> Result<()> {
    let log_file = logs_store.join(".horizon").join("observed-events.jsonl");
    if let Some(parent) = log_file.parent() {
        fs::create_dir_all(parent).ctx(parent)?;
    }
    let line = format!(
        "{{\"ts\":{},\"event\":\"observed_log_file_write\",\"path\":{}}}\n",
        horizon_core::time::now_unix(),
        serde_json::to_string(path).unwrap_or_else(|_| "\"?\"".into())
    );
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_file)
        .ctx(&log_file)?;
    f.write_all(line.as_bytes()).ctx(&log_file)?;
    Ok(())
}

impl CompatWorkspace {
    /// Materialize the compatibility workspace into `staging_root`.
    pub fn prepare(
        staging_root: &Path,
        session_id: &str,
        map: &LayoutMap,
        cryptos: HashMap<StoreId, StoreCrypto>,
    ) -> Result<Self> {
        map.prepare_backing_dirs()?;
        if staging_root.exists() {
            // Only a previously emptied/owned staging dir may be reused.
            if fs::read_dir(staging_root)
                .map(|mut it| it.next().is_some())
                .unwrap_or(true)
            {
                return Err(HorizonError::AlreadyExists(format!(
                    "staging directory already exists and is not empty: {}",
                    staging_root.display()
                )));
            }
        }
        fsutil::ensure_private_dir(staging_root)?;
        let mut warnings = Vec::new();
        let fs_info = horizon_storage::layout::filesystem_info(staging_root);
        if fs_info.fs_type != "tmpfs" && fs_info.fs_type != "ramfs" {
            warnings.push(format!(
                "compatibility staging directory {} is on persistent filesystem {}; decrypted worlds temporarily touch disk",
                staging_root.display(),
                fs_info.fs_type
            ));
        }
        warnings.push(
            "FUSE is not used: compatibility mode exposes plain stores via symlinks and decrypts encrypted stores into an ephemeral staging directory".to_string(),
        );

        let mut encrypted_mounts = Vec::new();
        let shadowed = map.shadowed_names();

        for m in &map.mounts {
            if m.encrypted {
                let crypto = cryptos.get(&m.store_id).ok_or_else(|| {
                    HorizonError::Crypto(format!("missing key for encrypted mount {}", m.top))
                })?;
                let stage_dir = staging_root.join(&m.top);
                fsutil::ensure_private_dir(&stage_dir)?;
                let mut files = BTreeMap::new();
                // Decrypt existing files into the ephemeral workspace.
                if m.backing_root.is_dir() {
                    for (rel, _phys) in walk_files(&m.backing_root)? {
                        let src = m.backing_root.join(&rel);
                        let data = read_encrypted_file(&src, crypto)?;
                        let dest = stage_dir.join(&rel);
                        if let Some(parent) = dest.parent() {
                            fsutil::ensure_private_dir(parent)?;
                        }
                        fsutil::atomic_write(&dest, &data)?;
                        files.insert(rel, baseline_entry(&dest)?);
                    }
                }
                encrypted_mounts.push(CompatMountState {
                    top: m.top.clone(),
                    kind: m.store_kind,
                    store_id: m.store_id.clone(),
                    store_path: m.store_path.clone(),
                    subdir: m.subdir.clone(),
                    files,
                });
            } else {
                fs::create_dir_all(&m.backing_root).ctx(&m.backing_root)?;
                let link = staging_root.join(&m.top);
                std::os::unix::fs::symlink(&m.backing_root, &link).ctx(&link)?;
            }
        }

        // Fallback (generic game root) is real files copied into the staging root.
        let mut fallback_files = BTreeMap::new();
        let fb = &map.fallback;
        if fb.backing_root.is_dir() {
            if fb.encrypted {
                let crypto = cryptos.get(&fb.store_id).ok_or_else(|| {
                    HorizonError::Crypto("missing key for encrypted fallback store".into())
                })?;
                for (rel, _phys) in walk_files(&fb.backing_root)? {
                    let data = read_encrypted_file(&fb.backing_root.join(&rel), crypto)?;
                    let dest = staging_root.join(&rel);
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent).ctx(parent)?;
                    }
                    fsutil::atomic_write(&dest, &data)?;
                    fallback_files.insert(rel, baseline_entry(&dest)?);
                }
            } else {
                for entry in fs::read_dir(&fb.backing_root).ctx(&fb.backing_root)? {
                    let entry = entry.ctx(&fb.backing_root)?;
                    let name = entry.file_name().to_string_lossy().to_string();
                    if shadowed.contains(&name) || name == STATE_FILE {
                        continue;
                    }
                    fsutil::copy_dir_all(
                        &entry.path(),
                        &staging_root.join(&name),
                        false,
                    )
                    .or_else(|e| {
                        // copy_dir_all refuses non-directories; copy single files directly.
                        if entry.path().is_file() {
                            let dest = staging_root.join(&name);
                            fsutil::copy_file_exact(&entry.path(), &dest)
                        } else {
                            Err(e)
                        }
                    })?;
                }
                for (rel, path) in walk_files(staging_root)? {
                    if rel == STATE_FILE {
                        continue;
                    }
                    let top = rel.split('/').next().unwrap_or("");
                    if shadowed.iter().any(|s| s == top) {
                        continue;
                    }
                    fallback_files.insert(rel, baseline_entry(&path)?);
                }
            }
        }

        let state = CompatState {
            format: 1,
            session_id: session_id.to_string(),
            instance_id: map.instance_id.clone(),
            instance_name: map.instance_name.clone(),
            encrypted_mounts,
            fallback_files,
        };
        fsutil::atomic_write_json(staging_root.join(STATE_FILE), &state)?;
        Ok(Self {
            root: staging_root.to_path_buf(),
            map: map.clone(),
            cryptos,
            state,
            warnings,
        })
    }

    pub fn game_dir(&self) -> &Path {
        &self.root
    }

    /// Reopen an interrupted compatibility workspace from its staged state.
    pub fn recover(staging_root: &Path, registry: &Registry, keystore: &KeyStore) -> Result<Self> {
        let state_path = staging_root.join(STATE_FILE);
        if !state_path.is_file() {
            return Err(HorizonError::NotFound(format!(
                "no compatibility state file in {}",
                staging_root.display()
            )));
        }
        let state: CompatState = fsutil::read_json(&state_path)?;
        let instance = registry
            .get_instance(&state.instance_id)?
            .ok_or_else(|| HorizonError::NotFound(format!("instance {} not found", state.instance_id)))?;
        let map = LayoutMap::build(registry, &instance.name)?;
        let cryptos = map.resolve_cryptos(keystore)?;
        let warnings = vec![format!(
            "recovered interrupted compatibility workspace for instance '{}' (session {})",
            instance.name, state.session_id
        )];
        Ok(Self {
            root: staging_root.to_path_buf(),
            map,
            cryptos,
            state,
            warnings,
        })
    }

    /// Synchronize staged changes back to the independent stores and remove the
    /// ephemeral workspace.
    pub fn finish(&self) -> Result<CompatFinishReport> {
        let mut report = CompatFinishReport::default();
        let shadowed: Vec<String> = self.map.shadowed_names();
        let state_path = self.root.join(STATE_FILE);

        // 1. Encrypted mounts: encrypt new/changed files, delete removed ones.
        for ms in &self.state.encrypted_mounts {
            let stage_dir = self.root.join(&ms.top);
            let crypto = self.cryptos.get(&ms.store_id).ok_or_else(|| {
                HorizonError::Crypto(format!("missing key for encrypted mount {}", ms.top))
            })?;
            // Find backing dir (respecting subdir).
            let mount = self
                .map
                .mounts
                .iter()
                .find(|m| m.top == ms.top)
                .ok_or_else(|| HorizonError::Filesystem(format!("mount {} missing from layout", ms.top)))?;
            let backing_root = if ms.subdir.is_empty() {
                ms.store_path.clone()
            } else {
                ms.store_path.join(&ms.subdir)
            };
            let _ = mount;
            fs::create_dir_all(&backing_root).ctx(&backing_root)?;
            let current = walk_files(&stage_dir)?;
            let mut seen = BTreeMap::new();
            for (rel, path) in &current {
                let entry = baseline_entry(path)?;
                seen.insert(rel.clone(), entry.clone());
                let old = ms.files.get(rel);
                let changed = match old {
                    None => true,
                    Some(o) => o.size != entry.size || o.mtime_ns != entry.mtime_ns || o.sha256 != entry.sha256,
                };
                if changed {
                    let data = fs::read(path).ctx(path)?;
                    let dest = backing_root.join(rel);
                    write_encrypted_file(&dest, crypto, &data)?;
                    report.synced_encrypted += 1;
                    if ms.top == "logs" {
                        record_observed_event(&ms.store_path, rel)?;
                        report.observed_log_files.push(rel.clone());
                    }
                } else if ms.top == "logs" {
                    // Pre-existing observed logs are still game-created log files.
                    report.observed_log_files.push(rel.clone());
                }
            }
            for rel in ms.files.keys() {
                if !seen.contains_key(rel) {
                    let dest = backing_root.join(rel);
                    if dest.exists() {
                        fs::remove_file(&dest).ctx(&dest)?;
                    }
                    report.removed_files += 1;
                }
            }
        }

        // 2. Fallback (generic root files) sync.
        let fb = &self.map.fallback;
        fs::create_dir_all(&fb.backing_root).ctx(&fb.backing_root)?;
        let mut current_fallback: BTreeMap<String, PathBuf> = BTreeMap::new();
        for entry in fs::read_dir(&self.root).ctx(&self.root)? {
            let entry = entry.ctx(&self.root)?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name == STATE_FILE || shadowed.contains(&name) {
                continue;
            }
            let p = entry.path();
            let meta = fs::symlink_metadata(&p).ctx(&p)?;
            if meta.file_type().is_symlink() {
                report.warnings.push(format!(
                    "symlink '{}' created in compatibility workspace root was not persisted",
                    name
                ));
                continue;
            }
            if meta.is_file() {
                current_fallback.insert(name, p);
            } else if meta.is_dir() {
                for (rel, path) in walk_files(&p)? {
                    current_fallback.insert(format!("{name}/{rel}"), path);
                }
            }
        }
        let mut seen_fb = BTreeMap::new();
        for (rel, path) in &current_fallback {
            let entry = baseline_entry(path)?;
            seen_fb.insert(rel.clone(), entry.clone());
            let old = self.state.fallback_files.get(rel);
            let changed = match old {
                None => true,
                Some(o) => o.size != entry.size || o.mtime_ns != entry.mtime_ns || o.sha256 != entry.sha256,
            };
            if changed {
                let data = fs::read(path).ctx(path)?;
                let dest = fb.backing_root.join(rel);
                if fb.encrypted {
                    let crypto = self.cryptos.get(&fb.store_id).ok_or_else(|| {
                        HorizonError::Crypto("missing key for encrypted fallback store".into())
                    })?;
                    write_encrypted_file(&dest, crypto, &data)?;
                } else {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent).ctx(parent)?;
                    }
                    fsutil::atomic_write(&dest, &data)?;
                }
                report.synced_fallback += 1;
            }
        }
        for rel in self.state.fallback_files.keys() {
            if !seen_fb.contains_key(rel) {
                let dest = fb.backing_root.join(rel);
                if dest.exists() {
                    fs::remove_file(&dest).ctx(&dest)?;
                    report.removed_files += 1;
                }
                // Clean up now-empty parent directories inside the fallback store.
                if let Some(parent) = dest.parent() {
                    if parent != fb.backing_root {
                        let _ = fs::remove_dir(parent);
                    }
                }
            }
        }

        // 3. Remove ephemeral workspace.
        let _ = fs::remove_file(&state_path);
        fsutil::remove_dir_all_force(&self.root)?;
        Ok(report)
    }
}

#[allow(dead_code)]
pub fn mount_descriptions(map: &LayoutMap) -> Vec<(String, PathBuf, bool)> {
    map.mounts
        .iter()
        .map(|m: &StoreMount| (m.top.clone(), m.store_path.clone(), m.encrypted))
        .collect()
}

#[allow(dead_code)]
pub fn unused_component_kind() -> ComponentKind {
    ComponentKind::Worlds
}
