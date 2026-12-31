use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_core::ids::{InstanceId, StoreId};
use horizon_core::ComponentKind;
use horizon_crypto::hash::{sha256_file, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const MANIFEST_DIR: &str = ".horizon";
pub const MANIFEST_FILE: &str = "store.json";
pub const MANIFEST_FORMAT: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreManifestFormat(pub u32);

impl Default for StoreManifestFormat {
    fn default() -> Self {
        Self(MANIFEST_FORMAT)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// Present when the entry is a symlink; holds the verbatim link target.
    #[serde(default)]
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreManifest {
    pub format: StoreManifestFormat,
    pub store_id: StoreId,
    pub instance_id: InstanceId,
    pub instance_name: String,
    pub kind: ComponentKind,
    pub created_at: i64,
    pub encrypted: bool,
    pub key_id: Option<String>,
    pub version: u64,
    #[serde(default)]
    pub files: Vec<FileEntry>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VerifyReport {
    pub store_id: String,
    pub kind: String,
    pub path: String,
    pub ok: bool,
    pub checked_files: usize,
    pub missing_files: Vec<String>,
    pub mismatched_files: Vec<String>,
    pub unexpected_files: Vec<String>,
    pub error: Option<String>,
}

pub fn manifest_dir(store_dir: &Path) -> PathBuf {
    store_dir.join(MANIFEST_DIR)
}

pub fn store_manifest_path(store_dir: &Path) -> PathBuf {
    store_dir.join(MANIFEST_DIR).join(MANIFEST_FILE)
}

/// Directories every store of a given kind gets at creation time. These paths
/// are internal layout of a store and never form a shared per-instance parent.
pub fn standard_subdirs(kind: ComponentKind) -> &'static [&'static str] {
    match kind {
        ComponentKind::Metadata => &["root"],
        ComponentKind::Runtime => &["jre", "natives"],
        ComponentKind::Logs => &["hlog", "observed"],
        ComponentKind::Fabric => &["fabric"],
        _ => &[],
    }
}

pub fn init_store_dir(store_dir: &Path, manifest: &StoreManifest) -> Result<()> {
    fsutil::ensure_private_dir(store_dir)?;
    for sub in standard_subdirs(manifest.kind) {
        fsutil::ensure_private_dir(&store_dir.join(sub))?;
    }
    fsutil::ensure_private_dir(&manifest_dir(store_dir))?;
    save_manifest(store_dir, manifest)?;
    Ok(())
}

pub fn save_manifest(store_dir: &Path, manifest: &StoreManifest) -> Result<()> {
    fsutil::ensure_private_dir(&manifest_dir(store_dir))?;
    fsutil::atomic_write_json(store_manifest_path(store_dir), manifest)
}

pub fn load_manifest(store_dir: &Path) -> Result<StoreManifest> {
    let path = store_manifest_path(store_dir);
    let manifest: StoreManifest = fsutil::read_json(&path)?;
    if manifest.format.0 != MANIFEST_FORMAT {
        return Err(HorizonError::Integrity(format!(
            "unsupported store manifest format {} in {}",
            manifest.format.0,
            path.display()
        )));
    }
    if manifest.store_id.as_str().is_empty() || manifest.instance_id.as_str().is_empty() {
        return Err(HorizonError::Integrity(format!(
            "store manifest missing identifiers: {}",
            path.display()
        )));
    }
    Ok(manifest)
}

pub fn manifest_exists(store_dir: &Path) -> bool {
    store_manifest_path(store_dir).is_file()
}

/// Enumerate regular files of a store excluding the `.horizon` metadata directory.
/// Returns relative unix-style paths.
pub fn list_store_files(store_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    if !store_dir.exists() {
        return Ok(out);
    }
    for entry in walkdir::WalkDir::new(store_dir)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .filter_entry(|e| !(e.depth() == 1 && e.file_name() == MANIFEST_DIR))
    {
        let entry = entry.map_err(|e| HorizonError::Storage(format!("walk error in {}: {e}", store_dir.display())))?;
        if entry.file_type().is_file() || entry.file_type().is_symlink() {
            let rel = entry
                .path()
                .strip_prefix(store_dir)
                .map_err(|e| HorizonError::Other(e.to_string()))?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| HorizonError::Security("non-UTF-8 file name in store".into()))?
                .replace('\\', "/");
            out.push((rel_str, entry.path().to_path_buf()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

pub fn scan_store_files(store_dir: &Path) -> Result<Vec<FileEntry>> {
    let mut out = Vec::new();
    for (rel, path) in list_store_files(store_dir)? {
        let meta = fs::symlink_metadata(&path).ctx(&path)?;
        if meta.file_type().is_symlink() {
            // Symlinks are stored verbatim and never followed while indexing.
            let target = fs::read_link(&path).ctx(&path)?;
            let target_str = target
                .to_str()
                .ok_or_else(|| HorizonError::Security("non-UTF-8 symlink target in store".into()))?
                .to_string();
            out.push(FileEntry {
                path: rel,
                size: target_str.len() as u64,
                sha256: sha256_hex(target_str.as_bytes()),
                link_target: Some(target_str),
            });
        } else {
            let sha256 = sha256_file(&path)?;
            out.push(FileEntry {
                path: rel,
                size: meta.len(),
                sha256,
                link_target: None,
            });
        }
    }
    Ok(out)
}

/// Recompute the file table of a store and persist the manifest. Bumps version.
pub fn refresh_manifest(store_dir: &Path) -> Result<StoreManifest> {
    let mut manifest = load_manifest(store_dir)?;
    manifest.files = scan_store_files(store_dir)?;
    manifest.version = manifest.version.saturating_add(1);
    save_manifest(store_dir, &manifest)?;
    Ok(manifest)
}

/// Compare on-disk contents with the manifest.
pub fn verify_store(store_dir: &Path) -> VerifyReport {
    let mut report = VerifyReport {
        store_id: String::new(),
        kind: String::new(),
        path: store_dir.to_string_lossy().to_string(),
        ok: false,
        checked_files: 0,
        missing_files: Vec::new(),
        mismatched_files: Vec::new(),
        unexpected_files: Vec::new(),
        error: None,
    };
    if !store_dir.is_dir() {
        report.error = Some("store directory is missing".into());
        return report;
    }
    let manifest = match load_manifest(store_dir) {
        Ok(m) => m,
        Err(e) => {
            report.error = Some(format!("cannot read store manifest: {e}"));
            return report;
        }
    };
    report.store_id = manifest.store_id.to_string();
    report.kind = manifest.kind.to_string();
    let mut expected: BTreeMap<String, &FileEntry> = BTreeMap::new();
    for f in &manifest.files {
        expected.insert(f.path.clone(), f);
    }
    let actual_files = match list_store_files(store_dir) {
        Ok(v) => v,
        Err(e) => {
            report.error = Some(format!("cannot list store files: {e}"));
            return report;
        }
    };
    let mut actual_paths = BTreeMap::new();
    for (rel, path) in actual_files {
        actual_paths.insert(rel, path);
    }
    for (rel, entry) in &expected {
        report.checked_files += 1;
        match actual_paths.get(rel) {
            None => report.missing_files.push(rel.clone()),
            Some(path) => {
                let meta = match fs::symlink_metadata(path) {
                    Ok(m) => m,
                    Err(e) => {
                        report.error = Some(format!("stat failed for {}: {e}", path.display()));
                        continue;
                    }
                };
                if let Some(expected_target) = &entry.link_target {
                    if !meta.file_type().is_symlink() {
                        report.mismatched_files.push(rel.clone());
                        continue;
                    }
                    match fs::read_link(path) {
                        Ok(t) if t.to_string_lossy() == *expected_target => {}
                        _ => report.mismatched_files.push(rel.clone()),
                    }
                    continue;
                }
                if meta.file_type().is_symlink() || !meta.is_file() {
                    report.mismatched_files.push(rel.clone());
                    continue;
                }
                if meta.len() != entry.size {
                    report.mismatched_files.push(rel.clone());
                    continue;
                }
                match sha256_file(path) {
                    Ok(h) if h.eq_ignore_ascii_case(&entry.sha256) => {}
                    Ok(_) => report.mismatched_files.push(rel.clone()),
                    Err(e) => {
                        report.mismatched_files.push(rel.clone());
                        report.error = Some(format!("hash failed for {rel}: {e}"));
                    }
                }
            }
        }
    }
    for rel in actual_paths.keys() {
        if !expected.contains_key(rel) {
            report.unexpected_files.push(rel.clone());
        }
    }
    report.ok = report.missing_files.is_empty()
        && report.mismatched_files.is_empty()
        && report.error.is_none();
    report
}
