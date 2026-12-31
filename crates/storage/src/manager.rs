use crate::layout::{filesystem_info, FilesystemInfo};
use crate::object_store::ObjectStore;
use crate::store::{
    init_store_dir, load_manifest, manifest_exists, refresh_manifest, save_manifest,
    scan_store_files, verify_store, FileEntry, StoreManifest, StoreManifestFormat, VerifyReport,
};
use horizon_core::config::{HorizonConfig, HorizonPaths};
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_core::ids::{ContentItemId, InstanceId, ModItemId, StoreId};
use horizon_core::time::now_unix;
use horizon_core::ComponentKind;
use horizon_crypto::hash::{sha256_file, sha256_hex};
use horizon_crypto::keystore::{KeyStore, StoreCrypto};
use horizon_crypto::EncryptedFile;
use horizon_registry::db as rdb;
use horizon_registry::{
    ComponentRecord, ContentItemRecord, DependencyRecord, InstanceRecord, ModItemRecord,
    Registry, StoreRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub fn component_id(instance_id: &InstanceId, kind: ComponentKind) -> String {
    format!("{}:{}", instance_id.as_str(), kind.as_str())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreLocation {
    pub store_id: StoreId,
    pub instance_id: Option<InstanceId>,
    pub instance_name: Option<String>,
    pub kind: ComponentKind,
    pub path: PathBuf,
    pub root_base: PathBuf,
    pub exists: bool,
    pub encrypted: bool,
    pub state: String,
    pub filesystem: FilesystemInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreVerification {
    pub store_id: StoreId,
    pub kind: ComponentKind,
    pub path: PathBuf,
    pub ok: bool,
    pub key_ok: bool,
    pub report: VerifyReport,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageVerification {
    pub all_ok: bool,
    pub checked_stores: usize,
    pub failed_stores: usize,
    pub stores: Vec<StoreVerification>,
    pub devices: BTreeMap<String, Vec<String>>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RebuildReport {
    pub scanned_roots: usize,
    pub stores_found: usize,
    pub instances_restored: usize,
    pub components_restored: usize,
    pub mod_items_restored: usize,
    pub content_items_restored: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub removed: Vec<String>,
    pub freed_bytes: u64,
    pub kept: usize,
}

pub struct StorageManager {
    paths: HorizonPaths,
    config: HorizonConfig,
    objects: ObjectStore,
}

impl StorageManager {
    pub fn new(paths: HorizonPaths, config: HorizonConfig) -> Self {
        let objects = ObjectStore::new(config.object_pool(&paths));
        Self {
            paths,
            config,
            objects,
        }
    }

    pub fn paths(&self) -> &HorizonPaths {
        &self.paths
    }

    pub fn config(&self) -> &HorizonConfig {
        &self.config
    }

    pub fn objects(&self) -> &ObjectStore {
        &self.objects
    }

    pub fn store_root(&self, kind: ComponentKind) -> PathBuf {
        self.config.store_root(&self.paths, kind)
    }

    /// Create the twelve independent stores for a new instance. No database
    /// rows are written here; call `register_stores` inside the instance
    /// creation transaction.
    pub fn create_instance_stores(
        &self,
        keystore: &mut KeyStore,
        instance_id: &InstanceId,
        name: &str,
        root_overrides: &BTreeMap<ComponentKind, PathBuf>,
        encrypt_overrides: &BTreeMap<ComponentKind, bool>,
    ) -> Result<Vec<StoreRecord>> {
        let now = now_unix();
        let mut created: Vec<(StoreId, PathBuf)> = Vec::new();
        let mut records = Vec::new();
        let result = (|| -> Result<()> {
            for kind in ComponentKind::ALL {
                let base_root_cfg = root_overrides
                    .get(&kind)
                    .cloned()
                    .unwrap_or_else(|| self.store_root(kind));
                if base_root_cfg.exists() && !base_root_cfg.is_dir() {
                    return Err(HorizonError::InvalidInput(format!(
                        "store root for {kind} is not a directory: {}",
                        base_root_cfg.display()
                    )));
                }
                fsutil::ensure_private_dir(&base_root_cfg)?;
                let base_root = fs::canonicalize(&base_root_cfg).ctx(&base_root_cfg)?;
                let store_id = StoreId::new();
                let store_dir = base_root.join(store_id.as_str());
                if store_dir.exists() {
                    return Err(HorizonError::AlreadyExists(format!(
                        "store directory already exists: {}",
                        store_dir.display()
                    )));
                }
                let encrypted = encrypt_overrides
                    .get(&kind)
                    .copied()
                    .unwrap_or_else(|| kind.encrypted_by_default());
                let key_id = if encrypted {
                    let purpose = format!("store:{}", store_id.as_str());
                    let (kid, _key) = keystore.create_key(&purpose)?;
                    Some(kid)
                } else {
                    None
                };
                let manifest = StoreManifest {
                    format: StoreManifestFormat::default(),
                    store_id: store_id.clone(),
                    instance_id: instance_id.clone(),
                    instance_name: name.to_string(),
                    kind,
                    created_at: now,
                    encrypted,
                    key_id: key_id.clone(),
                    version: 1,
                    files: Vec::new(),
                    note: None,
                };
                init_store_dir(&store_dir, &manifest)?;
                created.push((store_id.clone(), store_dir.clone()));
                records.push(StoreRecord {
                    id: store_id,
                    kind,
                    path: store_dir,
                    root_base: base_root,
                    encrypted,
                    key_id,
                    state: "online".into(),
                    created_at: now,
                    updated_at: now,
                    last_verified_at: None,
                    note: Some(kind.description().to_string()),
                });
            }
            Ok(())
        })();
        if let Err(e) = result {
            for (_id, dir) in created {
                let _ = fsutil::remove_dir_all_force(&dir);
            }
            return Err(e);
        }
        Ok(records)
    }

    pub fn register_stores(registry: &Registry, stores: &[StoreRecord]) -> Result<()> {
        registry.run_tx(|conn| {
            for s in stores {
                rdb::upsert_store(conn, s)?;
            }
            Ok(())
        })
    }

    /// Register stores and their component rows in one transaction.
    pub fn register_stores_with_components(
        registry: &Registry,
        instance_id: &InstanceId,
        stores: &[StoreRecord],
    ) -> Result<()> {
        let now = now_unix();
        registry.run_tx(|conn| {
            for s in stores {
                rdb::upsert_store(conn, s)?;
                let comp = ComponentRecord {
                    id: component_id(instance_id, s.kind),
                    instance_id: instance_id.clone(),
                    kind: s.kind,
                    store_id: s.id.clone(),
                    version: Some("1".into()),
                    checksum: None,
                    state: "installed".into(),
                    metadata: json!({"encrypted": s.encrypted}),
                    updated_at: now,
                };
                rdb::upsert_component(conn, &comp)?;
            }
            Ok(())
        })
    }

    pub fn store_crypto(&self, keystore: &KeyStore, store: &StoreRecord) -> Result<Option<StoreCrypto>> {
        if !store.encrypted {
            return Ok(None);
        }
        let key_id = store
            .key_id
            .as_ref()
            .ok_or_else(|| HorizonError::Crypto(format!("encrypted store {} has no key id", store.id)))?;
        let key = keystore.get_key(key_id)?;
        Ok(Some(StoreCrypto {
            key_id: key_id.clone(),
            key,
        }))
    }

    /// Write bytes into a store, transparently encrypting for private stores.
    pub fn put_store_bytes(
        &self,
        keystore: &KeyStore,
        store: &StoreRecord,
        rel_path: &str,
        data: &[u8],
    ) -> Result<FileEntry> {
        let rel = fsutil::validate_relative_path(rel_path)?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let dest = store.path.join(&rel);
        if let Some(parent) = dest.parent() {
            fsutil::ensure_private_dir(parent)?;
        }
        if store.encrypted {
            let crypto = self
                .store_crypto(keystore, store)?
                .ok_or_else(|| HorizonError::Crypto("missing store crypto".into()))?;
            let tmp = sibling_tmp(&dest);
            let mut ef = EncryptedFile::create(&tmp, &crypto)?;
            ef.write_all_at(0, data)?;
            ef.sync_all()?;
            drop(ef);
            fs::rename(&tmp, &dest).ctx(&dest)?;
        } else {
            fsutil::atomic_write(&dest, data)?;
        }
        let entry = FileEntry {
            path: rel_str,
            size: fs::metadata(&dest).ctx(&dest)?.len(),
            sha256: sha256_file(&dest)?,
            link_target: None,
        };
        manifest_upsert(store, &entry)?;
        Ok(entry)
    }

    pub fn read_store_bytes(
        &self,
        keystore: &KeyStore,
        store: &StoreRecord,
        rel_path: &str,
    ) -> Result<Vec<u8>> {
        let rel = fsutil::validate_relative_path(rel_path)?;
        let path = store.path.join(&rel);
        if store.encrypted {
            let crypto = self
                .store_crypto(keystore, store)?
                .ok_or_else(|| HorizonError::Crypto("missing store crypto".into()))?;
            let ef = EncryptedFile::open(&path, &crypto)?;
            ef.read_all()
        } else {
            fs::read(&path).ctx(&path)
        }
    }

    pub fn remove_store_file(
        &self,
        _keystore: &KeyStore,
        store: &StoreRecord,
        rel_path: &str,
    ) -> Result<()> {
        let rel = fsutil::validate_relative_path(rel_path)?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let path = store.path.join(&rel);
        if path.exists() {
            let _ = fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
            fs::remove_file(&path).ctx(&path)?;
        }
        manifest_remove(store, &rel_str)?;
        Ok(())
    }

    pub fn refresh_manifest(&self, store: &StoreRecord) -> Result<StoreManifest> {
        refresh_manifest(&store.path)
    }

    pub fn verify_store_record(
        &self,
        registry: &Registry,
        keystore: &KeyStore,
        store: &StoreRecord,
    ) -> StoreVerification {
        let mut sv = StoreVerification {
            store_id: store.id.clone(),
            kind: store.kind,
            path: store.path.clone(),
            ok: false,
            key_ok: true,
            report: VerifyReport::default(),
            error: None,
        };
        if !store.path.is_dir() {
            sv.error = Some("store directory is missing or unplugged".into());
            let mut rep = VerifyReport::default();
            rep.store_id = store.id.to_string();
            rep.kind = store.kind.to_string();
            rep.path = store.path.to_string_lossy().to_string();
            rep.error = sv.error.clone();
            sv.report = rep;
            let _ = registry.set_store_verified(&store.id, "missing");
            return sv;
        }
        let report = verify_store(&store.path);
        sv.report = report.clone();
        if report.error.as_deref().map(|e| e.contains("manifest")).unwrap_or(false) {
            sv.error = report.error.clone();
            sv.ok = false;
            let _ = registry.set_store_verified(&store.id, "corrupt");
            return sv;
        }
        if let Ok(manifest) = load_manifest(&store.path) {
            if manifest.store_id != store.id {
                sv.ok = false;
                sv.error = Some(format!(
                    "manifest store id {} does not match registry {}",
                    manifest.store_id, store.id
                ));
                let _ = registry.set_store_verified(&store.id, "corrupt");
                return sv;
            }
            if manifest.kind != store.kind {
                sv.ok = false;
                sv.error = Some(format!(
                    "manifest kind {} does not match registry {}",
                    manifest.kind, store.kind
                ));
                let _ = registry.set_store_verified(&store.id, "corrupt");
                return sv;
            }
            if manifest.encrypted {
                match manifest.key_id.as_deref() {
                    Some(kid) => {
                        if keystore.get_key(kid).is_err() {
                            sv.key_ok = false;
                            sv.error = Some(format!("encryption key {kid} is unavailable"));
                        }
                    }
                    None => {
                        sv.key_ok = false;
                        sv.error = Some("encrypted store manifest has no key id".into());
                    }
                }
            }
        } else {
            sv.error = Some("cannot read store manifest".into());
        }
        sv.ok = report.ok && sv.key_ok && sv.error.is_none();
        let state = if sv.ok {
            "online"
        } else if report.missing_files.len() == report.checked_files && report.checked_files > 0 {
            "missing"
        } else {
            "corrupt"
        };
        let _ = registry.set_store_verified(&store.id, state);
        sv
    }

    pub fn verify_all(&self, registry: &Registry, keystore: &KeyStore) -> Result<StorageVerification> {
        let stores = registry.list_stores()?;
        let mut results = Vec::new();
        let mut devices: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut warnings = Vec::new();
        for store in &stores {
            let sv = self.verify_store_record(registry, keystore, store);
            let info = filesystem_info(&store.path);
            let key = format!(
                "{} {} (dev {}, {})",
                info.mount_point, info.fs_type, info.device_id, info.mount_point
            );
            devices
                .entry(key)
                .or_default()
                .push(format!("{}:{}", store.id, store.kind));
            if store.encrypted && !sv.key_ok {
                warnings.push(format!(
                    "store {} ({}) encryption key is unavailable",
                    store.id, store.kind
                ));
            }
            results.push(sv);
        }
        for (dev, comps) in &devices {
            if comps.len() > 1 {
                warnings.push(format!(
                    "{} stores share physical filesystem {}",
                    comps.len(),
                    dev
                ));
            }
        }
        let failed = results.iter().filter(|r| !r.ok).count();
        Ok(StorageVerification {
            all_ok: failed == 0,
            checked_stores: results.len(),
            failed_stores: failed,
            stores: results,
            devices,
            warnings,
        })
    }

    pub fn locations(&self, registry: &Registry) -> Result<Vec<StoreLocation>> {
        let stores = registry.list_stores()?;
        let instances = registry.list_instances()?;
        let inst_map: BTreeMap<InstanceId, String> = instances
            .into_iter()
            .map(|i| (i.id, i.name))
            .collect();
        let mut out = Vec::new();
        for s in stores {
            let component_inst = registry
                .query(|conn| {
                    let found: Option<String> = conn
                        .query_row(
                            "SELECT instance_id FROM components WHERE store_id = ?1",
                            rusqlite::params![s.id.as_str()],
                            |r| r.get::<_, String>(0),
                        )
                        .ok();
                    Ok(found)
                })
                .ok()
                .flatten()
                .map(InstanceId);
            let instance_name = component_inst
                .as_ref()
                .and_then(|id| inst_map.get(id).cloned());
            out.push(StoreLocation {
                filesystem: filesystem_info(&s.path),
                exists: s.path.is_dir(),
                store_id: s.id.clone(),
                instance_id: component_inst,
                instance_name,
                kind: s.kind,
                root_base: s.root_base.clone(),
                path: s.path.clone(),
                encrypted: s.encrypted,
                state: s.state.clone(),
            });
        }
        Ok(out)
    }

    /// Move a store directory to a new destination, verify it there, switch the
    /// registry pointer atomically and only then remove the old copy.
    pub fn relocate(&self, registry: &Registry, store_id: &StoreId, destination: &Path) -> Result<StoreRecord> {
        let owner = format!("relocate:{}:{}", std::process::id(), horizon_core::time::now_millis());
        let lock_key = format!("store:{}", store_id);
        registry.lock_acquire(&lock_key, &owner, 1800)?;
        let result = self.relocate_locked(registry, store_id, destination);
        let _ = registry.lock_release(&lock_key, &owner);
        result
    }

    fn relocate_locked(
        &self,
        registry: &Registry,
        store_id: &StoreId,
        destination: &Path,
    ) -> Result<StoreRecord> {
        let store = registry
            .get_store(store_id)?
            .ok_or_else(|| HorizonError::NotFound(format!("store not found: {store_id}")))?;
        let source = store.path.clone();
        if !source.is_dir() {
            return Err(HorizonError::Storage(format!(
                "source store directory is missing: {}",
                source.display()
            )));
        }
        let dest = if destination.is_absolute() {
            destination.to_path_buf()
        } else {
            std::env::current_dir()?.join(destination)
        };
        if dest == source {
            return Err(HorizonError::InvalidInput(
                "destination is the current store location".into(),
            ));
        }
        if dest.starts_with(&source) || source.starts_with(&dest) {
            return Err(HorizonError::InvalidInput(
                "destination cannot be inside the store (or contain it)".into(),
            ));
        }
        let dest_existed_empty = if dest.exists() {
            if !dest.is_dir() {
                return Err(HorizonError::AlreadyExists(format!(
                    "destination exists and is not a directory: {}",
                    dest.display()
                )));
            }
            if fs::read_dir(&dest)?.next().is_some() {
                return Err(HorizonError::AlreadyExists(format!(
                    "destination directory is not empty: {}",
                    dest.display()
                )));
            }
            true
        } else {
            false
        };

        // Source must verify before we touch anything.
        let pre = verify_store(&source);
        if !pre.ok {
            return Err(HorizonError::Integrity(format!(
                "refusing to relocate a store that fails verification: missing={:?} mismatched={:?} error={:?}",
                pre.missing_files, pre.mismatched_files, pre.error
            )));
        }

        let journal_data = json!({
            "store_id": store_id.as_str(),
            "from": source.to_string_lossy(),
            "to": dest.to_string_lossy(),
            "kind": store.kind.as_str(),
            "phase": "copying",
        });
        let journal_id = registry.journal_add("relocate", &journal_data)?;
        let cleanup_dest = |dest: &Path| {
            if dest_existed_empty {
                if let Ok(entries) = fs::read_dir(dest) {
                    for e in entries.flatten() {
                        let _ = fsutil::remove_dir_all_force(&e.path());
                    }
                }
            } else {
                let _ = fsutil::remove_dir_all_force(dest);
            }
        };
        let copy_res = (|| -> Result<()> {
            if !dest.exists() {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).ctx(parent)?;
                }
            }
            fsutil::copy_dir_all(&source, &dest, true)?;
            let manifest = load_manifest(&dest)?;
            if manifest.store_id != *store_id {
                return Err(HorizonError::Integrity(
                    "copied store manifest id mismatch".into(),
                ));
            }
            let post = verify_store(&dest);
            if !post.ok {
                return Err(HorizonError::Integrity(format!(
                    "copied store failed verification: missing={:?} mismatched={:?} error={:?}",
                    post.missing_files, post.mismatched_files, post.error
                )));
            }
            Ok(())
        })();
        if let Err(e) = copy_res {
            cleanup_dest(&dest);
            let _ = registry.journal_delete(journal_id);
            return Err(e);
        }

        let phase = json!({
            "store_id": store_id.as_str(),
            "from": source.to_string_lossy(),
            "to": dest.to_string_lossy(),
            "kind": store.kind.as_str(),
            "phase": "switching",
        });
        registry.journal_update(journal_id, "switching", Some(&phase))?;

        let dest_canon = fs::canonicalize(&dest).unwrap_or_else(|_| dest.clone());
        let new_base = dest_canon.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| dest_canon.clone());
        if let Err(e) = registry.update_store_path(store_id, &dest_canon, &new_base) {
            cleanup_dest(&dest);
            let _ = registry.journal_delete(journal_id);
            return Err(e);
        }
        let _ = registry.journal_delete(journal_id);
        // Old copy removed only after the registry points at the verified new copy.
        if let Err(e) = fsutil::remove_dir_all_force(&source) {
            let _ = registry.audit(
                "storage",
                "relocate_old_cleanup_failed",
                &json!({"store_id": store_id.as_str(), "old": source, "error": e.to_string()}),
            );
        }
        let _ = registry.audit(
            "storage",
            "relocate",
            &json!({"store_id": store_id.as_str(), "from": source, "to": dest_canon}),
        );
        registry
            .get_store(store_id)?
            .ok_or_else(|| HorizonError::NotFound(format!("store disappeared: {store_id}")))
    }

    /// Recover interrupted relocations recorded in the journal.
    pub fn recover_journal(&self, registry: &Registry) -> Result<Vec<String>> {
        let mut notes = Vec::new();
        for entry in registry.journal_list()? {
            if entry.op != "relocate" {
                notes.push(format!("journal #{} op '{}' left untouched", entry.id, entry.op));
                continue;
            }
            let store_id = entry
                .data
                .get("store_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let from = PathBuf::from(entry.data.get("from").and_then(|v| v.as_str()).unwrap_or_default());
            let to = PathBuf::from(entry.data.get("to").and_then(|v| v.as_str()).unwrap_or_default());
            let Some(store) = registry.get_store(&StoreId(store_id.clone()))? else {
                registry.journal_delete(entry.id)?;
                notes.push(format!("journal #{}: store {store_id} no longer exists, dropped", entry.id));
                continue;
            };
            if store.path == to {
                // Switch completed; remove leftover old copy.
                if from.exists() && from != to {
                    let _ = fsutil::remove_dir_all_force(&from);
                }
                registry.journal_delete(entry.id)?;
                notes.push(format!("journal #{}: relocation of {store_id} already committed, cleaned up", entry.id));
                continue;
            }
            if store.path == from && to.is_dir() {
                let valid = std::panic::catch_unwind(|| {
                    load_manifest(&to)
                        .map(|m| m.store_id == store.id)
                        .unwrap_or(false)
                        && verify_store(&to).ok
                })
                .unwrap_or(false);
                if valid {
                    let canon = fs::canonicalize(&to).unwrap_or_else(|_| to.clone());
                    let base = canon.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| canon.clone());
                    registry.update_store_path(&store.id, &canon, &base)?;
                    let _ = fsutil::remove_dir_all_force(&from);
                    registry.journal_delete(entry.id)?;
                    notes.push(format!("journal #{}: completed relocation of {store_id} to {}", entry.id, canon.display()));
                } else {
                    let _ = fsutil::remove_dir_all_force(&to);
                    registry.journal_delete(entry.id)?;
                    notes.push(format!("journal #{}: discarded incomplete copy for {store_id}", entry.id));
                }
            } else {
                // Nothing usable at destination; drop journal and any partial dest.
                if store.path == from && to.exists() {
                    let _ = fsutil::remove_dir_all_force(&to);
                }
                registry.journal_delete(entry.id)?;
                notes.push(format!("journal #{}: rolled back relocation of {store_id}", entry.id));
            }
        }
        Ok(notes)
    }

    /// Reconstruct registry rows from store manifests and metadata snapshots.
    pub fn rebuild_index(&self, registry: &Registry, keystore: &KeyStore) -> Result<RebuildReport> {
        let mut report = RebuildReport::default();
        let mut roots: BTreeSet<PathBuf> = BTreeSet::new();
        for kind in ComponentKind::ALL {
            let root = self.store_root(kind);
            if root.exists() {
                if let Ok(c) = fs::canonicalize(&root) {
                    roots.insert(c);
                }
            }
        }
        for s in registry.list_stores()? {
            for p in [s.root_base.clone(), s.path.clone()] {
                if p.exists() {
                    if let Ok(c) = fs::canonicalize(&p) {
                        roots.insert(c);
                    }
                }
            }
            if let Some(parent) = s.root_base.parent() {
                if parent.exists() {
                    if let Ok(c) = fs::canonicalize(parent) {
                        roots.insert(c);
                    }
                }
            }
        }
        report.scanned_roots = roots.len();

        // Collect candidate store directories (base root itself or direct children with manifests).
        let mut candidates: BTreeSet<PathBuf> = BTreeSet::new();
        for root in &roots {
            if manifest_exists(root) {
                candidates.insert(root.clone());
            }
            if let Ok(rd) = fs::read_dir(root) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() && manifest_exists(&p) {
                        if let Ok(c) = fs::canonicalize(&p) {
                            candidates.insert(c);
                        }
                    }
                }
            }
        }

        // Load manifests and deduplicate by store id (prefer verified copies).
        struct FoundStore {
            manifest: StoreManifest,
            path: PathBuf,
            verified: bool,
        }
        let mut by_store: BTreeMap<String, FoundStore> = BTreeMap::new();
        for path in candidates {
            let manifest = match load_manifest(&path) {
                Ok(m) => m,
                Err(e) => {
                    report.warnings.push(format!("skipping {}: {e}", path.display()));
                    continue;
                }
            };
            let verified = verify_store(&path).ok;
            match by_store.get(&manifest.store_id.0) {
                Some(existing) if existing.verified || !verified => continue,
                _ => {
                    by_store.insert(
                        manifest.store_id.0.clone(),
                        FoundStore {
                            manifest,
                            path,
                            verified,
                        },
                    );
                }
            }
        }
        report.stores_found = by_store.len();

        // Group by instance.
        let mut by_instance: BTreeMap<String, Vec<FoundStore>> = BTreeMap::new();
        for (_, fs_store) in by_store {
            by_instance
                .entry(fs_store.manifest.instance_id.0.clone())
                .or_default()
                .push(fs_store);
        }
        let now = now_unix();
        for (inst_id_raw, stores) in by_instance {
            let instance_id = InstanceId(inst_id_raw.clone());
            let meta_store = stores.iter().find(|s| s.manifest.kind == ComponentKind::Metadata);
            let mut instance_rec: Option<InstanceRecord> = None;
            if let Some(meta) = meta_store {
                match read_instance_descriptor(&meta.path) {
                    Ok(Some(rec)) => instance_rec = Some(rec),
                    Ok(None) => {}
                    Err(e) => report.warnings.push(format!(
                        "instance {inst_id_raw}: cannot read instance.json: {e}"
                    )),
                }
            }
            let instance_rec = instance_rec.unwrap_or_else(|| {
                let name = stores
                    .first()
                    .map(|s| s.manifest.instance_name.clone())
                    .unwrap_or_else(|| format!("recovered-{}", &inst_id_raw[..8.min(inst_id_raw.len())]));
                InstanceRecord {
                    id: instance_id.clone(),
                    name,
                    minecraft_version: None,
                    loader: None,
                    loader_version: None,
                    java_major: None,
                    java_path: None,
                    ram_mb: 4096,
                    jvm_args: Vec::new(),
                    state: "installed".into(),
                    created_at: stores.iter().map(|s| s.manifest.created_at).min().unwrap_or(now),
                    updated_at: now,
                    last_launch_at: None,
                }
            });
            let mut kinds_found: BTreeSet<ComponentKind> = BTreeSet::new();
            for s in &stores {
                kinds_found.insert(s.manifest.kind);
            }
            for kind in ComponentKind::ALL {
                if !kinds_found.contains(&kind) {
                    report.warnings.push(format!(
                        "instance '{}' ({instance_id}): missing store for component {kind}",
                        instance_rec.name
                    ));
                }
            }
            // Snapshot data (mod items, content items, dependencies) stored in metadata store.
            let mut mod_items: Vec<ModItemRecord> = Vec::new();
            let mut content_items: Vec<ContentItemRecord> = Vec::new();
            let mut deps: Vec<DependencyRecord> = Vec::new();
            if let Some(meta) = meta_store {
                if let Ok(Some(v)) = read_metadata_snapshot(&meta.path, "mod-items.json") {
                    match serde_json::from_value::<Vec<ModItemRecord>>(v) {
                        Ok(items) => mod_items = items,
                        Err(e) => report.warnings.push(format!("mod-items.json invalid: {e}")),
                    }
                }
                if let Ok(Some(v)) = read_metadata_snapshot(&meta.path, "content-items.json") {
                    match serde_json::from_value::<Vec<ContentItemRecord>>(v) {
                        Ok(items) => content_items = items,
                        Err(e) => report.warnings.push(format!("content-items.json invalid: {e}")),
                    }
                }
                if let Ok(Some(v)) = read_metadata_snapshot(&meta.path, "dependencies.json") {
                    match serde_json::from_value::<Vec<DependencyRecord>>(v) {
                        Ok(items) => deps = items,
                        Err(e) => report.warnings.push(format!("dependencies.json invalid: {e}")),
                    }
                }
            }
            let store_rows: Vec<StoreRecord> = stores
                .iter()
                .map(|s| {
                    let base = s
                        .path
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| s.path.clone());
                    StoreRecord {
                        id: s.manifest.store_id.clone(),
                        kind: s.manifest.kind,
                        path: s.path.clone(),
                        root_base: base,
                        encrypted: s.manifest.encrypted,
                        key_id: s.manifest.key_id.clone(),
                        state: if s.verified { "online".into() } else { "corrupt".into() },
                        created_at: s.manifest.created_at,
                        updated_at: now,
                        last_verified_at: None,
                        note: s.manifest.note.clone(),
                    }
                })
                .collect();
            registry.run_tx(|conn| {
                // Name conflicts: only insert if another instance with same name does not exist.
                match rdb::get_instance_by_name(conn, &instance_rec.name)? {
                    Some(existing) if existing.id != instance_rec.id => {
                        report.warnings.push(format!(
                            "instance name '{}' already belongs to {}, skipping restore of {}",
                            instance_rec.name, existing.id, instance_rec.id
                        ));
                    }
                    Some(_) => {
                        rdb::update_instance(conn, &instance_rec)?;
                    }
                    None => {
                        rdb::insert_instance(conn, &instance_rec)?;
                    }
                }
                for sr in &store_rows {
                    rdb::upsert_store(conn, sr)?;
                }
                for (s, row) in stores.iter().zip(store_rows.iter()) {
                    let comp = ComponentRecord {
                        id: component_id(&instance_id, s.manifest.kind),
                        instance_id: instance_id.clone(),
                        kind: s.manifest.kind,
                        store_id: row.id.clone(),
                        version: Some(s.manifest.version.to_string()),
                        checksum: None,
                        state: "installed".into(),
                        metadata: json!({
                            "encrypted": s.manifest.encrypted,
                            "files": s.manifest.files.len(),
                            "recovered": true,
                        }),
                        updated_at: now,
                    };
                    rdb::upsert_component(conn, &comp)?;
                }
                rdb::replace_mod_items(conn, &instance_id, &mod_items)?;
                rdb::replace_content_items(conn, &instance_id, &content_items)?;
                rdb::replace_dependencies(conn, &instance_id, &deps)?;
                Ok(())
            })?;
            report.instances_restored += 1;
            report.components_restored += store_rows.len();
            report.mod_items_restored += mod_items.len();
            report.content_items_restored += content_items.len();
        }
        // Silence unused keystore warning in case future key checks are added.
        let _ = keystore.key_ids().len();
        Ok(report)
    }

    /// Garbage-collect object pool entries not referenced by any store manifest
    /// or Fabric profile record.
    pub fn gc_objects(&self, registry: &Registry, dry_run: bool) -> Result<GcReport> {
        let mut referenced: BTreeSet<String> = BTreeSet::new();
        for store in registry.list_stores()? {
            if !store.path.is_dir() {
                continue;
            }
            if let Ok(manifest) = load_manifest(&store.path) {
                for f in manifest.files {
                    referenced.insert(f.sha256);
                }
            }
        }
        for fp in registry.list_fabric_profiles()? {
            referenced.insert(fp.profile_hash);
        }
        let mut removed = Vec::new();
        let mut freed = 0u64;
        let mut kept = 0usize;
        for (hash, size, path) in self.objects.list_local()? {
            if referenced.contains(&hash) {
                kept += 1;
                continue;
            }
            removed.push(hash.clone());
            freed += size;
            if !dry_run {
                let _ = fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
                fs::remove_file(&path).ctx(&path)?;
                let _ = registry.delete_object(&hash);
            }
        }
        Ok(GcReport {
            dry_run,
            removed,
            freed_bytes: freed,
            kept,
        })
    }
}

fn sibling_tmp(dest: &Path) -> PathBuf {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let name = dest.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    parent.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        horizon_core::time::now_millis()
    ))
}

fn manifest_upsert(store: &StoreRecord, entry: &FileEntry) -> Result<()> {
    let mut manifest = load_manifest(&store.path)?;
    manifest.files.retain(|f| f.path != entry.path);
    manifest.files.push(entry.clone());
    manifest.files.sort_by(|a, b| a.path.cmp(&b.path));
    manifest.version = manifest.version.saturating_add(1);
    save_manifest(&store.path, &manifest)
}

fn manifest_remove(store: &StoreRecord, rel_path: &str) -> Result<()> {
    let mut manifest = load_manifest(&store.path)?;
    manifest.files.retain(|f| f.path != rel_path);
    manifest.version = manifest.version.saturating_add(1);
    save_manifest(&store.path, &manifest)
}

// ---------- metadata snapshot helpers ----------

pub fn write_instance_descriptor(metadata_store_dir: &Path, rec: &InstanceRecord) -> Result<()> {
    fsutil::atomic_write_json(metadata_store_dir.join("instance.json"), rec)
}

pub fn read_instance_descriptor(metadata_store_dir: &Path) -> Result<Option<InstanceRecord>> {
    let path = metadata_store_dir.join("instance.json");
    if !path.exists() {
        return Ok(None);
    }
    let rec: InstanceRecord = fsutil::read_json(&path)?;
    Ok(Some(rec))
}

pub fn write_metadata_snapshot(metadata_store_dir: &Path, name: &str, value: &Value) -> Result<()> {
    fsutil::atomic_write_json(metadata_store_dir.join(name), value)
}

pub fn read_metadata_snapshot(metadata_store_dir: &Path, name: &str) -> Result<Option<Value>> {
    let path = metadata_store_dir.join(name);
    if !path.exists() {
        return Ok(None);
    }
    let v: Value = fsutil::read_json(&path)?;
    Ok(Some(v))
}

pub fn snapshot_mod_items(registry: &Registry, metadata_store_dir: &Path, instance_id: &InstanceId) -> Result<()> {
    let items = registry.list_mod_items(instance_id)?;
    write_metadata_snapshot(metadata_store_dir, "mod-items.json", &serde_json::to_value(items)?)
}

pub fn snapshot_content_items(registry: &Registry, metadata_store_dir: &Path, instance_id: &InstanceId) -> Result<()> {
    let items = registry.list_all_content_items(instance_id)?;
    write_metadata_snapshot(metadata_store_dir, "content-items.json", &serde_json::to_value(items)?)
}

pub fn snapshot_dependencies(registry: &Registry, metadata_store_dir: &Path, instance_id: &InstanceId) -> Result<()> {
    let items = registry.list_dependencies(instance_id)?;
    write_metadata_snapshot(metadata_store_dir, "dependencies.json", &serde_json::to_value(items)?)
}

/// Convenience: scan all store files (used by tests and rebuild verification).
pub fn scan_all(store_dir: &Path) -> Result<Vec<FileEntry>> {
    scan_store_files(store_dir)
}

#[allow(dead_code)]
pub fn sha256_of(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

#[allow(dead_code)]
pub fn file_hash(path: &Path) -> Result<String> {
    sha256_file(path)
}

#[allow(dead_code)]
pub fn touch_manifest(store_dir: &Path) -> Result<()> {
    let m = load_manifest(store_dir)?;
    save_manifest(store_dir, &m)
}

#[allow(dead_code)]
pub fn unused_id_types(_: ModItemId, _: ContentItemId) {}
