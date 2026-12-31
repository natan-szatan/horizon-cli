use crate::manager::{validate_instance_name, InstanceManager};
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_core::ids::{ContentItemId, InstanceId, ModItemId};
use horizon_core::time::{file_timestamp, now_unix};
use horizon_core::ComponentKind;
use horizon_crypto::file::{is_henc_file, read_header as henc_read_header, EncryptedFile};
use horizon_crypto::hash::sha256_file;
use horizon_crypto::keystore::StoreCrypto;
use horizon_logging::{decode_file, write_records_to_hlog, HlogConfig, HlogKey};
use horizon_registry::db as rdb;
use horizon_registry::{
    ComponentRecord, ContentItemRecord, DependencyRecord, InstanceRecord, ModItemRecord,
    StoreRecord,
};
use horizon_storage::manager::component_id;
use horizon_storage::store::list_store_files;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const BACKUP_FORMAT: &str = "hbackup-v1";
const MAX_RESTORE_BYTES: u64 = 200 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupInfo {
    pub instance: String,
    pub name: String,
    pub path: PathBuf,
    pub archive_sha256: String,
    pub archive_size: u64,
    pub stored_size: u64,
    pub created_at: i64,
    pub files: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RestoreReport {
    pub instance: String,
    pub restored_files: usize,
    pub rekeyed_hlog_sessions: usize,
    pub replaced_existing: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum BackupFileMode {
    Plain,
    Decrypted,
    RawHlog,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupStoreInfo {
    kind: ComponentKind,
    encrypted: bool,
    key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupFileEntry {
    kind: ComponentKind,
    rel_path: String,
    size: u64,
    mode: BackupFileMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    format: String,
    created_at: i64,
    created_by: String,
    source_instance: InstanceRecord,
    stores: Vec<BackupStoreInfo>,
    files: Vec<BackupFileEntry>,
    warnings: Vec<String>,
}

struct EncReader {
    ef: EncryptedFile,
    pos: u64,
    len: u64,
}

impl Read for EncReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - self.pos) as usize;
        let n = self
            .ef
            .read_at(self.pos, &mut buf[..want])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        self.pos += n as u64;
        Ok(n)
    }
}

fn tmp_sibling(dest: &Path) -> PathBuf {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let name = dest.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    parent.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        horizon_core::time::now_millis()
    ))
}

fn crypto_for(manager: &InstanceManager, store: &StoreRecord) -> Result<StoreCrypto> {
    manager
        .storage
        .store_crypto(&manager.keystore, store)?
        .ok_or_else(|| HorizonError::Crypto(format!("store {} ({}) is not encrypted", store.id, store.kind)))
}

fn decrypt_to_file(ef: &EncryptedFile, dest: &Path) -> Result<()> {
    let len = ef.plaintext_len();
    let mut out = File::create(dest).ctx(dest)?;
    let mut pos = 0u64;
    let mut buf = vec![0u8; 1024 * 1024];
    while pos < len {
        let n = ef.read_at(pos, &mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).ctx(dest)?;
        pos += n as u64;
    }
    out.sync_all().ctx(dest)?;
    Ok(())
}

/// Encrypt a plaintext file into a new HENC container at `dest` (streaming).
fn encrypt_file_stream(src: &Path, dest: &Path, crypto: &StoreCrypto) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).ctx(parent)?;
    }
    let tmp = tmp_sibling(dest);
    let mut input = File::open(src).ctx(src)?;
    {
        let mut ef = EncryptedFile::create(&tmp, crypto)?;
        let mut offset = 0u64;
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = input.read(&mut buf).ctx(src)?;
            if n == 0 {
                break;
            }
            ef.write_all_at(offset, &buf[..n])?;
            offset += n as u64;
        }
        ef.sync_all()?;
    }
    fs::rename(&tmp, dest).ctx(dest)?;
    Ok(())
}

/// Re-encrypt an HENC file from one store key directly to another.
fn reencrypt_file(src: &Path, dest: &Path, src_crypto: &StoreCrypto, dst_crypto: &StoreCrypto) -> Result<()> {
    let src_ef = EncryptedFile::open(src, src_crypto)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).ctx(parent)?;
    }
    let tmp = tmp_sibling(dest);
    {
        let mut dst_ef = EncryptedFile::create(&tmp, dst_crypto)?;
        let len = src_ef.plaintext_len();
        let mut pos = 0u64;
        let mut buf = vec![0u8; 1024 * 1024];
        while pos < len {
            let n = src_ef.read_at(pos, &mut buf)?;
            if n == 0 {
                break;
            }
            dst_ef.write_all_at(pos, &buf[..n])?;
            pos += n as u64;
        }
        dst_ef.sync_all()?;
    }
    fs::rename(&tmp, dest).ctx(dest)?;
    Ok(())
}

fn append_bytes<W: Write>(builder: &mut tar::Builder<W>, path: &str, data: &[u8]) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_cksum();
    builder
        .append_data(&mut header, path, data)
        .map_err(|e| HorizonError::Other(format!("tar append failed for {path}: {e}")))
}

fn collect_dir_files(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return Ok(out);
    }
    for entry in walkdir::WalkDir::new(root).follow_links(false).min_depth(1) {
        let e = entry.map_err(|e| HorizonError::Other(format!("walk error: {e}")))?;
        if e.file_type().is_file() || e.file_type().is_symlink() {
            let rel = e
                .path()
                .strip_prefix(root)
                .map_err(|e| HorizonError::Other(e.to_string()))?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| HorizonError::Security("non-UTF-8 file name in backup".into()))?
                .replace('\\', "/");
            out.push((rel_str, e.path().to_path_buf()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn rewrite_snapshots(
    src_meta_dir: &Path,
    dst_meta_dir: &Path,
    new_rec: &InstanceRecord,
) -> Result<(Vec<ModItemRecord>, Vec<ContentItemRecord>, Vec<DependencyRecord>)> {
    let read_opt = |name: &str| -> Result<Option<serde_json::Value>> {
        let p = src_meta_dir.join(name);
        if !p.exists() {
            return Ok(None);
        }
        Ok(Some(fsutil::read_json(&p)?))
    };
    let mut mod_items: Vec<ModItemRecord> = match read_opt("mod-items.json")? {
        Some(v) => serde_json::from_value(v).unwrap_or_default(),
        None => Vec::new(),
    };
    for item in &mut mod_items {
        item.id = ModItemId::new();
        item.instance_id = new_rec.id.clone();
    }
    let mut content_items: Vec<ContentItemRecord> = match read_opt("content-items.json")? {
        Some(v) => serde_json::from_value(v).unwrap_or_default(),
        None => Vec::new(),
    };
    for item in &mut content_items {
        item.id = ContentItemId::new();
        item.instance_id = new_rec.id.clone();
    }
    let mut deps: Vec<DependencyRecord> = match read_opt("dependencies.json")? {
        Some(v) => serde_json::from_value(v).unwrap_or_default(),
        None => Vec::new(),
    };
    for d in &mut deps {
        d.id = 0;
        d.instance_id = new_rec.id.clone();
    }
    fs::create_dir_all(dst_meta_dir).ctx(dst_meta_dir)?;
    fsutil::atomic_write_json(dst_meta_dir.join("mod-items.json"), &mod_items)?;
    fsutil::atomic_write_json(dst_meta_dir.join("content-items.json"), &content_items)?;
    fsutil::atomic_write_json(dst_meta_dir.join("dependencies.json"), &deps)?;
    Ok((mod_items, content_items, deps))
}

/// Build an encrypted backup of an instance into its backups store.
pub fn create_backup(manager: &mut InstanceManager, name: &str) -> Result<BackupInfo> {
    let rec = manager.get(name)?;
    let stores = manager.stores(name)?;
    let backups_store = stores
        .iter()
        .find(|s| s.kind == ComponentKind::Backups)
        .cloned()
        .ok_or_else(|| HorizonError::Storage(format!("instance '{name}' has no backups store")))?;
    if !backups_store.path.is_dir() {
        return Err(HorizonError::Storage(format!(
            "backups store is unavailable: {}",
            backups_store.path.display()
        )));
    }
    let backups_crypto = crypto_for(manager, &backups_store)?;

    let workdir = manager.paths.downloads_tmp_dir().join(format!(
        "backup-{}-{}",
        std::process::id(),
        horizon_core::time::now_millis()
    ));
    fsutil::ensure_private_dir(&workdir)?;
    let result = (|| -> Result<BackupInfo> {
        let archive_path = workdir.join("archive.tar.zst");
        let now = now_unix();
        let mut manifest = BackupManifest {
            format: BACKUP_FORMAT.to_string(),
            created_at: now,
            created_by: format!("horizon-cli/{}", env!("CARGO_PKG_VERSION")),
            source_instance: rec.clone(),
            stores: Vec::new(),
            files: Vec::new(),
            warnings: Vec::new(),
        };
        // Scan stores (all except backups itself).
        let mut plan: Vec<(ComponentKind, String, PathBuf, BackupFileMode)> = Vec::new();
        for store in &stores {
            if store.kind == ComponentKind::Backups {
                continue;
            }
            if !store.path.is_dir() {
                return Err(HorizonError::Storage(format!(
                    "store {} ({}) is unavailable at {}; cannot create a complete backup",
                    store.kind,
                    store.id,
                    store.path.display()
                )));
            }
            manifest.stores.push(BackupStoreInfo {
                kind: store.kind,
                encrypted: store.encrypted,
                key_id: store.key_id.clone(),
            });
            let src_crypto = if store.encrypted {
                Some(crypto_for(manager, store)?)
            } else {
                None
            };
            for (rel, path) in list_store_files(&store.path)? {
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) => {
                        manifest.warnings.push(format!("cannot stat {}: {e}", path.display()));
                        continue;
                    }
                };
                if meta.file_type().is_symlink() {
                    manifest
                        .warnings
                        .push(format!("symlink skipped in backup: {}:{rel}", store.kind));
                    continue;
                }
                let is_hlog = store.kind == ComponentKind::Logs
                    && rel.starts_with("hlog/")
                    && rel.ends_with(".hlog");
                let mode = if is_hlog {
                    BackupFileMode::RawHlog
                } else if store.encrypted {
                    if is_henc_file(&path) {
                        BackupFileMode::Decrypted
                    } else {
                        manifest.warnings.push(format!(
                            "unexpected non-HENC file skipped in encrypted store {}: {rel}",
                            store.kind
                        ));
                        continue;
                    }
                } else {
                    BackupFileMode::Plain
                };
                let _ = &src_crypto;
                manifest.files.push(BackupFileEntry {
                    kind: store.kind,
                    rel_path: rel.clone(),
                    size: meta.len(),
                    mode,
                });
                plan.push((store.kind, rel, path, mode));
            }
        }

        // Write archive: backup.json + stores/<kind>/<rel>.
        {
            let file = File::create(&archive_path).ctx(&archive_path)?;
            let encoder = zstd::stream::write::Encoder::new(file, 3)
                .map_err(|e| HorizonError::Other(format!("zstd encoder: {e}")))?;
            let mut builder = tar::Builder::new(encoder);
            let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
            append_bytes(&mut builder, "backup.json", &manifest_bytes)?;
            let mut temp_counter = 0u64;
            for (kind, rel, path, mode) in &plan {
                let archive_rel = format!("stores/{}/{}", kind.as_str(), rel);
                match mode {
                    BackupFileMode::Plain | BackupFileMode::RawHlog => {
                        builder
                            .append_path_with_name(path, &archive_rel)
                            .map_err(|e| HorizonError::Other(format!("tar append {archive_rel}: {e}")))?;
                    }
                    BackupFileMode::Decrypted => {
                        let store = stores.iter().find(|s| s.kind == *kind).unwrap();
                        let crypto = crypto_for(manager, store)?;
                        let ef = EncryptedFile::open(path, &crypto)?;
                        temp_counter += 1;
                        let tmp_plain = workdir.join(format!("plain-{temp_counter}.tmp"));
                        decrypt_to_file(&ef, &tmp_plain)?;
                        builder
                            .append_path_with_name(&tmp_plain, &archive_rel)
                            .map_err(|e| HorizonError::Other(format!("tar append {archive_rel}: {e}")))?;
                        let _ = fs::remove_file(&tmp_plain);
                    }
                }
            }
            let encoder = builder
                .into_inner()
                .map_err(|e| HorizonError::Other(format!("tar finalize: {e}")))?;
            let file = encoder
                .finish()
                .map_err(|e| HorizonError::Other(format!("zstd finalize: {e}")))?;
            file.sync_all().ctx(&archive_path)?;
        }
        let archive_size = fs::metadata(&archive_path).ctx(&archive_path)?.len();
        let archive_sha256 = sha256_file(&archive_path)?;

        // Encrypt into the backups store.
        let mut file_name = format!("{}-{}.hbackup", name, file_timestamp());
        let mut dest = backups_store.path.join(&file_name);
        let mut n = 1;
        while dest.exists() {
            n += 1;
            file_name = format!("{}-{}-{}.hbackup", name, file_timestamp(), n);
            dest = backups_store.path.join(&file_name);
        }
        {
            let mut input = File::open(&archive_path).ctx(&archive_path)?;
            let mut ef = EncryptedFile::create(&dest, &backups_crypto)?;
            let mut offset = 0u64;
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let read = input.read(&mut buf).ctx(&archive_path)?;
                if read == 0 {
                    break;
                }
                ef.write_all_at(offset, &buf[..read])?;
                offset += read as u64;
            }
            ef.sync_all()?;
        }
        let stored_size = fs::metadata(&dest).ctx(&dest)?.len();
        manager.storage.refresh_manifest(&backups_store)?;
        let _ = manager.registry.audit(
            "backup",
            "create",
            &json!({
                "instance": name,
                "backup": file_name,
                "archive_sha256": archive_sha256,
                "files": plan.len(),
                "stored_bytes": stored_size,
            }),
        );
        Ok(BackupInfo {
            instance: name.to_string(),
            name: file_name,
            path: dest,
            archive_sha256,
            archive_size,
            stored_size,
            created_at: now,
            files: plan.len(),
            warnings: manifest.warnings.clone(),
        })
    })();
    let _ = fsutil::remove_dir_all_force(&workdir);
    result
}

fn locate_backup(manager: &InstanceManager, backup: &Path) -> Result<PathBuf> {
    if backup.is_file() {
        return Ok(backup.to_path_buf());
    }
    let name_str = backup.to_string_lossy().to_string();
    let stores = manager.registry.list_stores()?;
    for s in stores.iter().filter(|s| s.kind == ComponentKind::Backups) {
        let candidates = [
            s.path.join(backup),
            s.path.join(format!("{name_str}.hbackup")),
        ];
        for c in candidates {
            if c.is_file() {
                return Ok(c);
            }
        }
        if backup.file_name().is_some() {
            let direct = s.path.join(backup.file_name().unwrap());
            if direct.is_file() {
                return Ok(direct);
            }
        }
    }
    Err(HorizonError::NotFound(format!(
        "backup file not found: {} (checked backups stores)",
        backup.display()
    )))
}

/// Restore a backup into an instance named `name`. If `name` exists it is only
/// replaced when `confirm_replace` is true; replacement happens atomically in
/// the registry after the new stores have been fully restored and verified.
pub fn restore_backup(
    manager: &mut InstanceManager,
    name: &str,
    backup: &Path,
    confirm_replace: bool,
) -> Result<(InstanceRecord, RestoreReport)> {
    validate_instance_name(name)?;
    let backup_path = locate_backup(manager, backup)?;
    let existing = manager.registry.get_instance_by_name(name)?;
    if existing.is_some() && !confirm_replace {
        return Err(HorizonError::AlreadyExists(format!(
            "instance '{name}' already exists; restoring would replace it (pass --yes to confirm)"
        )));
    }
    // Open HENC backup with the key id from its header.
    let henc_header = henc_read_header(&backup_path)?;
    let key_id = henc_header.key_id.clone();
    let backup_crypto = StoreCrypto {
        key_id: key_id.clone(),
        key: manager.keystore.get_key(&key_id).map_err(|e| {
            HorizonError::Crypto(format!(
                "cannot unlock backup {}: key {key_id} unavailable ({e})",
                backup_path.display()
            ))
        })?,
    };
    let ef = EncryptedFile::open(&backup_path, &backup_crypto)?;
    let reader = EncReader {
        len: ef.plaintext_len(),
        ef,
        pos: 0,
    };
    let decoder = zstd::stream::read::Decoder::new(reader)
        .map_err(|e| HorizonError::Other(format!("zstd decoder: {e}")))?;
    let mut archive = tar::Archive::new(decoder);

    let workdir = manager.paths.downloads_tmp_dir().join(format!(
        "restore-{}-{}",
        std::process::id(),
        horizon_core::time::now_millis()
    ));
    fsutil::ensure_private_dir(&workdir)?;
    let outcome = (|| -> Result<(InstanceRecord, RestoreReport)> {
        // Safe extraction of the archive into the temp workdir.
        let entries = archive
            .entries()
            .map_err(|e| HorizonError::Integrity(format!("cannot read backup archive: {e}")))?;
        let mut total_bytes = 0u64;
        for entry in entries {
            let mut entry = entry.map_err(|e| HorizonError::Integrity(format!("backup tar entry error: {e}")))?;
            let entry_type = entry.header().entry_type();
            let raw_path = entry
                .path()
                .map_err(|e| HorizonError::Integrity(format!("backup tar path error: {e}")))?
                .to_path_buf();
            let path_str = raw_path
                .to_str()
                .ok_or_else(|| HorizonError::Security("non-UTF-8 path in backup archive".into()))?;
            let rel = fsutil::validate_relative_path(path_str)?;
            if !(rel == Path::new("backup.json") || rel.starts_with("stores")) {
                return Err(HorizonError::Security(format!(
                    "unexpected path in backup archive: {path_str}"
                )));
            }
            let dest = workdir.join(&rel);
            if entry_type.is_dir() {
                fs::create_dir_all(&dest).ctx(&dest)?;
                continue;
            }
            if !entry_type.is_file() {
                return Err(HorizonError::Security(format!(
                    "unsafe entry type in backup archive at {path_str}"
                )));
            }
            let declared = entry.size();
            total_bytes = total_bytes.saturating_add(declared);
            if total_bytes > MAX_RESTORE_BYTES {
                return Err(HorizonError::Security("backup archive exceeds extraction size limit".into()));
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).ctx(parent)?;
            }
            let mut out = File::create(&dest).ctx(&dest)?;
            let copied = io::copy(&mut entry, &mut out).map_err(|e| HorizonError::Integrity(format!("backup extract failed: {e}")))?;
            if copied != declared {
                return Err(HorizonError::Integrity(format!(
                    "truncated entry in backup archive: {path_str}"
                )));
            }
            out.sync_all().ctx(&dest)?;
        }
        let manifest_path = workdir.join("backup.json");
        if !manifest_path.is_file() {
            return Err(HorizonError::Integrity("backup archive has no backup.json".into()));
        }
        let manifest: BackupManifest = fsutil::read_json(&manifest_path)?;
        if manifest.format != BACKUP_FORMAT {
            return Err(HorizonError::Integrity(format!(
                "unsupported backup format '{}'",
                manifest.format
            )));
        }

        // Create new independent stores for the restored instance.
        let new_id = InstanceId::new();
        let new_stores = manager.storage.create_instance_stores(
            &mut manager.keystore,
            &new_id,
            name,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )?;
        let build = (|| -> Result<(InstanceRecord, RestoreReport, Vec<ModItemRecord>, Vec<ContentItemRecord>, Vec<DependencyRecord>)> {
            let now = now_unix();
            let mut new_rec = manifest.source_instance.clone();
            new_rec.id = new_id.clone();
            new_rec.name = name.to_string();
            new_rec.state = "installed".into();
            new_rec.created_at = now;
            new_rec.updated_at = now;
            new_rec.last_launch_at = None;
            if let Some(jp) = &new_rec.java_path {
                if !Path::new(jp).is_file() {
                    new_rec.java_path = None;
                }
            }
            let mut warnings: Vec<String> = manifest.warnings.clone();
            let mut restored_files = 0usize;
            let mut rekeyed_sessions = 0usize;
            let store_by_kind: BTreeMap<ComponentKind, &StoreRecord> =
                new_stores.iter().map(|s| (s.kind, s)).collect();
            let target_cryptos: BTreeMap<ComponentKind, StoreCrypto> = new_stores
                .iter()
                .filter(|s| s.encrypted)
                .map(|s| Ok((s.kind, crypto_for(manager, s)?)))
                .collect::<Result<_>>()?;

            // --- HLOG files from logs stores: decode with the old key, re-encrypt with the new key ---
            let old_logs_key_id = manifest
                .stores
                .iter()
                .find(|s| s.kind == ComponentKind::Logs)
                .and_then(|s| s.key_id.clone());
            let old_logs_crypto: Option<StoreCrypto> = old_logs_key_id
                .as_ref()
                .and_then(|kid| manager.keystore.get_key(kid).ok().map(|key| StoreCrypto { key_id: kid.clone(), key }));
            if let Some(logs_target) = store_by_kind.get(&ComponentKind::Logs) {
                let new_logs_crypto = target_cryptos.get(&ComponentKind::Logs).cloned();
                let hlog_src_dir = workdir.join("stores/logs/hlog");
                let mut sessions: BTreeMap<String, Vec<(u32, PathBuf)>> = BTreeMap::new();
                for (rel, path) in collect_dir_files(&hlog_src_dir)? {
                    if !rel.ends_with(".hlog") {
                        continue;
                    }
                    match horizon_logging::read_header(&path) {
                        Ok(hdr) => sessions
                            .entry(hdr.session_id.clone())
                            .or_default()
                            .push((hdr.part, path)),
                        Err(e) => warnings.push(format!(
                            "unreadable HLOG {rel} in backup skipped: {e}"
                        )),
                    }
                }
                for (session_id, mut parts) in sessions {
                    parts.sort_by_key(|(p, _)| *p);
                    let Some(old_crypto) = &old_logs_crypto else {
                        warnings.push(format!(
                            "HLOG session {session_id} skipped: source logs key unavailable"
                        ));
                        continue;
                    };
                    let Some(new_crypto) = &new_logs_crypto else {
                        warnings.push(format!(
                            "HLOG session {session_id} skipped: target logs store is not encrypted"
                        ));
                        continue;
                    };
                    let mut records = Vec::new();
                    let mut ok = true;
                    for (_p, path) in &parts {
                        match decode_file(path, &HlogKey::Store(old_crypto.clone())) {
                            Ok(res) => {
                                for issue in &res.issues {
                                    warnings.push(format!(
                                        "HLOG {session_id} integrity issue: {} ({})",
                                        issue.kind, issue.message
                                    ));
                                }
                                records.extend(res.records);
                            }
                            Err(e) => {
                                warnings.push(format!(
                                    "HLOG {session_id} part could not be decoded: {e}"
                                ));
                                ok = false;
                            }
                        }
                    }
                    if ok {
                        let dir = logs_target.path.join("hlog");
                        if let Err(e) = write_records_to_hlog(
                            &dir,
                            &session_id,
                            new_id.as_str(),
                            &records,
                            HlogKey::Store(new_crypto.clone()),
                            HlogConfig::default(),
                        ) {
                            warnings.push(format!(
                                "HLOG session {session_id} could not be re-encrypted: {e}"
                            ));
                        } else {
                            rekeyed_sessions += 1;
                        }
                    }
                }
            }

            // --- all other archived files ---
            let stores_root = workdir.join("stores");
            for (rel, src_path) in collect_dir_files(&stores_root)? {
                let mut parts = rel.splitn(2, '/');
                let kind_str = parts.next().unwrap_or("");
                let inner_rel = parts.next().unwrap_or("");
                if inner_rel.is_empty() {
                    continue;
                }
                let kind: ComponentKind = match kind_str.parse() {
                    Ok(k) => k,
                    Err(_) => {
                        warnings.push(format!("unknown component '{kind_str}' in backup skipped"));
                        continue;
                    }
                };
                if kind == ComponentKind::Backups {
                    continue;
                }
                if kind == ComponentKind::Logs && inner_rel.starts_with("hlog/") {
                    continue; // handled above (re-keyed)
                }
                let Some(target) = store_by_kind.get(&kind) else {
                    warnings.push(format!("backup contains unknown component {kind}; skipped"));
                    continue;
                };
                let dest = target.path.join(inner_rel);
                if target.encrypted {
                    let Some(crypto) = target_cryptos.get(&kind) else {
                        return Err(HorizonError::Crypto(format!("missing key for {kind}")));
                    };
                    encrypt_file_stream(&src_path, &dest, crypto)?;
                } else {
                    fsutil::copy_file_exact(&src_path, &dest)?;
                }
                restored_files += 1;
            }

            // --- metadata overrides (new instance id/name, rewritten snapshots) ---
            let meta_target = store_by_kind
                .get(&ComponentKind::Metadata)
                .ok_or_else(|| HorizonError::Other("missing target metadata store".into()))?;
            horizon_storage::manager::write_instance_descriptor(&meta_target.path, &new_rec)?;
            let src_meta = workdir.join("stores/metadata");
            let (mod_items, content_items, deps) =
                rewrite_snapshots(&src_meta, &meta_target.path, &new_rec)?;
            if manifest.source_instance.minecraft_version.is_some()
                && !meta_target.path.join("installed.json").exists()
            {
                warnings.push(
                    "backup has no installed.json; launch will require reinstalling the Minecraft version"
                        .into(),
                );
            }

            // Refresh manifests and verify every restored store.
            for s in &new_stores {
                manager.storage.refresh_manifest(s)?;
                let rep = horizon_storage::store::verify_store(&s.path);
                if !rep.ok {
                    return Err(HorizonError::Integrity(format!(
                        "restored store {} failed verification: missing={:?} mismatched={:?} error={:?}",
                        s.kind, rep.missing_files, rep.mismatched_files, rep.error
                    )));
                }
            }
            let report = RestoreReport {
                instance: name.to_string(),
                restored_files,
                rekeyed_hlog_sessions: rekeyed_sessions,
                replaced_existing: existing.is_some(),
                warnings: warnings.clone(),
            };
            Ok((new_rec, report, mod_items, content_items, deps))
        })();

        match build {
            Ok((new_rec, report, mod_items, content_items, deps)) => {
                let old_stores: Vec<StoreRecord> = match &existing {
                    Some(old) => manager.registry.list_stores_for_instance(&old.id).unwrap_or_default(),
                    None => Vec::new(),
                };
                let tx_result = manager.registry.run_tx(|conn| {
                    if let Some(old) = &existing {
                        rdb::delete_instance_tx(conn, &old.id)?;
                    }
                    rdb::insert_instance(conn, &new_rec)?;
                    let now = now_unix();
                    for s in &new_stores {
                        rdb::upsert_store(conn, s)?;
                        let comp = ComponentRecord {
                            id: component_id(&new_rec.id, s.kind),
                            instance_id: new_rec.id.clone(),
                            kind: s.kind,
                            store_id: s.id.clone(),
                            version: Some("restored".into()),
                            checksum: None,
                            state: "installed".into(),
                            metadata: json!({"encrypted": s.encrypted, "restored": true}),
                            updated_at: now,
                        };
                        rdb::upsert_component(conn, &comp)?;
                    }
                    rdb::replace_mod_items(conn, &new_rec.id, &mod_items)?;
                    rdb::replace_content_items(conn, &new_rec.id, &content_items)?;
                    rdb::replace_dependencies(conn, &new_rec.id, &deps)?;
                    Ok(())
                });
                if let Err(e) = tx_result {
                    for s in &new_stores {
                        let _ = fsutil::remove_dir_all_force(&s.path);
                    }
                    return Err(e);
                }
                // Old stores are removed only after the registry committed the replacement.
                for s in old_stores {
                    let _ = fsutil::remove_dir_all_force(&s.path);
                }
                let _ = manager.registry.audit(
                    "backup",
                    "restore",
                    &json!({
                        "instance": name,
                        "backup": backup_path.to_string_lossy(),
                        "restored_files": report.restored_files,
                        "rekeyed_hlog_sessions": report.rekeyed_hlog_sessions,
                        "replaced_existing": report.replaced_existing,
                        "warnings": report.warnings,
                    }),
                );
                Ok((new_rec, report))
            }
            Err(e) => {
                for s in &new_stores {
                    let _ = fsutil::remove_dir_all_force(&s.path);
                }
                Err(e)
            }
        }
    })();
    let _ = fsutil::remove_dir_all_force(&workdir);
    outcome
}

/// Clone an instance into a brand new, fully isolated instance: new store
/// directories, new encryption keys, re-encrypted private files, rewritten
/// registry rows. The source instance is never modified.
pub fn clone_instance(manager: &mut InstanceManager, source: &str, target: &str) -> Result<InstanceRecord> {
    validate_instance_name(target)?;
    if manager.registry.get_instance_by_name(target)?.is_some() {
        return Err(HorizonError::AlreadyExists(format!(
            "instance already exists: {target}"
        )));
    }
    let src_rec = manager.get(source)?;
    let src_stores = manager.stores(source)?;
    let new_id = InstanceId::new();
    let new_stores = manager.storage.create_instance_stores(
        &mut manager.keystore,
        &new_id,
        target,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )?;
    let build = (|| -> Result<(InstanceRecord, Vec<ModItemRecord>, Vec<ContentItemRecord>, Vec<DependencyRecord>)> {
        let now = now_unix();
        let mut new_rec = src_rec.clone();
        new_rec.id = new_id.clone();
        new_rec.name = target.to_string();
        new_rec.state = "installed".into();
        new_rec.created_at = now;
        new_rec.updated_at = now;
        new_rec.last_launch_at = None;
        if let Some(jp) = &new_rec.java_path {
            if !Path::new(jp).is_file() {
                new_rec.java_path = None;
            }
        }
        let src_by_kind: BTreeMap<ComponentKind, &StoreRecord> =
            src_stores.iter().map(|s| (s.kind, s)).collect();
        let dst_by_kind: BTreeMap<ComponentKind, &StoreRecord> =
            new_stores.iter().map(|s| (s.kind, s)).collect();

        for kind in ComponentKind::ALL {
            let src_store = src_by_kind
                .get(&kind)
                .ok_or_else(|| HorizonError::Storage(format!("source lacks component {kind}")))?;
            let dst_store = dst_by_kind
                .get(&kind)
                .ok_or_else(|| HorizonError::Storage(format!("target lacks component {kind}")))?;
            if !src_store.path.is_dir() {
                return Err(HorizonError::Storage(format!(
                    "source store {} is unavailable at {}",
                    kind,
                    src_store.path.display()
                )));
            }
            let src_crypto = if src_store.encrypted { Some(crypto_for(manager, src_store)?) } else { None };
            let dst_crypto = if dst_store.encrypted { Some(crypto_for(manager, dst_store)?) } else { None };

            if kind == ComponentKind::Logs {
                // Re-key HLOG sessions and copy/re-encrypt observed files.
                let mut sessions: BTreeMap<String, Vec<(u32, PathBuf)>> = BTreeMap::new();
                for (rel, path) in list_store_files(&src_store.path)? {
                    if rel.starts_with("hlog/") && rel.ends_with(".hlog") {
                        if let Ok(hdr) = horizon_logging::read_header(&path) {
                            sessions.entry(hdr.session_id.clone()).or_default().push((hdr.part, path));
                        }
                        continue;
                    }
                    if fs::symlink_metadata(&path).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                        continue;
                    }
                    let dest = dst_store.path.join(&rel);
                    match (&src_crypto, &dst_crypto) {
                        (Some(sc), Some(dc)) => reencrypt_file(&path, &dest, sc, dc)?,
                        _ => fsutil::copy_file_exact(&path, &dest)?,
                    }
                }
                for (session_id, mut parts) in sessions {
                    parts.sort_by_key(|(p, _)| *p);
                    let mut records = Vec::new();
                    for (_p, path) in &parts {
                        if let Some(sc) = &src_crypto {
                            let res = decode_file(path, &HlogKey::Store(sc.clone()))?;
                            records.extend(res.records);
                        }
                    }
                    if let Some(dc) = &dst_crypto {
                        write_records_to_hlog(
                            &dst_store.path.join("hlog"),
                            &session_id,
                            new_id.as_str(),
                            &records,
                            HlogKey::Store(dc.clone()),
                            HlogConfig::default(),
                        )?;
                    }
                }
                continue;
            }

            for (rel, path) in list_store_files(&src_store.path)? {
                let meta = fs::symlink_metadata(&path).ctx(&path)?;
                let dest = dst_store.path.join(&rel);
                if meta.file_type().is_symlink() {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent).ctx(parent)?;
                    }
                    let target_link = fs::read_link(&path).ctx(&path)?;
                    let _ = fs::remove_file(&dest);
                    std::os::unix::fs::symlink(&target_link, &dest).ctx(&dest)?;
                    continue;
                }
                match (&src_crypto, &dst_crypto) {
                    (Some(sc), Some(dc)) => reencrypt_file(&path, &dest, sc, dc)?,
                    (None, None) => fsutil::copy_file_exact(&path, &dest)?,
                    _ => {
                        return Err(HorizonError::Crypto(format!(
                            "encryption mismatch between source and target for component {kind}"
                        )))
                    }
                }
            }
        }

        let src_meta = src_by_kind
            .get(&ComponentKind::Metadata)
            .ok_or_else(|| HorizonError::Other("source metadata store missing".into()))?;
        let dst_meta = dst_by_kind
            .get(&ComponentKind::Metadata)
            .ok_or_else(|| HorizonError::Other("target metadata store missing".into()))?;
        horizon_storage::manager::write_instance_descriptor(&dst_meta.path, &new_rec)?;
        let (mod_items, content_items, deps) =
            rewrite_snapshots(&src_meta.path, &dst_meta.path, &new_rec)?;
        for s in &new_stores {
            manager.storage.refresh_manifest(s)?;
            let rep = horizon_storage::store::verify_store(&s.path);
            if !rep.ok {
                return Err(HorizonError::Integrity(format!(
                    "cloned store {} failed verification: {:?}",
                    s.kind, rep
                )));
            }
        }
        Ok((new_rec, mod_items, content_items, deps))
    })();

    match build {
        Ok((new_rec, mod_items, content_items, deps)) => {
            let tx = manager.registry.run_tx(|conn| {
                rdb::insert_instance(conn, &new_rec)?;
                let now = now_unix();
                for s in &new_stores {
                    rdb::upsert_store(conn, s)?;
                    let comp = ComponentRecord {
                        id: component_id(&new_rec.id, s.kind),
                        instance_id: new_rec.id.clone(),
                        kind: s.kind,
                        store_id: s.id.clone(),
                        version: Some("cloned".into()),
                        checksum: None,
                        state: "installed".into(),
                        metadata: json!({"encrypted": s.encrypted, "cloned_from": source}),
                        updated_at: now,
                    };
                    rdb::upsert_component(conn, &comp)?;
                }
                rdb::replace_mod_items(conn, &new_rec.id, &mod_items)?;
                rdb::replace_content_items(conn, &new_rec.id, &content_items)?;
                rdb::replace_dependencies(conn, &new_rec.id, &deps)?;
                Ok(())
            });
            if let Err(e) = tx {
                for s in &new_stores {
                    let _ = fsutil::remove_dir_all_force(&s.path);
                }
                return Err(e);
            }
            let _ = manager.registry.audit(
                "instance",
                "clone",
                &json!({"source": source, "target": target, "new_id": new_rec.id.as_str()}),
            );
            Ok(new_rec)
        }
        Err(e) => {
            for s in &new_stores {
                let _ = fsutil::remove_dir_all_force(&s.path);
            }
            Err(e)
        }
    }
}
