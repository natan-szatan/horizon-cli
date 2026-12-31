//! Resource packs, shader packs and world save management. Every content type
//! lives in its own independent component store (`resourcepacks`, `shaders`,
//! `worlds`); private world files are encrypted at rest via the storage layer.

use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_core::ids::ContentItemId;
use horizon_core::time::now_unix;
use horizon_core::ComponentKind;
use horizon_crypto::file::{plain_size_from_path, EncryptedFile};
use horizon_crypto::hash::{sha256_file, sha256_hex};
use horizon_instances::InstanceManager;
use horizon_registry::ContentItemRecord;
use horizon_storage::store::list_store_files;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAX_ZIP_ENTRIES: usize = 100_000;
const MAX_ZIP_UNCOMPRESSED: u64 = 20 * 1024 * 1024 * 1024;

/// Validate a zip archive intended as a resource/shader pack. Rejects path
/// traversal names, symlink entries and oversized archives.
pub fn validate_pack_zip(path: &Path) -> Result<Vec<String>> {
    let file = File::open(path).ctx(path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| HorizonError::InvalidInput(format!("{} is not a valid zip archive: {e}", path.display())))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(HorizonError::Security(format!(
            "pack {} has too many entries ({})",
            path.display(),
            archive.len()
        )));
    }
    let mut names = Vec::new();
    let mut total = 0u64;
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| HorizonError::InvalidInput(format!("invalid zip entry in {}: {e}", path.display())))?;
        let name = entry.name().to_string();
        if name.ends_with('/') {
            // Directory entries: still validate their path.
            let trimmed = name.trim_end_matches('/');
            if !trimmed.is_empty() {
                fsutil::validate_relative_path(trimmed).map_err(|e| {
                    HorizonError::Security(format!("unsafe path in pack {}: {name:?} ({e})", path.display()))
                })?;
            }
            continue;
        }
        fsutil::validate_relative_path(&name).map_err(|e| {
            HorizonError::Security(format!("unsafe path in pack {}: {name:?} ({e})", path.display()))
        })?;
        if let Some(mode) = entry.unix_mode() {
            if mode & 0o170000 == 0o120000 {
                return Err(HorizonError::Security(format!(
                    "pack {} contains a symlink entry: {name}",
                    path.display()
                )));
            }
        }
        total = total.saturating_add(entry.size());
        if total > MAX_ZIP_UNCOMPRESSED {
            return Err(HorizonError::Security(format!(
                "pack {} exceeds maximum unpacked size",
                path.display()
            )));
        }
        names.push(name);
    }
    if names.is_empty() {
        return Err(HorizonError::InvalidInput(format!(
            "pack {} is empty",
            path.display()
        )));
    }
    Ok(names)
}

/// Pack a directory into a zip archive at `dest` (symlinks are rejected).
pub fn zip_directory(src: &Path, dest: &Path) -> Result<()> {
    let file = File::create(dest).ctx(dest)?;
    let mut writer = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for entry in walkdir::WalkDir::new(src).follow_links(false).min_depth(1) {
        let entry = entry.map_err(|e| HorizonError::Other(format!("walk error: {e}")))?;
        let rel = entry
            .path()
            .strip_prefix(src)
            .map_err(|e| HorizonError::Other(e.to_string()))?;
        let rel_str = rel
            .to_str()
            .ok_or_else(|| HorizonError::Security("non-UTF-8 file name in pack directory".into()))?
            .replace('\\', "/");
        if entry.file_type().is_symlink() {
            return Err(HorizonError::Security(format!(
                "refusing to pack symlink: {}",
                entry.path().display()
            )));
        }
        if entry.file_type().is_dir() {
            writer
                .add_directory(format!("{rel_str}/"), options)
                .map_err(|e| HorizonError::Other(format!("zip error: {e}")))?;
        } else if entry.file_type().is_file() {
            writer
                .start_file(&rel_str, options)
                .map_err(|e| HorizonError::Other(format!("zip error: {e}")))?;
            let mut f = File::open(entry.path()).ctx(entry.path())?;
            io::copy(&mut f, &mut writer).map_err(|e| HorizonError::Other(format!("zip write error: {e}")))?;
        }
    }
    writer.finish().map_err(|e| HorizonError::Other(format!("zip finalize error: {e}")))?;
    Ok(())
}

fn read_pack_mcmeta_from_zip(path: &Path) -> Option<ZipMeta> {
    let file = File::open(path).ok()?;
    let mut archive = zip::ZipArchive::new(file).ok()?;
    let mut entry = archive.by_name("pack.mcmeta").ok()?;
    if entry.size() > 1024 * 1024 {
        return None;
    }
    let mut text = String::new();
    entry.read_to_string(&mut text).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let pack = value.get("pack")?;
    let description = match pack.get("description") {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(other) => Some(other.to_string()),
        None => None,
    };
    Some(ZipMeta {
        pack_format: pack.get("pack_format").and_then(|v| v.as_i64()),
        description,
    })
}

struct ZipMeta {
    pack_format: Option<i64>,
    description: Option<String>,
}

fn sanitize_file_name(raw: &str) -> String {
    // Keep the original resource/shader pack file name as far as safely
    // possible: modpacks reference packs by file name (options.txt,
    // packed_packs profiles) and real packs use formatting symbols (e.g.
    // "§9Better Boats.zip"), apostrophes and exclamation marks. Only path
    // separators, NUL/control characters and a leading dot are removed.
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pack");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\' && *c != '\0')
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').trim().to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "pack.zip".to_string()
    } else {
        cleaned
    }
}

fn with_suffix(name: &str, suffix: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) => format!("{stem}-{suffix}.{ext}"),
        None => format!("{name}-{suffix}"),
    }
}

/// Install a resource pack or shader pack into its dedicated store.
pub fn install_pack(
    im: &mut InstanceManager,
    instance: &str,
    source: &Path,
    kind: ComponentKind,
) -> Result<ContentItemRecord> {
    if !matches!(kind, ComponentKind::ResourcePacks | ComponentKind::Shaders) {
        return Err(HorizonError::InvalidInput(
            "install_pack only accepts resourcepacks or shaders".into(),
        ));
    }
    let inst = im.get(instance)?;
    let store = im.store(instance, kind)?;
    let workdir = im.paths.downloads_tmp_dir().join(format!(
        "pack-{}-{}",
        std::process::id(),
        horizon_core::time::now_millis()
    ));
    fsutil::ensure_private_dir(&workdir)?;
    let result = (|| -> Result<ContentItemRecord> {
        let (zip_path, original_name, source_desc) = if source.is_dir() {
            let dir_name = source
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("pack")
                .to_string();
            let zip_name = format!("{}.zip", sanitize_file_name(&dir_name).trim_end_matches(".zip"));
            let zip_path = workdir.join(&zip_name);
            zip_directory(source, &zip_path)?;
            (zip_path, zip_name, format!("directory:{}", source.display()))
        } else if source.is_file() {
            (source.to_path_buf(), sanitize_file_name(&source.to_string_lossy()), format!("file:{}", source.display()))
        } else {
            return Err(HorizonError::NotFound(format!(
                "pack source not found: {}",
                source.display()
            )));
        };
        validate_pack_zip(&zip_path)?;
        let meta = read_pack_mcmeta_from_zip(&zip_path);
        let data = fs::read(&zip_path).ctx(&zip_path)?;
        let sha256 = sha256_hex(&data);
        // Choose a non-conflicting file name inside the store.
        let mut filename = original_name.clone();
        if !filename.to_ascii_lowercase().ends_with(".zip") {
            filename.push_str(".zip");
        }
        let existing_items = im.registry.list_content_items(&inst.id, kind)?;
        let mut attempt = 0;
        loop {
            if let Some(other) = existing_items.iter().find(|i| i.filename == filename) {
                if other.sha256 == sha256 {
                    // Same pack already installed: replace metadata in place.
                    im.registry.delete_content_item(&other.id)?;
                    break;
                }
                attempt += 1;
                filename = with_suffix(&original_name, &format!("{}-{}", &sha256[..8], attempt));
                if !filename.to_ascii_lowercase().ends_with(".zip") {
                    filename.push_str(".zip");
                }
            } else {
                break;
            }
        }
        let entry = im.storage.put_store_bytes(&im.keystore, &store, &filename, &data)?;
        let now = now_unix();
        let display_name = meta
            .as_ref()
            .and_then(|m| m.description.clone())
            .filter(|d| !d.trim().is_empty())
            .unwrap_or_else(|| filename.trim_end_matches(".zip").to_string());
        let rec = ContentItemRecord {
            id: ContentItemId::new(),
            instance_id: inst.id.clone(),
            kind,
            name: display_name,
            filename: filename.clone(),
            sha256,
            size: data.len() as u64,
            metadata: json!({
                "pack_format": meta.as_ref().and_then(|m| m.pack_format),
                "source": source_desc,
                "store_sha256": entry.sha256,
            }),
            installed_at: now,
        };
        im.registry.insert_content_item(&rec)?;
        let meta_store = im.store(instance, ComponentKind::Metadata)?;
        horizon_storage::manager::snapshot_content_items(&im.registry, &meta_store.path, &inst.id)?;
        let _ = im.storage.refresh_manifest(&meta_store);
        let _ = im.registry.audit(
            "content",
            "install",
            &json!({"instance": instance, "kind": kind.as_str(), "filename": filename, "sha256": rec.sha256}),
        );
        Ok(rec)
    })();
    let _ = fsutil::remove_dir_all_force(&workdir);
    result
}

pub fn install_resource(im: &mut InstanceManager, instance: &str, source: &Path) -> Result<ContentItemRecord> {
    install_pack(im, instance, source, ComponentKind::ResourcePacks)
}

pub fn install_shader(im: &mut InstanceManager, instance: &str, source: &Path) -> Result<ContentItemRecord> {
    install_pack(im, instance, source, ComponentKind::Shaders)
}

pub fn list_packs(im: &InstanceManager, instance: &str, kind: ComponentKind) -> Result<Vec<ContentItemRecord>> {
    let inst = im.get(instance)?;
    im.registry.list_content_items(&inst.id, kind)
}

pub fn list_resources(im: &InstanceManager, instance: &str) -> Result<Vec<ContentItemRecord>> {
    list_packs(im, instance, ComponentKind::ResourcePacks)
}

pub fn list_shaders(im: &InstanceManager, instance: &str) -> Result<Vec<ContentItemRecord>> {
    list_packs(im, instance, ComponentKind::Shaders)
}

/// Remove a pack identified by file name, display name or id prefix.
pub fn remove_pack(im: &mut InstanceManager, instance: &str, selector: &str, kind: ComponentKind) -> Result<ContentItemRecord> {
    let inst = im.get(instance)?;
    let store = im.store(instance, kind)?;
    let items = im.registry.list_content_items(&inst.id, kind)?;
    let item = items
        .iter()
        .find(|i| i.filename == selector || i.name == selector || i.id.as_str() == selector || i.id.as_str().starts_with(selector))
        .cloned()
        .ok_or_else(|| HorizonError::NotFound(format!("pack not found: {selector}")))?;
    im.storage.remove_store_file(&im.keystore, &store, &item.filename)?;
    im.registry.delete_content_item(&item.id)?;
    let meta_store = im.store(instance, ComponentKind::Metadata)?;
    horizon_storage::manager::snapshot_content_items(&im.registry, &meta_store.path, &inst.id)?;
    let _ = im.storage.refresh_manifest(&meta_store);
    let _ = im.registry.audit(
        "content",
        "remove",
        &json!({"instance": instance, "kind": kind.as_str(), "filename": item.filename}),
    );
    Ok(item)
}

pub fn remove_resource(im: &mut InstanceManager, instance: &str, selector: &str) -> Result<ContentItemRecord> {
    remove_pack(im, instance, selector, ComponentKind::ResourcePacks)
}

pub fn remove_shader(im: &mut InstanceManager, instance: &str, selector: &str) -> Result<ContentItemRecord> {
    remove_pack(im, instance, selector, ComponentKind::Shaders)
}

// ------------------------- Worlds -------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorldInfo {
    pub folder: String,
    pub name: String,
    pub size_bytes: u64,
    pub files: usize,
    pub last_modified: i64,
    pub encrypted: bool,
}

/// Minimal NBT reader: extracts the level name from a decompressed level.dat.
fn parse_level_name_from_nbt(data: &[u8]) -> Option<String> {
    // Walk NBT tags looking for a TAG_String whose name is "LevelName".
    let mut pos = 1usize; // root tag type
    if data.is_empty() {
        return None;
    }
    // Root name (u16 len + bytes) unless root is TAG_End.
    if data[0] == 0 {
        return None;
    }
    let read_u16 = |d: &[u8], p: usize| -> Option<usize> {
        if p + 2 > d.len() {
            None
        } else {
            Some(u16::from_be_bytes([d[p], d[p + 1]]) as usize)
        }
    };
    let name_len = read_u16(data, pos)?;
    pos += 2 + name_len;
    fn walk(d: &[u8], pos: &mut usize, depth: usize) -> Option<String> {
        if depth > 64 || *pos >= d.len() {
            return None;
        }
        let tag = d[*pos];
        *pos += 1;
        if tag == 0 {
            return None;
        }
        let nlen = u16::from_be_bytes([*d.get(*pos)?, *d.get(*pos + 1)?]) as usize;
        *pos += 2;
        let name = std::str::from_utf8(d.get(*pos..*pos + nlen)?).ok()?.to_string();
        *pos += nlen;
        match tag {
            1 => {
                *pos += 1;
            }
            2 => {
                *pos += 2;
            }
            3 => {
                *pos += 4;
            }
            4 => {
                *pos += 8;
            }
            5 => {
                *pos += 4;
            }
            6 => {
                *pos += 8;
            }
            7 => {
                let n = i32::from_be_bytes(d.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
                *pos += 4 + n;
            }
            8 => {
                let slen = u16::from_be_bytes([*d.get(*pos)?, *d.get(*pos + 1)?]) as usize;
                *pos += 2;
                let s = std::str::from_utf8(d.get(*pos..*pos + slen)?).ok()?.to_string();
                *pos += slen;
                if name == "LevelName" {
                    return Some(s);
                }
            }
            9 => {
                let elem = *d.get(*pos)?;
                *pos += 1;
                let count = i32::from_be_bytes(d.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
                *pos += 4;
                for _ in 0..count.min(1_000_000) {
                    if elem == 0 {
                        break;
                    }
                    // Element has no name: temporarily use an empty name reader.
                    let saved = *pos;
                    let _ = saved;
                    // Re-implement payload skip for element type without name.
                    if let Some(found) = walk_payload(d, pos, elem, depth + 1, "") {
                        return Some(found);
                    }
                }
            }
            10 => loop {
                if *pos >= d.len() {
                    return None;
                }
                if d[*pos] == 0 {
                    *pos += 1;
                    break;
                }
                if let Some(found) = walk(d, pos, depth + 1) {
                    return Some(found);
                }
            },
            11 => {
                let n = i32::from_be_bytes(d.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
                *pos += 4 + n * 4;
            }
            12 => {
                let n = i32::from_be_bytes(d.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
                *pos += 4 + n * 8;
            }
            _ => return None,
        }
        None
    }
    walk(data, &mut pos, 0)
}

fn walk_payload(d: &[u8], pos: &mut usize, tag: u8, depth: usize, name: &str) -> Option<String> {
    // Reuse `walk` logic by synthesising: only needed for compound elements
    // inside lists, which in level.dat are rare for LevelName; handle compounds.
    if depth > 64 {
        return None;
    }
    match tag {
        1 => *pos += 1,
        2 => *pos += 2,
        3 => *pos += 4,
        4 => *pos += 8,
        5 => *pos += 4,
        6 => *pos += 8,
        7 => {
            let n = i32::from_be_bytes(d.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
            *pos += 4 + n;
        }
        8 => {
            let slen = u16::from_be_bytes([*d.get(*pos)?, *d.get(*pos + 1)?]) as usize;
            *pos += 2;
            let s = std::str::from_utf8(d.get(*pos..*pos + slen)?).ok()?.to_string();
            *pos += slen;
            if name == "LevelName" {
                return Some(s);
            }
        }
        9 => {
            let elem = *d.get(*pos)?;
            *pos += 1;
            let count = i32::from_be_bytes(d.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
            *pos += 4;
            for _ in 0..count.min(1_000_000) {
                if elem == 0 {
                    break;
                }
                if let Some(f) = walk_payload(d, pos, elem, depth + 1, "") {
                    return Some(f);
                }
            }
        }
        10 => loop {
            if *pos >= d.len() {
                return None;
            }
            if d[*pos] == 0 {
                *pos += 1;
                break;
            }
            let t = d[*pos];
            *pos += 1;
            let nlen = u16::from_be_bytes([*d.get(*pos)?, *d.get(*pos + 1)?]) as usize;
            *pos += 2;
            let nm = std::str::from_utf8(d.get(*pos..*pos + nlen)?).ok()?.to_string();
            *pos += nlen;
            if let Some(f) = walk_payload(d, pos, t, depth + 1, &nm) {
                return Some(f);
            }
        },
        11 => {
            let n = i32::from_be_bytes(d.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
            *pos += 4 + n * 4;
        }
        12 => {
            let n = i32::from_be_bytes(d.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
            *pos += 4 + n * 8;
        }
        _ => return None,
    }
    None
}

fn world_display_name(im: &InstanceManager, worlds_store: &horizon_registry::StoreRecord, folder: &str) -> Option<String> {
    let level_rel = format!("{folder}/level.dat");
    let data = im.storage.read_store_bytes(&im.keystore, worlds_store, &level_rel).ok()?;
    // level.dat is gzip-compressed NBT.
    let mut decoder = flate2::read::GzDecoder::new(&data[..]);
    let mut raw = Vec::new();
    decoder.read_to_end(&mut raw).ok()?;
    parse_level_name_from_nbt(&raw)
}

pub fn list_worlds(im: &InstanceManager, instance: &str) -> Result<Vec<WorldInfo>> {
    let inst = im.get(instance)?;
    let store = im.store(instance, ComponentKind::Worlds)?;
    let mut worlds = Vec::new();
    if !store.path.is_dir() {
        return Err(HorizonError::Storage(format!(
            "worlds store is unavailable: {}",
            store.path.display()
        )));
    }
    for entry in fs::read_dir(&store.path).ctx(&store.path)? {
        let entry = entry.ctx(&store.path)?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".horizon" {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path()).ctx(entry.path())?;
        if !meta.is_dir() {
            continue;
        }
        let mut size = 0u64;
        let mut files = 0usize;
        let mut newest = 0i64;
        for (rel, path) in list_store_files(&entry.path())? {
            let m = fs::symlink_metadata(&path).ctx(&path)?;
            files += 1;
            if m.file_type().is_symlink() {
                continue;
            }
            if store.encrypted {
                if let Ok(len) = plain_size_from_path(&path) {
                    size += len;
                }
            } else {
                size += m.len();
            }
            let mt = m.mtime();
            if mt > newest {
                newest = mt;
            }
            let _ = rel;
        }
        let display = world_display_name(im, &store, &name).unwrap_or_else(|| name.clone());
        worlds.push(WorldInfo {
            folder: name,
            name: display,
            size_bytes: size,
            files,
            last_modified: newest,
            encrypted: store.encrypted,
        });
    }
    worlds.sort_by(|a, b| b.last_modified.cmp(&a.last_modified).then(a.folder.cmp(&b.folder)));
    let _ = inst;
    Ok(worlds)
}

pub fn delete_world(im: &mut InstanceManager, instance: &str, folder: &str, confirm: bool) -> Result<()> {
    if !confirm {
        return Err(HorizonError::InvalidInput(format!(
            "deleting world '{folder}' is irreversible and requires confirmation (--yes)"
        )));
    }
    let inst = im.get(instance)?;
    if folder.is_empty() || folder.contains('/') || folder.contains('\\') || folder == "." || folder == ".." {
        return Err(HorizonError::Security(format!("invalid world folder name: {folder:?}")));
    }
    let store = im.store(instance, ComponentKind::Worlds)?;
    let dir = store.path.join(folder);
    if !dir.is_dir() {
        return Err(HorizonError::NotFound(format!("world folder not found: {folder}")));
    }
    fsutil::remove_dir_all_force(&dir)?;
    let _ = im.storage.refresh_manifest(&store);
    let _ = im.registry.audit(
        "worlds",
        "delete",
        &json!({"instance": instance, "folder": folder, "id": inst.id.as_str()}),
    );
    Ok(())
}

/// Import a plaintext world directory from disk into the encrypted worlds store.
pub fn import_world(im: &mut InstanceManager, instance: &str, source_dir: &Path, folder_name: Option<&str>) -> Result<WorldInfo> {
    let _inst = im.get(instance)?;
    let store = im.store(instance, ComponentKind::Worlds)?;
    if !source_dir.is_dir() {
        return Err(HorizonError::NotFound(format!(
            "world directory not found: {}",
            source_dir.display()
        )));
    }
    let folder = match folder_name {
        Some(f) => {
            if f.is_empty() || f.contains('/') || f.contains('\\') || f == "." || f == ".." {
                return Err(HorizonError::Security(format!("invalid world folder name: {f:?}")));
            }
            f.to_string()
        }
        None => source_dir
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| HorizonError::InvalidInput("cannot determine world folder name".into()))?
            .to_string(),
    };
    if store.path.join(&folder).exists() {
        return Err(HorizonError::AlreadyExists(format!(
            "world '{folder}' already exists in instance '{instance}'"
        )));
    }
    let mut count = 0usize;
    for entry in walkdir::WalkDir::new(source_dir).follow_links(false).min_depth(1) {
        let entry = entry.map_err(|e| HorizonError::Other(format!("walk error: {e}")))?;
        if entry.file_type().is_symlink() {
            return Err(HorizonError::Security(format!(
                "refusing to import symlink from world directory: {}",
                entry.path().display()
            )));
        }
        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(source_dir)
                .map_err(|e| HorizonError::Other(e.to_string()))?;
            let rel_str = format!(
                "{folder}/{}",
                rel.to_str()
                    .ok_or_else(|| HorizonError::Security("non-UTF-8 world file name".into()))?
                    .replace('\\', "/")
            );
            let data = fs::read(entry.path()).ctx(entry.path())?;
            im.storage.put_store_bytes(&im.keystore, &store, &rel_str, &data)?;
            count += 1;
        }
    }
    if count == 0 {
        return Err(HorizonError::InvalidInput(format!(
            "source world directory is empty: {}",
            source_dir.display()
        )));
    }
    let _ = im.registry.audit(
        "worlds",
        "import",
        &json!({"instance": instance, "folder": folder, "files": count}),
    );
    Ok(list_worlds(im, instance)?
        .into_iter()
        .find(|w| w.folder == folder)
        .ok_or_else(|| HorizonError::Other("imported world not visible".into()))?)
}

/// Export a world from the encrypted worlds store to a plaintext directory.
pub fn export_world(im: &InstanceManager, instance: &str, folder: &str, dest_dir: &Path) -> Result<usize> {
    let _inst = im.get(instance)?;
    if folder.is_empty() || folder.contains('/') || folder.contains('\\') || folder == "." || folder == ".." {
        return Err(HorizonError::Security(format!("invalid world folder name: {folder:?}")));
    }
    let store = im.store(instance, ComponentKind::Worlds)?;
    let src = store.path.join(folder);
    if !src.is_dir() {
        return Err(HorizonError::NotFound(format!("world folder not found: {folder}")));
    }
    if dest_dir.exists() && fs::read_dir(dest_dir).map(|mut it| it.next().is_some()).unwrap_or(true) {
        return Err(HorizonError::AlreadyExists(format!(
            "export destination is not empty: {}",
            dest_dir.display()
        )));
    }
    let crypto = im.storage.store_crypto(&im.keystore, &store)?;
    let mut count = 0usize;
    for (rel, path) in list_store_files(&src)? {
        let meta = fs::symlink_metadata(&path).ctx(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let dest = dest_dir.join(&rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).ctx(parent)?;
        }
        if let Some(c) = &crypto {
            let ef = EncryptedFile::open(&path, c)?;
            let data = ef.read_all()?;
            fsutil::atomic_write(&dest, &data)?;
        } else {
            fsutil::copy_file_exact(&path, &dest)?;
        }
        count += 1;
    }
    let _ = im.registry.audit(
        "worlds",
        "export",
        &json!({"instance": instance, "folder": folder, "destination": dest_dir.to_string_lossy(), "files": count}),
    );
    Ok(count)
}

#[allow(dead_code)]
fn unused_sha(path: &Path) -> Result<String> {
    sha256_file(path)
}

#[allow(dead_code)]
fn unused_map() -> BTreeMap<String, PathBuf> {
    BTreeMap::new()
}
