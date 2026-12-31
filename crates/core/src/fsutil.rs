use crate::error::{HorizonError, IoContext, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const PRIVATE_DIR_MODE: u32 = 0o700;
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Atomically replace `path` with `data`: write to a sibling temp file, fsync it,
/// rename over the destination, then fsync the parent directory.
pub fn atomic_write(path: impl AsRef<Path>, data: &[u8]) -> Result<()> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .ok_or_else(|| HorizonError::InvalidInput(format!("path has no parent: {}", path.display())))?;
    fs::create_dir_all(parent).ctx(parent)?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| HorizonError::InvalidInput(format!("invalid file name: {}", path.display())))?;
    let tmp = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        crate::time::now_millis()
    ));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .ctx(&tmp)?;
        f.write_all(data).ctx(&tmp)?;
        f.sync_all().ctx(&tmp)?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(HorizonError::io(path, e));
    }
    sync_dir(parent)?;
    Ok(())
}

pub fn atomic_write_json<T: serde::Serialize>(path: impl AsRef<Path>, value: &T) -> Result<()> {
    let data = serde_json::to_vec_pretty(value)?;
    atomic_write(path, &data)
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: impl AsRef<Path>) -> Result<T> {
    let path = path.as_ref();
    let data = fs::read(path).ctx(path)?;
    serde_json::from_slice(&data)
        .map_err(|e| HorizonError::InvalidInput(format!("invalid JSON in {}: {e}", path.display())))
}

pub fn sync_dir(dir: impl AsRef<Path>) -> Result<()> {
    let dir = dir.as_ref();
    match File::open(dir) {
        Ok(f) => {
            let _ = f.sync_all();
            Ok(())
        }
        Err(e) => Err(HorizonError::io(dir, e)),
    }
}

pub fn ensure_private_dir(dir: impl AsRef<Path>) -> Result<()> {
    let dir = dir.as_ref();
    fs::create_dir_all(dir).ctx(dir)?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(PRIVATE_DIR_MODE));
    Ok(())
}

pub fn write_private_file(path: impl AsRef<Path>, data: &[u8]) -> Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let tmp = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        crate::time::now_millis()
    ));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(PRIVATE_FILE_MODE)
            .open(&tmp)
            .ctx(&tmp)?;
        f.write_all(data).ctx(&tmp)?;
        f.sync_all().ctx(&tmp)?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(HorizonError::io(path, e));
    }
    if let Some(parent) = path.parent() {
        let _ = sync_dir(parent);
    }
    Ok(())
}

/// Validate a relative path from an untrusted archive or manifest.
/// Rejects absolute paths, `..`, `.` components, NUL bytes, backslashes,
/// Windows drive prefixes and empty names. Returns a normalized relative PathBuf.
pub fn validate_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        return Err(HorizonError::Security("empty relative path".into()));
    }
    if raw.contains('\0') {
        return Err(HorizonError::Security(format!("NUL byte in path: {raw:?}")));
    }
    if raw.contains('\\') {
        return Err(HorizonError::Security(format!(
            "backslash not allowed in archive path: {raw}"
        )));
    }
    if raw.starts_with('/') {
        return Err(HorizonError::Security(format!(
            "absolute path not allowed: {raw}"
        )));
    }
    // Rust's Path::components() silently collapses "." and empty segments, so
    // reject them explicitly on the raw string.
    if raw.split('/').any(|seg| seg.is_empty() || seg == ".") {
        return Err(HorizonError::Security(format!(
            "empty or '.' path segment not allowed: {raw}"
        )));
    }
    // Windows drive / UNC style prefixes.
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(HorizonError::Security(format!(
            "drive-prefixed path not allowed: {raw}"
        )));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => {
                let s = part
                    .to_str()
                    .ok_or_else(|| HorizonError::Security("non-UTF-8 path".into()))?;
                if s.is_empty() {
                    return Err(HorizonError::Security(format!("empty path segment: {raw}")));
                }
                out.push(s);
            }
            Component::CurDir => {
                return Err(HorizonError::Security(format!(
                    "'.' segment not allowed: {raw}"
                )));
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(HorizonError::Security(format!(
                    "path traversal not allowed: {raw}"
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(HorizonError::Security(format!("empty relative path: {raw}")));
    }
    Ok(out)
}

/// Join `rel` under `base` after validating it; guarantees lexical containment.
pub fn safe_join(base: impl AsRef<Path>, rel: &str) -> Result<PathBuf> {
    let rel = validate_relative_path(rel)?;
    Ok(base.as_ref().join(rel))
}

/// Recursively copy a directory tree. Symlinks are rejected unless `allow_symlinks`
/// is set (in which case they are copied as symlinks verbatim - never followed).
pub fn copy_dir_all(src: impl AsRef<Path>, dst: impl AsRef<Path>, allow_symlinks: bool) -> Result<()> {
    let src = src.as_ref();
    let dst = dst.as_ref();
    let meta = fs::symlink_metadata(src).ctx(src)?;
    if !meta.is_dir() {
        return Err(HorizonError::InvalidInput(format!(
            "copy_dir_all source is not a directory: {}",
            src.display()
        )));
    }
    fs::create_dir_all(dst).ctx(dst)?;
    let _ = fs::set_permissions(dst, fs::Permissions::from_mode(meta.permissions().mode() & 0o777));
    for entry in fs::read_dir(src).ctx(src)? {
        let entry = entry.ctx(src)?;
        let name = entry.file_name();
        let from = entry.path();
        let to = dst.join(&name);
        let fm = fs::symlink_metadata(&from).ctx(&from)?;
        if fm.file_type().is_symlink() {
            if !allow_symlinks {
                return Err(HorizonError::Security(format!(
                    "refusing to copy symlink during directory copy: {}",
                    from.display()
                )));
            }
            let target = fs::read_link(&from).ctx(&from)?;
            std::os::unix::fs::symlink(&target, &to).ctx(&to)?;
        } else if fm.is_dir() {
            copy_dir_all(&from, &to, allow_symlinks)?;
        } else if fm.is_file() {
            copy_file_exact(&from, &to)?;
        } else {
            return Err(HorizonError::Unsupported(format!(
                "special file cannot be copied: {}",
                from.display()
            )));
        }
    }
    Ok(())
}

/// Copy a plain file, fsync the destination and preserve permission bits.
pub fn copy_file_exact(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<()> {
    let src = src.as_ref();
    let dst = dst.as_ref();
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).ctx(parent)?;
    }
    let mut input = File::open(src).ctx(src)?;
    let mut output = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(dst)
        .ctx(dst)?;
    std::io::copy(&mut input, &mut output).ctx(dst)?;
    output.sync_all().ctx(dst)?;
    let mode = fs::metadata(src).ctx(src)?.permissions().mode() & 0o777;
    let _ = fs::set_permissions(dst, fs::Permissions::from_mode(mode));
    Ok(())
}

/// Remove a directory tree even if it contains read-only files (e.g. immutable objects).
pub fn remove_dir_all_force(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(());
    }
    fn make_writable_and_remove(p: &Path) -> Result<()> {
        let meta = fs::symlink_metadata(p).ctx(p)?;
        if meta.file_type().is_symlink() {
            // Never chmod through a symlink: that would modify the target.
            fs::remove_file(p).ctx(p)?;
        } else if meta.is_file() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
            fs::remove_file(p).ctx(p)?;
        } else if meta.is_dir() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
            for entry in fs::read_dir(p).ctx(p)? {
                let entry = entry.ctx(p)?;
                make_writable_and_remove(&entry.path())?;
            }
            fs::remove_dir(p).ctx(p)?;
        }
        Ok(())
    }
    make_writable_and_remove(path)
}

pub fn dir_size(path: impl AsRef<Path>) -> Result<u64> {
    let path = path.as_ref();
    let mut total = 0u64;
    if !path.exists() {
        return Ok(0);
    }
    for entry in walkdir::WalkDir::new(path).follow_links(false) {
        let entry = entry.map_err(|e| HorizonError::Other(format!("walkdir error: {e}")))?;
        if entry.file_type().is_file() {
            if let Ok(m) = entry.metadata() {
                total = total.saturating_add(m.len());
            }
        }
    }
    Ok(total)
}

pub fn read_to_string_limited(path: impl AsRef<Path>, max_bytes: u64) -> Result<String> {
    let path = path.as_ref();
    let meta = fs::metadata(path).ctx(path)?;
    if meta.len() > max_bytes {
        return Err(HorizonError::InvalidInput(format!(
            "file {} is too large ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        )));
    }
    let mut s = String::new();
    File::open(path).ctx(path)?.read_to_string(&mut s).ctx(path)?;
    Ok(s)
}
