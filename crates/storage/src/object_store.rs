use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_crypto::hash::{sha256_file, sha256_hex};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Content-addressed immutable object pool shared by all instances.
/// Layout: `<root>/<first two hex chars>/<sha256>.blob` with read-only files.
#[derive(Debug, Clone)]
pub struct ObjectStore {
    root: PathBuf,
}

impl ObjectStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn ensure_root(&self) -> Result<()> {
        fsutil::ensure_private_dir(&self.root)
    }

    pub fn validate_hash(hash: &str) -> Result<()> {
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(HorizonError::Security(format!(
                "invalid sha256 object hash: {hash:?}"
            )));
        }
        Ok(())
    }

    pub fn object_path(&self, hash: &str) -> Result<PathBuf> {
        Self::validate_hash(hash)?;
        let lower = hash.to_ascii_lowercase();
        Ok(self.root.join(&lower[..2]).join(format!("{lower}.blob")))
    }

    pub fn has(&self, hash: &str) -> bool {
        self.object_path(hash).map(|p| p.is_file()).unwrap_or(false)
    }

    /// Store raw bytes and return (sha256, size, path). Existing objects are verified lazily.
    pub fn put_bytes(&self, data: &[u8]) -> Result<(String, u64, PathBuf)> {
        self.ensure_root()?;
        let hash = sha256_hex(data);
        let path = self.object_path(&hash)?;
        if path.is_file() {
            return Ok((hash, data.len() as u64, path));
        }
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).ctx(parent)?;
        let tmp = parent.join(format!(
            ".{}.tmp-{}-{}",
            hash,
            std::process::id(),
            horizon_core::time::now_millis()
        ));
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .ctx(&tmp)?;
            f.write_all(data).ctx(&tmp)?;
            f.sync_all().ctx(&tmp)?;
        }
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444));
        fs::rename(&tmp, &path).ctx(&path)?;
        let _ = fsutil::sync_dir(parent);
        Ok((hash, data.len() as u64, path))
    }

    /// Copy `src` into the pool atomically, verifying its sha256 while copying.
    pub fn put_file(&self, src: &Path) -> Result<(String, u64, PathBuf)> {
        self.ensure_root()?;
        let hash = sha256_file(src)?;
        let size = fs::metadata(src).ctx(src)?.len();
        let path = self.object_path(&hash)?;
        if path.is_file() {
            return Ok((hash, size, path));
        }
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).ctx(parent)?;
        let tmp = parent.join(format!(
            ".{}.tmp-{}-{}",
            hash,
            std::process::id(),
            horizon_core::time::now_millis()
        ));
        fsutil::copy_file_exact(src, &tmp)?;
        let copied_hash = sha256_file(&tmp)?;
        if copied_hash != hash {
            let _ = fs::remove_file(&tmp);
            return Err(HorizonError::Integrity(format!(
                "source file changed while copying into object pool: {}",
                src.display()
            )));
        }
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444));
        fs::rename(&tmp, &path).ctx(&path)?;
        let _ = fsutil::sync_dir(parent);
        Ok((hash, size, path))
    }

    pub fn read_bytes(&self, hash: &str) -> Result<Vec<u8>> {
        let path = self.object_path(hash)?;
        fs::read(&path).ctx(&path)
    }

    pub fn verify(&self, hash: &str) -> Result<bool> {
        let path = self.object_path(hash)?;
        if !path.is_file() {
            return Ok(false);
        }
        Ok(sha256_file(&path)?.eq_ignore_ascii_case(hash))
    }

    /// List hashes of objects physically present in the pool.
    pub fn list_local(&self) -> Result<Vec<(String, u64, PathBuf)>> {
        let mut out = Vec::new();
        if !self.root.exists() {
            return Ok(out);
        }
        for shard in fs::read_dir(&self.root).ctx(&self.root)? {
            let shard = shard.ctx(&self.root)?;
            if !shard.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            for entry in fs::read_dir(shard.path()).ctx(shard.path())? {
                let entry = entry.ctx(shard.path())?;
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(hash) = name.strip_suffix(".blob") {
                    if Self::validate_hash(hash).is_ok() {
                        let meta = entry.metadata().ctx(entry.path())?;
                        out.push((hash.to_string(), meta.len(), entry.path()));
                    }
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    pub fn remove(&self, hash: &str) -> Result<bool> {
        let path = self.object_path(hash)?;
        if !path.exists() {
            return Ok(false);
        }
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        fs::remove_file(&path).ctx(&path)?;
        Ok(true)
    }

    /// Materialize an object at `dest` as a read-only hard link when possible,
    /// otherwise as a verified copy. Returns true when a hard link was created.
    pub fn materialize(&self, hash: &str, dest: &Path, read_only: bool) -> Result<bool> {
        let src = self.object_path(hash)?;
        if !src.is_file() {
            return Err(HorizonError::NotFound(format!(
                "object {hash} not present in pool"
            )));
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).ctx(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(dest) {
            if meta.is_file() && meta.nlink() > 0 {
                // Verify destination already matches (idempotent install).
                if sha256_file(dest)? == hash {
                    return Ok(meta.nlink() > 1);
                }
            }
            fs::remove_file(dest).ctx(dest)?;
        }
        match fs::hard_link(&src, dest) {
            Ok(()) => {
                if !read_only {
                    let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o644));
                }
                Ok(true)
            }
            Err(_) => {
                fsutil::copy_file_exact(&src, dest)?;
                let copied = sha256_file(dest)?;
                if copied != hash {
                    let _ = fs::remove_file(dest);
                    return Err(HorizonError::Integrity(format!(
                        "object {} corrupted while copying to {}",
                        hash,
                        dest.display()
                    )));
                }
                let _ = fs::set_permissions(
                    dest,
                    fs::Permissions::from_mode(if read_only { 0o444 } else { 0o644 }),
                );
                Ok(false)
            }
        }
    }

    /// Copy-on-write: if `path` is hard-linked (nlink > 1) or not writable,
    /// replace it with a private writable copy atomically. Returns true if a
    /// break occurred. Symlinks are refused.
    pub fn cow_break_link(path: &Path) -> Result<bool> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(HorizonError::io(path, e)),
        };
        if meta.file_type().is_symlink() {
            return Err(HorizonError::Security(format!(
                "refusing copy-on-write through symlink: {}",
                path.display()
            )));
        }
        if !meta.is_file() {
            return Ok(false);
        }
        let readonly = meta.permissions().mode() & 0o200 == 0;
        if meta.nlink() <= 1 && !readonly {
            return Ok(false);
        }
        if meta.nlink() <= 1 && readonly {
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).ctx(path)?;
            return Ok(false);
        }
        let parent = path
            .parent()
            .ok_or_else(|| HorizonError::InvalidInput("COW path has no parent".into()))?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| HorizonError::InvalidInput("invalid file name".into()))?;
        let tmp = parent.join(format!(
            ".{name}.cow-{}-{}",
            std::process::id(),
            horizon_core::time::now_millis()
        ));
        fsutil::copy_file_exact(path, &tmp)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).ctx(&tmp)?;
        fs::rename(&tmp, path).ctx(path)?;
        let _ = fsutil::sync_dir(parent);
        Ok(true)
    }
}
