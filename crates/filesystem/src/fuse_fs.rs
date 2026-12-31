use crate::mapping::{LayoutMap, ResolvedPath};
use fuser::{
    BackgroundSession, FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate,
    ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite,
    Request, TimeOrNow,
};
use horizon_core::error::{HorizonError, Result};
use horizon_core::ids::StoreId;
use horizon_crypto::file::{plain_size_from_path, EncryptedFile};
use horizon_crypto::keystore::StoreCrypto;
use std::collections::{BTreeSet, HashMap};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TTL: Duration = Duration::from_secs(1);
const ROOT_INO: u64 = 1;

fn e_io() -> i32 {
    libc::EIO
}
fn errno_of(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// Optional FUSE operation trace enabled with HORIZON_FUSE_DEBUG=1 (QA only).
fn fuse_debug(msg: impl AsRef<str>) {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ENABLED.get_or_init(|| std::env::var_os("HORIZON_FUSE_DEBUG").is_some()) {
        return;
    }
    use std::io::Write;
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open("/tmp/opencode/fuse-debug.log")
    {
        let _ = writeln!(f, "{} {}", horizon_core::time::now_millis(), msg.as_ref());
    }
}

#[derive(Clone)]
struct InodeEntry {
    logical: PathBuf,
    resolved: ResolvedPath,
}

struct OpenFile {
    backing: PathBuf,
    kind: OpenKind,
    writable: bool,
    append: bool,
}

enum OpenKind {
    Plain(File),
    Encrypted(EncryptedFile),
}

struct FuseState {
    map: LayoutMap,
    cryptos: HashMap<StoreId, StoreCrypto>,
    inodes: HashMap<u64, InodeEntry>,
    by_logical: HashMap<PathBuf, u64>,
    next_ino: u64,
    handles: HashMap<u64, OpenFile>,
    next_fh: u64,
    observed_log: Option<PathBuf>,
    observed_events: Vec<String>,
}

impl FuseState {
    fn new(
        map: LayoutMap,
        cryptos: HashMap<StoreId, StoreCrypto>,
        observed_log: Option<PathBuf>,
    ) -> Self {
        Self {
            map,
            cryptos,
            inodes: HashMap::new(),
            by_logical: HashMap::new(),
            next_ino: 2,
            handles: HashMap::new(),
            next_fh: 1,
            observed_log,
            observed_events: Vec::new(),
        }
    }

    fn get_or_create_ino(&mut self, logical: &Path, resolved: &ResolvedPath) -> u64 {
        if let Some(ino) = self.by_logical.get(logical) {
            return *ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.by_logical.insert(logical.to_path_buf(), ino);
        self.inodes.insert(
            ino,
            InodeEntry {
                logical: logical.to_path_buf(),
                resolved: resolved.clone(),
            },
        );
        ino
    }

    fn record_observed(&mut self, path: &str) {
        let line = format!(
            "{{\"ts\":{},\"event\":\"observed_log_file_write\",\"path\":{}}}\n",
            horizon_core::time::now_unix(),
            serde_json::to_string(path).unwrap_or_else(|_| "\"?\"".into())
        );
        self.observed_events.push(path.to_string());
        if let Some(log) = &self.observed_log {
            if let Some(parent) = log.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log) {
                use std::io::Write;
                let _ = f.write_all(line.as_bytes());
            }
        }
    }

    fn crypto_for(&self, store_id: &StoreId) -> Option<&StoreCrypto> {
        self.cryptos.get(store_id)
    }

    /// Refresh the in-memory HENC header of every open encrypted handle for a
    /// backing file. The Linux kernel sends FUSE_OPEN before FUSE_SETATTR(size=0)
    /// for O_TRUNC (no FUSE_ATOMIC_O_TRUNC), so the open handle would otherwise
    /// keep the pre-truncate length: a later write shorter than or equal to the
    /// stale length would not rewrite the on-disk header (which is already 0),
    /// leaving the file empty after close.
    fn refresh_encrypted_handles(&mut self, backing: &Path) {
        for h in self.handles.values_mut() {
            if h.backing == backing {
                if let OpenKind::Encrypted(ef) = &mut h.kind {
                    let _ = ef.reload_header();
                }
            }
        }
    }
}

pub struct HorizonFuse {
    state: Mutex<FuseState>,
}

fn now_system() -> SystemTime {
    SystemTime::now()
}

fn unix_to_system(secs: i64, nsecs: i64) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(secs as u64, nsecs.clamp(0, 999_999_999) as u32)
    } else {
        UNIX_EPOCH
    }
}

fn make_attr(ino: u64, backing: &Path, encrypted: bool) -> std::result::Result<FileAttr, i32> {
    let meta = fs::symlink_metadata(backing).map_err(|e| errno_of(&e))?;
    let ft = meta.file_type();
    let (kind, size, perm, nlink) = if ft.is_dir() {
        (
            FileType::Directory,
            meta.size(),
            (meta.mode() & 0o777) | 0o700,
            meta.nlink(),
        )
    } else if ft.is_file() {
        let size = if encrypted {
            plain_size_from_path(backing).map_err(|_| e_io())?
        } else {
            meta.size()
        };
        let mode = meta.mode() & 0o777;
        (FileType::RegularFile, size, mode | 0o600, 1)
    } else if ft.is_symlink() {
        (FileType::Symlink, meta.size(), 0o777, 1)
    } else {
        return Err(libc::EPERM);
    };
    let blocks = size.div_ceil(512);
    Ok(FileAttr {
        ino,
        size,
        blocks,
        atime: unix_to_system(meta.atime(), meta.atime_nsec()),
        mtime: unix_to_system(meta.mtime(), meta.mtime_nsec()),
        ctime: unix_to_system(meta.ctime(), meta.ctime_nsec()),
        crtime: UNIX_EPOCH,
        kind,
        perm: perm as u16,
        nlink: nlink as u32,
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        rdev: 0,
        blksize: 4096,
        flags: 0,
    })
}

fn root_attr() -> FileAttr {
    let now = now_system();
    FileAttr {
        ino: ROOT_INO,
        size: 4096,
        blocks: 8,
        atime: now,
        mtime: now,
        ctime: now,
        crtime: UNIX_EPOCH,
        kind: FileType::Directory,
        perm: 0o755,
        nlink: 2,
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

fn name_to_string(name: &OsStr) -> std::result::Result<String, i32> {
    let s = name.to_str().ok_or(libc::EINVAL)?;
    if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\0') || s == ".horizon" {
        return Err(libc::ENOENT);
    }
    Ok(s.to_string())
}

fn resolve_checked(state: &FuseState, logical: &Path) -> std::result::Result<ResolvedPath, i32> {
    for comp in logical.components() {
        if let Component::Normal(c) = comp {
            if c == ".horizon" {
                return Err(libc::ENOENT);
            }
        }
    }
    state.map.resolve(logical).ok_or(libc::ENOENT)
}

fn entries_list(state: &FuseState, ino: u64) -> std::result::Result<Vec<(u64, FileType, String)>, i32> {
    // Special synthetic root.
    if ino == ROOT_INO {
        let mut result: Vec<(u64, FileType, String)> = Vec::new();
        // explicit mounts
        for m in &state.map.mounts {
            let logical = PathBuf::from(&m.top);
            let meta = fs::symlink_metadata(&m.backing_root).map_err(|e| errno_of(&e))?;
            let ft = if meta.is_dir() {
                FileType::Directory
            } else {
                FileType::RegularFile
            };
            let ino = state.by_logical.get(&logical).copied().unwrap_or(0);
            result.push((ino, ft, m.top.clone()));
        }
        // fallback entries not shadowed
        let shadowed: BTreeSet<String> = state.map.shadowed_names().into_iter().collect();
        let fb = &state.map.fallback.backing_root;
        if let Ok(rd) = fs::read_dir(fb) {
            let mut extra = Vec::new();
            for e in rd.flatten() {
                let Some(name) = e.file_name().to_str().map(|s| s.to_string()) else {
                    continue;
                };
                if shadowed.contains(&name) || name == ".horizon" {
                    continue;
                }
                let meta = match fs::symlink_metadata(e.path()) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                let ft = if meta.is_dir() {
                    FileType::Directory
                } else if meta.file_type().is_symlink() {
                    FileType::Symlink
                } else if meta.is_file() {
                    FileType::RegularFile
                } else {
                    continue;
                };
                let logical = PathBuf::from(&name);
                let ino = state.by_logical.get(&logical).copied().unwrap_or(0);
                extra.push((ino, ft, name));
            }
            extra.sort_by(|a, b| a.2.cmp(&b.2));
            result.extend(extra);
        }
        return Ok(result);
    }
    let entry = state.inodes.get(&ino).ok_or(libc::ENOENT)?;
    if !entry.resolved.backing.is_dir() {
        return Err(libc::ENOTDIR);
    }
    let mut result = Vec::new();
    let depth = entry.logical.components().count();
    let rd = fs::read_dir(&entry.resolved.backing).map_err(|e| errno_of(&e))?;
    let mut names: Vec<(u64, FileType, String)> = Vec::new();
    for e in rd.flatten() {
        let Some(name) = e.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        if depth == 1 && name == ".horizon" {
            continue;
        }
        let meta = match fs::symlink_metadata(e.path()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let ft = if meta.is_dir() {
            FileType::Directory
        } else if meta.file_type().is_symlink() {
            FileType::Symlink
        } else if meta.is_file() {
            FileType::RegularFile
        } else {
            continue;
        };
        let logical = entry.logical.join(&name);
        let child_ino = state.by_logical.get(&logical).copied().unwrap_or(0);
        names.push((child_ino, ft, name));
    }
    names.sort_by(|a, b| a.2.cmp(&b.2));
    result.extend(names);
    Ok(result)
}

impl HorizonFuse {
    pub fn new(
        map: LayoutMap,
        cryptos: HashMap<StoreId, StoreCrypto>,
        observed_log: Option<PathBuf>,
    ) -> Self {
        Self {
            state: Mutex::new(FuseState::new(map, cryptos, observed_log)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FuseState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn set_file_times(path: &Path, atime: Option<TimeOrNow>, mtime: Option<TimeOrNow>) -> std::result::Result<(), i32> {
    if atime.is_none() && mtime.is_none() {
        return Ok(());
    }
    let to_ts = |t: Option<TimeOrNow>| -> libc::timespec {
        match t {
            None => libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            Some(TimeOrNow::Now) => libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_NOW,
            },
            Some(TimeOrNow::SpecificTime(st)) => match st.duration_since(UNIX_EPOCH) {
                Ok(d) => libc::timespec {
                    tv_sec: d.as_secs() as libc::time_t,
                    tv_nsec: d.subsec_nanos() as libc::c_long,
                },
                Err(_) => libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
            },
        }
    };
    let times = [to_ts(atime), to_ts(mtime)];
    let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(errno_of(&io::Error::last_os_error()))
    }
}

impl Filesystem for HorizonFuse {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let name = match name_to_string(name) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let mut state = self.lock();
        let logical = if parent == ROOT_INO {
            PathBuf::from(&name)
        } else {
            match state.inodes.get(&parent) {
                Some(e) => e.logical.join(&name),
                None => return reply.error(libc::ENOENT),
            }
        };
        let resolved = match resolve_checked(&state, &logical) {
            Ok(r) => r,
            Err(e) => return reply.error(e),
        };
        // Never allocate an inode for a path that does not exist: negative
        // lookups must not leave ghost inode entries behind.
        if let Err(e) = fs::symlink_metadata(&resolved.backing) {
            return reply.error(errno_of(&e));
        }
        let ino = state.get_or_create_ino(&logical, &resolved);
        match make_attr(ino, &resolved.backing, resolved.encrypted) {
            Ok(attr) => {
                if logical.to_string_lossy().contains("intermediary") || logical.to_string_lossy().contains("zipfs") {
                    fuse_debug(format!("lookup OK logical={} ino={} ino_of_parent={} size={}", logical.display(), ino, parent, attr.size));
                }
                reply.entry(&TTL, &attr, 0)
            }
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyAttr) {
        if ino == ROOT_INO {
            return reply.attr(&TTL, &root_attr());
        }
        let state = self.lock();
        let Some(entry) = state.inodes.get(&ino).cloned() else {
            fuse_debug(format!("getattr UNKNOWN ino={} -> ENOENT", ino));
            return reply.error(libc::ENOENT);
        };
        if entry.logical.to_string_lossy().contains("intermediary") || entry.logical.to_string_lossy().contains("zipfs") {
            fuse_debug(format!("getattr ino={} logical={} backing_exists={}", ino, entry.logical.display(), entry.resolved.backing.exists()));
        }
        match make_attr(ino, &entry.resolved.backing, entry.resolved.encrypted) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        if ino == ROOT_INO {
            return reply.attr(&TTL, &root_attr());
        }
        let mut state = self.lock();
        let Some(entry) = state.inodes.get(&ino).cloned() else {
            return reply.error(libc::ENOENT);
        };
        let backing = entry.resolved.backing.clone();
        let encrypted = entry.resolved.encrypted;
        let cow = entry.resolved.cow;
        let crypto = state.crypto_for(&entry.resolved.store_id).cloned();
        drop(state);

        if let Some(want_uid) = uid {
            if want_uid != unsafe { libc::geteuid() } {
                return reply.error(libc::EPERM);
            }
        }
        if let Some(want_gid) = gid {
            if want_gid != unsafe { libc::getegid() } {
                return reply.error(libc::EPERM);
            }
        }
        let meta = match fs::symlink_metadata(&backing) {
            Ok(m) => m,
            Err(e) => return reply.error(errno_of(&e)),
        };
        if let Some(mode) = mode {
            if let Err(e) = fs::set_permissions(&backing, fs::Permissions::from_mode(mode & 0o7777)) {
                return reply.error(errno_of(&e));
            }
        }
        if let Some(new_size) = size {
            fuse_debug(format!(
                "setattr ino={} logical={} size={} encrypted={}",
                ino,
                entry.logical.display(),
                new_size,
                encrypted
            ));
            if meta.is_dir() {
                return reply.error(libc::EISDIR);
            }
            if meta.file_type().is_symlink() {
                return reply.error(libc::EPERM);
            }
            if encrypted {
                let Some(crypto) = crypto else {
                    return reply.error(libc::EIO);
                };
                match EncryptedFile::open(&backing, &crypto) {
                    Ok(mut ef) => {
                        if let Err(e) = ef.set_len(new_size).and_then(|_| ef.sync_all()) {
                            let _ = e;
                            return reply.error(e_io());
                        }
                        // Keep already-open handles consistent with the new length.
                        let mut st = self.lock();
                        st.refresh_encrypted_handles(&backing);
                    }
                    Err(_) => return reply.error(e_io()),
                }
            } else {
                if cow {
                    if let Err(_) = horizon_storage_cow(&backing) {
                        return reply.error(e_io());
                    }
                }
                match OpenOptions::new().write(true).open(&backing) {
                    Ok(f) => {
                        if let Err(e) = f.set_len(new_size) {
                            return reply.error(errno_of(&e));
                        }
                    }
                    Err(e) => return reply.error(errno_of(&e)),
                }
            }
        }
        if let Err(e) = set_file_times(&backing, atime, mtime) {
            return reply.error(e);
        }
        match make_attr(ino, &backing, encrypted) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(e),
        }
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        let state = self.lock();
        let Some(entry) = state.inodes.get(&ino) else {
            return reply.error(libc::ENOENT);
        };
        match fs::read_link(&entry.resolved.backing) {
            Ok(target) => reply.data(target.as_os_str().as_bytes()),
            Err(e) => reply.error(errno_of(&e)),
        }
    }

    fn mknod(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _rdev: u32,
        reply: ReplyEntry,
    ) {
        // Only regular files are supported.
        let name = match name_to_string(name) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let mut state = self.lock();
        let logical = if parent == ROOT_INO {
            PathBuf::from(&name)
        } else {
            match state.inodes.get(&parent) {
                Some(e) => e.logical.join(&name),
                None => return reply.error(libc::ENOENT),
            }
        };
        let resolved = match resolve_checked(&state, &logical) {
            Ok(r) => r,
            Err(e) => return reply.error(e),
        };
        if resolved.explicit_top {
            return reply.error(libc::EISDIR);
        }
        let res: std::result::Result<(), i32> = if resolved.encrypted {
            let Some(crypto) = state.crypto_for(&resolved.store_id).cloned() else {
                return reply.error(libc::EIO);
            };
            match EncryptedFile::create(&resolved.backing, &crypto) {
                Ok(ef) => {
                    let _ = ef.sync_all();
                    Ok(())
                }
                Err(_) => Err(e_io()),
            }
        } else {
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o644)
                .open(&resolved.backing)
            {
                Ok(f) => {
                    let _ = f.sync_all();
                    Ok(())
                }
                Err(e) => Err(if e.kind() == io::ErrorKind::AlreadyExists {
                    libc::EEXIST
                } else {
                    errno_of(&e)
                }),
            }
        };
        if let Err(e) = res {
            return reply.error(e);
        }
        if resolved.observed {
            let l = logical.to_string_lossy().to_string();
            state.record_observed(&l);
        }
        let ino = state.get_or_create_ino(&logical, &resolved);
        match make_attr(ino, &resolved.backing, resolved.encrypted) {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(e) => reply.error(e),
        }
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let name = match name_to_string(name) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let mut state = self.lock();
        let logical = if parent == ROOT_INO {
            PathBuf::from(&name)
        } else {
            match state.inodes.get(&parent) {
                Some(e) => e.logical.join(&name),
                None => return reply.error(libc::ENOENT),
            }
        };
        let resolved = match resolve_checked(&state, &logical) {
            Ok(r) => r,
            Err(e) => return reply.error(e),
        };
        if resolved.explicit_top {
            return reply.error(libc::EEXIST);
        }
        if let Err(e) = fs::create_dir(&resolved.backing) {
            return reply.error(errno_of(&e));
        }
        let _ = fs::set_permissions(&resolved.backing, fs::Permissions::from_mode(0o755));
        let ino = state.get_or_create_ino(&logical, &resolved);
        drop(state);
        match make_attr(ino, &resolved.backing, resolved.encrypted) {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let name = match name_to_string(name) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let mut state = self.lock();
        let logical = match state.inodes.get(&parent) {
            Some(e) => e.logical.join(&name),
            None => return reply.error(libc::ENOENT),
        };
        let resolved = match resolve_checked(&state, &logical) {
            Ok(r) => r,
            Err(e) => return reply.error(e),
        };
        let meta = match fs::symlink_metadata(&resolved.backing) {
            Ok(m) => m,
            Err(e) => return reply.error(errno_of(&e)),
        };
        if meta.is_dir() {
            return reply.error(libc::EISDIR);
        }
        match fs::remove_file(&resolved.backing) {
            Ok(()) => {
                if let Some(ino) = state.by_logical.remove(&logical) {
                    state.inodes.remove(&ino);
                }
                reply.ok();
            }
            Err(e) => reply.error(errno_of(&e)),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let name = match name_to_string(name) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let mut state = self.lock();
        let logical = match state.inodes.get(&parent) {
            Some(e) => e.logical.join(&name),
            None => return reply.error(libc::ENOENT),
        };
        let resolved = match resolve_checked(&state, &logical) {
            Ok(r) => r,
            Err(e) => return reply.error(e),
        };
        if resolved.explicit_top {
            return reply.error(libc::EBUSY);
        }
        match fs::remove_dir(&resolved.backing) {
            Ok(()) => {
                if let Some(ino) = state.by_logical.remove(&logical) {
                    state.inodes.remove(&ino);
                }
                reply.ok();
            }
            Err(e) => reply.error(errno_of(&e)),
        }
    }

    fn symlink(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        let name = match name_to_string(link_name) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let mut state = self.lock();
        let logical = if parent == ROOT_INO {
            PathBuf::from(&name)
        } else {
            match state.inodes.get(&parent) {
                Some(e) => e.logical.join(&name),
                None => return reply.error(libc::ENOENT),
            }
        };
        let resolved = match resolve_checked(&state, &logical) {
            Ok(r) => r,
            Err(e) => return reply.error(e),
        };
        if resolved.explicit_top {
            return reply.error(libc::EEXIST);
        }
        if let Err(e) = std::os::unix::fs::symlink(target, &resolved.backing) {
            return reply.error(errno_of(&e));
        }
        let ino = state.get_or_create_ino(&logical, &resolved);
        drop(state);
        match make_attr(ino, &resolved.backing, false) {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        if flags != 0 && flags != libc::RENAME_NOREPLACE as u32 {
            return reply.error(libc::EINVAL);
        }
        let name = match name_to_string(name) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let newname_os = newname.to_os_string();
        let newname = match name_to_string(&newname_os) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let mut state = self.lock();
        let old_logical = match state.inodes.get(&parent) {
            Some(e) => e.logical.join(&name),
            None => return reply.error(libc::ENOENT),
        };
        let new_logical = match state.inodes.get(&newparent) {
            Some(e) => e.logical.join(&newname),
            None => return reply.error(libc::ENOENT),
        };
        let old_r = match resolve_checked(&state, &old_logical) {
            Ok(r) => r,
            Err(e) => return reply.error(e),
        };
        let new_r = match resolve_checked(&state, &new_logical) {
            Ok(r) => r,
            Err(e) => return reply.error(e),
        };
        if new_r.explicit_top {
            return reply.error(libc::EBUSY);
        }
        if old_r.store_id != new_r.store_id {
            // Different backing stores: same as cross-device rename.
            return reply.error(libc::EXDEV);
        }
        if flags == libc::RENAME_NOREPLACE as u32 && fs::symlink_metadata(&new_r.backing).is_ok() {
            return reply.error(libc::EEXIST);
        }
        if !old_r.backing.exists() && fs::symlink_metadata(&old_r.backing).is_err() {
            return reply.error(libc::ENOENT);
        }
        if let Err(e) = fs::rename(&old_r.backing, &new_r.backing) {
            fuse_debug(format!("rename ERR {} -> {} : {e}", old_logical.display(), new_logical.display()));
            return reply.error(errno_of(&e));
        }
        if old_logical.to_string_lossy().contains("intermediary") || old_logical.to_string_lossy().contains("zipfs") || new_logical.to_string_lossy().contains("zipfs") {
            fuse_debug(format!("rename OK {} -> {} (flags={flags})", old_logical.display(), new_logical.display()));
        }
        // The kernel keeps the same inode number for the renamed object (and its
        // cached descendants) and moves the dentry. Re-map our inode table from
        // the old logical path to the new one instead of dropping the inodes:
        // dropping them makes the next getattr(ino) fail with ENOENT, which the
        // kernel surfaces as a stale/missing file right after rename.
        let affected: Vec<(u64, PathBuf)> = state
            .by_logical
            .iter()
            .filter(|(l, _)| *l == &old_logical || l.starts_with(&old_logical))
            .map(|(l, ino)| (*ino, l.clone()))
            .collect();
        // Any cached mapping at the destination path belongs to the replaced file.
        if let Some(ino) = state.by_logical.get(&new_logical).copied() {
            if !affected.iter().any(|(i, _)| *i == ino) {
                state.inodes.remove(&ino);
            }
        }
        for (_ino, old_l) in &affected {
            state.by_logical.remove(old_l);
        }
        let updates: Vec<(u64, PathBuf, Option<ResolvedPath>)> = affected
            .into_iter()
            .map(|(ino, old_l)| {
                let rest = old_l.strip_prefix(&old_logical).unwrap_or(Path::new(""));
                let new_l = if rest.as_os_str().is_empty() {
                    new_logical.clone()
                } else {
                    new_logical.join(rest)
                };
                let resolved = resolve_checked(&state, &new_l).ok();
                (ino, new_l, resolved)
            })
            .collect();
        for (ino, new_l, resolved) in updates {
            if let Some(entry) = state.inodes.get_mut(&ino) {
                entry.logical = new_l.clone();
                if let Some(r) = resolved {
                    entry.resolved = r;
                }
            }
            state.by_logical.insert(new_l, ino);
        }
        // For a directory rename the kernel may still hold child inodes that were
        // not present in by_logical (e.g. only looked up via getattr); those keep
        // their old backing paths which are unchanged on disk, so attrs stay valid.
        drop(state);
        reply.ok();
    }

    fn link(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _newparent: u64,
        _newname: &OsStr,
        reply: ReplyEntry,
    ) {
        reply.error(libc::EPERM);
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let writable = flags & (libc::O_WRONLY | libc::O_RDWR) != 0;
        let truncate = flags & libc::O_TRUNC != 0 && writable;
        let append = flags & libc::O_APPEND != 0;
        let mut state = self.lock();
        let Some(entry) = state.inodes.get(&ino).cloned() else {
            return reply.error(libc::ENOENT);
        };
        let r = entry.resolved;
        fuse_debug(format!(
            "open ino={} logical={} flags={:#x} truncate={} append={} turn={}",
            ino,
            entry.logical.display(),
            flags,
            truncate,
            append,
            if truncate { 1 } else { 0 }
        ));
        let meta = match fs::symlink_metadata(&r.backing) {
            Ok(m) => m,
            Err(e) => return reply.error(errno_of(&e)),
        };
        if meta.is_dir() {
            return reply.error(libc::EISDIR);
        }
        if meta.file_type().is_symlink() {
            return reply.error(libc::ELOOP);
        }
        let kind = if r.encrypted {
            let Some(crypto) = state.crypto_for(&r.store_id).cloned() else {
                return reply.error(libc::EIO);
            };
            match EncryptedFile::open(&r.backing, &crypto) {
                Ok(mut ef) => {
                    if truncate {
                        if ef.set_len(0).and_then(|_| ef.sync_all()).is_err() {
                            return reply.error(e_io());
                        }
                        // Refresh other handles opened before this truncation.
                        state.refresh_encrypted_handles(&r.backing);
                    }
                    OpenKind::Encrypted(ef)
                }
                Err(_) => return reply.error(libc::EIO),
            }
        } else {
            if writable && r.cow {
                if horizon_storage_cow(&r.backing).is_err() {
                    return reply.error(libc::EIO);
                }
            }
            let mut opts = OpenOptions::new();
            opts.read(true);
            if writable {
                opts.write(true);
                // Make sure readonly attribute does not block a COW store.
                if meta.permissions().mode() & 0o200 == 0 && r.cow {
                    let _ = fs::set_permissions(&r.backing, fs::Permissions::from_mode(0o644));
                }
            }
            if truncate {
                opts.truncate(true);
            }
            match opts.open(&r.backing) {
                Ok(f) => OpenKind::Plain(f),
                Err(e) => return reply.error(errno_of(&e)),
            }
        };
        let fh = state.next_fh;
        state.next_fh += 1;
        state.handles.insert(
            fh,
            OpenFile {
                backing: r.backing.clone(),
                kind,
                writable,
                append,
            },
        );
        if writable && r.observed {
            let l = entry.logical.to_string_lossy().to_string();
            state.record_observed(&l);
        }
        reply.opened(fh, 0);
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            return reply.error(libc::EINVAL);
        }
        let state = self.lock();
        let Some(h) = state.handles.get(&fh) else {
            return reply.error(libc::EBADF);
        };
        let mut buf = vec![0u8; size as usize];
        let res: std::result::Result<usize, i32> = match &h.kind {
            OpenKind::Plain(f) => f
                .read_at(&mut buf, offset as u64)
                .map_err(|e| errno_of(&e)),
            OpenKind::Encrypted(ef) => ef
                .read_at(offset as u64, &mut buf)
                .map_err(|_| e_io()),
        };
        match res {
            Ok(n) => reply.data(&buf[..n]),
            Err(e) => reply.error(e),
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        if offset < 0 {
            return reply.error(libc::EINVAL);
        }
        let mut state = self.lock();
        let Some(h) = state.handles.get_mut(&fh) else {
            return reply.error(libc::EBADF);
        };
        if !h.writable {
            return reply.error(libc::EBADF);
        }
        fuse_debug(format!(
            "write ino={} fh={} off={} len={} append={} kind={}",
            _ino,
            fh,
            offset,
            data.len(),
            h.append,
            match &h.kind {
                OpenKind::Plain(_) => "plain",
                OpenKind::Encrypted(_) => "enc",
            }
        ));
        let off = if h.append {
            let len_meta = fs::symlink_metadata(&h.backing).map(|m| m.len()).unwrap_or(0);
            match &h.kind {
                OpenKind::Plain(_) => len_meta,
                OpenKind::Encrypted(ef) => ef.plaintext_len(),
            }
        } else {
            offset as u64
        };
        let res: std::result::Result<usize, i32> = match &mut h.kind {
            OpenKind::Plain(f) => f
                .write_all_at(data, off)
                .map(|_| data.len())
                .map_err(|e| errno_of(&e)),
            OpenKind::Encrypted(ef) => ef
                .write_all_at(off, data)
                .map(|_| data.len())
                .map_err(|_| e_io()),
        };
        match res {
            Ok(n) => reply.written(n as u32),
            Err(e) => reply.error(e),
        }
    }

    fn flush(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _lock_owner: u64, reply: ReplyEmpty) {
        let state = self.lock();
        if !state.handles.contains_key(&fh) {
            return reply.error(libc::EBADF);
        }
        fuse_debug(format!("flush ino={} fh={}", _ino, fh));
        reply.ok();
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let mut state = self.lock();
        fuse_debug(format!("release ino={} fh={} flush={}", _ino, fh, _flush));
        if let Some(h) = state.handles.remove(&fh) {
            if h.writable {
                match &h.kind {
                    OpenKind::Plain(f) => {
                        let _ = f.sync_all();
                    }
                    OpenKind::Encrypted(ef) => {
                        let _ = ef.sync_all();
                    }
                }
            }
        }
        reply.ok();
    }

    fn fsync(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _datasync: bool, reply: ReplyEmpty) {
        let state = self.lock();
        let Some(h) = state.handles.get(&fh) else {
            return reply.error(libc::EBADF);
        };
        let res = match &h.kind {
            OpenKind::Plain(f) => f.sync_all(),
            OpenKind::Encrypted(ef) => ef.sync_all().map_err(|_| io::Error::from_raw_os_error(libc::EIO)),
        };
        match res {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno_of(&e)),
        }
    }

    fn opendir(&mut self, _req: &Request<'_>, _ino: u64, _flags: i32, reply: ReplyOpen) {
        reply.opened(0, 0);
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        if offset < 0 {
            return reply.error(libc::EINVAL);
        }
        let mut state = self.lock();
        let list = match entries_list(&state, ino) {
            Ok(l) => l,
            Err(e) => return reply.error(e),
        };
        // Resolve inode ids for any zero entries (children not looked up yet).
        let mut full: Vec<(u64, FileType, String)> = Vec::with_capacity(list.len() + 2);
        let parent_ino = if ino == ROOT_INO {
            ROOT_INO
        } else {
            let logical = state.inodes.get(&ino).map(|e| e.logical.clone());
            match logical.and_then(|l| l.parent().map(|p| p.to_path_buf())) {
                Some(parent) if !parent.as_os_str().is_empty() => state
                    .by_logical
                    .get(&parent)
                    .copied()
                    .unwrap_or(ROOT_INO),
                _ => ROOT_INO,
            }
        };
        full.push((ino, FileType::Directory, ".".to_string()));
        full.push((parent_ino, FileType::Directory, "..".to_string()));
        let parent_logical = state.inodes.get(&ino).map(|e| e.logical.clone());
        for (child_ino, ft, name) in list {
            let child_ino = if child_ino != 0 {
                child_ino
            } else {
                let logical = match (&parent_logical, ino == ROOT_INO) {
                    (_, true) => PathBuf::from(&name),
                    (Some(p), false) => p.join(&name),
                    (None, false) => PathBuf::from(&name),
                };
                match resolve_checked(&state, &logical) {
                    Ok(r) => state.get_or_create_ino(&logical, &r),
                    Err(_) => continue,
                }
            };
            full.push((child_ino, ft, name));
        }
        for (i, (child_ino, ft, name)) in full.iter().enumerate().skip(offset as usize) {
            let next = (i + 1) as i64;
            if reply.add(*child_ino, next, *ft, name) {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _flags: i32,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyStatfs) {
        let state = self.lock();
        let path = if ino == ROOT_INO {
            state.map.fallback.backing_root.clone()
        } else {
            state
                .inodes
                .get(&ino)
                .map(|e| e.resolved.backing.clone())
                .unwrap_or_else(|| state.map.fallback.backing_root.clone())
        };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let cpath = match CString::new(path.as_os_str().as_bytes()) {
            Ok(c) => c,
            Err(_) => return reply.error(libc::EINVAL),
        };
        let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
        if rc != 0 {
            return reply.error(errno_of(&io::Error::last_os_error()));
        }
        reply.statfs(
            st.f_blocks as u64,
            st.f_bfree as u64,
            st.f_bavail as u64,
            st.f_files as u64,
            st.f_ffree as u64,
            st.f_bsize as u32,
            st.f_namemax as u32,
            st.f_frsize as u32,
        );
    }

    fn access(&mut self, _req: &Request<'_>, ino: u64, mask: i32, reply: ReplyEmpty) {
        if ino == ROOT_INO {
            return reply.ok();
        }
        let state = self.lock();
        let Some(entry) = state.inodes.get(&ino) else {
            return reply.error(libc::ENOENT);
        };
        if mask & libc::W_OK != 0 && !entry.resolved.writable {
            return reply.error(libc::EROFS);
        }
        if fs::symlink_metadata(&entry.resolved.backing).is_err() {
            return reply.error(libc::ENOENT);
        }
        reply.ok();
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let name = match name_to_string(name) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let writable = flags & (libc::O_WRONLY | libc::O_RDWR) != 0 || flags & libc::O_TRUNC != 0;
        let append = flags & libc::O_APPEND != 0;
        let mut state = self.lock();
        let logical = if parent == ROOT_INO {
            PathBuf::from(&name)
        } else {
            match state.inodes.get(&parent) {
                Some(e) => e.logical.join(&name),
                None => return reply.error(libc::ENOENT),
            }
        };
        let resolved = match resolve_checked(&state, &logical) {
            Ok(r) => r,
            Err(e) => return reply.error(e),
        };
        fuse_debug(format!(
            "create logical={} flags={:#x} encrypted={}",
            logical.display(),
            flags,
            resolved.encrypted
        ));
        if resolved.explicit_top {
            return reply.error(libc::EEXIST);
        }
        if fs::symlink_metadata(&resolved.backing).is_ok() {
            return reply.error(libc::EEXIST);
        }
        let kind = if resolved.encrypted {
            let Some(crypto) = state.crypto_for(&resolved.store_id).cloned() else {
                return reply.error(libc::EIO);
            };
            match EncryptedFile::create(&resolved.backing, &crypto) {
                Ok(ef) => OpenKind::Encrypted(ef),
                Err(_) => return reply.error(e_io()),
            }
        } else {
            match OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o644)
                .open(&resolved.backing)
            {
                Ok(f) => OpenKind::Plain(f),
                Err(e) => return reply.error(errno_of(&e)),
            }
        };
        let fh = state.next_fh;
        state.next_fh += 1;
        state.handles.insert(
            fh,
            OpenFile {
                backing: resolved.backing.clone(),
                kind,
                writable,
                append,
            },
        );
        if resolved.observed {
            let l = logical.to_string_lossy().to_string();
            state.record_observed(&l);
        }
        let ino = state.get_or_create_ino(&logical, &resolved);
        drop(state);
        match make_attr(ino, &resolved.backing, resolved.encrypted) {
            Ok(attr) => {
                if logical.to_string_lossy().contains("intermediary") || logical.to_string_lossy().contains("zipfs") {
                    fuse_debug(format!("create OK logical={} ino={} fh={}", logical.display(), ino, fh));
                }
                reply.created(&TTL, &attr, 0, fh, 0)
            }
            Err(e) => reply.error(e),
        }
    }
}

fn horizon_storage_cow(path: &Path) -> io::Result<bool> {
    horizon_storage::ObjectStore::cow_break_link(path).map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
}

// ---------------- mount helpers ----------------

pub struct MountedFuse {
    pub session: BackgroundSession,
    pub mount_path: PathBuf,
}

/// Check whether the FUSE userspace prerequisites are present.
pub fn fuse_prereqs() -> std::result::Result<(), String> {
    if !Path::new("/dev/fuse").exists() {
        return Err("/dev/fuse is not present".into());
    }
    let has_fusermount = std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|p| {
                p.join("fusermount3").is_file() || p.join("fusermount").is_file()
            })
        })
        .unwrap_or(false);
    if !has_fusermount {
        return Err("fusermount3/fusermount binary not found in PATH".into());
    }
    Ok(())
}

fn is_mounted_at(path: &Path) -> bool {
    let target = path.to_string_lossy();
    let content = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    content.lines().any(|line| {
        let mut it = line.split_whitespace();
        let _dev = it.next();
        let mp = it.next().unwrap_or("");
        mp == target
    })
}

/// Mount the FUSE filesystem and wait until it is visible in the mount table.
pub fn mount_fuse(
    map: LayoutMap,
    cryptos: HashMap<StoreId, StoreCrypto>,
    mount_path: &Path,
    observed_log: Option<PathBuf>,
) -> Result<MountedFuse> {
    fuse_prereqs().map_err(HorizonError::Filesystem)?;
    if is_mounted_at(mount_path) {
        return Err(HorizonError::Filesystem(format!(
            "mount point is already mounted: {}",
            mount_path.display()
        )));
    }
    fs::create_dir_all(mount_path).map_err(|e| HorizonError::io(mount_path, e))?;
    let fs = HorizonFuse::new(map, cryptos, observed_log);
    let options = vec![
        MountOption::FSName("horizon".to_string()),
        MountOption::Subtype("horizon".to_string()),
        MountOption::DefaultPermissions,
        MountOption::RW,
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::NoAtime,
    ];
    let session = fuser::spawn_mount2(fs, mount_path, &options).map_err(|e| {
        HorizonError::Filesystem(format!(
            "FUSE mount at {} failed: {e}",
            mount_path.display()
        ))
    })?;
    let start = std::time::Instant::now();
    loop {
        if is_mounted_at(mount_path) {
            // Probe the mount to make sure requests are served.
            if fs::read_dir(mount_path).is_ok() {
                break;
            }
        }
        if start.elapsed() > Duration::from_secs(5) {
            drop(session);
            return Err(HorizonError::Filesystem(format!(
                "FUSE mount at {} did not become ready",
                mount_path.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(MountedFuse {
        session,
        mount_path: mount_path.to_path_buf(),
    })
}

/// Unmount a FUSE mount (used by `horizon vfs unmount` / recovery paths).
pub fn unmount_fuse_path(mount_path: &Path) -> Result<()> {
    if !is_mounted_at(mount_path) {
        return Ok(());
    }
    for (bin, args) in [
        ("fusermount3", vec!["-u".to_string(), mount_path.to_string_lossy().to_string()]),
        ("fusermount", vec!["-u".to_string(), mount_path.to_string_lossy().to_string()]),
        ("umount", vec![mount_path.to_string_lossy().to_string()]),
    ] {
        let status = std::process::Command::new(bin).args(&args).output();
        match status {
            Ok(out) if out.status.success() => return Ok(()),
            _ => continue,
        }
    }
    Err(HorizonError::Filesystem(format!(
        "failed to unmount {} (is it still busy?)",
        mount_path.display()
    )))
}
