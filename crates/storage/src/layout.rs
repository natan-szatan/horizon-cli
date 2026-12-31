use horizon_core::error::{HorizonError, IoContext, Result};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MountEntry {
    pub device: String,
    pub mount_point: PathBuf,
    pub fs_type: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FilesystemInfo {
    pub device_id: u64,
    pub fs_type: String,
    pub mount_point: String,
    pub available_bytes: u64,
    pub total_bytes: u64,
}

fn unescape_mount(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let val = ((oct[0] - b'0') << 6) | ((oct[1] - b'0') << 3) | (oct[2] - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn read_mounts() -> Vec<MountEntry> {
    let mut out = Vec::new();
    let content = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        out.push(MountEntry {
            device: unescape_mount(parts[0]),
            mount_point: PathBuf::from(unescape_mount(parts[1])),
            fs_type: parts[2].to_string(),
        });
    }
    out
}

/// Resolve the filesystem (mount point + fs type) that contains `path` by
/// finding the longest matching mount point prefix.
pub fn filesystem_info(path: &Path) -> FilesystemInfo {
    // statvfs works on any existing path; for non-existing paths walk up to an existing ancestor.
    let mut probe = path.to_path_buf();
    while !probe.exists() {
        match probe.parent() {
            Some(p) if p != probe => probe = p.to_path_buf(),
            _ => break,
        }
    }
    let mounts = read_mounts();
    let mut best: Option<&MountEntry> = None;
    for m in &mounts {
        if probe.starts_with(&m.mount_point) {
            if best.map(|b| m.mount_point.as_os_str().len() > b.mount_point.as_os_str().len()).unwrap_or(true) {
                best = Some(m);
            }
        }
    }
    let (mut avail, mut total) = (0u64, 0u64);
    if let Ok(cpath) = CString::new(probe.as_os_str().as_bytes()) {
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
        if rc == 0 {
            let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
            total = (st.f_blocks as u64).saturating_mul(frsize);
            avail = (st.f_bavail as u64).saturating_mul(frsize);
        }
    }
    let device_id = fs::metadata(&probe).map(|m| m.dev()).unwrap_or(0);
    FilesystemInfo {
        device_id,
        fs_type: best.map(|b| b.fs_type.clone()).unwrap_or_else(|| "unknown".into()),
        mount_point: best
            .map(|b| b.mount_point.to_string_lossy().to_string())
            .unwrap_or_else(|| "?".into()),
        available_bytes: avail,
        total_bytes: total,
    }
}

/// Group store paths by physical device so the CLI can honestly report when
/// multiple components share one disk.
pub fn group_by_device(paths: &[(String, PathBuf)]) -> BTreeMap<u64, Vec<String>> {
    let mut out: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for (label, path) in paths {
        let info = filesystem_info(path);
        out.entry(info.device_id).or_default().push(label.clone());
    }
    out
}

pub fn is_cross_device_error(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::EXDEV)
}

#[allow(dead_code)]
pub fn ensure_exists(path: &Path) -> Result<()> {
    if !path.exists() {
        return Err(HorizonError::NotFound(format!(
            "path does not exist: {}",
            path.display()
        )));
    }
    Ok(())
}

#[allow(dead_code)]
pub fn device_of(path: &Path) -> Result<u64> {
    Ok(fs::metadata(path).ctx(path)?.dev())
}
