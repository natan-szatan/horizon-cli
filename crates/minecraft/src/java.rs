use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_downloader::{DownloadSpec, Downloader};
use horizon_registry::StoreRecord;
use horizon_storage::ObjectStore;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ADOPTIUM_LATEST_URL: &str = "https://api.adoptium.net/v3/assets/latest";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JavaRuntimeInfo {
    pub major: u32,
    pub version: String,
    pub java_bin: String,
    pub source: String,
    pub package_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AdoptiumPackage {
    checksum: String,
    link: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AdoptiumBinary {
    package: AdoptiumPackage,
}

#[derive(Debug, Clone, Deserialize)]
struct AdoptiumAsset {
    binary: AdoptiumBinary,
    #[serde(default)]
    version: Option<serde_json::Value>,
}

/// Run `java -version` and return its diagnostic output.
pub fn run_java_version(java_bin: &Path) -> Result<String> {
    let output = Command::new(java_bin)
        .arg("-version")
        .output()
        .map_err(|e| HorizonError::Process(format!("cannot run {}: {e}", java_bin.display())))?;
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        return Err(HorizonError::Process(format!(
            "{} -version exited with {}: {}",
            java_bin.display(),
            output.status,
            text.lines().next().unwrap_or("")
        )));
    }
    Ok(text)
}

/// Parse the feature version major from `java -version` output.
pub fn parse_java_major(version_output: &str) -> Option<u32> {
    // Examples: openjdk version "21.0.13" 2026-...; java version "1.8.0_402"; openjdk version "25" ...
    for line in version_output.lines() {
        if let Some(start) = line.find('"') {
            let rest = &line[start + 1..];
            if let Some(end) = rest.find('"') {
                let ver = &rest[..end];
                let mut parts = ver.split(['.', '_', '-', '+']);
                if let Some(first) = parts.next() {
                    if first == "1" {
                        if let Some(second) = parts.next() {
                            if let Ok(n) = second.parse::<u32>() {
                                return Some(n);
                            }
                        }
                    } else if let Ok(n) = first.parse::<u32>() {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

fn sanitize_archive_path(p: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::Normal(s) => out.push(s),
            _ => {
                return Err(HorizonError::Security(format!(
                    "unsafe path in JRE archive: {}",
                    p.display()
                )))
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(HorizonError::Security("empty path in JRE archive".into()));
    }
    Ok(out)
}

fn extract_tar_gz(archive_path: &Path, dest: &Path) -> Result<()> {
    let file = File::open(archive_path).ctx(archive_path)?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);
    fs::create_dir_all(dest).ctx(dest)?;
    let entries = archive.entries().map_err(|e| HorizonError::Other(format!("tar error: {e}")))?;
    let mut count = 0usize;
    for entry in entries {
        let mut entry = entry.map_err(|e| HorizonError::Other(format!("tar entry error: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| HorizonError::Other(format!("tar path error: {e}")))?
            .to_path_buf();
        let safe = sanitize_archive_path(&raw_path)?;
        let target = dest.join(&safe);
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            fs::create_dir_all(&target).ctx(&target)?;
        } else if entry_type.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).ctx(parent)?;
            }
            let mut out = File::create(&target).ctx(&target)?;
            std::io::copy(&mut entry, &mut out).ctx(&target)?;
            if let Ok(mode) = entry.header().mode() {
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o7777));
            }
        } else if entry_type.is_symlink() {
            // Symlinks are skipped: JRE runtime files are regular files/libraries
            // and skipping removes any chance of writing through a link later.
        }
        // Hard links and device nodes are ignored for safety.
        count += 1;
    }
    if count == 0 {
        return Err(HorizonError::Integrity("JRE archive is empty".into()));
    }
    Ok(())
}

/// Ensure a JRE of the requested major version is extracted inside the runtime
/// store and return the path to its `bin/java`.
pub async fn ensure_java(
    dl: &Downloader,
    runtime_store: &StoreRecord,
    objects: &ObjectStore,
    major: u32,
) -> Result<PathBuf> {
    if runtime_store.encrypted {
        return Err(HorizonError::Unsupported(
            "runtime store is encrypted; an encrypted store cannot hold an executable JRE directly. Disable encryption for the 'runtime' component."
                .into(),
        ));
    }
    let jre_root = runtime_store.path.join("jre");
    let final_dir = jre_root.join(format!("jre{major}"));
    let java_bin = final_dir.join("bin").join("java");
    let marker = final_dir.join("horizon-java.json");
    if java_bin.is_file() && marker.is_file() {
        let info: JavaRuntimeInfo = fsutil::read_json(&marker)?;
        if info.major == major {
            return Ok(java_bin);
        }
    }
    fsutil::ensure_private_dir(&jre_root)?;
    let adoptium_base = std::env::var("HORIZON_ADOPTIUM_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ADOPTIUM_LATEST_URL.to_string());
    let adoptium_base = adoptium_base.trim_end_matches('/');
    let api_url = format!(
        "{adoptium_base}/{major}/hotspot?architecture=x64&image_type=jre&os=linux&vendor=eclipse"
    );
    let api_bytes = dl.get_bytes(&api_url, 4 * 1024 * 1024).await?;
    let assets: Vec<AdoptiumAsset> = serde_json::from_slice(&api_bytes)
        .map_err(|e| HorizonError::Network(format!("invalid Adoptium response: {e}")))?;
    let asset = assets
        .into_iter()
        .next()
        .ok_or_else(|| HorizonError::Network(format!("no Adoptium JRE available for Java {major}")))?;
    let pkg = asset.binary.package;
    if pkg.checksum.len() != 64 || !pkg.checksum.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(HorizonError::Integrity("Adoptium package checksum is not a valid sha256".into()));
    }
    let mut spec = DownloadSpec::new(pkg.link.clone()).sha256(pkg.checksum.clone());
    if let Some(sz) = pkg.size {
        spec = spec.size(sz);
    }
    let downloaded = dl.download_to_object(&spec, objects).await?;
    let tmp_root = jre_root.join(format!(
        ".tmp-jre{major}-{}-{}",
        std::process::id(),
        horizon_core::time::now_millis()
    ));
    let extract_result = (|| -> Result<PathBuf> {
        extract_tar_gz(&downloaded.object_path, &tmp_root)?;
        // Locate the single top-level directory of the archive.
        let mut top_dirs = Vec::new();
        for e in fs::read_dir(&tmp_root).ctx(&tmp_root)? {
            let e = e.ctx(&tmp_root)?;
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                top_dirs.push(e.path());
            }
        }
        if top_dirs.len() != 1 {
            return Err(HorizonError::Integrity(format!(
                "unexpected JRE archive layout: {} top-level directories",
                top_dirs.len()
            )));
        }
        let top = &top_dirs[0];
        if final_dir.exists() {
            fsutil::remove_dir_all_force(&final_dir)?;
        }
        fs::rename(top, &final_dir).ctx(&final_dir)?;
        Ok(final_dir.clone())
    })();
    let _ = fsutil::remove_dir_all_force(&tmp_root);
    let final_dir = extract_result?;
    let java_bin = final_dir.join("bin").join("java");
    if !java_bin.is_file() {
        return Err(HorizonError::Integrity(format!(
            "downloaded JRE has no bin/java at {}",
            java_bin.display()
        )));
    }
    let _ = fs::set_permissions(&java_bin, fs::Permissions::from_mode(0o755));
    let version_text = run_java_version(&java_bin)?;
    let detected = parse_java_major(&version_text).unwrap_or(0);
    if detected != major {
        let _ = fsutil::remove_dir_all_force(&final_dir);
        return Err(HorizonError::Integrity(format!(
            "downloaded JRE reports major {detected}, expected {major}: {}",
            version_text.lines().next().unwrap_or("")
        )));
    }
    let version_line = version_text
        .lines()
        .find(|l| l.contains("version"))
        .unwrap_or("")
        .trim()
        .to_string();
    let info = JavaRuntimeInfo {
        major,
        version: version_line,
        java_bin: java_bin.to_string_lossy().to_string(),
        source: "Adoptium Eclipse Temurin JRE (API v3)".into(),
        package_sha256: Some(pkg.checksum),
    };
    fsutil::atomic_write_json(&marker, &info)?;
    Ok(java_bin)
}

/// Verify an explicit Java binary (e.g. instance `java_path` override).
pub fn check_explicit_java(java_bin: &Path, expected_major: Option<u32>) -> Result<String> {
    let text = run_java_version(java_bin)?;
    if let Some(expected) = expected_major {
        let actual = parse_java_major(&text).unwrap_or(0);
        if actual != expected {
            return Err(HorizonError::InvalidInput(format!(
                "{} is Java {actual}, instance requires Java {expected}",
                java_bin.display()
            )));
        }
    }
    Ok(text)
}

#[allow(dead_code)]
fn _read_all(mut f: File) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}
