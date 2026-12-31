use crate::rules::{evaluate_rules, FeatureFlags, OsInfo};
use crate::version::{Artifact, Library};
use horizon_core::error::{HorizonError, Result};
use horizon_downloader::DownloadSpec;

pub const MOJANG_LIBRARIES_URL: &str = "https://libraries.minecraft.net/";

/// Convert Maven coordinates (`group:artifact:version[:classifier][@ext]`)
/// into a repository-relative path.
pub fn maven_to_path(coords: &str) -> Result<String> {
    let (coords, ext) = match coords.split_once('@') {
        Some((c, e)) => (c, e),
        None => (coords, "jar"),
    };
    let parts: Vec<&str> = coords.split(':').collect();
    if parts.len() < 3 || parts.len() > 4 {
        return Err(HorizonError::InvalidInput(format!(
            "invalid Maven coordinates: {coords}"
        )));
    }
    let group = parts[0].replace('.', "/");
    let artifact = parts[1];
    let version = parts[2];
    let classifier = if parts.len() == 4 { Some(parts[3]) } else { None };
    if [group.as_str(), artifact, version].iter().any(|p| p.is_empty() || p.contains("..")) {
        return Err(HorizonError::Security(format!(
            "unsafe Maven coordinates: {coords}"
        )));
    }
    let file = match classifier {
        Some(c) => format!("{artifact}-{version}-{c}.{ext}"),
        None => format!("{artifact}-{version}.{ext}"),
    };
    Ok(format!("{group}/{artifact}/{version}/{file}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LibraryRole {
    /// Regular classpath library (including modern native-classifier jars).
    Classpath,
    /// Legacy native jar to extract into the natives directory (not on classpath).
    LegacyNativeJar,
}

#[derive(Debug, Clone)]
pub struct ResolvedLibrary {
    pub name: String,
    pub rel_path: String,
    pub download: Option<DownloadSpec>,
    pub role: LibraryRole,
    pub extract_exclude: Vec<String>,
}

fn artifact_to_spec(artifact: &Artifact, fallback_rel: &str) -> Result<(String, Option<DownloadSpec>)> {
    let rel = artifact
        .path
        .clone()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| fallback_rel.to_string());
    let _ = horizon_core::fsutil::validate_relative_path(&rel)?;
    let url = artifact.url.clone().filter(|u| !u.is_empty());
    let spec = match url {
        Some(url) => {
            let mut s = DownloadSpec::new(url);
            s.sha1 = artifact.sha1.clone();
            s.size = artifact.size;
            Some(s)
        }
        None => None,
    };
    Ok((rel, spec))
}

/// Resolve all enabled libraries for the given platform, handling both the
/// modern `downloads.artifact` model and Fabric's simple `{name,url,sha1}`
/// entries, plus legacy `natives` classifiers with `${arch}` substitution.
pub fn resolve_libraries(
    libraries: &[Library],
    os: &OsInfo,
    features: &FeatureFlags,
) -> Result<Vec<ResolvedLibrary>> {
    let mut out: Vec<ResolvedLibrary> = Vec::new();
    for lib in libraries {
        if !evaluate_rules(&lib.rules, os, features) {
            continue;
        }
        let default_rel = maven_to_path(&lib.name)?;
        let mut handled_artifact = false;

        if let Some(downloads) = &lib.downloads {
            if let Some(artifact) = &downloads.artifact {
                let (rel, spec) = artifact_to_spec(artifact, &default_rel)?;
                let rel = if artifact.path.as_deref().unwrap_or("").is_empty() { default_rel.clone() } else { rel };
                out.push(ResolvedLibrary {
                    name: lib.name.clone(),
                    rel_path: rel,
                    download: spec,
                    role: LibraryRole::Classpath,
                    extract_exclude: Vec::new(),
                });
                handled_artifact = true;
            }
            // Legacy natives classifiers.
            if let (Some(natives_map), Some(_classifiers)) = (&lib.natives, &downloads.classifiers) {
                let classifier_tmpl = natives_map.get(&os.name).or_else(|| natives_map.get("linux"));
                if let Some(tmpl) = classifier_tmpl {
                    let arch_bits = if os.arch == "x86" || os.arch == "arm" { "32" } else { "64" };
                    let classifier = tmpl.replace("${arch}", arch_bits);
                    if let Some(cls_artifact) = downloads.classifiers.as_ref().and_then(|c| c.get(&classifier)) {
                        let (rel, spec) = artifact_to_spec(cls_artifact, &default_rel)?;
                        let rel = if cls_artifact.path.as_deref().unwrap_or("").is_empty() {
                            // Derive classifier path from coordinates.
                            let coords = format!("{}:{}", lib.name, classifier);
                            maven_to_path(&coords)?
                        } else {
                            rel
                        };
                        out.push(ResolvedLibrary {
                            name: format!("{}:{}", lib.name, classifier),
                            rel_path: rel,
                            download: spec,
                            role: LibraryRole::LegacyNativeJar,
                            extract_exclude: lib
                                .extract
                                .as_ref()
                                .map(|e| e.exclude.clone())
                                .unwrap_or_default(),
                        });
                    }
                }
            }
        } else if let Some(url) = &lib.url {
            // Fabric-style entry: `url` is the Maven repository base.
            let base = format!("{}/{}", url.trim_end_matches('/'), default_rel);
            let mut spec = DownloadSpec::new(base);
            spec.sha1 = lib.sha1.clone();
            spec.sha256 = lib.sha256.clone();
            spec.size = lib.size;
            out.push(ResolvedLibrary {
                name: lib.name.clone(),
                rel_path: default_rel.clone(),
                download: Some(spec),
                role: LibraryRole::Classpath,
                extract_exclude: Vec::new(),
            });
            handled_artifact = true;
        } else if let Some(sha1) = &lib.sha1 {
            // Legacy library entry with top-level sha1 and implicit Mojang repo.
            let mut spec = DownloadSpec::new(format!("{MOJANG_LIBRARIES_URL}{default_rel}"));
            spec.sha1 = Some(sha1.clone());
            spec.size = lib.size;
            out.push(ResolvedLibrary {
                name: lib.name.clone(),
                rel_path: default_rel.clone(),
                download: Some(spec),
                role: LibraryRole::Classpath,
                extract_exclude: Vec::new(),
            });
            handled_artifact = true;
        }

        if !handled_artifact && lib.natives.is_none() {
            // A library with coordinates and no download info: assume Mojang repository.
            let mut spec = DownloadSpec::new(format!("{MOJANG_LIBRARIES_URL}{default_rel}"));
            spec.sha1 = lib.sha1.clone();
            spec.size = lib.size;
            out.push(ResolvedLibrary {
                name: lib.name.clone(),
                rel_path: default_rel,
                download: Some(spec),
                role: LibraryRole::Classpath,
                extract_exclude: Vec::new(),
            });
        } else if let Some(natives_map) = &lib.natives {
            // Versions that only declare natives (no artifact) still may have a
            // regular artifact; if not handled, add it from coordinates.
            if !handled_artifact && !natives_map.is_empty() && lib.downloads.is_none() {
                let mut spec = DownloadSpec::new(format!("{MOJANG_LIBRARIES_URL}{default_rel}"));
                spec.sha1 = lib.sha1.clone();
                out.push(ResolvedLibrary {
                    name: lib.name.clone(),
                    rel_path: default_rel,
                    download: Some(spec),
                    role: LibraryRole::Classpath,
                    extract_exclude: Vec::new(),
                });
            }
        }
    }
    // Deduplicate by rel_path; conflicting hashes are an integrity error.
    let mut dedup: Vec<ResolvedLibrary> = Vec::new();
    for lib in out {
        if let Some(existing) = dedup.iter_mut().find(|l| l.rel_path == lib.rel_path) {
            let conflict = match (&existing.download, &lib.download) {
                (Some(a), Some(b)) => match (&a.sha1, &b.sha1) {
                    (Some(ha), Some(hb)) => !ha.eq_ignore_ascii_case(hb),
                    _ => false,
                },
                _ => false,
            };
            if conflict {
                return Err(HorizonError::Integrity(format!(
                    "conflicting library hashes for {}",
                    lib.rel_path
                )));
            }
            // Prefer entry that carries download info.
            if existing.download.is_none() && lib.download.is_some() {
                *existing = lib;
            }
        } else {
            dedup.push(lib);
        }
    }
    Ok(dedup)
}
