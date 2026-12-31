use crate::curseforge::CurseForgeClient;
use crate::fabric_json::{parse_mod_jar, ModMetadata};
use crate::modrinth::ModrinthClient;
use crate::version::matches_predicate;
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::time::now_unix;
use horizon_core::ComponentKind;
use horizon_crypto::hash::sha256_hex;
use horizon_downloader::DownloadSpec;
use horizon_instances::InstanceManager;
use horizon_registry::ModItemRecord;
use horizon_storage::manager::snapshot_mod_items;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSource {
    Local,
    Modrinth,
    CurseForge,
}

impl ModSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            ModSource::Local => "local",
            ModSource::Modrinth => "modrinth",
            ModSource::CurseForge => "curseforge",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepIssueKind {
    MissingDependency,
    VersionMismatch,
    Conflict,
    DuplicateModId,
    BrokenDependency,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepIssue {
    pub kind: DepIssueKind,
    pub mod_id: String,
    pub dependency: String,
    pub requirement: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DependencyReport {
    pub ok: bool,
    pub checked_mods: usize,
    pub provided_ids: Vec<String>,
    pub issues: Vec<DepIssue>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PackedModMeta {
    #[serde(default)]
    depends: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    conflicts: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    breaks: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    recommends: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    provided_versions: BTreeMap<String, String>,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mixins: Vec<String>,
}

fn pack_meta(meta: &ModMetadata) -> Value {
    serde_json::to_value(PackedModMeta {
        depends: meta.depends.clone(),
        conflicts: meta.conflicts.clone(),
        breaks: meta.breaks.clone(),
        recommends: meta.recommends.clone(),
        provides: meta.provides.clone(),
        provided_versions: meta.provided_versions.clone(),
        environment: meta.environment.clone(),
        description: meta.description.clone(),
        mixins: meta.mixins.clone(),
    })
    .unwrap_or(Value::Null)
}

fn unpack_meta(value: &Value) -> PackedModMeta {
    if value.get("depends").is_some() || value.get("conflicts").is_some() || value.get("provides").is_some() {
        serde_json::from_value(value.clone()).unwrap_or_default()
    } else {
        // Legacy/plain mapping of dependency id -> requirement(s).
        let depends: BTreeMap<String, Vec<String>> = serde_json::from_value(value.clone()).unwrap_or_default();
        PackedModMeta {
            depends,
            ..Default::default()
        }
    }
}

fn requirement_satisfied(version: Option<&str>, reqs: &[String]) -> bool {
    if reqs.is_empty() {
        return true;
    }
    let Some(v) = version else {
        return false;
    };
    reqs.iter().any(|p| matches_predicate(v, p))
}

fn sanitize_mod_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mod.jar");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-+() ".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').to_string();
    let mut name = if cleaned.is_empty() { "mod.jar".to_string() } else { cleaned };
    if !name.to_ascii_lowercase().ends_with(".jar") {
        name.push_str(".jar");
    }
    name
}

fn physical_name(rec: &ModItemRecord) -> String {
    if rec.enabled {
        rec.filename.clone()
    } else {
        format!("{}.disabled", rec.filename)
    }
}

/// Check dependencies, conflicts and duplicate mod IDs for an instance.
pub fn check_dependencies(im: &InstanceManager, instance: &str) -> Result<DependencyReport> {
    let inst = im.get(instance)?;
    let items = im.registry.list_mod_items(&inst.id)?;
    let enabled: Vec<&ModItemRecord> = items.iter().filter(|i| i.enabled).collect();
    let mut report = DependencyReport {
        checked_mods: enabled.len(),
        ..Default::default()
    };
    let mut provided: BTreeSet<String> = BTreeSet::new();
    let mut by_id: BTreeMap<&str, usize> = BTreeMap::new();
    for m in &enabled {
        *by_id.entry(m.mod_id.as_str()).or_insert(0) += 1;
        provided.insert(m.mod_id.clone());
        for p in unpack_meta(&m.depends).provides {
            provided.insert(p);
        }
    }
    for (id, count) in &by_id {
        if *count > 1 {
            report.issues.push(DepIssue {
                kind: DepIssueKind::DuplicateModId,
                mod_id: id.to_string(),
                dependency: id.to_string(),
                requirement: vec![],
                message: format!("mod id '{id}' is provided by {count} enabled JARs"),
            });
        }
    }
    report.provided_ids = provided.iter().cloned().collect();

    let builtin_version = |id: &str| -> Option<String> {
        match id {
            "minecraft" => inst.minecraft_version.clone(),
            "fabricloader" => inst.loader_version.clone(),
            "java" => inst.java_major.map(|j| j.to_string()),
            // Fabric Loader bundles MixinExtras (>=0.3 since loader 0.15, 0.5.x in
            // 0.18+/0.20+); mods depending on `mixinextras` are satisfied by it.
            "mixinextras" => inst.loader_version.as_deref().and_then(|lv| {
                if matches_predicate(lv, ">=0.15.0") {
                    Some("0.5.0".to_string())
                } else {
                    None
                }
            }),
            _ => None,
        }
    };

    for m in &enabled {
        let meta = unpack_meta(&m.depends);
        for (dep_id, reqs) in &meta.depends {
            if let Some(version) = builtin_version(dep_id) {
                if !requirement_satisfied(Some(&version), reqs) {
                    report.issues.push(DepIssue {
                        kind: DepIssueKind::VersionMismatch,
                        mod_id: m.mod_id.clone(),
                        dependency: dep_id.clone(),
                        requirement: reqs.clone(),
                        message: format!(
                            "mod '{}' requires {} {:?}, but the instance provides {}",
                            m.mod_id, dep_id, reqs, version
                        ),
                    });
                }
                continue;
            }
            // Candidates: the mod with this id (its own version), or a mod that
            // provides the id (version of the provided module when known, e.g.
            // nested JAR modules of Fabric API, otherwise the provider version).
            let mut candidates: Vec<(String, String)> = Vec::new();
            for c in &enabled {
                let cmeta = unpack_meta(&c.depends);
                if c.mod_id == *dep_id {
                    candidates.push((format!("{} {}", c.mod_id, c.version), c.version.clone()));
                } else if cmeta.provides.contains(dep_id) {
                    let ver = cmeta
                        .provided_versions
                        .get(dep_id)
                        .cloned()
                        .unwrap_or_else(|| c.version.clone());
                    candidates.push((format!("{} (provides {} {})", c.mod_id, dep_id, ver), ver));
                }
            }
            if candidates.is_empty() {
                report.issues.push(DepIssue {
                    kind: DepIssueKind::MissingDependency,
                    mod_id: m.mod_id.clone(),
                    dependency: dep_id.clone(),
                    requirement: reqs.clone(),
                    message: format!(
                        "mod '{}' requires missing dependency '{}' ({})",
                        m.mod_id,
                        dep_id,
                        if reqs.is_empty() { "any version".into() } else { reqs.join(" || ") }
                    ),
                });
                continue;
            }
            if !candidates
                .iter()
                .any(|(_, v)| requirement_satisfied(Some(v), reqs))
            {
                report.issues.push(DepIssue {
                    kind: DepIssueKind::VersionMismatch,
                    mod_id: m.mod_id.clone(),
                    dependency: dep_id.clone(),
                    requirement: reqs.clone(),
                    message: format!(
                        "mod '{}' requires '{}' {}, available: {}",
                        m.mod_id,
                        dep_id,
                        reqs.join(" || "),
                        candidates
                            .iter()
                            .map(|(label, _)| label.clone())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                });
            }
        }
        for (kind, map) in [("conflicts", &meta.conflicts), ("breaks", &meta.breaks)] {
            for (other, reqs) in map {
                let hits: Vec<&&ModItemRecord> = enabled
                    .iter()
                    .filter(|c| {
                        c.mod_id != m.mod_id
                            && (c.mod_id == *other || unpack_meta(&c.depends).provides.contains(other))
                            && requirement_satisfied(Some(&c.version), reqs)
                    })
                    .collect();
                for hit in hits {
                    report.issues.push(DepIssue {
                        kind: if kind == "conflicts" {
                            DepIssueKind::Conflict
                        } else {
                            DepIssueKind::BrokenDependency
                        },
                        mod_id: m.mod_id.clone(),
                        dependency: other.clone(),
                        requirement: reqs.clone(),
                        message: format!(
                            "mod '{}' {} '{}' {} (installed: {} {})",
                            m.mod_id, kind, other, reqs.join(" || "), hit.mod_id, hit.version
                        ),
                    });
                }
            }
        }
    }
    report.ok = report.issues.is_empty();
    Ok(report)
}

pub struct ModManager<'a> {
    pub im: &'a mut InstanceManager,
}

impl<'a> ModManager<'a> {
    pub fn new(im: &'a mut InstanceManager) -> Self {
        Self { im }
    }

    pub fn list(&self, instance: &str) -> Result<Vec<ModItemRecord>> {
        let inst = self.im.get(instance)?;
        self.im.registry.list_mod_items(&inst.id)
    }

    pub fn find_item(&self, instance: &str, selector: &str) -> Result<ModItemRecord> {
        let items = self.list(instance)?;
        items
            .iter()
            .find(|i| {
                i.filename == selector
                    || i.mod_id == selector
                    || i.id.as_str() == selector
                    || i.id.as_str().starts_with(selector)
            })
            .cloned()
            .ok_or_else(|| HorizonError::NotFound(format!("mod not found in instance '{instance}': {selector}")))
    }

    fn refresh_snapshots(&self, instance: &str, instance_id: &horizon_core::ids::InstanceId) -> Result<()> {
        let meta = self.im.store(instance, ComponentKind::Metadata)?;
        snapshot_mod_items(&self.im.registry, &meta.path, instance_id)?;
        let _ = self.im.storage.refresh_manifest(&meta);
        Ok(())
    }

    /// Install a mod from already-downloaded, hash-verified bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn install_prefetched(
        &mut self,
        instance: &str,
        raw_filename: &str,
        data: &[u8],
        meta: &ModMetadata,
        source: ModSource,
        project_id: Option<String>,
        version_id: Option<String>,
        download_url: Option<String>,
    ) -> Result<ModItemRecord> {
        self.install_parsed(
            instance,
            raw_filename,
            data,
            meta,
            source,
            project_id,
            version_id,
            download_url,
        )
    }

    pub fn install_local(&mut self, instance: &str, path: &Path) -> Result<ModItemRecord> {
        let meta = parse_mod_jar(path)?;
        let data = fs::read(path).ctx(path)?;
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("mod.jar")
            .to_string();
        self.install_parsed(instance, &filename, &data, &meta, ModSource::Local, None, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn install_parsed(
        &mut self,
        instance: &str,
        raw_filename: &str,
        data: &[u8],
        meta: &ModMetadata,
        source: ModSource,
        project_id: Option<String>,
        version_id: Option<String>,
        download_url: Option<String>,
    ) -> Result<ModItemRecord> {
        let inst = self.im.get(instance)?;
        if inst.loader.as_deref() != Some("fabric") {
            return Err(HorizonError::Unsupported(format!(
                "instance '{instance}' does not use Fabric Loader; Fabric mods can only be installed into Fabric instances"
            )));
        }
        let mc_version = inst.minecraft_version.clone().ok_or_else(|| {
            HorizonError::InvalidInput(format!(
                "instance '{instance}' has no Minecraft version installed; install Minecraft/Fabric first"
            ))
        })?;
        // Minecraft / Fabric Loader compatibility.
        if let Some(reqs) = meta.depends.get("minecraft") {
            if !reqs.is_empty() && !reqs.iter().any(|p| matches_predicate(&mc_version, p)) {
                return Err(HorizonError::InvalidInput(format!(
                    "mod '{}' {} requires Minecraft {}, but instance '{instance}' uses {}",
                    meta.mod_id,
                    meta.version,
                    reqs.join(" || "),
                    mc_version
                )));
            }
        }
        if let Some(reqs) = meta.depends.get("fabricloader") {
            if let Some(lv) = &inst.loader_version {
                if !reqs.is_empty() && !reqs.iter().any(|p| matches_predicate(lv, p)) {
                    return Err(HorizonError::InvalidInput(format!(
                        "mod '{}' {} requires Fabric Loader {}, but instance uses {}",
                        meta.mod_id,
                        meta.version,
                        reqs.join(" || "),
                        lv
                    )));
                }
            }
        }
        let sha256 = sha256_hex(data);
        let items = self.im.registry.list_mod_items(&inst.id)?;
        for existing in &items {
            if existing.mod_id == meta.mod_id {
                if existing.sha256 == sha256 {
                    return Err(HorizonError::AlreadyExists(format!(
                        "mod '{}' {} is already installed as {}",
                        meta.mod_id, meta.version, existing.filename
                    )));
                }
                return Err(HorizonError::AlreadyExists(format!(
                    "another version of mod '{}' is already installed ({} {}); remove or update it first",
                    meta.mod_id, existing.filename, existing.version
                )));
            }
        }
        let store = self.im.store(instance, ComponentKind::Mods)?;
        let mut filename = sanitize_mod_filename(raw_filename);
        loop {
            let clash = items.iter().any(|i| i.filename == filename);
            if clash {
                filename = format!(
                    "{}-{}.jar",
                    filename.trim_end_matches(".jar").trim_end_matches(".JAR"),
                    &sha256[..8]
                );
                continue;
            }
            let physical = store.path.join(&filename);
            if physical.exists() && sha256::different_file(&physical, &sha256) {
                filename = format!(
                    "{}-{}.jar",
                    filename.trim_end_matches(".jar"),
                    &sha256[..8]
                );
                continue;
            }
            break;
        }
        let entry = self.im.storage.put_store_bytes(&self.im.keystore, &store, &filename, data)?;
        let mc_req = meta.depends.get("minecraft").map(|v| v.join(" || "));
        let loader_req = meta.depends.get("fabricloader").map(|v| v.join(" || "));
        let now = now_unix();
        let rec = ModItemRecord {
            id: horizon_core::ids::ModItemId::new(),
            instance_id: inst.id.clone(),
            mod_id: meta.mod_id.clone(),
            version: meta.version.clone(),
            name: meta.name.clone(),
            filename,
            sha256,
            enabled: true,
            source: source.as_str().to_string(),
            project_id,
            version_id,
            download_url,
            depends: pack_meta(meta),
            mc_req,
            loader_req,
            installed_at: now,
        };
        self.im.registry.insert_mod_item(&rec)?;
        self.refresh_snapshots(instance, &inst.id)?;
        let _ = self.im.registry.audit(
            "mods",
            "install",
            &json!({
                "instance": instance,
                "mod_id": rec.mod_id,
                "version": rec.version,
                "filename": rec.filename,
                "source": rec.source,
                "store_sha256": entry.sha256,
            }),
        );
        Ok(rec)
    }

    pub fn remove(&mut self, instance: &str, selector: &str) -> Result<ModItemRecord> {
        let inst = self.im.get(instance)?;
        let item = self.find_item(instance, selector)?;
        let store = self.im.store(instance, ComponentKind::Mods)?;
        for name in [item.filename.clone(), format!("{}.disabled", item.filename)] {
            if store.path.join(&name).exists() {
                self.im.storage.remove_store_file(&self.im.keystore, &store, &name)?;
            }
        }
        self.im.registry.delete_mod_item(&item.id)?;
        self.refresh_snapshots(instance, &inst.id)?;
        let _ = self.im.registry.audit(
            "mods",
            "remove",
            &json!({"instance": instance, "mod_id": item.mod_id, "filename": item.filename}),
        );
        Ok(item)
    }

    pub fn set_enabled(&mut self, instance: &str, selector: &str, enable: bool) -> Result<ModItemRecord> {
        let inst = self.im.get(instance)?;
        let mut item = self.find_item(instance, selector)?;
        if item.enabled == enable {
            return Ok(item);
        }
        let store = self.im.store(instance, ComponentKind::Mods)?;
        let old_name = physical_name(&item);
        let new_name = if enable {
            item.filename.clone()
        } else {
            format!("{}.disabled", item.filename)
        };
        let old_path = store.path.join(&old_name);
        let new_path = store.path.join(&new_name);
        if !old_path.is_file() {
            return Err(HorizonError::Storage(format!(
                "mod file missing in mods store: {}",
                old_path.display()
            )));
        }
        if new_path.exists() {
            return Err(HorizonError::AlreadyExists(format!(
                "target mod file already exists: {}",
                new_path.display()
            )));
        }
        fs::rename(&old_path, &new_path).map_err(|e| HorizonError::io(&new_path, e))?;
        self.im.storage.refresh_manifest(&store)?;
        self.im.registry.set_mod_item_enabled(&item.id, enable)?;
        item.enabled = enable;
        self.refresh_snapshots(instance, &inst.id)?;
        let _ = self.im.registry.audit(
            "mods",
            if enable { "enable" } else { "disable" },
            &json!({"instance": instance, "mod_id": item.mod_id, "filename": item.filename}),
        );
        Ok(item)
    }

    pub fn enable(&mut self, instance: &str, selector: &str) -> Result<ModItemRecord> {
        self.set_enabled(instance, selector, true)
    }

    pub fn disable(&mut self, instance: &str, selector: &str) -> Result<ModItemRecord> {
        self.set_enabled(instance, selector, false)
    }

    /// Update a Modrinth-installed mod to the newest compatible version for the
    /// instance's Minecraft/Fabric versions. Returns (record, changed).
    pub async fn update_from_modrinth(&mut self, instance: &str, selector: &str) -> Result<(ModItemRecord, bool)> {
        let inst = self.im.get(instance)?;
        let mut item = self.find_item(instance, selector)?;
        let project = item.project_id.clone().ok_or_else(|| {
            HorizonError::InvalidInput(format!(
                "mod '{}' was not installed from Modrinth (no project id); update it manually",
                item.mod_id
            ))
        })?;
        let mc = inst.minecraft_version.clone().ok_or_else(|| {
            HorizonError::InvalidInput(format!("instance '{instance}' has no Minecraft version installed"))
        })?;
        let dl = self.im.downloader()?;
        let client = ModrinthClient::new(&dl);
        let versions = client.project_versions(&project, &mc, "fabric").await?;
        let best = versions.into_iter().next().ok_or_else(|| {
            HorizonError::NotFound(format!(
                "no compatible Modrinth version for project {project} (Minecraft {mc}, Fabric)"
            ))
        })?;
        if item.version_id.as_deref() == Some(best.id.as_str()) {
            return Ok((item, false));
        }
        let file = best.primary_file().ok_or_else(|| HorizonError::Integrity("Modrinth version has no files".into()))?;
        let mut spec = DownloadSpec::new(file.url.clone()).size(file.size);
        spec.sha1 = file.hashes.sha1.clone();
        spec.sha512 = file.hashes.sha512.clone();
        let dl_obj = dl
            .download_to_object(&spec, self.im.storage.objects())
            .await?;
        let data = fs::read(&dl_obj.object_path).ctx(&dl_obj.object_path.clone())?;
        let meta = parse_mod_jar(&dl_obj.object_path)?;
        let sha256 = sha256_hex(&data);
        let store = self.im.store(instance, ComponentKind::Mods)?;
        let items = self.im.registry.list_mod_items(&inst.id)?;
        let mut filename = sanitize_mod_filename(&file.filename);
        while items
            .iter()
            .any(|i| i.id != item.id && i.filename == filename)
        {
            filename = format!("{}-{}.jar", filename.trim_end_matches(".jar"), &sha256[..8]);
        }
        let old_physical = physical_name(&item);
        self.im.storage.put_store_bytes(&self.im.keystore, &store, &filename, &data)?;
        if old_physical != filename && store.path.join(&old_physical).exists() {
            self.im.storage.remove_store_file(&self.im.keystore, &store, &old_physical)?;
        }
        item.version = if best.version_number.is_empty() {
            meta.version.clone()
        } else {
            best.version_number.clone()
        };
        item.name = meta.name.clone();
        item.filename = filename;
        item.sha256 = sha256;
        item.enabled = true;
        item.version_id = Some(best.id.clone());
        item.download_url = Some(file.url.clone());
        item.depends = pack_meta(&meta);
        item.mc_req = meta.depends.get("minecraft").map(|v| v.join(" || "));
        item.loader_req = meta.depends.get("fabricloader").map(|v| v.join(" || "));
        item.installed_at = now_unix();
        self.im.registry.update_mod_item(&item)?;
        self.refresh_snapshots(instance, &inst.id)?;
        let _ = self.im.registry.audit(
            "mods",
            "update",
            &json!({"instance": instance, "mod_id": item.mod_id, "version": item.version, "version_id": item.version_id}),
        );
        Ok((item, true))
    }

    /// Install a mod from Modrinth (newest compatible version or an explicit
    /// version id). With `with_deps`, required dependencies are resolved recursively.
    pub async fn install_modrinth(
        &mut self,
        instance: &str,
        project: &str,
        version_id: Option<&str>,
        with_deps: bool,
    ) -> Result<Vec<ModItemRecord>> {
        let inst = self.im.get(instance)?;
        if inst.loader.as_deref() != Some("fabric") {
            return Err(HorizonError::Unsupported(format!(
                "instance '{instance}' does not use Fabric Loader"
            )));
        }
        let mc = inst.minecraft_version.clone().ok_or_else(|| {
            HorizonError::InvalidInput(format!("instance '{instance}' has no Minecraft version installed"))
        })?;
        let dl = self.im.downloader()?;
        let client = ModrinthClient::new(&dl);
        let mut queue: VecDeque<(Option<String>, Option<String>)> = VecDeque::new();
        queue.push_back((Some(project.to_string()), version_id.map(|s| s.to_string())));
        let mut visited_projects: BTreeSet<String> = BTreeSet::new();
        let mut results: Vec<ModItemRecord> = Vec::new();
        let mut top_level = true;
        while let Some((proj, vid)) = queue.pop_front() {
            let version = if let Some(vid) = &vid {
                client.get_version(vid).await?
            } else {
                let p = proj.as_ref().ok_or_else(|| HorizonError::InvalidInput("dependency without project or version id".into()))?;
                let versions = client.project_versions(p, &mc, "fabric").await?;
                versions.into_iter().next().ok_or_else(|| {
                    HorizonError::NotFound(format!(
                        "no compatible Modrinth version for project '{p}' (Minecraft {mc}, Fabric)"
                    ))
                })?
            };
            if !visited_projects.insert(version.project_id.clone()) {
                continue;
            }
            let items = self.im.registry.list_mod_items(&inst.id)?;
            if let Some(existing) = items
                .iter()
                .find(|i| i.project_id.as_deref() == Some(version.project_id.as_str()))
            {
                if top_level && !with_deps {
                    return Err(HorizonError::AlreadyExists(format!(
                        "mod '{}' from project {} is already installed as {}",
                        existing.mod_id, version.project_id, existing.filename
                    )));
                }
                top_level = false;
                continue;
            }
            let file = version
                .primary_file()
                .ok_or_else(|| HorizonError::Integrity("Modrinth version has no files".into()))?;
            let mut spec = DownloadSpec::new(file.url.clone()).size(file.size);
            spec.sha1 = file.hashes.sha1.clone();
            spec.sha512 = file.hashes.sha512.clone();
            let dl_obj = dl
                .download_to_object(&spec, self.im.storage.objects())
                .await?;
            let data = fs::read(&dl_obj.object_path).ctx(&dl_obj.object_path.clone())?;
            let meta = parse_mod_jar(&dl_obj.object_path)?;
            // Same mod id may already be installed from a local jar or another source.
            let current_items = self.im.registry.list_mod_items(&inst.id)?;
            if let Some(existing) = current_items.iter().find(|i| i.mod_id == meta.mod_id) {
                if top_level {
                    return Err(HorizonError::AlreadyExists(format!(
                        "mod '{}' is already installed as {} (version {}); remove or update it first",
                        existing.mod_id, existing.filename, existing.version
                    )));
                }
                // Dependency already provided by an installed mod: treat as satisfied.
                top_level = false;
                continue;
            }
            let rec = self.install_parsed(
                instance,
                &file.filename,
                &data,
                &meta,
                ModSource::Modrinth,
                Some(version.project_id.clone()),
                Some(version.id.clone()),
                Some(file.url.clone()),
            )?;
            results.push(rec);
            top_level = false;
            if with_deps {
                for dep in &version.dependencies {
                    if dep.dependency_type != "required" {
                        continue;
                    }
                    let dep_project = if let Some(pid) = &dep.project_id {
                        Some(pid.clone())
                    } else if let Some(dv) = &dep.version_id {
                        Some(client.get_version(dv).await?.project_id)
                    } else {
                        None
                    };
                    if let Some(pid) = dep_project {
                        if !visited_projects.contains(&pid) {
                            queue.push_back((Some(pid), dep.version_id.clone()));
                        }
                    }
                }
            }
        }
        Ok(results)
    }

    pub async fn install_curseforge(
        &mut self,
        instance: &str,
        mod_id: u64,
        file_id: Option<u64>,
        with_deps: bool,
    ) -> Result<Vec<ModItemRecord>> {
        let inst = self.im.get(instance)?;
        if inst.loader.as_deref() != Some("fabric") {
            return Err(HorizonError::Unsupported(format!(
                "instance '{instance}' does not use Fabric Loader"
            )));
        }
        let mc = inst.minecraft_version.clone().ok_or_else(|| {
            HorizonError::InvalidInput(format!("instance '{instance}' has no Minecraft version installed"))
        })?;
        let api_key = std::env::var("HORIZON_CURSEFORGE_API_KEY")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| self.im.config.mods.curseforge_api_key.clone())
            .ok_or_else(|| {
                HorizonError::InvalidInput(
                    "CurseForge API key missing: set `mods.curseforge_api_key` (horizon config set) or HORIZON_CURSEFORGE_API_KEY"
                        .into(),
                )
            })?;
        let dl = self.im.downloader()?;
        let client = CurseForgeClient::new(&dl, api_key)?;
        let mut queue: VecDeque<(u64, Option<u64>)> = VecDeque::new();
        queue.push_back((mod_id, file_id));
        let mut visited: BTreeSet<u64> = BTreeSet::new();
        let mut results: Vec<ModItemRecord> = Vec::new();
        while let Some((mid, fid)) = queue.pop_front() {
            if !visited.insert(mid) {
                continue;
            }
            let file = if let Some(fid) = fid {
                client.get_file(mid, fid).await?
            } else {
                let files = client.mod_files(mid, &mc, "fabric").await?;
                files
                    .into_iter()
                    .find(|f| f.download_url.is_some())
                    .ok_or_else(|| {
                        HorizonError::NotFound(format!(
                            "no CurseForge file with a third-party download URL for mod {mid} (Minecraft {mc}, Fabric)"
                        ))
                    })?
            };
            let url = file.download_url.clone().ok_or_else(|| {
                HorizonError::Unsupported(format!(
                    "CurseForge file {} has no third-party download URL (the author opted out); download it manually and use `horizon mod install <file>`",
                    file.id
                ))
            })?;
            let items = self.im.registry.list_mod_items(&inst.id)?;
            if items.iter().any(|i| i.project_id.as_deref() == Some(mid.to_string().as_str())) {
                continue;
            }
            let mut spec = DownloadSpec::new(url.clone()).size(file.file_length.unwrap_or(0));
            if file.file_length.is_none() {
                spec.size = None;
            }
            spec.sha1 = file.sha1();
            if spec.sha1.is_none() && file.file_length.is_some() {
                // Without a hash only size is checked; still verified by zip parsing below.
            }
            let dl_obj = dl
                .download_to_object(&spec, self.im.storage.objects())
                .await?;
            let data = fs::read(&dl_obj.object_path).ctx(&dl_obj.object_path.clone())?;
            let meta = parse_mod_jar(&dl_obj.object_path)?;
            let rec = self.install_parsed(
                instance,
                &file.file_name,
                &data,
                &meta,
                ModSource::CurseForge,
                Some(mid.to_string()),
                Some(file.id.to_string()),
                Some(url),
            )?;
            results.push(rec);
            if with_deps {
                for dep in &file.dependencies {
                    // 3 = RequiredDependency in the CurseForge API.
                    if dep.relation_type == 3 && !visited.contains(&dep.mod_id) {
                        queue.push_back((dep.mod_id, None));
                    }
                }
            }
        }
        Ok(results)
    }
}

mod sha256 {
    use super::*;
    pub fn different_file(path: &Path, expected_sha256: &str) -> bool {
        match horizon_crypto::hash::sha256_file(path) {
            Ok(h) => !h.eq_ignore_ascii_case(expected_sha256),
            Err(_) => true,
        }
    }
}
