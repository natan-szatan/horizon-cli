use crate::util::{human_bytes, print_table, short_ts, CliContext};
use crate::{FabricCmd, MinecraftCmd, ModCmd, ModpackCmd, ResourceCmd, ShaderCmd, WorldCmd};
use horizon_core::error::{HorizonError, Result};
use horizon_downloader::Downloader;
use horizon_fabric::FabricClient;
use horizon_registry::FabricProfileRecord;
use horizon_minecraft::maven::resolve_libraries;
use horizon_minecraft::{fetch_manifest, fetch_version_json, resolve_version_entry, FeatureFlags, OsInfo};
use horizon_mods::{check_dependencies, ModManager, ModrinthClient};
use serde_json::json;

pub async fn cmd_minecraft(ctx: &CliContext, cmd: MinecraftCmd) -> Result<()> {
    let dl = Downloader::new(&ctx.config, &ctx.paths)?;
    match cmd {
        MinecraftCmd::Versions { version_type, limit, refresh } => {
            let manifest = fetch_manifest(&dl, refresh).await?;
            let wanted = version_type.to_ascii_lowercase();
            let filtered: Vec<_> = manifest
                .versions
                .iter()
                .filter(|v| wanted == "all" || wanted == "any" || v.version_type == wanted)
                .take(limit.unwrap_or(if wanted == "release" { 30 } else { 50 }))
                .cloned()
                .collect();
            if ctx.json {
                ctx.print_json(&json!({"latest": manifest.latest, "versions": filtered, "total_in_manifest": manifest.versions.len()}))?;
            } else {
                println!("latest release: {}   latest snapshot: {}", manifest.latest.release, manifest.latest.snapshot);
                let mut rows = vec![vec!["ID".into(), "TYPE".into(), "RELEASED".into()]];
                for v in filtered {
                    rows.push(vec![v.id, v.version_type, v.release_time]);
                }
                print_table(&rows);
            }
        }
        MinecraftCmd::Info { version } => {
            let manifest = fetch_manifest(&dl, false).await?;
            let entry = resolve_version_entry(&manifest, &version)
                .ok_or_else(|| HorizonError::NotFound(format!("Minecraft version '{version}' not found in manifest")))?;
            let vj = fetch_version_json(&dl, entry).await?;
            if ctx.json {
                ctx.print_json(&json!({"entry": entry, "version": vj}))?;
            } else {
                println!("id:            {}", vj.id);
                println!("type:          {}", vj.version_type);
                println!("main class:    {}", vj.main_class);
                println!("java:          {:?}", vj.java_version.as_ref().map(|j| j.major_version));
                println!("assets:        {}", vj.assets.clone().unwrap_or_else(|| "-".into()));
                println!("libraries:     {}", vj.libraries.len());
                if let Some(ai) = &vj.asset_index {
                    println!("asset index:   {} ({} total, {} bytes)", ai.id, human_bytes(ai.total_size.unwrap_or(0)), ai.total_size.unwrap_or(0));
                }
                if let Some(c) = &vj.downloads.client {
                    println!("client jar:    {} bytes sha1={}", c.size.unwrap_or(0), c.sha1.clone().unwrap_or_default());
                }
                println!("released:      {}", vj.release_time.clone().unwrap_or_else(|| entry.release_time.clone()));
                println!("inherits from: {}", vj.inherits_from.clone().unwrap_or_else(|| "-".into()));
            }
        }
        MinecraftCmd::Install { version, instance } => {
            let mut im = ctx.open_manager()?;
            let summary = im.install_version(&instance, &version, Some("none"), "latest").await?;
            if ctx.json {
                ctx.print_json(&summary)?;
            } else {
                println!(
                    "installed Minecraft {} into '{}' (vanilla, Java {}, {} downloaded / {} cached, {} legacy natives extracted)",
                    summary.minecraft_version, summary.instance, summary.java_major, summary.downloaded_files, summary.cached_files, summary.legacy_natives_extracted
                );
                for w in &summary.warnings {
                    println!("  warning: {w}");
                }
            }
        }
    }
    Ok(())
}

pub async fn cmd_fabric(ctx: &CliContext, cmd: FabricCmd) -> Result<()> {
    let dl = Downloader::new(&ctx.config, &ctx.paths)?;
    match cmd {
        FabricCmd::Versions { minecraft } => {
            let client = FabricClient::new(&dl);
            let versions = client.loader_versions(&minecraft).await?;
            if ctx.json {
                ctx.print_json(&json!({"minecraft": minecraft, "loaders": versions}))?;
            } else if versions.is_empty() {
                println!("Fabric Loader has no compatible release for Minecraft {minecraft}");
            } else {
                let mut rows = vec![vec!["LOADER VERSION".into(), "STABLE".into()]];
                for v in versions.iter().take(40) {
                    rows.push(vec![v.version.clone(), if v.stable { "yes".into() } else { "no".into() }]);
                }
                print_table(&rows);
                println!("({} loader version(s) compatible with Minecraft {minecraft}; showing up to 40)", versions.len());
            }
        }
        FabricCmd::Install { minecraft, loader, instance } => {
            if let Some(inst) = instance {
                let mut im = ctx.open_manager()?;
                let summary = im.install_version(&inst, &minecraft, Some("fabric"), &loader).await?;
                if ctx.json {
                    ctx.print_json(&summary)?;
                } else {
                    println!(
                        "installed Minecraft {} + Fabric Loader {} into '{}' (Java {}, {} downloaded / {} cached)",
                        summary.minecraft_version,
                        summary.loader_version.clone().unwrap_or_default(),
                        summary.instance,
                        summary.java_major,
                        summary.downloaded_files,
                        summary.cached_files
                    );
                    for w in &summary.warnings {
                        println!("  warning: {w}");
                    }
                }
            } else {
                // Version-level installation: verify the version and cache the
                // Fabric profile + libraries in the global content-addressed pool.
                let manifest = fetch_manifest(&dl, false).await?;
                let entry = resolve_version_entry(&manifest, &minecraft)
                    .ok_or_else(|| HorizonError::NotFound(format!("Minecraft version '{minecraft}' not found in Mojang manifest")))?;
                let mc_id = entry.id.clone();
                let client = FabricClient::new(&dl);
                let resolved = client.resolve_loader(&mc_id, &loader).await?;
                let profile = client.profile(&mc_id, &resolved).await?;
                let resolved_libs = resolve_libraries(&profile.libraries, &OsInfo::current(), &FeatureFlags::default())?;
                let mut specs = Vec::new();
                let mut names = Vec::new();
                for lib in &resolved_libs {
                    if let Some(spec) = &lib.download {
                        specs.push(spec.clone());
                        names.push(lib.rel_path.clone());
                    }
                }
                let objects = horizon_storage::ObjectStore::new(ctx.config.object_pool(&ctx.paths));
                let results = dl
                    .download_many(&specs, &objects, ctx.config.network.max_download_concurrency.max(1))
                    .await;
                let mut downloaded = 0usize;
                let mut cached = 0usize;
                let mut errors = Vec::new();
                for (name, res) in names.iter().zip(results.into_iter()) {
                    match res {
                        Ok(obj) => {
                            if obj.from_cache { cached += 1; } else { downloaded += 1; }
                        }
                        Err(e) => errors.push(format!("{name}: {e}")),
                    }
                }
                if !errors.is_empty() {
                    return Err(HorizonError::Network(format!("Fabric libraries download failed: {}", errors.join("; "))));
                }
                let profile_bytes = serde_json::to_vec_pretty(&serde_json::to_value(&profile)?)?;
                let (profile_hash, size, _path) = objects.put_bytes(&profile_bytes)?;
                let mut im = ctx.open_manager()?;
                im.registry.upsert_object(&horizon_registry::ObjectRecord {
                    hash: profile_hash.clone(),
                    size,
                    created_at: horizon_core::time::now_unix(),
                    verified_at: Some(horizon_core::time::now_unix()),
                })?;
                im.registry.upsert_fabric_profile(&FabricProfileRecord {
                    mc_version: mc_id.clone(),
                    loader_version: resolved.clone(),
                    profile_hash: profile_hash.clone(),
                    created_at: horizon_core::time::now_unix(),
                })?;
                let value = json!({
                    "minecraft": mc_id,
                    "loader": resolved,
                    "profile_sha256": profile_hash,
                    "libraries": specs.len(),
                    "downloaded": downloaded,
                    "cached": cached,
                    "note": "profile and libraries are cached in the global object pool; pass --instance <name> to install them into an instance",
                });
                if ctx.json {
                    ctx.print_json(&value)?;
                } else {
                    println!(
                        "Fabric Loader {} for Minecraft {} is available: profile {} cached, {} libraries verified ({} downloaded, {} already cached)",
                        resolved, mc_id, &profile_hash[..12], specs.len(), downloaded, cached
                    );
                    println!("note: pass --instance <name> to install Fabric into an instance's independent stores");
                }
            }
        }
    }
    Ok(())
}

pub async fn cmd_modpack(ctx: &CliContext, cmd: ModpackCmd) -> Result<()> {
    match cmd {
        ModpackCmd::Import { file, name } => {
            let mut im = ctx.open_manager()?;
            let result = horizon_modpack::import_mrpack(&mut im, &file, name.as_deref()).await?;
            if ctx.json {
                ctx.print_json(&result)?;
            } else {
                println!("imported modpack into instance '{}'", result.instance);
                println!("  minecraft:  {}", result.minecraft_version);
                println!("  fabric:     {}", result.loader_version);
                println!("  files:      {} external file(s), {} override(s), {} skipped (client-unsupported)", result.files_installed, result.overrides_installed, result.skipped_files);
                for w in &result.warnings {
                    println!("  warning:    {w}");
                }
                for d in &result.dependency_issues {
                    println!("  dependency: {d}");
                }
                println!("launch with: horizon launch {}", result.instance);
            }
        }
        ModpackCmd::Export { instance, file, include_worlds } => {
            let im = ctx.open_manager()?;
            let result = horizon_modpack::export_mrpack(&im, &instance, &file, include_worlds)?;
            if ctx.json {
                ctx.print_json(&result)?;
            } else {
                println!(
                    "exported '{}' to {} ({} bytes: {} external file(s) in index, {} override(s), worlds included: {})",
                    instance, result.path.display(), result.size_bytes, result.external_files, result.overrides, result.worlds_included
                );
                for e in &result.excluded {
                    println!("  excluded: {e}");
                }
            }
        }
    }
    Ok(())
}

fn print_mod_records(ctx: &CliContext, records: &[horizon_registry::ModItemRecord]) -> Result<()> {
    if ctx.json {
        ctx.print_json(&records)?;
    } else if records.is_empty() {
        println!("no mods installed");
    } else {
        let mut rows = vec![vec!["MOD ID".into(), "VERSION".into(), "FILE".into(), "ENABLED".into(), "SOURCE".into(), "PROJECT".into()]];
        for m in records {
            rows.push(vec![
                m.mod_id.clone(),
                m.version.clone(),
                m.filename.clone(),
                if m.enabled { "yes".into() } else { "no".into() },
                m.source.clone(),
                m.project_id.clone().unwrap_or_else(|| "-".into()),
            ]);
        }
        print_table(&rows);
    }
    Ok(())
}

pub async fn cmd_mod(ctx: &CliContext, cmd: ModCmd) -> Result<()> {
    let mut im = ctx.open_manager()?;
    match cmd {
        ModCmd::List { instance } => {
            let records = ModManager::new(&mut im).list(&instance)?;
            print_mod_records(ctx, &records)?;
        }
        ModCmd::Install { file, instance } => {
            let rec = ModManager::new(&mut im).install_local(&instance, &file)?;
            if ctx.json {
                ctx.print_json(&rec)?;
            } else {
                println!("installed mod '{}' {} as {} (store sha256 {})", rec.mod_id, rec.version, rec.filename, &rec.sha256[..12]);
            }
        }
        ModCmd::InstallModrinth { project, instance, version, with_deps } => {
            let recs = ModManager::new(&mut im)
                .install_modrinth(&instance, &project, version.as_deref(), with_deps)
                .await?;
            if ctx.json {
                ctx.print_json(&recs)?;
            } else {
                for rec in &recs {
                    println!("installed '{}' {} from Modrinth as {} (project {})", rec.mod_id, rec.version, rec.filename, rec.project_id.clone().unwrap_or_default());
                }
                if recs.is_empty() {
                    println!("nothing installed (already present)");
                }
            }
        }
        ModCmd::InstallCurseforge { mod_id, instance, file, with_deps } => {
            let recs = ModManager::new(&mut im)
                .install_curseforge(&instance, mod_id, file, with_deps)
                .await?;
            if ctx.json {
                ctx.print_json(&recs)?;
            } else {
                for rec in &recs {
                    println!("installed '{}' {} from CurseForge as {} (mod id {})", rec.mod_id, rec.version, rec.filename, rec.project_id.clone().unwrap_or_default());
                }
                if recs.is_empty() {
                    println!("nothing installed (already present)");
                }
            }
        }
        ModCmd::Search { query, instance, limit } => {
            let inst = im.get(&instance)?;
            let mc = inst.minecraft_version.clone().ok_or_else(|| {
                HorizonError::InvalidInput(format!("instance '{instance}' has no Minecraft version installed"))
            })?;
            let dl = Downloader::new(&ctx.config, &ctx.paths)?;
            let client = ModrinthClient::new(&dl);
            let hits = client.search(&query, &mc, "fabric", limit, 0).await?;
            if ctx.json {
                ctx.print_json(&hits)?;
            } else if hits.is_empty() {
                println!("no Modrinth results for '{query}' (Minecraft {mc}, Fabric)");
            } else {
                let mut rows = vec![vec!["PROJECT".into(), "SLUG".into(), "TITLE".into(), "DOWNLOADS".into(), "DESCRIPTION".into()]];
                for h in &hits {
                    let mut desc: String = h.description.chars().take(60).collect();
                    if h.description.chars().count() > 60 { desc.push('…'); }
                    rows.push(vec![
                        h.project_id.clone(),
                        h.slug.clone().unwrap_or_else(|| "-".into()),
                        h.title.clone(),
                        h.downloads.to_string(),
                        desc,
                    ]);
                }
                print_table(&rows);
            }
        }
        ModCmd::Remove { selector, instance } => {
            let item = ModManager::new(&mut im).remove(&instance, &selector)?;
            if ctx.json { ctx.print_json(&item)?; } else { println!("removed mod '{}' ({})", item.mod_id, item.filename); }
        }
        ModCmd::Enable { selector, instance } => {
            let item = ModManager::new(&mut im).enable(&instance, &selector)?;
            if ctx.json { ctx.print_json(&item)?; } else { println!("enabled mod '{}' ({})", item.mod_id, item.filename); }
        }
        ModCmd::Disable { selector, instance } => {
            let item = ModManager::new(&mut im).disable(&instance, &selector)?;
            if ctx.json { ctx.print_json(&item)?; } else { println!("disabled mod '{}' ({}.disabled)", item.mod_id, item.filename); }
        }
        ModCmd::Update { selector, instance } => {
            let (item, changed) = ModManager::new(&mut im).update_from_modrinth(&instance, &selector).await?;
            if ctx.json {
                ctx.print_json(&json!({"changed": changed, "mod": item}))?;
            } else if changed {
                println!("updated '{}' to {} ({})", item.mod_id, item.version, item.filename);
            } else {
                println!("mod '{}' is already up to date ({})", item.mod_id, item.version);
            }
        }
        ModCmd::Deps { instance } => {
            let report = check_dependencies(&im, &instance)?;
            if ctx.json {
                ctx.print_json(&report)?;
            } else {
                println!(
                    "checked {} enabled mod(s): {}",
                    report.checked_mods,
                    if report.ok { "all dependencies satisfied".to_string() } else { format!("{} issue(s)", report.issues.len()) }
                );
                for issue in &report.issues {
                    println!("  [{:?}] {}", issue.kind, issue.message);
                }
            }
            if !report.ok {
                return Err(HorizonError::Integrity(format!(
                    "mod dependency check failed with {} issue(s)",
                    report.issues.len()
                )));
            }
        }
        ModCmd::Info { selector, instance } => {
            let item = ModManager::new(&mut im).find_item(&instance, &selector)?;
            if ctx.json {
                ctx.print_json(&item)?;
            } else {
                println!("mod id:      {}", item.mod_id);
                println!("name:        {}", item.name);
                println!("version:     {}", item.version);
                println!("file:        {} ({})", item.filename, if item.enabled { "enabled" } else { "disabled" });
                println!("sha256:      {}", item.sha256);
                println!("source:      {} project={} version={}", item.source, item.project_id.clone().unwrap_or_else(|| "-".into()), item.version_id.clone().unwrap_or_else(|| "-".into()));
                println!("depends:     {}", item.depends);
                println!("installed:   {}", short_ts(item.installed_at));
            }
        }
    }
    Ok(())
}

pub fn cmd_resource(ctx: &CliContext, cmd: ResourceCmd) -> Result<()> {
    let mut im = ctx.open_manager()?;
    match cmd {
        ResourceCmd::Install { file, instance } => {
            let rec = horizon_content::install_resource(&mut im, &instance, &file)?;
            if ctx.json { ctx.print_json(&rec)?; } else { println!("installed resource pack '{}' as {} ({} bytes, sha256 {})", rec.name, rec.filename, rec.size, &rec.sha256[..12]); }
        }
        ResourceCmd::List { instance } => {
            let items = horizon_content::list_resources(&im, &instance)?;
            print_content_items(ctx, &items)?;
        }
        ResourceCmd::Remove { selector, instance } => {
            let rec = horizon_content::remove_resource(&mut im, &instance, &selector)?;
            if ctx.json { ctx.print_json(&rec)?; } else { println!("removed resource pack '{}' ({})", rec.name, rec.filename); }
        }
    }
    Ok(())
}

pub fn cmd_shader(ctx: &CliContext, cmd: ShaderCmd) -> Result<()> {
    let mut im = ctx.open_manager()?;
    match cmd {
        ShaderCmd::Install { file, instance } => {
            let rec = horizon_content::install_shader(&mut im, &instance, &file)?;
            if ctx.json { ctx.print_json(&rec)?; } else { println!("installed shader pack '{}' as {} ({} bytes, sha256 {})", rec.name, rec.filename, rec.size, &rec.sha256[..12]); }
        }
        ShaderCmd::List { instance } => {
            let items = horizon_content::list_shaders(&im, &instance)?;
            print_content_items(ctx, &items)?;
        }
        ShaderCmd::Remove { selector, instance } => {
            let rec = horizon_content::remove_shader(&mut im, &instance, &selector)?;
            if ctx.json { ctx.print_json(&rec)?; } else { println!("removed shader pack '{}' ({})", rec.name, rec.filename); }
        }
    }
    Ok(())
}

fn print_content_items(ctx: &CliContext, items: &[horizon_registry::ContentItemRecord]) -> Result<()> {
    if ctx.json {
        ctx.print_json(&items)?;
    } else if items.is_empty() {
        println!("no packs installed");
    } else {
        let mut rows = vec![vec!["NAME".into(), "FILE".into(), "SIZE".into(), "SHA256".into(), "INSTALLED".into()]];
        for i in items {
            rows.push(vec![
                i.name.clone(),
                i.filename.clone(),
                human_bytes(i.size),
                i.sha256[..12].to_string(),
                short_ts(i.installed_at),
            ]);
        }
        print_table(&rows);
    }
    Ok(())
}

pub fn cmd_world(ctx: &CliContext, cmd: WorldCmd) -> Result<()> {
    let mut im = ctx.open_manager()?;
    match cmd {
        WorldCmd::List { instance } => {
            let worlds = horizon_content::list_worlds(&im, &instance)?;
            if ctx.json {
                ctx.print_json(&worlds)?;
            } else if worlds.is_empty() {
                println!("no worlds in instance '{instance}'");
            } else {
                let mut rows = vec![vec!["FOLDER".into(), "LEVEL NAME".into(), "SIZE".into(), "FILES".into(), "ENCRYPTED".into(), "MODIFIED".into()]];
                for w in worlds {
                    rows.push(vec![
                        w.folder,
                        w.name,
                        human_bytes(w.size_bytes),
                        w.files.to_string(),
                        if w.encrypted { "yes".into() } else { "no".into() },
                        short_ts(w.last_modified),
                    ]);
                }
                print_table(&rows);
            }
        }
        WorldCmd::Import { source, instance, name } => {
            let info = horizon_content::import_world(&mut im, &instance, &source, name.as_deref())?;
            if ctx.json { ctx.print_json(&info)?; } else { println!("imported world '{}' ({}) into '{}' ({} files, {})", info.folder, info.name, instance, info.files, human_bytes(info.size_bytes)); }
        }
        WorldCmd::Export { folder, destination, instance } => {
            let count = horizon_content::export_world(&im, &instance, &folder, &destination)?;
            if ctx.json { ctx.print_json(&json!({"exported_files": count, "folder": folder, "destination": destination}))?; } else { println!("exported world '{folder}' from '{instance}' to {} ({count} file(s))", destination.display()); }
        }
        WorldCmd::Delete { folder, instance, yes } => {
            horizon_content::delete_world(&mut im, &instance, &folder, yes)?;
            if ctx.json { ctx.print_json(&json!({"deleted": folder, "instance": instance}))?; } else { println!("deleted world '{folder}' from '{instance}'"); }
        }
    }
    Ok(())
}
