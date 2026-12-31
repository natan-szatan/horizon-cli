use crate::util::{human_bytes, print_table, short_ts, CliContext};
use crate::{ConfigCmd, InstanceCmd, StorageCmd};
use horizon_core::config::{config_get, config_set};
use horizon_core::error::{HorizonError, Result};
use horizon_core::ids::StoreId;
use horizon_core::ComponentKind;
use horizon_instances::manager::CreateOptions;
use horizon_instances::InstanceManager;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub fn cmd_config(ctx: &CliContext, cmd: ConfigCmd) -> Result<()> {
    match cmd {
        ConfigCmd::Get { key } => {
            let value = config_get(&ctx.config, &key)?;
            match value {
                serde_json::Value::String(s) => println!("{s}"),
                other => println!("{}", serde_json::to_string_pretty(&other)?),
            }
        }
        ConfigCmd::Set { key, value } => {
            let mut cfg = ctx.config.clone();
            config_set(&mut cfg, &key, &value)?;
            cfg.save(&ctx.paths)?;
            if ctx.json {
                ctx.print_json(&json!({"ok": true, "key": key, "value": config_get(&cfg, &key)?}))?;
            } else {
                println!("config updated: {key} = {}", config_get(&cfg, &key)?);
            }
        }
        ConfigCmd::List => {
            println!("{}", serde_json::to_string_pretty(&ctx.config)?);
        }
    }
    Ok(())
}

fn parse_roots(raw: &[String]) -> Result<BTreeMap<ComponentKind, PathBuf>> {
    let mut out = BTreeMap::new();
    for item in raw {
        let (kind, path) = item.split_once('=').ok_or_else(|| {
            HorizonError::InvalidInput(format!("--root expects KIND=PATH, got '{item}'"))
        })?;
        let kind: ComponentKind = kind.parse()?;
        if out.insert(kind, PathBuf::from(path)).is_some() {
            return Err(HorizonError::InvalidInput(format!(
                "duplicate --root for component {kind}"
            )));
        }
    }
    Ok(out)
}

pub async fn cmd_instance(ctx: &CliContext, cmd: InstanceCmd) -> Result<()> {
    let mut im = ctx.open_manager()?;
    match cmd {
        InstanceCmd::Create {
            name,
            minecraft,
            loader,
            loader_version,
            ram,
            jvm_args,
            roots,
            distributed: _distributed,
        } => {
            let loader = loader.trim().to_ascii_lowercase();
            let loader_opt = match loader.as_str() {
                "fabric" => Some("fabric".to_string()),
                "none" | "vanilla" => None,
                other => {
                    return Err(HorizonError::Unsupported(format!(
                        "unsupported loader '{other}' (HORIZON supports Fabric)"
                    )))
                }
            };
            if minecraft.is_none() && loader_opt.is_some() {
                // Instance without Minecraft version: loader will be applied on install.
            }
            let opts = CreateOptions {
                minecraft_version: minecraft.clone(),
                loader: loader_opt.clone(),
                loader_version,
                ram_mb: ram,
                jvm_args,
                java_major: None,
                root_overrides: parse_roots(&roots)?,
                encrypt_overrides: BTreeMap::new(),
            };
            let rec = im.create(&name, opts)?;
            if ctx.json {
                let stores = im.stores(&name)?;
                ctx.print_json(&json!({"instance": rec, "stores": stores}))?;
            } else {
                println!(
                    "created instance '{}' ({}) with 12 independent stores",
                    rec.name, rec.id
                );
                if let Some(mc) = &rec.minecraft_version {
                    println!(
                        "minecraft: {}  loader: {} {}  java: {:?}",
                        mc,
                        rec.loader.clone().unwrap_or_else(|| "none".into()),
                        rec.loader_version.clone().unwrap_or_default(),
                        rec.java_major
                    );
                } else {
                    println!("no Minecraft version installed yet; run `horizon fabric install <version> --instance {}` or `horizon instance migrate {} --minecraft <version>`", rec.name, rec.name);
                }
                for s in im.stores(&name)? {
                    println!(
                        "  {:<13} {}  {}  {}",
                        s.kind.as_str(),
                        s.id,
                        if s.encrypted { "encrypted" } else { "plain" },
                        s.path.display()
                    );
                }
            }
        }
        InstanceCmd::List => {
            let insts = im.list()?;
            if ctx.json {
                ctx.print_json(&insts)?;
            } else if insts.is_empty() {
                println!("no instances");
            } else {
                let mut rows = vec![vec![
                    "NAME".into(),
                    "MINECRAFT".into(),
                    "LOADER".into(),
                    "JAVA".into(),
                    "RAM".into(),
                    "STATE".into(),
                    "ID".into(),
                ]];
                for i in insts {
                    rows.push(vec![
                        i.name,
                        i.minecraft_version.unwrap_or_else(|| "-".into()),
                        match (i.loader, i.loader_version) {
                            (Some(l), Some(v)) => format!("{l} {v}"),
                            (Some(l), None) => l,
                            _ => "none".into(),
                        },
                        i.java_major.map(|j| j.to_string()).unwrap_or_else(|| "auto".into()),
                        format!("{} MB", i.ram_mb),
                        i.state,
                        i.id.to_string(),
                    ]);
                }
                print_table(&rows);
            }
        }
        InstanceCmd::Info { name } => {
            let inst = im.get(&name)?;
            let stores = im.stores(&name)?;
            let comps = im.registry.list_components(&inst.id)?;
            let mods = im.registry.list_mod_items(&inst.id)?;
            let content = im.registry.list_all_content_items(&inst.id)?;
            let deps = im.registry.list_dependencies(&inst.id)?;
            let sessions: Vec<_> = im
                .registry
                .list_sessions()?
                .into_iter()
                .filter(|s| s.instance_id == inst.id)
                .collect();
            if ctx.json {
                ctx.print_json(&json!({
                    "instance": inst, "stores": stores, "components": comps,
                    "mods": mods, "content_items": content, "dependencies": deps,
                    "sessions": sessions,
                }))?;
            } else {
                println!("Instance:    {} ({})", inst.name, inst.id);
                println!(
                    "Minecraft:   {}",
                    inst.minecraft_version.clone().unwrap_or_else(|| "-".into())
                );
                println!(
                    "Loader:      {} {}",
                    inst.loader.clone().unwrap_or_else(|| "none".into()),
                    inst.loader_version.clone().unwrap_or_default()
                );
                println!("Java:        {:?} (path: {})", inst.java_major, inst.java_path.clone().unwrap_or_else(|| "auto-downloaded".into()));
                println!("RAM:         {} MB", inst.ram_mb);
                println!("JVM args:    {:?}", inst.jvm_args);
                println!("State:       {}", inst.state);
                println!("Created:     {}  updated: {}", short_ts(inst.created_at), short_ts(inst.updated_at));
                println!("Last launch: {}", inst.last_launch_at.map(short_ts).unwrap_or_else(|| "never".into()));
                println!("Mods:        {}   content items: {}   dependencies: {}", mods.len(), content.len(), deps.len());
                println!("Stores ({}):", stores.len());
                let comp_state: BTreeMap<_, _> = comps.iter().map(|c| (c.store_id.clone(), c.state.clone())).collect();
                let mut rows = vec![vec![
                    "KIND".into(), "STORE ID".into(), "ENC".into(), "STATE".into(), "PATH".into(),
                ]];
                for s in &stores {
                    rows.push(vec![
                        s.kind.as_str().into(),
                        s.id.to_string(),
                        if s.encrypted { "yes".into() } else { "no".into() },
                        comp_state.get(&s.id).cloned().unwrap_or_else(|| s.state.clone()),
                        s.path.to_string_lossy().to_string(),
                    ]);
                }
                print_table(&rows);
            }
        }
        InstanceCmd::Clone { source, target } => {
            let rec = im.clone_instance(&source, &target)?;
            if ctx.json {
                ctx.print_json(&json!({"ok": true, "instance": rec}))?;
            } else {
                println!("cloned '{}' -> '{}' ({}) with new independent stores and keys", source, rec.name, rec.id);
            }
        }
        InstanceCmd::Delete { name, yes, keep_stores } => {
            let report = im.delete(&name, yes, keep_stores)?;
            if ctx.json {
                ctx.print_json(&report)?;
            } else {
                println!(
                    "deleted instance '{}' ({} store directories removed{})",
                    report.instance,
                    report.stores_removed,
                    if report.keep_stores { ", stores kept on disk" } else { "" }
                );
            }
        }
        InstanceCmd::Backup { name } => {
            let info = im.backup(&name)?;
            if ctx.json {
                ctx.print_json(&info)?;
            } else {
                println!("backup created: {}", info.name);
                println!("  path:           {}", info.path.display());
                println!("  archive sha256: {}", info.archive_sha256);
                println!("  archive size:   {} ({})", human_bytes(info.archive_size), info.archive_size);
                println!("  stored size:    {} (encrypted HENC in backups store)", human_bytes(info.stored_size));
                println!("  files:          {}", info.files);
                for w in &info.warnings {
                    println!("  warning: {w}");
                }
            }
        }
        InstanceCmd::Restore { name, backup, yes } => {
            let (rec, report) = im.restore(&name, &backup, yes)?;
            if ctx.json {
                ctx.print_json(&json!({"instance": rec, "report": report}))?;
            } else {
                println!(
                    "restored backup into instance '{}' ({}) — {} files restored, {} HLOG sessions re-encrypted{}",
                    rec.name,
                    rec.id,
                    report.restored_files,
                    report.rekeyed_hlog_sessions,
                    if report.replaced_existing { ", previous instance replaced" } else { "" }
                );
                for w in &report.warnings {
                    println!("  warning: {w}");
                }
            }
        }
        InstanceCmd::Migrate { name, minecraft, loader_version } => {
            let summary = im.migrate(&name, &minecraft, loader_version.as_deref()).await?;
            if ctx.json {
                ctx.print_json(&summary)?;
            } else {
                println!(
                    "instance '{}' is now on Minecraft {} (loader: {} {})",
                    summary.instance,
                    summary.minecraft_version,
                    summary.loader.clone().unwrap_or_else(|| "none".into()),
                    summary.loader_version.clone().unwrap_or_default()
                );
                println!(
                    "downloaded {} file(s), {} cached, Java {}, legacy natives extracted: {}",
                    summary.downloaded_files, summary.cached_files, summary.java_major, summary.legacy_natives_extracted
                );
                for w in &summary.warnings {
                    println!("  warning: {w}");
                }
            }
        }
        InstanceCmd::Set { name, ram, jvm_args, java, default_java } => {
            let java_path = if default_java {
                Some(None)
            } else {
                java.map(|p| Some(p.to_string_lossy().to_string()))
            };
            let rec = im.update_settings(&name, ram, jvm_args, java_path)?;
            if ctx.json {
                ctx.print_json(&rec)?;
            } else {
                println!(
                    "updated instance '{}': ram={}MB jvm_args={:?} java={}",
                    rec.name,
                    rec.ram_mb,
                    rec.jvm_args,
                    rec.java_path.clone().unwrap_or_else(|| "auto".into())
                );
            }
        }
    }
    Ok(())
}

pub fn cmd_storage(ctx: &CliContext, cmd: StorageCmd) -> Result<()> {
    let im = ctx.open_manager()?;
    match cmd {
        StorageCmd::Locations => {
            let locs = im.storage.locations(&im.registry)?;
            let mut rows = vec![vec![
                "INSTANCE".into(), "KIND".into(), "STORE ID".into(), "ENC".into(), "STATE".into(),
                "EXISTS".into(), "FS".into(), "MOUNT".into(), "FREE".into(), "PATH".into(),
            ]];
            for l in &locs {
                rows.push(vec![
                    l.instance_name.clone().unwrap_or_else(|| "-".into()),
                    l.kind.as_str().into(),
                    l.store_id.to_string(),
                    if l.encrypted { "yes".into() } else { "no".into() },
                    l.state.clone(),
                    if l.exists { "yes".into() } else { "MISSING".into() },
                    format!("{} ({})", l.filesystem.fs_type, l.filesystem.device_id),
                    l.filesystem.mount_point.clone(),
                    human_bytes(l.filesystem.available_bytes),
                    l.path.to_string_lossy().to_string(),
                ]);
            }
            // Honest physical filesystem summary: components sharing a device.
            let mut by_dev: BTreeMap<u64, Vec<String>> = BTreeMap::new();
            for l in &locs {
                by_dev
                    .entry(l.filesystem.device_id)
                    .or_default()
                    .push(format!("{}:{}", l.instance_name.clone().unwrap_or_else(|| "?".into()), l.kind.as_str()));
            }
            if ctx.json {
                ctx.print_json(&json!({"locations": locs, "devices": by_dev}))?;
            } else {
                print_table(&rows);
                println!();
                for (dev, members) in &by_dev {
                    if members.len() > 1 {
                        println!(
                            "note: {} stores share physical device {} ({}); directories are independent, but they are not on separate physical disks",
                            members.len(),
                            dev,
                            members.iter().take(4).cloned().collect::<Vec<_>>().join(", ") + if members.len() > 4 { ", ..." } else { "" }
                        );
                    }
                }
            }
        }
        StorageCmd::Verify => {
            let report = im.storage.verify_all(&im.registry, &im.keystore)?;
            if ctx.json {
                ctx.print_json(&report)?;
            } else {
                println!(
                    "verified {} store(s): {} ok, {} failed",
                    report.checked_stores,
                    report.checked_stores - report.failed_stores,
                    report.failed_stores
                );
                for s in report.stores.iter().filter(|s| !s.ok) {
                    println!(
                        "  FAILED {:<13} {} {}: missing={:?} mismatched={:?} unexpected={:?} error={:?}",
                        s.kind.as_str(),
                        s.store_id,
                        s.path.display(),
                        s.report.missing_files,
                        s.report.mismatched_files,
                        s.report.unexpected_files,
                        s.error
                    );
                }
                for w in &report.warnings {
                    println!("  note: {w}");
                }
            }
            if !report.all_ok {
                return Err(HorizonError::Integrity(format!(
                    "storage verification failed for {} store(s)",
                    report.failed_stores
                )));
            }
        }
        StorageCmd::Relocate { component, destination } => {
            let store_id = if let Some((inst, kind)) = component.split_once(':') {
                let kind: ComponentKind = kind.parse()?;
                let store = im.store(inst, kind)?;
                store.id
            } else {
                StoreId::from_str_checked(&component)?
            };
            let rec = im.storage.relocate(&im.registry, &store_id, &destination)?;
            if ctx.json {
                ctx.print_json(&rec)?;
            } else {
                println!(
                    "relocated store {} ({}) to {} (verified before and after the registry switch)",
                    rec.id,
                    rec.kind,
                    rec.path.display()
                );
            }
        }
        StorageCmd::RebuildIndex => {
            let report = im.storage.rebuild_index(&im.registry, &im.keystore)?;
            if ctx.json {
                ctx.print_json(&report)?;
            } else {
                println!(
                    "rebuild complete: scanned {} root(s), found {} store(s), restored {} instance(s), {} component(s), {} mod item(s), {} content item(s)",
                    report.scanned_roots,
                    report.stores_found,
                    report.instances_restored,
                    report.components_restored,
                    report.mod_items_restored,
                    report.content_items_restored
                );
                for w in &report.warnings {
                    println!("  warning: {w}");
                }
            }
        }
        StorageCmd::Recover => {
            let notes = im.storage.recover_journal(&im.registry)?;
            im.registry.checkpoint()?;
            im.keystore.key_ids();
            if ctx.json {
                ctx.print_json(&json!({"journal_notes": notes}))?;
            } else if notes.is_empty() {
                println!("no pending storage operations to recover");
            } else {
                for n in notes {
                    println!("{n}");
                }
            }
        }
        StorageCmd::Gc { dry_run } => {
            let report = im.storage.gc_objects(&im.registry, dry_run)?;
            if ctx.json {
                ctx.print_json(&report)?;
            } else {
                println!(
                    "{} {} unreferenced object(s), {} freed, {} referenced object(s) kept",
                    if dry_run { "would remove" } else { "removed" },
                    report.removed.len(),
                    human_bytes(report.freed_bytes),
                    report.kept
                );
                for h in &report.removed {
                    println!("  {h}");
                }
            }
        }
    }
    Ok(())
}

trait StoreIdExt {
    fn from_str_checked(s: &str) -> Result<StoreId>;
}
impl StoreIdExt for StoreId {
    fn from_str_checked(s: &str) -> Result<StoreId> {
        s.parse::<StoreId>()
    }
}

pub fn cmd_status(ctx: &CliContext) -> Result<()> {
    let im = ctx.open_manager()?;
    let instances = im.list()?;
    let stores = im.registry.list_stores()?;
    let processes = horizon_supervisor::list_processes(&im)?;
    let license = horizon_licensing::license_status(&ctx.paths, &ctx.config)?;
    let fuse = horizon_filesystem::fuse_prereqs();
    let journal = im.registry.journal_list()?;
    let orphan_staging = horizon_filesystem::find_orphan_staging(&ctx.paths)?;
    let active: Vec<_> = processes
        .iter()
        .filter(|p| matches!(p.state.as_str(), "running" | "starting" | "preparing" | "stopping" | "orphaned"))
        .collect();
    let mut missing = 0;
    let mut corrupt = 0;
    for s in &stores {
        if !s.path.is_dir() {
            missing += 1;
        } else if s.state == "corrupt" {
            corrupt += 1;
        }
    }
    let value = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "paths": {
            "registry": ctx.paths.registry_db().to_string_lossy(),
            "config": ctx.paths.config_file().to_string_lossy(),
            "runtime": ctx.paths.runtime_dir.to_string_lossy(),
            "object_pool": ctx.config.object_pool(&ctx.paths).to_string_lossy(),
        },
        "instances": instances.len(),
        "stores": {"total": stores.len(), "missing": missing, "corrupt": corrupt},
        "active_sessions": active.len(),
        "processes": processes,
        "license": {
            "valid": license.valid,
            "reason": license.reason,
            "holder": license.claims.as_ref().map(|c| c.holder.clone()),
            "edition": license.claims.as_ref().map(|c| c.edition.clone()),
            "expires_at": license.claims.as_ref().map(|c| c.expires_at),
            "offline_until": license.offline_until,
        },
        "fuse": {"available": fuse.is_ok(), "detail": fuse.as_ref().err().map(|e| e.to_string())},
        "vfs_mode": ctx.config.vfs.mode,
        "journal_pending": journal.len(),
        "orphan_staging": orphan_staging.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
    });
    if ctx.json {
        ctx.print_json(&value)?;
    } else {
        println!("HORIZON {} – status", env!("CARGO_PKG_VERSION"));
        println!("registry:  {} ({} instance(s), {} store(s), {} missing, {} corrupt)", ctx.paths.registry_db().display(), instances.len(), stores.len(), missing, corrupt);
        println!("config:    {}", ctx.paths.config_file().display());
        println!("runtime:   {}", ctx.paths.runtime_dir.display());
        println!("vfs mode:  {}   FUSE: {}", ctx.config.vfs.mode, match &fuse { Ok(()) => "available".to_string(), Err(e) => format!("unavailable ({e})") });
        println!("license:   {}", if license.valid {
            format!("valid ({}, expires {})", license.claims.as_ref().map(|c| c.holder.clone()).unwrap_or_default(), short_ts(license.claims.as_ref().map(|c| c.expires_at).unwrap_or(0)))
        } else {
            format!("NOT VALID ({})", license.reason.clone().unwrap_or_default())
        });
        println!("sessions:  {} active", active.len());
        for p in &active {
            println!("  {}  instance={} state={} pid={:?} mode={}", p.session_id, p.instance, p.state, p.pid, p.mode.clone().unwrap_or_default());
        }
        if !journal.is_empty() {
            println!("journal:   {} pending storage operation(s) – run `horizon storage recover`", journal.len());
        }
        if !orphan_staging.is_empty() {
            println!("staging:   {} orphan compatibility workspace(s) – run `horizon vfs recover`", orphan_staging.len());
        }
    }
    Ok(())
}

pub fn cmd_doctor(ctx: &CliContext) -> Result<()> {
    let mut im = ctx.open_manager()?;
    let mut issues: Vec<String> = Vec::new();
    let integrity = im.registry.integrity_check()?;
    let integrity_ok = integrity.len() == 1 && integrity[0] == "ok";
    if !integrity_ok {
        issues.push(format!("registry integrity check failed: {:?}", integrity));
    }
    let fuse = horizon_filesystem::fuse_prereqs();
    if let Err(e) = &fuse {
        issues.push(format!("FUSE unavailable ({e}); compatibility mode will be used and reported"));
    }
    let verify = im.storage.verify_all(&im.registry, &im.keystore)?;
    if !verify.all_ok {
        issues.push(format!("{} store(s) failed verification", verify.failed_stores));
    }
    let journal = im.registry.journal_list()?;
    if !journal.is_empty() {
        issues.push(format!("{} pending journal operation(s); run `horizon storage recover`", journal.len()));
    }
    let recovery_notes = horizon_supervisor::recover_sessions(&mut im).unwrap_or_default();
    for n in &recovery_notes {
        if n.contains("orphaned") || n.contains("stale") {
            issues.push(n.clone());
        }
    }
    let orphan_staging = horizon_filesystem::find_orphan_staging(&ctx.paths)?;
    for p in &orphan_staging {
        issues.push(format!("orphaned compatibility staging directory: {}", p.display()));
    }
    let license = horizon_licensing::license_status(&ctx.paths, &ctx.config)?;
    if !license.valid {
        issues.push(format!("license not active: {}", license.reason.clone().unwrap_or_default()));
    }
    let keys = im.keystore.describe();
    let value = json!({
        "ok": issues.is_empty(),
        "registry_integrity": integrity,
        "registry_ok": integrity_ok,
        "fuse": {"available": fuse.is_ok(), "detail": fuse.as_ref().err()},
        "storage": {"all_ok": verify.all_ok, "checked": verify.checked_stores, "failed": verify.failed_stores, "warnings": verify.warnings},
        "journal": journal.len(),
        "keystore_keys": keys.len(),
        "recovery_notes": recovery_notes,
        "orphan_staging": orphan_staging.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
        "license": {"valid": license.valid, "reason": license.reason},
        "issues": issues,
    });
    if ctx.json {
        ctx.print_json(&value)?;
    } else {
        println!("HORIZON doctor");
        println!("registry integrity: {}", if integrity_ok { "ok" } else { "FAILED" });
        println!("keystore keys:      {}", keys.len());
        println!("storage:            {} checked, {} failed", verify.checked_stores, verify.failed_stores);
        println!("FUSE:               {}", match &fuse { Ok(()) => "available".into(), Err(e) => format!("unavailable: {e}") });
        println!("journal pending:    {}", journal.len());
        println!("license:            {}", if license.valid { "valid" } else { "not valid" });
        for n in &recovery_notes {
            println!("recovery:           {n}");
        }
        if issues.is_empty() {
            println!("result:             OK (no critical issues)");
        } else {
            println!("issues ({}):", issues.len());
            for i in &issues {
                println!("  - {i}");
            }
        }
    }
    if !integrity_ok || !verify.all_ok {
        return Err(HorizonError::Integrity("doctor found critical integrity problems".into()));
    }
    Ok(())
}
