use crate::backup::{clone_instance, create_backup, restore_backup, BackupInfo, RestoreReport};
use crate::install::{install_version_inner, prepare_launch_plan, InstallSummary, LaunchPlan};
use horizon_core::config::{HorizonConfig, HorizonPaths};
use horizon_core::error::{HorizonError, Result};
use horizon_core::fsutil;
use horizon_core::ids::InstanceId;
use horizon_core::time::now_unix;
use horizon_core::ComponentKind;
use horizon_crypto::keystore::KeyStore;
use horizon_downloader::Downloader;
use horizon_registry::{InstanceRecord, Registry, SessionRecord, StoreRecord};
use horizon_storage::manager::{
    component_id, snapshot_content_items, snapshot_dependencies, snapshot_mod_items,
    write_instance_descriptor,
};
use horizon_storage::StorageManager;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateOptions {
    pub minecraft_version: Option<String>,
    pub loader: Option<String>,
    pub loader_version: String,
    pub ram_mb: u64,
    pub jvm_args: Vec<String>,
    pub java_major: Option<u32>,
    pub root_overrides: BTreeMap<ComponentKind, PathBuf>,
    pub encrypt_overrides: BTreeMap<ComponentKind, bool>,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            minecraft_version: None,
            loader: Some("fabric".into()),
            loader_version: "latest".into(),
            ram_mb: 4096,
            jvm_args: Vec::new(),
            java_major: None,
            root_overrides: BTreeMap::new(),
            encrypt_overrides: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteReport {
    pub instance: String,
    pub stores_removed: usize,
    pub keep_stores: bool,
}

pub struct InstanceManager {
    pub paths: HorizonPaths,
    pub config: HorizonConfig,
    pub registry: Registry,
    pub keystore: KeyStore,
    pub storage: StorageManager,
}

pub fn validate_instance_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        return Err(HorizonError::InvalidInput(
            "instance name must be 1-64 characters long".into(),
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(HorizonError::InvalidInput(format!(
            "invalid instance name '{name}': must start with a letter or digit"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(HorizonError::InvalidInput(format!(
            "invalid instance name '{name}': allowed characters are letters, digits, '-', '_' and '.'"
        )));
    }
    Ok(())
}

impl InstanceManager {
    pub fn open(paths: HorizonPaths, config: HorizonConfig) -> Result<Self> {
        let keystore = KeyStore::open(&paths)?;
        let registry = Registry::open(paths.registry_db())?;
        let storage = StorageManager::new(paths.clone(), config.clone());
        let manager = Self {
            paths,
            config,
            registry,
            keystore,
            storage,
        };
        // Complete or roll back any interrupted relocation before use.
        let _ = manager.storage.recover_journal(&manager.registry);
        Ok(manager)
    }

    pub fn open_default() -> Result<Self> {
        let paths = HorizonPaths::discover()?;
        let config = HorizonConfig::load(&paths)?;
        Self::open(paths, config)
    }

    pub fn downloader(&self) -> Result<Downloader> {
        Downloader::new(&self.config, &self.paths)
    }

    pub fn list(&self) -> Result<Vec<InstanceRecord>> {
        self.registry.list_instances()
    }

    pub fn get(&self, name: &str) -> Result<InstanceRecord> {
        self.registry
            .get_instance_by_name(name)?
            .ok_or_else(|| HorizonError::NotFound(format!("instance not found: {name}")))
    }

    pub fn stores(&self, name: &str) -> Result<Vec<StoreRecord>> {
        let inst = self.get(name)?;
        self.registry.list_stores_for_instance(&inst.id)
    }

    pub fn store(&self, name: &str, kind: ComponentKind) -> Result<StoreRecord> {
        self.stores(name)?
            .into_iter()
            .find(|s| s.kind == kind)
            .ok_or_else(|| HorizonError::Storage(format!("instance '{name}' lacks component {kind}")))
    }

    /// Persist instance descriptor + snapshots into the metadata store and
    /// refresh its manifest.
    pub fn sync_metadata(&self, rec: &InstanceRecord) -> Result<()> {
        let meta = self.store(&rec.name, ComponentKind::Metadata)?;
        write_instance_descriptor(&meta.path, rec)?;
        snapshot_mod_items(&self.registry, &meta.path, &rec.id)?;
        snapshot_content_items(&self.registry, &meta.path, &rec.id)?;
        snapshot_dependencies(&self.registry, &meta.path, &rec.id)?;
        self.storage.refresh_manifest(&meta)?;
        Ok(())
    }

    pub fn create(&mut self, name: &str, opts: CreateOptions) -> Result<InstanceRecord> {
        validate_instance_name(name)?;
        if self.registry.get_instance_by_name(name)?.is_some() {
            return Err(HorizonError::AlreadyExists(format!(
                "instance already exists: {name}"
            )));
        }
        let id = InstanceId::new();
        let now = now_unix();
        let stores = self.storage.create_instance_stores(
            &mut self.keystore,
            &id,
            name,
            &opts.root_overrides,
            &opts.encrypt_overrides,
        )?;
        let rec = InstanceRecord {
            id: id.clone(),
            name: name.to_string(),
            minecraft_version: None,
            loader: None,
            loader_version: None,
            java_major: opts.java_major,
            java_path: None,
            ram_mb: opts.ram_mb.max(256),
            jvm_args: opts.jvm_args.clone(),
            state: "installed".into(),
            created_at: now,
            updated_at: now,
            last_launch_at: None,
        };
        let register_result = (|| -> Result<()> {
            let meta = stores
                .iter()
                .find(|s| s.kind == ComponentKind::Metadata)
                .ok_or_else(|| HorizonError::Other("missing metadata store".into()))?;
            write_instance_descriptor(&meta.path, &rec)?;
            self.storage.refresh_manifest(meta)?;
            self.registry.run_tx(|conn| {
                horizon_registry::db::insert_instance(conn, &rec)?;
                for s in &stores {
                    horizon_registry::db::upsert_store(conn, s)?;
                    let comp = horizon_registry::ComponentRecord {
                        id: component_id(&id, s.kind),
                        instance_id: id.clone(),
                        kind: s.kind,
                        store_id: s.id.clone(),
                        version: Some("1".into()),
                        checksum: None,
                        state: "installed".into(),
                        metadata: json!({"encrypted": s.encrypted}),
                        updated_at: now,
                    };
                    horizon_registry::db::upsert_component(conn, &comp)?;
                }
                Ok(())
            })
        })();
        if let Err(e) = register_result {
            for s in &stores {
                let _ = fsutil::remove_dir_all_force(&s.path);
            }
            return Err(e);
        }
        let _ = self.registry.audit(
            "instance",
            "create",
            &json!({"instance": name, "id": id.as_str(), "distributed": true, "stores": stores.len()}),
        );

        if let Some(mc) = opts.minecraft_version.clone() {
            let loader_arg = opts.loader.clone();
            let loader_ver = opts.loader_version.clone();
            match futures_block_on(install_version_inner(self, name, &mc, loader_arg.as_deref(), &loader_ver)) {
                Ok(_) => {}
                Err(e) => {
                    // Compensating rollback: instance creation is atomic.
                    if let Ok(removed) = self.registry.delete_instance_rows(&id) {
                        for s in removed {
                            let _ = fsutil::remove_dir_all_force(&s.path);
                        }
                    }
                    let _ = self.registry.audit(
                        "instance",
                        "create_rollback",
                        &json!({"instance": name, "error": e.to_string()}),
                    );
                    return Err(e);
                }
            }
        }
        self.get(name)
    }

    /// Delete an instance and its stores. Requires explicit confirmation.
    pub fn delete(&mut self, name: &str, confirm: bool, keep_stores: bool) -> Result<DeleteReport> {
        let inst = self.get(name)?;
        if !confirm {
            return Err(HorizonError::InvalidInput(format!(
                "deleting instance '{name}' is irreversible and requires confirmation (--yes)"
            )));
        }
        // Refuse deleting an instance with an active session.
        let sessions = self.registry.list_sessions()?;
        if sessions.iter().any(|s: &SessionRecord| {
            s.instance_id == inst.id && matches!(s.state.as_str(), "running" | "starting")
        }) {
            return Err(HorizonError::Process(format!(
                "instance '{name}' has an active session; stop it first with `horizon process stop <session>`"
            )));
        }
        let stores = self.registry.delete_instance_rows(&inst.id)?;
        let mut removed = 0usize;
        if !keep_stores {
            for s in &stores {
                if s.path.is_dir() {
                    fsutil::remove_dir_all_force(&s.path)?;
                    removed += 1;
                }
            }
        }
        let _ = self.registry.audit(
            "instance",
            "delete",
            &json!({"instance": name, "stores": stores.len(), "keep_stores": keep_stores}),
        );
        Ok(DeleteReport {
            instance: name.to_string(),
            stores_removed: removed,
            keep_stores,
        })
    }

    pub async fn install_version(
        &mut self,
        name: &str,
        mc_version: &str,
        loader: Option<&str>,
        loader_version: &str,
    ) -> Result<InstallSummary> {
        install_version_inner(self, name, mc_version, loader, loader_version).await
    }

    /// Migrate an instance to another Minecraft (and optionally Fabric loader) version.
    pub async fn migrate(
        &mut self,
        name: &str,
        mc_version: &str,
        loader_version: Option<&str>,
    ) -> Result<InstallSummary> {
        let inst = self.get(name)?;
        if inst.minecraft_version.is_none() {
            return Err(HorizonError::InvalidInput(format!(
                "instance '{name}' has no installed Minecraft version; use `horizon fabric install {mc_version} --instance {name}`"
            )));
        }
        let loader = inst.loader.clone();
        let lv = loader_version.unwrap_or("latest");
        let summary = install_version_inner(self, name, mc_version, loader.as_deref(), lv).await?;
        let _ = self.registry.audit(
            "instance",
            "migrate",
            &json!({"instance": name, "from": inst.minecraft_version, "to": summary.minecraft_version}),
        );
        Ok(summary)
    }

    pub async fn prepare_launch(&mut self, name: &str) -> Result<LaunchPlan> {
        prepare_launch_plan(self, name).await
    }

    pub fn backup(&mut self, name: &str) -> Result<BackupInfo> {
        create_backup(self, name)
    }

    pub fn restore(
        &mut self,
        name: &str,
        backup: &std::path::Path,
        confirm_replace: bool,
    ) -> Result<(InstanceRecord, RestoreReport)> {
        restore_backup(self, name, backup, confirm_replace)
    }

    pub fn clone_instance(&mut self, source: &str, target: &str) -> Result<InstanceRecord> {
        clone_instance(self, source, target)
    }

    pub fn mark_launched(&mut self, name: &str) -> Result<()> {
        let mut inst = self.get(name)?;
        inst.last_launch_at = Some(now_unix());
        inst.updated_at = now_unix();
        self.registry.update_instance(&inst)?;
        self.sync_metadata(&inst)?;
        Ok(())
    }

    pub fn update_settings(
        &mut self,
        name: &str,
        ram_mb: Option<u64>,
        jvm_args: Option<Vec<String>>,
        java_path: Option<Option<String>>,
    ) -> Result<InstanceRecord> {
        let mut inst = self.get(name)?;
        if let Some(ram) = ram_mb {
            if ram < 256 {
                return Err(HorizonError::InvalidInput("RAM must be at least 256 MB".into()));
            }
            inst.ram_mb = ram;
        }
        if let Some(args) = jvm_args {
            inst.jvm_args = args;
        }
        if let Some(jp) = java_path {
            if let Some(p) = &jp {
                if !std::path::Path::new(p).is_file() {
                    return Err(HorizonError::InvalidInput(format!(
                        "java_path does not point to a file: {p}"
                    )));
                }
            }
            inst.java_path = jp;
        }
        inst.updated_at = now_unix();
        self.registry.update_instance(&inst)?;
        self.sync_metadata(&inst)?;
        let _ = self.registry.audit(
            "instance",
            "update_settings",
            &json!({"instance": name, "ram_mb": inst.ram_mb, "jvm_args": inst.jvm_args, "java_path": inst.java_path}),
        );
        Ok(inst)
    }
}

/// Small executor adapter so synchronous code paths (instance create) can run
/// the async install pipeline without requiring the caller to hold a runtime.
pub fn futures_block_on<F: std::future::Future>(fut: F) -> F::Output {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => tokio::task::block_in_place(|| handle.block_on(fut)),
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to build Tokio runtime");
            rt.block_on(fut)
        }
    }
}

#[allow(dead_code)]
pub fn unused_fs() -> Result<()> {
    let _ = fs::metadata(".");
    Ok(())
}
