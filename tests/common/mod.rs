#![allow(dead_code)]
pub mod mock;

use horizon_core::config::{HorizonConfig, HorizonPaths};
use horizon_core::ids::InstanceId;
use horizon_core::time::now_unix;
use horizon_core::ComponentKind;
use horizon_crypto::keystore::KeyStore;
use horizon_registry::{InstanceRecord, Registry, StoreRecord};
use horizon_storage::manager::{component_id, write_instance_descriptor};
use horizon_storage::StorageManager;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub struct TestEnv {
    pub tmp: TempDir,
    pub paths: HorizonPaths,
    pub config: HorizonConfig,
    pub keystore: KeyStore,
    pub registry: Registry,
    pub storage: StorageManager,
}

impl TestEnv {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let paths = HorizonPaths {
            data_dir: root.join("data"),
            config_dir: root.join("config"),
            cache_dir: root.join("cache"),
            state_dir: root.join("state"),
            runtime_dir: root.join("run"),
        };
        paths.ensure_runtime().unwrap();
        let config = HorizonConfig::default();
        let keystore = KeyStore::open(&paths).unwrap();
        let registry = Registry::open(paths.registry_db()).unwrap();
        let storage = StorageManager::new(paths.clone(), config.clone());
        Self {
            tmp,
            paths,
            config,
            keystore,
            registry,
            storage,
        }
    }

    pub fn root(&self) -> &Path {
        self.tmp.path()
    }

    pub fn create_instance(&mut self, name: &str, mc: &str) -> InstanceRecord {
        let id = InstanceId::new();
        let stores = self
            .storage
            .create_instance_stores(
                &mut self.keystore,
                &id,
                name,
                &BTreeMap::new(),
                &BTreeMap::new(),
            )
            .unwrap();
        let now = now_unix();
        let rec = InstanceRecord {
            id: id.clone(),
            name: name.to_string(),
            minecraft_version: Some(mc.to_string()),
            loader: Some("fabric".to_string()),
            loader_version: Some("0.20.1".to_string()),
            java_major: Some(21),
            java_path: None,
            ram_mb: 4096,
            jvm_args: vec![],
            state: "installed".to_string(),
            created_at: now,
            updated_at: now,
            last_launch_at: None,
        };
        let meta = stores.iter().find(|s| s.kind == ComponentKind::Metadata).unwrap();
        write_instance_descriptor(&meta.path, &rec).unwrap();
        let _ = self.storage.refresh_manifest(meta).unwrap();
        self.registry
            .run_tx(|conn| {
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
                        metadata: serde_json::json!({"encrypted": s.encrypted}),
                        updated_at: now,
                    };
                    horizon_registry::db::upsert_component(conn, &comp)?;
                }
                Ok(())
            })
            .unwrap();
        rec
    }

    pub fn stores_of(&self, name: &str) -> Vec<StoreRecord> {
        let inst = self.registry.get_instance_by_name(name).unwrap().unwrap();
        self.registry.list_stores_for_instance(&inst.id).unwrap()
    }

    pub fn store(&self, name: &str, kind: ComponentKind) -> StoreRecord {
        self.stores_of(name)
            .into_iter()
            .find(|s| s.kind == kind)
            .unwrap()
    }

    pub fn open_manager(&self) -> horizon_instances::InstanceManager {
        horizon_instances::InstanceManager::open(self.paths.clone(), self.config.clone()).unwrap()
    }

    pub fn instance(&self, name: &str) -> InstanceRecord {
        self.registry.get_instance_by_name(name).unwrap().unwrap()
    }
}

pub fn read_mounts() -> Vec<(String, String)> {
    let content = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    content
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let a = it.next()?.to_string();
            let b = it.next()?.to_string();
            Some((a, b))
        })
        .collect()
}

pub fn is_mounted_at(path: &Path) -> bool {
    let target = path.to_string_lossy().to_string();
    read_mounts().iter().any(|(_, mp)| *mp == target)
}

pub fn collect_paths(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            out.push(e.path());
        }
    }
    out
}

pub fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, data).unwrap();
}
