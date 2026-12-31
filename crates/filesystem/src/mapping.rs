use horizon_core::error::{HorizonError, Result};
use horizon_core::ids::{InstanceId, StoreId};
use horizon_core::ComponentKind;
use horizon_crypto::keystore::{KeyStore, StoreCrypto};
use horizon_registry::{Registry, StoreRecord};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Mapping of one logical top-level directory to an independent component store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreMount {
    /// Logical name visible to Minecraft (e.g. "mods", "saves", "shaderpacks").
    pub top: String,
    pub store_kind: ComponentKind,
    pub store_id: StoreId,
    pub store_path: PathBuf,
    /// Subdirectory inside the store root ("" = store root).
    pub subdir: String,
    pub backing_root: PathBuf,
    pub encrypted: bool,
    pub key_id: Option<String>,
    /// True for immutable-object stores: files are copy-on-write before modification.
    pub cow: bool,
    /// True when files written through this mount are recorded as observed logs.
    pub observed: bool,
    pub writable: bool,
}

impl StoreMount {
    pub fn new(
        top: &str,
        store: &StoreRecord,
        subdir: &str,
        cow: bool,
        observed: bool,
    ) -> Self {
        let backing_root = if subdir.is_empty() {
            store.path.clone()
        } else {
            store.path.join(subdir)
        };
        Self {
            top: top.to_string(),
            store_kind: store.kind,
            store_id: store.id.clone(),
            store_path: store.path.clone(),
            subdir: subdir.to_string(),
            backing_root,
            encrypted: store.encrypted,
            key_id: store.key_id.clone(),
            cow,
            observed,
            writable: true,
        }
    }
}

/// Complete logical layout of one instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayoutMap {
    pub instance_id: InstanceId,
    pub instance_name: String,
    pub mounts: Vec<StoreMount>,
    /// Generic fallback for every logical path not covered by an explicit mount.
    pub fallback: StoreMount,
    /// Store paths by kind, for verification and synchronization.
    pub store_paths: Vec<(ComponentKind, StoreId, PathBuf, bool, Option<String>)>,
}

/// Result of resolving a logical path onto a physical backing path.
#[derive(Debug, Clone)]
pub struct ResolvedPath {
    pub backing: PathBuf,
    pub store_id: StoreId,
    pub store_kind: ComponentKind,
    pub encrypted: bool,
    pub cow: bool,
    pub observed: bool,
    pub writable: bool,
    pub explicit_top: bool,
}

impl LayoutMap {
    pub fn build(registry: &Registry, instance_name: &str) -> Result<Self> {
        let instance = registry
            .get_instance_by_name(instance_name)?
            .ok_or_else(|| HorizonError::NotFound(format!("instance not found: {instance_name}")))?;
        let stores = registry.list_stores_for_instance(&instance.id)?;
        let by_kind: HashMap<ComponentKind, StoreRecord> = stores
            .iter()
            .cloned()
            .map(|s| (s.kind, s))
            .collect();
        let need = |kind: ComponentKind| -> Result<&StoreRecord> {
            by_kind.get(&kind).ok_or_else(|| {
                HorizonError::Storage(format!(
                    "instance '{}' has no registered store for component {kind}",
                    instance.name
                ))
            })
        };
        for kind in ComponentKind::ALL {
            need(kind)?;
        }
        let mut mounts = Vec::new();
        mounts.push(StoreMount::new("mods", need(ComponentKind::Mods)?, "", false, false));
        mounts.push(StoreMount::new("config", need(ComponentKind::Config)?, "", false, false));
        mounts.push(StoreMount::new(
            "resourcepacks",
            need(ComponentKind::ResourcePacks)?,
            "",
            false,
            false,
        ));
        mounts.push(StoreMount::new(
            "shaderpacks",
            need(ComponentKind::Shaders)?,
            "",
            false,
            false,
        ));
        mounts.push(StoreMount::new("saves", need(ComponentKind::Worlds)?, "", false, false));
        mounts.push(StoreMount::new(
            "libraries",
            need(ComponentKind::Libraries)?,
            "",
            true,
            false,
        ));
        mounts.push(StoreMount::new(
            "assets",
            need(ComponentKind::Assets)?,
            "",
            true,
            false,
        ));
        mounts.push(StoreMount::new(
            "natives",
            need(ComponentKind::Runtime)?,
            "natives",
            false,
            false,
        ));
        mounts.push(StoreMount::new(
            ".fabric",
            need(ComponentKind::Fabric)?,
            "",
            false,
            false,
        ));
        mounts.push(StoreMount::new(
            "fabric",
            need(ComponentKind::Fabric)?,
            "fabric",
            false,
            false,
        ));
        mounts.push(StoreMount::new(
            "logs",
            need(ComponentKind::Logs)?,
            "observed",
            false,
            true,
        ));
        let fallback = StoreMount::new("", need(ComponentKind::Metadata)?, "root", false, false);
        let store_paths = ComponentKind::ALL
            .iter()
            .map(|k| {
                let s = by_kind.get(k).unwrap();
                (s.kind, s.id.clone(), s.path.clone(), s.encrypted, s.key_id.clone())
            })
            .collect();
        Ok(Self {
            instance_id: instance.id,
            instance_name: instance.name,
            mounts,
            fallback,
            store_paths,
        })
    }

    pub fn resolve_cryptos(&self, keystore: &KeyStore) -> Result<HashMap<StoreId, StoreCrypto>> {
        let mut out = HashMap::new();
        let mut collect = |store_id: &StoreId, encrypted: bool, key_id: &Option<String>| -> Result<()> {
            if encrypted {
                let kid = key_id.as_ref().ok_or_else(|| {
                    HorizonError::Crypto(format!("encrypted store {store_id} has no key id"))
                })?;
                let key = keystore.get_key(kid)?;
                out.insert(
                    store_id.clone(),
                    StoreCrypto {
                        key_id: kid.clone(),
                        key,
                    },
                );
            }
            Ok(())
        };
        for m in &self.mounts {
            collect(&m.store_id, m.encrypted, &m.key_id)?;
        }
        collect(&self.fallback.store_id, self.fallback.encrypted, &self.fallback.key_id)?;
        Ok(out)
    }

    /// Mount points must exist on disk; this creates missing standard
    /// directories (never files) if the store itself is present.
    pub fn prepare_backing_dirs(&self) -> Result<()> {
        for p in [&self.fallback.backing_root] {
            fs::create_dir_all(p).map_err(|e| HorizonError::io(p, e))?;
        }
        for m in &self.mounts {
            if m.store_path.is_dir() {
                fs::create_dir_all(&m.backing_root).map_err(|e| HorizonError::io(&m.backing_root, e))?;
            } else {
                return Err(HorizonError::Storage(format!(
                    "store {} ({}) is unavailable: {}",
                    m.store_kind,
                    m.store_id,
                    m.store_path.display()
                )));
            }
        }
        Ok(())
    }

    /// First component of a logical path, validated.
    pub fn first_component(logical: &Path) -> Option<String> {
        match logical.components().next() {
            Some(Component::Normal(s)) => Some(s.to_string_lossy().to_string()),
            _ => None,
        }
    }

    pub fn explicit_mount(&self, top: &str) -> Option<&StoreMount> {
        self.mounts.iter().find(|m| m.top == top)
    }

    /// Resolve a non-empty logical relative path. `.horizon` is hidden at every level.
    pub fn resolve(&self, logical: &Path) -> Option<ResolvedPath> {
        if logical.as_os_str().is_empty() {
            return None;
        }
        for comp in logical.components() {
            match comp {
                Component::Normal(name) => {
                    if name == ".horizon" {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        let top = Self::first_component(logical)?;
        if let Some(m) = self.explicit_mount(&top) {
            let rest = logical.strip_prefix(&top).unwrap_or(Path::new(""));
            let explicit_top = rest.as_os_str().is_empty();
            return Some(ResolvedPath {
                backing: if explicit_top {
                    m.backing_root.clone()
                } else {
                    m.backing_root.join(rest)
                },
                store_id: m.store_id.clone(),
                store_kind: m.store_kind,
                encrypted: m.encrypted,
                cow: m.cow,
                observed: m.observed,
                writable: m.writable,
                explicit_top,
            });
        }
        let fb = &self.fallback;
        Some(ResolvedPath {
            backing: fb.backing_root.join(logical),
            store_id: fb.store_id.clone(),
            store_kind: fb.store_kind,
            encrypted: fb.encrypted,
            cow: fb.cow,
            observed: fb.observed,
            writable: fb.writable,
            explicit_top: false,
        })
    }

    /// Top-level names that are shadowed by explicit mounts (never read from fallback).
    pub fn shadowed_names(&self) -> Vec<String> {
        self.mounts.iter().map(|m| m.top.clone()).collect()
    }

    pub fn mounts_by_kind(&self, kind: ComponentKind) -> Vec<&StoreMount> {
        self.mounts.iter().filter(|m| m.store_kind == kind).collect()
    }
}
