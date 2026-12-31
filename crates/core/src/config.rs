use crate::error::{HorizonError, IoContext, Result};
use crate::fsutil;
use crate::kinds::ComponentKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

/// Filesystem locations owned by HORIZON. Nothing here is a per-instance parent
/// directory: stores live in independent base roots keyed by kind.
#[derive(Debug, Clone)]
pub struct HorizonPaths {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

impl HorizonPaths {
    /// Discover paths. When `HORIZON_HOME` is set all writable state is placed
    /// below that directory (used by tests and portable setups).
    pub fn discover() -> Result<Self> {
        if let Some(home) = env_path("HORIZON_HOME") {
            return Ok(Self {
                data_dir: home.join("data"),
                config_dir: home.join("config"),
                cache_dir: home.join("cache"),
                state_dir: home.join("state"),
                runtime_dir: home.join("run"),
            });
        }
        let home = env_path("HOME").ok_or_else(|| {
            HorizonError::InvalidInput("HOME is not set and HORIZON_HOME is not defined".into())
        })?;
        let data_dir = env_path("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
        let config_dir = env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        let cache_dir = env_path("XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));
        let state_dir = env_path("XDG_STATE_HOME").unwrap_or_else(|| home.join(".local/state"));
        let runtime_dir = env_path("XDG_RUNTIME_DIR")
            .unwrap_or_else(|| PathBuf::from(format!("/tmp/horizon-{}", unsafe { libc::geteuid() })))
            .join("horizon");
        Ok(Self {
            data_dir,
            config_dir,
            cache_dir,
            state_dir,
            runtime_dir,
        })
    }

    pub fn ensure_runtime(&self) -> Result<()> {
        fsutil::ensure_private_dir(&self.runtime_dir)?;
        Ok(())
    }

    pub fn registry_dir(&self) -> PathBuf {
        self.data_dir.join(".horizon-registry")
    }

    pub fn registry_db(&self) -> PathBuf {
        self.registry_dir().join("registry.db")
    }

    pub fn keystore_file(&self) -> PathBuf {
        self.registry_dir().join("keystore.json")
    }

    pub fn master_key_file(&self) -> PathBuf {
        self.registry_dir().join("master.key")
    }

    pub fn registry_lock_file(&self) -> PathBuf {
        self.registry_dir().join("registry.lock")
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("horizon").join("config.json")
    }

    pub fn object_pool_dir(&self) -> PathBuf {
        self.data_dir.join("horizon-dist").join("objects")
    }

    pub fn meta_cache_dir(&self) -> PathBuf {
        self.cache_dir.join("horizon").join("meta")
    }

    pub fn downloads_tmp_dir(&self) -> PathBuf {
        self.cache_dir.join("horizon").join("tmp")
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.runtime_dir.join("sessions")
    }

    pub fn session_socket(&self, session_id: &str) -> PathBuf {
        self.runtime_dir.join("sessions").join(format!("{session_id}.sock"))
    }

    pub fn session_state_dir(&self) -> PathBuf {
        self.state_dir.join("horizon").join("sessions")
    }

    pub fn session_state_file(&self, session_id: &str) -> PathBuf {
        self.session_state_dir().join(format!("{session_id}.json"))
    }

    pub fn vfs_dir(&self) -> PathBuf {
        self.runtime_dir.join("vfs")
    }

    pub fn mount_dir(&self, instance: &str, session: &str) -> PathBuf {
        self.vfs_dir().join("mnt").join(format!("{instance}-{}", &session[..session.len().min(8)]))
    }

    pub fn staging_dir(&self, session: &str) -> PathBuf {
        self.runtime_dir.join("staging").join(session)
    }

    /// Default independent base root for a component kind. Every kind has its
    /// own directory below one of the XDG roots; no directory is shared between
    /// kinds and no per-instance parent directory exists.
    pub fn default_store_root(&self, kind: ComponentKind) -> PathBuf {
        match kind {
            ComponentKind::Mods => self.data_dir.join("horizon-dist/mods"),
            ComponentKind::Config => self.config_dir.join("horizon-stores/config"),
            ComponentKind::ResourcePacks => self.data_dir.join("horizon-dist/resourcepacks"),
            ComponentKind::Shaders => self.data_dir.join("horizon-dist/shaders"),
            ComponentKind::Worlds => self.data_dir.join("horizon-private/worlds"),
            ComponentKind::Libraries => self.cache_dir.join("horizon-dist/libraries"),
            ComponentKind::Assets => self.cache_dir.join("horizon-dist/assets"),
            ComponentKind::Runtime => self.cache_dir.join("horizon-dist/runtime"),
            ComponentKind::Fabric => self.state_dir.join("horizon-dist/fabric"),
            ComponentKind::Metadata => self.state_dir.join("horizon-dist/metadata"),
            ComponentKind::Logs => self.state_dir.join("horizon-private/logs"),
            ComponentKind::Backups => self.data_dir.join("horizon-dist/backups"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HorizonConfig {
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub license: LicenseConfig,
    #[serde(default)]
    pub updates: UpdateConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub vfs: VfsConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub mods: ModsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StorageConfig {
    /// Optional per-kind base root overrides, e.g. `{"worlds": "/mnt/private/worlds"}`.
    #[serde(default)]
    pub roots: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub object_pool: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthConfig {
    /// Microsoft OAuth 2.0 public client id. Never hard-coded; must be supplied
    /// by the operator of the HORIZON distribution.
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub endpoints: Option<AuthEndpointsConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthEndpointsConfig {
    pub authorize_url: String,
    pub token_url: String,
    pub xbl_url: String,
    pub xsts_url: String,
    pub mc_login_url: String,
    pub mc_profile_url: String,
    pub mc_entitlements_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseConfig {
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default = "default_offline_grace_hours")]
    pub offline_grace_hours: u64,
    /// Explicit opt-in for loopback HTTP during local development/tests only.
    #[serde(default)]
    pub allow_insecure_http: bool,
}

impl Default for LicenseConfig {
    fn default() -> Self {
        Self {
            server_url: None,
            public_key: None,
            offline_grace_hours: default_offline_grace_hours(),
            allow_insecure_http: false,
        }
    }
}

fn default_offline_grace_hours() -> u64 {
    72
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateConfig {
    #[serde(default)]
    pub manifest_url: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_hlog_part_bytes")]
    pub max_part_bytes: u64,
    #[serde(default = "default_hlog_max_parts")]
    pub max_parts: u32,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            max_part_bytes: default_hlog_part_bytes(),
            max_parts: default_hlog_max_parts(),
        }
    }
}

fn default_hlog_part_bytes() -> u64 {
    64 * 1024 * 1024
}
fn default_hlog_max_parts() -> u32 {
    16
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsConfig {
    /// `auto` (FUSE with explicit compatibility fallback), `fuse` or `compat`.
    #[serde(default = "default_vfs_mode")]
    pub mode: String,
}

impl Default for VfsConfig {
    fn default() -> Self {
        Self {
            mode: default_vfs_mode(),
        }
    }
}

fn default_vfs_mode() -> String {
    "auto".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default = "default_retries")]
    pub retries: u32,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_concurrency")]
    pub max_download_concurrency: usize,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            retries: default_retries(),
            timeout_secs: default_timeout_secs(),
            max_download_concurrency: default_concurrency(),
        }
    }
}

fn default_retries() -> u32 {
    3
}
fn default_timeout_secs() -> u64 {
    60
}
fn default_concurrency() -> usize {
    4
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ModsConfig {
    #[serde(default)]
    pub curseforge_api_key: Option<String>,
}

impl HorizonConfig {
    pub fn load(paths: &HorizonPaths) -> Result<Self> {
        let file = paths.config_file();
        if !file.exists() {
            return Ok(Self::default());
        }
        let data = std::fs::read(&file).ctx(&file)?;
        serde_json::from_slice(&data)
            .map_err(|e| HorizonError::InvalidInput(format!("invalid config {}: {e}", file.display())))
    }

    pub fn save(&self, paths: &HorizonPaths) -> Result<()> {
        fsutil::atomic_write_json(paths.config_file(), self)
    }

    pub fn store_root(&self, paths: &HorizonPaths, kind: ComponentKind) -> PathBuf {
        if let Some(p) = self.storage.roots.get(kind.as_str()) {
            return p.clone();
        }
        paths.default_store_root(kind)
    }

    pub fn object_pool(&self, paths: &HorizonPaths) -> PathBuf {
        self.storage
            .object_pool
            .clone()
            .unwrap_or_else(|| paths.object_pool_dir())
    }
}

/// Dotted-key access to configuration values (`horizon config get storage.roots`).
pub fn config_get(config: &HorizonConfig, key: &str) -> Result<serde_json::Value> {
    let value = serde_json::to_value(config)?;
    let mut cur = &value;
    for part in key.split('.').filter(|s| !s.is_empty()) {
        match cur.get(part) {
            Some(v) => cur = v,
            None => return Err(HorizonError::NotFound(format!("config key not found: {key}"))),
        }
    }
    Ok(cur.clone())
}

/// Set a dotted key. Values are parsed as JSON when possible, otherwise treated as strings.
pub fn config_set(config: &mut HorizonConfig, key: &str, raw_value: &str) -> Result<()> {
    let mut value = serde_json::to_value(&*config)?;
    let parts: Vec<&str> = key.split('.').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(HorizonError::InvalidInput("empty config key".into()));
    }
    let parsed: serde_json::Value = serde_json::from_str(raw_value)
        .unwrap_or_else(|_| serde_json::Value::String(raw_value.to_string()));
    let (last, parents) = parts.split_last().unwrap();
    let mut cur = &mut value;
    for part in parents {
        let obj = cur.as_object_mut().ok_or_else(|| {
            HorizonError::InvalidInput(format!("config path segment is not an object: {part}"))
        })?;
        cur = obj
            .entry(part.to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    }
    let obj = cur
        .as_object_mut()
        .ok_or_else(|| HorizonError::InvalidInput("config path is not an object".into()))?;
    obj.insert(last.to_string(), parsed);
    let new_config: HorizonConfig = serde_json::from_value(value)
        .map_err(|e| HorizonError::InvalidInput(format!("config value rejected: {e}")))?;
    *config = new_config;
    Ok(())
}

/// Validate that `path` is not the same as or nested inside another store root
/// in a way that would create a per-instance parent containing several kinds.
pub fn roots_conflict(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}
