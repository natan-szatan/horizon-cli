use horizon_core::ids::{ContentItemId, InstanceId, ModItemId, SessionId, StoreId};
use horizon_core::ComponentKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreRecord {
    pub id: StoreId,
    pub kind: ComponentKind,
    pub path: PathBuf,
    pub root_base: PathBuf,
    pub encrypted: bool,
    pub key_id: Option<String>,
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_verified_at: Option<i64>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceRecord {
    pub id: InstanceId,
    pub name: String,
    pub minecraft_version: Option<String>,
    pub loader: Option<String>,
    pub loader_version: Option<String>,
    pub java_major: Option<u32>,
    pub java_path: Option<String>,
    pub ram_mb: u64,
    pub jvm_args: Vec<String>,
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_launch_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentRecord {
    pub id: String,
    pub instance_id: InstanceId,
    pub kind: ComponentKind,
    pub store_id: StoreId,
    pub version: Option<String>,
    pub checksum: Option<String>,
    pub state: String,
    pub metadata: Value,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyRecord {
    pub id: i64,
    pub instance_id: InstanceId,
    pub kind: String,
    pub ref_name: String,
    pub version_req: Option<String>,
    pub resolved_version: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectRecord {
    pub hash: String,
    pub size: u64,
    pub created_at: i64,
    pub verified_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FabricProfileRecord {
    pub mc_version: String,
    pub loader_version: String,
    pub profile_hash: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModItemRecord {
    pub id: ModItemId,
    pub instance_id: InstanceId,
    pub mod_id: String,
    pub version: String,
    pub name: String,
    pub filename: String,
    pub sha256: String,
    pub enabled: bool,
    pub source: String,
    pub project_id: Option<String>,
    pub version_id: Option<String>,
    pub download_url: Option<String>,
    pub depends: Value,
    pub mc_req: Option<String>,
    pub loader_req: Option<String>,
    pub installed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentItemRecord {
    pub id: ContentItemId,
    pub instance_id: InstanceId,
    pub kind: ComponentKind,
    pub name: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    pub metadata: Value,
    pub installed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: SessionId,
    pub instance_id: InstanceId,
    pub pid: Option<i64>,
    pub start_time: Option<i64>,
    pub socket_path: Option<String>,
    pub hlog_path: Option<String>,
    pub mount_path: Option<String>,
    pub mode: Option<String>,
    pub state: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub exit_code: Option<i64>,
    pub supervisor_pid: Option<i64>,
    pub supervisor_starttime: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    pub id: i64,
    pub op: String,
    pub data: Value,
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockRecord {
    pub key: String,
    pub owner: String,
    pub pid: i64,
    pub acquired_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub details: Value,
}
