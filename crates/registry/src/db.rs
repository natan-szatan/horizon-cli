use crate::models::*;
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::ids::{ContentItemId, InstanceId, ModItemId, SessionId, StoreId};
use horizon_core::time::now_unix;
use horizon_core::ComponentKind;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const SCHEMA_VERSION: i64 = 1;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS stores (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    root_base TEXT NOT NULL,
    encrypted INTEGER NOT NULL,
    key_id TEXT,
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_verified_at INTEGER,
    note TEXT
);
CREATE TABLE IF NOT EXISTS instances (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    minecraft_version TEXT,
    loader TEXT,
    loader_version TEXT,
    java_major INTEGER,
    java_path TEXT,
    ram_mb INTEGER NOT NULL,
    jvm_args TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_launch_at INTEGER
);
CREATE TABLE IF NOT EXISTS components (
    id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    store_id TEXT REFERENCES stores(id),
    version TEXT,
    checksum TEXT,
    state TEXT NOT NULL,
    metadata TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(instance_id, kind)
);
CREATE TABLE IF NOT EXISTS dependencies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    instance_id TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    ref_name TEXT NOT NULL,
    version_req TEXT,
    resolved_version TEXT,
    source TEXT,
    UNIQUE(instance_id, kind, ref_name)
);
CREATE TABLE IF NOT EXISTS objects (
    hash TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    verified_at INTEGER
);
CREATE TABLE IF NOT EXISTS fabric_profiles (
    mc_version TEXT NOT NULL,
    loader_version TEXT NOT NULL,
    profile_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (mc_version, loader_version)
);
CREATE TABLE IF NOT EXISTS mod_items (
    id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
    mod_id TEXT NOT NULL,
    version TEXT NOT NULL,
    name TEXT NOT NULL,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    source TEXT NOT NULL,
    project_id TEXT,
    version_id TEXT,
    download_url TEXT,
    depends TEXT NOT NULL,
    mc_req TEXT,
    loader_req TEXT,
    installed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS content_items (
    id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    metadata TEXT NOT NULL,
    installed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL,
    pid INTEGER,
    start_time INTEGER,
    socket_path TEXT,
    hlog_path TEXT,
    mount_path TEXT,
    mode TEXT,
    state TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at INTEGER,
    exit_code INTEGER,
    supervisor_pid INTEGER,
    supervisor_starttime INTEGER
);
CREATE TABLE IF NOT EXISTS locks (
    key TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    pid INTEGER NOT NULL,
    acquired_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS journal (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    op TEXT NOT NULL,
    data TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_components_instance ON components(instance_id);
CREATE INDEX IF NOT EXISTS idx_mod_items_instance ON mod_items(instance_id);
CREATE INDEX IF NOT EXISTS idx_content_items_instance ON content_items(instance_id);
CREATE INDEX IF NOT EXISTS idx_sessions_instance ON sessions(instance_id);
"#;

fn to_core(e: rusqlite::Error) -> HorizonError {
    HorizonError::Registry(format!("SQLite error: {e}"))
}

pub fn parse_kind(s: &str) -> Result<ComponentKind> {
    s.parse()
}

fn kind_str(k: ComponentKind) -> &'static str {
    k.as_str()
}

fn row_to_store(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoreRecord> {
    let kind_raw: String = row.get(1)?;
    let path_raw: String = row.get(2)?;
    let base_raw: String = row.get(3)?;
    Ok(StoreRecord {
        id: StoreId(row.get(0)?),
        kind: kind_raw.parse().unwrap_or(ComponentKind::Metadata),
        path: PathBuf::from(path_raw),
        root_base: PathBuf::from(base_raw),
        encrypted: row.get::<_, i64>(4)? != 0,
        key_id: row.get(5)?,
        state: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
        last_verified_at: row.get(9)?,
        note: row.get(10)?,
    })
}

fn row_to_instance(row: &rusqlite::Row<'_>) -> rusqlite::Result<InstanceRecord> {
    let jvm_args_raw: String = row.get(8)?;
    Ok(InstanceRecord {
        id: InstanceId(row.get(0)?),
        name: row.get(1)?,
        minecraft_version: row.get(2)?,
        loader: row.get(3)?,
        loader_version: row.get(4)?,
        java_major: row.get::<_, Option<i64>>(5)?.map(|v| v as u32),
        java_path: row.get(6)?,
        ram_mb: row.get::<_, i64>(7)?.max(0) as u64,
        jvm_args: serde_json::from_str(&jvm_args_raw).unwrap_or_default(),
        state: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
        last_launch_at: row.get(12)?,
    })
}

/// Registry backed by SQLite in WAL mode with full ACID transactions.
pub struct Registry {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Registry {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ctx(parent)?;
        }
        let conn = Connection::open(&path).map_err(to_core)?;
        conn.busy_timeout(Duration::from_millis(10_000)).map_err(to_core)?;
        let _mode: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .map_err(to_core)?;
        conn.pragma_update(None, "synchronous", "FULL").map_err(to_core)?;
        conn.pragma_update(None, "foreign_keys", "ON").map_err(to_core)?;
        conn.pragma_update(None, "temp_store", "MEMORY").map_err(to_core)?;
        conn.execute_batch(SCHEMA_SQL).map_err(to_core)?;
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(to_core)?;
        if version == 0 {
            conn.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(to_core)?;
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?1)",
                params![SCHEMA_VERSION.to_string()],
            )
            .map_err(to_core)?;
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES('created_at', ?1)",
                params![now_unix()],
            )
            .map_err(to_core)?;
        } else if version > SCHEMA_VERSION {
            return Err(HorizonError::Registry(format!(
                "registry schema version {version} is newer than supported {SCHEMA_VERSION}"
            )));
        }
        Ok(Self {
            conn: Mutex::new(conn),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Execute `f` inside an IMMEDIATE transaction. All changes commit together
    /// or roll back together on error.
    pub fn run_tx<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut guard = self.lock();
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(to_core)?;
        let out = f(&tx)?;
        tx.commit().map_err(to_core)?;
        Ok(out)
    }

    pub fn query<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let guard = self.lock();
        f(&guard)
    }

    // ---------- meta ----------
    pub fn meta_get(&self, key: &str) -> Result<Option<String>> {
        let guard = self.lock();
        guard
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0))
            .optional()
            .map_err(to_core)
    }

    // ---------- stores ----------
    pub fn upsert_store(&self, rec: &StoreRecord) -> Result<()> {
        self.run_tx(|c| upsert_store(c, rec))
    }

    pub fn get_store(&self, id: &StoreId) -> Result<Option<StoreRecord>> {
        let guard = self.lock();
        get_store(&guard, id)
    }

    pub fn list_stores(&self) -> Result<Vec<StoreRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT id, kind, path, root_base, encrypted, key_id, state, created_at, updated_at, last_verified_at, note FROM stores ORDER BY kind, created_at")
            .map_err(to_core)?;
        let rows = stmt
            .query_map([], |row| row_to_store(row))
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    pub fn list_stores_for_instance(&self, instance_id: &InstanceId) -> Result<Vec<StoreRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare(
                "SELECT s.id, s.kind, s.path, s.root_base, s.encrypted, s.key_id, s.state, s.created_at, s.updated_at, s.last_verified_at, s.note
                 FROM stores s JOIN components c ON c.store_id = s.id
                 WHERE c.instance_id = ?1 ORDER BY c.kind",
            )
            .map_err(to_core)?;
        let rows = stmt
            .query_map(params![instance_id.as_str()], |row| row_to_store(row))
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    pub fn set_store_state(&self, id: &StoreId, state: &str) -> Result<()> {
        let guard = self.lock();
        guard
            .execute(
                "UPDATE stores SET state = ?1, updated_at = ?2 WHERE id = ?3",
                params![state, now_unix(), id.as_str()],
            )
            .map_err(to_core)?;
        Ok(())
    }

    pub fn set_store_verified(&self, id: &StoreId, state: &str) -> Result<()> {
        let now = now_unix();
        let guard = self.lock();
        guard
            .execute(
                "UPDATE stores SET state = ?1, last_verified_at = ?2, updated_at = ?2 WHERE id = ?3",
                params![state, now, id.as_str()],
            )
            .map_err(to_core)?;
        Ok(())
    }

    pub fn update_store_path(&self, id: &StoreId, new_path: &Path, new_base: &Path) -> Result<()> {
        let guard = self.lock();
        guard
            .execute(
                "UPDATE stores SET path = ?1, root_base = ?2, state = 'online', updated_at = ?3 WHERE id = ?4",
                params![
                    new_path.to_string_lossy().to_string(),
                    new_base.to_string_lossy().to_string(),
                    now_unix(),
                    id.as_str()
                ],
            )
            .map_err(to_core)?;
        Ok(())
    }

    // ---------- instances ----------
    pub fn insert_instance(&self, rec: &InstanceRecord) -> Result<()> {
        self.run_tx(|c| insert_instance(c, rec))
    }

    pub fn update_instance(&self, rec: &InstanceRecord) -> Result<()> {
        self.run_tx(|c| update_instance(c, rec))
    }

    pub fn get_instance_by_name(&self, name: &str) -> Result<Option<InstanceRecord>> {
        let guard = self.lock();
        get_instance_by_name(&guard, name)
    }

    pub fn get_instance(&self, id: &InstanceId) -> Result<Option<InstanceRecord>> {
        let guard = self.lock();
        get_instance(&guard, id)
    }

    pub fn list_instances(&self) -> Result<Vec<InstanceRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT id, name, minecraft_version, loader, loader_version, java_major, java_path, ram_mb, jvm_args, state, created_at, updated_at, last_launch_at FROM instances ORDER BY name")
            .map_err(to_core)?;
        let rows = stmt
            .query_map([], |row| row_to_instance(row))
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    /// Remove an instance and all dependent rows. Returns the store records that
    /// were attached so the caller can delete their directories.
    pub fn delete_instance_rows(&self, id: &InstanceId) -> Result<Vec<StoreRecord>> {
        self.run_tx(|c| delete_instance_tx(c, id))
    }

    // ---------- components ----------
    pub fn upsert_component(&self, rec: &ComponentRecord) -> Result<()> {
        self.run_tx(|c| upsert_component(c, rec))
    }

    pub fn list_components(&self, instance_id: &InstanceId) -> Result<Vec<ComponentRecord>> {
        let guard = self.lock();
        list_components(&guard, instance_id)
    }

    // ---------- dependencies ----------
    pub fn replace_dependencies(&self, instance_id: &InstanceId, deps: &[DependencyRecord]) -> Result<()> {
        self.run_tx(|c| replace_dependencies(c, instance_id, deps))
    }

    pub fn list_dependencies(&self, instance_id: &InstanceId) -> Result<Vec<DependencyRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT id, instance_id, kind, ref_name, version_req, resolved_version, source FROM dependencies WHERE instance_id = ?1 ORDER BY kind, ref_name")
            .map_err(to_core)?;
        let rows = stmt
            .query_map(params![instance_id.as_str()], |row| {
                Ok(DependencyRecord {
                    id: row.get(0)?,
                    instance_id: InstanceId(row.get(1)?),
                    kind: row.get(2)?,
                    ref_name: row.get(3)?,
                    version_req: row.get(4)?,
                    resolved_version: row.get(5)?,
                    source: row.get(6)?,
                })
            })
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    // ---------- objects ----------
    pub fn upsert_object(&self, rec: &ObjectRecord) -> Result<()> {
        let guard = self.lock();
        guard
            .execute(
                "INSERT INTO objects(hash, size, created_at, verified_at) VALUES(?1, ?2, ?3, ?4)
                 ON CONFLICT(hash) DO UPDATE SET size = excluded.size, verified_at = excluded.verified_at",
                params![rec.hash, rec.size as i64, rec.created_at, rec.verified_at],
            )
            .map_err(to_core)?;
        Ok(())
    }

    pub fn get_object(&self, hash: &str) -> Result<Option<ObjectRecord>> {
        let guard = self.lock();
        guard
            .query_row(
                "SELECT hash, size, created_at, verified_at FROM objects WHERE hash = ?1",
                params![hash],
                |r| {
                    Ok(ObjectRecord {
                        hash: r.get(0)?,
                        size: r.get::<_, i64>(1)?.max(0) as u64,
                        created_at: r.get(2)?,
                        verified_at: r.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(to_core)
    }

    pub fn list_objects(&self) -> Result<Vec<ObjectRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT hash, size, created_at, verified_at FROM objects ORDER BY hash")
            .map_err(to_core)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ObjectRecord {
                    hash: r.get(0)?,
                    size: r.get::<_, i64>(1)?.max(0) as u64,
                    created_at: r.get(2)?,
                    verified_at: r.get(3)?,
                })
            })
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    pub fn delete_object(&self, hash: &str) -> Result<()> {
        let guard = self.lock();
        guard
            .execute("DELETE FROM objects WHERE hash = ?1", params![hash])
            .map_err(to_core)?;
        Ok(())
    }

    // ---------- fabric profiles ----------
    pub fn upsert_fabric_profile(&self, rec: &FabricProfileRecord) -> Result<()> {
        let guard = self.lock();
        guard
            .execute(
                "INSERT INTO fabric_profiles(mc_version, loader_version, profile_hash, created_at) VALUES(?1, ?2, ?3, ?4)
                 ON CONFLICT(mc_version, loader_version) DO UPDATE SET profile_hash = excluded.profile_hash, created_at = excluded.created_at",
                params![rec.mc_version, rec.loader_version, rec.profile_hash, rec.created_at],
            )
            .map_err(to_core)?;
        Ok(())
    }

    pub fn get_fabric_profile(&self, mc: &str, loader: &str) -> Result<Option<FabricProfileRecord>> {
        let guard = self.lock();
        guard
            .query_row(
                "SELECT mc_version, loader_version, profile_hash, created_at FROM fabric_profiles WHERE mc_version = ?1 AND loader_version = ?2",
                params![mc, loader],
                |r| {
                    Ok(FabricProfileRecord {
                        mc_version: r.get(0)?,
                        loader_version: r.get(1)?,
                        profile_hash: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(to_core)
    }

    pub fn list_fabric_profiles(&self) -> Result<Vec<FabricProfileRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT mc_version, loader_version, profile_hash, created_at FROM fabric_profiles ORDER BY mc_version, loader_version")
            .map_err(to_core)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(FabricProfileRecord {
                    mc_version: r.get(0)?,
                    loader_version: r.get(1)?,
                    profile_hash: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    // ---------- mod items ----------
    pub fn insert_mod_item(&self, rec: &ModItemRecord) -> Result<()> {
        self.run_tx(|c| insert_mod_item(c, rec))
    }

    pub fn list_mod_items(&self, instance_id: &InstanceId) -> Result<Vec<ModItemRecord>> {
        let guard = self.lock();
        list_mod_items(&guard, instance_id)
    }

    pub fn delete_mod_item(&self, id: &ModItemId) -> Result<()> {
        let guard = self.lock();
        guard
            .execute("DELETE FROM mod_items WHERE id = ?1", params![id.as_str()])
            .map_err(to_core)?;
        Ok(())
    }

    pub fn set_mod_item_enabled(&self, id: &ModItemId, enabled: bool) -> Result<()> {
        let guard = self.lock();
        guard
            .execute(
                "UPDATE mod_items SET enabled = ?1 WHERE id = ?2",
                params![enabled as i64, id.as_str()],
            )
            .map_err(to_core)?;
        Ok(())
    }

    pub fn update_mod_item(&self, rec: &ModItemRecord) -> Result<()> {
        let guard = self.lock();
        guard
            .execute(
                "UPDATE mod_items SET version=?1, name=?2, filename=?3, sha256=?4, enabled=?5, source=?6, project_id=?7, version_id=?8, download_url=?9, depends=?10, mc_req=?11, loader_req=?12, installed_at=?13 WHERE id=?14",
                params![
                    rec.version,
                    rec.name,
                    rec.filename,
                    rec.sha256,
                    rec.enabled as i64,
                    rec.source,
                    rec.project_id,
                    rec.version_id,
                    rec.download_url,
                    serde_json::to_string(&rec.depends)?,
                    rec.mc_req,
                    rec.loader_req,
                    rec.installed_at,
                    rec.id.as_str()
                ],
            )
            .map_err(to_core)?;
        Ok(())
    }

    // ---------- content items ----------
    pub fn insert_content_item(&self, rec: &ContentItemRecord) -> Result<()> {
        self.run_tx(|c| insert_content_item(c, rec))
    }

    pub fn list_content_items(&self, instance_id: &InstanceId, kind: ComponentKind) -> Result<Vec<ContentItemRecord>> {
        let guard = self.lock();
        list_content_items(&guard, instance_id, kind)
    }

    pub fn list_all_content_items(&self, instance_id: &InstanceId) -> Result<Vec<ContentItemRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT id, instance_id, kind, name, filename, sha256, size, metadata, installed_at FROM content_items WHERE instance_id = ?1 ORDER BY kind, name")
            .map_err(to_core)?;
        let rows = stmt
            .query_map(params![instance_id.as_str()], row_to_content)
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    pub fn delete_content_item(&self, id: &ContentItemId) -> Result<()> {
        let guard = self.lock();
        guard
            .execute("DELETE FROM content_items WHERE id = ?1", params![id.as_str()])
            .map_err(to_core)?;
        Ok(())
    }

    // ---------- sessions ----------
    pub fn upsert_session(&self, rec: &SessionRecord) -> Result<()> {
        let guard = self.lock();
        guard
            .execute(
                "INSERT INTO sessions(id, instance_id, pid, start_time, socket_path, hlog_path, mount_path, mode, state, started_at, ended_at, exit_code, supervisor_pid, supervisor_starttime)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
                 ON CONFLICT(id) DO UPDATE SET pid=excluded.pid, start_time=excluded.start_time, socket_path=excluded.socket_path, hlog_path=excluded.hlog_path, mount_path=excluded.mount_path, mode=excluded.mode, state=excluded.state, ended_at=excluded.ended_at, exit_code=excluded.exit_code, supervisor_pid=excluded.supervisor_pid, supervisor_starttime=excluded.supervisor_starttime",
                params![
                    rec.id.as_str(),
                    rec.instance_id.as_str(),
                    rec.pid,
                    rec.start_time,
                    rec.socket_path,
                    rec.hlog_path,
                    rec.mount_path,
                    rec.mode,
                    rec.state,
                    rec.started_at,
                    rec.ended_at,
                    rec.exit_code,
                    rec.supervisor_pid,
                    rec.supervisor_starttime
                ],
            )
            .map_err(to_core)?;
        Ok(())
    }

    pub fn get_session(&self, id: &SessionId) -> Result<Option<SessionRecord>> {
        let guard = self.lock();
        guard
            .query_row(
                "SELECT id, instance_id, pid, start_time, socket_path, hlog_path, mount_path, mode, state, started_at, ended_at, exit_code, supervisor_pid, supervisor_starttime FROM sessions WHERE id = ?1",
                params![id.as_str()],
                row_to_session,
            )
            .optional()
            .map_err(to_core)
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT id, instance_id, pid, start_time, socket_path, hlog_path, mount_path, mode, state, started_at, ended_at, exit_code, supervisor_pid, supervisor_starttime FROM sessions ORDER BY started_at DESC")
            .map_err(to_core)?;
        let rows = stmt
            .query_map([], row_to_session)
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    // ---------- locks ----------
    /// Acquire a logical operation lock with lease semantics. Expired locks or
    /// locks held by dead processes are reclaimed automatically.
    pub fn lock_acquire(&self, key: &str, owner: &str, ttl_secs: i64) -> Result<()> {
        let now = now_unix();
        let pid = std::process::id() as i64;
        self.run_tx(|c| {
            if let Some(existing) = get_lock(c, key)? {
                let live = existing.expires_at > now && pid_alive(existing.pid as i32);
                if live && existing.owner != owner {
                    return Err(HorizonError::Locked(format!(
                        "operation lock '{key}' is held by {} (pid {}) until {}",
                        existing.owner, existing.pid, existing.expires_at
                    )));
                }
                c.execute("DELETE FROM locks WHERE key = ?1", params![key])
                    .map_err(to_core)?;
            }
            c.execute(
                "INSERT INTO locks(key, owner, pid, acquired_at, expires_at) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![key, owner, pid, now, now + ttl_secs],
            )
            .map_err(to_core)?;
            Ok(())
        })
    }

    pub fn lock_release(&self, key: &str, owner: &str) -> Result<()> {
        let guard = self.lock();
        guard
            .execute(
                "DELETE FROM locks WHERE key = ?1 AND owner = ?2",
                params![key, owner],
            )
            .map_err(to_core)?;
        Ok(())
    }

    pub fn locks_cleanup(&self) -> Result<usize> {
        let now = now_unix();
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT key, pid, expires_at FROM locks")
            .map_err(to_core)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        drop(stmt);
        let mut removed = 0;
        for (key, pid, expires_at) in rows {
            if expires_at <= now || !pid_alive(pid as i32) {
                guard
                    .execute("DELETE FROM locks WHERE key = ?1", params![key])
                    .map_err(to_core)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub fn list_locks(&self) -> Result<Vec<LockRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT key, owner, pid, acquired_at, expires_at FROM locks ORDER BY key")
            .map_err(to_core)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LockRecord {
                    key: r.get(0)?,
                    owner: r.get(1)?,
                    pid: r.get(2)?,
                    acquired_at: r.get(3)?,
                    expires_at: r.get(4)?,
                })
            })
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    // ---------- journal ----------
    pub fn journal_add(&self, op: &str, data: &Value) -> Result<i64> {
        let now = now_unix();
        let guard = self.lock();
        guard
            .execute(
                "INSERT INTO journal(op, data, state, created_at, updated_at) VALUES(?1, ?2, 'pending', ?3, ?3)",
                params![op, serde_json::to_string(data)?, now],
            )
            .map_err(to_core)?;
        Ok(guard.last_insert_rowid())
    }

    pub fn journal_update(&self, id: i64, state: &str, data: Option<&Value>) -> Result<()> {
        let guard = self.lock();
        match data {
            Some(d) => guard
                .execute(
                    "UPDATE journal SET state = ?1, data = ?2, updated_at = ?3 WHERE id = ?4",
                    params![state, serde_json::to_string(d)?, now_unix(), id],
                )
                .map_err(to_core)?,
            None => guard
                .execute(
                    "UPDATE journal SET state = ?1, updated_at = ?2 WHERE id = ?3",
                    params![state, now_unix(), id],
                )
                .map_err(to_core)?,
        };
        Ok(())
    }

    pub fn journal_delete(&self, id: i64) -> Result<()> {
        let guard = self.lock();
        guard
            .execute("DELETE FROM journal WHERE id = ?1", params![id])
            .map_err(to_core)?;
        Ok(())
    }

    pub fn journal_list(&self) -> Result<Vec<JournalEntry>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT id, op, data, state, created_at, updated_at FROM journal ORDER BY id")
            .map_err(to_core)?;
        let rows = stmt
            .query_map([], |r| {
                let data_raw: String = r.get(2)?;
                Ok(JournalEntry {
                    id: r.get(0)?,
                    op: r.get(1)?,
                    data: serde_json::from_str(&data_raw).unwrap_or(Value::Null),
                    state: r.get(3)?,
                    created_at: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            })
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    // ---------- audit ----------
    pub fn audit(&self, actor: &str, action: &str, details: &Value) -> Result<()> {
        let guard = self.lock();
        guard
            .execute(
                "INSERT INTO audit(ts, actor, action, details) VALUES(?1, ?2, ?3, ?4)",
                params![now_unix(), actor, action, serde_json::to_string(details)?],
            )
            .map_err(to_core)?;
        Ok(())
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT id, ts, actor, action, details FROM audit ORDER BY id DESC LIMIT ?1")
            .map_err(to_core)?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                let details_raw: String = r.get(4)?;
                Ok(AuditRecord {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    details: serde_json::from_str(&details_raw).unwrap_or(Value::Null),
                })
            })
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        Ok(rows)
    }

    // ---------- maintenance ----------
    pub fn checkpoint(&self) -> Result<()> {
        let guard = self.lock();
        guard
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .map_err(to_core)?;
        Ok(())
    }

    pub fn integrity_check(&self) -> Result<Vec<String>> {
        let guard = self.lock();
        let mut stmt = guard
            .prepare("PRAGMA integrity_check")
            .map_err(to_core)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        let mut fk = guard
            .prepare("PRAGMA foreign_key_check")
            .map_err(to_core)?;
        let fk_rows = fk
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(to_core)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(to_core)?;
        let mut out = rows;
        for f in fk_rows {
            out.push(format!("foreign key violation: {f}"));
        }
        Ok(out)
    }

    pub fn vacuum_into(&self, dest: &Path) -> Result<()> {
        let guard = self.lock();
        let dest_str = dest.to_string_lossy().replace('\'', "''");
        guard
            .execute_batch(&format!("VACUUM INTO '{dest_str}'"))
            .map_err(to_core)?;
        Ok(())
    }
}

fn pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EPERM))
}

fn get_lock(conn: &Connection, key: &str) -> Result<Option<LockRecord>> {
    conn.query_row(
        "SELECT key, owner, pid, acquired_at, expires_at FROM locks WHERE key = ?1",
        params![key],
        |r| {
            Ok(LockRecord {
                key: r.get(0)?,
                owner: r.get(1)?,
                pid: r.get(2)?,
                acquired_at: r.get(3)?,
                expires_at: r.get(4)?,
            })
        },
    )
    .optional()
    .map_err(to_core)
}

// ======================= transaction-level helpers =======================

pub fn upsert_store(conn: &Connection, rec: &StoreRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO stores(id, kind, path, root_base, encrypted, key_id, state, created_at, updated_at, last_verified_at, note)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
         ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, path=excluded.path, root_base=excluded.root_base, encrypted=excluded.encrypted, key_id=excluded.key_id, state=excluded.state, updated_at=excluded.updated_at, last_verified_at=excluded.last_verified_at, note=excluded.note",
        params![
            rec.id.as_str(),
            kind_str(rec.kind),
            rec.path.to_string_lossy().to_string(),
            rec.root_base.to_string_lossy().to_string(),
            rec.encrypted as i64,
            rec.key_id,
            rec.state,
            rec.created_at,
            rec.updated_at,
            rec.last_verified_at,
            rec.note
        ],
    )
    .map_err(to_core)?;
    Ok(())
}

pub fn get_store(conn: &Connection, id: &StoreId) -> Result<Option<StoreRecord>> {
    conn.query_row(
        "SELECT id, kind, path, root_base, encrypted, key_id, state, created_at, updated_at, last_verified_at, note FROM stores WHERE id = ?1",
        params![id.as_str()],
        row_to_store,
    )
    .optional()
    .map_err(to_core)
}

pub fn list_stores_for_instance_conn(conn: &Connection, instance_id: &InstanceId) -> Result<Vec<StoreRecord>> {
    let mut stmt = conn
        .prepare(
            "SELECT s.id, s.kind, s.path, s.root_base, s.encrypted, s.key_id, s.state, s.created_at, s.updated_at, s.last_verified_at, s.note
             FROM stores s JOIN components c ON c.store_id = s.id
             WHERE c.instance_id = ?1 ORDER BY c.kind",
        )
        .map_err(to_core)?;
    let rows = stmt
        .query_map(params![instance_id.as_str()], |row| row_to_store(row))
        .map_err(to_core)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(to_core)?;
    Ok(rows)
}

pub fn insert_instance(conn: &Connection, rec: &InstanceRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO instances(id, name, minecraft_version, loader, loader_version, java_major, java_path, ram_mb, jvm_args, state, created_at, updated_at, last_launch_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![
            rec.id.as_str(),
            rec.name,
            rec.minecraft_version,
            rec.loader,
            rec.loader_version,
            rec.java_major.map(|v| v as i64),
            rec.java_path,
            rec.ram_mb as i64,
            serde_json::to_string(&rec.jvm_args)?,
            rec.state,
            rec.created_at,
            rec.updated_at,
            rec.last_launch_at
        ],
    )
    .map_err(to_core)?;
    Ok(())
}

pub fn update_instance(conn: &Connection, rec: &InstanceRecord) -> Result<()> {
    conn.execute(
        "UPDATE instances SET name=?1, minecraft_version=?2, loader=?3, loader_version=?4, java_major=?5, java_path=?6, ram_mb=?7, jvm_args=?8, state=?9, updated_at=?10, last_launch_at=?11 WHERE id=?12",
        params![
            rec.name,
            rec.minecraft_version,
            rec.loader,
            rec.loader_version,
            rec.java_major.map(|v| v as i64),
            rec.java_path,
            rec.ram_mb as i64,
            serde_json::to_string(&rec.jvm_args)?,
            rec.state,
            rec.updated_at,
            rec.last_launch_at,
            rec.id.as_str()
        ],
    )
    .map_err(to_core)?;
    Ok(())
}

pub fn get_instance_by_name(conn: &Connection, name: &str) -> Result<Option<InstanceRecord>> {
    conn.query_row(
        "SELECT id, name, minecraft_version, loader, loader_version, java_major, java_path, ram_mb, jvm_args, state, created_at, updated_at, last_launch_at FROM instances WHERE name = ?1",
        params![name],
        row_to_instance,
    )
    .optional()
    .map_err(to_core)
}

pub fn get_instance(conn: &Connection, id: &InstanceId) -> Result<Option<InstanceRecord>> {
    conn.query_row(
        "SELECT id, name, minecraft_version, loader, loader_version, java_major, java_path, ram_mb, jvm_args, state, created_at, updated_at, last_launch_at FROM instances WHERE id = ?1",
        params![id.as_str()],
        row_to_instance,
    )
    .optional()
    .map_err(to_core)
}

pub fn upsert_component(conn: &Connection, rec: &ComponentRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO components(id, instance_id, kind, store_id, version, checksum, state, metadata, updated_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(instance_id, kind) DO UPDATE SET store_id=excluded.store_id, version=excluded.version, checksum=excluded.checksum, state=excluded.state, metadata=excluded.metadata, updated_at=excluded.updated_at",
        params![
            rec.id,
            rec.instance_id.as_str(),
            kind_str(rec.kind),
            rec.store_id.as_str(),
            rec.version,
            rec.checksum,
            rec.state,
            serde_json::to_string(&rec.metadata)?,
            rec.updated_at
        ],
    )
    .map_err(to_core)?;
    Ok(())
}

pub fn list_components(conn: &Connection, instance_id: &InstanceId) -> Result<Vec<ComponentRecord>> {
    let mut stmt = conn
        .prepare("SELECT id, instance_id, kind, store_id, version, checksum, state, metadata, updated_at FROM components WHERE instance_id = ?1 ORDER BY kind")
        .map_err(to_core)?;
    let rows = stmt
        .query_map(params![instance_id.as_str()], |r| {
            let kind_raw: String = r.get(2)?;
            let meta_raw: String = r.get(7)?;
            Ok(ComponentRecord {
                id: r.get(0)?,
                instance_id: InstanceId(r.get(1)?),
                kind: kind_raw.parse().unwrap_or(ComponentKind::Metadata),
                store_id: StoreId(r.get(3)?),
                version: r.get(4)?,
                checksum: r.get(5)?,
                state: r.get(6)?,
                metadata: serde_json::from_str(&meta_raw).unwrap_or(Value::Null),
                updated_at: r.get(8)?,
            })
        })
        .map_err(to_core)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(to_core)?;
    Ok(rows)
}

pub fn replace_dependencies(conn: &Connection, instance_id: &InstanceId, deps: &[DependencyRecord]) -> Result<()> {
    conn.execute(
        "DELETE FROM dependencies WHERE instance_id = ?1",
        params![instance_id.as_str()],
    )
    .map_err(to_core)?;
    for d in deps {
        conn.execute(
            "INSERT INTO dependencies(instance_id, kind, ref_name, version_req, resolved_version, source) VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                instance_id.as_str(),
                d.kind,
                d.ref_name,
                d.version_req,
                d.resolved_version,
                d.source
            ],
        )
        .map_err(to_core)?;
    }
    Ok(())
}

pub fn insert_mod_item(conn: &Connection, rec: &ModItemRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO mod_items(id, instance_id, mod_id, version, name, filename, sha256, enabled, source, project_id, version_id, download_url, depends, mc_req, loader_req, installed_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
        params![
            rec.id.as_str(),
            rec.instance_id.as_str(),
            rec.mod_id,
            rec.version,
            rec.name,
            rec.filename,
            rec.sha256,
            rec.enabled as i64,
            rec.source,
            rec.project_id,
            rec.version_id,
            rec.download_url,
            serde_json::to_string(&rec.depends)?,
            rec.mc_req,
            rec.loader_req,
            rec.installed_at
        ],
    )
    .map_err(to_core)?;
    Ok(())
}

pub fn replace_mod_items(conn: &Connection, instance_id: &InstanceId, items: &[ModItemRecord]) -> Result<()> {
    conn.execute(
        "DELETE FROM mod_items WHERE instance_id = ?1",
        params![instance_id.as_str()],
    )
    .map_err(to_core)?;
    for item in items {
        insert_mod_item(conn, item)?;
    }
    Ok(())
}

pub fn replace_content_items(conn: &Connection, instance_id: &InstanceId, items: &[ContentItemRecord]) -> Result<()> {
    conn.execute(
        "DELETE FROM content_items WHERE instance_id = ?1",
        params![instance_id.as_str()],
    )
    .map_err(to_core)?;
    for item in items {
        insert_content_item(conn, item)?;
    }
    Ok(())
}

pub fn list_mod_items(conn: &Connection, instance_id: &InstanceId) -> Result<Vec<ModItemRecord>> {
    let mut stmt = conn
        .prepare("SELECT id, instance_id, mod_id, version, name, filename, sha256, enabled, source, project_id, version_id, download_url, depends, mc_req, loader_req, installed_at FROM mod_items WHERE instance_id = ?1 ORDER BY mod_id, filename")
        .map_err(to_core)?;
    let rows = stmt
        .query_map(params![instance_id.as_str()], |r| {
            let deps_raw: String = r.get(12)?;
            Ok(ModItemRecord {
                id: ModItemId(r.get(0)?),
                instance_id: InstanceId(r.get(1)?),
                mod_id: r.get(2)?,
                version: r.get(3)?,
                name: r.get(4)?,
                filename: r.get(5)?,
                sha256: r.get(6)?,
                enabled: r.get::<_, i64>(7)? != 0,
                source: r.get(8)?,
                project_id: r.get(9)?,
                version_id: r.get(10)?,
                download_url: r.get(11)?,
                depends: serde_json::from_str(&deps_raw).unwrap_or(Value::Null),
                mc_req: r.get(13)?,
                loader_req: r.get(14)?,
                installed_at: r.get(15)?,
            })
        })
        .map_err(to_core)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(to_core)?;
    Ok(rows)
}

fn row_to_content(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContentItemRecord> {
    let kind_raw: String = r.get(2)?;
    let meta_raw: String = r.get(7)?;
    Ok(ContentItemRecord {
        id: ContentItemId(r.get(0)?),
        instance_id: InstanceId(r.get(1)?),
        kind: kind_raw.parse().unwrap_or(ComponentKind::ResourcePacks),
        name: r.get(3)?,
        filename: r.get(4)?,
        sha256: r.get(5)?,
        size: r.get::<_, i64>(6)?.max(0) as u64,
        metadata: serde_json::from_str(&meta_raw).unwrap_or(Value::Null),
        installed_at: r.get(8)?,
    })
}

pub fn insert_content_item(conn: &Connection, rec: &ContentItemRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO content_items(id, instance_id, kind, name, filename, sha256, size, metadata, installed_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            rec.id.as_str(),
            rec.instance_id.as_str(),
            kind_str(rec.kind),
            rec.name,
            rec.filename,
            rec.sha256,
            rec.size as i64,
            serde_json::to_string(&rec.metadata)?,
            rec.installed_at
        ],
    )
    .map_err(to_core)?;
    Ok(())
}

pub fn list_content_items(conn: &Connection, instance_id: &InstanceId, kind: ComponentKind) -> Result<Vec<ContentItemRecord>> {
    let mut stmt = conn
        .prepare("SELECT id, instance_id, kind, name, filename, sha256, size, metadata, installed_at FROM content_items WHERE instance_id = ?1 AND kind = ?2 ORDER BY name")
        .map_err(to_core)?;
    let rows = stmt
        .query_map(params![instance_id.as_str(), kind_str(kind)], row_to_content)
        .map_err(to_core)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(to_core)?;
    Ok(rows)
}

/// Delete an instance and its component/store rows inside an existing transaction.
pub fn delete_instance_tx(conn: &Connection, id: &InstanceId) -> Result<Vec<StoreRecord>> {
    let stores = list_stores_for_instance_conn(conn, id)?;
    conn.execute("DELETE FROM components WHERE instance_id = ?1", params![id.as_str()])
        .map_err(to_core)?;
    conn.execute("DELETE FROM dependencies WHERE instance_id = ?1", params![id.as_str()])
        .map_err(to_core)?;
    conn.execute("DELETE FROM mod_items WHERE instance_id = ?1", params![id.as_str()])
        .map_err(to_core)?;
    conn.execute("DELETE FROM content_items WHERE instance_id = ?1", params![id.as_str()])
        .map_err(to_core)?;
    conn.execute("DELETE FROM instances WHERE id = ?1", params![id.as_str()])
        .map_err(to_core)?;
    for s in &stores {
        conn.execute("DELETE FROM stores WHERE id = ?1", params![s.id.as_str()])
            .map_err(to_core)?;
    }
    Ok(stores)
}

fn row_to_session(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    Ok(SessionRecord {
        id: SessionId(r.get(0)?),
        instance_id: InstanceId(r.get(1)?),
        pid: r.get(2)?,
        start_time: r.get(3)?,
        socket_path: r.get(4)?,
        hlog_path: r.get(5)?,
        mount_path: r.get(6)?,
        mode: r.get(7)?,
        state: r.get(8)?,
        started_at: r.get(9)?,
        ended_at: r.get(10)?,
        exit_code: r.get(11)?,
        supervisor_pid: r.get(12)?,
        supervisor_starttime: r.get(13)?,
    })
}
