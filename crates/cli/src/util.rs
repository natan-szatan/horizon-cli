use horizon_core::config::{HorizonConfig, HorizonPaths};
use horizon_core::error::{HorizonError, Result};
use horizon_core::time::format_unix;
use horizon_crypto::keystore::KeyStore;
use horizon_instances::InstanceManager;
use horizon_logging::{
    decode_session, list_sessions, read_header, HlogHeader, HlogKey, HlogSessionSummary, LogRecord,
};
use horizon_registry::SessionRecord;
use std::path::{Path, PathBuf};

pub struct CliContext {
    pub paths: HorizonPaths,
    pub config: HorizonConfig,
    pub json: bool,
}

impl CliContext {
    pub fn discover(json: bool) -> Result<Self> {
        let paths = HorizonPaths::discover()?;
        let config = HorizonConfig::load(&paths)?;
        Ok(Self { paths, config, json })
    }

    pub fn open_manager(&self) -> Result<InstanceManager> {
        InstanceManager::open(self.paths.clone(), self.config.clone())
    }

    pub fn print_json<T: serde::Serialize>(&self, value: &T) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }
}

pub fn print_table(rows: &[Vec<String>]) {
    if rows.is_empty() {
        return;
    }
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    let mut widths = vec![0usize; cols];
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            widths[i] = widths[i].max(c.chars().count());
        }
    }
    for r in rows {
        let mut line = String::new();
        for (i, c) in r.iter().enumerate() {
            line.push_str(c);
            if i + 1 < r.len() {
                let pad = widths[i].saturating_sub(c.chars().count()) + 2;
                line.push_str(&" ".repeat(pad));
            }
        }
        println!("{}", line.trim_end());
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn short_ts(ts: i64) -> String {
    if ts <= 0 {
        "-".into()
    } else {
        format_unix(ts)
    }
}

// ------------------------- HLOG helpers -------------------------

pub struct DecodedLog {
    pub session_id: String,
    pub instance_id: String,
    pub records: Vec<LogRecord>,
    pub issues: Vec<String>,
    pub header: HlogHeader,
    pub files: Vec<PathBuf>,
}

pub fn default_password_params() -> horizon_crypto::kdf::Argon2Params {
    horizon_crypto::kdf::Argon2Params::default()
}

/// Resolve the HLOG key for a file: store key (header.key_id from keystore) or password.
pub fn hlog_key_for_file(keystore: &KeyStore, path: &Path, password: Option<&str>) -> Result<HlogKey> {
    let header = read_header(path)?;
    match header.key_kind.as_str() {
        "password" => {
            let pw = password.ok_or_else(|| {
                HorizonError::Auth("this HLOG file is password-protected: provide --password <password>".into())
            })?;
            Ok(HlogKey::Password {
                password: pw.to_string(),
                params: default_password_params(),
            })
        }
        _ => {
            let key_id = header
                .key_id
                .ok_or_else(|| HorizonError::Crypto("HLOG header has no key id".into()))?;
            let key = keystore.get_key(&key_id).map_err(|e| {
                HorizonError::Crypto(format!(
                    "cannot unlock HLOG file (key {key_id} unavailable: {e})"
                ))
            })?;
            Ok(HlogKey::Store(horizon_crypto::keystore::StoreCrypto {
                key_id,
                key,
            }))
        }
    }
}

pub fn all_hlog_dirs(im: &InstanceManager) -> Result<Vec<PathBuf>> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for s in im.registry.list_stores()? {
        if s.kind == horizon_core::ComponentKind::Logs && s.path.is_dir() {
            let dir = s.path.join("hlog");
            if dir.is_dir() && !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    }
    dirs.sort();
    Ok(dirs)
}

pub fn find_session_record(im: &InstanceManager, selector: &str) -> Result<SessionRecord> {
    let sessions = im.registry.list_sessions()?;
    if selector == "latest" {
        return sessions
            .into_iter()
            .next()
            .ok_or_else(|| HorizonError::NotFound("no sessions recorded yet".into()));
    }
    sessions
        .into_iter()
        .find(|s| s.id.as_str() == selector || s.id.as_str().starts_with(selector))
        .ok_or_else(|| HorizonError::NotFound(format!("session not found: {selector}")))
}

pub fn hlog_dir_for_instance(im: &InstanceManager, instance_id: &horizon_core::ids::InstanceId) -> Result<PathBuf> {
    let stores = im.registry.list_stores_for_instance(instance_id)?;
    let logs = stores
        .into_iter()
        .find(|s| s.kind == horizon_core::ComponentKind::Logs)
        .ok_or_else(|| HorizonError::NotFound(format!("no logs store for instance {instance_id}")))?;
    Ok(logs.path.join("hlog"))
}

/// Decode all HLOG parts of a session (by selector or explicit dir).
pub fn decode_session_logs(
    im: &InstanceManager,
    selector: &str,
    password: Option<&str>,
) -> Result<DecodedLog> {
    let hlog_dir: PathBuf;
    let session_id: String;
    if selector == "latest" {
        let dirs = all_hlog_dirs(im)?;
        let mut all: Vec<(HlogSessionSummary, PathBuf)> = Vec::new();
        for d in dirs {
            if let Ok(list) = list_sessions(&d) {
                for s in list {
                    if !s.warnings.iter().any(|w| w.contains("unreadable")) {
                        all.push((s, d.clone()));
                    }
                }
            }
        }
        all.sort_by(|a, b| b.0.created_at.cmp(&a.0.created_at));
        let (summary, dir) = all
            .into_iter()
            .next()
            .ok_or_else(|| HorizonError::NotFound("no HLOG sessions found".into()))?;
        hlog_dir = dir;
        session_id = summary.session_id;
    } else {
        let rec = find_session_record(im, selector)?;
        session_id = rec.id.to_string();
        hlog_dir = hlog_dir_for_instance(im, &rec.instance_id)?;
    }
    let mut files: Vec<PathBuf> = Vec::new();
    let mut parts: Vec<(u32, PathBuf)> = Vec::new();
    if hlog_dir.is_dir() {
        for e in std::fs::read_dir(&hlog_dir)?.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(rest) = name.strip_prefix(&format!("{session_id}.p")) {
                if let Some(num) = rest.strip_suffix(".hlog") {
                    if let Ok(p) = num.parse::<u32>() {
                        parts.push((p, e.path()));
                    }
                }
            }
        }
    }
    if parts.is_empty() {
        return Err(HorizonError::NotFound(format!(
            "no HLOG files found for session {session_id} in {}",
            hlog_dir.display()
        )));
    }
    parts.sort_by_key(|(p, _)| *p);
    let first = &parts[0].1;
    let key = hlog_key_for_file(&im.keystore, first, password)?;
    let results = decode_session(&hlog_dir, &session_id, &key)?;
    let mut records = Vec::new();
    let mut issues = Vec::new();
    let header = results
        .first()
        .map(|r| r.header.clone())
        .ok_or_else(|| HorizonError::Other("empty HLOG decode result".into()))?;
    for res in results {
        for issue in res.issues {
            issues.push(format!(
                "part {} block {:?}: {} ({})",
                res.header.part, issue.block_index, issue.kind, issue.message
            ));
        }
        records.extend(res.records);
        if let Some(p) = parts.iter().find(|(p, _)| *p == res.header.part) {
            files.push(p.1.clone());
        }
    }
    Ok(DecodedLog {
        session_id: header.session_id.clone(),
        instance_id: header.instance_id.clone(),
        records,
        issues,
        header,
        files,
    })
}

pub fn decode_single_hlog(
    keystore: &KeyStore,
    path: &Path,
    password: Option<&str>,
) -> Result<(HlogHeader, Vec<LogRecord>, Vec<String>)> {
    let key = hlog_key_for_file(keystore, path, password)?;
    let res = horizon_logging::decode_file(path, &key)?;
    let issues = res
        .issues
        .iter()
        .map(|i| format!("block {:?}: {} ({})", i.block_index, i.kind, i.message))
        .collect();
    Ok((res.header, res.records, issues))
}
