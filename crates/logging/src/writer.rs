use crate::record::{LogLevel, LogRecord, RecordSource};
use crate::{BLOCK_MAGIC, FORMAT_VERSION, MAGIC, MAX_HEADER_LEN};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_core::time::now_unix;
use horizon_crypto::aead::{random_bytes, seal, Key32};
use horizon_crypto::kdf::{derive_key, Argon2Params};
use horizon_crypto::keystore::StoreCrypto;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const BLOCK_TARGET_BYTES: usize = 64 * 1024;
pub(crate) const WRAPPED_KEY_LEN: usize = 24 + 32 + 16;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfInfo {
    pub algo: String,
    pub salt_b64: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

/// HORIZON HLOG header JSON (plaintext, authenticated through the wrapped key AAD).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HlogHeader {
    pub version: u32,
    pub session_id: String,
    pub instance_id: String,
    pub part: u32,
    pub created_at: i64,
    pub key_kind: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub kdf: Option<KdfInfo>,
    pub nonce_prefix: String,
    pub max_part_bytes: u64,
    pub zstd_level: i32,
    #[serde(default)]
    pub writer: String,
}

/// Key material used to protect a HLOG file's random data key.
#[derive(Clone)]
pub enum HlogKey {
    Store(StoreCrypto),
    Password { password: String, params: Argon2Params },
}

impl std::fmt::Debug for HlogKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HlogKey::Store(c) => write!(f, "HlogKey::Store({})", c.key_id),
            HlogKey::Password { .. } => write!(f, "HlogKey::Password(<redacted>)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HlogConfig {
    pub max_part_bytes: u64,
    pub max_parts: u32,
    pub zstd_level: i32,
}

impl Default for HlogConfig {
    fn default() -> Self {
        Self {
            max_part_bytes: 64 * 1024 * 1024,
            max_parts: 32,
            zstd_level: 3,
        }
    }
}

pub fn part_file_name(session_id: &str, part: u32) -> String {
    format!("{session_id}.p{part:04}.hlog")
}

fn block_aad(session_id: &str, part: u32, index: u64, plain_len: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + session_id.len() + 4 + 8 + 4);
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(session_id.as_bytes());
    aad.extend_from_slice(&part.to_le_bytes());
    aad.extend_from_slice(&index.to_le_bytes());
    aad.extend_from_slice(&plain_len.to_le_bytes());
    aad
}

fn block_nonce(prefix: &[u8; 16], index: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(prefix);
    nonce[16..].copy_from_slice(&index.to_be_bytes());
    nonce
}

struct ActivePart {
    file: File,
    path: PathBuf,
    part: u32,
    data_key: Key32,
    prefix: [u8; 16],
    block_index: u64,
    bytes_written: u64,
}

/// Encrypted, rotated HLOG writer.
pub struct HlogWriter {
    dir: PathBuf,
    session_id: String,
    instance_id: String,
    key: HlogKey,
    config: HlogConfig,
    active: Option<ActivePart>,
    pending: Vec<u8>,
    pending_records: usize,
    next_seq: u64,
    total_records: u64,
    paths: Vec<PathBuf>,
    created_header: Option<HlogHeader>,
}

fn wrap_data_key(kek: &Key32, data_key: &Key32, aad: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_bytes::<24>();
    let ct = seal(kek, &nonce, aad, data_key.as_bytes())?;
    let mut out = Vec::with_capacity(WRAPPED_KEY_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn resolve_kek(key: &HlogKey) -> Result<(Key32, String, Option<String>, Option<KdfInfo>)> {
    match key {
        HlogKey::Store(crypto) => Ok((
            crypto.key.clone(),
            "store".to_string(),
            Some(crypto.key_id.clone()),
            None,
        )),
        HlogKey::Password { password, params } => {
            let salt = random_bytes::<16>();
            let kek = derive_key(password.as_bytes(), &salt, params)?;
            let kdf = KdfInfo {
                algo: "argon2id".to_string(),
                salt_b64: B64.encode(salt),
                m_cost_kib: params.m_cost_kib,
                t_cost: params.t_cost,
                p_cost: params.p_cost,
            };
            Ok((kek, "password".to_string(), None, Some(kdf)))
        }
    }
}

impl HlogWriter {
    pub fn create(
        dir: &Path,
        session_id: &str,
        instance_id: &str,
        key: HlogKey,
        config: HlogConfig,
    ) -> Result<Self> {
        if session_id.is_empty()
            || !session_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(HorizonError::InvalidInput(format!(
                "invalid HLOG session id: {session_id:?}"
            )));
        }
        fsutil::ensure_private_dir(dir)?;
        let mut writer = Self {
            dir: dir.to_path_buf(),
            session_id: session_id.to_string(),
            instance_id: instance_id.to_string(),
            key,
            config: config.clone(),
            active: None,
            pending: Vec::with_capacity(BLOCK_TARGET_BYTES),
            pending_records: 0,
            next_seq: 1,
            total_records: 0,
            paths: Vec::new(),
            created_header: None,
        };
        writer.open_part(1)?;
        Ok(writer)
    }

    fn open_part(&mut self, part: u32) -> Result<()> {
        let (kek, key_kind, key_id, kdf) = resolve_kek(&self.key)?;
        let data_key = Key32::generate();
        let prefix_bytes = random_bytes::<16>();
        let header = HlogHeader {
            version: FORMAT_VERSION,
            session_id: self.session_id.clone(),
            instance_id: self.instance_id.clone(),
            part,
            created_at: now_unix(),
            key_kind,
            key_id,
            kdf,
            nonce_prefix: hex::encode(prefix_bytes),
            max_part_bytes: self.config.max_part_bytes,
            zstd_level: self.config.zstd_level,
            writer: format!("horizon-logging/{}", env!("CARGO_PKG_VERSION")),
        };
        let header_json = serde_json::to_vec(&header)?;
        if header_json.len() > MAX_HEADER_LEN {
            return Err(HorizonError::InvalidInput("HLOG header too large".into()));
        }
        let mut aad = Vec::with_capacity(MAGIC.len() + header_json.len());
        aad.extend_from_slice(MAGIC);
        aad.extend_from_slice(&header_json);
        let wrapped = wrap_data_key(&kek, &data_key, &aad)?;
        if wrapped.len() != WRAPPED_KEY_LEN {
            return Err(HorizonError::Crypto("internal: wrapped key length".into()));
        }
        let path = self.dir.join(part_file_name(&self.session_id, part));
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .read(true)
            .open(&path)
            .ctx(&path)?;
        let mut header_bytes = Vec::with_capacity(8 + 4 + wrapped.len() + header_json.len());
        header_bytes.extend_from_slice(MAGIC);
        header_bytes.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
        header_bytes.extend_from_slice(&wrapped);
        header_bytes.extend_from_slice(&header_json);
        file.write_all(&header_bytes).ctx(&path)?;
        file.flush().ctx(&path)?;
        let bytes_written = header_bytes.len() as u64;
        self.paths.push(path.clone());
        if self.created_header.is_none() {
            self.created_header = Some(header);
        }
        self.active = Some(ActivePart {
            file,
            path,
            part,
            data_key,
            prefix: prefix_bytes,
            block_index: 0,
            bytes_written,
        });
        // Retention limit: keep at most max_parts parts per session.
        if self.config.max_parts > 0 && part > self.config.max_parts {
            let old_part = part - self.config.max_parts;
            let old_path = self.dir.join(part_file_name(&self.session_id, old_part));
            if old_path.exists() {
                let _ = fs::remove_file(&old_path);
                self.paths.retain(|p| p != &old_path);
            }
        }
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        self.flush_block()?;
        if let Some(active) = &self.active {
            active.file.sync_all().ctx(&active.path)?;
        }
        let next = self.active.as_ref().map(|a| a.part + 1).unwrap_or(1);
        self.open_part(next)
    }

    /// Append a record to the current block buffer. `seq` and timestamp (when 0) are filled in.
    pub fn log(&mut self, mut record: LogRecord) -> Result<()> {
        if record.seq == 0 {
            record.seq = self.next_seq;
        } else {
            self.next_seq = self.next_seq.max(record.seq + 1);
        }
        self.next_seq = self.next_seq.max(record.seq + 1);
        if record.ts_millis == 0 {
            record.ts_millis = horizon_core::time::now_millis() as i64;
        }
        let json = serde_json::to_vec(&record)?;
        let len = json.len() as u32;
        self.pending.extend_from_slice(&len.to_le_bytes());
        self.pending.extend_from_slice(&json);
        self.pending_records += 1;
        self.total_records += 1;
        if self.pending.len() >= BLOCK_TARGET_BYTES {
            self.flush_block()?;
            self.maybe_rotate()?;
        }
        Ok(())
    }

    pub fn log_message(&mut self, level: LogLevel, source: RecordSource, message: impl Into<String>) -> Result<()> {
        self.log(LogRecord::new(level, source, message))
    }

    pub fn info(&mut self, source: RecordSource, message: impl Into<String>) -> Result<()> {
        self.log_message(LogLevel::Info, source, message)
    }
    pub fn warn(&mut self, source: RecordSource, message: impl Into<String>) -> Result<()> {
        self.log_message(LogLevel::Warn, source, message)
    }
    pub fn error(&mut self, source: RecordSource, message: impl Into<String>) -> Result<()> {
        self.log_message(LogLevel::Error, source, message)
    }

    fn maybe_rotate(&mut self) -> Result<()> {
        let need = self
            .active
            .as_ref()
            .map(|a| a.bytes_written >= self.config.max_part_bytes)
            .unwrap_or(false);
        if need {
            self.rotate()?;
        }
        Ok(())
    }

    /// Compress, encrypt and write the buffered records as one authenticated block.
    pub fn flush_block(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let Some(active) = self.active.as_mut() else {
            return Err(HorizonError::Other("HLOG writer has no active part".into()));
        };
        let plain = std::mem::take(&mut self.pending);
        self.pending_records = 0;
        if plain.len() > crate::MAX_BLOCK_PLAIN as usize {
            return Err(HorizonError::InvalidInput("HLOG block exceeds maximum plaintext size".into()));
        }
        let plain_len = plain.len() as u32;
        let compressed = zstd::bulk::compress(&plain, self.config.zstd_level.max(1).min(19))
            .map_err(|e| HorizonError::Other(format!("zstd compression failed: {e}")))?;
        let index = active.block_index;
        let nonce = block_nonce(&active.prefix, index);
        let aad = block_aad(&self.session_id, active.part, index, plain_len);
        let ciphertext = seal(&active.data_key, &nonce, &aad, &compressed)?;
        if ciphertext.len() > crate::MAX_BLOCK_CIPHER as usize {
            return Err(HorizonError::InvalidInput(
                "HLOG block exceeds maximum ciphertext size".into(),
            ));
        }
        let mut head = [0u8; 2 + 1 + 1 + 8 + 4 + 4];
        head[0..2].copy_from_slice(BLOCK_MAGIC);
        head[2] = 1; // zstd
        head[3] = 0;
        head[4..12].copy_from_slice(&index.to_le_bytes());
        head[12..16].copy_from_slice(&plain_len.to_le_bytes());
        head[16..20].copy_from_slice(&(ciphertext.len() as u32).to_le_bytes());
        active.file.write_all(&head).ctx(&active.path)?;
        active.file.write_all(&ciphertext).ctx(&active.path)?;
        active.file.flush().ctx(&active.path)?;
        active.bytes_written += (head.len() + ciphertext.len()) as u64;
        active.block_index += 1;
        let need_rotate = active.bytes_written >= self.config.max_part_bytes;
        if need_rotate {
            // rotate() flushes (pending is empty -> no-op) and opens the next part.
            self.rotate()?;
        }
        Ok(())
    }

    /// Flush pending records and fsync the active part.
    pub fn flush(&mut self) -> Result<()> {
        self.flush_block()?;
        if let Some(active) = &self.active {
            active.file.sync_all().ctx(&active.path)?;
        }
        Ok(())
    }

    /// Rotate to a new part regardless of size.
    pub fn rotate_now(&mut self) -> Result<()> {
        self.rotate()
    }

    /// Flush, sync and return all part paths written by this writer (including rotated ones).
    pub fn finish(mut self) -> Result<Vec<PathBuf>> {
        self.flush()?;
        Ok(self.paths.clone())
    }

    pub fn total_records(&self) -> u64 {
        self.total_records
    }

    pub fn active_path(&self) -> Option<&Path> {
        self.active.as_ref().map(|a| a.path.as_path())
    }

    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }
}
