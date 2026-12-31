use crate::record::LogRecord;
use crate::writer::{HlogConfig, HlogHeader, HlogKey, KdfInfo, HlogWriter, WRAPPED_KEY_LEN};
use crate::{BLOCK_MAGIC, FORMAT_VERSION, MAGIC, MAX_BLOCK_CIPHER, MAX_BLOCK_PLAIN, MAX_HEADER_LEN};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_crypto::aead::{open, Key32};
use horizon_crypto::kdf::{derive_key, Argon2Params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HlogIssue {
    pub block_index: Option<u64>,
    pub kind: String,
    pub message: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HlogDecodeResult {
    pub header: HlogHeader,
    pub records: Vec<LogRecord>,
    pub blocks_ok: usize,
    pub blocks_corrupt: usize,
    pub issues: Vec<HlogIssue>,
    pub key_id: Option<String>,
}

impl HlogDecodeResult {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty() && self.blocks_corrupt == 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HlogSessionSummary {
    pub session_id: String,
    pub instance_id: String,
    pub parts: Vec<u32>,
    pub files: Vec<PathBuf>,
    pub total_bytes: u64,
    pub created_at: i64,
    pub first_part_header: Option<HlogHeader>,
    pub warnings: Vec<String>,
}

struct ContainerStart {
    header: HlogHeader,
    header_json: Vec<u8>,
    wrapped_key: Vec<u8>,
    data_offset: u64,
}

fn read_container_start(file: &mut File, path: &Path) -> Result<ContainerStart> {
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|_| HorizonError::InvalidInput(format!("not an HLOG file: {}", path.display())))?;
    if &magic != MAGIC {
        return Err(HorizonError::InvalidInput(format!(
            "not an HLOG v1 file (bad magic): {}",
            path.display()
        )));
    }
    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf).ctx(path)?;
    let header_len = u32::from_le_bytes(len_buf) as usize;
    if header_len == 0 || header_len > MAX_HEADER_LEN {
        return Err(HorizonError::InvalidInput(format!(
            "invalid HLOG header length {header_len} in {}",
            path.display()
        )));
    }
    let mut wrapped_key = vec![0u8; WRAPPED_KEY_LEN];
    file.read_exact(&mut wrapped_key).ctx(path)?;
    let mut header_json = vec![0u8; header_len];
    file.read_exact(&mut header_json).ctx(path)?;
    let header: HlogHeader = serde_json::from_slice(&header_json).map_err(|e| {
        HorizonError::InvalidInput(format!("invalid HLOG header JSON in {}: {e}", path.display()))
    })?;
    if header.version != FORMAT_VERSION {
        return Err(HorizonError::Unsupported(format!(
            "unsupported HLOG version {} in {}",
            header.version,
            path.display()
        )));
    }
    let data_offset = (8 + 4 + WRAPPED_KEY_LEN + header_len) as u64;
    Ok(ContainerStart {
        header,
        header_json,
        wrapped_key,
        data_offset,
    })
}

/// Read and parse the plaintext HLOG header without needing a key.
pub fn read_header(path: &Path) -> Result<HlogHeader> {
    let mut file = File::open(path).ctx(path)?;
    Ok(read_container_start(&mut file, path)?.header)
}

fn kek_from_key(header: &HlogHeader, header_json: &[u8], key: &HlogKey) -> Result<Key32> {
    match key {
        HlogKey::Store(crypto) => {
            if header.key_kind != "store" {
                return Err(HorizonError::Crypto(format!(
                    "HLOG file is protected by '{}' key, not a store key",
                    header.key_kind
                )));
            }
            if let Some(kid) = &header.key_id {
                if kid != &crypto.key_id {
                    return Err(HorizonError::Crypto(format!(
                        "HLOG key id mismatch: file uses {kid}, provided {}",
                        crypto.key_id
                    )));
                }
            }
            Ok(crypto.key.clone())
        }
        HlogKey::Password { password, .. } => {
            if header.key_kind != "password" {
                return Err(HorizonError::Crypto(format!(
                    "HLOG file is protected by '{}' key, not a password",
                    header.key_kind
                )));
            }
            let kdf: &KdfInfo = header.kdf.as_ref().ok_or_else(|| {
                HorizonError::Crypto("password-protected HLOG header has no KDF info".into())
            })?;
            if kdf.algo != "argon2id" {
                return Err(HorizonError::Crypto(format!(
                    "unsupported HLOG KDF: {}",
                    kdf.algo
                )));
            }
            let salt = B64
                .decode(&kdf.salt_b64)
                .map_err(|e| HorizonError::Crypto(format!("invalid HLOG KDF salt: {e}")))?;
            let params = Argon2Params {
                m_cost_kib: kdf.m_cost_kib,
                t_cost: kdf.t_cost,
                p_cost: kdf.p_cost,
            };
            let _ = header_json;
            derive_key(password.as_bytes(), &salt, &params)
        }
    }
}

fn unwrap_data_key(start: &ContainerStart, key: &HlogKey) -> Result<Key32> {
    let kek = kek_from_key(&start.header, &start.header_json, key)?;
    if start.wrapped_key.len() != WRAPPED_KEY_LEN {
        return Err(HorizonError::Crypto("invalid wrapped key length".into()));
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&start.wrapped_key[..24]);
    let ct = &start.wrapped_key[24..];
    let mut aad = Vec::with_capacity(MAGIC.len() + start.header_json.len());
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&start.header_json);
    let raw = open(&kek, &nonce, &aad, ct).map_err(|_| {
        HorizonError::Crypto(
            "HLOG header authentication failed (wrong key/password or tampered header)".into(),
        )
    })?;
    Key32::from_slice(&raw)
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

fn parse_records(plain: &[u8]) -> std::result::Result<Vec<LogRecord>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < plain.len() {
        if pos + 4 > plain.len() {
            return Err("truncated record length".into());
        }
        let len = u32::from_le_bytes(plain[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if len > 4 * 1024 * 1024 || pos + len > plain.len() {
            return Err("record length out of bounds".into());
        }
        let rec: LogRecord = serde_json::from_slice(&plain[pos..pos + len])
            .map_err(|e| format!("invalid record JSON: {e}"))?;
        out.push(rec);
        pos += len;
    }
    Ok(out)
}

fn try_decode_block(
    data_key: &Key32,
    prefix: &[u8; 16],
    header: &HlogHeader,
    index: u64,
    plain_len: u32,
    ciphertext: &[u8],
) -> Result<Vec<LogRecord>> {
    if plain_len > MAX_BLOCK_PLAIN {
        return Err(HorizonError::Integrity(format!(
            "block plaintext length {plain_len} exceeds limit"
        )));
    }
    let nonce = block_nonce(prefix, index);
    let aad = block_aad(&header.session_id, header.part, index, plain_len);
    let compressed = open(data_key, &nonce, &aad, ciphertext).map_err(|_| {
        HorizonError::Integrity(format!("HLOG block {index} authentication failed"))
    })?;
    let plain = zstd::bulk::decompress(&compressed, MAX_BLOCK_PLAIN as usize)
        .map_err(|e| HorizonError::Integrity(format!("HLOG block {index} zstd error: {e}")))?;
    if plain.len() as u32 != plain_len {
        return Err(HorizonError::Integrity(format!(
            "HLOG block {index} plaintext length mismatch (header {plain_len}, actual {})",
            plain.len()
        )));
    }
    parse_records(&plain).map_err(|e| HorizonError::Integrity(format!("HLOG block {index}: {e}")))
}

/// Decode one HLOG part file, authenticating every block. Corrupted blocks are
/// reported and skipped so that the remaining intact blocks can still be read.
pub fn decode_file(path: &Path, key: &HlogKey) -> Result<HlogDecodeResult> {
    let mut file = File::open(path).ctx(path)?;
    let file_len = file.metadata().ctx(path)?.len();
    let start = read_container_start(&mut file, path)?;
    let data_key = unwrap_data_key(&start, key)?;
    let prefix_vec = hex::decode(&start.header.nonce_prefix)
        .map_err(|_| HorizonError::Crypto("invalid HLOG nonce prefix".into()))?;
    if prefix_vec.len() != 16 {
        return Err(HorizonError::Crypto("invalid HLOG nonce prefix length".into()));
    }
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&prefix_vec);

    let mut result = HlogDecodeResult {
        header: start.header.clone(),
        records: Vec::new(),
        blocks_ok: 0,
        blocks_corrupt: 0,
        issues: Vec::new(),
        key_id: start.header.key_id.clone(),
    };

    file.seek(SeekFrom::Start(start.data_offset)).ctx(path)?;
    let mut expected_index: u64 = 0;
    loop {
        let offset = file.stream_position().ctx(path)?;
        if offset >= file_len {
            break;
        }
        let mut head = [0u8; 20];
        let n = read_up_to(&mut file, &mut head)?;
        if n == 0 {
            break;
        }
        if n < 20 {
            result.issues.push(HlogIssue {
                block_index: None,
                kind: "truncated_block_header".into(),
                message: format!("only {n} bytes at end of file"),
                offset,
            });
            result.blocks_corrupt += 1;
            break;
        }
        let mut ok_head = &head[0..2] == BLOCK_MAGIC && head[2] == 1 && head[3] == 0;
        let index = u64::from_le_bytes(head[4..12].try_into().unwrap());
        let plain_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
        let ct_len = u32::from_le_bytes(head[16..20].try_into().unwrap());
        if ok_head && (ct_len < 16 || ct_len > MAX_BLOCK_CIPHER || plain_len > MAX_BLOCK_PLAIN) {
            ok_head = false;
        }
        if ok_head && index != expected_index {
            result.issues.push(HlogIssue {
                block_index: Some(index),
                kind: "unexpected_block_index".into(),
                message: format!("expected block {expected_index}, found {index}"),
                offset,
            });
            ok_head = false;
        }
        if !ok_head {
            // Header damaged: try to resynchronise by scanning ahead for a
            // decodable block with the expected index.
            if let Some((found_offset, _found_head, records, found_index, next_offset)) = resync_block(
                &mut file,
                expected_index,
                &data_key,
                &prefix,
                &start.header,
                offset + 20,
            )? {
                result.issues.push(HlogIssue {
                    block_index: Some(expected_index),
                    kind: "corrupted_block_header".into(),
                    message: format!(
                        "block header at {offset} damaged or missing; resynchronised at {found_offset} (next authenticated block index {found_index})"
                    ),
                    offset,
                });
                result.blocks_corrupt += 1;
                result.records.extend(records);
                result.blocks_ok += 1;
                expected_index = found_index + 1;
                // resync_block read to EOF for scanning; restore position after the decoded block.
                file.seek(SeekFrom::Start(next_offset)).ctx(path)?;
                continue;
            }
            result.issues.push(HlogIssue {
                block_index: None,
                kind: "desync".into(),
                message: "block header damaged; no further authenticated blocks found".into(),
                offset,
            });
            result.blocks_corrupt += 1;
            break;
        }
        let index = expected_index;
        let mut ciphertext = vec![0u8; ct_len as usize];
        if let Err(e) = file.read_exact(&mut ciphertext) {
            result.issues.push(HlogIssue {
                block_index: Some(index),
                kind: "truncated_block".into(),
                message: format!("cannot read {ct_len} ciphertext bytes: {e}"),
                offset,
            });
            result.blocks_corrupt += 1;
            break;
        }
        match try_decode_block(&data_key, &prefix, &start.header, index, plain_len, &ciphertext) {
            Ok(records) => {
                result.records.extend(records);
                result.blocks_ok += 1;
            }
            Err(e) => {
                result.blocks_corrupt += 1;
                result.issues.push(HlogIssue {
                    block_index: Some(index),
                    kind: "corrupted_block".into(),
                    message: e.to_string(),
                    offset,
                });
            }
        }
        expected_index += 1;
    }
    Ok(result)
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn resync_block(
    file: &mut File,
    expected_index: u64,
    data_key: &Key32,
    prefix: &[u8; 16],
    header: &HlogHeader,
    scan_from: u64,
) -> Result<Option<(u64, [u8; 20], Vec<LogRecord>, u64, u64)>> {
    file.seek(SeekFrom::Start(scan_from))?;
    let mut rest = Vec::new();
    file.read_to_end(&mut rest)?;
    let max_start = rest.len().saturating_sub(20);
    let mut i = 0usize;
    while i <= max_start {
        if rest[i] == BLOCK_MAGIC[0] && rest[i + 1] == BLOCK_MAGIC[1] {
            let mut head = [0u8; 20];
            head.copy_from_slice(&rest[i..i + 20]);
            let index = u64::from_le_bytes(head[4..12].try_into().unwrap());
            let plain_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
            let ct_len = u32::from_le_bytes(head[16..20].try_into().unwrap());
            if head[2] == 1
                && head[3] == 0
                && index >= expected_index
                && index <= expected_index.saturating_add(1024)
                && plain_len <= MAX_BLOCK_PLAIN
                && (16..=MAX_BLOCK_CIPHER).contains(&ct_len)
                && i + 20 + ct_len as usize <= rest.len()
            {
                let ct = &rest[i + 20..i + 20 + ct_len as usize];
                if let Ok(records) = try_decode_block(data_key, prefix, header, index, plain_len, ct) {
                    let next_offset = scan_from + (i + 20 + ct_len as usize) as u64;
                    return Ok(Some((scan_from + i as u64, head, records, index, next_offset)));
                }
            }
        }
        i += 1;
    }
    Ok(None)
}

/// Decode all parts of a session from an HLOG directory (sorted by part number).
pub fn decode_session(
    hlog_dir: &Path,
    session_id: &str,
    key: &HlogKey,
) -> Result<Vec<HlogDecodeResult>> {
    let mut files: Vec<(u32, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(hlog_dir).ctx(hlog_dir)?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix(&format!("{session_id}.p")) {
            if let Some(num) = rest.strip_suffix(".hlog") {
                if let Ok(part) = num.parse::<u32>() {
                    files.push((part, e.path()));
                }
            }
        }
    }
    files.sort_by_key(|(p, _)| *p);
    if files.is_empty() {
        return Err(HorizonError::NotFound(format!(
            "no HLOG files for session '{session_id}' in {}",
            hlog_dir.display()
        )));
    }
    let mut out = Vec::new();
    for (_part, path) in files {
        out.push(decode_file(&path, key)?);
    }
    Ok(out)
}

/// Summaries of all HLOG sessions in a directory (parsed without keys).
pub fn list_sessions(hlog_dir: &Path) -> Result<Vec<HlogSessionSummary>> {
    let mut by_session: BTreeMap<String, HlogSessionSummary> = BTreeMap::new();
    if !hlog_dir.is_dir() {
        return Ok(Vec::new());
    }
    for e in std::fs::read_dir(hlog_dir).ctx(hlog_dir)?.flatten() {
        let path = e.path();
        if path.extension().and_then(|s| s.to_str()) != Some("hlog") {
            continue;
        }
        let size = e.metadata().map(|m| m.len()).unwrap_or(0);
        match read_header(&path) {
            Ok(header) => {
                let entry = by_session
                    .entry(header.session_id.clone())
                    .or_insert_with(|| HlogSessionSummary {
                        session_id: header.session_id.clone(),
                        instance_id: header.instance_id.clone(),
                        parts: Vec::new(),
                        files: Vec::new(),
                        total_bytes: 0,
                        created_at: header.created_at,
                        first_part_header: None,
                        warnings: Vec::new(),
                    });
                entry.parts.push(header.part);
                entry.files.push(path.clone());
                entry.total_bytes += size;
                entry.created_at = entry.created_at.min(header.created_at);
                if header.part == 1 {
                    entry.first_part_header = Some(header);
                } else if entry.first_part_header.is_none() {
                    entry.first_part_header = Some(header);
                }
            }
            Err(err) => {
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown")
                    .to_string();
                let entry = by_session
                    .entry(name.clone())
                    .or_insert_with(|| HlogSessionSummary {
                        session_id: name.clone(),
                        instance_id: String::new(),
                        parts: Vec::new(),
                        files: Vec::new(),
                        total_bytes: 0,
                        created_at: 0,
                        first_part_header: None,
                        warnings: Vec::new(),
                    });
                entry.warnings.push(format!(
                    "unreadable HLOG header in {}: {err}",
                    path.display()
                ));
                entry.total_bytes += size;
                entry.files.push(path);
            }
        }
    }
    let mut out: Vec<_> = by_session.into_values().collect();
    for s in &mut out {
        s.parts.sort_unstable();
        s.parts.dedup();
        s.files.sort();
    }
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.session_id.cmp(&b.session_id)));
    Ok(out)
}

pub fn export_text(records: &[LogRecord]) -> String {
    let mut out = String::new();
    for r in records {
        out.push_str(&r.format_text_line());
        out.push('\n');
    }
    out
}

pub fn export_jsonl(records: &[LogRecord]) -> Result<String> {
    let mut out = String::new();
    for r in records {
        out.push_str(&serde_json::to_string(r)?);
        out.push('\n');
    }
    Ok(out)
}

pub fn export_json(header: &HlogHeader, records: &[LogRecord], issues: &[HlogIssue]) -> Result<String> {
    #[derive(Serialize)]
    struct Export<'a> {
        format: &'static str,
        session_id: &'a str,
        instance_id: &'a str,
        part: u32,
        created_at: i64,
        record_count: usize,
        records: &'a [LogRecord],
        integrity_issues: &'a [HlogIssue],
    }
    let export = Export {
        format: "hlog-export-v1",
        session_id: &header.session_id,
        instance_id: &header.instance_id,
        part: header.part,
        created_at: header.created_at,
        record_count: records.len(),
        records,
        integrity_issues: issues,
    };
    Ok(serde_json::to_string_pretty(&export)?)
}

/// Write records into a fresh HLOG file (used by redaction/export tooling).
pub fn write_records_to_hlog(
    dir: &Path,
    session_id: &str,
    instance_id: &str,
    records: &[LogRecord],
    key: HlogKey,
    config: HlogConfig,
) -> Result<Vec<PathBuf>> {
    let mut writer = HlogWriter::create(dir, session_id, instance_id, key, config)?;
    for rec in records {
        let mut r = rec.clone();
        r.seq = 0;
        writer.log(r)?;
    }
    writer.finish()
}
