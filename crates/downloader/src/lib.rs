//! Resilient async downloader for HORIZON.
//!
//! * HTTPS enforced for non-loopback hosts (loopback HTTP allowed for tests).
//! * Retries with exponential backoff on network errors, 408, 429 and 5xx.
//! * Resumable downloads via deterministic `.part` files + HTTP Range.
//! * SHA-1 / SHA-256 / SHA-512 and size verification.
//! * ETag / Last-Modified conditional JSON caching for metadata manifests.
//! * Final artifacts are stored in the content-addressed ObjectStore.

use futures_util::stream::{self, StreamExt};
use horizon_core::config::{HorizonConfig, HorizonPaths};
use horizon_core::error::{HorizonError, IoContext, Result};
use horizon_core::fsutil;
use horizon_crypto::hash::{sha1_file, sha256_file, sha256_hex, sha512_file};
use horizon_storage::ObjectStore;
use reqwest::header::{HeaderMap, HeaderValue, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, RANGE};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use url::Url;

const USER_AGENT: &str = "HORIZON-CLI/0.1 (Linux; Minecraft Fabric launcher)";
static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DownloadSpec {
    pub url: String,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub sha512: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
}

impl DownloadSpec {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Default::default()
        }
    }
    pub fn sha1(mut self, v: impl Into<String>) -> Self {
        self.sha1 = Some(v.into());
        self
    }
    pub fn sha256(mut self, v: impl Into<String>) -> Self {
        self.sha256 = Some(v.into());
        self
    }
    pub fn sha512(mut self, v: impl Into<String>) -> Self {
        self.sha512 = Some(v.into());
        self
    }
    pub fn size(mut self, v: u64) -> Self {
        self.size = Some(v);
        self
    }
}

#[derive(Debug, Clone)]
pub struct ObjectDownload {
    pub sha256: String,
    pub object_path: PathBuf,
    pub size: u64,
    pub from_cache: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CacheMeta {
    etag: Option<String>,
    last_modified: Option<String>,
    fetched_at: i64,
}

pub struct Downloader {
    client: reqwest::Client,
    meta_cache_dir: PathBuf,
    tmp_dir: PathBuf,
    retries: u32,
    timeout: Duration,
}

pub fn validate_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|e| HorizonError::Security(format!("invalid URL {raw:?}: {e}")))?;
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let host = url.host_str().unwrap_or("");
            if host == "localhost" || host == "127.0.0.1" || host == "::1" {
                Ok(url)
            } else {
                Err(HorizonError::Security(format!(
                    "refusing plain HTTP URL for non-loopback host: {raw}"
                )))
            }
        }
        other => Err(HorizonError::Security(format!(
            "unsupported URL scheme '{other}': {raw}"
        ))),
    }
}

impl Downloader {
    pub fn new(config: &HorizonConfig, paths: &HorizonPaths) -> Result<Self> {
        Self::with_timeout(config, paths, Duration::from_secs(config.network.timeout_secs.max(5)))
    }

    pub fn with_timeout(config: &HorizonConfig, paths: &HorizonPaths, timeout: Duration) -> Result<Self> {
        fsutil::ensure_private_dir(&paths.meta_cache_dir())?;
        fsutil::ensure_private_dir(&paths.downloads_tmp_dir())?;
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::USER_AGENT,
            HeaderValue::from_static(USER_AGENT),
        );
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::limited(10))
            .build()
            .map_err(|e| HorizonError::Network(format!("HTTP client init failed: {e}")))?;
        Ok(Self {
            client,
            meta_cache_dir: paths.meta_cache_dir(),
            tmp_dir: paths.downloads_tmp_dir(),
            retries: config.network.retries,
            timeout,
        })
    }

    fn backoff(attempt: u32) -> Duration {
        let ms = 150u64.saturating_mul(1u64 << attempt.min(5));
        Duration::from_millis(ms.min(3000))
    }

    fn is_retryable_status(status: StatusCode) -> bool {
        status.is_server_error()
            || status == StatusCode::REQUEST_TIMEOUT
            || status == StatusCode::TOO_MANY_REQUESTS
    }

    /// Fetch a URL with retries, returning the full response body bytes.
    pub async fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let parsed = validate_url(url)?;
        let mut last_err: Option<String> = None;
        for attempt in 0..=self.retries {
            match self.client.get(parsed.clone()).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        if let Some(len) = resp.content_length() {
                            if len > max_bytes {
                                return Err(HorizonError::Network(format!(
                                    "response from {url} exceeds limit ({len} > {max_bytes} bytes)"
                                )));
                            }
                        }
                        let bytes = resp
                            .bytes()
                            .await
                            .map_err(|e| HorizonError::Network(format!("body read failed for {url}: {e}")))?;
                        if bytes.len() as u64 > max_bytes {
                            return Err(HorizonError::Network(format!(
                                "response from {url} exceeds limit ({} > {max_bytes} bytes)",
                                bytes.len()
                            )));
                        }
                        return Ok(bytes.to_vec());
                    }
                    if !Self::is_retryable_status(status) {
                        return Err(HorizonError::Network(format!("GET {url} -> HTTP {status}")));
                    }
                    last_err = Some(format!("HTTP {status}"));
                }
                Err(e) => last_err = Some(e.to_string()),
            }
            if attempt < self.retries {
                tokio::time::sleep(Self::backoff(attempt)).await;
            }
        }
        Err(HorizonError::Network(format!(
            "GET {url} failed after {} attempts: {}",
            self.retries + 1,
            last_err.unwrap_or_else(|| "unknown error".into())
        )))
    }

    pub async fn get_json(&self, url: &str, max_bytes: u64) -> Result<Value> {
        let bytes = self.get_bytes(url, max_bytes).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| HorizonError::Network(format!("invalid JSON from {url}: {e}")))
    }

    /// Conditional GET returning raw bytes, cached on disk using ETag / Last-Modified.
    pub async fn get_bytes_cached(&self, url: &str, cache_key: &str) -> Result<Vec<u8>> {
        let cache_file = self.meta_cache_dir.join(format!("{cache_key}.json"));
        let meta_file = self.meta_cache_dir.join(format!("{cache_key}.meta.json"));
        let parsed = validate_url(url)?;
        let meta: CacheMeta = if meta_file.exists() {
            fsutil::read_json(&meta_file).unwrap_or_default()
        } else {
            CacheMeta::default()
        };
        let have_cache = cache_file.is_file();
        let mut last_err: Option<String> = None;
        for attempt in 0..=self.retries {
            let mut req = self.client.get(parsed.clone());
            if have_cache {
                if let Some(etag) = &meta.etag {
                    req = req.header(IF_NONE_MATCH, etag);
                }
                if let Some(lm) = &meta.last_modified {
                    req = req.header(IF_MODIFIED_SINCE, lm);
                }
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status == StatusCode::NOT_MODIFIED && have_cache {
                        return fs::read(&cache_file).ctx(&cache_file);
                    }
                    if status.is_success() {
                        let new_meta = CacheMeta {
                            etag: resp
                                .headers()
                                .get(ETAG)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.to_string()),
                            last_modified: resp
                                .headers()
                                .get(LAST_MODIFIED)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.to_string()),
                            fetched_at: horizon_core::time::now_unix(),
                        };
                        let bytes = resp
                            .bytes()
                            .await
                            .map_err(|e| HorizonError::Network(format!("body read failed for {url}: {e}")))?;
                        fsutil::atomic_write(&cache_file, &bytes)?;
                        fsutil::atomic_write_json(&meta_file, &new_meta)?;
                        return Ok(bytes.to_vec());
                    }
                    if !Self::is_retryable_status(status) {
                        return Err(HorizonError::Network(format!("GET {url} -> HTTP {status}")));
                    }
                    last_err = Some(format!("HTTP {status}"));
                }
                Err(e) => last_err = Some(e.to_string()),
            }
            if attempt < self.retries {
                tokio::time::sleep(Self::backoff(attempt)).await;
            }
        }
        if have_cache {
            // Offline fallback: cached metadata remains usable.
            return fs::read(&cache_file).ctx(&cache_file);
        }
        Err(HorizonError::Network(format!(
            "GET {url} failed after {} attempts: {}",
            self.retries + 1,
            last_err.unwrap_or_else(|| "unknown error".into())
        )))
    }

    /// Unconditional refresh of a cached resource (ignores ETag).
    pub async fn refresh_bytes_cached(&self, url: &str, cache_key: &str) -> Result<Vec<u8>> {
        let cache_file = self.meta_cache_dir.join(format!("{cache_key}.json"));
        let meta_file = self.meta_cache_dir.join(format!("{cache_key}.meta.json"));
        let bytes = self.get_bytes(url, 64 * 1024 * 1024).await?;
        fsutil::atomic_write(&cache_file, &bytes)?;
        let meta = CacheMeta {
            etag: None,
            last_modified: None,
            fetched_at: horizon_core::time::now_unix(),
        };
        fsutil::atomic_write_json(&meta_file, &meta)?;
        Ok(bytes)
    }

    pub async fn get_json_cached(&self, url: &str, cache_key: &str) -> Result<Value> {
        let bytes = self.get_bytes_cached(url, cache_key).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| HorizonError::Network(format!("invalid JSON from {url}: {e}")))
    }

    /// Download a file with resume support to a deterministic `.part` file.
    async fn download_to_part(&self, spec: &DownloadSpec) -> Result<PathBuf> {
        let parsed = validate_url(&spec.url)?;
        let url_hash = sha256_hex(spec.url.as_bytes());
        let part = self.tmp_dir.join(format!("dl-{}.part", &url_hash[..24]));
        // If a complete partial file already matches expected size/hash, reuse it.
        if part.is_file() {
            if let Some(sz) = spec.size {
                if part.metadata().map(|m| m.len()).unwrap_or(0) == sz && verify_spec(&part, spec).is_ok() {
                    return Ok(part);
                }
            }
        }
        let mut last_err: Option<String> = None;
        for attempt in 0..=self.retries {
            let existing = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
            let mut req = self.client.get(parsed.clone());
            let resuming = existing > 0
                && match spec.size {
                    Some(sz) => existing < sz,
                    None => true,
                };
            if resuming {
                req = req.header(RANGE, format!("bytes={existing}-"));
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(e.to_string());
                    if attempt < self.retries {
                        tokio::time::sleep(Self::backoff(attempt)).await;
                    }
                    continue;
                }
            };
            let status = resp.status();
            if status == StatusCode::RANGE_NOT_SATISFIABLE && existing > 0 {
                // Partial file may already be complete or stale; verify or restart.
                if spec.size == Some(existing) && verify_spec(&part, spec).is_ok() {
                    return Ok(part);
                }
                let _ = fs::remove_file(&part);
                continue;
            }
            if !status.is_success() {
                if Self::is_retryable_status(status) {
                    last_err = Some(format!("HTTP {status}"));
                    if attempt < self.retries {
                        tokio::time::sleep(Self::backoff(attempt)).await;
                    }
                    continue;
                }
                return Err(HorizonError::Network(format!(
                    "download {} -> HTTP {status}",
                    spec.url
                )));
            }
            let append = status == StatusCode::PARTIAL_CONTENT && existing > 0;
            let mut file = if append {
                OpenOptions::new().create(true).append(true).open(&part).ctx(&part)?
            } else {
                File::create(&part).ctx(&part)?
            };
            let mut stream = resp.bytes_stream();
            let mut write_err: Option<std::io::Error> = None;
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(bytes) => {
                        if let Err(e) = file.write_all(&bytes) {
                            write_err = Some(e);
                            break;
                        }
                    }
                    Err(e) => {
                        write_err = Some(std::io::Error::new(std::io::ErrorKind::Other, e.to_string()));
                        break;
                    }
                }
            }
            drop(file);
            if let Some(e) = write_err {
                last_err = Some(format!("stream interrupted: {e}"));
                if attempt < self.retries {
                    tokio::time::sleep(Self::backoff(attempt)).await;
                }
                continue;
            }
            // Verify size and hashes.
            let actual_size = fs::metadata(&part).ctx(&part)?.len();
            if let Some(expected) = spec.size {
                if actual_size != expected {
                    last_err = Some(format!(
                        "size mismatch: expected {expected}, got {actual_size}"
                    ));
                    if actual_size > expected {
                        let _ = fs::remove_file(&part);
                    }
                    if attempt < self.retries {
                        tokio::time::sleep(Self::backoff(attempt)).await;
                    }
                    continue;
                }
            }
            match verify_spec(&part, spec) {
                Ok(()) => return Ok(part),
                Err(e) => {
                    last_err = Some(e.to_string());
                    let _ = fs::remove_file(&part);
                    if attempt < self.retries {
                        tokio::time::sleep(Self::backoff(attempt)).await;
                    }
                    continue;
                }
            }
        }
        Err(HorizonError::Network(format!(
            "download {} failed after {} attempts: {}",
            spec.url,
            self.retries + 1,
            last_err.unwrap_or_else(|| "unknown error".into())
        )))
    }

    /// Download an artifact into the content-addressed object pool.
    pub async fn download_to_object(
        &self,
        spec: &DownloadSpec,
        objects: &ObjectStore,
    ) -> Result<ObjectDownload> {
        objects.ensure_root()?;
        // Fast path: known sha256 object already present and valid.
        if let Some(expected_sha256) = &spec.sha256 {
            let lower = expected_sha256.to_ascii_lowercase();
            let path = objects.object_path(&lower)?;
            if path.is_file() {
                let size = fs::metadata(&path).ctx(&path)?.len();
                let size_ok = spec.size.map(|s| s == size).unwrap_or(true);
                if size_ok && objects.verify(&lower)? {
                    // Also validate weaker hashes if requested and cheap.
                    if let Some(sha1) = &spec.sha1 {
                        if !sha1_file(&path)?.eq_ignore_ascii_case(sha1) {
                            return Err(HorizonError::Integrity(format!(
                                "pool object {lower} does not match sha1 {sha1}"
                            )));
                        }
                    }
                    return Ok(ObjectDownload {
                        sha256: lower,
                        object_path: path,
                        size,
                        from_cache: true,
                    });
                }
            }
        }
        let part = self.download_to_part(spec).await?;
        let computed_sha256 = sha256_file(&part)?;
        if let Some(expected) = &spec.sha256 {
            if !computed_sha256.eq_ignore_ascii_case(expected) {
                let _ = fs::remove_file(&part);
                return Err(HorizonError::Integrity(format!(
                    "sha256 mismatch for {}: expected {expected}, got {computed_sha256}",
                    spec.url
                )));
            }
        }
        let size = fs::metadata(&part).ctx(&part)?.len();
        let (_hash, _sz, object_path) = objects.put_file(&part)?;
        let _ = fs::remove_file(&part);
        Ok(ObjectDownload {
            sha256: computed_sha256,
            object_path,
            size,
            from_cache: false,
        })
    }

    /// Download a file to an explicit destination (not pooled), verified and renamed atomically.
    pub async fn download_to_path(&self, spec: &DownloadSpec, dest: &Path) -> Result<(String, u64)> {
        let part = self.download_to_part(spec).await?;
        let sha256 = sha256_file(&part)?;
        let size = fs::metadata(&part).ctx(&part)?.len();
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).ctx(parent)?;
        }
        // Move (rename) into destination; fall back to copy+remove across filesystems.
        match fs::rename(&part, dest) {
            Ok(()) => {}
            Err(_) => {
                fsutil::copy_file_exact(&part, dest)?;
                let _ = fs::remove_file(&part);
            }
        }
        Ok((sha256, size))
    }

    /// Download many artifacts concurrently, preserving input order.
    pub async fn download_many(
        &self,
        specs: &[DownloadSpec],
        objects: &ObjectStore,
        concurrency: usize,
    ) -> Vec<std::result::Result<ObjectDownload, HorizonError>> {
        let conc = concurrency.max(1);
        // buffer_unordered loses order, so each future carries its input index.
        let indexed: Vec<_> = stream::iter(specs.iter().cloned().enumerate().map(|(i, spec)| async move {
            (i, self.download_to_object(&spec, objects).await)
        }))
        .buffer_unordered(conc)
        .collect()
        .await;
        let mut ordered: Vec<Option<std::result::Result<ObjectDownload, HorizonError>>> =
            (0..specs.len()).map(|_| None).collect();
        for (i, r) in indexed {
            ordered[i] = Some(r);
        }
        ordered
            .into_iter()
            .map(|o| o.unwrap_or_else(|| Err(HorizonError::Other("missing download result".into()))))
            .collect()
    }

    pub fn temp_file(&self, prefix: &str) -> PathBuf {
        let n = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        self.tmp_dir
            .join(format!("{prefix}-{}-{}-{n}", std::process::id(), horizon_core::time::now_millis()))
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

fn verify_spec(path: &Path, spec: &DownloadSpec) -> Result<()> {
    if let Some(expected) = &spec.size {
        let actual = fs::metadata(path).ctx(path)?.len();
        if actual != *expected {
            return Err(HorizonError::Integrity(format!(
                "size mismatch for {}: expected {expected}, got {actual}",
                path.display()
            )));
        }
    }
    if let Some(expected) = &spec.sha1 {
        let actual = sha1_file(path)?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(HorizonError::Integrity(format!(
                "sha1 mismatch for {}: expected {expected}, got {actual}",
                path.display()
            )));
        }
    }
    if let Some(expected) = &spec.sha256 {
        let actual = sha256_file(path)?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(HorizonError::Integrity(format!(
                "sha256 mismatch for {}: expected {expected}, got {actual}",
                path.display()
            )));
        }
    }
    if let Some(expected) = &spec.sha512 {
        let actual = sha512_file(path)?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(HorizonError::Integrity(format!(
                "sha512 mismatch for {}: expected {expected}, got {actual}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Helper used by tests: read a file head for assertions without extra deps.
pub fn file_head(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut f = File::open(path).ctx(path)?;
    let mut buf = vec![0u8; max];
    let n = f.read(&mut buf).ctx(path)?;
    buf.truncate(n);
    Ok(buf)
}

#[allow(dead_code)]
fn _unused(mut f: File) {
    let _ = f.seek(SeekFrom::Start(0));
}
