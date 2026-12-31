//! Commercial licensing client for HORIZON.
//!
//! Licenses are Ed25519-signed tokens bound to a license id and a device id.
//! The client embeds only a public key; the server private key never leaves the
//! backend. Offline use is allowed for a configurable grace period after the
//! last successful online validation, and never beyond the license expiry.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use horizon_core::config::{HorizonConfig, HorizonPaths};
use horizon_core::error::{HorizonError, Result};
use horizon_core::fsutil;
use horizon_core::time::{format_unix, now_unix};
use horizon_crypto::sign::{parse_public_key, Keypair, PublicKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const PRODUCT_ID: &str = "horizon-cli";
pub const TOKEN_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicenseClaims {
    pub v: u32,
    pub license_id: String,
    pub holder: String,
    pub product: String,
    pub edition: String,
    pub device_id: String,
    #[serde(default)]
    pub device_name: Option<String>,
    pub issued_at: i64,
    pub not_before: i64,
    pub expires_at: i64,
    /// Offline use is allowed until this timestamp (capped by expires_at).
    pub offline_grace_until: i64,
    #[serde(default)]
    pub features: Vec<String>,
    pub token_id: String,
    #[serde(default)]
    pub key_id: String,
}

/// Signed license envelope. The Ed25519 signature covers the base64url payload
/// string, so no JSON canonicalisation is needed on either side.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedLicense {
    pub alg: String,
    pub key_id: String,
    pub payload: String,
    pub signature: String,
}

pub fn sign_claims(keypair: &Keypair, claims: &LicenseClaims) -> Result<SignedLicense> {
    let payload_json = serde_json::to_vec(claims)?;
    let payload = B64.encode(&payload_json);
    let signature = B64.encode(keypair.sign(payload.as_bytes()));
    Ok(SignedLicense {
        alg: "Ed25519".into(),
        key_id: claims.key_id.clone(),
        payload,
        signature,
    })
}

pub fn verify_signed(public_key: &PublicKey, signed: &SignedLicense) -> Result<LicenseClaims> {
    if signed.alg != "Ed25519" {
        return Err(HorizonError::License(format!(
            "unsupported license signature algorithm: {}",
            signed.alg
        )));
    }
    public_key.verify_base64(signed.payload.as_bytes(), &signed.signature)?;
    let payload = B64
        .decode(&signed.payload)
        .map_err(|e| HorizonError::License(format!("invalid license payload encoding: {e}")))?;
    let claims: LicenseClaims = serde_json::from_slice(&payload)
        .map_err(|e| HorizonError::License(format!("invalid license payload JSON: {e}")))?;
    if claims.v != TOKEN_VERSION {
        return Err(HorizonError::License(format!(
            "unsupported license token version {}",
            claims.v
        )));
    }
    Ok(claims)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseState {
    pub signed: SignedLicense,
    pub device_id: String,
    pub last_online_check: i64,
    pub server_url: Option<String>,
    pub activated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseStatus {
    pub valid: bool,
    pub reason: Option<String>,
    pub claims: Option<LicenseClaims>,
    pub device_id: String,
    pub last_online_check: Option<i64>,
    pub offline_until: Option<i64>,
    pub offline_grace_hours: u64,
    pub activated_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivationResult {
    pub license: SignedLicense,
    pub message: Option<String>,
    pub server_time: Option<i64>,
}

pub fn license_state_path(paths: &HorizonPaths) -> PathBuf {
    paths.state_dir.join("horizon").join("license.json")
}

pub fn device_id_path(paths: &HorizonPaths) -> PathBuf {
    paths.registry_dir().join("device.id")
}

/// Persistent random device identifier (mode 0600), created on first use.
pub fn device_id(paths: &HorizonPaths) -> Result<String> {
    let path = device_id_path(paths);
    if path.is_file() {
        let raw = std::fs::read_to_string(&path).map_err(|e| HorizonError::io(&path, e))?;
        let id = raw.trim().to_string();
        if !id.is_empty() {
            return Ok(id);
        }
    }
    let id = format!("dev-{}", uuid::Uuid::new_v4());
    fsutil::write_private_file(&path, id.as_bytes())?;
    Ok(id)
}

pub fn load_state(paths: &HorizonPaths) -> Result<Option<LicenseState>> {
    let path = license_state_path(paths);
    if !path.is_file() {
        return Ok(None);
    }
    let state: LicenseState = fsutil::read_json(&path)?;
    Ok(Some(state))
}

pub fn save_state(paths: &HorizonPaths, state: &LicenseState) -> Result<()> {
    let path = license_state_path(paths);
    let data = serde_json::to_vec_pretty(state)?;
    fsutil::write_private_file(&path, &data)
}

pub fn configured_public_key(config: &HorizonConfig) -> Result<PublicKey> {
    if let Ok(env_key) = std::env::var("HORIZON_LICENSE_PUBKEY") {
        if !env_key.trim().is_empty() {
            return parse_public_key(&env_key);
        }
    }
    let raw = config.license.public_key.as_deref().ok_or_else(|| {
        HorizonError::License(
            "license public key is not configured (set `license.public_key` with `horizon config set license.public_key <base64>` or HORIZON_LICENSE_PUBKEY)"
                .into(),
        )
    })?;
    parse_public_key(raw)
}

pub fn offline_until(claims: &LicenseClaims, last_online_check: i64, grace_hours: u64) -> i64 {
    let grace_end = last_online_check.saturating_add((grace_hours as i64).saturating_mul(3600));
    let token_grace = if claims.offline_grace_until > 0 {
        claims.offline_grace_until
    } else {
        i64::MAX
    };
    claims.expires_at.min(token_grace).min(grace_end)
}

#[derive(Debug, Clone)]
enum LocalCheck {
    Valid(LicenseClaims),
    /// Signature valid but offline grace expired -> an online refresh may help.
    NeedsOnline(LicenseClaims, String),
    Invalid(String),
}

fn check_local(state: &LicenseState, public_key: &PublicKey, local_device: &str, grace_hours: u64) -> LocalCheck {
    let claims = match verify_signed(public_key, &state.signed) {
        Ok(c) => c,
        Err(e) => return LocalCheck::Invalid(format!("license signature is invalid: {e}")),
    };
    if claims.product != PRODUCT_ID {
        return LocalCheck::Invalid(format!(
            "license is for product '{}', not '{PRODUCT_ID}'",
            claims.product
        ));
    }
    if claims.device_id != local_device {
        return LocalCheck::Invalid(
            "license is bound to a different device; deactivate it there or activate this device"
                .into(),
        );
    }
    let now = now_unix();
    if now < claims.not_before - 120 {
        return LocalCheck::Invalid(format!(
            "license is not valid before {}",
            format_unix(claims.not_before)
        ));
    }
    if now > claims.expires_at {
        return LocalCheck::Invalid(format!(
            "license expired at {}",
            format_unix(claims.expires_at)
        ));
    }
    let until = offline_until(&claims, state.last_online_check, grace_hours);
    if now > until {
        return LocalCheck::NeedsOnline(
            claims,
            format!(
                "offline grace period ended at {}",
                format_unix(until)
            ),
        );
    }
    LocalCheck::Valid(claims)
}

/// Local license status without any network access.
pub fn license_status(paths: &HorizonPaths, config: &HorizonConfig) -> Result<LicenseStatus> {
    let local_device = device_id(paths)?;
    let grace_hours = config.license.offline_grace_hours;
    let Some(state) = load_state(paths)? else {
        return Ok(LicenseStatus {
            valid: false,
            reason: Some("no license is activated on this device; run `horizon license activate <key>`".into()),
            claims: None,
            device_id: local_device,
            last_online_check: None,
            offline_until: None,
            offline_grace_hours: grace_hours,
            activated_at: None,
        });
    };
    let public_key = match configured_public_key(config) {
        Ok(k) => k,
        Err(e) => {
            return Ok(LicenseStatus {
                valid: false,
                reason: Some(e.to_string()),
                claims: None,
                device_id: local_device,
                last_online_check: Some(state.last_online_check),
                offline_until: None,
                offline_grace_hours: grace_hours,
                activated_at: Some(state.activated_at),
            })
        }
    };
    match check_local(&state, &public_key, &local_device, grace_hours) {
        LocalCheck::Valid(claims) => {
            let until = offline_until(&claims, state.last_online_check, grace_hours);
            Ok(LicenseStatus {
                valid: true,
                reason: None,
                claims: Some(claims),
                device_id: local_device,
                last_online_check: Some(state.last_online_check),
                offline_until: Some(until),
                offline_grace_hours: grace_hours,
                activated_at: Some(state.activated_at),
            })
        }
        LocalCheck::NeedsOnline(claims, reason) => {
            let until = offline_until(&claims, state.last_online_check, grace_hours);
            Ok(LicenseStatus {
                valid: false,
                reason: Some(reason),
                claims: Some(claims),
                device_id: local_device,
                last_online_check: Some(state.last_online_check),
                offline_until: Some(until),
                offline_grace_hours: grace_hours,
                activated_at: Some(state.activated_at),
            })
        }
        LocalCheck::Invalid(reason) => Ok(LicenseStatus {
            valid: false,
            reason: Some(reason),
            claims: None,
            device_id: local_device,
            last_online_check: Some(state.last_online_check),
            offline_until: None,
            offline_grace_hours: grace_hours,
            activated_at: Some(state.activated_at),
        }),
    }
}

fn effective_server_url(config: &HorizonConfig) -> Result<String> {
    if let Ok(env_url) = std::env::var("HORIZON_LICENSE_SERVER_URL") {
        if !env_url.trim().is_empty() {
            return Ok(env_url.trim_end_matches('/').to_string());
        }
    }
    config
        .license
        .server_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim_end_matches('/').to_string())
        .ok_or_else(|| {
            HorizonError::License(
                "license server URL is not configured (set `license.server_url` or HORIZON_LICENSE_SERVER_URL)"
                    .into(),
            )
        })
}

pub struct LicenseClient {
    base_url: String,
    public_key: PublicKey,
    http: reqwest::Client,
    allow_insecure_http: bool,
}

impl LicenseClient {
    pub fn from_config(config: &HorizonConfig) -> Result<Self> {
        let base_url = effective_server_url(config)?;
        let public_key = configured_public_key(config)?;
        let http = reqwest::Client::builder()
            .user_agent(format!("HORIZON-CLI/{}", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(20))
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .build()
            .map_err(|e| HorizonError::License(format!("license HTTP client init failed: {e}")))?;
        Ok(Self {
            base_url,
            public_key,
            http,
            allow_insecure_http: config.license.allow_insecure_http,
        })
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    fn endpoint(&self, path: &str) -> Result<String> {
        let url = format!("{}{}", self.base_url, path);
        let parsed = reqwest::Url::parse(&url)
            .map_err(|e| HorizonError::License(format!("invalid license server URL: {e}")))?;
        match parsed.scheme() {
            "https" => Ok(url),
            "http" => {
                let host = parsed.host_str().unwrap_or("");
                let loopback = host == "127.0.0.1" || host == "localhost" || host == "::1";
                if self.allow_insecure_http && loopback {
                    Ok(url)
                } else {
                    Err(HorizonError::License(
                        "license server must use HTTPS with TLS 1.3 (plain HTTP is only allowed for loopback with license.allow_insecure_http=true for development/testing)"
                            .into(),
                    ))
                }
            }
            other => Err(HorizonError::License(format!(
                "unsupported license server scheme: {other}"
            ))),
        }
    }

    async fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<(u16, serde_json::Value)> {
        let url = self.endpoint(path)?;
        let resp = self
            .http
            .post(&url)
            .json(body)
            .send()
            .await
            .map_err(|e| HorizonError::License(format!("license server request failed: {e}")))?;
        let status = resp.status().as_u16();
        let value: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        Ok((status, value))
    }

    fn server_error(status: u16, value: &serde_json::Value) -> HorizonError {
        let code = value.get("error").and_then(|v| v.as_str()).unwrap_or("error");
        let message = value
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("license server rejected the request");
        HorizonError::License(format!("{code}: {message} (HTTP {status})"))
    }

    pub async fn activate(&self, license_key: &str, device_id: &str) -> Result<ActivationResult> {
        let hostname = std::fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("HOSTNAME").ok());
        let body = serde_json::json!({
            "license_key": license_key.trim(),
            "device_id": device_id,
            "device_name": hostname,
            "app_version": env!("CARGO_PKG_VERSION"),
        });
        let (status, value) = self.post_json("/v1/activate", &body).await?;
        if status != 200 {
            return Err(Self::server_error(status, &value));
        }
        let license: SignedLicense = serde_json::from_value(
            value.get("license").cloned().unwrap_or(serde_json::Value::Null),
        )
        .map_err(|e| HorizonError::License(format!("invalid license response: {e}")))?;
        let claims = verify_signed(&self.public_key, &license)?;
        if claims.device_id != device_id {
            return Err(HorizonError::License(
                "activated license is bound to a different device id".into(),
            ));
        }
        Ok(ActivationResult {
            license,
            message: value.get("message").and_then(|v| v.as_str()).map(|s| s.to_string()),
            server_time: value.get("server_time").and_then(|v| v.as_i64()),
        })
    }

    pub async fn validate(&self, signed: &SignedLicense) -> Result<ActivationResult> {
        self.signed_call("/v1/validate", signed).await
    }

    pub async fn renew(&self, signed: &SignedLicense) -> Result<ActivationResult> {
        self.signed_call("/v1/renew", signed).await
    }

    async fn signed_call(&self, path: &str, signed: &SignedLicense) -> Result<ActivationResult> {
        let body = serde_json::json!({ "license": signed });
        let (status, value) = self.post_json(path, &body).await?;
        if status != 200 {
            return Err(Self::server_error(status, &value));
        }
        let license: SignedLicense = serde_json::from_value(
            value.get("license").cloned().unwrap_or(serde_json::Value::Null),
        )
        .map_err(|e| HorizonError::License(format!("invalid license response: {e}")))?;
        verify_signed(&self.public_key, &license)?;
        Ok(ActivationResult {
            license,
            message: value.get("message").and_then(|v| v.as_str()).map(|s| s.to_string()),
            server_time: value.get("server_time").and_then(|v| v.as_i64()),
        })
    }

    pub async fn deactivate(&self, signed: &SignedLicense) -> Result<String> {
        let body = serde_json::json!({ "license": signed });
        let (status, value) = self.post_json("/v1/deactivate", &body).await?;
        if status != 200 {
            return Err(Self::server_error(status, &value));
        }
        Ok(value
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("device deactivated")
            .to_string())
    }
}

fn audit_event(paths: &HorizonPaths, action: &str, details: &serde_json::Value) {
    // License operations are also recorded in the registry audit trail when a
    // registry is available; use a lightweight append-only audit file here so
    // licensing works even without opening the full manager.
    let path = paths.state_dir.join("horizon").join("license-audit.jsonl");
    let line = serde_json::json!({
        "ts": now_unix(),
        "action": action,
        "details": details,
    });
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(f, "{}", line);
    }
}

pub async fn activate_license(paths: &HorizonPaths, config: &HorizonConfig, license_key: &str) -> Result<LicenseState> {
    if license_key.trim().is_empty() {
        return Err(HorizonError::InvalidInput("license key is empty".into()));
    }
    let client = LicenseClient::from_config(config)?;
    let dev = device_id(paths)?;
    let result = client.activate(license_key, &dev).await?;
    let now = now_unix();
    let state = LicenseState {
        signed: result.license,
        device_id: dev,
        last_online_check: now,
        server_url: Some(client.base_url.clone()),
        activated_at: now,
    };
    save_state(paths, &state)?;
    audit_event(paths, "activate", &serde_json::json!({"license_id": verify_signed(client.public_key(), &state.signed).map(|c| c.license_id).ok()}));
    Ok(state)
}

pub async fn validate_license_online(paths: &HorizonPaths, config: &HorizonConfig) -> Result<LicenseState> {
    let Some(mut state) = load_state(paths)? else {
        return Err(HorizonError::License("no license is activated on this device".into()));
    };
    let client = LicenseClient::from_config(config)?;
    let result = client.validate(&state.signed).await?;
    let claims = verify_signed(client.public_key(), &result.license)?;
    if claims.device_id != state.device_id {
        return Err(HorizonError::License("server returned a license for a different device".into()));
    }
    state.signed = result.license;
    state.last_online_check = now_unix();
    save_state(paths, &state)?;
    audit_event(paths, "validate", &serde_json::json!({"license_id": claims.license_id, "expires_at": claims.expires_at}));
    Ok(state)
}

pub async fn renew_license(paths: &HorizonPaths, config: &HorizonConfig) -> Result<LicenseState> {
    let Some(mut state) = load_state(paths)? else {
        return Err(HorizonError::License("no license is activated on this device".into()));
    };
    let client = LicenseClient::from_config(config)?;
    let result = client.renew(&state.signed).await?;
    let claims = verify_signed(client.public_key(), &result.license)?;
    if claims.device_id != state.device_id {
        return Err(HorizonError::License("server returned a license for a different device".into()));
    }
    state.signed = result.license;
    state.last_online_check = now_unix();
    save_state(paths, &state)?;
    audit_event(paths, "renew", &serde_json::json!({"license_id": claims.license_id, "expires_at": claims.expires_at}));
    Ok(state)
}

pub async fn deactivate_license(paths: &HorizonPaths, config: &HorizonConfig) -> Result<String> {
    let Some(state) = load_state(paths)? else {
        return Err(HorizonError::License("no license is activated on this device".into()));
    };
    let client = LicenseClient::from_config(config)?;
    let msg = client.deactivate(&state.signed).await?;
    let path = license_state_path(paths);
    if path.exists() {
        std::fs::remove_file(&path).map_err(|e| HorizonError::io(&path, e))?;
    }
    audit_event(paths, "deactivate", &serde_json::json!({}));
    Ok(msg)
}

/// Ensure the installation has a valid license. Tries an online validation
/// when the local offline grace period has ended, then fails closed with a
/// clear LicenseRequired error.
pub async fn ensure_licensed(paths: &HorizonPaths, config: &HorizonConfig) -> Result<LicenseClaims> {
    let local = license_status(paths, config)?;
    if local.valid {
        return Ok(local.claims.unwrap());
    }
    let reason = local.reason.clone().unwrap_or_else(|| "license is not valid".into());
    let has_state = load_state(paths)?.is_some();
    let server_configured = effective_server_url(config).is_ok() && configured_public_key(config).is_ok();
    if has_state && server_configured {
        match validate_license_online(paths, config).await {
            Ok(state) => {
                let client = LicenseClient::from_config(config)?;
                let claims = verify_signed(client.public_key(), &state.signed)?;
                let now = now_unix();
                if now <= claims.expires_at && now >= claims.not_before - 120 {
                    return Ok(claims);
                }
                return Err(HorizonError::LicenseRequired(format!(
                    "license validation returned an invalid license: {reason}"
                )));
            }
            Err(e) => {
                return Err(HorizonError::LicenseRequired(format!(
                    "{reason}; online validation failed: {e}. Run `horizon license validate` when online or activate a license."
                )));
            }
        }
    }
    Err(HorizonError::LicenseRequired(format!(
        "{reason}. HORIZON is a commercial product and launching requires an active license."
    )))
}

#[allow(dead_code)]
pub fn license_file_exists(paths: &HorizonPaths) -> bool {
    license_state_path(paths).is_file()
}

#[allow(dead_code)]
fn _unused(_: &Path) {}
