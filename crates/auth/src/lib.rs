//! Microsoft authentication for Minecraft Java Edition.
//!
//! Flow: OAuth 2.0 Authorization Code + PKCE (public client, no embedded secret),
//! loopback redirect, state validation, token exchange, Xbox Live, XSTS,
//! Minecraft Services login, profile, entitlements check, secure token storage
//! (Secret Service via `secret-tool`, encrypted fallback file) and session refresh.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use horizon_core::config::AuthEndpointsConfig;
use horizon_core::error::{HorizonError, Result};
use horizon_crypto::aead::{open_prefixed, random_bytes, seal_prefixed};
use horizon_crypto::hash::sha256_hex;
use horizon_crypto::keystore::KeyStore;
use horizon_core::config::HorizonPaths;
use horizon_core::fsutil;
use horizon_downloader::validate_url;
use horizon_minecraft::launch::AuthSession;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use url::Url;

pub const SCOPE: &str = "XboxLive.signin offline_access";
pub const MICROSOFT_AUTHORIZE_URL: &str = "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize";
pub const MICROSOFT_TOKEN_URL: &str = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token";
pub const XBL_URL: &str = "https://user.auth.xboxlive.com/user/authenticate";
pub const XSTS_URL: &str = "https://xsts.auth.xboxlive.com/xsts/authorize";
pub const MC_LOGIN_URL: &str = "https://api.minecraftservices.com/authentication/login_with_xbox";
pub const MC_PROFILE_URL: &str = "https://api.minecraftservices.com/minecraft/profile";
pub const MC_ENTITLEMENTS_URL: &str = "https://api.minecraftservices.com/entitlements/mcstore";

#[derive(Debug, Clone)]
pub struct AuthEndpoints {
    pub authorize_url: String,
    pub token_url: String,
    pub xbl_url: String,
    pub xsts_url: String,
    pub mc_login_url: String,
    pub mc_profile_url: String,
    pub mc_entitlements_url: String,
}

impl Default for AuthEndpoints {
    fn default() -> Self {
        Self {
            authorize_url: MICROSOFT_AUTHORIZE_URL.into(),
            token_url: MICROSOFT_TOKEN_URL.into(),
            xbl_url: XBL_URL.into(),
            xsts_url: XSTS_URL.into(),
            mc_login_url: MC_LOGIN_URL.into(),
            mc_profile_url: MC_PROFILE_URL.into(),
            mc_entitlements_url: MC_ENTITLEMENTS_URL.into(),
        }
    }
}

impl From<&AuthEndpointsConfig> for AuthEndpoints {
    fn from(c: &AuthEndpointsConfig) -> Self {
        Self {
            authorize_url: c.authorize_url.clone(),
            token_url: c.token_url.clone(),
            xbl_url: c.xbl_url.clone(),
            xsts_url: c.xsts_url.clone(),
            mc_login_url: c.mc_login_url.clone(),
            mc_profile_url: c.mc_profile_url.clone(),
            mc_entitlements_url: c.mc_entitlements_url.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    pub fn generate() -> Self {
        // 64 random bytes -> 86 base64url chars (within RFC 7636 43..128).
        let raw = random_bytes::<64>();
        let verifier = B64URL.encode(raw);
        let challenge = B64URL.encode(sha256_bytes(verifier.as_bytes()));
        Self { verifier, challenge }
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
fn random_state() -> String {
    B64URL.encode(random_bytes::<24>())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MsTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: i64,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McProfile {
    pub id: String,
    pub name: String,
}

/// Full result of an interactive login or refresh.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredTokens {
    pub refresh_token: String,
    pub mc_access_token: String,
    pub mc_expires_at: i64,
    pub profile: McProfile,
    pub xuid: Option<String>,
    pub entitlements_ok: bool,
    pub updated_at: i64,
}

impl std::fmt::Debug for StoredTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredTokens")
            .field("profile", &self.profile)
            .field("xuid", &self.xuid)
            .field("mc_expires_at", &self.mc_expires_at)
            .field("entitlements_ok", &self.entitlements_ok)
            .field("refresh_token", &"<redacted>")
            .field("mc_access_token", &"<redacted>")
            .finish()
    }
}

impl StoredTokens {
    pub fn to_auth_session(&self) -> AuthSession {
        AuthSession {
            username: self.profile.name.clone(),
            uuid: dash_uuid(&self.profile.id),
            access_token: self.mc_access_token.clone(),
            xuid: self.xuid.clone(),
            user_type: "msa".into(),
            client_id: None,
        }
    }
}

/// Validate an OAuth public client id supplied by the operator. The client id
/// is a public identifier (never a secret) but must be a single printable token.
pub fn validate_client_id(raw: &str) -> Result<String> {
    let id = raw.trim();
    if id.is_empty() {
        return Err(HorizonError::Auth(
            "Microsoft OAuth client id is empty. Register a public client in Microsoft Entra ID (Azure portal), add the loopback redirect URI http://localhost/callback, and provide its Application (client) ID via `horizon config set auth.client_id <GUID>` or HORIZON_MS_CLIENT_ID. Never provide a client secret.".into(),
        ));
    }
    if id.len() > 128 || id.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(HorizonError::Auth(
            "Microsoft OAuth client id contains invalid characters (expected a single Application (client) ID token, typically a GUID)".into(),
        ));
    }
    Ok(id.to_string())
}

pub fn dash_uuid(raw: &str) -> String {
    let hex: String = raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return raw.to_string();
    }
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

pub struct AuthClient {
    http: reqwest::Client,
    pub endpoints: AuthEndpoints,
    pub client_id: String,
}

impl AuthClient {
    pub fn new(client_id: impl Into<String>, endpoints: AuthEndpoints) -> Result<Self> {
        let client_id = validate_client_id(&client_id.into())?;
        let http = reqwest::Client::builder()
            .user_agent("HORIZON-CLI/0.1")
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| HorizonError::Auth(format!("HTTP client init failed: {e}")))?;
        Ok(Self {
            http,
            endpoints,
            client_id,
        })
    }

    pub fn authorize_url(&self, redirect_uri: &str, state: &str, pkce: &Pkce) -> Result<String> {
        let mut url = Url::parse(&self.endpoints.authorize_url)
            .map_err(|e| HorizonError::Auth(format!("invalid authorize URL: {e}")))?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_mode", "query")
            .append_pair("scope", SCOPE)
            .append_pair("state", state)
            .append_pair("code_challenge", &pkce.challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("prompt", "select_account");
        Ok(url.to_string())
    }

    async fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<serde_json::Value> {
        validate_url(url).map_err(|e| HorizonError::Auth(e.to_string()))?;
        let resp = self
            .http
            .post(url)
            .form(form)
            .send()
            .await
            .map_err(|e| HorizonError::Auth(format!("token endpoint request failed: {e}")))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| HorizonError::Auth(format!("token endpoint read failed: {e}")))?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| HorizonError::Auth(format!("token endpoint returned invalid JSON (HTTP {status})")))?;
        if !status.is_success() {
            let err = value.get("error").and_then(|v| v.as_str()).unwrap_or("unknown_error");
            let desc = value
                .get("error_description")
                .and_then(|v| v.as_str())
                .unwrap_or("no description");
            let short: String = desc.chars().take(240).collect();
            return Err(HorizonError::Auth(format!(
                "Microsoft token endpoint error: {err}: {short}"
            )));
        }
        Ok(value)
    }

    pub async fn exchange_code(&self, code: &str, redirect_uri: &str, verifier: &str) -> Result<MsTokens> {
        let value = self
            .post_form(
                &self.endpoints.token_url,
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", &self.client_id),
                    ("code", code),
                    ("redirect_uri", redirect_uri),
                    ("code_verifier", verifier),
                    ("scope", SCOPE),
                ],
            )
            .await?;
        parse_ms_tokens(&value, None)
    }

    pub async fn refresh_ms(&self, refresh_token: &str) -> Result<MsTokens> {
        let value = self
            .post_form(
                &self.endpoints.token_url,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", &self.client_id),
                    ("refresh_token", refresh_token),
                    ("scope", SCOPE),
                ],
            )
            .await?;
        parse_ms_tokens(&value, Some(refresh_token))
    }

    async fn xbox_live(&self, ms_access_token: &str) -> Result<(String, String)> {
        let url = validate_url(&self.endpoints.xbl_url).map_err(|e| HorizonError::Auth(e.to_string()))?;
        let body = serde_json::json!({
            "Properties": {
                "AuthMethod": "RPS",
                "SiteName": "user.auth.xboxlive.com",
                "RpsTicket": format!("d={ms_access_token}")
            },
            "RelyingParty": "http://auth.xboxlive.com",
            "TokenType": "JWT"
        });
        let resp = self
            .http
            .post(url)
            .header("x-xbl-contract-version", "1")
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| HorizonError::Auth(format!("Xbox Live request failed: {e}")))?;
        let status = resp.status();
        let value: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| HorizonError::Auth(format!("Xbox Live invalid response: {e}")))?;
        if !status.is_success() {
            let detail = api_error_snippet(&value);
            return Err(HorizonError::Auth(format!(
                "Xbox Live authentication failed (HTTP {status}){detail}"
            )));
        }
        let token = value
            .get("Token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| HorizonError::Auth("Xbox Live response missing Token".into()))?
            .to_string();
        let uhs = value
            .pointer("/DisplayClaims/xui/0/uhs")
            .and_then(|v| v.as_str())
            .ok_or_else(|| HorizonError::Auth("Xbox Live response missing uhs".into()))?
            .to_string();
        Ok((token, uhs))
    }

    async fn xsts(&self, xbl_token: &str) -> Result<(String, String, Option<String>)> {
        let url = validate_url(&self.endpoints.xsts_url).map_err(|e| HorizonError::Auth(e.to_string()))?;
        let body = serde_json::json!({
            "Properties": {
                "SandboxId": "RETAIL",
                "UserTokens": [xbl_token]
            },
            "RelyingParty": "rp://api.minecraftservices.com/",
            "TokenType": "JWT"
        });
        let resp = self
            .http
            .post(url)
            .header("x-xbl-contract-version", "1")
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| HorizonError::Auth(format!("XSTS request failed: {e}")))?;
        let status = resp.status();
        let value: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let xerr = value
                .get("XErr")
                .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                .unwrap_or(0);
            let msg = match xerr {
                2148916233 => "this Microsoft account has no Xbox profile (create one at xbox.com first)",
                2148916235 => "Xbox Live is not available in this account's country or region",
                2148916236 | 2148916237 => "this account requires adult verification (e.g. Xbox Live in South Korea)",
                2148916238 => "child accounts need to be added to a Microsoft family to play",
                2148916227 => "this Xbox account has been suspended",
                _ => "XSTS authorization was rejected",
            };
            let detail = api_error_snippet(&value);
            return Err(HorizonError::Auth(format!(
                "Xbox XSTS authorization failed (HTTP {status}, XErr {xerr}): {msg}{detail}"
            )));
        }
        let token = value
            .get("Token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| HorizonError::Auth("XSTS response missing Token".into()))?
            .to_string();
        let uhs = value
            .pointer("/DisplayClaims/xui/0/uhs")
            .and_then(|v| v.as_str())
            .ok_or_else(|| HorizonError::Auth("XSTS response missing uhs".into()))?
            .to_string();
        // XSTS DisplayClaims contain the Xbox user id (xid) when available.
        let xuid = value
            .pointer("/DisplayClaims/xui/0/xid")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            .map(|s| s.to_string());
        Ok((token, uhs, xuid))
    }

    async fn mc_login(&self, xsts_token: &str, uhs: &str) -> Result<(String, i64)> {
        let url = validate_url(&self.endpoints.mc_login_url).map_err(|e| HorizonError::Auth(e.to_string()))?;
        let body = serde_json::json!({
            "identityToken": format!("XBL3.0 x={uhs};{xsts_token}")
        });
        let resp = self
            .http
            .post(url)
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| HorizonError::Auth(format!("Minecraft login request failed: {e}")))?;
        let status = resp.status();
        let value: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let detail = api_error_snippet(&value);
            let hint = if detail.to_ascii_lowercase().contains("invalid app registration") {
                " – this Azure app registration is not on Mojang's allow list for the Java Edition game service APIs. New third-party applications must request access in Mojang's review process (https://aka.ms/mce-reviewappid; see https://aka.ms/AppRegInfo); until approved, Minecraft Services rejects the login even though Microsoft/Xbox/XSTS succeeded."
            } else if status == reqwest::StatusCode::FORBIDDEN {
                " – Minecraft Services rejected the login for this account. Most often the Microsoft account does not own Minecraft: Java Edition (or Minecraft is on a different Microsoft account), or the Xbox account is restricted; XSTS login itself succeeded."
            } else {
                ""
            };
            return Err(HorizonError::Auth(format!(
                "Minecraft Services login failed (HTTP {status}){detail}{hint}"
            )));
        }
        let token = value
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| HorizonError::Auth("Minecraft login response missing access_token".into()))?
            .to_string();
        let expires_in = value.get("expires_in").and_then(|v| v.as_i64()).unwrap_or(86400);
        Ok((token, horizon_core::time::now_unix() + expires_in))
    }

    async fn mc_profile(&self, mc_access_token: &str) -> Result<McProfile> {
        let url = validate_url(&self.endpoints.mc_profile_url).map_err(|e| HorizonError::Auth(e.to_string()))?;
        let resp = self
            .http
            .get(url)
            .bearer_auth(mc_access_token)
            .send()
            .await
            .map_err(|e| HorizonError::Auth(format!("profile request failed: {e}")))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(HorizonError::Auth(
                "this Microsoft account does not own Minecraft: Java Edition (profile not found)".into(),
            ));
        }
        if !status.is_success() {
            return Err(HorizonError::Auth(format!(
                "Minecraft profile request failed (HTTP {status})"
            )));
        }
        let value: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| HorizonError::Auth(format!("invalid profile response: {e}")))?;
        let id = value
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| HorizonError::Auth("profile response missing id".into()))?
            .to_string();
        let name = value
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| HorizonError::Auth("profile response missing name".into()))?
            .to_string();
        Ok(McProfile { id, name })
    }

    async fn mc_entitlements(&self, mc_access_token: &str) -> Result<bool> {
        let url = validate_url(&self.endpoints.mc_entitlements_url).map_err(|e| HorizonError::Auth(e.to_string()))?;
        let resp = self
            .http
            .get(url)
            .bearer_auth(mc_access_token)
            .send()
            .await
            .map_err(|e| HorizonError::Auth(format!("entitlements request failed: {e}")))?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(HorizonError::Auth(format!(
                "Minecraft entitlements request was not authorized (HTTP {status}); the session token may be invalid"
            )));
        }
        if !status.is_success() {
            // 404 or transient service errors: ownership is not confirmed by
            // this endpoint (profile lookup already succeeded).
            return Ok(false);
        }
        let value: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        let items = value
            .get("items")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        Ok(items > 0)
    }

    /// Complete Xbox Live -> XSTS -> Minecraft chain and fetch profile/entitlements.
    pub async fn complete_chain(&self, refresh_token: &str, ms_access_token: &str) -> Result<StoredTokens> {
        let (xbl_token, _uhs) = self.xbox_live(ms_access_token).await?;
        let (xsts_token, uhs, xuid) = self.xsts(&xbl_token).await?;
        let (mc_access_token, mc_expires_at) = self.mc_login(&xsts_token, &uhs).await?;
        let profile = self.mc_profile(&mc_access_token).await?;
        let entitlements_ok = self.mc_entitlements(&mc_access_token).await?;
        Ok(StoredTokens {
            refresh_token: refresh_token.to_string(),
            mc_access_token,
            mc_expires_at,
            profile,
            xuid,
            entitlements_ok,
            updated_at: horizon_core::time::now_unix(),
        })
    }

    /// Refresh an existing stored session through Microsoft refresh token -> full chain.
    pub async fn refresh_session(&self, stored: &StoredTokens) -> Result<StoredTokens> {
        let ms = self.refresh_ms(&stored.refresh_token).await?;
        self.complete_chain(&ms.refresh_token, &ms.access_token).await
    }

    /// Run the full interactive Authorization Code + PKCE login.
    /// `on_url` receives the authorize URL the user must open in a browser.
    pub async fn interactive_login<F: FnOnce(&str)>(
        &self,
        timeout: Duration,
        on_url: F,
    ) -> Result<StoredTokens> {
        let pkce = Pkce::generate();
        let state = random_state();
        let server = tiny_http::Server::http("127.0.0.1:0")
            .map_err(|e| HorizonError::Auth(format!("cannot bind loopback callback server: {e}")))?;
        let port = server
            .server_addr()
            .to_ip()
            .map(|a| a.port())
            .ok_or_else(|| HorizonError::Auth("cannot determine loopback callback port".into()))?;
        // Microsoft Entra ID matches loopback redirect URIs on `localhost`
        // ignoring the ephemeral port (RFC 8252). Registering
        // `http://localhost/callback` in the Azure portal is sufficient; the
        // literal 127.0.0.1 host would require an application manifest edit.
        // The callback server itself still listens on loopback only.
        let redirect_uri = format!("http://localhost:{port}/callback");
        let auth_url = self.authorize_url(&redirect_uri, &state, &pkce)?;
        on_url(&auth_url);

        let code = wait_for_callback(server, &state, timeout)?;
        let ms = self.exchange_code(&code, &redirect_uri, &pkce.verifier).await?;
        self.complete_chain(&ms.refresh_token, &ms.access_token).await
    }
}

/// Short, safe error text from an API error JSON (never includes tokens).
fn api_error_snippet(value: &serde_json::Value) -> String {
    for key in ["errorMessage", "message", "error_description", "error", "errorType"] {
        if let Some(s) = value.get(key).and_then(|v| v.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                let short: String = s.chars().take(240).collect();
                return format!(": {short}");
            }
        }
    }
    String::new()
}

fn parse_ms_tokens(value: &serde_json::Value, previous_refresh: Option<&str>) -> Result<MsTokens> {
    let access_token = value
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| HorizonError::Auth("token response missing access_token".into()))?
        .to_string();
    let refresh_token = value
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| previous_refresh.map(|s| s.to_string()))
        .ok_or_else(|| HorizonError::Auth("token response missing refresh_token".into()))?;
    let expires_in = value.get("expires_in").and_then(|v| v.as_i64()).unwrap_or(3600);
    Ok(MsTokens {
        access_token,
        refresh_token,
        expires_at: horizon_core::time::now_unix() + expires_in,
        token_type: value.get("token_type").and_then(|v| v.as_str()).map(|s| s.to_string()),
        scope: value.get("scope").and_then(|v| v.as_str()).map(|s| s.to_string()),
    })
}

fn wait_for_callback(server: tiny_http::Server, expected_state: &str, timeout: Duration) -> Result<String> {
    let deadline = Instant::now() + timeout;
    let respond = |request: tiny_http::Request, status: u16, body: &str| {
        let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
        let response = tiny_http::Response::from_string(body).with_status_code(status).with_header(header);
        let _ = request.respond(response);
    };
    loop {
        if Instant::now() >= deadline {
            return Err(HorizonError::Auth(
                "timed out waiting for the Microsoft login callback in the browser".into(),
            ));
        }
        let request = match server.recv_timeout(Duration::from_millis(250)) {
            Ok(Some(r)) => r,
            Ok(None) => continue,
            Err(e) => return Err(HorizonError::Auth(format!("callback server error: {e}"))),
        };
        let raw_url = request.url().to_string();
        let parsed = match Url::parse(&format!("http://127.0.0.1{raw_url}")) {
            Ok(u) => u,
            Err(_) => {
                respond(request, 400, "Bad request");
                continue;
            }
        };
        if parsed.path() != "/callback" {
            respond(request, 404, "Not found");
            continue;
        }
        let params: std::collections::HashMap<String, String> =
            parsed.query_pairs().into_owned().collect();
        if let Some(err) = params.get("error") {
            let desc = params.get("error_description").map(|s| s.as_str()).unwrap_or("");
            let short: String = desc.chars().take(200).collect();
            respond(request, 400, "<h1>HORIZON login failed</h1><p>You can close this window.</p>");
            return Err(HorizonError::Auth(format!("authorization failed: {err}: {short}")));
        }
        if params.get("state").map(|s| s.as_str()) != Some(expected_state) {
            respond(request, 400, "<h1>HORIZON login rejected: invalid state</h1>");
            return Err(HorizonError::Auth(
                "OAuth state mismatch: callback rejected (possible CSRF)".into(),
            ));
        }
        let Some(code) = params.get("code").cloned() else {
            respond(request, 400, "Missing authorization code");
            return Err(HorizonError::Auth("callback missing authorization code".into()));
        };
        respond(
            request,
            200,
            "<html><body><h1>HORIZON: login complete</h1><p>You can close this window and return to the terminal.</p></body></html>",
        );
        return Ok(code);
    }
}

// ====================== secure token storage ======================

const SECRET_SERVICE_LABEL: &str = "HORIZON Microsoft session";
const SECRET_KEY_PURPOSE: &str = "auth:tokens";

fn secret_tool_disabled() -> bool {
    std::env::var("HORIZON_DISABLE_SECRET_SERVICE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn run_with_timeout(program: &str, args: &[&str], stdin_data: Option<&[u8]>) -> Option<std::process::Output> {
    // Use coreutils `timeout` to avoid hanging on locked/inaccessible keyrings.
    let mut cmd = Command::new("timeout");
    cmd.arg("6").arg(program).args(args);
    cmd.stdin(if stdin_data.is_some() { Stdio::piped() } else { Stdio::null() });
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    if let Some(data) = stdin_data {
        use std::io::Write;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(data);
        }
    }
    let out = child.wait_with_output().ok()?;
    if out.status.success() {
        Some(out)
    } else {
        None
    }
}

fn secret_tool_store(secret: &str) -> bool {
    if secret_tool_disabled() {
        return false;
    }
    run_with_timeout(
        "secret-tool",
        &[
            "store",
            "--label",
            SECRET_SERVICE_LABEL,
            "service",
            "horizon",
            "account",
            "microsoft-refresh",
        ],
        Some(secret.as_bytes()),
    )
    .is_some()
}

fn secret_tool_lookup() -> Option<String> {
    if secret_tool_disabled() {
        return None;
    }
    let out = run_with_timeout(
        "secret-tool",
        &["lookup", "service", "horizon", "account", "microsoft-refresh"],
        None,
    )?;
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn secret_tool_clear() -> bool {
    if secret_tool_disabled() {
        return false;
    }
    run_with_timeout(
        "secret-tool",
        &["clear", "service", "horizon", "account", "microsoft-refresh"],
        None,
    )
    .is_some()
}

/// Secure token persistence: Secret Service first, encrypted fallback file
/// (XChaCha20-Poly1305 with a key from the keystore, mode 0600) otherwise.
pub struct TokenStore {
    fallback_file: std::path::PathBuf,
}

impl TokenStore {
    pub fn new(paths: &HorizonPaths) -> Self {
        Self {
            fallback_file: paths.registry_dir().join("auth-tokens.enc"),
        }
    }

    pub fn save(&self, keystore: &mut KeyStore, tokens: &StoredTokens) -> Result<&'static str> {
        let json = serde_json::to_string(tokens)?;
        if secret_tool_store(&json) {
            // Remove a stale fallback file when secret service storage succeeded.
            if self.fallback_file.exists() {
                let _ = std::fs::remove_file(&self.fallback_file);
            }
            return Ok("secret-service");
        }
        let (key_id, key) = keystore.ensure_active_key(SECRET_KEY_PURPOSE)?;
        let nonce = random_bytes::<24>();
        let blob = seal_prefixed(&key, &nonce, key_id.as_bytes(), json.as_bytes())?;
        fsutil::write_private_file(&self.fallback_file, &blob)?;
        Ok("encrypted-file-fallback")
    }

    pub fn load(&self, keystore: &KeyStore) -> Result<Option<StoredTokens>> {
        if let Some(json) = secret_tool_lookup() {
            if let Ok(tokens) = serde_json::from_str::<StoredTokens>(&json) {
                return Ok(Some(tokens));
            }
        }
        if !self.fallback_file.is_file() {
            return Ok(None);
        }
        let blob = std::fs::read(&self.fallback_file).map_err(|e| HorizonError::io(&self.fallback_file, e))?;
        // The key id is needed for AAD; try all auth keys known to the keystore.
        let mut candidates: Vec<String> = keystore
            .describe()
            .into_iter()
            .filter(|(_, purpose, _, _)| purpose == SECRET_KEY_PURPOSE)
            .map(|(id, _, _, _)| id)
            .collect();
        candidates.reverse();
        for key_id in candidates {
            if let Ok(key) = keystore.get_key(&key_id) {
                if let Ok(plain) = open_prefixed(&key, key_id.as_bytes(), &blob) {
                    if let Ok(tokens) = serde_json::from_slice::<StoredTokens>(&plain) {
                        return Ok(Some(tokens));
                    }
                }
            }
        }
        Err(HorizonError::Crypto(
            "stored auth tokens could not be decrypted (keystore key rotated or file tampered); run `horizon auth login` again"
                .into(),
        ))
    }

    pub fn clear(&self, _keystore: &KeyStore) -> Result<bool> {
        let mut removed = false;
        if secret_tool_clear() {
            removed = true;
        }
        if self.fallback_file.exists() {
            std::fs::remove_file(&self.fallback_file).map_err(|e| HorizonError::io(&self.fallback_file, e))?;
            removed = true;
        }
        Ok(removed)
    }

    pub fn fallback_exists(&self) -> bool {
        self.fallback_file.is_file()
    }
}

#[allow(dead_code)]
fn _read(mut r: impl Read) {
    let mut s = String::new();
    let _ = r.read_to_string(&mut s);
}

#[allow(dead_code)]
fn _unused_hash() -> String {
    sha256_hex(b"")
}
