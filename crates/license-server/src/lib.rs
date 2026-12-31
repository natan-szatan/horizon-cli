//! Separate HORIZON licensing backend.
//!
//! * Ed25519-signed license tokens bound to a license and a device.
//! * Device limits, deactivation, renewal and offline grace.
//! * SQLite persistence (licenses, devices, payment events).
//! * HTTPS/TLS 1.3 is expected in production via a TLS-terminating reverse
//!   proxy (the client enforces TLS 1.3); loopback HTTP is for local tests.
//! * Payment provider integration is an explicit, HMAC-authenticated webhook
//!   interface - no fake payment processing is implemented.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use horizon_core::error::{HorizonError, Result};
use horizon_core::time::now_unix;
use horizon_crypto::hash::sha256_hex;
use horizon_crypto::sign::{Keypair, PublicKey};
use horizon_licensing::{sign_claims, verify_signed, LicenseClaims, SignedLicense, PRODUCT_ID, TOKEN_VERSION};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS licenses (
    id TEXT PRIMARY KEY,
    key_hash TEXT NOT NULL UNIQUE,
    holder TEXT NOT NULL,
    edition TEXT NOT NULL,
    product TEXT NOT NULL,
    max_devices INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    features TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    device_name TEXT,
    activated_at INTEGER NOT NULL,
    last_check_at INTEGER,
    active INTEGER NOT NULL,
    deactivated_at INTEGER,
    PRIMARY KEY (license_id, device_id)
);
CREATE TABLE IF NOT EXISTS payment_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    processed_at INTEGER NOT NULL,
    result TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseRow {
    pub id: String,
    pub holder: String,
    pub edition: String,
    pub product: String,
    pub max_devices: u32,
    pub expires_at: i64,
    pub revoked: bool,
    pub created_at: i64,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRow {
    pub license_id: String,
    pub device_id: String,
    pub device_name: Option<String>,
    pub activated_at: i64,
    pub last_check_at: Option<i64>,
    pub active: bool,
    pub deactivated_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub issuer: String,
    pub offline_grace_hours: u64,
    pub default_days: i64,
    pub default_max_devices: u32,
    pub webhook_secret: Option<Vec<u8>>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            issuer: "HORIZON Licensing".into(),
            offline_grace_hours: 72,
            default_days: 365,
            default_max_devices: 3,
            webhook_secret: None,
        }
    }
}

fn map_sql(e: rusqlite::Error) -> HorizonError {
    HorizonError::Other(format!("license DB error: {e}"))
}

fn normalize_key(key: &str) -> String {
    key.trim().to_ascii_uppercase()
}

fn key_hash(key: &str) -> String {
    sha256_hex(normalize_key(key).as_bytes())
}

fn generate_license_key() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    // 16 fresh random bytes -> 16 characters (4 groups of 4).
    let raw = horizon_crypto::aead::random_bytes::<16>();
    let chars: Vec<char> = raw
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    format!(
        "HZRN-{}-{}-{}-{}",
        chars[0..4].iter().collect::<String>(),
        chars[4..8].iter().collect::<String>(),
        chars[8..12].iter().collect::<String>(),
        chars[12..16].iter().collect::<String>()
    )
}

fn row_to_license(r: &rusqlite::Row<'_>) -> rusqlite::Result<LicenseRow> {
    let features_raw: String = r.get(8)?;
    Ok(LicenseRow {
        id: r.get(0)?,
        holder: r.get(1)?,
        edition: r.get(2)?,
        product: r.get(3)?,
        max_devices: r.get::<_, i64>(4)?.max(0) as u32,
        expires_at: r.get(5)?,
        revoked: r.get::<_, i64>(6)? != 0,
        created_at: r.get(7)?,
        features: serde_json::from_str(&features_raw).unwrap_or_default(),
    })
}

const LICENSE_COLS: &str = "id, holder, edition, product, max_devices, expires_at, revoked, created_at, features";

pub struct LicenseServer {
    conn: Mutex<Connection>,
    keypair: Keypair,
    public_key: PublicKey,
    key_id: String,
    opts: ServerOptions,
}

impl LicenseServer {
    pub fn open(db_path: &str, keypair: Keypair, opts: ServerOptions) -> Result<Self> {
        let conn = Connection::open(db_path).map_err(map_sql)?;
        conn.execute_batch(SCHEMA).map_err(map_sql)?;
        let public_key = keypair.public();
        let key_id = format!("ed25519:{}", &public_key.to_base64()[..12]);
        Ok(Self {
            conn: Mutex::new(conn),
            keypair,
            public_key,
            key_id,
            opts,
        })
    }

    pub fn public_key_base64(&self) -> String {
        self.public_key.to_base64()
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn issue_license(
        &self,
        license_key: Option<&str>,
        holder: &str,
        edition: &str,
        days: i64,
        max_devices: u32,
        features: Vec<String>,
    ) -> Result<(String, LicenseRow)> {
        if holder.trim().is_empty() {
            return Err(HorizonError::InvalidInput("holder must not be empty".into()));
        }
        if days <= 0 {
            return Err(HorizonError::InvalidInput("days must be positive".into()));
        }
        let key = license_key
            .map(normalize_key)
            .unwrap_or_else(generate_license_key);
        let h = key_hash(&key);
        let id = Uuid::new_v4().to_string();
        let now = now_unix();
        let expires = now + days * 86400;
        let features_json = serde_json::to_string(&features)?;
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.execute(
                "INSERT INTO licenses(id, key_hash, holder, edition, product, max_devices, expires_at, revoked, created_at, features)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,0,?8,?9)",
                params![id, h, holder, edition, PRODUCT_ID, max_devices as i64, expires, now, features_json],
            )
            .map_err(map_sql)?;
        }
        let row = self.get_license(&id)?.ok_or_else(|| HorizonError::Other("license insert failed".into()))?;
        Ok((key, row))
    }

    pub fn get_license(&self, id: &str) -> Result<Option<LicenseRow>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            &format!("SELECT {LICENSE_COLS} FROM licenses WHERE id = ?1"),
            params![id],
            row_to_license,
        )
        .optional()
        .map_err(map_sql)
    }

    pub fn find_license_by_key(&self, key: &str) -> Result<Option<LicenseRow>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            &format!("SELECT {LICENSE_COLS} FROM licenses WHERE key_hash = ?1"),
            params![key_hash(key)],
            row_to_license,
        )
        .optional()
        .map_err(map_sql)
    }

    pub fn revoke_license(&self, license_key: Option<&str>, license_id: Option<&str>) -> Result<LicenseRow> {
        let lic = if let Some(id) = license_id {
            self.get_license(id)?
        } else if let Some(key) = license_key {
            self.find_license_by_key(key)?
        } else {
            None
        }
        .ok_or_else(|| HorizonError::NotFound("license not found".into()))?;
        let now = now_unix();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("UPDATE licenses SET revoked = 1 WHERE id = ?1", params![lic.id])
            .map_err(map_sql)?;
        conn.execute(
            "UPDATE devices SET active = 0, deactivated_at = ?1 WHERE license_id = ?2 AND active = 1",
            params![now, lic.id],
        )
        .map_err(map_sql)?;
        drop(conn);
        Ok(self.get_license(&lic.id)?.unwrap_or(lic))
    }

    pub fn list_licenses(&self) -> Result<Vec<LicenseRow>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare(&format!("SELECT {LICENSE_COLS} FROM licenses ORDER BY created_at DESC"))
            .map_err(map_sql)?;
        let rows = stmt
            .query_map([], row_to_license)
            .map_err(map_sql)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_sql)?;
        Ok(rows)
    }

    pub fn list_devices(&self, license_id: &str) -> Result<Vec<DeviceRow>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT license_id, device_id, device_name, activated_at, last_check_at, active, deactivated_at FROM devices WHERE license_id = ?1 ORDER BY activated_at")
            .map_err(map_sql)?;
        let rows = stmt
            .query_map(params![license_id], |r| {
                Ok(DeviceRow {
                    license_id: r.get(0)?,
                    device_id: r.get(1)?,
                    device_name: r.get(2)?,
                    activated_at: r.get(3)?,
                    last_check_at: r.get(4)?,
                    active: r.get::<_, i64>(5)? != 0,
                    deactivated_at: r.get(6)?,
                })
            })
            .map_err(map_sql)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_sql)?;
        Ok(rows)
    }

    fn active_device_count(&self, license_id: &str) -> Result<u32> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE license_id = ?1 AND active = 1",
                params![license_id],
                |r| r.get(0),
            )
            .map_err(map_sql)?;
        Ok(count.max(0) as u32)
    }

    fn get_device(&self, license_id: &str, device_id: &str) -> Result<Option<DeviceRow>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT license_id, device_id, device_name, activated_at, last_check_at, active, deactivated_at FROM devices WHERE license_id = ?1 AND device_id = ?2",
            params![license_id, device_id],
            |r| {
                Ok(DeviceRow {
                    license_id: r.get(0)?,
                    device_id: r.get(1)?,
                    device_name: r.get(2)?,
                    activated_at: r.get(3)?,
                    last_check_at: r.get(4)?,
                    active: r.get::<_, i64>(5)? != 0,
                    deactivated_at: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(map_sql)
    }

    fn build_token(&self, lic: &LicenseRow, device_id: &str, device_name: Option<&str>) -> Result<SignedLicense> {
        let now = now_unix();
        let claims = LicenseClaims {
            v: TOKEN_VERSION,
            license_id: lic.id.clone(),
            holder: lic.holder.clone(),
            product: PRODUCT_ID.to_string(),
            edition: lic.edition.clone(),
            device_id: device_id.to_string(),
            device_name: device_name.map(|s| s.to_string()),
            issued_at: now,
            not_before: now - 60,
            expires_at: lic.expires_at,
            offline_grace_until: now + (self.opts.offline_grace_hours as i64) * 3600,
            features: lic.features.clone(),
            token_id: Uuid::new_v4().to_string(),
            key_id: self.key_id.clone(),
        };
        sign_claims(&self.keypair, &claims)
    }

    // ---------------- HTTP handlers ----------------

    pub fn handle_request(&self, method: &str, path: &str, headers: &HashMap<String, String>, body: &[u8]) -> (u16, Value) {
        let path_only = path.split('?').next().unwrap_or(path);
        match (method, path_only) {
            ("GET", "/v1/health") => (200, json!({"status": "ok", "time": now_unix(), "key_id": self.key_id})),
            ("GET", "/v1/public-key") => (200, json!({"public_key": self.public_key.to_base64(), "algorithm": "Ed25519", "key_id": self.key_id})),
            ("POST", "/v1/activate") => self.handle_json(body, |v| self.handle_activate(v)),
            ("POST", "/v1/validate") => self.handle_json(body, |v| self.handle_validate(v)),
            ("POST", "/v1/renew") => self.handle_json(body, |v| self.handle_renew(v)),
            ("POST", "/v1/deactivate") => self.handle_json(body, |v| self.handle_deactivate(v)),
            ("POST", "/v1/payments/webhook") => self.handle_payment_webhook(headers, body),
            _ => (404, json!({"error": "not_found", "message": format!("unknown endpoint {method} {path_only}")})),
        }
    }

    fn handle_json(&self, body: &[u8], f: impl FnOnce(&Value) -> (u16, Value)) -> (u16, Value) {
        let value: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return (400, json!({"error": "bad_request", "message": "body is not valid JSON"})),
        };
        f(&value)
    }

    fn handle_activate(&self, body: &Value) -> (u16, Value) {
        let key = body.get("license_key").and_then(|v| v.as_str()).unwrap_or("");
        let device_id = body.get("device_id").and_then(|v| v.as_str()).unwrap_or("");
        let device_name = body.get("device_name").and_then(|v| v.as_str());
        if key.trim().is_empty() || device_id.trim().is_empty() || device_id.len() > 128 {
            return (400, json!({"error": "bad_request", "message": "license_key and device_id are required"}));
        }
        let lic = match self.find_license_by_key(key) {
            Ok(Some(l)) => l,
            Ok(None) => return (404, json!({"error": "invalid_license_key", "message": "license key was not found"})),
            Err(e) => return (500, json!({"error": "server_error", "message": e.to_string()})),
        };
        let now = now_unix();
        if lic.revoked {
            return (403, json!({"error": "license_revoked", "message": "this license has been revoked"}));
        }
        if lic.expires_at <= now {
            return (403, json!({"error": "license_expired", "message": "this license has expired"}));
        }
        let existing = match self.get_device(&lic.id, device_id) {
            Ok(d) => d,
            Err(e) => return (500, json!({"error": "server_error", "message": e.to_string()})),
        };
        if let Some(dev) = existing {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            if dev.active {
                let _ = conn.execute(
                    "UPDATE devices SET last_check_at = ?1 WHERE license_id = ?2 AND device_id = ?3",
                    params![now, lic.id, device_id],
                );
            } else {
                let active: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM devices WHERE license_id = ?1 AND active = 1",
                        params![lic.id],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if active as u32 >= lic.max_devices {
                    return (
                        403,
                        json!({
                            "error": "device_limit_reached",
                            "message": format!("license device limit reached ({} device(s)); deactivate another device first", lic.max_devices),
                            "max_devices": lic.max_devices,
                            "active_devices": active,
                        }),
                    );
                }
                let _ = conn.execute(
                    "UPDATE devices SET active = 1, deactivated_at = NULL, last_check_at = ?1, device_name = COALESCE(?2, device_name) WHERE license_id = ?3 AND device_id = ?4",
                    params![now, device_name, lic.id, device_id],
                );
            }
        } else {
            let active = self.active_device_count(&lic.id).unwrap_or(0);
            if active >= lic.max_devices {
                return (
                    403,
                    json!({
                        "error": "device_limit_reached",
                        "message": format!("license device limit reached ({} device(s)); deactivate another device first", lic.max_devices),
                        "max_devices": lic.max_devices,
                        "active_devices": active,
                    }),
                );
            }
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = conn.execute(
                "INSERT INTO devices(license_id, device_id, device_name, activated_at, last_check_at, active) VALUES(?1,?2,?3,?4,?4,1)",
                params![lic.id, device_id, device_name, now],
            ) {
                return (500, json!({"error": "server_error", "message": e.to_string()}));
            }
        }
        match self.build_token(&lic, device_id, device_name) {
            Ok(token) => (
                200,
                json!({
                    "license": token,
                    "server_time": now,
                    "message": format!("license activated for '{}' (up to {} device(s))", lic.holder, lic.max_devices)
                }),
            ),
            Err(e) => (500, json!({"error": "server_error", "message": e.to_string()})),
        }
    }

    fn verify_presented_license(&self, body: &Value) -> std::result::Result<(LicenseClaims, LicenseRow, DeviceRow), (u16, Value)> {
        let signed: SignedLicense = match body
            .get("license")
            .cloned()
            .ok_or_else(|| (400, json!({"error": "bad_request", "message": "license object is required"})))
            .and_then(|v| serde_json::from_value(v).map_err(|_| (400, json!({"error": "bad_request", "message": "invalid license object"}))))
        {
            Ok(s) => s,
            Err(e) => return Err(e),
        };
        let claims = match verify_signed(&self.public_key, &signed) {
            Ok(c) => c,
            Err(e) => return Err((401, json!({"error": "invalid_license", "message": e.to_string()}))),
        };
        let lic = match self.get_license(&claims.license_id) {
            Ok(Some(l)) => l,
            _ => return Err((404, json!({"error": "license_not_found", "message": "license no longer exists"}))),
        };
        let now = now_unix();
        if lic.revoked {
            return Err((403, json!({"error": "license_revoked", "message": "this license has been revoked"})));
        }
        if lic.expires_at <= now {
            return Err((403, json!({"error": "license_expired", "message": "this license has expired; renew it to continue"})));
        }
        let dev = match self.get_device(&lic.id, &claims.device_id) {
            Ok(Some(d)) if d.active => d,
            Ok(_) => {
                return Err((
                    403,
                    json!({"error": "device_not_activated", "message": "this device is not activated for the license (deactivated or never activated)"}),
                ))
            }
            Err(e) => return Err((500, json!({"error": "server_error", "message": e.to_string()}))),
        };
        Ok((claims, lic, dev))
    }

    fn refresh_token(&self, body: &Value, extend_offline_only: bool) -> (u16, Value) {
        let (claims, lic, dev) = match self.verify_presented_license(body) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let now = now_unix();
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let _ = conn.execute(
                "UPDATE devices SET last_check_at = ?1 WHERE license_id = ?2 AND device_id = ?3",
                params![now, lic.id, dev.device_id],
            );
        }
        match self.build_token(&lic, &claims.device_id, dev.device_name.as_deref()) {
            Ok(token) => {
                let message = if extend_offline_only {
                    "license renewed; offline grace refreshed"
                } else {
                    "license validated"
                };
                (
                    200,
                    json!({"license": token, "server_time": now, "message": message}),
                )
            }
            Err(e) => (500, json!({"error": "server_error", "message": e.to_string()})),
        }
    }

    fn handle_validate(&self, body: &Value) -> (u16, Value) {
        self.refresh_token(body, false)
    }

    fn handle_renew(&self, body: &Value) -> (u16, Value) {
        self.refresh_token(body, true)
    }

    fn handle_deactivate(&self, body: &Value) -> (u16, Value) {
        let signed: SignedLicense = match body
            .get("license")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
        {
            Some(s) => s,
            None => return (400, json!({"error": "bad_request", "message": "valid license object is required"})),
        };
        // Deactivation only needs a valid signature; it is allowed even if the
        // license expired so that a device slot can always be freed.
        let claims = match verify_signed(&self.public_key, &signed) {
            Ok(c) => c,
            Err(e) => return (401, json!({"error": "invalid_license", "message": e.to_string()})),
        };
        let now = now_unix();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn
            .execute(
                "UPDATE devices SET active = 0, deactivated_at = ?1 WHERE license_id = ?2 AND device_id = ?3 AND active = 1",
                params![now, claims.license_id, claims.device_id],
            )
            .unwrap_or(0);
        if changed == 0 {
            return (404, json!({"error": "device_not_activated", "message": "device was not active for this license"}));
        }
        (200, json!({"ok": true, "message": "device deactivated; the license slot is free again"}))
    }

    fn handle_payment_webhook(&self, headers: &HashMap<String, String>, body: &[u8]) -> (u16, Value) {
        let Some(secret) = &self.opts.webhook_secret else {
            return (503, json!({"error": "webhook_disabled", "message": "payment webhook secret is not configured on the server"}));
        };
        let Some(sig_hex) = headers.get("x-horizon-signature") else {
            return (401, json!({"error": "missing_signature", "message": "X-Horizon-Signature header is required"}));
        };
        let mut mac = match HmacSha256::new_from_slice(secret) {
            Ok(m) => m,
            Err(_) => return (500, json!({"error": "server_error", "message": "invalid webhook secret"})),
        };
        mac.update(body);
        let expected = hex::encode(mac.finalize().into_bytes());
        let provided = sig_hex.trim().to_ascii_lowercase();
        let diff = expected
            .bytes()
            .zip(provided.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if expected.len() != provided.len() || diff != 0 {
            return (401, json!({"error": "invalid_signature", "message": "webhook signature verification failed"}));
        }
        let event: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return (400, json!({"error": "bad_request", "message": "webhook body is not valid JSON"})),
        };
        let event_id = event.get("event_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let event_type = event.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if event_id.is_empty() || event_type.is_empty() {
            return (400, json!({"error": "bad_request", "message": "event_id and type are required"}));
        }
        // Idempotency: previously processed events return the stored result.
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let existing: Option<String> = conn
                .query_row(
                    "SELECT result FROM payment_events WHERE event_id = ?1",
                    params![event_id],
                    |r| r.get(0),
                )
                .optional()
                .unwrap_or(None);
            if let Some(result_raw) = existing {
                let result: Value = serde_json::from_str(&result_raw).unwrap_or(Value::Null);
                return (200, json!({"ok": true, "duplicate": true, "result": result}));
            }
        }
        let now = now_unix();
        let outcome: std::result::Result<Value, (u16, Value)> = match event_type.as_str() {
            "payment.succeeded" => {
                let holder = event.get("holder").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if holder.is_empty() {
                    Err((400, json!({"error": "bad_request", "message": "holder is required for payment.succeeded"})))
                } else {
                    let days = event.get("days").and_then(|v| v.as_i64()).unwrap_or(self.opts.default_days);
                    let max_devices = event
                        .get("max_devices")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as u32)
                        .unwrap_or(self.opts.default_max_devices);
                    let edition = event.get("edition").and_then(|v| v.as_str()).unwrap_or("commercial").to_string();
                    let features: Vec<String> = event
                        .get("features")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                        .unwrap_or_default();
                    let provided_key = event.get("license_key").and_then(|v| v.as_str());
                    match self.issue_license(provided_key, &holder, &edition, days, max_devices, features) {
                        Ok((key, lic)) => Ok(json!({
                            "license_id": lic.id,
                            "license_key": key,
                            "holder": lic.holder,
                            "expires_at": lic.expires_at,
                            "max_devices": lic.max_devices,
                            "provider_reference": event.get("provider_reference"),
                        })),
                        Err(e) => Err((400, json!({"error": "license_issue_failed", "message": e.to_string()}))),
                    }
                }
            }
            "subscription.renewed" => {
                let lic = if let Some(lid) = event.get("license_id").and_then(|v| v.as_str()) {
                    self.get_license(lid).ok().flatten()
                } else if let Some(key) = event.get("license_key").and_then(|v| v.as_str()) {
                    self.find_license_by_key(key).ok().flatten()
                } else {
                    None
                };
                match lic {
                    None => Err((404, json!({"error": "license_not_found", "message": "license for renewal was not found"}))),
                    Some(lic) => {
                        let days = event.get("days").and_then(|v| v.as_i64()).unwrap_or(30);
                        if days <= 0 {
                            Err((400, json!({"error": "bad_request", "message": "days must be positive"})))
                        } else {
                            let base = lic.expires_at.max(now);
                            let new_expiry = base + days * 86400;
                            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
                            conn.execute(
                                "UPDATE licenses SET expires_at = ?1 WHERE id = ?2",
                                params![new_expiry, lic.id],
                            )
                            .map_err(map_sql)
                            .map(|_| json!({"license_id": lic.id, "expires_at": new_expiry, "days_added": days}))
                            .map_err(|e| (500, json!({"error": "server_error", "message": e.to_string()})))
                        }
                    }
                }
            }
            "payment.refunded" => {
                let lic = if let Some(lid) = event.get("license_id").and_then(|v| v.as_str()) {
                    self.get_license(lid).ok().flatten()
                } else if let Some(key) = event.get("license_key").and_then(|v| v.as_str()) {
                    self.find_license_by_key(key).ok().flatten()
                } else {
                    None
                };
                match lic {
                    None => Err((404, json!({"error": "license_not_found", "message": "license to revoke was not found"}))),
                    Some(lic) => match self.revoke_license(None, Some(&lic.id)) {
                        Ok(_) => Ok(json!({"license_id": lic.id, "revoked": true})),
                        Err(e) => Err((500, json!({"error": "server_error", "message": e.to_string()}))),
                    },
                }
            }
            other => Err((400, json!({"error": "unsupported_event", "message": format!("unsupported payment event type: {other}")}))),
        };
        match outcome {
            Ok(result) => {
                let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
                let _ = conn.execute(
                    "INSERT OR REPLACE INTO payment_events(event_id, event_type, processed_at, result) VALUES(?1,?2,?3,?4)",
                    params![event_id, event_type, now, serde_json::to_string(&result).unwrap_or_else(|_| "{}".into())],
                );
                (200, json!({"ok": true, "duplicate": false, "result": result}))
            }
            Err((code, body)) => (code, body),
        }
    }

    /// Wrap an update manifest payload in a signed envelope (same Ed25519 key
    /// as the license server, or a dedicated key at the operator's choice).
    pub fn sign_update_payload(&self, payload_json: &[u8], keypair: &Keypair) -> Value {
        // Validate that payload is JSON so broken manifests are rejected early.
        let _: Value = match serde_json::from_slice(payload_json) {
            Ok(v) => v,
            Err(_) => return json!({"error": "payload is not valid JSON"}),
        };
        let payload_b64 = B64.encode(payload_json);
        let signature = B64.encode(keypair.sign(payload_b64.as_bytes()));
        json!({
            "format": "horizon-update-v1",
            "alg": "Ed25519",
            "key_id": format!("ed25519:{}", &keypair.public().to_base64()[..12]),
            "payload": payload_b64,
            "signature": signature,
        })
    }
}

pub fn bind(listen: &str) -> Result<tiny_http::Server> {
    tiny_http::Server::http(listen)
        .map_err(|e| HorizonError::Other(format!("cannot bind license server on {listen}: {e}")))
}

/// Serve HTTP requests until the process is stopped.
pub fn serve_http(server: tiny_http::Server, state: Arc<LicenseServer>) {
    for request in server.incoming_requests() {
        let method = request.method().as_str().to_string();
        let path = request.url().to_string();
        let headers: HashMap<String, String> = request
            .headers()
            .iter()
            .map(|h| {
                (
                    h.field.as_str().as_str().to_ascii_lowercase(),
                    h.value.as_str().to_string(),
                )
            })
            .collect();
        let mut body = Vec::new();
        let mut req = request;
        {
            let reader = req.as_reader();
            let mut limited = reader.take(2 * 1024 * 1024);
            let _ = limited.read_to_end(&mut body);
        }
        let (code, value) = state.handle_request(&method, &path, &headers, &body);
        let data = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
        let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
        let response = tiny_http::Response::from_data(data)
            .with_status_code(code)
            .with_header(header);
        let _ = req.respond(response);
    }
}

#[allow(dead_code)]
fn _unused_keypair(_k: &Keypair) {}
