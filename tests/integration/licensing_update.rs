//! End-to-end commercial licensing (server + client + device limits + offline
//! grace + webhook interface) and signed/atomic updater tests.

use base64::Engine;
use hmac::{Hmac, Mac};
use horizon_core::config::{HorizonConfig, HorizonPaths};
use horizon_core::time::now_unix;
use horizon_crypto::sign::Keypair;
use horizon_license_server::{bind, serve_http, LicenseServer, ServerOptions};
use horizon_licensing::{
    activate_license, deactivate_license, device_id, ensure_licensed, license_state_path,
    license_status, renew_license, sign_claims, validate_license_online, LicenseClaims,
};
use horizon_updater::{
    apply_update, check_update, download_update_asset, fetch_update_envelope,
    make_signed_envelope, verify_update_envelope, SignedUpdateEnvelope, UpdateAsset, UpdatePayload,
};
use serde_json::json;
use std::sync::{Arc, Mutex};

type HmacSha256 = Hmac<Sha256>;
use sha2::Sha256;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn test_paths(root: &std::path::Path) -> HorizonPaths {
    HorizonPaths {
        data_dir: root.join("data"),
        config_dir: root.join("config"),
        cache_dir: root.join("cache"),
        state_dir: root.join("state"),
        runtime_dir: root.join("run"),
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

fn spawn_license_http(server: Arc<LicenseServer>) -> (String, std::thread::JoinHandle<()>) {
    let http = bind("127.0.0.1:0").unwrap();
    let port = http.server_addr().to_ip().unwrap().port();
    let handle = std::thread::spawn(move || serve_http(http, server));
    (format!("http://127.0.0.1:{port}"), handle)
}

fn http_post(url: &str, body: &[u8], headers: &[(&str, &str)]) -> (u16, serde_json::Value) {
    let client = reqwest::blocking::Client::new();
    let mut req = client.post(url).header("Content-Type", "application/json").body(body.to_vec());
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.send().unwrap();
    let status = resp.status().as_u16();
    let value = resp.json().unwrap_or(serde_json::Value::Null);
    (status, value)
}

#[test]
fn license_server_client_flow_device_limits_grace_and_revocation() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("HORIZON_LICENSE_PUBKEY");
    std::env::remove_var("HORIZON_LICENSE_SERVER_URL");
    let dir = tempfile::tempdir().unwrap();
    let kp = Keypair::generate();
    let opts = ServerOptions {
        issuer: "Test Licensing".into(),
        offline_grace_hours: 24,
        default_days: 30,
        default_max_devices: 2,
        webhook_secret: Some(b"webhook-secret-for-tests".to_vec()),
    };
    let server = Arc::new(
        LicenseServer::open(dir.path().join("licenses.db").to_str().unwrap(), kp.clone(), opts)
            .unwrap(),
    );
    let (base_url, _handle) = spawn_license_http(server.clone());
    assert_eq!(server.public_key_base64(), kp.public().to_base64());
    let (key, lic) = server
        .issue_license(None, "ACME Customer", "commercial", 30, 2, vec!["launch".into()])
        .unwrap();
    assert!(key.starts_with("HZRN-"));
    assert_eq!(lic.max_devices, 2);
    // A second license with a chosen key, later revoked.
    let (rev_key, rev_lic) = server
        .issue_license(Some("HZRN-TEST-REVK-0001"), "Revoked Holder", "commercial", 30, 1, vec![])
        .unwrap();

    let config_for = |root: &std::path::Path, allow_http: bool| HorizonConfig {
        license: horizon_core::config::LicenseConfig {
            server_url: Some(base_url.clone()),
            public_key: Some(kp.public().to_base64()),
            offline_grace_hours: 24,
            allow_insecure_http: allow_http,
        },
        ..Default::default()
    };

    // Device 1 activates successfully.
    let root1 = dir.path().join("device1");
    let p1 = test_paths(&root1);
    let c1 = config_for(&root1, true);
    let state1 = rt().block_on(activate_license(&p1, &c1, &key)).unwrap();
    assert_eq!(state1.device_id, device_id(&p1).unwrap());
    let status1 = license_status(&p1, &c1).unwrap();
    assert!(status1.valid, "reason: {:?}", status1.reason);
    let claims1 = status1.claims.unwrap();
    assert_eq!(claims1.holder, "ACME Customer");
    assert_eq!(claims1.product, "horizon-cli");
    assert_eq!(claims1.edition, "commercial");
    assert!(claims1.expires_at > now_unix());
    assert!(license_state_path(&p1).is_file());

    // Device 2 activates (limit 2 reached).
    let root2 = dir.path().join("device2");
    let p2 = test_paths(&root2);
    let c2 = config_for(&root2, true);
    rt().block_on(activate_license(&p2, &c2, &key)).unwrap();

    // Device 3 exceeds the device limit.
    let root3 = dir.path().join("device3");
    let p3 = test_paths(&root3);
    let c3 = config_for(&root3, true);
    let err = rt().block_on(activate_license(&p3, &c3, &key)).unwrap_err();
    assert!(err.to_string().contains("device_limit_reached"), "err: {err}");

    // Deactivating device 2 frees the slot for device 3.
    let msg = rt().block_on(deactivate_license(&p2, &c2)).unwrap();
    assert!(msg.contains("deactivated"));
    assert!(!license_state_path(&p2).exists());
    rt().block_on(activate_license(&p3, &c3, &key)).unwrap();

    // Re-activation of the same device does not consume another slot.
    rt().block_on(validate_license_online(&p1, &c1)).unwrap();
    rt().block_on(renew_license(&p1, &c1)).unwrap();
    let before = now_unix();
    let st = license_status(&p1, &c1).unwrap();
    assert!(st.valid);
    assert!(st.last_online_check.unwrap() >= before);

    // Wrong device: copying device 1's license state to another device fails verification.
    let other_root = dir.path().join("deviceX");
    let px = test_paths(&other_root);
    let cx = config_for(&other_root, true);
    std::fs::create_dir_all(px.state_dir.join("horizon")).unwrap();
    std::fs::copy(license_state_path(&p1), license_state_path(&px)).unwrap();
    let sx = license_status(&px, &cx).unwrap();
    assert!(!sx.valid);
    assert!(sx.reason.unwrap().contains("different device"));

    // Tampered signature -> invalid.
    let mut st_tampered: horizon_licensing::LicenseState =
        serde_json::from_slice(&std::fs::read(license_state_path(&p1)).unwrap()).unwrap();
    let mut payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(&st_tampered.signed.payload)
        .unwrap();
    let last = payload_bytes.len() - 2;
    payload_bytes[last] ^= 0x01;
    st_tampered.signed.payload = base64::engine::general_purpose::STANDARD.encode(payload_bytes);
    // Keep a separate copy for tamper verification without corrupting the real state.
    let tampered_path = dir.path().join("tampered-state.json");
    std::fs::write(&tampered_path, serde_json::to_vec(&st_tampered).unwrap()).unwrap();
    let kp_pub = kp.public();
    assert!(horizon_licensing::verify_signed(&kp_pub, &st_tampered.signed).is_err());

    // Offline grace expiry forces online validation.
    let mut st1: horizon_licensing::LicenseState =
        serde_json::from_slice(&std::fs::read(license_state_path(&p1)).unwrap()).unwrap();
    st1.last_online_check = now_unix() - 25 * 3600; // beyond 24h grace
    std::fs::write(license_state_path(&p1), serde_json::to_vec_pretty(&st1).unwrap()).unwrap();
    let offline = license_status(&p1, &c1).unwrap();
    assert!(!offline.valid);
    assert!(offline.reason.unwrap().contains("offline grace"));
    // ensure_licensed transparently validates online and succeeds.
    let claims = rt().block_on(ensure_licensed(&p1, &c1)).unwrap();
    assert_eq!(claims.license_id, lic.id);
    let refreshed: horizon_licensing::LicenseState =
        serde_json::from_slice(&std::fs::read(license_state_path(&p1)).unwrap()).unwrap();
    assert!(refreshed.last_online_check > now_unix() - 60);

    // Server-side deactivation + expired grace -> ensure_licensed fails.
    rt().block_on(deactivate_license(&p1, &c1)).unwrap();
    // Deactivate removes local state; simulate stale local state beyond grace.
    let mut st_stale = st1.clone();
    st_stale.last_online_check = now_unix() - 25 * 3600;
    std::fs::write(license_state_path(&p1), serde_json::to_vec_pretty(&st_stale).unwrap()).unwrap();
    let err = rt().block_on(ensure_licensed(&p1, &c1)).unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::LicenseRequired(_)), "err: {err}");

    // Revoked license cannot be activated; expired grace validation reports revocation.
    server.revoke_license(Some(&rev_key), None).unwrap();
    let err = rt().block_on(activate_license(&p3, &c3, &rev_key)).unwrap_err();
    assert!(err.to_string().contains("license_revoked"), "err: {err}");

    // Plain HTTP without explicit opt-in is refused by the client.
    let c_secure = config_for(&root1, false);
    let err = rt().block_on(activate_license(&p1, &c_secure, &key)).unwrap_err();
    assert!(err.to_string().contains("HTTPS"), "err: {err}");
    let _ = rev_lic;

    // Forged / expired signed claims are rejected locally.
    let forged = sign_claims(
        &kp,
        &LicenseClaims {
            v: 1,
            license_id: "forged".into(),
            holder: "Attacker".into(),
            product: "horizon-cli".into(),
            edition: "commercial".into(),
            device_id: device_id(&p1).unwrap(),
            device_name: None,
            issued_at: now_unix() - 1000,
            not_before: now_unix() - 1000,
            expires_at: now_unix() - 10,
            offline_grace_until: now_unix() - 10,
            features: vec![],
            token_id: "t".into(),
            key_id: "k".into(),
        },
    )
    .unwrap();
    let expired_state = horizon_licensing::LicenseState {
        signed: forged,
        device_id: device_id(&p1).unwrap(),
        last_online_check: now_unix(),
        server_url: Some(base_url.clone()),
        activated_at: now_unix(),
    };
    std::fs::write(license_state_path(&p1), serde_json::to_vec_pretty(&expired_state).unwrap()).unwrap();
    let expired_status = license_status(&p1, &c1).unwrap();
    assert!(!expired_status.valid);
    assert!(expired_status.reason.unwrap().contains("expired"));
}

#[test]
fn payment_webhook_interface_is_signed_and_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let kp = Keypair::generate();
    let secret = b"webhook-secret-for-tests".to_vec();
    let server = LicenseServer::open(
        dir.path().join("licenses.db").to_str().unwrap(),
        kp.clone(),
        ServerOptions {
            webhook_secret: Some(secret.clone()),
            default_days: 30,
            default_max_devices: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let sign = |body: &[u8]| -> String {
        let mut mac = HmacSha256::new_from_slice(&secret).unwrap();
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    };
    let event = json!({
        "event_id": "evt-001",
        "type": "payment.succeeded",
        "holder": "Webhook Buyer",
        "days": 60,
        "max_devices": 3,
        "edition": "commercial",
        "provider_reference": "pay_12345",
        "amount": 4999,
        "currency": "USD"
    });
    let body = serde_json::to_vec(&event).unwrap();
    let (code, value) = server.handle_request("POST", "/v1/payments/webhook", &Default::default(), &body);
    assert_eq!(code, 401, "unsigned webhook must be rejected: {value}");
    let mut headers = std::collections::HashMap::new();
    headers.insert("x-horizon-signature".to_string(), "00".repeat(32));
    let (code, _) = server.handle_request("POST", "/v1/payments/webhook", &headers, &body);
    assert_eq!(code, 401, "bad signature must be rejected");
    headers.insert("x-horizon-signature".to_string(), sign(&body));
    let (code, value) = server.handle_request("POST", "/v1/payments/webhook", &headers, &body);
    assert_eq!(code, 200, "webhook failed: {value}");
    assert_eq!(value["ok"], true);
    assert_eq!(value["duplicate"], false);
    let license_key = value["result"]["license_key"].as_str().unwrap().to_string();
    let license_id = value["result"]["license_id"].as_str().unwrap().to_string();
    assert!(license_key.starts_with("HZRN-"));
    // Issued license can be activated.
    let (code, act) = server.handle_request(
        "POST",
        "/v1/activate",
        &Default::default(),
        serde_json::to_vec(&json!({"license_key": license_key, "device_id": "dev-webhook", "device_name": "test"})).unwrap().as_slice(),
    );
    assert_eq!(code, 200, "{act}");
    // Duplicate delivery is idempotent (same result, no second license).
    let (code, dup) = server.handle_request("POST", "/v1/payments/webhook", &headers, &body);
    assert_eq!(code, 200);
    assert_eq!(dup["duplicate"], true);
    assert_eq!(dup["result"]["license_id"], license_id);
    assert_eq!(server.list_licenses().unwrap().len(), 1);
    // Subscription renewal extends expiry.
    let before = server.get_license(&license_id).unwrap().unwrap().expires_at;
    let renew_event = json!({"event_id": "evt-002", "type": "subscription.renewed", "license_id": license_id, "days": 30});
    let renew_body = serde_json::to_vec(&renew_event).unwrap();
    let mut h2 = std::collections::HashMap::new();
    h2.insert("x-horizon-signature".to_string(), sign(&renew_body));
    let (code, value) = server.handle_request("POST", "/v1/payments/webhook", &h2, &renew_body);
    assert_eq!(code, 200, "{value}");
    let after = server.get_license(&license_id).unwrap().unwrap().expires_at;
    assert_eq!(after, before + 30 * 86400);
    // Refund revokes the license and deactivates its devices.
    let refund_event = json!({"event_id": "evt-003", "type": "payment.refunded", "license_id": license_id});
    let refund_body = serde_json::to_vec(&refund_event).unwrap();
    let mut h3 = std::collections::HashMap::new();
    h3.insert("x-horizon-signature".to_string(), sign(&refund_body));
    let (code, value) = server.handle_request("POST", "/v1/payments/webhook", &h3, &refund_body);
    assert_eq!(code, 200, "{value}");
    let lic = server.get_license(&license_id).unwrap().unwrap();
    assert!(lic.revoked);
    assert!(server.list_devices(&license_id).unwrap().iter().all(|d| !d.active));
    // Unsupported event type is rejected.
    let bad_event = json!({"event_id": "evt-004", "type": "payment.exploded"});
    let bad_body = serde_json::to_vec(&bad_event).unwrap();
    let mut h4 = std::collections::HashMap::new();
    h4.insert("x-horizon-signature".to_string(), sign(&bad_body));
    let (code, _) = server.handle_request("POST", "/v1/payments/webhook", &h4, &bad_body);
    assert_eq!(code, 400);
    // Health and public key endpoints.
    let (code, health) = server.handle_request("GET", "/v1/health", &Default::default(), b"");
    assert_eq!(code, 200);
    assert_eq!(health["status"], "ok");
    let (code, pk) = server.handle_request("GET", "/v1/public-key", &Default::default(), b"");
    assert_eq!(code, 200);
    assert_eq!(pk["public_key"], kp.public().to_base64());
}

#[test]
fn signed_updater_verifies_signature_hash_and_applies_atomically() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("HORIZON_UPDATE_PUBKEY");
    std::env::remove_var("HORIZON_UPDATE_URL");
    let dir = tempfile::tempdir().unwrap();
    // Local HTTP server hosting the update binary and the signed envelope.
    let new_binary = b"#!/bin/sh\necho horizon-new-version\n".to_vec();
    let new_sha = horizon_crypto::hash::sha256_hex(&new_binary);
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let binary_for_server = new_binary.clone();
    let serve = std::thread::spawn(move || {
        for req in server.incoming_requests().take(1) {
            let url = req.url().to_string();
            if url == "/horizon.bin" {
                let _ = req.respond(tiny_http::Response::from_data(binary_for_server.clone()));
            } else {
                let _ = req.respond(tiny_http::Response::from_string("not found").with_status_code(404));
            }
        }
    });
    let kp = Keypair::generate();
    let payload = UpdatePayload {
        format: 1,
        version: "9.9.9".into(),
        channel: "stable".into(),
        published_at: now_unix(),
        notes: "Test release notes".into(),
        min_version: Some("0.1.0".into()),
        assets: vec![UpdateAsset {
            os: "linux".into(),
            arch: std::env::consts::ARCH.into(),
            url: format!("http://127.0.0.1:{port}/horizon.bin"),
            size: b"#!/bin/sh\necho horizon-new-version\n".len() as u64,
            sha256: new_sha.clone(),
        }],
    };
    let envelope = make_signed_envelope(&kp, &payload).unwrap();
    let envelope_bytes = serde_json::to_vec(&envelope).unwrap();
    let env_server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let env_port = env_server.server_addr().to_ip().unwrap().port();
    let env_thread = std::thread::spawn(move || {
        for req in env_server.incoming_requests().take(1) {
            let _ = req.respond(tiny_http::Response::from_data(envelope_bytes.clone()));
        }
    });

    // Verify + check.
    let verified = verify_update_envelope(&envelope, &kp.public()).unwrap();
    assert_eq!(verified.version, "9.9.9");
    let check = check_update("0.1.0", "stable", &verified);
    assert!(check.available, "{}", check.reason);
    assert_eq!(check.asset.as_ref().unwrap().sha256, new_sha);
    let up_to_date = check_update("9.9.9", "stable", &verified);
    assert!(!up_to_date.available);
    let wrong_channel = check_update("0.1.0", "beta", &verified);
    assert!(!wrong_channel.available);
    let too_old = {
        let mut p2 = payload.clone();
        p2.min_version = Some("5.0.0".into());
        check_update("0.1.0", "stable", &p2)
    };
    assert!(!too_old.available);
    // Tampering with payload or signature is rejected.
    let mut bad = envelope.clone();
    bad.signature = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 64]);
    assert!(verify_update_envelope(&bad, &kp.public()).is_err());
    let mut bad_payload = envelope.clone();
    let mut pb = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &bad_payload.payload).unwrap();
    let pos = pb.windows(5).position(|w| w == b"9.9.9").unwrap();
    pb[pos] = b'8';
    bad_payload.payload = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &pb);
    assert!(verify_update_envelope(&bad_payload, &kp.public()).is_err());
    // Wrong key (invalid signature) is rejected.
    let other = Keypair::generate();
    assert!(verify_update_envelope(&envelope, &other.public()).is_err());
    // Unknown envelope format is rejected.
    let mut weird: SignedUpdateEnvelope = envelope.clone();
    weird.format = "other-format".into();
    assert!(verify_update_envelope(&weird, &kp.public()).is_err());

    // Fetch through the downloader, download the asset, verify hash, apply atomically.
    let paths = test_paths(&dir.path().join("upd-env"));
    std::fs::create_dir_all(&paths.cache_dir).unwrap();
    let cfg = HorizonConfig {
        network: horizon_core::config::NetworkConfig { retries: 0, timeout_secs: 5, max_download_concurrency: 2 },
        ..Default::default()
    };
    let dl = horizon_downloader::Downloader::new(&cfg, &paths).unwrap();
    let fetched = rt().block_on(fetch_update_envelope(&dl, &format!("http://127.0.0.1:{env_port}/manifest.json"))).unwrap();
    let payload2 = verify_update_envelope(&fetched, &kp.public()).unwrap();
    let asset = check_update("0.1.0", "stable", &payload2).asset.unwrap();
    let objects = horizon_storage::ObjectStore::new(cfg.object_pool(&paths));
    let obj_path = rt().block_on(download_update_asset(&dl, &objects, &asset)).unwrap();
    assert_eq!(std::fs::read(&obj_path).unwrap(), new_binary);
    // Wrong expected hash is refused.
    assert!(apply_update(&obj_path, &"0".repeat(64)).is_err());
    // Correct hash replaces the target atomically.
    let target = dir.path().join("horizon-bin");
    std::fs::write(&target, b"old-binary").unwrap();
    std::env::set_var("HORIZON_UPDATE_TARGET", &target);
    let applied = apply_update(&obj_path, &new_sha).unwrap();
    std::env::remove_var("HORIZON_UPDATE_TARGET");
    assert_eq!(applied, target);
    assert_eq!(std::fs::read(&target).unwrap(), new_binary);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o111, 0o111);
    let _ = serve.join();
    let _ = env_thread.join();
}
