//! Microsoft authentication flow tests against a local mock of the Microsoft /
//! Xbox Live / XSTS / Minecraft Services endpoints (no real Microsoft secrets
//! are used or required).

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use horizon_auth::{AuthClient, AuthEndpoints, TokenStore};
use horizon_core::config::HorizonPaths;
use horizon_crypto::keystore::KeyStore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

#[derive(Default)]
struct MockState {
    challenge: Mutex<Option<String>>,
    token_calls: AtomicUsize,
    refresh_calls: AtomicUsize,
    xbl_calls: AtomicUsize,
}

fn body_string(req: &mut tiny_http::Request) -> String {
    let mut s = String::new();
    let _ = req.as_reader().read_to_string(&mut s);
    s
}

fn respond_json(req: tiny_http::Request, code: u16, value: Value) {
    let data = serde_json::to_vec(&value).unwrap();
    let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    let _ = req.respond(tiny_http::Response::from_data(data).with_status_code(code).with_header(header));
}

fn spawn_mock(
    profile_404: bool,
    xsts_xerr: bool,
    entitlements_unauthorized: bool,
    mc_login_app_registration_forbidden: bool,
) -> (AuthEndpoints, Arc<MockState>, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let state = Arc::new(MockState::default());
    let stop = Arc::new(AtomicBool::new(false));
    let st = state.clone();
    let stop_flag = stop.clone();
    let handle = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            let Ok(Some(mut req)) = server.recv_timeout(Duration::from_millis(100)) else {
                continue;
            };
            let method = req.method().as_str().to_string();
            let path = req.url().split('?').next().unwrap_or("").to_string();
            let auth_header = req
                .headers()
                .iter()
                .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case("authorization"))
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            match (method.as_str(), path.as_str()) {
                ("POST", "/oauth/token") => {
                    st.token_calls.fetch_add(1, Ordering::SeqCst);
                    let body = body_string(&mut req);
                    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
                        .into_owned()
                        .collect();
                    let grant = form.get("grant_type").map(|s| s.as_str()).unwrap_or("");
                    if form.get("client_id").map(|s| s.as_str()) != Some("test-client-id") {
                        respond_json(req, 400, json!({"error": "invalid_client", "error_description": "unknown client"}));
                        continue;
                    }
                    if grant == "authorization_code" {
                        if form.get("code").map(|s| s.as_str()) != Some("good-code")
                            || !form.get("redirect_uri").map(|s| s.starts_with("http://localhost:") && s.ends_with("/callback")).unwrap_or(false)
                        {
                            respond_json(req, 400, json!({"error": "invalid_grant", "error_description": "bad code or redirect"}));
                            continue;
                        }
                        let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                        let computed = B64URL.encode(Sha256::digest(verifier.as_bytes()));
                        let expected = st.challenge.lock().unwrap().clone();
                        if expected.as_deref() != Some(computed.as_str()) {
                            respond_json(req, 400, json!({"error": "invalid_grant", "error_description": "PKCE verification failed"}));
                            continue;
                        }
                        respond_json(
                            req,
                            200,
                            json!({
                                "access_token": "ms-access-token-1",
                                "refresh_token": "ms-refresh-token-1",
                                "expires_in": 3600,
                                "token_type": "Bearer",
                                "scope": "XboxLive.signin offline_access"
                            }),
                        );
                    } else if grant == "refresh_token" {
                        st.refresh_calls.fetch_add(1, Ordering::SeqCst);
                        if form.get("refresh_token").map(|s| s.as_str()) != Some("ms-refresh-token-1") {
                            respond_json(req, 400, json!({"error": "invalid_grant", "error_description": "refresh token expired"}));
                            continue;
                        }
                        respond_json(
                            req,
                            200,
                            json!({
                                "access_token": "ms-access-token-2",
                                "refresh_token": "ms-refresh-token-2",
                                "expires_in": 3600,
                                "token_type": "Bearer"
                            }),
                        );
                    } else {
                        respond_json(req, 400, json!({"error": "unsupported_grant_type"}));
                    }
                }
                ("POST", "/xbl") => {
                    st.xbl_calls.fetch_add(1, Ordering::SeqCst);
                    let body: Value = serde_json::from_str(&body_string(&mut req)).unwrap_or(Value::Null);
                    let ticket = body.pointer("/Properties/RpsTicket").and_then(|v| v.as_str()).unwrap_or("");
                    if body.pointer("/Properties/AuthMethod").and_then(|v| v.as_str()) != Some("RPS")
                        || !(ticket == "d=ms-access-token-1" || ticket == "d=ms-access-token-2")
                    {
                        respond_json(req, 401, json!({"error": "bad xbl request"}));
                        continue;
                    }
                    respond_json(req, 200, json!({"Token": "xbl-token", "DisplayClaims": {"xui": [{"uhs": "uhs-123"}]}}));
                }
                ("POST", "/xsts") => {
                    let body: Value = serde_json::from_str(&body_string(&mut req)).unwrap_or(Value::Null);
                    if body.pointer("/Properties/UserTokens/0").and_then(|v| v.as_str()) != Some("xbl-token")
                        || body.get("RelyingParty").and_then(|v| v.as_str()) != Some("rp://api.minecraftservices.com/")
                    {
                        respond_json(req, 401, json!({"XErr": 2148916233u64}));
                        continue;
                    }
                    if xsts_xerr {
                        respond_json(req, 401, json!({"XErr": 2148916238u64}));
                        continue;
                    }
                    respond_json(req, 200, json!({"Token": "xsts-token", "DisplayClaims": {"xui": [{"uhs": "uhs-123", "xid": "2535412345678901"}]}}));
                }
                ("POST", "/mc/login") => {
                    let body: Value = serde_json::from_str(&body_string(&mut req)).unwrap_or(Value::Null);
                    if body.get("identityToken").and_then(|v| v.as_str()) != Some("XBL3.0 x=uhs-123;xsts-token") {
                        respond_json(req, 401, json!({"error": "bad identity token"}));
                        continue;
                    }
                    if mc_login_app_registration_forbidden {
                        respond_json(req, 403, json!({
                            "path": "/authentication/login_with_xbox",
                            "errorMessage": "Invalid app registration, see https://aka.ms/AppRegInfo",
                            "errorType": "Forbidden"
                        }));
                        continue;
                    }
                    respond_json(req, 200, json!({"access_token": "mc-access-token", "expires_in": 86400}));
                }
                ("GET", "/mc/profile") => {
                    if auth_header != "Bearer mc-access-token" {
                        respond_json(req, 401, json!({}));
                    } else if profile_404 {
                        respond_json(req, 404, json!({"error": "not found"}));
                    } else {
                        respond_json(
                            req,
                            200,
                            json!({"id": "069a79f444e94726a5befca90e38aaf5", "name": "HorizonTester"}),
                        );
                    }
                }
                ("GET", "/mc/entitlements") => {
                    if auth_header == "Bearer mc-access-token" && !entitlements_unauthorized {
                        respond_json(req, 200, json!({"items": [{"name": "game_minecraft", "signature": "x"}]}));
                    } else {
                        respond_json(req, 401, json!({}));
                    }
                }
                ("GET", "/authorize") => {
                    respond_json(req, 200, json!({"ok": true}));
                }
                _ => respond_json(req, 404, json!({"error": "not found", "path": path})),
            }
        }
    });
    let endpoints = AuthEndpoints {
        authorize_url: format!("{base}/authorize"),
        token_url: format!("{base}/oauth/token"),
        xbl_url: format!("{base}/xbl"),
        xsts_url: format!("{base}/xsts"),
        mc_login_url: format!("{base}/mc/login"),
        mc_profile_url: format!("{base}/mc/profile"),
        mc_entitlements_url: format!("{base}/mc/entitlements"),
    };
    (endpoints, state, stop, handle)
}

fn test_paths(root: &std::path::Path) -> HorizonPaths {
    HorizonPaths {
        data_dir: root.join("data"),
        config_dir: root.join("config"),
        cache_dir: root.join("cache"),
        state_dir: root.join("state"),
        runtime_dir: root.join("run"),
    }
}

#[test]
fn pkce_login_chain_refresh_and_secure_token_storage() {
    let (endpoints, mock, stop, handle) = spawn_mock(false, false, false, false);
    let client = AuthClient::new("test-client-id", endpoints).unwrap();

    // Run the full interactive flow, simulating the browser redirect.
    let redirect_handle: Arc<Mutex<Option<std::thread::JoinHandle<u16>>>> = Arc::new(Mutex::new(None));
    let state_for_cb = Arc::new(Mutex::new(None::<String>));
    let state_for_cb2 = state_for_cb.clone();
    let mock_ref = mock.clone();
    let redirect_slot = redirect_handle.clone();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let tokens = rt
        .block_on(client.interactive_login(Duration::from_secs(15), |url| {
            let parsed = Url::parse(url).unwrap();
            assert_eq!(parsed.path(), "/authorize");
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            assert_eq!(params.get("client_id").map(|s| s.as_str()), Some("test-client-id"));
            assert_eq!(params.get("response_type").map(|s| s.as_str()), Some("code"));
            assert_eq!(params.get("code_challenge_method").map(|s| s.as_str()), Some("S256"));
            assert_eq!(params.get("response_mode").map(|s| s.as_str()), Some("query"));
            assert!(params.get("scope").unwrap().contains("XboxLive.signin"));
            assert!(params.get("scope").unwrap().contains("offline_access"));
            let challenge = params.get("code_challenge").unwrap().clone();
            *state_for_cb2.lock().unwrap() = Some(challenge.clone());
            *mock_ref.challenge.lock().unwrap() = Some(challenge);
            let state = params.get("state").unwrap().clone();
            let redirect = params.get("redirect_uri").unwrap().clone();
            assert!(redirect.starts_with("http://localhost:") && redirect.ends_with("/callback"), "redirect must use localhost loopback: {redirect}");
            let target = format!("{redirect}?code=good-code&state={state}");
            // Perform the browser redirect in another thread so the CLI can start accepting it.
            let h = std::thread::spawn(move || {
                let resp = reqwest::blocking::get(&target).unwrap();
                resp.status().as_u16()
            });
            *redirect_slot.lock().unwrap() = Some(h);
        }))
        .unwrap();
    let status = redirect_handle.lock().unwrap().take().unwrap().join().unwrap();
    assert_eq!(status, 200, "loopback callback accepted the redirect");
    assert_eq!(tokens.profile.name, "HorizonTester");
    assert_eq!(tokens.profile.id, "069a79f444e94726a5befca90e38aaf5");
    assert_eq!(tokens.refresh_token, "ms-refresh-token-1");
    assert_eq!(tokens.mc_access_token, "mc-access-token");
    assert!(tokens.entitlements_ok);
    assert_eq!(tokens.xuid.as_deref(), Some("2535412345678901"), "XUID must be extracted from XSTS DisplayClaims.xid");
    assert!(tokens.mc_expires_at > horizon_core::time::now_unix() + 80000);
    assert_eq!(mock.token_calls.load(Ordering::SeqCst), 1);
    assert_eq!(mock.xbl_calls.load(Ordering::SeqCst), 1);
    let session = tokens.to_auth_session();
    assert_eq!(session.username, "HorizonTester");
    assert_eq!(session.uuid, "069a79f4-44e9-4726-a5be-fca90e38aaf5");
    assert_eq!(session.access_token, "mc-access-token");
    assert_eq!(session.user_type, "msa");
    assert_eq!(session.xuid.as_deref(), Some("2535412345678901"));

    // Refresh session: MS refresh token -> full Xbox chain again.
    let refreshed = rt.block_on(client.refresh_session(&tokens)).unwrap();
    assert_eq!(refreshed.refresh_token, "ms-refresh-token-2");
    assert_eq!(refreshed.mc_access_token, "mc-access-token");
    assert_eq!(refreshed.xuid.as_deref(), Some("2535412345678901"));
    assert_eq!(mock.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(mock.xbl_calls.load(Ordering::SeqCst), 2);

    // Secure token storage fallback (Secret Service disabled for deterministic tests).
    std::env::set_var("HORIZON_DISABLE_SECRET_SERVICE", "1");
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let mut ks = KeyStore::open(&paths).unwrap();
    let store = TokenStore::new(&paths);
    let storage = store.save(&mut ks, &refreshed).unwrap();
    assert_eq!(storage, "encrypted-file-fallback");
    let file = paths.registry_dir().join("auth-tokens.enc");
    assert!(file.is_file());
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o077, 0);
    let raw = std::fs::read(&file).unwrap();
    let raw_text = String::from_utf8_lossy(&raw);
    assert!(!raw_text.contains("ms-refresh-token-2"), "refresh token leaked to disk in plaintext");
    assert!(!raw_text.contains("mc-access-token"), "MC token leaked to disk in plaintext");
    assert!(!raw_text.contains("HorizonTester"));
    let loaded = store.load(&ks).unwrap().unwrap();
    assert_eq!(loaded.refresh_token, refreshed.refresh_token);
    assert_eq!(loaded.mc_access_token, refreshed.mc_access_token);
    assert_eq!(loaded.profile, refreshed.profile);
    // Debug formatting must not reveal secrets.
    let dbg = format!("{:?}", loaded);
    assert!(!dbg.contains("ms-refresh-token-2"));
    assert!(!dbg.contains("mc-access-token"));
    // Tampered token file fails to decrypt.
    let mut tampered = raw.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    std::fs::write(&file, &tampered).unwrap();
    assert!(store.load(&ks).is_err());
    // Clear removes the file.
    std::fs::write(&file, &raw).unwrap();
    assert!(store.load(&ks).unwrap().is_some());
    assert!(store.clear(&ks).unwrap());
    assert!(!file.exists());
    assert!(store.load(&ks).unwrap().is_none());
    std::env::remove_var("HORIZON_DISABLE_SECRET_SERVICE");

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
}

#[test]
fn login_rejects_state_mismatch_error_callback_timeout_and_bad_credentials() {
    let (endpoints, mock, stop, handle) = spawn_mock(false, false, false, false);
    let client = AuthClient::new("test-client-id", endpoints.clone()).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    // 1. State mismatch: callback with wrong state must be rejected and no token exchange occurs.
    let tokens_before = mock.token_calls.load(Ordering::SeqCst);
    let err = rt
        .block_on(client.interactive_login(Duration::from_secs(5), |url| {
            let parsed = Url::parse(url).unwrap();
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let redirect = params.get("redirect_uri").unwrap().clone();
            std::thread::spawn(move || {
                let _ = reqwest::blocking::get(format!("{redirect}?code=good-code&state=WRONG-STATE"));
            });
        }))
        .unwrap_err();
    assert!(err.to_string().to_lowercase().contains("state"), "err: {err}");
    assert_eq!(mock.token_calls.load(Ordering::SeqCst), tokens_before, "token endpoint must not be called on state mismatch");
    std::thread::sleep(Duration::from_millis(150));

    // 2. Error callback (user denied consent).
    let err = rt
        .block_on(client.interactive_login(Duration::from_secs(5), |url| {
            let parsed = Url::parse(url).unwrap();
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let redirect = params.get("redirect_uri").unwrap().clone();
            let state = params.get("state").unwrap().clone();
            std::thread::spawn(move || {
                let _ = reqwest::blocking::get(format!("{redirect}?error=access_denied&error_description=user+denied&state={state}"));
            });
        }))
        .unwrap_err();
    assert!(err.to_string().contains("access_denied"), "err: {err}");
    std::thread::sleep(Duration::from_millis(150));

    // 3. Timeout when no browser callback arrives.
    let err = rt
        .block_on(client.interactive_login(Duration::from_millis(500), |_url| {}))
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "err: {err}");

    // 4. Wrong authorization code is rejected by the token endpoint (invalid_grant).
    let pkce = horizon_auth::Pkce::generate();
    *mock.challenge.lock().unwrap() = Some(pkce.challenge.clone());
    let err = rt
        .block_on(client.exchange_code("bad-code", "http://localhost:1/callback", &pkce.verifier))
        .unwrap_err();
    assert!(err.to_string().contains("invalid_grant"), "err: {err}");
    // PKCE challenge is derived correctly and a wrong verifier is rejected too.
    let err = rt
        .block_on(client.exchange_code("good-code", "http://localhost:1/callback", "wrong-verifier"))
        .unwrap_err();
    assert!(err.to_string().contains("PKCE"), "err: {err}");

    // 5. Missing client id is refused before any network access.
    assert!(AuthClient::new("", endpoints.clone()).is_err());

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
}

#[test]
fn login_reports_missing_minecraft_ownership_and_xsts_family_error() {
    // Profile 404 -> explicit "does not own Minecraft" error.
    let (endpoints, _mock, stop, handle) = spawn_mock(true, false, false, false);
    let client = AuthClient::new("test-client-id", endpoints).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let err = rt.block_on(client.complete_chain("r", "ms-access-token-1")).unwrap_err();
    assert!(err.to_string().contains("does not own Minecraft"), "err: {err}");
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();

    // XSTS XErr 2148916238 -> child account message.
    let (endpoints, _mock, stop, handle) = spawn_mock(false, true, false, false);
    let client = AuthClient::new("test-client-id", endpoints).unwrap();
    let err = rt.block_on(client.complete_chain("r", "ms-access-token-1")).unwrap_err();
    assert!(err.to_string().contains("child accounts"), "err: {err}");
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();

    // Entitlements endpoint 401 with a valid-looking MC token must fail loudly
    // (invalid/expired session token), not silently report "not owned".
    let (endpoints, _mock, stop, handle) = spawn_mock(false, false, true, false);
    let client = AuthClient::new("test-client-id", endpoints).unwrap();
    let err = rt.block_on(client.complete_chain("r", "ms-access-token-1")).unwrap_err();
    assert!(
        err.to_string().contains("entitlements request was not authorized"),
        "entitlements 401 must surface an auth error, got: {err}"
    );
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();

    // Mojang allow-list: real 403 "Invalid app registration" from Minecraft
    // Services must be reported with the review-process hint instead of the
    // generic ownership hint.
    let (endpoints, _mock, stop, handle) = spawn_mock(false, false, false, true);
    let client = AuthClient::new("test-client-id", endpoints).unwrap();
    let err = rt.block_on(client.complete_chain("r", "ms-access-token-1")).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("Invalid app registration"), "server error text missing: {msg}");
    assert!(msg.contains("mce-reviewappid"), "Mojang review form hint missing: {msg}");
    assert!(msg.contains("allow list"), "allow-list explanation missing: {msg}");
    assert!(!msg.contains("does not own Minecraft"), "must not misreport as missing ownership: {msg}");
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
}



#[test]
fn client_id_validation_and_endpoint_defaults() {
    // Real Microsoft public client ids are GUIDs, but any single printable token is accepted.
    let guid = "11111111-2222-3333-4444-555555555555";
    assert_eq!(horizon_auth::validate_client_id(guid).unwrap(), guid);
    assert_eq!(horizon_auth::validate_client_id("  test-client-id  ").unwrap(), "test-client-id");
    assert!(horizon_auth::validate_client_id("").is_err());
    assert!(horizon_auth::validate_client_id("   ").is_err());
    assert!(horizon_auth::validate_client_id("bad id with spaces").is_err());
    assert!(horizon_auth::validate_client_id("line\nbreak").is_err());
    assert!(horizon_auth::validate_client_id(&"x".repeat(200)).is_err());
    // Default endpoints match the documented Microsoft/Xbox/Minecraft services.
    let e = AuthEndpoints::default();
    assert_eq!(e.authorize_url, "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize");
    assert_eq!(e.token_url, "https://login.microsoftonline.com/consumers/oauth2/v2.0/token");
    assert_eq!(e.xbl_url, "https://user.auth.xboxlive.com/user/authenticate");
    assert_eq!(e.xsts_url, "https://xsts.auth.xboxlive.com/xsts/authorize");
    assert_eq!(e.mc_login_url, "https://api.minecraftservices.com/authentication/login_with_xbox");
    assert_eq!(e.mc_profile_url, "https://api.minecraftservices.com/minecraft/profile");
    assert_eq!(e.mc_entitlements_url, "https://api.minecraftservices.com/entitlements/mcstore");
    // Generated authorize URL carries all required PKCE parameters and no secret.
    let client = AuthClient::new(guid, e).unwrap();
    let pkce = horizon_auth::Pkce::generate();
    let url = client.authorize_url("http://localhost:45678/callback", "state-xyz", &pkce).unwrap();
    let parsed = Url::parse(&url).unwrap();
    let p: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    assert_eq!(p.get("client_id").map(|s| s.as_str()), Some(guid));
    assert_eq!(p.get("response_type").map(|s| s.as_str()), Some("code"));
    assert_eq!(p.get("code_challenge_method").map(|s| s.as_str()), Some("S256"));
    assert_eq!(p.get("code_challenge").map(|s| s.as_str()), Some(pkce.challenge.as_str()));
    assert_eq!(p.get("state").map(|s| s.as_str()), Some("state-xyz"));
    assert_eq!(p.get("redirect_uri").map(|s| s.as_str()), Some("http://localhost:45678/callback"));
    assert!(p.get("scope").unwrap().contains("XboxLive.signin"));
    assert!(p.get("scope").unwrap().contains("offline_access"));
    assert!(!p.contains_key("client_secret"));
    // PKCE verifier/challenge are RFC 7636 compatible S256.
    assert!(pkce.verifier.len() >= 43 && pkce.verifier.len() <= 128);
    assert_eq!(pkce.challenge, B64URL.encode(Sha256::digest(pkce.verifier.as_bytes())));
}
