//! Full CLI end-to-end test: real `horizon` binary, local mock Minecraft/Fabric/
//! Adoptium/Modrinth endpoints, local license server, real FUSE mount, detached
//! supervisor, attach, stop, orphan recovery, compatibility mode, HLOG tools,
//! AI export consent/audit and license gating.

#[path = "../common/mod.rs"]
mod common;

use common::mock::{clear_endpoint_env, MockEcosystem};
use horizon_auth::{McProfile, StoredTokens, TokenStore};
use horizon_core::config::{HorizonConfig, HorizonPaths};
use horizon_core::time::now_unix;
use horizon_crypto::keystore::KeyStore;
use horizon_crypto::sign::Keypair;
use horizon_instances::InstanceManager;
use horizon_license_server::{bind, LicenseServer, ServerOptions};
use horizon_registry::Registry;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn horizon_bin() -> PathBuf {
    if let Ok(p) = std::env::var("HORIZON_TEST_BIN") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().unwrap();
    for ancestor in exe.ancestors() {
        let cand = ancestor.join("horizon");
        if cand.is_file() {
            return cand;
        }
    }
    panic!(
        "horizon binary not found near {} – run `cargo build -p horizon-cli` before the e2e test",
        exe.display()
    );
}

fn run(args: &[&str]) -> Output {
    Command::new(horizon_bin())
        .args(args)
        .output()
        .expect("failed to run horizon binary")
}

fn run_ok(args: &[&str]) -> Output {
    let out = run(args);
    assert!(
        out.status.success(),
        "horizon {:?} failed with {:?}\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn run_json(args: &[&str]) -> Value {
    let out = run_ok(args);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("invalid JSON from horizon {:?}: {e}\nstdout:\n{text}", args))
}

struct MockLicenseServer {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    server: Arc<LicenseServer>,
    _dir: tempfile::TempDir,
}

impl MockLicenseServer {
    fn start() -> (Self, Keypair) {
        let kp = Keypair::generate();
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("licenses.db");
        let server = Arc::new(
            LicenseServer::open(
                db.to_str().unwrap(),
                kp.clone(),
                ServerOptions {
                    issuer: "E2E Test".into(),
                    offline_grace_hours: 24,
                    default_days: 30,
                    default_max_devices: 3,
                    webhook_secret: None,
                },
            )
            .unwrap(),
        );
        let http = bind("127.0.0.1:0").unwrap();
        let port = http.server_addr().to_ip().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let server_bg = server.clone();
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                let Ok(Some(mut req)) = http.recv_timeout(Duration::from_millis(50)) else {
                    continue;
                };
                let method = req.method().as_str().to_string();
                let path = req.url().to_string();
                let headers: std::collections::HashMap<String, String> = req
                    .headers()
                    .iter()
                    .map(|h| (h.field.as_str().as_str().to_ascii_lowercase(), h.value.as_str().to_string()))
                    .collect();
                let mut body = Vec::new();
                let _ = req.as_reader().take(1024 * 1024).read_to_end(&mut body);
                let (code, value) = server_bg.handle_request(&method, &path, &headers, &body);
                let data = serde_json::to_vec(&value).unwrap();
                let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = req.respond(tiny_http::Response::from_data(data).with_status_code(code).with_header(header));
            }
        });
        (
            Self {
                url: format!("http://127.0.0.1:{port}"),
                stop,
                handle: Some(handle),
                server,
                _dir: dir,
            },
            kp,
        )
    }
}

impl Drop for MockLicenseServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut f: F, what: &str) {
    let start = Instant::now();
    loop {
        if f() {
            return;
        }
        if start.elapsed() > timeout {
            panic!("timed out waiting for {what}");
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn is_mounted_at(path: &Path) -> bool {
    let target = path.to_string_lossy().to_string();
    std::fs::read_to_string("/proc/self/mounts")
        .unwrap_or_default()
        .lines()
        .any(|l| l.split_whitespace().nth(1) == Some(target.as_str()))
}

#[test]
fn full_cli_launch_supervisor_recovery_compat_logs_license_e2e() {
    let mock = MockEcosystem::start();
    mock.set_env();
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HORIZON_HOME", home.path());
    std::env::set_var("HORIZON_DISABLE_SECRET_SERVICE", "1");
    std::env::remove_var("HORIZON_MASTER_KEY_B64");
    std::env::remove_var("HORIZON_LICENSE_PUBKEY");
    std::env::remove_var("HORIZON_LICENSE_SERVER_URL");
    let paths = HorizonPaths::discover().unwrap();
    let (lic_srv, kp) = MockLicenseServer::start();
    let (license_key, _lic) = lic_srv
        .server
        .issue_license(None, "E2E Buyer", "commercial", 30, 3, vec!["launch".into()])
        .unwrap();
    std::env::set_var("HORIZON_LICENSE_PUBKEY", kp.public().to_base64());
    std::env::set_var("HORIZON_LICENSE_SERVER_URL", &lic_srv.url);

    // ---- configuration ----
    run_ok(&["config", "set", "license.public_key", &kp.public().to_base64()]);
    run_ok(&["config", "set", "license.server_url", &lic_srv.url]);
    run_ok(&["config", "set", "license.allow_insecure_http", "true"]);
    run_ok(&["config", "set", "vfs.mode", "auto"]);
    assert_eq!(String::from_utf8_lossy(&run_ok(&["config", "get", "license.allow_insecure_http"]).stdout).trim(), "true");

    // ---- license flow via CLI ----
    let status = run_json(&["--json", "license", "status"]);
    assert_eq!(status["valid"], false);
    let machine_id = String::from_utf8_lossy(&run_ok(&["license", "machine-id"]).stdout).trim().to_string();
    assert!(machine_id.starts_with("dev-"));
    // Launch before activation must be refused with the dedicated license exit code.
    let denied = run(&["launch", "nope"]);
    assert_eq!(denied.status.code(), Some(3), "expected license-required exit code, stderr: {}", String::from_utf8_lossy(&denied.stderr));
    assert!(String::from_utf8_lossy(&denied.stderr).to_lowercase().contains("license"));
    let activated = run_json(&["--json", "license", "activate", &license_key]);
    assert_eq!(activated["activated"], true);
    assert_eq!(activated["claims"]["holder"], "E2E Buyer");
    let status = run_json(&["--json", "license", "status"]);
    assert_eq!(status["valid"], true);
    assert_eq!(status["claims"]["license_id"], _lic.id);

    // ---- create instance with Minecraft + Fabric installed from the mock ecosystem ----
    let created = run_json(&[
        "--json", "instance", "create", "demo", "--minecraft", "1.21.11", "--loader", "fabric",
        "--loader-version", "latest", "--ram", "1024",
    ]);
    assert_eq!(created["instance"]["name"], "demo");
    assert_eq!(created["instance"]["minecraft_version"], "1.21.11");
    assert_eq!(created["instance"]["loader_version"], "0.20.1");
    assert_eq!(created["stores"].as_array().unwrap().len(), 12);
    let info = run_json(&["--json", "instance", "info", "demo"]);
    assert_eq!(info["stores"].as_array().unwrap().len(), 12);
    // Reuse the mock server's fake Java script as the configured JRE; it acts as the game process.

    // ---- auth check (operator readiness): JSON + no secret leakage ----
    std::env::remove_var("HORIZON_MS_CLIENT_ID");
    let check0 = run_json(&["--json", "auth", "check", "--offline"]);
    assert_eq!(check0["ready_for_login"], false, "no client id => not ready");
    assert_eq!(check0["client_id"]["configured"], false);
    assert_eq!(check0["client_id"]["valid"], false);
    assert!(check0["client_id"]["error"].as_str().unwrap().contains("not configured"));
    assert_eq!(check0["logged_in"], false);
    assert_eq!(check0["pkce"], "S256 (public client, no client secret)");
    // Invalid client id (whitespace) makes readiness fail.
    run_ok(&["config", "set", "auth.client_id", "bad id"]);
    let check_bad = run_json(&["--json", "auth", "check", "--offline"]);
    assert_eq!(check_bad["ready_for_login"], false);
    assert_eq!(check_bad["client_id"]["valid"], false);
    // Valid operator client id makes readiness pass; value is public, never a secret.
    let operator_id = "11111111-2222-3333-4444-555555555555";
    run_ok(&["config", "set", "auth.client_id", operator_id]);
    let check1 = run_json(&["--json", "auth", "check", "--offline"]);
    assert_eq!(check1["ready_for_login"], true);
    assert_eq!(check1["client_id"]["valid"], true);
    assert_eq!(check1["client_id"]["value"], operator_id);
    assert_eq!(check1["client_id"]["source"], "config auth.client_id");
    let human_check = String::from_utf8_lossy(&run_ok(&["auth", "check", "--offline"]).stdout).to_string();
    assert!(human_check.contains("http://localhost:<ephemeral-port>/callback"));
    assert!(human_check.contains(operator_id));
    // Seed stored Microsoft session (using the encrypted fallback; secret service disabled).
    let mut ks = KeyStore::open(&paths).unwrap();
    let tokens = StoredTokens {
        refresh_token: "ms-refresh-token-1".into(),
        mc_access_token: "mc-access-token".into(),
        mc_expires_at: now_unix() + 86400 * 30,
        profile: McProfile { id: "069a79f444e94726a5befca90e38aaf5".into(), name: "HorizonTester".into() },
        xuid: Some("2535412345678901".into()),
        entitlements_ok: true,
        updated_at: now_unix(),
    };
    TokenStore::new(&paths).save(&mut ks, &tokens).unwrap();
    let auth_status = run_json(&["--json", "auth", "status"]);
    assert_eq!(auth_status["logged_in"], true);
    assert_eq!(auth_status["profile"]["name"], "HorizonTester");

    // ---- dry run: redacted launch command, no side effects ----
    let dry = run_json(&["--json", "launch", "demo", "--dry-run", "--fuse"]);
    assert_eq!(dry["minecraft"], "1.21.11");
    let command = dry["command"].as_str().unwrap();
    assert!(command.contains("<redacted>"), "dry-run command must be redacted: {command}");
    assert!(!command.contains("mc-access-token"), "access token leaked in dry-run output");
    assert!(dry["java_bin"].as_str().unwrap().contains("jre/jre21/bin/java"));
    let processes = run_json(&["--json", "process", "list"]);
    assert!(processes.as_array().unwrap().is_empty(), "dry run must not create a session");

    // ---- xdg-open shim test setup (A17.1) ----
    // Fake "real" xdg-open that records its arguments; the game's shim must
    // translate merged-VFS paths to physical stores and launch this via the
    // host namespace (systemd-run) or directly as fallback.
    let xdg_dir = tempfile::tempdir().unwrap();
    let xdg_log = home.path().join("xdg-open.log");
    let fake_xdg = format!(
        "#!/bin/sh\n: > '{}'\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{}'; done\n",
        xdg_log.display(),
        xdg_log.display()
    );
    let fake_xdg_path = xdg_dir.path().join("xdg-open");
    std::fs::write(&fake_xdg_path, fake_xdg).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_xdg_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let old_path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{}", xdg_dir.path().display(), old_path));
    std::env::set_var("MOCK_XDG_CALL", "1");

    // ---- detached FUSE launch ----
    let st1 = run_json(&["--json", "launch", "demo", "--detach", "--fuse"]);
    let session1 = st1["session_id"].as_str().unwrap().to_string();
    assert_eq!(st1["state"], "running");
    assert_eq!(st1["mode"], "fuse");
    assert_eq!(st1["instance"], "demo");
    let game_pid1 = st1["pid"].as_u64().unwrap() as u32;
    let sup_pid1 = st1["supervisor_pid"].as_u64().unwrap() as u32;
    let game_dir1 = PathBuf::from(st1["game_dir"].as_str().unwrap());
    let hlog_path1 = PathBuf::from(st1["hlog_path"].as_str().unwrap());
    // A17: the unified VFS mount exists only inside the supervisor's/game's
    // private mount namespace. In the host mount namespace there must be NO
    // single directory exposing mods/config/saves/... together, and the host
    // mountpoint path stays an empty directory.
    assert!(
        !is_mounted_at(&game_dir1),
        "unified VFS mount must NOT be visible in the host mount namespace: {}",
        game_dir1.display()
    );
    let host_entries: Vec<String> = std::fs::read_dir(&game_dir1)
        .map(|it| it.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect())
        .unwrap_or_default();
    assert!(host_entries.is_empty(), "host view of game_dir exposes instance files: {host_entries:?}");
    assert!(pid_alive(game_pid1) && pid_alive(sup_pid1));

    // Wait for the mock game (running inside the private mount namespace) to
    // write through the VFS into the distributed stores.
    let im = InstanceManager::open(paths.clone(), HorizonConfig::load(&paths).unwrap()).unwrap();
    let worlds = im.store("demo", horizon_core::ComponentKind::Worlds).unwrap();
    wait_until(Duration::from_secs(8), || worlds.path.join("mockworld/level.dat").is_file(), "game world file via FUSE");
    let logs = im.store("demo", horizon_core::ComponentKind::Logs).unwrap();
    wait_until(Duration::from_secs(8), || logs.path.join("observed/latest.log").is_file(), "observed game log via FUSE");
    // On-disk private stores stay encrypted; logs/latest.log is detected as an observed game log.
    let raw_world = std::fs::read(worlds.path.join("mockworld/level.dat")).unwrap();
    assert!(raw_world.starts_with(b"HENC1"), "world file must be encrypted on disk");
    assert!(!raw_world.windows(16).any(|w| w == b"MOCK-WORLD-DATA-"));
    let raw_observed = std::fs::read(logs.path.join("observed/latest.log")).unwrap();
    assert!(raw_observed.starts_with(b"HENC1"), "observed log must be encrypted at rest");
    let events = std::fs::read_to_string(logs.path.join(".horizon/observed-events.jsonl")).unwrap();
    assert!(events.contains("logs/latest.log"), "observed log event missing: {events}");
    let meta = im.store("demo", horizon_core::ComponentKind::Metadata).unwrap();
    wait_until(Duration::from_secs(8), || meta.path.join("root/options.txt").is_file(), "options.txt in metadata store");
    assert_eq!(std::fs::read(meta.path.join("root/options.txt")).unwrap(), b"fov:90\n");

    // A17.1: xdg-open called from the game (e.g. "Open Resource Pack Folder")
    // must not open the merged private VFS view: folder arguments are mapped
    // to their physical stores and the opener runs outside the game namespace.
    let mods_store_path = im.store("demo", horizon_core::ComponentKind::Mods).unwrap().path;
    let cfg_store_path = im.store("demo", horizon_core::ComponentKind::Config).unwrap().path;
    let worlds_store_path = worlds.path.clone();
    wait_until(Duration::from_secs(8), || xdg_log.is_file() && std::fs::read_to_string(&xdg_log).map(|s| s.lines().count() >= 4).unwrap_or(false), "xdg-open shim invocation");
    let xdg_lines: Vec<String> = std::fs::read_to_string(&xdg_log).unwrap().lines().map(|s| s.to_string()).collect();
    assert_eq!(xdg_lines.len(), 4, "unexpected xdg-open args: {xdg_lines:?}");
    assert_eq!(xdg_lines[0], mods_store_path.display().to_string(), "mods path must map to the mods store, not the merged VFS: {xdg_lines:?}");
    assert_eq!(xdg_lines[1], cfg_store_path.display().to_string(), "config path must map to the config store: {xdg_lines:?}");
    assert_eq!(xdg_lines[2], worlds_store_path.join("mockworld/level.dat").display().to_string(), "world path must map to the encrypted worlds store: {xdg_lines:?}");
    assert_eq!(xdg_lines[3], "https://example.org/horizon", "URLs must pass through unchanged");
    assert!(!xdg_lines.iter().any(|l| l.contains("/vfs/mnt/")), "xdg-open must never receive a merged VFS path: {xdg_lines:?}");
    std::env::remove_var("MOCK_XDG_CALL");

    // ---- process list / status ----
    let plist = run_json(&["--json", "process", "list"]);
    let entry = plist.as_array().unwrap().iter().find(|p| p["session_id"] == session1.as_str()).expect("session not in process list");
    assert_eq!(entry["state"], "running");
    assert_eq!(entry["game_alive"], true);
    assert_eq!(entry["supervisor_alive"], true);
    assert_eq!(entry["orphaned"], false);
    let pstatus = run_json(&["--json", "process", "status", &session1]);
    assert_eq!(pstatus["state"], "running");
    assert_eq!(pstatus["mode"], "fuse");
    assert_eq!(pstatus["socket_alive"], true);
    assert!(pstatus["live"].is_object());

    // ---- attach (live stream from start) + HLOG verification ----
    let mut attach = Command::new(horizon_bin())
        .args(["process", "attach", &session1, "--from-start"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let attach_stdout = attach.stdout.take().unwrap();
    let collected: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let collected_thread = collected.clone();
    let attach_reader = std::thread::spawn(move || {
        let reader = BufReader::new(attach_stdout);
        for line in reader.lines() {
            if let Ok(l) = line {
                collected_thread.lock().unwrap().push(l);
            }
        }
    });
    wait_until(Duration::from_secs(8), || {
        collected.lock().unwrap().iter().any(|l| l.contains("Mock Minecraft ready"))
    }, "attach stream to show mock game output");
    {
        let lines = collected.lock().unwrap();
        let joined = lines.join("\n");
        assert!(joined.contains("MOCK-GAME-ARGS:"), "attach did not show game stdout: {joined}");
        assert!(joined.contains("<redacted>"), "token must be redacted in streamed logs: {joined}");
        assert!(!joined.contains("mc-access-token"), "raw access token leaked into attach stream");
        // A17: the supervisor runs the FUSE mount in a private mount namespace;
        // the game (inside it) reads back the files it wrote through the VFS.
        assert!(joined.contains("private mount namespace: active"), "supervisor must use a private mount namespace for the FUSE mount: {joined}");
        assert!(joined.contains("READBACK-OPTIONS:fov:90"), "game must read options.txt through its private VFS view: {joined}");
        assert!(joined.contains("READBACK-WORLD:MOCK-WORLD-DATA-SECRET-123"), "game must read its world file through its private VFS view: {joined}");
    }
    // HLOG file is encrypted on disk, even though it contains game args with the token.
    assert!(hlog_path1.is_file(), "HLOG file missing: {}", hlog_path1.display());
    let raw_hlog = std::fs::read(&hlog_path1).unwrap();
    assert!(raw_hlog.starts_with(b"HLOG1"));
    assert!(!raw_hlog.windows(15).any(|w| w == b"mc-access-token"));
    assert!(!raw_hlog.windows(14).any(|w| w == b"MOCK-GAME-ARGS:"));

    // ---- logs CLI ----
    let logs_list = run_json(&["--json", "logs", "list"]);
    let sessions = logs_list.as_array().unwrap();
    assert!(sessions.iter().any(|s| s["session_id"] == session1.as_str()), "HLOG session missing from logs list: {logs_list}");
    let analysis = run_json(&["--json", "logs", "analyze", "--session", &session1]);
    assert!(analysis["records_analyzed"].as_u64().unwrap() >= 3);
    assert!(analysis["integrity_issues"].as_array().unwrap().is_empty());
    let export_text = String::from_utf8_lossy(&run_ok(&["logs", "export", "--session", &session1, "--format", "text"]).stdout).to_string();
    assert!(export_text.contains("Mock Minecraft ready"));
    assert!(!export_text.contains("mc-access-token"), "exported text log leaked access token");
    let export_json = run_json(&["--json", "logs", "export", "--session", &session1, "--format", "json"]);
    assert_eq!(export_json["format"], "hlog-export-v1");
    assert_eq!(export_json["session_id"], session1);
    assert!(export_json["records"].as_array().unwrap().len() >= 3);
    let decoded = run_ok(&["logs", "decode", hlog_path1.to_str().unwrap()]);
    let decoded_text = String::from_utf8_lossy(&decoded.stdout);
    assert!(decoded_text.contains("Mock Minecraft ready"));
    assert!(!decoded_text.contains("mc-access-token"));
    // Redact HLOG into a new encrypted file and decode it.
    let redacted_out = home.path().join("redacted.hlog");
    let red = run_json(&["--json", "logs", "redact", hlog_path1.to_str().unwrap(), "--output", redacted_out.to_str().unwrap()]);
    assert!(red["output"].as_str().unwrap().ends_with("redacted.hlog"));
    let raw_redacted = std::fs::read(&redacted_out).unwrap();
    assert!(raw_redacted.starts_with(b"HLOG1"));
    let red_decoded = run_ok(&["logs", "decode", redacted_out.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&red_decoded.stdout).contains("Mock Minecraft ready"));
    // AI export requires explicit consent.
    let ai_out = home.path().join("ai-context.json");
    let no_consent = run(&["--json", "logs", "ai-export", "--session", &session1, "--out", ai_out.to_str().unwrap()]);
    assert_eq!(no_consent.status.code(), Some(7), "AI export without consent must fail with Security exit code");
    assert!(!ai_out.exists(), "no AI export file may be written without consent");
    assert!(String::from_utf8_lossy(&no_consent.stdout).contains("consent"));
    let ai_summary = run_json(&["--json", "logs", "ai-export", "--session", &session1, "--out", ai_out.to_str().unwrap(), "--consent", "--agent", "e2e-agent"]);
    assert_eq!(ai_summary["consent"], true);
    assert_eq!(ai_summary["audited"], true);
    let ai_ctx: Value = serde_json::from_str(&std::fs::read_to_string(&ai_out).unwrap()).unwrap();
    assert_eq!(ai_ctx["consent"], true);
    assert_eq!(ai_ctx["scope"], "single_session");
    assert_eq!(ai_ctx["redaction"]["uuids_masked"], true);
    assert_eq!(ai_ctx["redaction"]["ips_masked"], true);
    let ai_dump = serde_json::to_string(&ai_ctx["records"]).unwrap();
    assert!(!ai_dump.contains("mc-access-token"), "AI context leaked access token");
    assert!(!ai_dump.contains("069a79f4-44e9-4726-a5be-fca90e38aaf5"), "AI context leaked player UUID");
    assert!(ai_ctx["analysis"].is_object());
    // Audit trail recorded the export.
    let registry = Registry::open(paths.registry_db()).unwrap();
    let audit = registry.list_audit(50).unwrap();
    assert!(audit.iter().any(|a| a.action == "ai_export" && a.actor == "ai-diagnostics"), "AI export not audited: {:?}", audit.iter().map(|a| &a.action).collect::<Vec<_>>());

    // ---- graceful stop ----
    let stop1 = run_json(&["--json", "process", "stop", &session1]);
    assert_eq!(stop1["session_id"], session1);
    assert_eq!(stop1["was_orphaned"], false);
    assert_eq!(stop1["already_exited"], false);
    let _ = attach.wait_with_output().unwrap();
    attach_reader.join().unwrap();
    wait_until(Duration::from_secs(6), || !pid_alive(game_pid1) && !pid_alive(sup_pid1), "game and supervisor to exit");
    assert!(!is_mounted_at(&game_dir1), "FUSE mount remained after session stop");
    assert!(std::fs::read_dir(&game_dir1).map(|mut it| it.next().is_none()).unwrap_or(true), "host mountpoint dir must stay empty after stop");
    let lines = collected.lock().unwrap().clone();
    assert!(lines.iter().any(|l| l.contains("Mock game stopping")), "attach stream did not receive shutdown output: {:?}", lines.last());
    let plist = run_json(&["--json", "process", "list"]);
    let entry = plist.as_array().unwrap().iter().find(|p| p["session_id"] == session1.as_str()).unwrap();
    assert!(entry["state"].as_str().unwrap().starts_with("exited"), "unexpected final state: {:?}", entry["state"]);
    assert_eq!(entry["exit_code"], 0);
    run_ok(&["storage", "verify"]);

    // ---- compatibility mode launch + sync back ----
    let st2 = run_json(&["--json", "launch", "demo", "--detach", "--compat"]);
    let session2 = st2["session_id"].as_str().unwrap().to_string();
    assert_eq!(st2["mode"], "compat");
    assert_eq!(st2["state"], "running");
    let game_dir2 = PathBuf::from(st2["game_dir"].as_str().unwrap());
    assert!(game_dir2.to_string_lossy().contains("staging"), "compat game dir should be the staging workspace: {}", game_dir2.display());
    assert!(st2["warnings"].as_array().map(|w| !w.is_empty()).unwrap_or(false), "compat mode must carry warnings: {st2}");
    wait_until(Duration::from_secs(8), || game_dir2.join("saves/mockworld/level.dat").is_file(), "compat staged world file");
    assert_eq!(std::fs::read(game_dir2.join("saves/mockworld/level.dat")).unwrap(), b"MOCK-WORLD-DATA-SECRET-123");
    // Plain stores are symlinked; private stores are staged directories.
    assert!(std::fs::symlink_metadata(game_dir2.join("mods")).unwrap().file_type().is_symlink());
    assert!(std::fs::symlink_metadata(game_dir2.join("saves")).unwrap().is_dir());
    let stop2 = run_json(&["--json", "process", "stop", &session2]);
    assert_eq!(stop2["already_exited"], false);
    wait_until(Duration::from_secs(8), || !game_dir2.exists(), "compat staging directory to be removed after sync");
    let im2 = InstanceManager::open(paths.clone(), HorizonConfig::load(&paths).unwrap()).unwrap();
    let worlds2 = im2.store("demo", horizon_core::ComponentKind::Worlds).unwrap();
    assert_eq!(
        im2.storage.read_store_bytes(&im2.keystore, &worlds2, "mockworld/level.dat").unwrap(),
        b"MOCK-WORLD-DATA-SECRET-123"
    );
    let raw2 = std::fs::read(worlds2.path.join("mockworld/level.dat")).unwrap();
    assert!(raw2.starts_with(b"HENC1"));
    let logs2 = im2.store("demo", horizon_core::ComponentKind::Logs).unwrap();
    assert_eq!(
        im2.storage.read_store_bytes(&im2.keystore, &logs2, "observed/latest.log").unwrap().trim_ascii(),
        b"legacy-log-line-from-game"
    );
    let meta2 = im2.store("demo", horizon_core::ComponentKind::Metadata).unwrap();
    assert_eq!(std::fs::read(meta2.path.join("root/options.txt")).unwrap(), b"fov:90\n");
    run_ok(&["storage", "verify"]);

    // ---- orphan recovery: kill the supervisor, the game must survive and be recoverable ----
    let st3 = run_json(&["--json", "launch", "demo", "--detach", "--fuse"]);
    let session3 = st3["session_id"].as_str().unwrap().to_string();
    let game_pid3 = st3["pid"].as_u64().unwrap() as u32;
    let sup_pid3 = st3["supervisor_pid"].as_u64().unwrap() as u32;
    let game_dir3 = PathBuf::from(st3["game_dir"].as_str().unwrap());
    assert!(!is_mounted_at(&game_dir3), "third session's unified VFS mount must stay hidden from the host namespace");
    std::thread::sleep(Duration::from_millis(400));
    // Simulate a supervisor crash (SIGKILL) – the game is in its own session and must stay alive.
    unsafe {
        libc::kill(sup_pid3 as i32, libc::SIGKILL);
    }
    wait_until(Duration::from_secs(4), || !pid_alive(sup_pid3), "supervisor to be killed");
    std::thread::sleep(Duration::from_millis(400));
    assert!(pid_alive(game_pid3), "game process died with its supervisor");
    let plist = run_json(&["--json", "process", "list"]);
    let entry = plist.as_array().unwrap().iter().find(|p| p["session_id"] == session3.as_str()).unwrap();
    assert_eq!(entry["state"], "orphaned");
    assert_eq!(entry["orphaned"], true);
    assert_eq!(entry["game_alive"], true);
    assert_eq!(entry["supervisor_alive"], false);
    let recov = run_json(&["--json", "process", "recover"]);
    let notes = serde_json::to_string(&recov["notes"]).unwrap();
    assert!(notes.contains(&session3), "recover should report orphaned session: {notes}");
    let stop3 = run_json(&["--json", "process", "stop", &session3, "--force"]);
    assert_eq!(stop3["was_orphaned"], true);
    assert_eq!(stop3["already_exited"], false);
    wait_until(Duration::from_secs(6), || !pid_alive(game_pid3), "orphaned game process to be stopped");
    assert!(!is_mounted_at(&game_dir3), "stale FUSE mount was not cleaned up");
    run_ok(&["vfs", "recover"]);
    run_ok(&["storage", "verify"]);

    // ---- status / doctor / vfs list ----
    let st = run_json(&["--json", "status"]);
    assert_eq!(st["instances"], 1);
    assert_eq!(st["license"]["valid"], true);
    assert_eq!(st["vfs_mode"], "auto");
    let doctor = run_json(&["--json", "doctor"]);
    assert_eq!(doctor["registry_ok"], true);
    assert_eq!(doctor["storage"]["all_ok"], true);
    assert_eq!(doctor["fuse"]["available"], true);
    let vfs = run_json(&["--json", "vfs", "list"]);
    assert!(vfs.is_array());

    // ---- update check against unsigned/invalid config must fail closed ----
    let upd = run(&["--json", "update", "check"]);
    assert!(!upd.status.success(), "update check without trusted manifest URL/key must fail");

    // ---- license deactivation disables launching (commercial gate) ----
    let deact = run_json(&["--json", "license", "deactivate"]);
    assert_eq!(deact["deactivated"], true);
    let denied = run(&["launch", "demo", "--dry-run"]);
    assert_eq!(denied.status.code(), Some(3), "expected license-required exit code after deactivation");
    assert!(String::from_utf8_lossy(&denied.stderr).to_lowercase().contains("license"));

    clear_endpoint_env();
    std::env::remove_var("HORIZON_HOME");
    std::env::remove_var("HORIZON_DISABLE_SECRET_SERVICE");
    std::env::remove_var("HORIZON_LICENSE_PUBKEY");
    std::env::remove_var("HORIZON_LICENSE_SERVER_URL");
}
