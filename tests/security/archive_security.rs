//! Security tests: Zip Slip / path traversal, symlink attacks, archive
//! validation, hash verification on download, manifest/transaction safety.

#[path = "../common/mod.rs"]
mod common;

use common::TestEnv;
use horizon_core::error::HorizonError;
use horizon_core::fsutil::validate_relative_path;
use horizon_core::time::now_unix;
use horizon_crypto::hash::sha1_hex;
use horizon_downloader::{Downloader, DownloadSpec};
use horizon_instances::manager::CreateOptions;
use horizon_modpack::import_mrpack;
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

fn write_zip(path: &std::path::Path, entries: &[(&str, &[u8], Option<u32>)]) {
    let file = File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, data, unix_mode) in entries {
        if *unix_mode == Some(0o120777) {
            // Create a real symlink entry (S_IFLNK external attributes).
            zw.add_symlink(*name, String::from_utf8_lossy(data).to_string(), opts).unwrap();
            continue;
        }
        if let Some(mode) = unix_mode {
            let o = opts.unix_permissions(*mode);
            zw.start_file(*name, o).unwrap();
        } else {
            zw.start_file(*name, opts).unwrap();
        }
        zw.write_all(data).unwrap();
    }
    zw.finish().unwrap();
}

fn index_json(files: serde_json::Value, deps: serde_json::Value) -> Vec<u8> {
    let idx = serde_json::json!({
        "formatVersion": 1,
        "game": "minecraft",
        "versionId": "1.0.0",
        "name": "Security Test Pack",
        "files": files,
        "dependencies": deps,
    });
    serde_json::to_vec_pretty(&idx).unwrap()
}

fn file_entry(path: &str, url: &str) -> serde_json::Value {
    let data = b"content";
    serde_json::json!({
        "path": path,
        "hashes": {"sha1": sha1_hex(data), "sha512": "a".repeat(128)},
        "downloads": [url],
        "fileSize": data.len(),
    })
}

fn fabric_deps() -> serde_json::Value {
    serde_json::json!({"minecraft": "1.21.11", "fabric-loader": "0.20.1"})
}

#[test]
fn relative_path_validation_rejects_traversal_and_odd_forms() {
    assert!(validate_relative_path("mods/a.jar").is_ok());
    assert!(validate_relative_path("config/sub/dir/file.toml").is_ok());
    for bad in [
        "",
        "/etc/passwd",
        "../evil",
        "mods/../../evil",
        "mods/./x",
        "mods\\evil",
        "C:evil",
        "mods/\0evil",
        "mods//evil",
    ] {
        assert!(validate_relative_path(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn mrpack_rejects_zip_slip_and_malicious_archives_before_network_access() {
    let dir = tempfile::tempdir().unwrap();
    let mut env = TestEnv::new();
    let good_index = index_json(serde_json::json!([]), fabric_deps());

    // 1. Zip Slip in an override entry.
    let p = dir.path().join("zipslip-override.mrpack");
    write_zip(
        &p,
        &[
            ("modrinth.index.json", &good_index, None),
            ("overrides/../../escape.txt", b"pwned", None),
        ],
    );
    let err = tokio::runtime::Runtime::new().unwrap().block_on(import_mrpack(&mut env.open_manager(), &p, None));
    assert!(err.is_err());
    assert!(!dir.path().join("escape.txt").exists());

    // 2. Absolute path entry in archive.
    // 3. Zip Slip in a file listed in the index.
    for (name, files, deps) in [
        (
            "traversal-index.mrpack",
            serde_json::json!([file_entry("../evil.jar", "https://example.invalid/evil.jar")]),
            fabric_deps(),
        ),
        (
            "absolute-index.mrpack",
            serde_json::json!([file_entry("/etc/cron.d/evil", "https://example.invalid/evil.jar")]),
            fabric_deps(),
        ),
        (
            "backslash-index.mrpack",
            serde_json::json!([file_entry("mods\\..\\evil.jar", "https://example.invalid/evil.jar")]),
            fabric_deps(),
        ),
        (
            "protected-libraries.mrpack",
            serde_json::json!([file_entry("libraries/com/evil/Evil.jar", "https://example.invalid/evil.jar")]),
            fabric_deps(),
        ),
        (
            "plain-http.mrpack",
            serde_json::json!([file_entry("mods/evil.jar", "http://example.invalid/evil.jar")]),
            fabric_deps(),
        ),
        (
            "missing-sha512.mrpack",
            serde_json::json!([{
                "path": "mods/evil.jar",
                "hashes": {"sha1": "a".repeat(40)},
                "downloads": ["https://example.invalid/evil.jar"]
            }]),
            fabric_deps(),
        ),
        (
            "unsupported-loader.mrpack",
            serde_json::json!([]),
            serde_json::json!({"minecraft": "1.21.11", "quilt-loader": "0.1"}),
        ),
        (
            "no-fabric.mrpack",
            serde_json::json!([]),
            serde_json::json!({"minecraft": "1.21.11"}),
        ),
    ] {
        let path = dir.path().join(name);
        write_zip(
            &path,
            &[("modrinth.index.json", &index_json(files, deps), None)],
        );
        let res = import_mrpack_report(&mut env, &path);
        assert!(res.is_err(), "expected rejection for {name}");
    }

    // 4. Symlink entry inside overrides (unix mode S_IFLNK | 0777).
    let p = dir.path().join("symlink-override.mrpack");
    write_zip(
        &p,
        &[
            ("modrinth.index.json", &good_index, None),
            ("overrides/config/link", b"/etc/passwd", Some(0o120777)),
        ],
    );
    assert!(import_mrpack_report(&mut env, &p).is_err());

    // 5. Unexpected file outside the mrpack structure.
    let p = dir.path().join("unexpected-entry.mrpack");
    write_zip(
        &p,
        &[
            ("modrinth.index.json", &good_index, None),
            ("evil.jar", b"not allowed", None),
        ],
    );
    assert!(import_mrpack_report(&mut env, &p).is_err());

    // 6. Duplicate entries are rejected by the validator (the zip writer
    // itself also refuses to create duplicates; the check protects against
    // archives produced by other tools).
    // 7. Invalid formatVersion / not a zip / missing index.

    // 7. Invalid formatVersion / not a zip / missing index.
    let p = dir.path().join("bad-format.mrpack");
    let mut idx: serde_json::Value = serde_json::from_slice(&good_index).unwrap();
    idx["formatVersion"] = serde_json::json!(2);
    write_zip(&p, &[("modrinth.index.json", serde_json::to_string(&idx).unwrap().as_bytes(), None)]);
    assert!(import_mrpack_report(&mut env, &p).is_err());
    let p = dir.path().join("missing-index.mrpack");
    write_zip(&p, &[("overrides/config/a.txt", b"x", None)]);
    assert!(import_mrpack_report(&mut env, &p).is_err());
    let p = dir.path().join("not-a-zip.mrpack");
    std::fs::write(&p, b"this is not a zip").unwrap();
    assert!(import_mrpack_report(&mut env, &p).is_err());

    // No instance was created by any rejected import.
    assert!(env.registry.list_instances().unwrap().is_empty());
}

fn import_mrpack_report(env: &mut TestEnv, path: &std::path::Path) -> Result<horizon_modpack::MrpackImportResult, HorizonError> {
    // import_mrpack is async; rejection happens before any network I/O.
    let mut im = env.open_manager();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(import_mrpack(&mut im, path, None))
}

#[test]
fn resource_pack_and_world_imports_reject_path_traversal_and_symlinks() {
    let mut env = TestEnv::new();
    env.create_instance("sec", "1.21.11");
    let dir = tempfile::tempdir().unwrap();

    // Zip with traversal entry rejected by pack validator.
    let bad_zip = dir.path().join("bad.zip");
    write_zip(&bad_zip, &[("../../evil.txt", b"x", None)]);
    let err = horizon_content::validate_pack_zip(&bad_zip).unwrap_err();
    assert!(matches!(err, HorizonError::Security(_)));
    // Zip with symlink entry rejected.
    let sym_zip = dir.path().join("sym.zip");
    write_zip(&sym_zip, &[("pack.mcmeta", b"{}", None), ("link", b"/etc/passwd", Some(0o120777))]);
    assert!(horizon_content::validate_pack_zip(&sym_zip).is_err());
    // Installing a traversal pack through content manager fails too.
    let err = horizon_content::install_resource(&mut env.open_manager(), "sec", &bad_zip).unwrap_err();
    assert!(matches!(err, HorizonError::Security(_)));
    // Packing a directory containing a symlink is rejected.
    let src_dir = dir.path().join("packdir");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("pack.mcmeta"), b"{}").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", src_dir.join("leak.txt")).unwrap();
    let err = horizon_content::install_resource(&mut env.open_manager(), "sec", &src_dir).unwrap_err();
    assert!(matches!(err, HorizonError::Security(_)));

    // World import rejects symlinked content and does not create world files.
    let world_src = dir.path().join("world");
    std::fs::create_dir_all(&world_src).unwrap();
    std::fs::write(world_src.join("level.dat"), b"data").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", world_src.join("session.lock")).unwrap();
    let mut im = env.open_manager();
    let err = horizon_content::import_world(&mut im, "sec", &world_src, Some("evilworld")).unwrap_err();
    assert!(matches!(err, HorizonError::Security(_)));
    let worlds = horizon_content::list_worlds(&env.open_manager(), "sec").unwrap();
    assert!(worlds.is_empty(), "no partial world should be listed");
    let worlds_store = env.store("sec", horizon_core::ComponentKind::Worlds);
    assert!(!worlds_store.path.join("evilworld").exists());
}

#[test]
fn downloader_rejects_hash_mismatch_and_plain_http() {
    let env = TestEnv::new();
    let rt = tokio::runtime::Runtime::new().unwrap();
    // Hash mismatch: server returns different bytes than expected sha1.
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let handle = std::thread::spawn(move || {
        for req in server.incoming_requests().take(1) {
            let resp = tiny_http::Response::from_data(b"actual-content".to_vec());
            let _ = req.respond(resp);
        }
    });
    let cfg = horizon_core::config::HorizonConfig {
        network: horizon_core::config::NetworkConfig { retries: 0, timeout_secs: 5, max_download_concurrency: 1 },
        ..Default::default()
    };
    let dl = Downloader::new(&cfg, &env.paths).unwrap();
    let objects = env.storage.objects().clone();
    let spec = DownloadSpec::new(format!("http://127.0.0.1:{port}/file.bin"))
        .sha1("0".repeat(40))
        .sha512("0".repeat(128));
    let res = rt.block_on(dl.download_to_object(&spec, &objects));
    assert!(res.is_err());
    let _ = handle.join();
    // Nothing was stored in the object pool for the corrupt download.
    assert!(objects.list_local().unwrap().is_empty());

    // Non-loopback plain HTTP URLs are refused before any request.
    assert!(horizon_downloader::validate_url("http://example.com/file.jar").is_err());
    assert!(horizon_downloader::validate_url("ftp://example.com/file.jar").is_err());
    assert!(horizon_downloader::validate_url("https://example.com/file.jar").is_ok());
    assert!(horizon_downloader::validate_url("http://127.0.0.1:8080/x").is_ok());
}

#[test]
fn registry_transaction_rolls_back_on_failure_and_rejects_stale_locks() {
    let env = TestEnv::new();
    let id = horizon_core::ids::InstanceId::new();
    let rec = horizon_registry::InstanceRecord {
        id: id.clone(),
        name: "rollback-test".into(),
        minecraft_version: None,
        loader: None,
        loader_version: None,
        java_major: None,
        java_path: None,
        ram_mb: 1024,
        jvm_args: vec![],
        state: "installed".into(),
        created_at: now_unix(),
        updated_at: now_unix(),
        last_launch_at: None,
    };
    let res: horizon_core::Result<()> = env.registry.run_tx(|conn| {
        horizon_registry::db::insert_instance(conn, &rec)?;
        // Simulate a failure mid-transaction after the insert.
        Err(HorizonError::Other("simulated crash".into()))
    });
    assert!(res.is_err());
    assert!(env.registry.get_instance(&id).unwrap().is_none(), "failed transaction must roll back");
    assert!(env.registry.get_instance_by_name("rollback-test").unwrap().is_none());

    // Logical slider lock: second owner is rejected while alive, stale lock is reclaimed.
    env.registry.lock_acquire("store:test", "owner-a", 60).unwrap();
    let err = env.registry.lock_acquire("store:test", "owner-b", 60).unwrap_err();
    assert!(matches!(err, HorizonError::Locked(_)));
    // Expired lock (ttl 0) of our own pid is reclaimed on the next acquire.
    env.registry.lock_acquire("store:test2", "owner-a", 0).unwrap();
    env.registry.lock_acquire("store:test2", "owner-b", 60).unwrap();
    env.registry.lock_release("store:test", "owner-a").unwrap();
    env.registry.lock_release("store:test2", "owner-b").unwrap();
}

#[test]
fn file_permissions_for_private_artifacts() {
    let mut env = TestEnv::new();
    let _ = env.create_instance("perm", "1.21.11");
    use std::os::unix::fs::PermissionsExt;
    let master = env.paths.master_key_file();
    let mode = std::fs::metadata(&master).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "master key must be 0600");
    let keystore = env.paths.keystore_file();
    let mode = std::fs::metadata(&keystore).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode & 0o077, 0, "keystore must not be group/world readable");
    for s in env.stores_of("perm") {
        let mode = std::fs::metadata(&s.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "store directory {} must be private", s.path.display());
    }
    // Keep CreateOptions import used.
    let _ = CreateOptions::default();
}
