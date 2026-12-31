//! Integration tests: `.mrpack` import/export roundtrip against the mock
//! ecosystem, plus instance clone, encrypted backup/restore and HLOG re-keying.

#[path = "../common/mod.rs"]
mod common;

use common::mock::{clear_endpoint_env, make_mrpack, make_pack_zip, MockEcosystem};
use common::TestEnv;
use horizon_core::ComponentKind;
use horizon_crypto::file::is_henc_file;
use horizon_crypto::hash::{sha1_hex, sha512_hex};
use horizon_instances::manager::CreateOptions;
use horizon_logging::{decode_session, HlogConfig, HlogKey, HlogWriter, LogLevel, LogRecord, RecordSource};
use horizon_mods::{check_dependencies, ModManager};
use horizon_modpack::{export_mrpack, import_mrpack};
use horizon_storage::store::list_store_files;
use serde_json::json;
use std::fs;
use std::io::Read;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

fn file_entry(path: &str, url: &str, data: &[u8]) -> serde_json::Value {
    json!({
        "path": path,
        "hashes": {"sha1": sha1_hex(data), "sha512": sha512_hex(data)},
        "downloads": [url],
        "fileSize": data.len(),
        "env": {"client": "required", "server": "optional"}
    })
}

#[test]
fn mrpack_import_export_roundtrip_with_mock_minecraft_and_fabric() {
    let mock = MockEcosystem::start();
    mock.set_env();
    let mut env = TestEnv::new();
    let mut im = env.open_manager();
    let workdir = tempfile::tempdir().unwrap();

    // Build a modpack with external files, client-unsupported file, overrides and client-overrides.
    let pack_zip = make_pack_zip("mockpack", "Mock Resource Pack", &[("assets/minecraft/textures/block/test.png", b"PNGDATA")]);
    let shader_zip = make_pack_zip("shaderpack", "Mock Shader Pack", &[("shaders/test.glsl", b"void main(){}")]);
    let local_mod = common::mock::make_mod_jar(
        "local-mod",
        "0.5.0",
        json!({"minecraft": ">=1.21 <1.22", "fabricloader": ">=0.15", "fabric-api": "*"}),
        &[],
    );
    let files = vec![
        file_entry("mods/fabric-api-0.140.0+1.21.11.jar", &mock.fapi_url, &mock.fapi_zip),
        file_entry(
            "config/remote.toml",
            &format!("{}/files/remote.toml", mock.base_url),
            b"remote = true\n",
        ),
        file_entry(
            "kubejs/startup.js",
            &format!("{}/files/startup.js", mock.base_url),
            b"console.log('kubejs startup');\n",
        ),
        // Client-unsupported file must be skipped and never downloaded.
        json!({
            "path": "mods/server-only.jar",
            "hashes": {"sha1": "a".repeat(40), "sha512": "b".repeat(128)},
            "downloads": ["https://example.invalid/server-only.jar"],
            "env": {"client": "unsupported", "server": "required"}
        }),
    ];
    let overrides: Vec<(&str, &[u8])> = vec![
        ("overrides/config/default.toml", b"from = \"overrides\"\n"),
        ("overrides/options.txt", b"fov:80\n"),
        ("overrides/mods/local-mod-0.5.0.jar", &local_mod),
        ("client-overrides/config/default.toml", b"from = \"client-overrides\"\n"),
        ("client-overrides/resourcepacks/mockpack.zip", &pack_zip),
        ("client-overrides/shaderpacks/mockshader.zip", &shader_zip),
        ("client-overrides/saves/premade/level.dat", b"PREMADE-WORLD-PLAINTEXT-SECRET"),
        ("client-overrides/customdir/foo.txt", b"custom-root-file"),
    ];
    let mrpack_path = workdir.path().join("test-pack.mrpack");
    fs::write(&mrpack_path, make_mrpack("Test Modpack", "1.21.11", "0.20.1", files, &overrides)).unwrap();

    let result = rt().block_on(import_mrpack(&mut im, &mrpack_path, None)).unwrap();
    assert_eq!(result.instance, "test-modpack");
    assert_eq!(result.minecraft_version, "1.21.11");
    assert_eq!(result.loader_version, "0.20.1");
    assert_eq!(result.files_installed, 3);
    assert_eq!(result.overrides_installed, 8);
    assert_eq!(result.skipped_files, 1);
    assert!(result.dependency_issues.is_empty(), "unexpected dependency issues: {:?}", result.dependency_issues);
    assert_eq!(mock.request_count("/files/server-only.jar"), 0);

    // ---- distributed placement of the imported content ----
    let stores: std::collections::BTreeMap<ComponentKind, horizon_registry::StoreRecord> =
        im.stores("test-modpack").unwrap().into_iter().map(|s| (s.kind, s)).collect();
    assert_eq!(stores.len(), 12);
    let mods = &stores[&ComponentKind::Mods];
    let mod_files: Vec<String> = list_store_files(&mods.path).unwrap().into_iter().map(|(r, _)| r).collect();
    assert!(mod_files.iter().any(|f| f.contains("fabric-api-0.140.0")));
    assert!(mod_files.iter().any(|f| f == "local-mod-0.5.0.jar"));
    assert!(!mod_files.iter().any(|f| f.contains("server-only")));
    // Mods registry populated for both external and override mods.
    let mod_items = im.registry.list_mod_items(&im.get("test-modpack").unwrap().id).unwrap();
    assert_eq!(mod_items.len(), 2);
    let deps = check_dependencies(&im, "test-modpack").unwrap();
    assert!(deps.ok, "dependency issues: {:?}", deps.issues);
    assert!(deps.provided_ids.contains(&"fabric-api".to_string()));
    assert!(deps.provided_ids.contains(&"local-mod".to_string()));

    let config = &stores[&ComponentKind::Config];
    assert_eq!(fs::read_to_string(config.path.join("default.toml")).unwrap(), "from = \"client-overrides\"\n");
    assert_eq!(fs::read_to_string(config.path.join("remote.toml")).unwrap(), "remote = true\n");

    let rp = &stores[&ComponentKind::ResourcePacks];
    assert!(rp.path.join("mockpack.zip").is_file());
    assert_eq!(horizon_content::list_resources(&im, "test-modpack").unwrap().len(), 1);
    let shaders = &stores[&ComponentKind::Shaders];
    assert!(shaders.path.join("mockshader.zip").is_file());
    assert_eq!(horizon_content::list_shaders(&im, "test-modpack").unwrap().len(), 1);

    // Worlds override goes into the encrypted worlds store, never plaintext on disk.
    let worlds = &stores[&ComponentKind::Worlds];
    assert!(worlds.encrypted);
    let raw_world = fs::read(worlds.path.join("premade/level.dat")).unwrap();
    assert!(raw_world.starts_with(b"HENC1"));
    assert!(!raw_world.windows(15).any(|w| w == b"PREMADE-WORLD-P"));
    assert_eq!(
        im.storage.read_store_bytes(&im.keystore, worlds, "premade/level.dat").unwrap(),
        b"PREMADE-WORLD-PLAINTEXT-SECRET"
    );
    let world_list = horizon_content::list_worlds(&im, "test-modpack").unwrap();
    assert!(world_list.iter().any(|w| w.folder == "premade" && w.encrypted));

    let meta = &stores[&ComponentKind::Metadata];
    assert_eq!(fs::read(meta.path.join("root/options.txt")).unwrap(), b"fov:80\n");
    assert_eq!(fs::read(meta.path.join("root/kubejs/startup.js")).unwrap(), b"console.log('kubejs startup');\n");
    assert_eq!(fs::read(meta.path.join("root/customdir/foo.txt")).unwrap(), b"custom-root-file");

    let verify = im.storage.verify_all(&im.registry, &im.keystore).unwrap();
    assert!(verify.all_ok, "{:?}", verify.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());

    // ---- export to .mrpack and verify archive contents/security ----
    let exported = workdir.path().join("exported.mrpack");
    let exp = export_mrpack(&im, "test-modpack", &exported, false).unwrap();
    assert_eq!(exp.external_files, 1, "fabric-api has a download URL and should be in index files");
    assert!(exp.overrides >= 6);
    assert!(!exp.worlds_included);
    assert!(exported.is_file());
    let mut zip = zip::ZipArchive::new(fs::File::open(&exported).unwrap()).unwrap();
    let names: Vec<String> = (0..zip.len()).map(|i| zip.by_index(i).unwrap().name().to_string()).collect();
    assert!(names.contains(&"modrinth.index.json".to_string()));
    assert!(names.contains(&"overrides/mods/local-mod-0.5.0.jar".to_string()));
    assert!(names.contains(&"overrides/config/default.toml".to_string()));
    assert!(names.contains(&"overrides/config/remote.toml".to_string()));
    assert!(names.contains(&"overrides/resourcepacks/mockpack.zip".to_string()));
    assert!(names.contains(&"overrides/shaderpacks/mockshader.zip".to_string()));
    // Private/internal data must never be exported.
    for n in &names {
        assert!(!n.starts_with("saves/") && !n.starts_with("overrides/saves/"), "world leaked into export: {n}");
        assert!(!n.starts_with("logs/") && !n.starts_with("overrides/logs/"), "logs leaked into export: {n}");
        assert!(!n.contains("instance.json") && !n.contains("installed.json") && !n.contains("version.json"), "internal metadata leaked: {n}");
        assert!(!n.contains(".horizon"), "store metadata leaked: {n}");
        assert!(!n.contains("latest.log"));
    }
    let index: serde_json::Value = {
        let mut f = zip.by_name("modrinth.index.json").unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        serde_json::from_str(&s).unwrap()
    };
    assert_eq!(index["formatVersion"], 1);
    assert_eq!(index["game"], "minecraft");
    assert_eq!(index["dependencies"]["minecraft"], "1.21.11");
    assert_eq!(index["dependencies"]["fabric-loader"], "0.20.1");
    let files = index["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["path"], "mods/fabric-api-0.140.0+1.21.11.jar");
    assert_eq!(files[0]["hashes"]["sha1"], sha1_hex(&mock.fapi_zip));
    assert_eq!(files[0]["hashes"]["sha512"], sha512_hex(&mock.fapi_zip));
    assert_eq!(files[0]["downloads"][0], mock.fapi_url);
    // Override config/default.toml must contain the client-overrides version.
    let mut cfg_bytes = String::new();
    zip.by_name("overrides/config/default.toml").unwrap().read_to_string(&mut cfg_bytes).unwrap();
    assert_eq!(cfg_bytes, "from = \"client-overrides\"\n");

    // ---- re-import the exported archive as a new instance ----
    let result2 = rt().block_on(import_mrpack(&mut im, &exported, Some("roundtrip"))).unwrap();
    assert_eq!(result2.instance, "roundtrip");
    assert_eq!(result2.files_installed, 1);
    // localmod + config(2) + resourcepack + shader + metadata root files (options.txt, kubejs/startup.js,
    // customdir/foo.txt and the two map_to_resources generated files in root/resources/).
    assert_eq!(result2.overrides_installed, 10, "unexpected override count: {:?}", result2.warnings);
    let mods2 = im.registry.list_mod_items(&im.get("roundtrip").unwrap().id).unwrap();
    assert_eq!(mods2.len(), 2);
    assert!(check_dependencies(&im, "roundtrip").unwrap().ok);
    let config2 = im.store("roundtrip", ComponentKind::Config).unwrap();
    assert_eq!(fs::read_to_string(config2.path.join("default.toml")).unwrap(), "from = \"client-overrides\"\n");
    let worlds2 = horizon_content::list_worlds(&im, "roundtrip").unwrap();
    assert!(worlds2.is_empty(), "worlds are excluded from export by default");
    let verify2 = im.storage.verify_all(&im.registry, &im.keystore).unwrap();
    assert!(verify2.all_ok, "{:?}", verify2.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());

    // ---- instance clone: fully isolated stores/keys, re-encrypted private data ----
    let src = im.get("test-modpack").unwrap();
    let src_stores = im.stores("test-modpack").unwrap();
    let src_worlds = src_stores.iter().find(|s| s.kind == ComponentKind::Worlds).unwrap().clone();
    let src_logs = src_stores.iter().find(|s| s.kind == ComponentKind::Logs).unwrap().clone();
    // Write an HLOG session into the source logs store.
    let src_logs_crypto = im.storage.store_crypto(&im.keystore, &src_logs).unwrap().unwrap();
    let mut hlog_writer = HlogWriter::create(
        &src_logs.path.join("hlog"),
        "clone-session-1",
        src.id.as_str(),
        HlogKey::Store(src_logs_crypto.clone()),
        HlogConfig::default(),
    )
    .unwrap();
    hlog_writer
        .log(LogRecord::new(LogLevel::Info, RecordSource::Launcher, "source session record"))
        .unwrap();
    hlog_writer
        .log(LogRecord::new(LogLevel::Error, RecordSource::Game, "secret source log line"))
        .unwrap();
    hlog_writer.finish().unwrap();
    im.storage.refresh_manifest(&src_logs).unwrap();

    let cloned = im.clone_instance("test-modpack", "cloned").unwrap();
    assert_ne!(cloned.id, src.id);
    let cloned_stores = im.stores("cloned").unwrap();
    for cs in &cloned_stores {
        let ss = src_stores.iter().find(|s| s.kind == cs.kind).unwrap();
        assert_ne!(cs.id, ss.id);
        assert_ne!(cs.path, ss.path);
        if cs.encrypted {
            assert_ne!(cs.key_id, ss.key_id, "cloned encrypted store {} must use a new key", cs.kind);
            assert!(!cs.path.starts_with(&ss.path));
        }
    }
    let clone_worlds = cloned_stores.iter().find(|s| s.kind == ComponentKind::Worlds).unwrap().clone();
    assert_eq!(
        im.storage.read_store_bytes(&im.keystore, &clone_worlds, "premade/level.dat").unwrap(),
        b"PREMADE-WORLD-PLAINTEXT-SECRET"
    );
    assert_ne!(
        fs::read(clone_worlds.path.join("premade/level.dat")).unwrap(),
        fs::read(src_worlds.path.join("premade/level.dat")).unwrap(),
        "cloned encrypted file must be re-encrypted with the new key"
    );
    // HLOG was re-keyed for the cloned logs store.
    let clone_logs = cloned_stores.iter().find(|s| s.kind == ComponentKind::Logs).unwrap().clone();
    let clone_logs_crypto = im.storage.store_crypto(&im.keystore, &clone_logs).unwrap().unwrap();
    let decoded_clone = decode_session(&clone_logs.path.join("hlog"), "clone-session-1", &HlogKey::Store(clone_logs_crypto.clone())).unwrap();
    let cloned_msgs: Vec<String> = decoded_clone.iter().flat_map(|d| d.records.iter().map(|r| r.message.clone())).collect();
    assert_eq!(cloned_msgs, vec!["source session record".to_string(), "secret source log line".to_string()]);
    assert!(decode_session(&clone_logs.path.join("hlog"), "clone-session-1", &HlogKey::Store(src_logs_crypto.clone())).is_err(), "source key must not decrypt cloned HLOG");
    let clone_mods = im.registry.list_mod_items(&cloned.id).unwrap();
    assert_eq!(clone_mods.len(), 2);
    assert!(clone_mods.iter().all(|m| m.instance_id == cloned.id));
    assert_eq!(horizon_content::list_resources(&im, "cloned").unwrap().len(), 1);
    assert!(check_dependencies(&im, "cloned").unwrap().ok);
    let verify_clone = im.storage.verify_all(&im.registry, &im.keystore).unwrap();
    assert!(verify_clone.all_ok, "{:?}", verify_clone.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());

    // ---- encrypted backup + restore (with HLOG re-keying) ----
    let backup = im.backup("test-modpack").unwrap();
    assert!(backup.name.ends_with(".hbackup"));
    assert!(backup.path.is_file());
    assert!(is_henc_file(&backup.path), "backup file must be HENC encrypted");
    let raw_backup = fs::read(&backup.path).unwrap();
    assert!(!raw_backup.windows(16).any(|w| w == b"PREMADE-WORLD-P"));
    assert!(backup.files >= 24, "backup must include all component stores except backups (files: {})", backup.files);
    let (restored, report) = im.restore("restored", std::path::Path::new(&backup.name), false).unwrap();
    assert_eq!(restored.name, "restored");
    assert_ne!(restored.id, src.id);
    assert_eq!(restored.minecraft_version.as_deref(), Some("1.21.11"));
    assert!(!report.replaced_existing);
    assert_eq!(report.rekeyed_hlog_sessions, 1, "warning: {:?}", report.warnings);
    let restored_stores: std::collections::BTreeMap<ComponentKind, horizon_registry::StoreRecord> =
        im.stores("restored").unwrap().into_iter().map(|s| (s.kind, s)).collect();
    let restored_worlds = &restored_stores[&ComponentKind::Worlds];
    assert_eq!(
        im.storage.read_store_bytes(&im.keystore, restored_worlds, "premade/level.dat").unwrap(),
        b"PREMADE-WORLD-PLAINTEXT-SECRET"
    );
    let restored_logs = &restored_stores[&ComponentKind::Logs];
    let restored_logs_crypto = im.storage.store_crypto(&im.keystore, restored_logs).unwrap().unwrap();
    let decoded_restored = decode_session(&restored_logs.path.join("hlog"), "clone-session-1", &HlogKey::Store(restored_logs_crypto)).unwrap();
    let restored_msgs: Vec<String> = decoded_restored.iter().flat_map(|d| d.records.iter().map(|r| r.message.clone())).collect();
    assert_eq!(restored_msgs.len(), 2);
    assert!(check_dependencies(&im, "restored").unwrap().ok);
    let restored_mods = im.registry.list_mod_items(&restored.id).unwrap();
    assert_eq!(restored_mods.len(), 2);
    assert_eq!(horizon_content::list_resources(&im, "restored").unwrap().len(), 1);
    assert_eq!(horizon_content::list_shaders(&im, "restored").unwrap().len(), 1);
    // Launch plan can be prepared from the restored instance (stores verified; Java extracted fresh or reused).
    let plan = rt().block_on(im.prepare_launch("restored")).unwrap();
    assert_eq!(plan.version.id, "1.21.11");
    assert_eq!(plan.fabric.as_ref().unwrap().main_class, "net.fabricmc.loader.impl.launch.knot.KnotClient");

    // Restoring over an existing instance requires confirmation, then replaces it atomically.
    let old_cloned_stores = im.stores("cloned").unwrap();
    let err = im.restore("cloned", std::path::Path::new(&backup.name), false).unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::AlreadyExists(_)), "err: {err}");
    let (replaced, report2) = im.restore("cloned", std::path::Path::new(&backup.name), true).unwrap();
    assert_eq!(replaced.name, "cloned");
    assert!(report2.replaced_existing);
    assert_ne!(replaced.id, cloned.id);
    for old in &old_cloned_stores {
        assert!(!old.path.exists(), "old store directory must be removed after replacement: {}", old.path.display());
    }
    let verify_final = im.storage.verify_all(&im.registry, &im.keystore).unwrap();
    assert!(verify_final.all_ok, "{:?}", verify_final.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());
    // The original source instance is untouched by clone/backup/restore.
    assert_eq!(
        im.storage.read_store_bytes(&im.keystore, &src_worlds, "premade/level.dat").unwrap(),
        b"PREMADE-WORLD-PLAINTEXT-SECRET"
    );
    let src_mods = im.registry.list_mod_items(&src.id).unwrap();
    assert_eq!(src_mods.len(), 2);
    assert!(im.registry.list_mod_items(&restored.id).unwrap().iter().all(|m| m.id != src_mods[0].id));

    let _ = ModManager::new(&mut im).list("restored").unwrap();
    clear_endpoint_env();
}


#[test]
fn modpack_preserves_resource_and_shader_pack_file_names() {
    // Real modpacks use formatting symbols and punctuation in pack file names
    // (e.g. "§9Better Boats.zip", "AL's Creepers.zip"). The names must be kept
    // verbatim so options.txt / packed_packs references still match.
    let mock = MockEcosystem::start();
    mock.set_env();
    let mut env = TestEnv::new();
    let mut im = env.open_manager();
    let workdir = tempfile::tempdir().unwrap();
    let rp_a = make_pack_zip("rp_a", "Better Boats", &[("assets/minecraft/textures/block/test.png", b"PNG")]);
    let rp_b = make_pack_zip("rp_b", "Creepers", &[("assets/minecraft/textures/block/test.png", b"PNG")]);
    let sh = make_pack_zip("sh", "Shader Pack", &[("shaders/test.glsl", b"void main(){}")]);
    let unicode_rp = "§9Better Boats.zip";
    let apostrophe_rp = "AL's Creepers 2.0.zip";
    let unicode_sh = "§bShader Pack (v1.0).zip";
    let overrides: Vec<(&str, &[u8])> = vec![
        ("overrides/resourcepacks/§9Better Boats.zip", &rp_a),
        ("overrides/resourcepacks/AL's Creepers 2.0.zip", &rp_b),
        ("overrides/shaderpacks/§bShader Pack (v1.0).zip", &sh),
    ];
    let mrpack_path = workdir.path().join("names-pack.mrpack");
    fs::write(&mrpack_path, make_mrpack("Names Pack", "1.21.11", "0.20.1", vec![], &overrides)).unwrap();
    let result = rt().block_on(import_mrpack(&mut im, &mrpack_path, None)).unwrap();
    assert_eq!(result.overrides_installed, 3);

    let rp_store = im.store(&result.instance, ComponentKind::ResourcePacks).unwrap();
    let rp_names: Vec<String> = list_store_files(&rp_store.path).unwrap().into_iter().map(|(r, _)| r).collect();
    assert!(rp_names.contains(&unicode_rp.to_string()), "unicode resource pack name lost: {rp_names:?}");
    assert!(rp_names.contains(&apostrophe_rp.to_string()), "apostrophe resource pack name lost: {rp_names:?}");
    let sh_store = im.store(&result.instance, ComponentKind::Shaders).unwrap();
    let sh_names: Vec<String> = list_store_files(&sh_store.path).unwrap().into_iter().map(|(r, _)| r).collect();
    assert!(sh_names.contains(&unicode_sh.to_string()), "unicode shader name lost: {sh_names:?}");

    let resources = horizon_content::list_resources(&im, &result.instance).unwrap();
    let mut names: Vec<String> = resources.iter().map(|r| r.filename.clone()).collect();
    names.sort();
    assert_eq!(names, vec!["AL's Creepers 2.0.zip".to_string(), "§9Better Boats.zip".to_string()]);
    let shaders = horizon_content::list_shaders(&im, &result.instance).unwrap();
    assert_eq!(shaders.len(), 1);
    assert_eq!(shaders[0].filename, unicode_sh);

    // Export roundtrip keeps the override paths intact.
    let out = workdir.path().join("names-export.mrpack");
    let exp = export_mrpack(&im, &result.instance, &out, false).unwrap();
    assert!(exp.overrides >= 3, "export overrides: {}", exp.overrides);
    let mut archive = zip::ZipArchive::new(fs::File::open(&out).unwrap()).unwrap();
    for expected in [
        "overrides/resourcepacks/§9Better Boats.zip",
        "overrides/resourcepacks/AL's Creepers 2.0.zip",
        "overrides/shaderpacks/§bShader Pack (v1.0).zip",
    ] {
        assert!(archive.by_name(expected).is_ok(), "missing {expected} in export");
    }
    clear_endpoint_env();
}
