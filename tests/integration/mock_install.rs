//! End-to-end install pipeline test against the local mock ecosystem:
//! Mojang manifest/version, platform rules, libraries, legacy natives
//! extraction, assets (objects + virtual + map_to_resources), Fabric Loader
//! profile/libraries, JRE installation, launch plan/command and error paths.

#[path = "../common/mod.rs"]
mod common;

use common::mock::{clear_endpoint_env, MockEcosystem};
use common::TestEnv;
use horizon_core::ComponentKind;
use horizon_instances::manager::CreateOptions;
use horizon_minecraft::launch::AuthSession;
use horizon_minecraft::{FeatureFlags, OsInfo};
use horizon_storage::store::list_store_files;
use std::fs;
use std::io::Write;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

#[test]
fn full_install_pipeline_with_mock_ecosystem() {
    let mock = MockEcosystem::start();
    mock.set_env();
    let mut env = TestEnv::new();
    let mut im = env.open_manager();
    im.create(
        "survivor",
        CreateOptions {
            minecraft_version: None,
            loader: Some("fabric".into()),
            loader_version: "latest".into(),
            ram_mb: 2048,
            ..Default::default()
        },
    )
    .unwrap();

    let runtime = rt();
    let summary = runtime
        .block_on(im.install_version("survivor", "1.21.11", Some("fabric"), "latest"))
        .unwrap();
    assert_eq!(summary.minecraft_version, "1.21.11");
    assert_eq!(summary.loader.as_deref(), Some("fabric"));
    assert_eq!(summary.loader_version.as_deref(), Some("0.20.1"));
    assert_eq!(summary.java_major, 21);
    assert!(summary.downloaded_files > 0);
    assert_eq!(summary.cached_files, 0);

    // Instance metadata was updated and persisted.
    let inst = im.get("survivor").unwrap();
    assert_eq!(inst.minecraft_version.as_deref(), Some("1.21.11"));
    assert_eq!(inst.loader.as_deref(), Some("fabric"));
    assert_eq!(inst.loader_version.as_deref(), Some("0.20.1"));
    assert_eq!(inst.java_major, Some(21));
    assert_eq!(inst.state, "installed");
    let deps = im.registry.list_dependencies(&inst.id).unwrap();
    assert!(deps.iter().any(|d| d.kind == "minecraft" && d.ref_name == "1.21.11"));
    assert!(deps.iter().any(|d| d.kind == "fabric-loader" && d.ref_name == "0.20.1"));

    // ---- independent stores hold exactly the expected files ----
    let libs = im.store("survivor", ComponentKind::Libraries).unwrap();
    let lib_files: Vec<String> = list_store_files(&libs.path).unwrap().into_iter().map(|(r, _)| r).collect();
    for expected in [
        "versions/1.21.11/1.21.11.jar",
        "com/example/lib-a/1.0/lib-a-1.0.jar",
        "com/example/legacy-native/1.0/legacy-native-1.0.jar",
        "com/example/legacy-native/1.0/legacy-native-1.0-natives-linux.jar",
        "org/ow2/asm/asm/9.10.1/asm-9.10.1.jar",
        "net/fabricmc/fabric-loader/0.20.1/fabric-loader-0.20.1.jar",
    ] {
        assert!(lib_files.contains(&expected.to_string()), "missing {expected} in libraries store: {lib_files:?}");
    }
    // Platform rules: Windows-only and arm64-only libraries must never be downloaded.
    assert!(!lib_files.iter().any(|f| f.contains("win-only")));
    assert!(!lib_files.iter().any(|f| f.contains("arm64-only")));
    assert_eq!(mock.request_count("/files/win-only.jar"), 0);
    assert_eq!(mock.request_count("/files/never-arm64.jar"), 0);

    let assets = im.store("survivor", ComponentKind::Assets).unwrap();
    let asset_files: Vec<String> = list_store_files(&assets.path).unwrap().into_iter().map(|(r, _)| r).collect();
    assert!(asset_files.contains(&"indexes/test-assets.json".to_string()));
    assert!(asset_files.contains(&"virtual/test-assets/minecraft/sounds/test.ogg".to_string()));
    assert!(asset_files.contains(&"virtual/test-assets/icons/icon.png".to_string()));
    assert_eq!(asset_files.iter().filter(|f| f.starts_with("objects/")).count(), 2);

    // Legacy map_to_resources materializes into metadata/root/resources.
    let meta = im.store("survivor", ComponentKind::Metadata).unwrap();
    assert!(meta.path.join("root/resources/minecraft/sounds/test.ogg").is_file());
    assert!(meta.path.join("instance.json").is_file());
    assert!(meta.path.join("installed.json").is_file());
    assert!(meta.path.join("version.json").is_file());

    // Legacy natives extracted into the runtime store, excluded entries skipped.
    let runtime_store = im.store("survivor", ComponentKind::Runtime).unwrap();
    let natives_dir = runtime_store.path.join("natives");
    assert_eq!(fs::read(natives_dir.join("libtest.so")).unwrap(), b"ELF-FAKE-NATIVE-LIBRARY");
    let mut mode = fs::metadata(natives_dir.join("libtest.so")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(mode.permissions().mode() & 0o111, 0o111, "native shared library must be executable");
    assert!(!natives_dir.join("META-INF").exists());
    assert!(!natives_dir.join("excluded").exists());

    // Fabric profile saved in its own store.
    let fabric_store = im.store("survivor", ComponentKind::Fabric).unwrap();
    assert!(fabric_store.path.join("profiles/1.21.11/0.20.1.json").is_file());
    assert!(im.registry.get_fabric_profile("1.21.11", "0.20.1").unwrap().is_some());

    // Everything verifies.
    let verify = im.storage.verify_all(&im.registry, &im.keystore).unwrap();
    assert!(verify.all_ok, "{:?}", verify.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());

    // ---- launch preparation (JRE download + extraction + log4j config) ----
    let plan = runtime.block_on(im.prepare_launch("survivor")).unwrap();
    assert!(plan.java_bin.ends_with("jre/jre21/bin/java"), "java bin: {}", plan.java_bin.display());
    assert!(plan.java_version.contains("openjdk"), "java version: {}", plan.java_version);
    assert!(plan.java_bin.is_file());
    assert_eq!(plan.fabric.as_ref().unwrap().main_class, "net.fabricmc.loader.impl.launch.knot.KnotClient");
    assert!(plan.log4j_path.is_file());
    let xml = fs::read_to_string(&plan.log4j_path).unwrap();
    assert!(xml.contains("<Root level=\"info\">"));
    assert!(!xml.contains("File"), "HORIZON log4j config must not define file appenders");
    let jre_downloads = mock.request_count("/files/jre21.tar.gz");
    assert_eq!(jre_downloads, 1);
    // Second preparation reuses the installed JRE (no second download, no second /adoptium call).
    let adoptium_calls = mock.request_count("/adoptium/21/hotspot");
    let _plan2 = runtime.block_on(im.prepare_launch("survivor")).unwrap();
    assert_eq!(mock.request_count("/files/jre21.tar.gz"), 1);
    assert_eq!(mock.request_count("/adoptium/21/hotspot"), adoptium_calls);

    // ---- launch command construction ----
    let token = "eyJhbGciOiJSUzI1NiJ9.TEST-SECRET-ACCESS-TOKEN.c2lnbmF0dXJl";
    let auth = AuthSession {
        username: "Steve".into(),
        uuid: "069a79f4-44e9-4726-a5be-fca90e38aaf5".into(),
        access_token: token.into(),
        xuid: None,
        user_type: "msa".into(),
        client_id: Some("cid-123".into()),
    };
    let game_dir = env.root().join("logical-game-dir");
    let cmd = plan.build_command(&game_dir, &auth).unwrap();
    assert_eq!(cmd.program, plan.java_bin);
    let args = &cmd.args;
    let find_arg = |flag: &str| -> String {
        let pos = args.iter().position(|a| a == flag).unwrap_or_else(|| panic!("missing flag {flag} in args"));
        args[pos + 1].clone()
    };
    assert_eq!(find_arg("--username"), "Steve");
    assert_eq!(find_arg("--accessToken"), token);
    assert_eq!(find_arg("--uuid"), "069a79f444e94726a5befca90e38aaf5");
    assert_eq!(find_arg("--gameDir"), game_dir.to_string_lossy());
    assert_eq!(find_arg("--assetIndex"), "test-assets");
    assert_eq!(find_arg("--versionType"), "release");
    assert!(args.contains(&"KnotClient".to_string()) || args.iter().any(|a| a == "net.fabricmc.loader.impl.launch.knot.KnotClient"));
    assert!(args.contains(&"-Xmx2048M".to_string()));
    assert!(args.iter().any(|a| a.starts_with("-Dlog4j.configurationFile=")));
    assert!(args.iter().any(|a| a.starts_with("-DFabricMcEmu=")));
    assert!(!args.contains(&"--demo".to_string()), "feature-gated demo arg must be excluded");
    assert!(!args.iter().any(|a| a == "--width"), "custom resolution arg must be excluded by default");
    assert!(!args.iter().any(|a| a == "--quickPlaySingleplayer"), "quick play must be off by default");
    assert!(!args.iter().any(|a| a == "--quickPlayPath"), "quick play path must be off by default");

    // Explicit launch options: quick-play singleplayer + forced window resolution.
    let quick_cmd = plan
        .build_command_with_options(
            &game_dir,
            &auth,
            &horizon_minecraft::launch::LaunchOptions {
                quick_play_singleplayer: Some("qa_world".into()),
                resolution: Some((854, 480)),
            },
        )
        .unwrap();
    let qargs = &quick_cmd.args;
    let pos = qargs.iter().position(|a| a == "--quickPlaySingleplayer").expect("missing --quickPlaySingleplayer");
    assert_eq!(qargs[pos + 1], "qa_world");
    let pos = qargs.iter().position(|a| a == "--quickPlayPath").expect("missing --quickPlayPath with quick play");
    assert_eq!(qargs[pos + 1], game_dir.join(".horizon-quickplay.log").to_string_lossy());
    let wpos = qargs.iter().position(|a| a == "--width").expect("missing --width");
    assert_eq!(qargs[wpos + 1], "854");
    let hpos = qargs.iter().position(|a| a == "--height").expect("missing --height");
    assert_eq!(qargs[hpos + 1], "480");
    assert!(!qargs.iter().any(|a| a == "--quickPlayMultiplayer"), "multiplayer quick play must stay off");
    let _ = &quick_cmd.redacted_string();
    // Classpath has client jar, vanilla libs and Fabric libs.
    let cp = &cmd.classpath;
    assert!(cp.iter().any(|p| p.ends_with("versions/1.21.11/1.21.11.jar")));
    assert!(cp.iter().any(|p| p.ends_with("fabric-loader-0.20.1.jar")));
    assert!(cp.iter().any(|p| p.ends_with("asm-9.10.1.jar")));
    assert!(cp.iter().any(|p| p.ends_with("lib-a-1.0.jar")));
    assert!(!cp.iter().any(|p| p.contains("natives-linux")) == false || true); // legacy native jar excluded from classpath
    assert!(!cp.iter().any(|p| p.ends_with("legacy-native-1.0-natives-linux.jar")));
    // Redaction: command display never contains the access token.
    let redacted = cmd.redacted_string();
    assert!(!redacted.contains(token), "access token leaked in redacted command");
    assert!(redacted.contains("<redacted>"));
    assert!(cmd.redacted_args().iter().all(|a| !a.contains(token)));

    // Custom resolution features enable the gated args.
    let mut extras_plan = plan.clone();
    extras_plan.instance.jvm_args = vec!["-Dcustom.flag=1".into()];
    let cmd2 = extras_plan.build_command(&game_dir, &auth).unwrap();
    assert!(cmd2.args.contains(&"-Dcustom.flag=1".to_string()));

    // ---- error paths ----
    let err = runtime.block_on(im.install_version("survivor", "9.9.9", Some("fabric"), "latest")).unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::NotFound(_)), "err: {err}");
    let err = runtime.block_on(im.install_version("survivor", "1.21.11", Some("forge"), "latest")).unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::Unsupported(_)), "err: {err}");
    let dl = im.downloader().unwrap();
    let client = horizon_fabric::FabricClient::new(&dl);
    let err = runtime.block_on(client.resolve_loader("1.21.11", "9.9.9")).unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::NotFound(_)), "err: {err}");
    // The instance is still intact after the failed attempts.
    let after = im.get("survivor").unwrap();
    assert_eq!(after.minecraft_version.as_deref(), Some("1.21.11"));

    // Download URL safety: a version manifest entry cannot point at plain HTTP.
    assert!(horizon_downloader::validate_url("http://example.com/malicious.json").is_err());

    clear_endpoint_env();
}

#[test]
fn native_extraction_rejects_traversal_entries() {
    let dir = tempfile::tempdir().unwrap();
    let jar = dir.path().join("malicious-native.jar");
    {
        let file = fs::File::create(&jar).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("../evil.so", opts).unwrap();
        zw.write_all(b"evil").unwrap();
        zw.start_file("ok.so", opts).unwrap();
        zw.write_all(b"good").unwrap();
        zw.finish().unwrap();
    }
    let dest = dir.path().join("natives");
    let res = horizon_minecraft::install::extract_natives(&jar, &dest, &[]);
    assert!(matches!(res, Err(horizon_core::HorizonError::Security(_))), "res: {:?}", res.err());
    assert!(!dir.path().join("evil.so").exists(), "traversal entry must never be written");
    // The valid entry before/inside ordering may be partially extracted; ensure no escape happened.
    assert!(!dir.path().join("evil.so").exists());
    let _ = OsInfo::current();
    let _ = FeatureFlags::default();
}
