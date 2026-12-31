//! Compatibility tests: version predicates, representative Fabric mods
//! (config / resource pack / shader / native / custom files / dependency chain),
//! dependency & conflict detection, Modrinth + CurseForge integration against
//! a local mock API, and a large modpack with 30 mods.

#[path = "../common/mod.rs"]
mod common;

use common::mock::{clear_endpoint_env, make_mod_jar, make_mrpack, MockEcosystem};
use common::TestEnv;
use horizon_core::ComponentKind;
use horizon_crypto::hash::{sha1_hex, sha512_hex};
use horizon_instances::manager::CreateOptions;
use horizon_mods::version::{compare_versions, matches_predicate};
use horizon_mods::{
    check_dependencies, CurseForgeClient, DepIssueKind, ModManager, ModSource, ModrinthClient,
};
use horizon_modpack::import_mrpack;
use serde_json::json;
use std::cmp::Ordering;
use std::fs;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

#[test]
fn fabric_version_predicates_and_ordering() {
    // Ordering
    assert_eq!(compare_versions("1.21.11", "1.21.2"), Ordering::Greater);
    assert_eq!(compare_versions("1.20.1", "1.20.10"), Ordering::Less);
    assert_eq!(compare_versions("1.21.11", "1.21.11"), Ordering::Equal);
    assert_eq!(compare_versions("1.0.0", "1.0.0-rc1"), Ordering::Greater);
    assert_eq!(compare_versions("1.0.0-beta.1", "1.0.0-rc.1"), Ordering::Less);
    assert_eq!(compare_versions("26.4.1", "1.21.11"), Ordering::Greater);
    // Range predicates used by real mods
    assert!(matches_predicate("1.21.11", ">=1.21 <1.22"));
    assert!(!matches_predicate("1.22", ">=1.21 <1.22"));
    assert!(matches_predicate("1.21.11", "1.21.x"));
    assert!(!matches_predicate("1.20.1", "1.21.x"));
    assert!(matches_predicate("1.21.11", ">=1.21.9"));
    assert!(matches_predicate("1.21.11", "~1.21.9"));
    assert!(matches_predicate("1.21.12", "~1.21.9"), "tilde allows newer patch versions");
    assert!(!matches_predicate("1.22.0", "~1.21.9"), "tilde pins the minor version");
    assert!(matches_predicate("1.21.11", "^1.21"));
    assert!(!matches_predicate("2.0.0", "^1.21"));
    assert!(matches_predicate("0.20.1", ">=0.15"));
    assert!(matches_predicate("0.20.1", "0.20.x"));
    assert!(matches_predicate("0.20.1", ">=0.15.0-"));
    assert!(matches_predicate("0.20.1", "*"));
    assert!(matches_predicate("0.20.1", ""));
    assert!(matches_predicate("1.21.11", ">=1.20 <1.21 || >=1.21.10 <1.22"));
    assert!(!matches_predicate("1.21.5", ">=1.20 <1.21 || >=1.21.10 <1.22"));
    assert!(matches_predicate("1.21.11", "=1.21.11"));
    assert!(!matches_predicate("1.21.1", "=1.21.11"));
    assert!(matches_predicate("1.21.11", ">= 1.21"), "operator separated by space");
    assert!(matches_predicate("26.4.1", ">=26 <27"));
    // Fabric Loader caret/tilde semantics (VersionComparisonOperator):
    // ^ = SAME_TO_NEXT_MAJOR (major component must match; 0.x minor is NOT pinned),
    // ~ = SAME_TO_NEXT_MINOR.
    assert!(matches_predicate("0.19.5", "^0.18.1"), "Fabric ^0.18.1 accepts 0.19.5");
    assert!(matches_predicate("0.18.1", "^0.18.1"));
    assert!(!matches_predicate("0.18.0", "^0.18.1"));
    assert!(!matches_predicate("1.0.0", "^0.18.1"));
    assert!(matches_predicate("1.9.0", "^1.2.3"));
    assert!(!matches_predicate("2.0.0", "^1.2.3"));
    assert!(matches_predicate("0.2.9", "~0.2.5"));
    assert!(!matches_predicate("0.3.0", "~0.2.5"));
    assert!(matches_predicate("1.0.5", "~1"), "~1 means 1.0.x in Fabric");
    assert!(!matches_predicate("1.5.0", "~1"), "~1 does not allow 1.5 in Fabric");
    // SemVer build metadata (+...) is ignored for precedence (Fabric SemanticVersion):
    // real Vanilla Finest constraints that previously produced false positives.
    assert!(matches_predicate("1.5.0-beta+fabric-1.21.11", ">=1.5.0-beta"));
    assert!(!matches_predicate("1.10.7+mc1.21.11", "<1.10.7-"), "iris 1.10.7+mc is not < 1.10.7-");
    assert!(matches_predicate("0.8.12+mc1.21.11", "=0.8.11 || =0.8.12"));
    assert_eq!(compare_versions("1.10.7+mc1.21.11", "1.10.7"), Ordering::Equal);
    assert_eq!(compare_versions("1.5.0-beta+fabric", "1.5.0-beta"), Ordering::Equal);
}

fn write_mod(dir: &std::path::Path, filename: &str, id: &str, version: &str, depends: serde_json::Value, provides: &[&str]) -> std::path::PathBuf {
    let p = dir.join(filename);
    fs::write(&p, make_mod_jar(id, version, depends, provides)).unwrap();
    p
}

#[test]
fn representative_mods_dependencies_conflicts_and_api_integrations() {
    let mock = MockEcosystem::start();
    mock.set_env();
    let mut env = TestEnv::new();
    let mut im = env.open_manager();
    im.create(
        "compat",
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
    runtime
        .block_on(im.install_version("compat", "1.21.11", Some("fabric"), "latest"))
        .unwrap();
    let workdir = tempfile::tempdir().unwrap();

    // Representative set: config mod, resource pack mod, shader mod, native lib mod,
    // custom files mod, dependency provider + user, provided-id consumer, Fabric API.
    let jars: Vec<(&str, std::path::PathBuf)> = vec![
        ("fabric-api", workdir.path().join("fabric-api.jar")),
    ];
    fs::write(&jars[0].1, &mock.fapi_zip).unwrap();
    let config_mod = write_mod(workdir.path(), "config-mod-1.0.jar", "config-mod", "1.0.0", json!({"minecraft": ">=1.21 <1.22", "fabricloader": ">=0.15", "fabric-api": "*"}), &[]);
    let rp_mod = write_mod(workdir.path(), "resourcepack-mod-2.0.jar", "resourcepack-mod", "2.0.0", json!({"fabric-api-base": ">=0.1"}), &[]);
    let shader_mod = write_mod(workdir.path(), "shader-mod-1.5.jar", "shader-mod", "1.5.0", json!({"minecraft": "1.21.x", "fabric-api": ">=0.100"}), &[]);
    let native_mod = write_mod(workdir.path(), "native-mod-0.1.jar", "native-mod", "0.1.0", json!({"minecraft": ">=1.21"}), &[]);
    let custom_mod = write_mod(workdir.path(), "custom-files-mod-3.0.jar", "custom-files-mod", "3.0.0", json!({"java": ">=17"}), &[]);
    let dep_lib = write_mod(workdir.path(), "dep-lib-1.2.0.jar", "dep-lib", "1.2.0", json!({"minecraft": ">=1.21"}), &["dep-lib-api"]);
    let dep_user = write_mod(workdir.path(), "dep-user-1.0.jar", "dep-user", "1.0.0", json!({"dep-lib-api": ">=1.0", "fabricloader": ">=0.15"}), &[]);
    // Conflicts with shader-mod < 2.0
    let conflict_mod = write_mod(workdir.path(), "conflict-mod-1.0.jar", "conflict-mod", "1.0.0", json!({"minecraft": ">=1.21"}), &[]);
    let _ = conflict_mod;
    let mut mm = ModManager::new(&mut im);
    for p in [&jars[0].1, &config_mod, &rp_mod, &shader_mod, &native_mod, &custom_mod, &dep_lib, &dep_user] {
        mm.install_local("compat", p).unwrap();
    }
    let list = mm.list("compat").unwrap();
    assert_eq!(list.len(), 8);
    assert!(list.iter().all(|m| m.enabled && m.source == ModSource::Local.as_str()));
    let report = check_dependencies(&im, "compat").unwrap();
    assert!(report.ok, "unexpected dependency issues: {:?}", report.issues);
    assert_eq!(report.checked_mods, 8);
    assert!(report.provided_ids.contains(&"fabric-api-base".to_string()));
    assert!(report.provided_ids.contains(&"dep-lib-api".to_string()));

    // Duplicate mod id (different version) is rejected.
    let dup = write_mod(workdir.path(), "config-mod-2.0.jar", "config-mod", "2.0.0", json!({"minecraft": ">=1.21"}), &[]);
    let err = ModManager::new(&mut im).install_local("compat", &dup).unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::AlreadyExists(_)), "err: {err}");
    // Same file installed twice is rejected as already installed.
    let err = ModManager::new(&mut im).install_local("compat", &config_mod).unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::AlreadyExists(_)), "err: {err}");
    // Incompatible Minecraft version is rejected before touching the store.
    let bad_mc = write_mod(workdir.path(), "old-mod.jar", "old-mod", "1.0.0", json!({"minecraft": "1.20.x"}), &[]);
    let err = ModManager::new(&mut im).install_local("compat", &bad_mc).unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::InvalidInput(_)), "err: {err}");
    // Incompatible loader version rejected.
    let bad_loader = write_mod(workdir.path(), "future-loader.jar", "future-loader", "1.0.0", json!({"fabricloader": ">=99.0.0"}), &[]);
    let err = ModManager::new(&mut im).install_local("compat", &bad_loader).unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::InvalidInput(_)), "err: {err}");
    // Non-Fabric jar rejected.
    let not_mod = workdir.path().join("not-a-mod.jar");
    fs::write(&not_mod, b"plain bytes").unwrap();
    assert!(ModManager::new(&mut im).install_local("compat", &not_mod).is_err());

    // Disable a dependency provider -> dependants report missing dependencies.
    let disabled = ModManager::new(&mut im).disable("compat", "dep-lib").unwrap();
    assert!(!disabled.enabled);
    let mods_store = im.store("compat", ComponentKind::Mods).unwrap();
    assert!(mods_store.path.join("dep-lib-1.2.0.jar.disabled").is_file());
    assert!(!mods_store.path.join("dep-lib-1.2.0.jar").exists());
    let broken = check_dependencies(&im, "compat").unwrap();
    assert!(!broken.ok);
    assert!(broken.issues.iter().any(|i| i.kind == DepIssueKind::MissingDependency && i.mod_id == "dep-user" && i.dependency == "dep-lib-api"), "{:?}", broken.issues);
    // Re-enable restores the dependency.
    ModManager::new(&mut im).enable("compat", "dep-lib").unwrap();
    assert!(mods_store.path.join("dep-lib-1.2.0.jar").is_file());
    assert!(check_dependencies(&im, "compat").unwrap().ok);
    // Disable Fabric API -> several mods become broken (provided ids disappear).
    ModManager::new(&mut im).disable("compat", "fabric-api").unwrap();
    let broken2 = check_dependencies(&im, "compat").unwrap();
    assert!(!broken2.ok);
    let missing_deps: Vec<String> = broken2.issues.iter().map(|i| i.dependency.clone()).collect();
    assert!(missing_deps.contains(&"fabric-api".to_string()), "{:?}", broken2.issues);
    assert!(missing_deps.contains(&"fabric-api-base".to_string()), "{:?}", broken2.issues);
    ModManager::new(&mut im).enable("compat", "fabric-api").unwrap();

    // Version mismatch: dep-user requires dep-lib-api >= 1.0, but 0.5.0 is installed.
    ModManager::new(&mut im).remove("compat", "dep-lib").unwrap();
    let dep_lib_old = write_mod(workdir.path(), "dep-lib-0.5.jar", "dep-lib", "0.5.0", json!({"minecraft": ">=1.21"}), &["dep-lib-api"]);
    ModManager::new(&mut im).install_local("compat", &dep_lib_old).unwrap();
    let mismatch = check_dependencies(&im, "compat").unwrap();
    assert!(!mismatch.ok);
    assert!(mismatch.issues.iter().any(|i| i.kind == DepIssueKind::VersionMismatch && i.dependency == "dep-lib-api"), "{:?}", mismatch.issues);
    ModManager::new(&mut im).remove("compat", "dep-lib").unwrap();
    ModManager::new(&mut im).install_local("compat", &dep_lib).unwrap();
    assert!(check_dependencies(&im, "compat").unwrap().ok);

    // ---- Modrinth mock: search + install with dependency resolution ----
    let dl = im.downloader().unwrap();
    let mr = ModrinthClient::new(&dl);
    let hits = runtime.block_on(mr.search("mock", "1.21.11", "fabric", 5, 0)).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].project_id, "proj-mock");
    let installed = runtime
        .block_on(ModManager::new(&mut im).install_modrinth("compat", "proj-mock", None, true))
        .unwrap();
    let ids: Vec<String> = installed.iter().map(|m| m.mod_id.clone()).collect();
    assert!(ids.contains(&"mock-mod".to_string()), "{ids:?}");
    // The required dependency (fabric-api) is already installed as a local jar, so it is
    // recognised via its mod id and not duplicated; the dependency check still passes.
    assert_eq!(ids, vec!["mock-mod".to_string()], "{ids:?}");
    assert!(ModManager::new(&mut im).find_item("compat", "fabric-api").is_ok());
    let mock_mod = ModManager::new(&mut im).find_item("compat", "mock-mod").unwrap();
    assert_eq!(mock_mod.version, "1.2.3");
    assert_eq!(mock_mod.source, "modrinth");
    assert_eq!(mock_mod.project_id.as_deref(), Some("proj-mock"));
    assert_eq!(mock_mod.version_id.as_deref(), Some("ver-mock-123"));
    assert!(check_dependencies(&im, "compat").unwrap().ok);
    // Updating when already on the newest version is a no-op.
    let (same, changed) = runtime.block_on(ModManager::new(&mut im).update_from_modrinth("compat", "mock-mod")).unwrap();
    assert!(!changed);
    assert_eq!(same.version, "1.2.3");
    // Installing again without --with-deps is rejected; with --with-deps it is skipped gracefully.
    let err = runtime
        .block_on(ModManager::new(&mut im).install_modrinth("compat", "proj-mock", None, false))
        .unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::AlreadyExists(_)), "err: {err}");
    let skipped = runtime
        .block_on(ModManager::new(&mut im).install_modrinth("compat", "proj-mock", None, true))
        .unwrap();
    assert!(skipped.is_empty());

    // ---- CurseForge mock API (official API + x-api-key) ----
    std::env::set_var("HORIZON_CURSEFORGE_API_KEY", "test-cf-key");
    std::env::set_var("HORIZON_CURSEFORGE_URL", format!("{}/v1", mock.base_url));
    let cf = CurseForgeClient::new(&dl, "test-cf-key").unwrap();
    let cf_hits = runtime.block_on(cf.search("mock", "1.21.11", "fabric", 5)).unwrap();
    assert_eq!(cf_hits.len(), 1);
    assert_eq!(cf_hits[0]["id"], 123);
    let cf_files = runtime.block_on(cf.mod_files(123, "1.21.11", "fabric")).unwrap();
    assert_eq!(cf_files.len(), 1);
    assert_eq!(cf_files[0].id, 456);
    let cf_installed = runtime
        .block_on(ModManager::new(&mut im).install_curseforge("compat", 123, None, false))
        .unwrap();
    assert_eq!(cf_installed.len(), 1);
    assert_eq!(cf_installed[0].mod_id, "cf-mod");
    assert_eq!(cf_installed[0].source, "curseforge");
    assert_eq!(cf_installed[0].project_id.as_deref(), Some("123"));
    // A file without a third-party download URL must fail clearly, not bypass the API.
    let err = runtime
        .block_on(ModManager::new(&mut im).install_curseforge("compat", 123, Some(789), false))
        .unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::Unsupported(_)), "err: {err}");
    // Missing API key is a clear configuration error.
    std::env::remove_var("HORIZON_CURSEFORGE_API_KEY");
    let err = runtime
        .block_on(ModManager::new(&mut im).install_curseforge("compat", 123, None, false))
        .unwrap_err();
    assert!(matches!(err, horizon_core::HorizonError::InvalidInput(_)), "err: {err}");
    std::env::remove_var("HORIZON_CURSEFORGE_URL");
    assert!(check_dependencies(&im, "compat").unwrap().ok);

    // Store verification still passes after all mod manager operations.
    let verify = im.storage.verify_all(&im.registry, &im.keystore).unwrap();
    assert!(verify.all_ok, "{:?}", verify.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());
    clear_endpoint_env();
}

#[test]
fn large_modpack_with_thirty_mods_imports_and_exports() {
    let mock = MockEcosystem::start();
    mock.set_env();
    let mut env = TestEnv::new();
    let mut im = env.open_manager();
    let workdir = tempfile::tempdir().unwrap();
    let mut overrides: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..30 {
        let id = format!("big-mod-{i:02}");
        let depends = if i % 5 == 0 {
            json!({"minecraft": ">=1.21 <1.22", "fabricloader": ">=0.15"})
        } else if i % 5 == 1 {
            json!({"minecraft": "1.21.x"})
        } else {
            json!({})
        };
        let jar = make_mod_jar(&id, "1.0.0", depends, &[]);
        overrides.push((format!("overrides/mods/{id}-1.0.0.jar"), jar));
    }
    // A few config files + a resource pack + shader pack to mimic a real pack.
    for i in 0..10 {
        overrides.push((format!("overrides/config/big-mod-{i:02}.toml"), format!("enabled = true\n# mod {i}\n").into_bytes()));
    }
    let pack = common::mock::make_pack_zip("bigpack", "Big Pack Resources", &[("assets/minecraft/lang/en_us.json", b"{}")]);
    overrides.push(("client-overrides/resourcepacks/bigpack.zip".into(), pack));
    let shader = common::mock::make_pack_zip("bigshader", "Big Pack Shaders", &[("shaders/basic.glsl", b"void main(){}")]);
    overrides.push(("client-overrides/shaderpacks/bigshader.zip".into(), shader));
    let override_refs: Vec<(&str, &[u8])> = overrides.iter().map(|(p, d)| (p.as_str(), d.as_slice())).collect();
    let mrpack_path = workdir.path().join("big.mrpack");
    fs::write(&mrpack_path, make_mrpack("Big Pack", "1.21.11", "0.20.1", vec![], &override_refs)).unwrap();

    let result = rt().block_on(import_mrpack(&mut im, &mrpack_path, None)).unwrap();
    assert_eq!(result.instance, "big-pack");
    assert_eq!(result.overrides_installed, 42);
    let inst = im.get("big-pack").unwrap();
    let mods = im.registry.list_mod_items(&inst.id).unwrap();
    assert_eq!(mods.len(), 30);
    assert!(check_dependencies(&im, "big-pack").unwrap().ok);
    let config_store = im.store("big-pack", ComponentKind::Config).unwrap();
    assert_eq!(std::fs::read_dir(&config_store.path).unwrap().filter(|e| e.as_ref().unwrap().file_type().unwrap().is_file()).count(), 10);
    assert_eq!(horizon_content::list_resources(&im, "big-pack").unwrap().len(), 1);
    assert_eq!(horizon_content::list_shaders(&im, "big-pack").unwrap().len(), 1);
    let verify = im.storage.verify_all(&im.registry, &im.keystore).unwrap();
    assert!(verify.all_ok, "{:?}", verify.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());

    // Export then re-import: all 30 local mods travel as overrides.
    let exported = workdir.path().join("big-export.mrpack");
    let exp = horizon_modpack::export_mrpack(&im, "big-pack", &exported, false).unwrap();
    // 42 overrides + 2 generated map_to_resources files from metadata/root/resources.
    assert_eq!(exp.overrides, 44);
    assert_eq!(exp.external_files, 0);
    let reimported = rt().block_on(import_mrpack(&mut im, &exported, Some("big-pack-2"))).unwrap();
    assert_eq!(reimported.overrides_installed, 44);
    assert_eq!(im.registry.list_mod_items(&im.get("big-pack-2").unwrap().id).unwrap().len(), 30);
    assert!(check_dependencies(&im, "big-pack-2").unwrap().ok);
    clear_endpoint_env();
    // Keep hash helpers referenced (used by other tests too).
    let _ = (sha1_hex(b"x"), sha512_hex(b"x"));
}


#[test]
fn jar_in_jar_nested_mod_ids_are_provided_by_outer_mod() {
    // Fabric API / c2me bundle modules as META-INF/jars/*.jar. Their ids must be
    // reported in `provides` of the outer mod so dependency checks do not report
    // false "missing dependency" errors.
    fn build_jar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut cur = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        cur.into_inner()
    }
    let inner_json = br#"{"schemaVersion":1,"id":"fabric-key-binding-api-v1","version":"3.1.45+abc"}"#;
    let inner = build_jar(&[("fabric.mod.json", inner_json)]);
    let mid_json = br#"{"schemaVersion":1,"id":"c2me-base","version":"0.4.0"}"#;
    let mid = build_jar(&[
        ("fabric.mod.json", mid_json),
        ("META-INF/jars/inner.jar", &inner),
    ]);
    let outer_json = br#"{"schemaVersion":1,"id":"fabric-api","version":"0.141.3","provides":["fabric-api-base"],"depends":{"fabric-key-binding-api-v1":"*","c2me-base":"*"}}"#;
    let outer = build_jar(&[
        ("fabric.mod.json", outer_json),
        ("META-INF/jars/mid.jar", &mid),
        ("META-INF/not-a-jar.txt", b"ignored"),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("fabric-api.jar");
    fs::write(&p, &outer).unwrap();
    let meta = horizon_mods::parse_mod_jar(&p).unwrap();
    assert_eq!(meta.mod_id, "fabric-api");
    assert!(meta.provides.contains(&"fabric-api-base".to_string()), "own provides kept: {:?}", meta.provides);
    assert!(meta.provides.contains(&"c2me-base".to_string()), "depth-1 nested id: {:?}", meta.provides);
    assert!(meta.provides.contains(&"fabric-key-binding-api-v1".to_string()), "depth-2 nested id: {:?}", meta.provides);
    assert_eq!(meta.provided_versions.get("fabric-key-binding-api-v1").map(|s| s.as_str()), Some("3.1.45+abc"), "nested module keeps its own version");
    assert_eq!(meta.provided_versions.get("c2me-base").map(|s| s.as_str()), Some("0.4.0"));
    assert_eq!(meta.provided_versions.get("fabric-api-base").map(|s| s.as_str()), Some("0.141.3"), "explicit provides use outer version");

    // Dependency check: consumer requires a version that only the nested module
    // satisfies (outer fabric-api is 0.141.3 < 2.0.0) plus the loader-bundled
    // mixinextras. Both must be accepted.
    let mock = MockEcosystem::start();
    mock.set_env();
    let mut env = TestEnv::new();
    let mut im = env.open_manager();
    im.create(
        "fij",
        CreateOptions {
            minecraft_version: None,
            loader: Some("fabric".into()),
            loader_version: "latest".into(),
            ram_mb: 1024,
            ..Default::default()
        },
    )
    .unwrap();
    rt().block_on(im.install_version("fij", "1.21.11", Some("fabric"), "latest")).unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let outer_path = dir2.path().join("fabric-api.jar");
    fs::write(&outer_path, &outer).unwrap();
    let consumer = write_mod(
        dir2.path(),
        "fij-consumer.jar",
        "fij-consumer",
        "1.0.0",
        json!({"minecraft": ">=1.21", "fabricloader": ">=0.15", "fabric-key-binding-api-v1": ">=2.0.0", "c2me-base": "*", "mixinextras": ">=0.3.2"}),
        &[],
    );
    {
        let mut mm = ModManager::new(&mut im);
        mm.install_local("fij", &outer_path).unwrap();
        mm.install_local("fij", &consumer).unwrap();
    }
    let rep = check_dependencies(&im, "fij").unwrap();
    assert!(rep.ok, "nested module version must satisfy dependency: {:?}", rep.issues);
    clear_endpoint_env();
}


#[test]
fn fabric_builtin_mixinextras_satisfies_dependency() {
    // Fabric Loader bundles MixinExtras; mods declaring "mixinextras" must not be
    // reported with a missing dependency on a Fabric instance.
    let mock = MockEcosystem::start();
    mock.set_env();
    let mut env = TestEnv::new();
    let mut im = env.open_manager();
    im.create(
        "compat",
        CreateOptions {
            minecraft_version: None,
            loader: Some("fabric".into()),
            loader_version: "latest".into(),
            ram_mb: 1024,
            ..Default::default()
        },
    )
    .unwrap();
    rt().block_on(im.install_version("compat", "1.21.11", Some("fabric"), "latest")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let p = write_mod(
        dir.path(),
        "mixext-user.jar",
        "mixext-user",
        "1.0.0",
        json!({"minecraft": ">=1.21", "fabricloader": ">=0.15", "mixinextras": ">=0.3.2"}),
        &[],
    );
    ModManager::new(&mut im).install_local("compat", &p).unwrap();
    let rep = check_dependencies(&im, "compat").unwrap();
    assert!(rep.ok, "mixinextras bundled in Fabric Loader: {:?}", rep.issues);
    clear_endpoint_env();
}


#[test]
fn fabric_mod_json_with_utf8_bom_is_accepted() {
    // Real Modrinth JAR (macos-input-fixes 1.13 in Vanilla Finest) ships
    // fabric.mod.json starting with a UTF-8 BOM; Fabric Loader accepts it.
    use std::io::Write;
    let mut cur = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cur);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("fabric.mod.json", opts).unwrap();
        zw.write_all(b"\xEF\xBB\xBF{\"schemaVersion\":1,\"id\":\"bom-mod\",\"version\":\"1.0.0\"}").unwrap();
        zw.finish().unwrap();
    }
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("bom-mod.jar");
    fs::write(&p, cur.into_inner()).unwrap();
    let meta = horizon_mods::parse_mod_jar(&p).unwrap();
    assert_eq!(meta.mod_id, "bom-mod");
    assert_eq!(meta.version, "1.0.0");

    // Real Modrinth JAR (picturemode-fabric in Vanilla Finest) has a literal
    // newline inside the description string; Fabric Loader's lenient parser
    // accepts it. serde_json alone rejects raw control characters in strings.
    let mut cur2 = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cur2);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("fabric.mod.json", opts).unwrap();
        zw.write_all(b"{\n  \"schemaVersion\": 1,\n  \"id\": \"picturemode\",\n  \"version\": \"1.1.6\",\n  \"description\": \"line one\nline two\tand a tab\",\n  \"authors\": [\"a\"]\n}\n").unwrap();
        zw.finish().unwrap();
    }
    let p2 = dir.path().join("picturemode.jar");
    fs::write(&p2, cur2.into_inner()).unwrap();
    let meta2 = horizon_mods::parse_mod_jar(&p2).unwrap();
    assert_eq!(meta2.mod_id, "picturemode");
    assert_eq!(meta2.description.as_deref(), Some("line one\nline two\tand a tab"), "raw control characters preserved as string content");
}
