//! Local mock of all external HORIZON endpoints (Mojang manifest/version/assets,
//! Fabric Meta, Adoptium JRE, Modrinth, CurseForge, update files). Used by
//! integration tests to exercise the real install/launch pipeline without
//! depending on the public internet.

use horizon_crypto::hash::{sha1_hex, sha256_hex};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const FAKE_JAVA_SCRIPT: &str = r#"#!/bin/sh
if [ "$1" = "-version" ]; then
  echo 'openjdk version "21.0.1" 2026-01-01' >&2
  echo 'OpenJDK Runtime Environment (build 21.0.1+12)' >&2
  exit 0
fi
echo "MOCK-GAME-ARGS: $*"
mkdir -p saves/mockworld logs
printf 'MOCK-WORLD-DATA-SECRET-123' > saves/mockworld/level.dat
printf 'legacy-log-line-from-game' > logs/latest.log
printf 'fov:90\n' > options.txt
printf 'READBACK-OPTIONS:'; cat options.txt
printf 'READBACK-WORLD:'; cat saves/mockworld/level.dat; echo
if [ -n "${MOCK_XDG_CALL:-}" ]; then
  xdg-open "$PWD/mods" "$PWD/config" "$PWD/saves/mockworld/level.dat" "https://example.org/horizon" >/dev/null 2>&1 &
fi
echo "Mock Minecraft ready"
trap 'echo "Mock game stopping"; exit 0' TERM INT
i=0
while [ $i -lt 1200 ]; do
  sleep 0.1
  i=$((i+1))
done
exit 0
"#;

pub struct MockEcosystem {
    pub base_url: String,
    pub stop: Arc<AtomicBool>,
    pub requests: Arc<Mutex<HashMap<String, usize>>>,
    pub handle: Option<std::thread::JoinHandle<()>>,
    pub hashes: MockHashes,
    pub mod_url: String,
    pub mod_zip: Vec<u8>,
    pub mod_slug_json: Vec<u8>,
    pub fapi_zip: Vec<u8>,
    pub fapi_url: String,
    pub remote_toml_sha1: String,
    pub remote_toml_sha512: String,
    pub startup_js_sha1: String,
    pub startup_js_sha512: String,
}

#[derive(Debug, Clone, Default)]
pub struct MockHashes {
    pub client_jar_sha1: String,
    pub client_jar_sha256: String,
    pub mod_sha1: String,
    pub mod_sha512: String,
    pub asset_index_sha1: String,
    pub jre_sha256: String,
}

impl Drop for MockEcosystem {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    cursor.into_inner()
}

/// Build a synthetic Fabric mod JAR with the given fabric.mod.json.
pub fn make_mod_jar(id: &str, version: &str, depends: Value, provides: &[&str]) -> Vec<u8> {
    let mut fmj = json!({
        "schemaVersion": 1,
        "id": id,
        "version": version,
        "name": format!("Mock Mod {id}"),
        "environment": "*",
        "depends": depends,
    });
    if !provides.is_empty() {
        fmj["provides"] = json!(provides);
    }
    zip_bytes(&[
        ("fabric.mod.json", serde_json::to_string_pretty(&fmj).unwrap().as_bytes()),
        ("assets/mock/lang/en_us.json", b"{\"hello\":\"world\"}"),
        ("mockmod.class", b"fake-class-bytes"),
    ])
}

/// Build a synthetic resource/shader pack zip containing pack.mcmeta.
pub fn make_pack_zip(name: &str, description: &str, extra_files: &[(&str, &[u8])]) -> Vec<u8> {
    let meta = json!({"pack": {"pack_format": 34, "description": description}});
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("pack.mcmeta", Box::leak(serde_json::to_string(&meta).unwrap().into_boxed_str()).as_bytes()),
    ];
    for (n, d) in extra_files {
        entries.push((n, d));
    }
    let _ = name;
    zip_bytes(&entries)
}

/// Build a synthetic .mrpack archive.
pub fn make_mrpack(
    name: &str,
    mc: &str,
    loader: &str,
    files: Vec<Value>,
    overrides: &[(&str, &[u8])],
) -> Vec<u8> {
    let index = json!({
        "formatVersion": 1,
        "game": "minecraft",
        "versionId": "1.0.0",
        "name": name,
        "summary": "Mock modpack for HORIZON tests",
        "files": files,
        "dependencies": {"minecraft": mc, "fabric-loader": loader},
    });
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("modrinth.index.json", opts).unwrap();
        zw.write_all(&serde_json::to_vec_pretty(&index).unwrap()).unwrap();
        for (path, data) in overrides {
            zw.start_file(*path, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    cursor.into_inner()
}

fn make_jre_tar_gz() -> Vec<u8> {
    let script = FAKE_JAVA_SCRIPT.as_bytes();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    {
        let mut tar = tar::Builder::new(&mut encoder);
        let mut header = tar::Header::new_gnu();
        header.set_path("jre21/bin/java").unwrap();
        header.set_size(script.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append(&header, script).unwrap();
        let release = b"JAVA_VERSION=\"21.0.1\"\n";
        let mut header = tar::Header::new_gnu();
        header.set_path("jre21/release").unwrap();
        header.set_size(release.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append(&header, &release[..]).unwrap();
        tar.finish().unwrap();
    }
    encoder.finish().unwrap()
}

impl MockEcosystem {
    pub fn start() -> Self {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let mut routes: HashMap<String, Vec<u8>> = HashMap::new();

        // ---- files ----
        let lib_a = zip_bytes(&[("a.txt", b"lib-a")]);
        let win_only = zip_bytes(&[("win.txt", b"win")]);
        let legacy_regular = zip_bytes(&[("legacy.txt", b"legacy")]);
        let native_jar = zip_bytes(&[
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"),
            ("libtest.so", b"ELF-FAKE-NATIVE-LIBRARY"),
            ("excluded/readme.txt", b"excluded"),
        ]);
        let client_jar = zip_bytes(&[
            ("net/minecraft/client/main/Main.class", b"CAFEBABE"),
            ("version.json", b"{\"id\":\"1.21.11\"}"),
        ]);
        let asm_jar = zip_bytes(&[("asm.class", b"ASM")]);
        let loader_jar = zip_bytes(&[("loader.class", b"LOADER")]);
        let asset_obj_1 = b"OggS-fake-sound-object".to_vec();
        let asset_obj_2 = b"\x89PNG-fake-icon".to_vec();
        let asset_index = json!({
            "objects": {
                "minecraft/sounds/test.ogg": {"hash": sha1_hex(&asset_obj_1), "size": asset_obj_1.len()},
                "icons/icon.png": {"hash": sha1_hex(&asset_obj_2), "size": asset_obj_2.len()}
            },
            "virtual": true,
            "map_to_resources": true
        });
        let asset_index_bytes = serde_json::to_vec_pretty(&asset_index).unwrap();

        routes.insert("/files/lib-a.jar".into(), lib_a.clone());
        routes.insert("/files/win-only.jar".into(), win_only.clone());
        routes.insert("/files/legacy.jar".into(), legacy_regular.clone());
        routes.insert("/files/native.jar".into(), native_jar.clone());
        routes.insert("/files/client.jar".into(), client_jar.clone());
        routes.insert("/maven/org/ow2/asm/asm/9.10.1/asm-9.10.1.jar".into(), asm_jar.clone());
        routes.insert(
            "/maven/net/fabricmc/fabric-loader/0.20.1/fabric-loader-0.20.1.jar".into(),
            loader_jar.clone(),
        );
        routes.insert(
            format!("/objects/{}/{}", &sha1_hex(&asset_obj_1)[..2], sha1_hex(&asset_obj_1)),
            asset_obj_1.clone(),
        );
        routes.insert(
            format!("/objects/{}/{}", &sha1_hex(&asset_obj_2)[..2], sha1_hex(&asset_obj_2)),
            asset_obj_2.clone(),
        );
        routes.insert("/assets/test-assets/index.json".into(), asset_index_bytes.clone());

        // ---- synthetic version JSON ----
        let version = json!({
            "id": "1.21.11",
            "type": "release",
            "mainClass": "net.minecraft.client.main.Main",
            "arguments": {
                "game": [
                    "--username", "${auth_player_name}",
                    "--version", "${version_name}",
                    "--gameDir", "${game_directory}",
                    "--assetsDir", "${assets_root}",
                    "--assetIndex", "${assets_index_name}",
                    "--uuid", "${auth_uuid}",
                    "--accessToken", "${auth_access_token}",
                    "--userType", "${user_type}",
                    "--versionType", "${version_type}",
                    {"rules": [{"action": "allow", "features": {"is_demo_user": true}}], "value": "--demo"},
                    {"rules": [{"action": "allow", "features": {"has_custom_resolution": true}}], "value": ["--width", "${resolution_width}", "--height", "${resolution_height}"]},
                    {"rules": [{"action": "allow", "features": {"has_quick_plays_support": true}}], "value": ["--quickPlayPath", "${quickPlayPath}"]},
                    {"rules": [{"action": "allow", "features": {"is_quick_play_singleplayer": true}}], "value": ["--quickPlaySingleplayer", "${quickPlaySingleplayer}"]},
                    {"rules": [{"action": "allow", "features": {"is_quick_play_multiplayer": true}}], "value": ["--quickPlayMultiplayer", "${quickPlayMultiplayer}"]},
                    {"rules": [{"action": "allow", "features": {"is_quick_play_realms": true}}], "value": ["--quickPlayRealms", "${quickPlayRealms}"]}
                ],
                "jvm": [
                    "-Djava.library.path=${natives_directory}",
                    "-Dminecraft.launcher.brand=${launcher_name}",
                    "-cp", "${classpath}"
                ]
            },
            "libraries": [
                {
                    "name": "com.example:lib-a:1.0",
                    "downloads": {"artifact": {
                        "path": "com/example/lib-a/1.0/lib-a-1.0.jar",
                        "sha1": sha1_hex(&lib_a), "size": lib_a.len(),
                        "url": format!("{base}/files/lib-a.jar")
                    }},
                    "rules": [{"action": "allow", "os": {"name": "linux"}}]
                },
                {
                    "name": "com.example:win-only:1.0",
                    "downloads": {"artifact": {
                        "path": "com/example/win-only/1.0/win-only-1.0.jar",
                        "sha1": sha1_hex(&win_only), "size": win_only.len(),
                        "url": format!("{base}/files/win-only.jar")
                    }},
                    "rules": [{"action": "allow", "os": {"name": "windows"}}]
                },
                {
                    "name": "com.example:legacy-native:1.0",
                    "downloads": {
                        "artifact": {
                            "path": "com/example/legacy-native/1.0/legacy-native-1.0.jar",
                            "sha1": sha1_hex(&legacy_regular), "size": legacy_regular.len(),
                            "url": format!("{base}/files/legacy.jar")
                        },
                        "classifiers": {
                            "natives-linux": {
                                "path": "com/example/legacy-native/1.0/legacy-native-1.0-natives-linux.jar",
                                "sha1": sha1_hex(&native_jar), "size": native_jar.len(),
                                "url": format!("{base}/files/native.jar")
                            }
                        }
                    },
                    "natives": {"linux": "natives-linux"},
                    "extract": {"exclude": ["META-INF/", "excluded/"]}
                },
                {
                    "name": "com.example:arm64-only:1.0",
                    "downloads": {"artifact": {
                        "path": "com/example/arm64-only/1.0/arm64-only-1.0.jar",
                        "sha1": sha1_hex(b"arm64"),
                        "url": format!("{base}/files/never-arm64.jar")
                    }},
                    "rules": [{"action": "allow", "os": {"arch": "arm64"}}]
                }
            ],
            "assetIndex": {
                "id": "test-assets",
                "sha1": sha1_hex(&asset_index_bytes),
                "size": asset_index_bytes.len(),
                "totalSize": asset_obj_1.len() + asset_obj_2.len(),
                "url": format!("{base}/assets/test-assets/index.json")
            },
            "assets": "test-assets",
            "downloads": {
                "client": {
                    "sha1": sha1_hex(&client_jar),
                    "sha256": sha256_hex(&client_jar),
                    "size": client_jar.len(),
                    "url": format!("{base}/files/client.jar")
                }
            },
            "javaVersion": {"component": "jre-test", "majorVersion": 21}
        });
        let version_bytes = serde_json::to_vec_pretty(&version).unwrap();
        routes.insert("/versions/1.21.11.json".into(), version_bytes.clone());
        let manifest = json!({
            "latest": {"release": "1.21.11", "snapshot": "1.21.11"},
            "versions": [{
                "id": "1.21.11",
                "type": "release",
                "url": format!("{base}/versions/1.21.11.json"),
                "time": "2026-01-01T00:00:00+00:00",
                "releaseTime": "2026-01-01T00:00:00+00:00",
                "sha1": sha1_hex(&version_bytes),
                "complianceLevel": 1
            }]
        });
        routes.insert("/manifest.json".into(), serde_json::to_vec(&manifest).unwrap());

        // ---- Fabric Meta ----
        routes.insert(
            "/v2/versions/loader/1.21.11".into(),
            serde_json::to_vec(&json!([
                {"loader": {"separator": ".", "build": 1, "maven": "net.fabricmc:fabric-loader:0.20.1", "version": "0.20.1", "stable": true}}
            ]))
            .unwrap(),
        );
        let fabric_profile = json!({
            "id": "fabric-loader-0.20.1-1.21.11",
            "inheritsFrom": "1.21.11",
            "releaseTime": "2026-01-01T00:00:00+0000",
            "time": "2026-01-01T00:00:00+0000",
            "type": "release",
            "mainClass": "net.fabricmc.loader.impl.launch.knot.KnotClient",
            "arguments": {"game": [], "jvm": ["-DFabricMcEmu= net.minecraft.client.main.Main "]},
            "libraries": [
                {"name": "org.ow2.asm:asm:9.10.1", "url": format!("{base}/maven/"), "sha1": sha1_hex(&asm_jar), "size": asm_jar.len()},
                {"name": "net.fabricmc:fabric-loader:0.20.1", "url": format!("{base}/maven/")}
            ]
        });
        routes.insert(
            "/v2/versions/loader/1.21.11/0.20.1/profile/json".into(),
            serde_json::to_vec(&fabric_profile).unwrap(),
        );

        // ---- Adoptium JRE ----
        let jre_tar = make_jre_tar_gz();
        let jre_sha = sha256_hex(&jre_tar);
        routes.insert("/files/jre21.tar.gz".into(), jre_tar.clone());
        let adoptium = json!([{
            "binary": {
                "package": {
                    "checksum": jre_sha,
                    "link": format!("{base}/files/jre21.tar.gz"),
                    "size": jre_tar.len(),
                    "name": "OpenJDK21U-jre_x64_linux_hotspot_mock.tar.gz"
                }
            },
            "version": {"semver": "21.0.1+12"}
        }]);
        routes.insert("/adoptium/21/hotspot".into(), serde_json::to_vec(&adoptium).unwrap());

        // ---- Modrinth mock (one mod project + search) ----
        let mod_zip = make_mod_jar(
            "mock-mod",
            "1.2.3",
            json!({"minecraft": ">=1.21 <1.22", "fabricloader": ">=0.15", "fabric-api": "*"}),
            &["mock-mod-api"],
        );
        let mod_sha1 = sha1_hex(&mod_zip);
        let mod_sha512 = horizon_crypto::hash::sha512_hex(&mod_zip);
        routes.insert("/files/mock-mod-1.2.3.jar".into(), mod_zip.clone());
        let mod_version = json!([{
            "id": "ver-mock-123",
            "project_id": "proj-mock",
            "name": "Mock Mod 1.2.3",
            "version_number": "1.2.3",
            "version_type": "release",
            "loaders": ["fabric"],
            "game_versions": ["1.21.11"],
            "dependencies": [{"project_id": "proj-fapi", "dependency_type": "required"}],
            "files": [{
                "url": format!("{base}/files/mock-mod-1.2.3.jar"),
                "filename": "mock-mod-1.2.3.jar",
                "primary": true,
                "size": mod_zip.len(),
                "hashes": {"sha1": mod_sha1, "sha512": mod_sha512}
            }],
            "date_published": "2026-01-02T00:00:00Z"
        }]);
        routes.insert("/v2/project/proj-mock/version".into(), serde_json::to_vec(&mod_version).unwrap());
        routes.insert("/v2/version/ver-mock-123".into(), serde_json::to_vec(&mod_version[0]).unwrap());
        // Fabric API dependency project.
        let fapi_zip = make_mod_jar(
            "fabric-api",
            "0.140.0+1.21.11",
            json!({"minecraft": "1.21.x", "fabricloader": ">=0.15"}),
            &["fabric-api-base", "fabric-networking-api-v1"],
        );
        let fapi_sha1 = sha1_hex(&fapi_zip);
        let fapi_sha512 = horizon_crypto::hash::sha512_hex(&fapi_zip);
        routes.insert("/files/fabric-api-0.140.0.jar".into(), fapi_zip.clone());
        let fapi_version = json!([{
            "id": "ver-fapi-140",
            "project_id": "proj-fapi",
            "name": "Fabric API 0.140.0",
            "version_number": "0.140.0+1.21.11",
            "version_type": "release",
            "loaders": ["fabric"],
            "game_versions": ["1.21.11"],
            "dependencies": [],
            "files": [{
                "url": format!("{base}/files/fabric-api-0.140.0.jar"),
                "filename": "fabric-api-0.140.0+1.21.11.jar",
                "primary": true,
                "size": fapi_zip.len(),
                "hashes": {"sha1": fapi_sha1, "sha512": fapi_sha512}
            }],
            "date_published": "2026-01-01T00:00:00Z"
        }]);
        routes.insert("/v2/project/proj-fapi/version".into(), serde_json::to_vec(&fapi_version).unwrap());
        routes.insert("/v2/version/ver-fapi-140".into(), serde_json::to_vec(&fapi_version[0]).unwrap());
        let search = json!({
            "hits": [{
                "project_id": "proj-mock",
                "slug": "mock-mod",
                "title": "Mock Mod",
                "description": "A mock Fabric mod",
                "downloads": 12345,
                "follows": 10,
                "author": "tester",
                "versions": ["1.2.3"],
                "project_type": "mod"
            }]
        });
        routes.insert("/v2/search".into(), serde_json::to_vec(&search).unwrap());

        // ---- CurseForge mock ----
        let cf_zip = make_mod_jar(
            "cf-mod",
            "1.0.0",
            json!({"minecraft": "1.21.x", "fabricloader": ">=0.15"}),
            &[],
        );
        let cf_sha1 = sha1_hex(&cf_zip);
        routes.insert("/files/cf-mod-1.0.0.jar".into(), cf_zip.clone());
        let cf_file = json!({
            "id": 456,
            "displayName": "Mock CF Mod 1.0.0",
            "fileName": "cf-mod-1.0.0.jar",
            "releaseType": 1,
            "fileDate": "2026-01-01T00:00:00Z",
            "downloadUrl": format!("{base}/files/cf-mod-1.0.0.jar"),
            "fileLength": cf_zip.len(),
            "hashes": [{"value": cf_sha1, "algo": 1}],
            "dependencies": [],
            "gameVersions": ["1.21.11", "Fabric"]
        });
        routes.insert(
            "/v1/mods/search".into(),
            serde_json::to_vec(&json!({"data": [{"id": 123, "name": "Mock CF Mod", "slug": "mock-cf", "summary": "mock curseforge mod"}]})).unwrap(),
        );
        routes.insert(
            "/v1/mods/123/files".into(),
            serde_json::to_vec(&json!({"data": [cf_file.clone()]})).unwrap(),
        );
        routes.insert(
            "/v1/mods/123/files/456".into(),
            serde_json::to_vec(&json!({"data": cf_file})).unwrap(),
        );
        let cf_no_url = json!({
            "id": 789,
            "displayName": "Author Opt-Out Mod",
            "fileName": "optout.jar",
            "releaseType": 1,
            "downloadUrl": null,
            "fileLength": 10,
            "hashes": [],
            "dependencies": [],
            "gameVersions": ["1.21.11", "Fabric"]
        });
        routes.insert(
            "/v1/mods/123/files/789".into(),
            serde_json::to_vec(&json!({"data": cf_no_url})).unwrap(),
        );

        // Extra generic external files used by modpack import tests.
        let remote_toml = b"remote = true\n".to_vec();
        routes.insert("/files/remote.toml".into(), remote_toml.clone());
        let startup_js = b"console.log('kubejs startup');\n".to_vec();
        routes.insert("/files/startup.js".into(), startup_js.clone());

        let routes = Arc::new(Mutex::new(routes));
        let requests: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let routes_bg = routes.clone();
        let requests_bg = requests.clone();
        let stop_bg = stop.clone();
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(50)) else {
                    continue;
                };
                let path = req.url().split('?').next().unwrap_or("").to_string();
                *requests_bg.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
                let body = routes_bg.lock().unwrap().get(&path).cloned();
                match body {
                    Some(data) => {
                        let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/octet-stream"[..]).unwrap();
                        let _ = req.respond(tiny_http::Response::from_data(data).with_header(header));
                    }
                    None => {
                        let _ = req.respond(tiny_http::Response::from_string("not found").with_status_code(404));
                    }
                }
            }
        });

        Self {
            base_url: base.clone(),
            stop,
            requests,
            handle: Some(handle),
            hashes: MockHashes {
                client_jar_sha1: sha1_hex(&client_jar),
                client_jar_sha256: sha256_hex(&client_jar),
                mod_sha1,
                mod_sha512,
                asset_index_sha1: sha1_hex(&asset_index_bytes),
                jre_sha256: jre_sha,
            },
            mod_url: format!("{base}/files/mock-mod-1.2.3.jar"),
            mod_zip,
            mod_slug_json: serde_json::to_vec(&json!({
                "slug": "mock-mod",
                "project_id": "proj-mock",
                "title": "Mock Mod"
            }))
            .unwrap(),
            fapi_zip,
            fapi_url: format!("{base}/files/fabric-api-0.140.0.jar"),
            remote_toml_sha1: sha1_hex(&remote_toml),
            remote_toml_sha512: horizon_crypto::hash::sha512_hex(&remote_toml),
            startup_js_sha1: sha1_hex(&startup_js),
            startup_js_sha512: horizon_crypto::hash::sha512_hex(&startup_js),
        }
    }

    pub fn set_env(&self) {
        std::env::set_var("HORIZON_MOJANG_MANIFEST_URL", format!("{}/manifest.json", self.base_url));
        std::env::set_var("HORIZON_RESOURCES_URL", format!("{}/objects", self.base_url));
        std::env::set_var("HORIZON_FABRIC_META_URL", self.base_url.clone());
        std::env::set_var("HORIZON_ADOPTIUM_URL", format!("{}/adoptium", self.base_url));
        std::env::set_var("HORIZON_MODRINTH_URL", format!("{}/v2", self.base_url));
    }

    pub fn request_count(&self, path: &str) -> usize {
        *self.requests.lock().unwrap().get(path).unwrap_or(&0)
    }
}

pub fn clear_endpoint_env() {
    for k in [
        "HORIZON_MOJANG_MANIFEST_URL",
        "HORIZON_RESOURCES_URL",
        "HORIZON_FABRIC_META_URL",
        "HORIZON_ADOPTIUM_URL",
        "HORIZON_MODRINTH_URL",
        "HORIZON_CURSEFORGE_URL",
    ] {
        std::env::remove_var(k);
    }
}
