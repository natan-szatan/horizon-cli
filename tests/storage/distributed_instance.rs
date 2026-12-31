//! A0 prototype: one logical instance is composed of twelve resources stored in
//! independent locations; two instances never share mutable stores; relocation,
//! tamper detection, registry rebuild and object copy-on-write are proven here.

#[path = "../common/mod.rs"]
mod common;

use common::TestEnv;
use horizon_core::config::roots_conflict;
use horizon_core::ids::StoreId;
use horizon_core::ComponentKind;
use horizon_crypto::keystore::KeyStore;
use horizon_registry::Registry;
use horizon_storage::object_store::ObjectStore;
use horizon_storage::store::verify_store;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;

#[test]
fn distributed_instance_uses_twelve_independent_locations() {
    let mut env = TestEnv::new();
    let inst = env.create_instance("survival", "1.21.11");
    let stores = env.stores_of("survival");

    assert_eq!(stores.len(), 12, "every instance must own 12 component stores");
    let kinds: BTreeSet<ComponentKind> = stores.iter().map(|s| s.kind).collect();
    assert_eq!(kinds.len(), 12);

    // Every store has its own directory, no store is nested inside another, and
    // there is no single per-instance parent directory containing all stores.
    let mut paths = BTreeSet::new();
    let mut parents = BTreeSet::new();
    for s in &stores {
        assert!(s.path.is_dir(), "store dir missing: {}", s.path.display());
        assert!(paths.insert(s.path.clone()), "duplicate store path");
        let parent = s.path.parent().unwrap().to_path_buf();
        assert!(
            parents.insert(parent.clone()),
            "component {} shares its base root with another component: {}",
            s.kind,
            parent.display()
        );
        assert_eq!(s.path.file_name().unwrap().to_str().unwrap(), s.id.as_str());
    }
    for a in &stores {
        for b in &stores {
            if a.kind != b.kind {
                assert!(!a.path.starts_with(&b.path), "store {} nested in {}", a.kind, b.kind);
                assert!(
                    !roots_conflict(a.path.parent().unwrap(), b.path.parent().unwrap()),
                    "base roots of {} and {} overlap",
                    a.kind,
                    b.kind
                );
            }
        }
    }
    // The instance's logical metadata is the only place naming the instance;
    // base roots are outside any per-instance directory.
    assert!(inst.id.as_str().len() == 36);

    // Private stores are encrypted at rest by default, others are plaintext.
    for s in &stores {
        let expected_enc = matches!(s.kind, ComponentKind::Worlds | ComponentKind::Logs | ComponentKind::Backups);
        assert_eq!(s.encrypted, expected_enc, "unexpected encryption flag for {}", s.kind);
        assert_eq!(s.key_id.is_some(), expected_enc, "key id mismatch for {}", s.kind);
        let manifest = horizon_storage::load_manifest(&s.path).unwrap();
        assert_eq!(manifest.store_id, s.id);
        assert_eq!(manifest.instance_id, inst.id);
        assert_eq!(manifest.kind, s.kind);

        // Distinct keys per encrypted store ("oddzielne klucze dla magazynów").
    }
    let mut enc_keys: BTreeSet<String> = BTreeSet::new();
    for s in stores.iter().filter(|s| s.encrypted) {
        assert!(enc_keys.insert(s.key_id.clone().unwrap()), "encrypted stores must not share keys");
    }

    // Instance B has completely different store directories.
    env.create_instance("creative", "1.21.11");
    let stores_b = env.stores_of("creative");
    for sa in &stores {
        for sb in &stores_b {
            assert_ne!(sa.id, sb.id);
            assert_ne!(sa.path, sb.path);
            assert!(!sa.path.starts_with(&sb.path) && !sb.path.starts_with(&sa.path));
        }
    }
    let all: Vec<_> = stores.iter().chain(stores_b.iter()).collect();
    let unique: BTreeSet<_> = all.iter().map(|s| s.id.clone()).collect();
    assert_eq!(unique.len(), 24);
}

#[test]
fn stores_are_isolated_and_private_data_is_encrypted() {
    let mut env = TestEnv::new();
    env.create_instance("alpha", "1.21.11");
    env.create_instance("beta", "1.21.11");

    // Plain store write/read on alpha.
    let mods_a = env.store("alpha", ComponentKind::Mods);
    let mods_b = env.store("beta", ComponentKind::Mods);
    env.storage
        .put_store_bytes(&env.keystore, &mods_a, "sodium.jar", b"fake-jar-content")
        .unwrap();
    assert!(mods_a.path.join("sodium.jar").is_file());
    assert!(!mods_b.path.join("sodium.jar").exists(), "beta must not see alpha's mod");
    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &mods_a, "sodium.jar").unwrap(),
        b"fake-jar-content"
    );

    // Encrypted worlds store: plaintext must not appear on disk.
    let worlds_a = env.store("alpha", ComponentKind::Worlds);
    let secret = b"LEVEL-DATA-SECRET-WORLD-PAYLOAD-0123456789";
    env.storage
        .put_store_bytes(&env.keystore, &worlds_a, "survival/level.dat", secret)
        .unwrap();
    let raw = fs::read(worlds_a.path.join("survival/level.dat")).unwrap();
    assert!(!raw.windows(secret.len()).any(|w| w == secret), "plaintext leaked to encrypted store");
    assert!(raw.starts_with(b"HENC1"), "world file must use HENC container");
    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &worlds_a, "survival/level.dat").unwrap(),
        secret
    );
    // Reading the encrypted file with another store's key must fail.
    let logs_a = env.store("alpha", ComponentKind::Logs);
    let wrong_crypto = horizon_crypto::keystore::StoreCrypto {
        key_id: logs_a.key_id.clone().unwrap(),
        key: env.keystore.get_key(logs_a.key_id.as_ref().unwrap()).unwrap(),
    };
    assert!(horizon_crypto::EncryptedFile::open(&worlds_a.path.join("survival/level.dat"), &wrong_crypto).is_err());

    // Manifests + verification pass.
    for s in env.stores_of("alpha") {
        env.storage.refresh_manifest(&s).unwrap();
    }
    let report = env.storage.verify_all(&env.registry, &env.keystore).unwrap();
    assert!(report.all_ok, "verification failed: {:?}", report.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());
    assert_eq!(report.checked_stores, 24);
}

#[test]
fn copy_on_write_protects_shared_objects() {
    let mut env = TestEnv::new();
    env.create_instance("alpha", "1.21.11");
    env.create_instance("beta", "1.21.11");
    let pool = ObjectStore::new(env.config.object_pool(&env.paths));
    let data = b"immutable library bytes".to_vec();
    let (hash, _size, obj_path) = pool.put_bytes(&data).unwrap();
    assert!(obj_path.is_file());

    let libs_a = env.store("alpha", ComponentKind::Libraries);
    let libs_b = env.store("beta", ComponentKind::Libraries);
    let dst_a = libs_a.path.join("com/example/lib/1.0/lib-1.0.jar");
    let dst_b = libs_b.path.join("com/example/lib/1.0/lib-1.0.jar");
    let linked_a = pool.materialize(&hash, &dst_a, true).unwrap();
    let linked_b = pool.materialize(&hash, &dst_b, true).unwrap();
    // On filesystems without hard links materialize falls back to verified copies.
    if linked_a {
        assert!(linked_b, "tmpfs supports hard links; both should be links");
        let meta = fs::metadata(&dst_a).unwrap();
        assert!(meta.nlink() >= 3, "pool + two instances should share one inode");
    }

    // Modifying alpha's copy must break the link, not alter the object or beta.
    let broke = ObjectStore::cow_break_link(&dst_a).unwrap();
    assert_eq!(broke, linked_a);
    fs::write(&dst_a, b"modified by alpha").unwrap();
    assert_eq!(fs::read(&dst_b).unwrap(), data, "beta copy changed through alpha!");
    assert_eq!(fs::read(pool.object_path(&hash).unwrap()).unwrap(), data, "pool object changed!");
    assert_eq!(fs::read(&dst_a).unwrap(), b"modified by alpha");
}

#[test]
fn relocation_verify_tamper_and_rebuild() {
    let mut env = TestEnv::new();
    env.create_instance("survival", "1.21.11");
    let worlds = env.store("survival", ComponentKind::Worlds);
    env.storage
        .put_store_bytes(&env.keystore, &worlds, "world1/level.dat", b"world-data")
        .unwrap();
    let config = env.store("survival", ComponentKind::Config);
    env.storage
        .put_store_bytes(&env.keystore, &config, "mods/settings.json", b"{\"a\":1}")
        .unwrap();

    // Relocate the worlds store inside the worlds base root (new independent dir).
    let dest = env.config.store_root(&env.paths, ComponentKind::Worlds).join("relocated-store-dir");
    let moved = env.storage.relocate(&env.registry, &worlds.id, &dest).unwrap();
    assert_eq!(moved.path, fs::canonicalize(&dest).unwrap());
    assert!(!worlds.path.exists(), "old store directory should be removed after commit");
    assert!(moved.path.join("world1/level.dat").is_file());
    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &moved, "world1/level.dat").unwrap(),
        b"world-data"
    );
    assert!(env.registry.journal_list().unwrap().is_empty());

    // A relocation to a non-empty destination must fail without side effects.
    let nonempty = tempfile::tempdir().unwrap();
    fs::write(nonempty.path().join("keep.txt"), b"x").unwrap();
    let err = env.storage.relocate(&env.registry, &worlds.id, nonempty.path());
    assert!(err.is_err());
    assert!(moved.path.is_dir(), "source store must remain after failed relocation");
    assert!(nonempty.path().join("keep.txt").is_file());

    // Tamper with a config file -> verification must detect it.
    fs::write(config.path.join("mods/settings.json"), b"{\"a\":999}").unwrap();
    let report = env.storage.verify_all(&env.registry, &env.keystore).unwrap();
    assert!(!report.all_ok);
    let bad = report
        .stores
        .iter()
        .find(|s| s.store_id == config.id)
        .unwrap();
    assert!(!bad.ok);
    assert!(bad.report.mismatched_files.contains(&"mods/settings.json".to_string()));

    // Repair the file and refresh the manifest so verification passes again.
    env.storage
        .put_store_bytes(&env.keystore, &config, "mods/settings.json", b"{\"a\":1}")
        .unwrap();
    let report = env.storage.verify_all(&env.registry, &env.keystore).unwrap();
    assert!(report.all_ok, "{:?}", report.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());

    // Simulate registry loss: open a brand new empty registry and rebuild from
    // store manifests + metadata snapshots only.
    let fresh_db = env.root().join("recovered-registry.db");
    let registry2 = Registry::open(&fresh_db).unwrap();
    assert!(registry2.list_instances().unwrap().is_empty());
    let rebuild = env.storage.rebuild_index(&registry2, &env.keystore).unwrap();
    assert_eq!(rebuild.instances_restored, 1, "warnings: {:?}", rebuild.warnings);
    assert_eq!(rebuild.stores_found, 12);
    assert_eq!(rebuild.components_restored, 12);
    let recovered = registry2.get_instance_by_name("survival").unwrap().unwrap();
    assert_eq!(recovered.id, env.instance("survival").id);
    assert_eq!(recovered.minecraft_version.as_deref(), Some("1.21.11"));
    let recovered_worlds = registry2
        .list_stores_for_instance(&recovered.id)
        .unwrap()
        .into_iter()
        .find(|s| s.kind == ComponentKind::Worlds)
        .unwrap();
    assert_eq!(recovered_worlds.path, moved.path);
    assert!(recovered_worlds.encrypted);
    assert!(verify_store(&recovered_worlds.path).ok);

    // Journal recovery: a half-finished relocation must roll back or complete.
    let jdata = serde_json::json!({
        "store_id": config.id.as_str(),
        "from": config.path.to_string_lossy(),
        "to": env.root().join("partial-copy").to_string_lossy(),
        "kind": "config",
        "phase": "copying"
    });
    let jid = env.registry.journal_add("relocate", &jdata).unwrap();
    fs::create_dir_all(env.root().join("partial-copy")).unwrap();
    fs::write(env.root().join("partial-copy/junk"), b"partial").unwrap();
    let notes = env.storage.recover_journal(&env.registry).unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("rolled back") || n.contains("discarded incomplete copy")),
        "notes: {notes:?}"
    );
    assert!(!env.root().join("partial-copy").exists());
    assert!(env.registry.journal_list().unwrap().iter().all(|j| j.id != jid));
    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &config, "mods/settings.json").unwrap(),
        b"{\"a\":1}"
    );

    // Unused helper import guard.
    let _ = StoreId::new();
    let _ks = KeyStore::open(&env.paths).unwrap();
}
