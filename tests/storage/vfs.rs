//! A0 prototype: FUSE3 Virtual Filesystem exposing an instance composed of
//! independent stores, with transparent encryption and copy-on-write, plus the
//! explicitly reported compatibility fallback (symlink/staging mode).

#[path = "../common/mod.rs"]
mod common;

use common::{collect_paths, is_mounted_at, TestEnv};
use horizon_core::ComponentKind;
use horizon_filesystem::{find_mount_info, find_orphan_staging, mount_instance, recover_stale_mount};
use horizon_storage::store::verify_store;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn make_pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed;
    for _ in 0..len {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        out.push((x >> 33) as u8);
    }
    out
}

fn marker() -> &'static [u8] {
    b"UNIQUE-PLAINTEXT-MARKER-7f3a9c"
}

#[test]
fn fuse_vfs_exposes_distributed_stores_with_encryption_and_cow() {
    let mut env = TestEnv::new();
    env.create_instance("play", "1.21.11");

    let config_store = env.store("play", ComponentKind::Config);
    let mods_store = env.store("play", ComponentKind::Mods);
    let worlds_store = env.store("play", ComponentKind::Worlds);
    let logs_store = env.store("play", ComponentKind::Logs);
    let libraries_store = env.store("play", ComponentKind::Libraries);
    let metadata_store = env.store("play", ComponentKind::Metadata);

    env.storage
        .put_store_bytes(&env.keystore, &config_store, "old.toml", b"enabled = true\n")
        .unwrap();
    env.storage
        .put_store_bytes(&env.keystore, &worlds_store, "world1/level.dat", b"EXISTING-WORLD-DATA")
        .unwrap();

    let session = "fuse-session-0001";
    let mount = mount_instance(
        &env.paths,
        &env.registry,
        &env.keystore,
        "play",
        session,
        "auto",
    )
    .expect("mount_instance failed");
    assert_eq!(
        mount.mode(),
        "fuse",
        "FUSE mount did not succeed; warnings: {:?}",
        mount.warnings()
    );
    let game = mount.game_dir().to_path_buf();
    assert!(is_mounted_at(&game), "mount point not present in /proc/self/mounts");

    // Top-level layout contains all logical directories, hides .horizon.
    let top: Vec<String> = collect_paths(&game)
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
        .collect();
    for expected in [
        "mods", "config", "resourcepacks", "shaderpacks", "saves", "libraries", "assets",
        "natives", ".fabric", "fabric", "logs",
    ] {
        assert!(top.contains(&expected.to_string()), "missing logical mount {expected}: {top:?}");
    }
    assert!(!top.contains(&".horizon".to_string()));
    let mods_entries: Vec<String> = fs::read_dir(game.join("mods"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert!(!mods_entries.contains(&".horizon".to_string()), "hidden metadata leaked: {mods_entries:?}");
    assert!(fs::metadata(game.join("mods/.horizon")).is_err());

    // Existing data is decrypted transparently.
    assert_eq!(
        fs::read_to_string(game.join("config/old.toml")).unwrap(),
        "enabled = true\n"
    );
    assert_eq!(
        fs::read(game.join("saves/world1/level.dat")).unwrap(),
        b"EXISTING-WORLD-DATA"
    );

    // Writes land in the independent backing store for that top-level dir.
    fs::write(game.join("mods/newmod.jar"), b"mod-jar-bytes").unwrap();
    assert_eq!(fs::read(mods_store.path.join("newmod.jar")).unwrap(), b"mod-jar-bytes");
    assert!(!config_store.path.join("newmod.jar").exists());

    // mkdir / rename / unlink / rmdir.
    fs::create_dir(game.join("config/sub")).unwrap();
    fs::write(game.join("config/sub/a.txt"), b"alpha").unwrap();
    fs::rename(game.join("config/sub/a.txt"), game.join("config/sub/b.txt")).unwrap();
    assert_eq!(fs::read(config_store.path.join("sub/b.txt")).unwrap(), b"alpha");
    assert!(!config_store.path.join("sub/a.txt").exists());

    // Rename across different backing stores must fail like EXDEV.
    let exdev = fs::rename(game.join("config/sub/b.txt"), game.join("mods/b.txt")).unwrap_err();
    assert_eq!(exdev.raw_os_error(), Some(libc::EXDEV), "cross-store rename: {exdev}");
    assert!(config_store.path.join("sub/b.txt").exists());

    fs::remove_file(game.join("mods/newmod.jar")).unwrap();
    assert!(!mods_store.path.join("newmod.jar").exists());
    // rmdir on a non-empty directory must fail, then succeed after its file is removed.
    let not_empty = fs::remove_dir(game.join("config/sub")).unwrap_err();
    assert_eq!(not_empty.raw_os_error(), Some(libc::ENOTEMPTY));
    fs::remove_file(game.join("config/sub/b.txt")).unwrap();
    fs::remove_dir(game.join("config/sub")).unwrap();
    assert!(!config_store.path.join("sub").exists());

    // Large file with random access, stored encrypted (HENC) in the worlds store.
    let big = 3 * 1024 * 1024 + 123;
    let mut data = make_pattern(big, 0x1234_5678);
    for i in (0..big).step_by(64 * 1024) {
        let m = marker();
        let end = (i + m.len()).min(big);
        data[i..end].copy_from_slice(&m[..end - i]);
    }
    let region_rel = "world1/region/r.0.0.mca";
    fs::create_dir_all(game.join("saves/world1/region")).unwrap();
    {
        let mut f = fs::File::create(game.join("saves").join(region_rel)).unwrap();
        f.write_all(&data).unwrap();
        f.sync_all().unwrap();
    }
    assert_eq!(fs::metadata(game.join("saves").join(region_rel)).unwrap().len(), big as u64);
    let raw_region = fs::read(worlds_store.path.join(region_rel)).unwrap();
    assert!(raw_region.starts_with(b"HENC1"));
    assert!(
        !raw_region.windows(marker().len()).any(|w| w == marker()),
        "plaintext marker leaked into encrypted world file"
    );
    assert_eq!(fs::read(game.join("saves").join(region_rel)).unwrap(), data, "large file roundtrip mismatch");

    // Random access write in the middle.
    let patch = b"PATCHED-REGION-HEADER-BYTES";
    let off = 1_500_000u64;
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(game.join("saves").join(region_rel))
            .unwrap();
        f.seek(SeekFrom::Start(off)).unwrap();
        f.write_all(patch).unwrap();
        f.sync_all().unwrap();
        f.seek(SeekFrom::Start(off)).unwrap();
        let mut back = vec![0u8; patch.len()];
        f.read_exact(&mut back).unwrap();
        assert_eq!(&back, patch);
    }
    data[off as usize..off as usize + patch.len()].copy_from_slice(patch);
    assert_eq!(fs::read(game.join("saves").join(region_rel)).unwrap(), data);
    assert_eq!(fs::metadata(game.join("saves").join(region_rel)).unwrap().len(), big as u64);

    // Truncate (setattr size) through FUSE.
    let small_rel = "world1/level.dat";
    let f = fs::OpenOptions::new().write(true).open(game.join("saves").join(small_rel)).unwrap();
    f.set_len(8).unwrap();
    drop(f);
    assert_eq!(fs::read(game.join("saves").join(small_rel)).unwrap(), b"EXISTING");

    // Copy-on-write for libraries: writing a hard-linked library file breaks the
    // link and leaves the shared object and other instances untouched.
    let obj_data = b"POOL-LIBRARY-OBJECT".to_vec();
    let (hash, _, _) = env.storage.objects().put_bytes(&obj_data).unwrap();
    let lib_rel = "com/example/cool/1.0/cool-1.0.jar";
    let lib_path = libraries_store.path.join(lib_rel);
    let linked = env.storage.objects().materialize(&hash, &lib_path, true).unwrap();
    assert!(linked, "expected hard link support in test filesystem");
    assert_eq!(fs::metadata(&lib_path).unwrap().nlink(), 2);
    fs::write(game.join("libraries").join(lib_rel), b"GAME-MODIFIED-LIBRARY").unwrap();
    assert_eq!(fs::read(&lib_path).unwrap(), b"GAME-MODIFIED-LIBRARY");
    assert_eq!(fs::metadata(&lib_path).unwrap().nlink(), 1);
    assert_eq!(fs::read(env.storage.objects().object_path(&hash).unwrap()).unwrap(), obj_data);

    // Writes under logs/ are detected and reported as observed game/mod logs.
    fs::write(game.join("logs/latest.log"), b"[12:00:00] [main/INFO]: hello\n").unwrap();
    let raw_log = fs::read(logs_store.path.join("observed/latest.log")).unwrap();
    assert!(raw_log.starts_with(b"HENC1"), "observed log must be encrypted at rest");
    assert_eq!(
        fs::read(game.join("logs/latest.log")).unwrap(),
        b"[12:00:00] [main/INFO]: hello\n"
    );
    let events = fs::read_to_string(logs_store.path.join(".horizon/observed-events.jsonl")).unwrap();
    assert!(events.contains("logs/latest.log"), "observed event not recorded: {events}");

    // Generic root files and unknown top-level dirs go to metadata/root.
    fs::write(game.join("options.txt"), b"fov:90\n").unwrap();
    assert_eq!(fs::read(metadata_store.path.join("root/options.txt")).unwrap(), b"fov:90\n");
    fs::create_dir(game.join("screenshots")).unwrap();
    fs::write(game.join("screenshots/shot.png"), b"png").unwrap();
    assert_eq!(fs::read(metadata_store.path.join("root/screenshots/shot.png")).unwrap(), b"png");

    // Symlinks are supported inside the VFS namespace.
    fs::write(game.join("mods/target.txt"), b"target-content").unwrap();
    std::os::unix::fs::symlink("../mods/target.txt", game.join("config/via-link.txt")).unwrap();
    assert!(fs::symlink_metadata(game.join("config/via-link.txt")).unwrap().file_type().is_symlink());
    assert_eq!(fs::read(game.join("config/via-link.txt")).unwrap(), b"target-content");

    // Advisory locks work on FUSE files (kernel-local locking).
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(game.join("config/locktest.txt"))
        .unwrap();
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0, "flock failed on VFS file: {}", std::io::Error::last_os_error());
    unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };

    // Finish: unmount, refresh manifests and verify every store.
    let notes = mount.finish(&env.paths, &env.storage, &env.registry).unwrap();
    assert!(notes.is_empty(), "unexpected notes: {notes:?}");
    assert!(!is_mounted_at(&game), "mount still active after finish");
    assert!(find_mount_info(&env.paths, session).is_none());
    for s in env.stores_of("play") {
        let rep = verify_store(&s.path);
        assert!(rep.ok, "store {} ({}) failed verification after finish: {:?}", s.kind, s.id, rep);
    }
    let report = env.storage.verify_all(&env.registry, &env.keystore).unwrap();
    assert!(report.all_ok, "{:?}", report.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());
}

#[test]
fn compatibility_mode_is_reported_and_synchronizes_private_stores() {
    let mut env = TestEnv::new();
    env.create_instance("compat", "1.21.11");
    let mods_store = env.store("compat", ComponentKind::Mods);
    let worlds_store = env.store("compat", ComponentKind::Worlds);
    let config_store = env.store("compat", ComponentKind::Config);
    let logs_store = env.store("compat", ComponentKind::Logs);
    let metadata_store = env.store("compat", ComponentKind::Metadata);

    env.storage
        .put_store_bytes(&env.keystore, &config_store, "settings.toml", b"x = 1\n")
        .unwrap();
    env.storage
        .put_store_bytes(&env.keystore, &worlds_store, "world1/level.dat", b"OLD-WORLD")
        .unwrap();
    env.storage
        .put_store_bytes(&env.keystore, &worlds_store, "world1/extra.dat", b"REMOVE-ME")
        .unwrap();
    env.storage
        .put_store_bytes(&env.keystore, &metadata_store, "root/options.txt", b"old-options")
        .unwrap();

    let session = "compat-session-0001";
    let mount = mount_instance(
        &env.paths,
        &env.registry,
        &env.keystore,
        "compat",
        session,
        "compat",
    )
    .unwrap();
    assert_eq!(mount.mode(), "compat");
    assert!(!mount.warnings().is_empty(), "compat mode must be reported");
    assert!(mount.warnings().iter().any(|w| w.to_lowercase().contains("compat")));
    let game = mount.game_dir().to_path_buf();

    // Plain stores are symlinks to the real independent stores.
    let mods_meta = fs::symlink_metadata(game.join("mods")).unwrap();
    assert!(mods_meta.file_type().is_symlink());
    assert_eq!(fs::canonicalize(game.join("mods")).unwrap(), fs::canonicalize(&mods_store.path).unwrap());
    let saves_meta = fs::symlink_metadata(game.join("saves")).unwrap();
    assert!(saves_meta.is_dir() && !saves_meta.file_type().is_symlink());
    assert_eq!(fs::read(game.join("saves/world1/level.dat")).unwrap(), b"OLD-WORLD");
    assert_eq!(fs::read_to_string(game.join("config/settings.toml")).unwrap(), "x = 1\n");
    assert_eq!(fs::read(game.join("options.txt")).unwrap(), b"old-options");

    // Changes in plain stores are immediate; encrypted ones are staged.
    fs::write(game.join("mods/added.jar"), b"added-mod").unwrap();
    assert_eq!(fs::read(mods_store.path.join("added.jar")).unwrap(), b"added-mod");
    fs::write(game.join("saves/world1/level.dat"), b"NEW-WORLD").unwrap();
    fs::remove_file(game.join("saves/world1/extra.dat")).unwrap();
    fs::create_dir_all(game.join("saves/world2")).unwrap();
    fs::write(game.join("saves/world2/level.dat"), b"WORLD2").unwrap();
    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &worlds_store, "world1/level.dat").unwrap(),
        b"OLD-WORLD",
        "staged world changes must not touch store before finish"
    );
    fs::write(game.join("logs/latest.log"), b"staged game log").unwrap();
    assert!(!logs_store.path.join("observed/latest.log").exists());
    fs::write(game.join("options.txt"), b"new-options").unwrap();
    fs::create_dir_all(game.join("screenshots")).unwrap();
    fs::write(game.join("screenshots/shot.png"), b"png-bytes").unwrap();

    // Unchanged config write through symlink goes straight to store.
    fs::write(game.join("config/new.toml"), b"y = 2\n").unwrap();
    assert_eq!(fs::read(config_store.path.join("new.toml")).unwrap(), b"y = 2\n");

    let notes = mount.finish(&env.paths, &env.storage, &env.registry).unwrap();
    assert!(notes.iter().any(|n| n.contains("compat sync")), "notes: {notes:?}");
    assert!(notes.iter().any(|n| n.contains("latest.log")), "observed logs must be reported: {notes:?}");
    assert!(!game.exists(), "staging directory should be removed after sync");

    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &worlds_store, "world1/level.dat").unwrap(),
        b"NEW-WORLD"
    );
    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &worlds_store, "world2/level.dat").unwrap(),
        b"WORLD2"
    );
    assert!(!worlds_store.path.join("world1/extra.dat").exists(), "removed world file must be deleted from store");
    let raw_world = fs::read(worlds_store.path.join("world1/level.dat")).unwrap();
    assert!(raw_world.starts_with(b"HENC1"));
    assert!(!raw_world.windows(9).any(|w| w == b"NEW-WORLD"));
    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &logs_store, "observed/latest.log").unwrap(),
        b"staged game log"
    );
    let events = fs::read_to_string(logs_store.path.join(".horizon/observed-events.jsonl")).unwrap();
    assert!(events.contains("latest.log"));
    assert_eq!(fs::read(metadata_store.path.join("root/options.txt")).unwrap(), b"new-options");
    assert_eq!(fs::read(metadata_store.path.join("root/screenshots/shot.png")).unwrap(), b"png-bytes");
    assert_eq!(fs::read(mods_store.path.join("added.jar")).unwrap(), b"added-mod");

    let report = env.storage.verify_all(&env.registry, &env.keystore).unwrap();
    assert!(report.all_ok, "{:?}", report.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());
    assert!(find_mount_info(&env.paths, session).is_none());

    // Crash recovery: leave a prepared compatibility workspace without finish().
    let session2 = "compat-session-0002";
    let mount2 = mount_instance(
        &env.paths,
        &env.registry,
        &env.keystore,
        "compat",
        session2,
        "compat",
    )
    .unwrap();
    let game2 = mount2.game_dir().to_path_buf();
    fs::create_dir_all(game2.join("saves/world3")).unwrap();
    fs::write(game2.join("saves/world3/level.dat"), b"RECOVERED-WORLD").unwrap();
    drop(mount2); // simulate supervisor crash: no finish()
    assert!(game2.join(".horizon-compat.json").is_file());
    assert!(!find_orphan_staging(&env.paths).unwrap().is_empty());
    let notes = recover_stale_mount(
        &env.paths,
        &env.registry,
        &env.keystore,
        &env.storage,
        "compat",
    )
    .unwrap();
    assert!(notes.iter().any(|n| n.contains("recovered compatibility workspace")), "{notes:?}");
    assert!(!game2.exists());
    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &worlds_store, "world3/level.dat").unwrap(),
        b"RECOVERED-WORLD"
    );
    assert!(find_orphan_staging(&env.paths).unwrap().is_empty());
    assert!(find_mount_info(&env.paths, session2).is_none());
    let report = env.storage.verify_all(&env.registry, &env.keystore).unwrap();
    assert!(report.all_ok, "{:?}", report.stores.iter().filter(|s| !s.ok).collect::<Vec<_>>());
}

#[test]
fn fuse_read_only_library_instances_do_not_share_mutables() {
    // Two instances, each with its own libraries store, sharing one object via
    // hard links; a write through instance A's VFS must never affect B.
    let mut env = TestEnv::new();
    env.create_instance("a", "1.21.11");
    env.create_instance("b", "1.21.11");
    let libs_a = env.store("a", ComponentKind::Libraries);
    let libs_b = env.store("b", ComponentKind::Libraries);
    let (hash, _, _) = env.storage.objects().put_bytes(b"SHARED-OBJECT").unwrap();
    let rel = "shared/obj.jar";
    env.storage.objects().materialize(&hash, &libs_a.path.join(rel), true).unwrap();
    env.storage.objects().materialize(&hash, &libs_b.path.join(rel), true).unwrap();

    let mount = mount_instance(&env.paths, &env.registry, &env.keystore, "a", "fuse-inst-0002", "auto").unwrap();
    assert_eq!(mount.mode(), "fuse", "warnings: {:?}", mount.warnings());
    fs::write(mount.game_dir().join("libraries").join(rel), b"CHANGED-BY-A").unwrap();
    assert_eq!(fs::read(libs_a.path.join(rel)).unwrap(), b"CHANGED-BY-A");
    assert_eq!(fs::read(libs_b.path.join(rel)).unwrap(), b"SHARED-OBJECT");
    assert_eq!(
        fs::read(env.storage.objects().object_path(&hash).unwrap()).unwrap(),
        b"SHARED-OBJECT"
    );
    let _ = mount.finish(&env.paths, &env.storage, &env.registry).unwrap();
    let _ = Path::new(".");
}

#[test]
fn rename_over_previously_missing_target_is_immediately_visible() {
    // Reproduces Java ZipFileSystem/Fabric behaviour: stat a missing path (negative
    // dentry), then atomically rename another file over it and immediately stat it again.
    let mut env = TestEnv::new();
    env.create_instance("neg", "1.21.11");
    let mount = mount_instance(&env.paths, &env.registry, &env.keystore, "neg", "fuse-neg-0001", "fuse").unwrap();
    assert_eq!(mount.mode(), "fuse", "warnings: {:?}", mount.warnings());
    let game = mount.game_dir().to_path_buf();
    // 1. Lookup a missing path (creates a negative dentry in the kernel).
    let target = game.join("config/zipfstmp-target.tmp");
    assert!(fs::metadata(&target).is_err());
    // 2. Rename an existing file over the previously missing target.
    let src = game.join("config/zipfstmp-source.tmp");
    fs::write(&src, b"zip-bytes").unwrap();
    fs::rename(&src, &target).unwrap();
    // 3. The target must be visible immediately (no stale negative dentry).
    let meta = fs::metadata(&target).expect("renamed target is not visible right after rename (stale negative dentry)");
    assert_eq!(meta.len(), 9);
    assert_eq!(fs::read(&target).unwrap(), b"zip-bytes");
    // Same pattern with a file that was created, deleted, then replaced by rename.
    let target2 = game.join("config/replace-me.tmp");
    fs::write(&target2, b"old").unwrap();
    fs::remove_file(&target2).unwrap();
    assert!(fs::metadata(&target2).is_err());
    let src2 = game.join("config/source2.tmp");
    fs::write(&src2, b"new-content").unwrap();
    fs::rename(&src2, &target2).unwrap();
    assert_eq!(fs::read(&target2).unwrap(), b"new-content");
    // Recursive rename within a directory that also has to keep working.
    fs::create_dir_all(game.join("config/dir1/dir2")).unwrap();
    fs::write(game.join("config/dir1/dir2/f.txt"), b"nested").unwrap();
    fs::rename(game.join("config/dir1"), game.join("config/dir1-renamed")).unwrap();
    assert_eq!(fs::read(game.join("config/dir1-renamed/dir2/f.txt")).unwrap(), b"nested");
    let _ = mount.finish(&env.paths, &env.storage, &env.registry).unwrap();
}


#[test]
fn fuse_encrypted_open_truncate_rewrite_preserves_new_content() {
    // Regression: rewriting an encrypted world file with O_TRUNC through the
    // FUSE mount left it empty (0 bytes) whenever the new content was not
    // longer than the old one. The kernel sends OPEN before SETATTR(size=0)
    // for O_TRUNC; the open handle kept the stale HENC header length and thus
    // never rewrote the on-disk header (already truncated to 0). This made
    // Minecraft stats/advancements JSON files come out empty.
    let mut env = TestEnv::new();
    env.create_instance("play", "1.21.11");
    let worlds_store = env.store("play", ComponentKind::Worlds);
    env.storage
        .put_store_bytes(&env.keystore, &worlds_store, "world1/stats.json", &vec![b'A'; 399])
        .unwrap();
    let mount = mount_instance(&env.paths, &env.registry, &env.keystore, "play", "fuse-trunc-0001", "auto")
        .expect("mount_instance failed");
    assert_eq!(mount.mode(), "fuse", "warnings: {:?}", mount.warnings());
    let game = mount.game_dir().to_path_buf();
    let path = game.join("saves/world1/stats.json");

    // 1) open(O_WRONLY|O_CREAT|O_TRUNC) + shorter write on an existing file.
    {
        let mut f = fs::OpenOptions::new().write(true).truncate(true).open(&path).unwrap();
        f.write_all(b"0123456789").unwrap();
        f.sync_all().unwrap();
    }
    assert_eq!(fs::read(&path).unwrap(), b"0123456789", "truncate+shorter rewrite must persist");

    // 2) same-length rewrite via fs::write (truncate + write).
    let same = vec![b'B'; 10];
    fs::write(&path, &same).unwrap();
    assert_eq!(fs::read(&path).unwrap(), same, "same-length rewrite must persist");

    // 3) alternating grow/shrink/same-size rewrites (the Minecraft save pattern).
    for (i, len) in [399usize, 1, 361, 361, 10, 40000, 7, 7].iter().enumerate() {
        let data = make_pattern(*len, i as u64 + 7);
        fs::write(&path, &data).unwrap();
        let got = fs::read(&path).unwrap();
        assert_eq!(got.len(), *len, "rewrite {i} to {len} bytes produced {} bytes", got.len());
        assert_eq!(got, data, "rewrite {i} content mismatch");
    }

    // 4) handle A open while handle B truncates the same file; then write via A.
    let final_data = b"final-payload-through-open-handle";
    {
        let mut a = fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
        {
            let mut b = fs::OpenOptions::new().write(true).truncate(true).open(&path).unwrap();
            b.write_all(b"temporary content by handle B").unwrap();
            b.sync_all().unwrap();
        }
        a.write_all(final_data).unwrap();
        a.sync_all().unwrap();
    }
    assert_eq!(fs::read(&path).unwrap(), final_data, "write through pre-existing handle must persist");

    // Finish the session, verify store manifest and encrypted backing content.
    let notes = mount.finish(&env.paths, &env.storage, &env.registry).unwrap();
    assert!(notes.iter().all(|n| !n.contains("failed")), "finish notes: {notes:?}");
    let rep = verify_store(&worlds_store.path);
    assert!(rep.ok, "store verification failed: {rep:?}");
    assert_eq!(
        env.storage.read_store_bytes(&env.keystore, &worlds_store, "world1/stats.json").unwrap(),
        final_data
    );
    let raw = fs::read(worlds_store.path.join("world1/stats.json")).unwrap();
    assert!(!raw.windows(final_data.len()).any(|w| w == final_data), "plaintext leaked into store");
}
