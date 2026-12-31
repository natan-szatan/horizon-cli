# A0 – Environment & Architecture Audit

Date: 2026-12-31 (system clock). Host: `nobara-pc`.

## 1. Operating system and hardware

| Item | Result |
|---|---|
| Distribution | Nobara Linux 44 (`ID=nobara`, `ID_LIKE="rhel centos fedora"`, based on Fedora 44) |
| Kernel | `7.3.8-201.nobara.fc44.x86_64` |
| Architecture | x86_64 |
| CPU | 4 logical cores |
| Memory | 15 GiB RAM (≈9 GiB available during audit), 16 GiB swap + zram |
| Desktop session | `DISPLAY=:0`, `WAYLAND_DISPLAY=wayland-1`, `XDG_RUNTIME_DIR=/run/user/1000` |

### Filesystems

| Mount | FS | Size | Free | Notes |
|---|---|---|---|---|
| `/` (and `/home`) | btrfs | 108 GiB | 24 GiB | project build target placed in `/home/natan/.cache/horizon-target` |
| `/run/media/natan/PENDRIVE` | exfat | 59 GiB | 59 GiB | project working directory; exFAT has no Unix permissions, hard links or symlinks |
| `/tmp` | tmpfs | 7.8 GiB | 7.6 GiB | RAM-backed; used by tests for temp dirs (supports hard links) |

Because the working directory is on exFAT, build output is redirected with
`CARGO_TARGET_DIR=/home/natan/.cache/horizon-target`; all project sources live
on the pendrive. Tests create their temporary data under `/tmp` (tmpfs) so hard
link, permission and symlink semantics match a normal Linux filesystem.

## 2. Tooling

Installed during A0 (user-local, no root):
- **Rust 1.101.0** (`rustc`, `cargo`, `clippy`, `rustfmt`) via `rustup` into `~/.cargo` (minimal profile).

Already present:
- `gcc`, `cc`, `pkg-config`, `make`, `cmake`, `python3`, `git`, `curl`, `wget`, `zstd`
- `fusermount3`, `fusermount`, `/dev/fuse` (`crw-rw-rw-`), `libfuse3.so.4` runtime
- `systemctl` (user manager running), `secret-tool` + Secret Service (`org.freedesktop.secrets`, implemented by `ksecretd`)
- `flatpak` 1.18.0, `rpm` 6.0.2 / `rpmbuild`, `ar`, `tar`, `xz`, `gzip`, `desktop-file-validate`, `rpm2cpio`, `cpio`

Missing at audit time (relevant to later stages):
- system Java (`java`/`javac`) – HORIZON downloads its own JRE into the instance `runtime` store (A4)
- `sqlite3` CLI – not needed, SQLite is bundled via `rusqlite`
- FUSE3 development headers (`/usr/include/fuse3`) – not needed: `fuser` is built with `default-features = false` (pure-Rust session + `fusermount3`)
- `dpkg-deb`, `appimagetool`, `flatpak-builder` – packaging stage (A14) will either produce DEB via `ar`+`tar`, or document/install build tools
- `clang`

Other checks:
- `unshare -Ur true` succeeds (unprivileged user namespaces enabled).
- `systemctl --user is-system-running` → `running`; `Linger=no` for user `natan` (relevant for detached supervisor: we use a detached daemon in a new session and optionally transient `systemd-run --user` units while the user manager lives).
- `sudo -n true` succeeds (NOPASSWD), but no system package was installed in A0. Rule: no system dependency is installed without checking first.
- Working directory `/run/media/natan/PENDRIVE/horizon_CRY` was **empty** at audit time – no existing user files were removed or modified.

## 3. Network and upstream API reconnaissance

| Endpoint | Result |
|---|---|
| `https://static.rust-lang.org/dist/channel-rust-stable.toml` | HTTP 200 |
| `https://crates.io/api/v1/crates/serde` | 403 without User-Agent, 200 with User-Agent (cargo sends one) |
| `https://static.crates.io/...` | HTTP 200 |
| `https://piston-meta.mojang.com/mc/game/version_manifest_v2.json` | HTTP 200 |
| `https://meta.fabricmc.net/v2/versions/loader` | HTTP 200 (255 loader entries) |
| `https://meta.fabricmc.net/v2/versions/loader/26.4.1` | HTTP 200 (255 loaders for 26.4.1) |
| `https://meta.fabricmc.net/v2/versions/loader/1.21.11` | HTTP 200 (255 loaders) |
| `https://meta.fabricmc.net/v2/versions/loader/26.4.1/0.20.1/profile/json` | HTTP 200, 7 libraries, mainClass `net.fabricmc.loader.impl.launch.knot.KnotClient` |
| `https://api.modrinth.com/v2/project/fabric-api` | HTTP 200 |
| `https://api.adoptium.net/v3/assets/latest/21/hotspot?...&image_type=jre...` | HTTP 200, JRE package with SHA-256 and size |
| GitHub releases (AppImage tooling) | HTTP 200 |

Manifest facts captured for fixtures/tests:
- Latest release at audit time: **26.4.1** (release 2026-12-17). 936 versions in manifest (release, snapshot, old_beta, old_alpha).
- 26.4.1 requires `javaVersion.majorVersion = 25`, `assets = "36"`, asset index total size ≈ 485 MB, 115 libraries (61 with `rules`), no legacy `natives` map (LWJGL natives are normal classifier libraries).
- Legacy versions (e.g. 1.16.5) use the older `natives`/`classifiers` model – both models must be supported.
- Fabric loader 0.20.1 is the latest stable loader for both 26.4.1 and 1.21.11.
- Microsoft OAuth requires an operator-supplied public client id; none was found in the environment and none is hard-coded.

## 4. A0 prototype: proven results

Implemented as real workspace crates (`core`, `crypto`, `registry`, `storage`, `filesystem`) and verified by integration tests:

- `tests/storage/distributed_instance.rs` (4 tests):
  - one instance = 12 independent stores, each in a different base root, no per-instance parent directory, 24 unique store IDs for two instances;
  - worlds/logs/backups stores encrypted by default with distinct keys per store; plaintext never reaches disk;
  - content-addressed object pool + hard-link materialization + copy-on-write isolation between instances;
  - relocation with verification, atomic registry switch, journal rollback;
  - tamper detection via manifest hashes; registry rebuild from store manifests after simulated registry loss.
- `tests/storage/vfs.rs` (3 tests):
  - real FUSE3 mount (`fuser` pure-Rust session) mapped to 12 independent stores;
  - transparent HENC encryption for `saves/`, 3 MiB random-access file, middle-patch, truncate;
  - copy-on-write on `libraries/` without touching the shared object or another instance;
  - `.horizon` metadata hidden from the logical namespace;
  - `logs/` writes detected and recorded as observed game/mod logs;
  - generic root files mapped to `metadata/root/`; symlinks and flock work;
  - compatibility mode (explicit, reported): symlinked plain stores, decrypted staging for private stores, sync-back with removal detection, crash recovery from staged state.

All A0 tests passed (`cargo test --test distributed_instance --test vfs -- --test-threads=1`).

## 5. Conflicts and constraints identified

1. **exFAT working directory** – no hard links/symlinks; cannot be used for FUSE/store tests directly. Tests run under `/tmp` (tmpfs); the project itself stays on the pendrive.
2. **No system Java** – solved by downloading a JRE per instance into the `runtime` store (A4). Java 25 is required for 26.x, Java 21 for 1.21.x; the launcher reads `javaVersion.majorVersion` from the version JSON.
3. **Linger=no** – a systemd user manager normally survives terminal close while the graphical session is alive; additionally the supervisor detaches into a new session (`setsid`) and redirects stdio, so closing the terminal or the CLI never sends SIGHUP to the game (A11).
4. **No FUSE dev headers** – pure-Rust `fuser` session avoids `libfuse` linkage.
5. **Decrypted worlds in compatibility mode** – when FUSE is unavailable, encrypted stores must be materialized to run unmodified Minecraft. HORIZON stages them in `$XDG_RUNTIME_DIR/horizon/staging/<session>` (tmpfs on this host), reports the mode loudly, warns if the runtime dir is persistent, and syncs back on exit (A3/A11).
6. **Real Microsoft login** – cannot be end-to-end executed without an operator-provided Azure public client id; the flow is implemented and tested against a local mock of the Microsoft endpoints.
7. **Mods writing logs** – cannot be universally prevented; HORIZON disables vanilla file logging through Log4j2 config and detects/report files created under the logical `logs/` directory.
