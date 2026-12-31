# HORIZON – Compatibility

## Minecraft versions

- Supports every version present in the official Mojang manifest v2 (release, snapshot,
  pre-release, old_beta, old_alpha) – 936 entries at audit time; latest releases 1.21.11
  (Java 21) and 26.4.1 (Java 25).
- Modern versions (rule-based libraries, native-classifier libraries on the classpath) and
  legacy versions (Mojang `natives` map + classifiers + `extract.exclude`, legacy
  `minecraftArguments` string) are both handled.
- Legacy asset indexes with `virtual` / `map_to_resources` are materialized into the assets
  store and `metadata/root/resources`.
- Java major version is taken from `javaVersion.majorVersion` (8 fallback for legacy);
  JREs are downloaded from Adoptium API v3 and verified by SHA-256. Instances can override
  Java with `instance set --java <path>` (checked with `java -version`).
- Platform rules: `os.name` (linux/windows/osx), `os.arch` (x86 vs x86_64/arm64), `os.version`
  regex, `features` (demo user, custom resolution, quick play); last matching rule wins.
- Unsupported/failed versions are never declared installed: install failures roll back
  instance creation and keep the previous instance state on migration failure.

## Fabric

- Fabric Meta API (`/v2/versions/loader`, `/v2/versions/loader/<mc>/<loader>/profile/json`).
- Loader selection: `latest` prefers the newest stable loader; explicit versions are
  validated against the compatible loader list for that Minecraft version. Versions
  without Fabric releases are rejected with an explicit error.
- Fabric profile + libraries are stored in the instance's `fabric` and `libraries` stores;
  libraries without SHA-1 in the profile (e.g. the loader jar) are downloaded and
  content-addressed by SHA-256.

## Virtual Filesystem

| Capability | FUSE mode | Compatibility mode |
|---|---|---|
| Independent stores exposed as one game dir | yes (per-path mapping) | plain stores symlinked |
| Transparent HENC encryption for `saves/` + observed logs | yes (chunk R/W) | staged decrypted in runtime dir, encrypted on finish |
| Copy-on-write `libraries/` + `assets/` | yes | symlink → store files already COW on write? compat writes go directly to store; pool links are read-only and `libraries` is not exposed read-only, see limitation below |
| `.horizon` hidden | yes | visible inside symlinked store dirs |
| `rename` across stores | EXDEV | EXDEV (real directories via symlinks) |
| Symlinks / flock | yes (kernel-local locks) | yes |
| Detected mode reporting | `mode=fuse` | `mode=compat` + warnings + HLOG records |
| Crash recovery | kernel unmounts FUSE on process exit | `.horizon-compat.json` + `vfs recover` / `process recover` |

Compatibility-mode notes:
- Plain stores are symlinked; game writes land directly in the correct independent store.
- Encrypted stores (`saves`, `logs`) and generic root files are copied/decrypted into
  `$XDG_RUNTIME_DIR/horizon/staging/<session>`, synchronized back at session end (changed /
  new / removed files), and the staging directory is removed. This is reported in CLI
  output, session metadata (`mode=compat`) and HLOG.
- If `$XDG_RUNTIME_DIR` is not tmpfs, an extra warning is emitted.
- Known limitation: in compatibility mode, writing to a hard-linked library file through
  the symlink does not break the link (FUSE mode does COW). Imports and installers never
  modify pool objects; this only affects a mod that mutates its own game libraries at
  runtime under compat mode. Documented in KNOWN_ISSUES.md.

## Representative mod compatibility suite (tests/compatibility)

Synthetic Fabric mod JARs (valid `fabric.mod.json`, resources, class stubs) verified
through the real mod manager, dependency checker and stores:
- config mod (`config/` store), resource-pack mod (`resourcepacks/`), shader mod
  (`shaderpacks/`), native-library mod (JAR with `.so`; store integrity), custom-file mod,
  dependency provider (`provides`) + consumer, conflict/breaks metadata, Fabric API
  dependency/module resolution, duplicate mod id and version constraint rejection,
  enable/disable (`.jar.disabled`), Modrinth search/install-with-deps/update-no-op,
  CurseForge search/files/install and opt-out error, 30-mod modpack import/export/re-import.

Real-world coverage added in A17 (see "Real modpacks" below): real Modrinth `.mrpack`
packs (9 / 27 client / 170 mods) imported, launched, played, saved, backed up, restored and
relaunched; mods writing files (configs, caches, map data, shader patches, self-updates)
and a real mod with bundled native Linux libraries (Simple Voice Chat: libopus/lame/rnnoise/
speex JNI libraries loaded from the mod JAR) were executed inside the client.

Not yet verified (honest gaps):
- Mods that write outside the game directory via absolute paths (e.g. into `$HOME`) bypass
  any user-space VFS in every mode; not exercised.
- Some mods/installers create symlinks inside the game dir; FUSE and compat handle
  creating/reading them, but symlinks are skipped in backups and compatibility sync
  reports symlinks created at workspace root as not persisted.
- Mods with their own auto-updaters can replace files in `mods/` at runtime (observed:
  FlashbackSettings replaced its JAR 1.2.0 with 1.2.2 and wrote `.autoupdate/state.json`);
  the file is stored correctly in the mods store, but HORIZON's mod registry still records
  the pre-update filename until re-import/`mod` refresh.

## Real-world validation (2026-12-31)

- Real install via official APIs: Minecraft **1.21.11** + Fabric Loader **0.20.1** +
  Eclipse Temurin JRE **21.0.13.1** (107 Mojang libraries, 31 MB client JAR, asset index
  `29` with 4593 objects ≈ 455 MB, 7 Fabric libraries); all 12 stores verified after
  install.
- Real launch through the FUSE VFS on the audit host (Nobara 44, KDE Plasma, Wayland):
  Fabric remapped the client JAR on first launch, Minecraft/LWJGL 3.3.3 initialised, the
  sound engine started, the resource manager reloaded vanilla assets and texture atlases
  were created (title screen reached); `options.txt` landed in the `metadata` store's
  root, no `latest.log`/`.log.gz` was created by the controlled Log4j2 configuration
  (`logs/observed` stayed empty), the QA token was redacted in HLOG, and graceful stop +
  `storage verify` succeeded.
- The real launch used a synthetic QA session token (not a real Microsoft login), so the
  client logged expected HTTP 401 profile/Realms errors; singleplayer/menu startup was
  unaffected.
- Not executed in a real client: Minecraft 26.x (Java 25 path), legacy native-map
  versions, other GPU vendors/distributions. Third-party mods: covered by the synthetic
  suite (A0–A15) and by the real modpack runs in A17 (below).

## Real modpacks (A17, 2026-12-31)

Environment: isolated `HORIZON_HOME` on tmpfs with large store roots (`mods`,
`resourcepacks`, `shaders`, `backups`) on a USB exFAT pendrive; Zulu JRE 21.0.13.1
(instance `--java` override; the launcher's Adoptium download was too slow on the audit
network); official Mojang 1.21.11 client + Fabric loader per pack; QA world generated by
the official Mojang 1.21.11 server (seed 4242424242). The game ran on an isolated Xephyr
854x480 virtual X display with Mesa llvmpipe software OpenGL (4 CPU threads) so the test
did not touch the user's active Wayland desktop; input via XTest, screenshots/video via
ffmpeg x11grab, saves verified from exported worlds (stats JSON + playerdata NBT), clean
quit via "Save and Quit to Title" (fps, adrenaline) or window close (vanilla-finest,
modded pause menu) with exit code 0. Authentication used the synthetic QA session with
the offline UUID of "HorizonDev" (no real Microsoft login; HTTP 401 profile/Realms errors
are expected in logs). Real GPU/Wayland interactive gameplay with modpacks was not run.

| Pack (Modrinth) | MC / Fabric | Mods | Packs / shaders | External + override verification | Gameplay (stats: play ticks / walk cm / jumps) | Backup → restore | Result |
|---|---|---|---|---|---|---|---|
| **FPS Modpack 2.9** (`fps`) | 1.21.11 / 0.18.4 | 9 | 0 / 0 (Iris present, no packs shipped) | 9/9 external SHA-1/SHA-512 OK; overrides 4/9 unchanged, 5 configs rewritten by mods (c2me, iris, sodium, sodium-extra, options.txt) | run1 380 / 1190 / 3 → run2 644 / 1566 / 6 → restored relaunch 651 / 2249 / 6; positions moved 18.8 → … blocks from spawn | 502 MB backup; restored instance world digest == run1; same-name restore (`--yes`) digest == run1 | **PASS** |
| **Adrenaline 26.7.0+mc1.21.11.fabric** (`adrenaline`) | 1.21.11 / 0.20.1 | 29 in index → 27 client mods (`krypton`, `vmp` are server-only, skipped) | 0 / 0 | 27/27 external OK (2 skipped by env); overrides 7/7 unchanged | run1 391 / 888 / 6 → run2 648 / 957 / 8 → restored relaunch 641 / 1201 / 8 | 534 MB backup; restored world digest == run1 | **PASS** (1 dependency false positive at import, fixed afterwards) |
| **Vanilla Finest 25.4.7_Creative** (`vanilla-finest`) | 1.21.11 / 0.19.5 | 170 | 92 resource packs (86 external + 6 override zips, incl. `§`-formatted names) / 3 shaders (1277 files after EuphoriaPatcher patched them) | 277 external: 276 OK, 1 replaced by the mod's own auto-updater (FlashbackSettings 1.2.0 → 1.2.2), 0 hash mismatches; overrides 203/210 unchanged (7 configs rewritten by mods); 0 dependency issues | run1 779 / 2824 / 1 → run2 1175 / 3384 / 2 → restored relaunch 1259 / 4505 / 1 | 1.24 GB backup; restored world digest == run1 | **PASS** |

For every pack: 12 independent stores, `storage verify` OK after import/run1/run2/restore/
relaunch, real FUSE operations verified while the game ran (read of mods/configs/encrypted
region files, mkdir, write+fsync, rename, unlink, nested dir) and re-verified on the next
mount and after restore, and the world files (stats JSON, advancements JSON, playerdata,
region files) saved correctly. Observed real mod file writes: 204 new config files and 45
new root files in `vanilla-finest` (Xaero minimap/world-map caches, ESM sound lists,
CrashAssistant state, headbrowser cache, C2ME compiled-class cache, FlashbackSettings
`.autoupdate`, `.horizon-quickplay.log`), EuphoriaPatcher created two patched shaderpack
directories (1268 files) inside the shaders store, and mods rewrote 5–7 config files in
place.

Extra native-library mod test (after the pack cycle, on `fps`): **Simple Voice Chat**
(`voicechat-fabric-1.21.11-2.6.28.jar`, Modrinth version `uaXPjKjo`, SHA-verified) was
installed on top of the pack; the client logged `Successfully initialized LAME/Opus/
RNNoise/Speex` and `/proc/<pid>/maps` showed all four mod-bundled JNI libraries mapped
(`libopus4j.so`, `liblame4j.so`, `librnnoise4j.so`, `libspeex4j.so`, extracted by the mod to
`/tmp`); LWJGL natives (`liblwjgl.so`, `libglfw.so`, `libopenal.so`, ...) were served from
the instance `natives/` directory through FUSE; gameplay and clean window-close save
succeeded (358 ticks / 494 cm / 5 jumps).

Bugs found and fixed during A17 (all with regression tests):
1. **HENC/FUSE `O_TRUNC` stale handle** – Linux sends `OPEN` before `SETATTR(size=0)`;
   the open encrypted handle kept the pre-truncate length, so a rewrite shorter than or
   equal to the old content did not update the on-disk header (already 0) and the file
   stayed empty. This produced 0-byte `stats/*.json` and `advancements/*.json` in
   Minecraft worlds. Fixed with `EncryptedFile::reload_header()` + refreshing open handles
   on truncate; tests `vfs::fuse_encrypted_open_truncate_rewrite_preserves_new_content`
   (fails without the fix) and `crypto_hlog::henc_reload_header_tracks_external_truncate`.
2. **Lenient `fabric.mod.json`** – real mods ship UTF-8 BOMs (`macos-input-fixes`) and raw
   newlines/tabs inside strings (`picturemode` and two more); the parser now strips the BOM
   and escapes raw control characters in strings; test `mods_compat::fabric_mod_json_with_utf8_bom_is_accepted`.
3. **Fabric version predicates** – `^` now implements Fabric `SAME_TO_NEXT_MAJOR`
   (`^0.18.1` accepts 0.19.5) and `~` `SAME_TO_NEXT_MINOR`; SemVer build metadata (`+...`)
   is ignored for precedence (`1.10.7+mc1.21.11` is not `<1.10.7-`); tests in
   `fabric_version_predicates_and_ordering`.
4. **Jar-in-jar dependencies** – nested `META-INF/jars/*.jar` ids and versions are reported
   as provided (`fabric-api` modules, `c2me-base`), and loader-bundled `mixinextras` is
   recognised; tests `jar_in_jar_nested_mod_ids_are_provided_by_outer_mod`,
   `fabric_builtin_mixinextras_satisfies_dependency`. (Instances imported before this fix
   keep old stored metadata; re-import/reinstall refreshes it.)
5. **Resource/shader pack file names** – the sanitizer stripped `§`, apostrophes and `!`
   (21 packs in Vanilla Finest were renamed, breaking pack references); names are now kept
   except path separators/control chars/leading dot; test
   `modpack_roundtrip::modpack_preserves_resource_and_shader_pack_file_names`.

## Operating systems & desktops

- Tested on the audit host: Nobara 44 (Fedora 44 family), kernel 7.3, x86_64, btrfs +
  exFAT, KDE Plasma, Wayland (`WAYLAND_DISPLAY=wayland-1`, `DISPLAY=:0`), systemd user
  manager running, Secret Service (`ksecretd`).
- Not executed in VMs for Fedora, Debian, Ubuntu, Arch or GNOME/X11/NVIDIA/AMD/Intel in
  this run; packaging targets those distributions and docs list dependencies. Treat those
  as untested until a CI matrix runs (KNOWN_ISSUES.md).
- No GTK/Qt linkage: the CLI links only libc/libgcc and optional system tools
  (`fusermount3`, `secret-tool`, `xdg-open`).

## Network API versions

- Mojang version manifest v2, Mojang version JSON and asset indexes (verified by SHA-1).
- Fabric Meta v2.
- Adoptium API v3 (Eclipse Temurin JRE).
- Modrinth API v2 (search, project versions, version lookup, SHA-1/SHA-512 verification).
- CurseForge API v1 (x-api-key, gameId 432, classId 6, Fabric modLoaderType 4); author
  opt-out files (null downloadUrl) refused.
- Microsoft OAuth2 consumers endpoints, Xbox Live, XSTS, Minecraft Services (profile,
  entitlements). Verified against a local mock and probed for real (reachability + real
  error responses, see `docs/AUTH.md`); a real Microsoft login requires the operator's
  Azure public client id (`horizon auth check`, `docs/AUTH.md`).
