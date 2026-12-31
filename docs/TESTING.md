# HORIZON – Testing

## How to run

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="$HOME/.cache/horizon-target"   # keep target off exFAT
./scripts/run-tests.sh
```

`scripts/run-tests.sh` builds `horizon-cli` (needed by the CLI E2E test) and runs
`cargo test --workspace -- --test-threads=1`. Tests use temp directories under `/tmp`
(tmpfs) so hard link/symlink/permission semantics match a normal Linux filesystem.
FUSE tests require `/dev/fuse` and `fusermount3`; they run real mounts.

## Suite map

| File | Covers |
|---|---|
| `tests/storage/distributed_instance.rs` | 12 independent stores per instance, no per-instance parent, distinct roots, 24 unique store IDs for 2 instances, per-store encryption keys, HENC plaintext-leak check, write isolation, object pool COW, relocation + journal rollback, tamper detection + verification, registry rebuild from store manifests |
| `tests/storage/vfs.rs` | Real FUSE mount: logical mapping, `.horizon` hiding, encrypted random-access world file (3 MiB), truncate, COW on libraries (two instances), observed logs detection, root fallback files, symlinks, flock, rename over previously missing target / negative dentry regression, recursive directory rename, unmount + manifest refresh, O_TRUNC rewrite on an open encrypted handle (shorter/same-length/grow/shrink, two open handles; A17 regression); compatibility mode symlink/staging sync, removal detection, crash recovery |
| `tests/security/crypto_hlog.rs` | HENC random access/holes/truncate/tamper/cross-file swap, `reload_header` after external truncate (A17 regression) + tampered header rejection, keystore wrap/rotate/tamper/wrong master key, HLOG roundtrip/rotation/wrong key/no plaintext on disk, corrupted block + damaged header resynchronisation, password mode (Argon2id) wrong password, redaction patterns, analysis rules, AI export consent + redaction + audit, Ed25519 |
| `tests/security/archive_security.rs` | Path validation (traversal, `.`, absolute, backslash, NUL, double slash, drive prefix), mrpack Zip Slip / absolute / protected paths / plain HTTP / missing hashes / unsupported loader / symlink entry / unexpected entry / bad format / not a zip, resource-pack & world symlink rejection, downloader hash mismatch (nothing stored) + HTTP policy, transaction rollback, stale lock reclaim, 0600 permissions |
| `tests/integration/licensing_update.rs` | License server + client HTTP flow: activation, device limits (2 devices), slot release by deactivation, validate/renew, wrong-device state copy rejection, tampered signature, offline grace expiry → online validate, stale state after deactivation → LicenseRequired, revocation, HTTPS enforcement, forged/expired claims; payment webhook HMAC/bad signature/idempotency/renewal/refund/unsupported event; signed update envelope verify/tamper/wrong key/channel/min_version, download+sha256, atomic apply + wrong hash refusal |
| `tests/integration/auth_flow.rs` | Full PKCE loopback login against mock Microsoft/Xbox/XSTS/Minecraft endpoints (challenge verified by mock, `http://localhost:<port>/callback` redirect), state mismatch, error callback, timeout, wrong code, PKCE mismatch, missing/invalid client id, client id validation + PKCE S256 + endpoint defaults, refresh chain, XUID extraction from XSTS `xid`, 404 profile ownership error, XSTS child-account error, entitlements 401 auth failure, token store encrypted fallback + 0600 + tamper detection + clear |
| `tests/integration/real_auth_probe.rs` (`#[ignore]`) | QA probe of the REAL Microsoft/Xbox/XSTS/Minecraft endpoints: reachability of all 7 endpoints, parsed real OAuth error from the token endpoint (no credentials), Xbox Live 401 for an invalid RPS ticket, Minecraft login 401 for a garbage identity token, profile 401 without bearer token. Not a real login. |
| `tests/integration/real_env_seed.rs` (`#[ignore]`) | QA helper seeding a synthetic (non-production) session for real client launches; uses the offline UUID of "HorizonDev" so the vanilla client's `isSingleplayerOwner` check matches (a UUID resolving to another Mojang profile makes vanilla 1.21.11 hang on "Saving world") |
| `tests/integration/mock_install.rs` | Mock Mojang + Fabric + Adoptium install: platform rules (Windows/arm64 libs never fetched), libraries, client jar, assets objects, virtual + map_to_resources, legacy native jar extraction/excludes, Fabric profile in fabric store, JRE download + `java -version` validation + reuse, launch plan/command args/classpath/redaction, custom JVM args, error paths (unknown MC, unsupported loader, unknown Fabric loader), malicious native jar traversal rejection |
| `tests/integration/modpack_roundtrip.rs` | `.mrpack` import with external files, client-unsupported skip, overrides precedence, mods/config/resourcepacks/shaders/encrypted worlds/metadata placement, dependency check, store verification, resource/shader pack file-name preservation for formatting symbols and punctuation (A17 real-modpack fix), export content + no private leaks + `overrides/` layout, re-import, clone (new stores/keys, re-encrypted worlds, HLOG re-key, mod ids), backup (HENC) + restore (HLOG re-key, profile, launch plan), replace-existing confirm/atomicity, source untouched |
| `tests/integration/cli_e2e.rs` | Real `horizon` binary: config, license activate/status/deactivate + exit code 3 gate, instance create (mock install), auth status, `auth check --offline` (missing/invalid/valid operator client id, public value only, no token leakage), dry-run redaction, detached FUSE launch, VFS writes encrypted + observed logs + metadata root, process list/status, live attach `--from-start` with token redaction, HLOG file encryption, logs list/analyze/export/decode/redact, AI export denied without consent + redacted + audited, graceful stop, FUSE mount runs in a private user+mount namespace (supervisor log "private mount namespace: active", host `game_dir` not mounted and its directory empty while the game runs, game read-backs through its private VFS view, `xdg-open` shim translating merged-VFS folder arguments to the physical stores + passing URLs through), compatibility launch + sync back, supervisor SIGKILL → orphaned → verified stop + mount teardown, status/doctor/vfs, update check fails closed |
| `tests/compatibility/mods_compat.rs` | Version predicates/ordering incl. Fabric Loader `^` (SAME_TO_NEXT_MAJOR, `^0.18.1` accepts `0.19.5`) and `~` (SAME_TO_NEXT_MINOR) semantics, representative mod set & dependency/conflict/duplicate/MC-loader constraint checks, lenient `fabric.mod.json` parsing (UTF-8 BOM + raw newlines/tabs in strings, A17 real-mod fixes), jar-in-jar nested mod ids and per-module versions reported as provided (Fabric API / c2me / mixinextras), enable/disable, Modrinth search/install-with-deps/update/duplicate behaviour, CurseForge API/mock install/opt-out/missing key, 30-mod modpack import/export/re-import |
| `crates/*` unit tests | crypto HENC header tag internal test |

## A0 prototype results (2026-12-31)

`cargo test --test distributed_instance --test vfs -- --test-threads=1` → 4 + 3 tests passed,
including a real FUSE3 mount (`fuse.horizon` in `/proc/self/mounts`) with transparent world
encryption and COW.

## Security test checklist from the specification

| Requirement | Test |
|---|---|
| Zip Slip | `archive_security::mrpack_rejects_zip_slip...`, `resource_pack...` |
| Path Traversal | `relative_path_validation...`, mrpack index/override tests, native extraction test |
| Symlink attacks | mrpack symlink entry, pack symlink entry, world import symlink, pack directory symlink |
| Race conditions / locking | registry logical locks, flock on FUSE file, transaction serialization (WAL + IMMEDIATE) |
| Manifest tampering | `storage` tamper test, HENC/HLOG tamper tests, updater payload tamper, license token tamper |
| Library substitution | downloader hash mismatch test (sha1/sha512/sha256), update binary sha256 mismatch, object pool integrity in storage tests |
| Invalid signature | Ed25519 test, license tamper, update signature tamper/wrong key |
| Invalid token | state mismatch, PKCE mismatch, wrong code, expired/forged license claims, tampered encrypted token file |
| Key loss | wrong master key fails unwrap, wrong HENC/HLOG key fails authentication, missing old logs key during HLOG re-key warns and skips |
| Interrupted transaction | registry rollback, relocation journal rollback, crash recovery of compatibility workspace, orphaned supervisor session |

## Latest full run

`./scripts/run-tests.sh` on 2026-12-31 (after A16/A17): **43 passed, 0 failed, 2 ignored**
(ignored: QA helper `real_env_seed` and network probe `real_auth_probe`, the latter run
explicitly with `--ignored` → 1 passed against the real Microsoft/Xbox/Minecraft
endpoints). Per binary: `horizon-crypto` unit + `tests/henc.rs` 2, `archive_security` 6,
`auth_flow` 4, `cli_e2e` 1, `crypto_hlog` 8, `distributed_instance` 4,
`licensing_update` 3, `mock_install` 2, `modpack_roundtrip` 2, `mods_compat` 6, `vfs` 5.
New tests added in A16/A17 (7): `auth_flow::client_id_validation_and_endpoint_defaults`,
`vfs::fuse_encrypted_open_truncate_rewrite_preserves_new_content`,
`crypto_hlog::henc_reload_header_tracks_external_truncate`,
`mods_compat::{jar_in_jar_nested_mod_ids_are_provided_by_outer_mod,
fabric_builtin_mixinextras_satisfies_dependency, fabric_mod_json_with_utf8_bom_is_accepted}`,
`modpack_roundtrip::modpack_preserves_resource_and_shader_pack_file_names`; existing
predicate, auth, CLI E2E and launch-arg tests were extended (Fabric `^`/`~`/build-metadata
semantics, XUID/redirect/entitlements 401, `auth check`, quick-play/resolution args).

Real validation in A17 additionally used real Modrinth `.mrpack` files and a real
Minecraft 1.21.11 client: see `docs/COMPATIBILITY.md` "Real modpacks (A17)" and
`PROGRESS.md` A17; raw QA evidence (summaries, FUSE/file reports, screenshots, gameplay
video) is kept under `evidence/a17/`.

## Network-dependent checks

The automated suite uses local mock servers (no public internet required). Separately the
release binary was exercised against the real Mojang, Fabric Meta and Adoptium APIs and
a real Minecraft 1.21.11 + Fabric 0.20.1 client was launched through the FUSE VFS; results
are recorded in `PROGRESS.md` (A15) and `docs/COMPATIBILITY.md`.

Real-validation bugs found and covered by regression tests:
- FUSE rename lost cached inode mappings → `vfs::rename_over_previously_missing_target_is_immediately_visible`.
- Zombie processes counted alive → `/proc/<pid>/stat` state check in `horizon-supervisor::process`.
- Master key file starting/ending with whitespace byte mis-parsed → raw 32-byte length check in `horizon-crypto::keystore`.
- HLOG flusher / manifest refresh ordering → verified in `cli_e2e` (`storage verify` after session stop).
- FUSE/HENC `O_TRUNC` stale open handle left truncated files empty (0-byte Minecraft stats/advancements JSON) → `EncryptedFile::reload_header()` + handle refresh; `vfs::fuse_encrypted_open_truncate_rewrite_preserves_new_content` (fails without fix) and `crypto_hlog::henc_reload_header_tracks_external_truncate`.
- Real modpacks failed on lenient `fabric.mod.json` (UTF-8 BOM, raw newlines in strings) → lenient sanitizer; `mods_compat::fabric_mod_json_with_utf8_bom_is_accepted`.
- Fabric Loader predicate mismatch (`^0.18.1` vs `0.19.5`, build metadata `+…`) → `mods_compat::fabric_version_predicates_and_ordering` extensions.
- Jar-in-jar modules reported as missing dependencies → nested id/version scanning + loader-bundled `mixinextras`; `jar_in_jar_nested_mod_ids_are_provided_by_outer_mod`, `fabric_builtin_mixinextras_satisfies_dependency`.
- Resource/shader pack names with `§`/apostrophes/`!` were sanitized and broke pack references → names preserved; `modpack_roundtrip::modpack_preserves_resource_and_shader_pack_file_names`.
- QA fixture UUID resolved to a different Mojang profile and made vanilla 1.21.11 hang on "Saving world" → `real_env_seed` uses the offline UUID of "HorizonDev" (environment fix, see KNOWN_ISSUES.md #21).
