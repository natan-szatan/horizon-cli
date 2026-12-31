# HORIZON CLI – Architecture

HORIZON is a commercial, command-line Minecraft Java Edition + Fabric launcher for
Linux with a distributed per-component instance storage model, a Virtual
Filesystem (FUSE3 with a reported compatibility fallback), an encrypted binary
log format (HLOG), a detached process supervisor, Microsoft authentication, a
commercial licensing system and signed updates.

No GUI code (GTK/Qt) is used. The CLI never requires root for normal operation.

## 1. Workspace layout

```
horizon_CRY/
├── Cargo.toml            workspace + integration test harness package
├── crates/
│   ├── core/             errors, ids, ComponentKind, HorizonPaths, config, atomic FS, locks
│   ├── crypto/           XChaCha20-Poly1305, Argon2id, Ed25519, SHA-1/256/512, keystore, HENC file format
│   ├── registry/         SQLite (WAL) metadata registry, transactions, locks, journal, audit
│   ├── storage/          ObjectStore (content-addressed pool, COW), store manifests, StorageManager
│   │                     (create/register/verify/relocate/rebuild-index/gc)
│   ├── filesystem/       LayoutMap, FUSE3 implementation (fuser), compatibility workspace, mount manager
│   ├── downloader/       async HTTP downloader with retries, resume, hash verification, object pool integration
│   ├── minecraft/        Mojang manifests, rules, libraries, assets, natives, JRE, launch command builder
│   ├── fabric/           Fabric Meta API, loader selection, profile + libraries install
│   ├── instances/        instance lifecycle: create/list/info/clone/delete/backup/restore/migrate
│   ├── modpack/          .mrpack import/export (Modrinth format), Zip-Slip protection, overrides
│   ├── mods/             Fabric mod manager, fabric.mod.json, dependency/version checks, Modrinth + CurseForge
│   ├── content/          resource packs, shaders and worlds management (merged resources/shaders/worlds)
│   ├── auth/             Microsoft OAuth2 PKCE + Xbox Live + XSTS + Minecraft services + secure token storage
│   ├── logging/          HLOG binary log format (zstd + XChaCha20-Poly1305, rotation, decode/export)
│   ├── diagnostics/      log analysis rules, redaction, AI diagnostic context export with audit/consent
│   ├── ipc/              Unix domain socket protocol between CLI and detached supervisor
│   ├── supervisor/       detached process supervisor, session identity, recovery, HLOG capture
│   ├── licensing/        client: signed license verification, activation, offline grace, device id
│   ├── license-server/   separate backend binary (HTTP API, Ed25519 signing, SQLite, device limits, payments interface)
│   ├── updater/          signed update manifests, verification, atomic self-replacement
│   └── cli/              `horizon` binary (clap)
├── tests/                integration, storage, security, compatibility, fixtures
├── packaging/            RPM, DEB, Flatpak, AppImage definitions/scripts
├── docs/                 ARCHITECTURE, STORAGE, SECURITY, COMPATIBILITY, COMMANDS, TESTING, CHANGELOG, AUDIT
├── scripts/              developer/QA scripts
├── PROGRESS.md           stage reports A0–A15
└── KNOWN_ISSUES.md
```

Crate merging decision: the sample structure in the specification lists
`resources`, `shaders`, `worlds` and `object-store` as separate crates. HORIZON
merges `resources`/`shaders`/`worlds` into one `content` crate (they share the
same content-store pipeline and versioned item metadata) and keeps the object
store as a module of `storage` (it shares the store manifest and COW rules).
All modules still have real implementations; no empty stubs exist.

## 2. Core data model

### 2.1 ComponentKind (12 stores per instance)

`mods`, `config`, `resourcepacks`, `shaders`, `worlds`, `libraries`, `assets`,
`runtime`, `fabric`, `metadata`, `logs`, `backups`.

Every instance receives its own store directory for every kind
(`<base root for kind>/<store UUID>`). Base roots are distinct per kind and
configurable (`storage.roots.<kind>`), so there is never a single instance
folder containing the game files. Private stores (`worlds`, `logs`, `backups`)
are HENC-encrypted at rest by default; each gets its own key.

### 2.2 Registry (SQLite, WAL)

`~/.local/share/.horizon-registry/registry.db` (XDG; overridable with
`HORIZON_HOME`) stores metadata only: stores, instances, components,
dependencies, object records, Fabric profiles, mod/content items, sessions,
logical locks, relocation journal and audit trail. Durability: WAL,
`synchronous=FULL`, foreign keys, `BEGIN IMMEDIATE` transactions, lease-based
logical locks with dead-PID reclamation, journaled relocations and rebuild from
store manifests (`storage rebuild-index`).

### 2.3 Store manifest

Each store directory contains `.horizon/store.json` (excluded from the logical
game view): store id, instance id/name, kind, encryption + key id, version and
the file table (path, size, SHA-256; symlinks recorded verbatim with target).
`storage verify` recomputes hashes; `storage rebuild-index` scans configured
base roots for manifests and restores registry rows without the registry DB.

## 3. Virtual Filesystem

`LayoutMap` maps logical top-level names to independent stores:

| Logical path | Backing store | Notes |
|---|---|---|
| `mods/` | mods store | plain |
| `config/` | config store | plain |
| `resourcepacks/` | resourcepacks store | plain |
| `shaderpacks/` | shaders store | plain |
| `saves/` | worlds store | HENC encrypted, random access per 32 KiB chunk |
| `libraries/` | libraries store | hard-linked immutable objects, COW on write |
| `assets/` | assets store | hard-linked immutable objects, COW on write |
| `natives/` | runtime store `/natives` | extracted JNI/native libraries for Java |
| `.fabric/`, `fabric/` | fabric store | Fabric data |
| `logs/` | logs store `/observed` | encrypted; writes recorded as observed game/mod logs |
| everything else | metadata store `/root` | generic game root files |
| `.horizon` | hidden at every level | store metadata never exposed |

FUSE3 (`crates/filesystem/src/fuse_fs.rs`) implements lookup, getattr, setattr,
readdir, open, read, write, flush, fsync, release, create, mkdir, unlink, rmdir,
rename (EXDEV across stores), symlink/readlink, statfs, access, mknod (regular
files) and delegates POSIX advisory locks to the kernel (local locking).
`rename` supports flags 0 and `RENAME_NOREPLACE`.

**Private mount namespace (A17.1).** The unified game directory required by the
unmodified Minecraft client is mounted *only* inside a private unprivileged user
+ mount namespace owned by the supervisor (`unshare(CLONE_NEWUSER|CLONE_NEWNS)`,
uid/gid mapped to the invoking user, `/` made `MS_REC|MS_PRIVATE`). The game
child inherits that namespace; the host/user mount namespace never contains the
merged mount and the runtime mountpoint directory stays empty while the game
runs. The physical stores remain ordinary shared files in their separate roots
(so no single merged directory exists in the user's filesystem during gameplay).
The game process gets an `xdg-open` shim first in `PATH`
(`<runtime>/vfs/open-shim/xdg-open`): arguments under the merged game directory
(e.g. "Open Resource Pack Folder", "Open Screenshots Folder") are translated to
their physical backing store path and the real opener is launched through the
user's systemd manager (host mount namespace) so a file manager started from
inside the game never browses the merged private view; URLs and other arguments
pass through unchanged.

If unprivileged user namespaces are unavailable the supervisor logs a warning
and falls back to mounting in the host mount namespace
(`HORIZON_SHARED_MOUNT_NS=1` forces the old behaviour for debugging);
compatibility mode uses plain staging directories and is not namespace-isolated.

Compatibility mode (`crates/filesystem/src/compat.rs`) is used when FUSE fails
in `auto` mode or is explicitly requested. Plain stores are symlinks in an
ephemeral staging directory; encrypted stores and generic root files are
decrypted/copied into the staging directory (inside `$XDG_RUNTIME_DIR`, tmpfs
on the audit host) and synchronized back on session end. The state is persisted
(`.horizon-compat.json`) so a crashed session can be recovered with
`horizon vfs recover`. Every compatibility-mode launch is reported in CLI
output, session metadata and HLOG.

## 4. Launch pipeline

1. `instances` resolves the instance profile and verifies stores (`storage verify` logic on the fly).
2. `filesystem::mount_instance` builds `LayoutMap`, resolves store keys from the keystore and mounts FUSE (or prepares compat staging).
3. `supervisor` starts a detached daemon (`horizon _supervise`, new session, stdio closed), which enters a private user+mount namespace (FUSE mode), owns the mount, the HLOG writer, the game child and a Unix socket in `$XDG_RUNTIME_DIR/horizon/sessions/<id>.sock`. The socket, registry, stores and logs live on the shared filesystem, so CLI commands work across namespaces while the unified VFS view is visible only to the game.
4. `minecraft` + `fabric` produce the Java command: JRE from the runtime store (or explicit `java_path`), classpath from libraries store, game args, Log4j2 config that disables vanilla file logging, JVM args from metadata + instance settings.
5. Child stdout/stderr and launcher events are written to HLOG. On exit the supervisor syncs/finishes the mount, refreshes manifests, updates registry session state and exits.

## 5. Security architecture

- Cryptography only from RustCrypto/ed25519-dalek: XChaCha20-Poly1305, Argon2id, Ed25519, SHA-2.
- HENC file format: chunked AEAD with per-file random prefix, header authentication tag, chunk index in nonce + AAD (prevents reordering/swapping between files), fixed-size padded chunks for random access.
- Keystore: data keys wrapped by a master key (XChaCha20-Poly1305, AAD binds purpose + version). Master key from `HORIZON_MASTER_KEY_B64` or a 0600 file; key rotation supported. HLOG password exports use Argon2id.
- Auth tokens: Secret Service via `secret-tool` when available, else encrypted fallback file (0600); never logged.
- Archives: relative path validation, rejection of `..`, absolute paths, backslashes, drive prefixes, NUL, symlinks; decompression size limits; manifest and hash verification before use.
- Licensing: Ed25519-signed license tokens; server private key never leaves the backend; offline grace with expiry; device limits enforced server-side; payments only as a documented interface (no fake payment system).

## 6. Key decisions (ADR summary)

| # | Decision | Rationale |
|---|---|---|
| 1 | Store manifest inside each store (`.horizon/`) hidden by VFS | Enables registry rebuild from disk metadata; no central physical store |
| 2 | Per-kind base roots under separate XDG dirs; per-kind configurable | Satisfies distributed requirement even on one disk; honest device reporting |
| 3 | Content-addressed global pool with hard-link materialization + COW break | Immutable sharing with integrity, no cross-instance mutation |
| 4 | HENC chunked AEAD (32 KiB) for private stores | Transparent random-access encryption required by Minecraft region files |
| 5 | Pure-Rust `fuser` session (no libfuse headers) | Works without `fuse3-devel`; only needs `/dev/fuse` + `fusermount3` |
| 6 | Explicit compat mode with staged decryption + sync-back + recovery state | Controlled, reported fallback; never silently centralizes data |
| 7 | HLOG binary container (header + zstd blocks + XChaCha20-Poly1305) | Own diagnostics format, block authentication, rotation, tamper detection |
| 8 | Detached supervisor + Unix socket + session records + `/proc` starttime identity | Survives terminal close and CLI exit; recovery after supervisor crash |
| 9 | Operator-supplied Microsoft client id | No secret/client-id copying; flow verified against mock endpoints |
| 10 | Separate license server binary with Ed25519 tokens | No server secrets in client; HTTPS via reverse proxy or loopback dev mode |
| 11 | License gate on `launch` | Product is paid; all other commands work without license for administration |

## 6.1 Implementation status of workspace crates

All crates listed in §1 contain real implementations and are exercised by tests:

- `core`, `crypto`, `registry`, `storage`, `filesystem` – A0 foundation (see AUDIT.md).
- `downloader` – reqwest/rustls downloader with retries, Range resume, conditional ETag
  cache, SHA-1/256/512 verification and ObjectStore integration.
- `minecraft` – manifest/version JSON (camelCase fields), platform/feature rules, Maven
  resolution (modern + Fabric-style + legacy natives classifiers), asset index objects +
  virtual/map_to_resources materialization, Adoptium JRE install with `-version` check,
  Log4j2 console-only config, launch command builder with secret redaction.
- `fabric` – Fabric Meta client (env override `HORIZON_FABRIC_META_URL`), loader
  resolution, profile install into `fabric` store and libraries into `libraries` store.
- `instances` – create/install/migrate/clone/delete/backup/restore/launch-plan; backups
  store plaintext tar+zstd inside a HENC file in the backups store; restore re-keys HLOG
  sessions and rewrites snapshot ids transactionally.
- `content` – resources, shaders and worlds (merged from the sample `resources`/`shaders`/
  `worlds` crates); zip/directory pack validation, NBT level-name parsing, world
  import/export/delete.
- `mods` – version predicates/ordering, `fabric.mod.json` parsing, dependency/conflict
  checking, enable/disable, Modrinth + CurseForge clients, updates.
- `modpack` – mrpack validation/import/export with Zip-Slip protections, overrides
  precedence, external download verification, rollback, export filtering.
- `auth` – OAuth2 Authorization Code + PKCE loopback login, state validation, Xbox Live,
  XSTS, Minecraft login, profile, entitlements, refresh, Secret Service + encrypted
  fallback token storage.
- `logging`, `diagnostics` – HLOG writer/reader/rotation/resync, redaction, analysis rules,
  consent-gated audited AI context export.
- `ipc`, `supervisor` – Unix socket JSON-lines protocol, detached supervisor (setsid,
  stdio closed), HLOG capture with redaction, live attach, verified signals, orphan
  detection/recovery. Systemd user transient units are not required; the supervisor is an
  independent session daemon (the specification permits an independent supervisor).
- `licensing`, `license-server` – Ed25519 tokens, client state/offline grace, separate
  backend binary with SQLite, device limits, revocation, HMAC payment webhook interface
  and update manifest signing.
- `updater` – signed envelope verification, channel/min-version checks, SHA-256 asset
  verification, atomic self-replacement.
- `cli` – `horizon` binary with every command in `docs/COMMANDS.md` and hidden `_supervise`.

## 7. Honest limitations (tracked in KNOWN_ISSUES.md)

- Real Minecraft client launch depends on display/GPU; the audit host has
  Wayland/X11 available, so a real launch is attempted in A15.
- Real Microsoft login cannot be completed without the operator's client id;
  the complete flow is exercised against a local mock.
- Compatibility mode decrypts private stores into the ephemeral runtime dir;
  this is reported and mitigated by tmpfs placement + cleanup on recovery.
- Mods that write files outside the instance (e.g. absolute home paths) are
  outside VFS control and are documented as a compatibility boundary.
