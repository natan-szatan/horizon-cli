# HORIZON – Distributed Storage Model

## 1. Principles

1. An instance is a logical profile, never a directory.
2. Every instance owns twelve independent **component stores**, one per
   `ComponentKind`. Stores are placed in distinct base roots (per kind), each
   store in its own `<base root>/<store UUID>` directory.
3. No base root is shared between different kinds, and no per-instance parent
   directory exists. Two instances never share a mutable store directory.
4. Immutable artifacts (libraries, assets, client jar, Fabric libraries) may be
   shared at the storage level through the global content-addressed
   **ObjectStore** and are materialized into instance stores as read-only hard
   links (or verified copies on filesystems without hard links). Writes go
   through copy-on-write (`ObjectStore::cow_break_link`), so one instance can
   never alter another instance or the pool object.
5. The registry stores metadata only (see §5).

## 2. Default base roots

With default XDG paths (`HORIZON_HOME` prefixes everything into one test dir):

| Component | Default base root | Encrypted at rest |
|---|---|---|
| mods | `$XDG_DATA_HOME/horizon-dist/mods` | no |
| config | `$XDG_CONFIG_HOME/horizon-stores/config` | no |
| resourcepacks | `$XDG_DATA_HOME/horizon-dist/resourcepacks` | no |
| shaders | `$XDG_DATA_HOME/horizon-dist/shaders` | no |
| worlds | `$XDG_DATA_HOME/horizon-private/worlds` | **yes** (HENC) |
| libraries | `$XDG_CACHE_HOME/horizon-dist/libraries` | no (COW) |
| assets | `$XDG_CACHE_HOME/horizon-dist/assets` | no (COW) |
| runtime | `$XDG_CACHE_HOME/horizon-dist/runtime` | no |
| fabric | `$XDG_STATE_HOME/horizon-dist/fabric` | no |
| metadata | `$XDG_STATE_HOME/horizon-dist/metadata` | no |
| logs | `$XDG_STATE_HOME/horizon-private/logs` | **yes** (HENC; HLOG files have their own encryption) |
| backups | `$XDG_DATA_HOME/horizon-dist/backups` | **yes** (HENC) |

Other fixed locations:
- Registry: `$XDG_DATA_HOME/.horizon-registry/` (`registry.db`, `keystore.json`, `master.key`)
- Object pool: `$XDG_DATA_HOME/horizon-dist/objects/<2 hex>/<sha256>.blob`
- Runtime: `$XDG_RUNTIME_DIR/horizon/` (sessions sockets, VFS mounts, compat staging)
- Metadata cache: `$XDG_CACHE_HOME/horizon/meta`
- Config: `$XDG_CONFIG_HOME/horizon/config.json`

Users can point any kind to another partition/disk:
`horizon config set storage.roots.worlds /mnt/private/worlds`
or relocate an existing store: `horizon storage relocate <instance>:worlds /mnt/private/worlds/<dir>`.
`horizon storage locations` reports the real mount point, filesystem type and
device id for every store and explicitly marks stores sharing one physical
filesystem (the program never pretends that multiple directories imply
multiple physical disks).

## 3. Store layout

```
<base root>/<store-uuid>/
├── .horizon/store.json      manifest: ids, kind, encryption, key id, files[{path,size,sha256,link_target?}]
├── ...                      kind-specific content:
│   ├─ mods/ config/ resourcepacks/ shaders/ libraries/ assets/ worlds/   content at store root
│   ├─ metadata: instance.json, mod-items.json, content-items.json, dependencies.json, root/...
│   ├─ runtime: jre/, natives/
│   ├─ fabric: fabric/, .fabric files
│   ├─ logs: hlog/ (HLOG parts), observed/ (game/mod logs, encrypted), .horizon/observed-events.jsonl
│   └─ backups: <instance>-<timestamp>.hbackup (HENC)
```

The logical Minecraft directory is assembled by the VFS (§4); no directory
mirrors this layout in one place.

### Manifest & verification

`scan_store_files` hashes every regular file (SHA-256) and records symlinks
verbatim (never followed). `verify_store` compares size + hash, detects missing,
mismatched and unexpected files. Verification results update store state
(`online`, `missing`, `corrupt`) in the registry.

### Registry rebuild

`storage rebuild-index` scans configured base roots and recorded store parents
for `.horizon/store.json` manifests, deduplicates by store id (preferring
verified copies), restores stores/components and reconstructs instances from
the metadata store's `instance.json` plus `mod-items.json`,
`content-items.json` and `dependencies.json` snapshots. Missing component kinds
are reported as warnings.

### Relocation

`storage relocate <store> <destination>`:
1. acquires logical lock `store:<id>`,
2. verifies the source store completely,
3. writes a journal entry (`relocate`, phase `copying`),
4. copies (symlinks verbatim, never followed) to the destination,
5. verifies the destination manifest id + all file hashes,
6. marks journal `switching`, updates the registry path in a transaction,
7. deletes the journal, removes the old copy only after the registry commits (failure to clean up is audited),
8. on any pre-commit failure the destination is removed and the source is untouched.

`recover_journal` (run by `storage recover` and repair paths) completes or
rolls back interrupted relocations based on manifest verification.

## 4. Virtual Filesystem mapping

Implemented in `crates/filesystem`; see `docs/ARCHITECTURE.md` §3. Key points:
- Logical top-level directories map to independent stores; anything not mapped
  falls into `metadata/root`.
- `saves/` and `logs/` are transparently encrypted via HENC (random access,
  32 KiB chunks, Poly1305 per chunk, header tag, chunk index bound to nonce+AAD).
- `libraries/` and `assets/` files are COW: opening a hard-linked/read-only
  file for write first replaces it with a private copy.
- `logs/` writes by the game or mods are recorded in
  `logs/.horizon/observed-events.jsonl` and reported.
- Compatibility mode: plain stores symlinked, encrypted stores staged in the
  runtime dir, state persisted in `.horizon-compat.json`, sync-back on finish or
  recovery, every use reported.

## 5. Registry schema (SQLite)

Tables: `meta`, `stores`, `instances`, `components`, `dependencies`, `objects`,
`fabric_profiles`, `mod_items`, `content_items`, `sessions`, `locks`,
`journal`, `audit`.

- `stores`: id, kind, absolute path, root_base, encrypted, key_id, state,
  timestamps, note.
- `instances`: id, unique name, Minecraft version, loader + version, Java
  major/path, RAM, JVM args (JSON), state, timestamps, last launch.
- `components`: unique (instance, kind), store_id, version, checksum, state,
  metadata JSON.
- `locks`: logical lease locks checked against `/proc` liveness; stale locks
  reclaimed automatically.
- `journal`: pending multi-step filesystem operations for crash recovery.
- `audit`: actions such as relocation and AI log exports.

WAL + `synchronous=FULL`; every multi-row change uses `BEGIN IMMEDIATE`;
`integrity_check` runs `PRAGMA integrity_check` and `foreign_key_check`;
`vacuum_into` provides consistent registry backups.

## 6. ObjectStore & GC

- `put_bytes` / `put_file` write content-addressed, read-only (`0444`) blobs
  atomically (temp + fsync + rename; file copy verified while hashing).
- `materialize(hash, dest, read_only)` creates a hard link when supported,
  otherwise copies and verifies the hash; idempotent.
- `cow_break_link(path)` copies a hard-linked or read-only file to a private
  writable copy atomically (temp + rename).
- `storage gc` removes pool objects not referenced by any store manifest file
  hash or Fabric profile hash; `--dry-run` reports only.

## 7. Failure handling

| Failure | Behaviour |
|---|---|
| Store directory missing/unplugged | `storage verify` marks `missing`; launch refuses with a clear error; other stores untouched |
| Registry DB lost | `storage rebuild-index` restores from store manifests + metadata snapshots |
| Tampered file | verification reports file + store as `corrupt`; launch reports it |
| Crash during relocation | journal recovery completes or rolls back after verifying copied manifest |
| Crash during compatibility session | `.horizon-compat.json` + `horizon vfs recover` (also auto-detected at launch) |
| Hard links unsupported (exFAT) | materialize falls back to verified copies; COW becomes a no-op |
