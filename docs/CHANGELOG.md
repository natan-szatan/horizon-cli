# Changelog

## 0.1.0 – 2026-12-31

Initial commercial release.

### Added
- Distributed instance storage: 12 independent component stores per instance in separate
  per-kind base roots; SQLite WAL registry with transactions, logical locks, relocation
  journal, audit trail, rebuild-index from store manifests, object pool GC.
- HENC chunked XChaCha20-Poly1305 file encryption for worlds/logs/backups, keystore with
  wrapped keys and rotation, XChaCha20-Poly1305/AES-free RustCrypto stack, Argon2id, Ed25519.
- Content-addressed ObjectStore with hard-link materialization and copy-on-write.
- Virtual Filesystem: FUSE3 (pure-Rust `fuser` session) mapping logical game directory onto
  independent stores, transparent encryption, COW, observed-log detection, symlinks, flock;
  reported compatibility fallback with ephemeral staging, sync-back and crash recovery.
- Downloader: async reqwest/rustls, HTTPS policy, retries/backoff, resumable `.part`
  downloads, SHA-1/SHA-256/SHA-512 and size verification, conditional metadata cache.
- Minecraft engine: version manifest v2, version JSON, platform/feature rules, libraries
  (modern + legacy natives classifiers + extraction), assets (objects, virtual,
  map_to_resources), Adoptium JRE download/validation, Log4j2 console-only config, launch
  command builder with redaction.
- Fabric engine: loader listing/selection, profile and library installation, profile store.
- Instance lifecycle: create (atomic with install rollback), list/info/set, clone with new
  keys, delete with confirmation + active-session guard, migrate, backup (encrypted HENC),
  restore (atomic replacement, HLOG re-keying), launch plan.
- Modpack engine: `.mrpack` import/export (Modrinth format) with archive/path/hash security,
  overrides precedence, distribution into independent stores, rollback, dependency report.
- Mod manager: `fabric.mod.json` parsing, version predicates, dependency/conflict checks,
  local/Modrinth/CurseForge install with SHA verification, enable/disable, remove, update,
  Modrinth search, CurseForge API (x-api-key, opt-out handling).
- Content: resource packs, shader packs (zip/directory validation, safe packing), worlds
  (list with NBT level name, import/export/delete, encryption).
- Microsoft authentication: OAuth2 Authorization Code + PKCE loopback, state validation,
  Xbox Live, XSTS, Minecraft login, profile, entitlements, refresh, Secret Service storage
  with encrypted fallback.
- HLOG binary encrypted log format with Zstandard blocks, XChaCha20-Poly1305, rotation,
  limits, tamper detection + resynchronisation, password mode, list/analyze/decode/export/
  redact; diagnostics rules, redactor, consent-gated + audited AI diagnostic export.
- IPC over Unix Domain Sockets (JSON lines); detached process supervisor (setsid, stdio
  closed, HLOG capture with redaction, live attach, stop SIGTERM→SIGKILL, session records,
  PID+starttime verification, orphan detection and recovery, stale mount cleanup).
- Commercial licensing: Ed25519 license tokens, device id, offline grace, activation/
  validation/renewal/deactivation, separate backend server (SQLite, device limits,
  revocation, HMAC-authenticated payment webhook interface, update manifest signing).
- Signed updater: `horizon-update-v1` envelopes, channel/version/min_version checks,
  SHA-256 verification, atomic binary replacement.
- CLI (`horizon`) with all commands and `--json`; separate `horizon-license-server` binary.
- Packaging definitions/scripts: RPM spec, DEB builder, AppImage builder, Flatpak manifest.
- Documentation: README, ARCHITECTURE, STORAGE, SECURITY, COMPATIBILITY, COMMANDS, TESTING,
  AUDIT, PROGRESS, KNOWN_ISSUES, CHANGELOG.
