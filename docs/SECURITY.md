# HORIZON – Security

## 1. Cryptography

All primitives come from audited RustCrypto crates and `ed25519-dalek`; no custom
cryptographic primitives are implemented.

| Purpose | Algorithm | Crate |
|---|---|---|
| Authenticated encryption (stores, HENC, HLOG, keystore, token fallback) | XChaCha20-Poly1305 (24-byte nonce, 16-byte tag) | `chacha20poly1305` 0.10 |
| Password KDF (HLOG password mode, export password) | Argon2id v0x13 (64 MiB, t=3, p=1 default) | `argon2` 0.5 |
| License/update/local signatures | Ed25519 | `ed25519-dalek` 2 |
| Hashes | SHA-1 (Mojang/Modrinth compatibility only), SHA-256, SHA-512 | `sha1`, `sha2` |
| Integrity of HLOG blocks | Poly1305 AEAD tags per block + AAD binding | (via XChaCha20-Poly1305) |

### 1.1 HENC encrypted file format (private stores)

`worlds`, `logs` and `backups` stores are encrypted at rest by default with **HENC**:

```
header:  magic "HENC1\0\0\0" | version(1) | flags(1) | chunk_size(u32) | plaintext_len(u64) |
         extra_len(u16) | prefix[16] | key_id | header_tag[16]
chunks:  for each 32 KiB plaintext chunk: AEAD(seal) = ciphertext (32 KiB) || tag (16 B)
```

- Each file gets a random 16-byte `prefix`; chunk nonce = `prefix || chunk_index_be`.
- Chunk AAD = `"henc-chunk-v1" || prefix || chunk_index || chunk_len` — prevents chunk
  reordering and cross-file chunk swaps.
- Header tag authenticates the full header (including `plaintext_len` and `key_id`);
  tampering with the header fails authentication.
- Unwritten sparse holes read as zeros (an all-zero physical chunk can never be a valid
  AEAD ciphertext); explicit writes encrypt full chunks.
- Random access read/write and truncate only touch affected 32 KiB chunks, which is
  required for Minecraft region files.
- Each encrypted store has its own random 256-bit key (`store:<store-id>:vN`), never shared
  between stores or instances.

Known limitation: a crash between updating `plaintext_len` in the header and writing data
chunks can lose the last unsynced size update; data chunks are written before the header
is updated on extension. HENC has no rollback journal.

Open-handle consistency: the Linux kernel sends FUSE `OPEN` before `SETATTR(size=0)` for
`O_TRUNC` (fuser does not negotiate `FUSE_ATOMIC_O_TRUNC`). After any truncation the FUSE
layer refreshes the in-memory header of every open encrypted handle for that file
(`EncryptedFile::reload_header`, header tag verified). Without this, a handle kept the old
length and a rewrite that was shorter than or equal to it never updated the on-disk header
(already truncated to 0), leaving the file empty. Fixed in A17 with regression tests
`vfs::fuse_encrypted_open_truncate_rewrite_preserves_new_content` (real FUSE mount; fails
without the fix) and `crypto_hlog::henc_reload_header_tracks_external_truncate`.

### 1.2 Keystore

- `~/.local/share/.horizon-registry/keystore.json` (0600): each data key is wrapped with
  the master key using XChaCha20-Poly1305; AAD binds purpose + version.
- Master key: 32 random bytes from `master.key` (0600) in the registry dir, or
  `HORIZON_MASTER_KEY_B64` for automation/tests.
- Key rotation: `create_key`/`rotate` adds a new version and marks it active; old keys stay
  available so files can be re-encrypted gradually (clone/restore re-encrypt private data
  with the target store's new key).
- Tampering with wrapped key material or using a wrong master key fails unwrap.
- Key loss = encrypted stores are unrecoverable; recovery keys are the operator's
  responsibility. Keys are never logged.

### 1.3 Store verification & copy-on-write

Each store has `.horizon/store.json` with every file's size + SHA-256 (symlinks recorded
verbatim, never followed). `storage verify` recomputes everything and reports
missing/mismatched/unexpected files. Libraries/assets are materialized from the
content-addressed ObjectStore as read-only hard links; any write breaks the link first
(copy-on-write), so one instance can never alter another instance or the shared object.

## 2. Secret handling

### 2.1 Microsoft authentication

- OAuth 2.0 Authorization Code + **PKCE (S256)** public client, loopback redirect
  `http://localhost:<ephemeral-port>/callback` (server binds `127.0.0.1` only; provider
  ignores the port for `localhost` loopback URIs), `state` validated, no client secret
  embedded or accepted.
- The operator supplies the public client id (`auth.client_id` / `HORIZON_MS_CLIENT_ID`);
  it is public information, never a secret, and is validated as a single printable token.
  `auth check` prints only the public client id, endpoint URLs and token metadata.
- XUID is taken from the XSTS `DisplayClaims.xui[0].xid` response (digits only) and stored
  with the session; it is written to the launch command only in redacted logs.
- Entitlements HTTP 401/403 is treated as an invalid session error, not as "no ownership".
- Token storage: Secret Service via `secret-tool` (`service=horizon account=microsoft-refresh`)
  with a fallback encrypted file `auth-tokens.enc` (XChaCha20-Poly1305, key from keystore
  purpose `auth:tokens`, mode 0600). Fallback file never contains tokens in plaintext.
- Access tokens are never written to logs: the supervisor redacts the token (and all
  redaction patterns) from stdout/stderr before HLOG and the live attach stream; launch
  commands are logged only in redacted form.
- The supervisor spec file contains the session token, is created with mode 0600 in the
  private runtime directory and deleted immediately after the supervisor reads it.
- Refresh flow uses the Microsoft refresh token → full Xbox/XSTS/Minecraft chain; the
  token expires and refresh failures surface as actionable errors.

### 2.2 HLOG diagnostic logs

`crates/logging` implements HORIZON's own binary log format:

```
magic "HLOG1\r\n\0" | header_len(u32) | wrapped_key(72) | header_json | blocks...
```

- Per-file random 256-bit data key, wrapped with the logs store key (or an Argon2id key
  derived from a user password for password-protected exports). AAD binds the header.
- Records (`LogRecord`: timestamp, level, source, message, sequence) are packed into
  blocks, compressed with Zstandard and encrypted with XChaCha20-Poly1305. Nonce =
  `nonce_prefix(16) || block_index_be(8)`; AAD binds magic, session id, part, block index
  and plaintext length.
- Limits: header ≤ 64 KiB, plaintext block ≤ 16 MiB, ciphertext ≤ 20 MiB, record ≤ 4 MiB;
  resynchronisation scans bounded block-index jumps.
- Rotation by `max_part_bytes` (default 64 MiB) with retention of at most `max_parts`
  parts per session (oldest removed). Part files are `<session>.pNNNN.hlog`.
- Decoding authenticates every block; corrupted blocks are reported and skipped, and a
  damaged block header triggers bounded resynchronisation to the next authenticated block.
- Log4j2 launched by HORIZON is configured console-only (no file appenders). Mods/loggers
  that still create files under logical `logs/` are detected by the VFS (FUSE and compat)
  and recorded in `logs/.horizon/observed-events.jsonl` plus reported by the CLI.

### 2.3 Redaction and AI diagnostics

- `horizon_diagnostics::Redactor` removes known secrets, `Authorization`/`Bearer`/`XBL3.0`
  tokens, JWTs, key=value secrets, long base64 token-like strings, email addresses, home
  directory usernames, Discord webhooks and URL credentials. AI mode additionally masks
  UUIDs and non-loopback IPv4 addresses.
- `horizon logs ai-export` requires explicit `--consent`; without it nothing is exported
  (Security exit code 7). The export is limited to one session (`max-records` cap, with
  truncation marked), contains a rule-based analysis, and is recorded in the registry
  audit table (`actor=ai-diagnostics`, action `ai_export`, record counts, SHA-256 of the
  exported records, destination/agent label). No data is sent anywhere automatically.

### 2.4 VFS mount isolation (A17.1)

- In FUSE mode the supervisor enters a private unprivileged user + mount namespace
  (`unshare(CLONE_NEWUSER|CLONE_NEWNS)`, single-line uid/gid map of the invoking user,
  `mount(MS_REC|MS_PRIVATE)` on `/`) before mounting the unified game directory. The FUSE
  mount and the game process live in that namespace only: the host/user mount namespace
  never exposes a single directory containing mods/config/saves/libraries together, and
  the runtime mountpoint directory remains empty from the host view while the game runs.
- The physical stores stay ordinary shared files in their separate configured roots; the
  supervisor/game access them as the invoking user (mapped uid 0 inside the namespace).
- `WM`/`/proc` caveat: the invoking user can still access the game's namespace through
  `/proc/<game_pid>/root/...` when ptrace access is permitted (Yama `ptrace_scope=1`
  restricts this to the supervisor); the game itself must be able to read its mods.
- The game's `PATH` starts with an `xdg-open` shim (`<runtime>/vfs/open-shim/xdg-open`).
  Folder arguments under the merged game directory are mapped to the physical
  `HORIZON_STORE_<KIND>` store path and the real opener is started through
  `systemd-run --user` (the service runs in the user's systemd manager, i.e. the host
  mount namespace; falls back to direct exec with the translated physical path). This
  prevents Minecraft's "Open Resource Pack/Shader/Screenshots Folder" actions from
  starting a file manager inside the private mount namespace (observed in A17.2: Dolphin
  launched via `xdg-open` inherited the game namespace and showed the merged view).
  URLs pass through unchanged.
- If unprivileged user namespaces are unavailable (`unshare` fails) the supervisor records
  a warning in HLOG and falls back to mounting in the host mount namespace (functionality
  preserved, merged view visible). `HORIZON_SHARED_MOUNT_NS=1` forces this fallback for
  debugging. Compatibility mode (`--compat`) stages decrypted files in the runtime
  directory and is not namespace-isolated (already a documented fallback limitation).

## 3. Archive & path security

- `validate_relative_path` rejects absolute paths, `..`, `.`, empty segments, backslashes,
  NUL and drive prefixes; `Path::components()` normalisation cannot hide `.` segments.
- `.mrpack` import validates every archive entry before any network access: allowed
  entries are only `modrinth.index.json`, `overrides/...`, `client-overrides/...`,
  `server-overrides/...`; rejects symlink entries, duplicate entries, oversized archives,
  unexpected files, invalid formatVersion, unsupported loaders, non-loopback HTTP URLs,
  missing SHA-1/SHA-512 hashes and paths targeting `libraries/`, `assets/` or `logs/`.
  Zip Slip is rejected at both archive-entry and index-path level.
- Resource/shader pack zips are checked for traversal names, symlink entries and size
  limits; directories containing symlinks are refused. World import rejects symlinks.
- Natives extraction from legacy jars validates every entry path and refuses traversal
  entries.
- Downloads: HTTPS enforced for non-loopback hosts; loopback HTTP only for tests/mirrors.
  Every download verifies size + SHA-1/SHA-256/SHA-512 when provided; retries with
  backoff; resumable `.part` files; corrupt results never enter the ObjectStore.
- The VFS hides `.horizon` at every level, never follows symlinks server-side and resolves
  absolute symlink targets inside the virtual namespace.

## 4. Licensing security

- License tokens are Ed25519-signed envelopes (`payload` base64 + `signature`); the client
  embeds only the public key (`license.public_key` / `HORIZON_LICENSE_PUBKEY`).
- Claims bind license id, holder, product (`horizon-cli`), edition, device id, issue/expiry
  and offline-grace timestamps. Local checks enforce product, device, not-before, expiry
  and the offline window `min(expires_at, offline_grace_until, last_online_check + grace)`.
- Server private key is only in the backend (`horizon-license-server serve --key-file`);
  no server secrets exist in the client. License keys are stored hashed (SHA-256) in the
  backend database.
- Device limits enforced server-side; deactivation frees a slot; revocation causes online
  validation to fail with `license_revoked`; offline use is time-boxed.
- Client enforces HTTPS with minimum TLS 1.3 for license endpoints; plain HTTP is allowed
  only for loopback when `license.allow_insecure_http=true` (development/tests). In
  production run the backend behind a TLS 1.3 reverse proxy, e.g. Caddy (automatic TLS 1.3)
  or nginx:
  ```nginx
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_certificate     /etc/ssl/horizon/fullchain.pem;
    ssl_certificate_key /etc/ssl/horizon/privkey.pem;
    location / { proxy_pass http://127.0.0.1:8787; }
  }
  ```
- Payment provider integration is an explicit HMAC-SHA256-authenticated webhook interface
  (`POST /v1/payments/webhook`, header `X-Horizon-Signature`), idempotent by `event_id`,
  supporting `payment.succeeded`, `subscription.renewed`, `payment.refunded`. No fake
  payment system is included; no real provider is contacted.
- `horizon license deactivate` removes the local state and frees the server slot.

## 5. Updater security

- Update manifests are signed envelopes (`horizon-update-v1`, Ed25519) created with
  `horizon-license-server sign-update-manifest`; the client verifies the signature with
  `updates.public_key` / `HORIZON_UPDATE_PUBKEY` before reading the payload.
- Payload lists assets per os/arch with URL (HTTPS enforced), size and SHA-256. Downgrades,
  channel mismatches, missing assets and `min_version` violations are refused.
- `apply_update` copies the verified binary to a temp file next to the target, verifies
  SHA-256 while copying, chmods 0755, fsyncs, then atomically renames over the target and
  fsyncs the directory. Package-managed installs should update via the package manager.
- No secrets are included in update manifests or requests.

## 6. Detached supervisor security

- IPC over Unix Domain Socket in the private runtime dir, mode 0600; requests are bounded
  JSON lines (64 KiB).
- Process identity is verified using PID **and** `/proc/<pid>/stat` start time before any
  signal is sent (prevents PID-reuse attacks). Signals sent to the game are verified.
- Supervisor ignores SIGHUP and runs in its own session (`setsid`), stdio to `/dev/null`.
- Session spec file (containing the session token) is mode 0600 and deleted on read.

## 7. Known security limitations

- Compatibility mode stages decrypted worlds/logs in the ephemeral runtime dir (tmpfs on
  the audit host). It reports warnings and syncs back, but data is briefly plaintext on
  disk if `$XDG_RUNTIME_DIR` is not a RAM-backed filesystem.
- Fallback token/key files rely on file permissions (0600) when Secret Service is
  unavailable or disabled.
- Mods can write outside the instance directory using absolute paths, bypassing the VFS.
  This is a compatibility boundary, not something a user-space launcher can prevent.
- HLOG block length fields are authenticated indirectly (AAD covers plaintext length and
  index, AEAD verifies ciphertext) but the on-disk `ciphertext_len` prefix is unauthenticated;
  corruption there triggers resynchronisation rather than silent acceptance.
