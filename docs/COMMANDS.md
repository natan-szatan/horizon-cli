# HORIZON CLI – Command Reference

Global flag: `--json` (before or after subcommand) switches supported commands to
machine-readable JSON. Exit codes: `0` ok, `1` general error, `3` license required,
`4` license error, `5` operation locked, `6` not found, `7` security/consent error.

Environment variables:
- `HORIZON_HOME` – place all data/config/cache/state/runtime under one directory.
- `HORIZON_MASTER_KEY_B64` – master key override for automation/tests.
- `HORIZON_DISABLE_SECRET_SERVICE=1` – skip Secret Service (use encrypted fallback).
- `HORIZON_MS_CLIENT_ID`, `HORIZON_LICENSE_PUBKEY`, `HORIZON_LICENSE_SERVER_URL`,
  `HORIZON_UPDATE_PUBKEY`, `HORIZON_UPDATE_URL`, `HORIZON_CURSEFORGE_API_KEY`.
- Endpoint overrides (mirrors/tests): `HORIZON_MOJANG_MANIFEST_URL`, `HORIZON_RESOURCES_URL`,
  `HORIZON_FABRIC_META_URL`, `HORIZON_ADOPTIUM_URL`, `HORIZON_MODRINTH_URL`,
  `HORIZON_CURSEFORGE_URL`.

## Status & diagnostics

```bash
horizon status                      # instances, stores, sessions, license, FUSE, VFS mode
horizon doctor                      # registry integrity, storage verify, FUSE, journal, staging, license
horizon config get <key>
horizon config set <key> <value>    # dotted JSON keys, e.g. storage.roots.worlds /mnt/worlds
horizon config list
```

## Instances

```bash
horizon instance create <name> [--minecraft <ver>] [--loader fabric|none]
        [--loader-version latest|<ver>] [--ram <MB>] [--jvm-arg <arg>]...
        [--root kind=path]...       # custom base root for a kind's store
horizon instance list
horizon instance info <name>
horizon instance clone <source> <target>          # new stores + new keys, re-encrypted private data
horizon instance delete <name> --yes [--keep-stores]
horizon instance backup <name>                    # encrypted .hbackup in the backups store
horizon instance restore <name> <backup> [--yes]  # existing name requires --yes
horizon instance migrate <name> --minecraft <ver> [--loader-version <v>]
horizon instance set <name> [--ram <MB>] [--jvm-arg <arg>]... [--java <path> | --default-java]
```

## Distributed storage

```bash
horizon storage locations           # per store: kind, id, path, fs type, mount, free space,
                                    # and honest report of components sharing a physical device
horizon storage verify              # full hash verification of every store; non-zero on failure
horizon storage relocate <instance>:<kind> <destination>
horizon storage relocate <store-uuid> <destination>
horizon storage rebuild-index       # rebuild registry from store manifests + metadata snapshots
horizon storage recover             # finish/rollback interrupted relocations
horizon storage gc [--dry-run]      # remove unreferenced object pool entries
```

## Launch & processes

```bash
horizon launch <instance> [--detach] [--fuse | --compat] [--dry-run]
        [--quick-play-singleplayer <world>] [--resolution <WxH>]
horizon process list
horizon process status <session|instance>
horizon process attach <session> [--from-start]
horizon process stop <session|instance> [--force]
horizon process logs <session|instance>
horizon process recover             # detect orphaned game processes / stale mounts
```

- `--dry-run` validates stores, prints the redacted launch command; requires license + login.
- `--detach` starts the game under a detached supervisor (own session, `setsid`) and returns.
  Closing the terminal or CLI never stops the game.
- Default (no `--detach`) attaches to the live log stream; Ctrl+C only detaches the CLI.
- `--compat` forces compatibility mode (reported), `--fuse` forces FUSE (fails instead of
  falling back), otherwise `vfs.mode` (default `auto`).
- The unified FUSE game directory (`game_dir` in `--json` output) is mounted only inside the
  supervisor's/game's private user+mount namespace (A17.1); in the host filesystem that path
  is an empty directory while the game runs. Use `horizon storage locations` / `instance
  info` to inspect the real, separate store roots.
- `--quick-play-singleplayer <world>` passes the official `--quickPlayPath`/`--quickPlaySingleplayer`
  arguments so the client enters an existing world folder directly (used for automated
  gameplay tests); `--resolution WxH` forces `--width`/`--height`. Both are persisted in the
  supervisor session spec and shown in redacted `--dry-run` output.
- Orphan recovery after a supervisor crash: `process list` shows `orphaned`, `process status`
  verifies the game PID + start time, `process stop` kills the verified process and cleans
  the stale mount, `process recover` updates records and recovers stale workspaces.

## Virtual filesystem

```bash
horizon vfs list
horizon vfs status <session|instance>
horizon vfs unmount <session|instance>   # stale mounts only; active sessions must be stopped
horizon vfs recover [selector]           # unmount stale FUSE / finish orphaned compat staging
```

Logical layout exposed to Minecraft: `mods/`, `config/`, `resourcepacks/`, `shaderpacks/`,
`saves/` (encrypted), `libraries/`, `assets/`, `natives/`, `.fabric/`, `fabric/`, `logs/`
(encrypted + observed), everything else → metadata store `root/`. `.horizon` is hidden.

## Minecraft & Fabric

```bash
horizon minecraft versions [--type release|snapshot|old_beta|old_alpha|all] [--limit N] [--refresh]
horizon minecraft info <version>
horizon minecraft install <version> --instance <name>       # vanilla into an instance
horizon fabric versions <minecraft>
horizon fabric install <minecraft> [--loader latest|<ver>]  # cache profile+libraries in object pool
horizon fabric install <minecraft> --loader <ver> --instance <name>
```

## Modpacks (.mrpack)

```bash
horizon modpack import <file.mrpack> [--name <instance>]
horizon modpack export <instance> <file.mrpack> [--include-worlds]
```

Import validates structure/index/paths/hashes, installs Minecraft + Fabric, downloads and
verifies external files, distributes files into independent stores, applies `overrides/`
then `client-overrides/`, checks dependencies, verifies stores and rolls back on failure.
Export excludes logs, worlds (unless `--include-worlds`), keys, tokens and internal metadata.

## Mods

```bash
horizon mod list --instance <name>
horizon mod install <local.jar> --instance <name>
horizon mod install-modrinth <project-or-slug> --instance <name> [--version <id>] [--with-deps]
horizon mod install-curseforge <mod-id> --instance <name> [--file <file-id>] [--with-deps]
horizon mod search <query> --instance <name> [--limit N]
horizon mod remove <selector> --instance <name>
horizon mod enable <selector> --instance <name>
horizon mod disable <selector> --instance <name>
horizon mod update <selector> --instance <name>      # Modrinth-installed mods
horizon mod deps --instance <name>                   # dependency/conflict report; non-zero on issues
horizon mod info <selector> --instance <name>
```

Selectors match file name, mod id, item id or id prefix. Disabled mods are stored as
`<file>.jar.disabled` in the mods store. CurseForge requires `mods.curseforge_api_key` or
`HORIZON_CURSEFORGE_API_KEY`; files without a third-party download URL are refused with a
clear message (ToS compliant).

## Resource packs, shaders, worlds

```bash
horizon resource install <file-or-dir> --instance <name>
horizon resource list --instance <name>
horizon resource remove <selector> --instance <name>
horizon shader install <file-or-dir> --instance <name>
horizon shader list --instance <name>
horizon shader remove <selector> --instance <name>
horizon world list --instance <name>
horizon world import <dir> --instance <name> [--name <folder>]
horizon world export <folder> <dir> --instance <name>
horizon world delete <folder> --instance <name> --yes
```

## Microsoft authentication

```bash
horizon auth login [--client-id <public-client-id>] [--timeout 300] [--open]
horizon auth status
horizon auth refresh
horizon auth logout
horizon auth check [--offline]
```

`auth login` prints the Microsoft OAuth2 Authorization Code + PKCE URL and listens on a
loopback callback (`127.0.0.1`, redirect URI `http://localhost:<port>/callback`). The
public client id must be supplied by the operator (`auth.client_id` /
`HORIZON_MS_CLIENT_ID`, never a secret; never hard-coded). `auth check` diagnoses operator
readiness (client id validity, endpoints, token storage, stored-session metadata,
endpoint reachability) without printing tokens. See `docs/AUTH.md`.

## Logs (HLOG)

```bash
horizon logs list
horizon logs analyze --session latest|<id> [--password <pw>]
horizon logs decode <file.hlog> [--password <pw>] [--out <file>]
horizon logs export --session latest|<id> --format text|json|jsonl [--redact] [--out <file>] [--password <pw>]
horizon logs redact <file.hlog> [--output <out.hlog>] [--password <pw>] [--new-password <pw>]
horizon logs ai-export --session latest|<id> --consent [--out <file>] [--agent <label>] [--max-records N] [--no-personal-redaction]
```

`ai-export` refuses to run without `--consent`, applies AI redaction (tokens, secrets,
emails, home paths, UUIDs, public IPs), limits output to the selected session, and records
an audit entry in the registry.

## Licensing

```bash
horizon license activate <key>
horizon license status
horizon license validate
horizon license renew
horizon license deactivate
horizon license machine-id
```

Separate backend binary:

```bash
horizon-license-server keygen --out-dir ./keys
horizon-license-server issue --db licenses.db --holder "ACME" --days 365 --max-devices 3
horizon-license-server revoke --db licenses.db --key HZRN-... | --id <license-id>
horizon-license-server list --db licenses.db
horizon-license-server devices --db licenses.db --license-id <id>
horizon-license-server serve --db licenses.db --key-file ./keys/license-server.key \
        --listen 127.0.0.1:8787 [--webhook-secret-file ./webhook.secret]
horizon-license-server sign-update-manifest --key-file ./keys/license-server.key \
        --input manifest.json --output manifest.signed.json
horizon-license-server public-key --key-file ./keys/license-server.key
```

Backend endpoints: `GET /v1/health`, `GET /v1/public-key`, `POST /v1/activate`,
`POST /v1/validate`, `POST /v1/renew`, `POST /v1/deactivate`, `POST /v1/payments/webhook`
(HMAC-SHA256 `X-Horizon-Signature`; events `payment.succeeded`, `subscription.renewed`,
`payment.refunded`; idempotent by `event_id`).

## Updates

```bash
horizon update check [--channel stable] [--url <manifest-url>]
horizon update apply [--channel stable] [--url <manifest-url>]
```

Signed envelope format (`horizon-update-v1`): `{format, alg, key_id, payload, signature}`;
signature covers the base64 payload; payload JSON contains `format`, `version`, `channel`,
`notes`, optional `min_version`, and `assets` with `os`, `arch`, `url`, `size`, `sha256`.

## Hidden

`horizon _supervise <spec.json>` – internal supervisor entry point (do not call directly).
