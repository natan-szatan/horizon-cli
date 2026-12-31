# HORIZON CLI

A native Linux command-line launcher for **Minecraft: Java Edition + Fabric** built around a
**distributed per-component instance storage model**, a FUSE3 virtual filesystem with a
reported compatibility fallback, encrypted private stores, an own binary encrypted
diagnostic log format (HLOG), a detached process supervisor, Microsoft authentication,
Ed25519 licensing and signed self-updates.

HORIZON is a CLI program. It contains no GTK/Qt/GUI code and requires no root for normal
use.

> Application name: **HORIZON CLI** (contains none of the restricted names: Mojang,
> Minecraft, Microsoft, Live, Xbox, Discord, Hypixel).

## Authentication and API usage

HORIZON signs the user in with **their own Microsoft account** using the official
Microsoft identity platform and Minecraft Java authentication flow:

1. OAuth 2.0 Authorization Code + **PKCE (S256)** as a **public client** (no client secret),
   loopback redirect `http://localhost:<ephemeral-port>/callback` (register
   `http://localhost/callback`), `state` validation, scope `XboxLive.signin offline_access`.
2. Xbox Live (`user.auth.xboxlive.com/user/authenticate`) → XSTS
   (`xsts.auth.xboxlive.com/xsts/authorize`, relying party `rp://api.minecraftservices.com/`)
   → Minecraft Services (`api.minecraftservices.com/authentication/login_with_xbox`).
3. Minecraft profile (`/minecraft/profile`, UUID + name) and game ownership
   (`/entitlements/mcstore`).

Authentication is **required** before any game launch: the launcher refuses to start the
game without a successfully authenticated session, and accounts without a Minecraft: Java
Edition profile are refused during login. HORIZON does not bypass or disable
authentication, ownership or license checks, does not redistribute the game, does not
provide access to servers or sites on the user's behalf, and does not collect telemetry.

- Access/refresh tokens are stored locally in the OS Secret Service (`secret-tool`) or an
  encrypted `0600` fallback file (XChaCha20-Poly1305) and are redacted from all logs and
  streamed output.
- The real login flow requires the operator's own Azure app registration (public client,
  no secret) to be on **Mojang's allow list** for the Java Edition game service APIs
  (`https://aka.ms/mce-reviewappid`); a new app registration receives HTTP 403
  `Invalid app registration` from Minecraft Services until approved.
- Other network APIs used are public metadata/download endpoints only: Mojang version
  manifest/piston-data, Fabric Meta, Modrinth API/CDN, Adoptium API (or an explicit local
  Java path). No multiplayer, Realms or social APIs are used.

See `docs/AUTH.md` for the complete operator checklist and error catalogue, and
`docs/SECURITY.md` for the token/log security model.

## Screenshots

Real client runs with real Modrinth modpacks (Minecraft 1.21.11 + Fabric):

| FPS Modpack (9 mods) | Vanilla Finest (170 mods) |
|---|---|
| ![FPS Modpack](docs/screenshots/fps-gameplay.png) | ![Vanilla Finest](docs/screenshots/vanilla-finest-gameplay.png) |

![Pause menu](docs/screenshots/adrenaline-pause-menu.png)

## Key features

- **Distributed storage**: every instance has 12 independent stores (`mods`, `config`,
  `resourcepacks`, `shaders`, `worlds`, `libraries`, `assets`, `runtime`, `fabric`,
  `metadata`, `logs`, `backups`), each in its own directory with its own UUID under
  configurable per-kind roots (`storage.roots.<kind>`); there is no single instance folder
  holding the game files. Private stores (`worlds`, `logs`, `backups`) are encrypted at
  rest (HENC, per-store keys).
- **Virtual filesystem**: FUSE3 exposes the logical game layout to the unmodified
  Minecraft client; since A17 the unified mount exists only inside the supervisor's/game's
  private user+mount namespace (hidden from the host filesystem), with an `xdg-open` shim
  so folder-open actions from the game open the physical backing stores. Compatibility
  mode (symlinks + staging) is reported explicitly when FUSE is unavailable.
- **Minecraft/Fabric installs** from official APIs, platform rules, libraries/assets/
  natives, Adoptium JRE or an explicit local Java.
- **Modpacks**: `.mrpack` import/export, SHA-1/SHA-512 verification, overrides,
  jar-in-jar dependency awareness, resource/shader packs, datapacks, encrypted worlds.
- **Mods**: local JARs, Modrinth (search/install/update/dependencies), CurseForge API
  (operator key, ToS-compliant opt-out handling), enable/disable/remove.
- **Logs**: HLOG binary encrypted format, redaction, analysis, consent-gated AI diagnostic
  export, observed game/mod log detection.
- **Process supervision**: detached supervisor, live attach, verified stop, orphan
  recovery, per-session HLOG.
- **Licensing & updates**: Ed25519-signed license tokens, separate backend
  (`horizon-license-server`) with device limits, offline grace and payment webhook
  interface; signed atomic self-updates.

## Quick start (from source)

Requirements: Linux x86_64, Rust stable (`rustc`/`cargo`), `fusermount3` + `/dev/fuse`
(optional; otherwise HORIZON reports and uses compatibility mode).

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="$HOME/.cache/horizon-target"   # optional; keeps target off exFAT
cargo build --release -p horizon-cli -p horizon-license-server
export PATH="$CARGO_TARGET_DIR/release:$PATH"

horizon doctor
horizon config set license.public_key <base64-ed25519-public-key>
horizon config set license.server_url https://license.example.com
horizon license activate HZRN-XXXX-XXXX-XXXX-XXXX
horizon config set auth.client_id <public-oauth-client-id>   # never a client secret
horizon auth check
horizon auth login --open
horizon instance create survival --minecraft 1.21.11 --loader fabric --ram 4096
horizon launch survival --detach
horizon process list
```

## Tests

```bash
./scripts/run-tests.sh
```

Current result: **43 passed, 0 failed, 2 ignored** (the ignored ones are a network probe of
the real Microsoft/Xbox/Minecraft endpoints without credentials and a QA session-seeding
helper used only for automated real-client tests). FUSE tests perform real mounts; real
modpack validation is summarized in `docs/COMPATIBILITY.md` and `PROGRESS.md` (A16/A17).

## Documentation

- `docs/ARCHITECTURE.md` – architecture and design decisions
- `docs/STORAGE.md` – distributed storage model, registry, relocation, rebuild, HENC
- `docs/SECURITY.md` – cryptography, HLOG format, token handling, licensing security, AI export
- `docs/AUTH.md` – Microsoft authentication: operator app registration, allow-list, errors
- `docs/COMMANDS.md` – complete command reference
- `docs/COMPATIBILITY.md` – Minecraft/Fabric/Java/mod compatibility notes and limits
- `docs/TESTING.md` – test suite, how to run it, verified results
- `docs/AUDIT.md` – environment audit
- `PROGRESS.md` – stage reports A0–A17 (tasks, files, test results, limitations)
- `KNOWN_ISSUES.md` – known limitations and unresolved items

## Status / limitations

- Real Microsoft login works up to Minecraft Services; completing it needs the operator's
  app registration to be approved by Mojang (allow-list), see `docs/AUTH.md`.
- Flatpak manifest is provided but a Flatpak bundle is not built here (RPM/DEB/AppImage
  build scripts are included in `packaging/`).
- Gameplay tests ran on an isolated Xephyr display with Mesa llvmpipe; a real GPU/Wayland
  launch was verified separately. Minecraft 26.x (Java 25) is supported in code but not
  exercised end-to-end. Details in `KNOWN_ISSUES.md`.
