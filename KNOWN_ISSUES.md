# HORIZON – Known Issues & Limitations

This file is updated honestly as stages progress. Items marked **open** are not fully
resolved.

## Environment / distribution

1. **Working directory on exFAT** – the project lives on an exFAT pendrive (no Unix
   permissions, hard links or symlinks). Build artifacts are redirected to
   `~/.cache/horizon-target`; tests run in `/tmp` (tmpfs). Running HORIZON itself with
   `HORIZON_HOME` on exFAT works, but hard-link sharing degrades to verified copies and
   chmod-based protections are ineffective on that filesystem.
2. **Other distributions/desktops not executed** – only Nobara 44 (Fedora family, KDE,
   Wayland) was exercised, including a real Minecraft 1.21.11 + Fabric 0.20.1 launch on
   the host GPU/Wayland desktop. Fedora, Debian, Ubuntu, Arch, GNOME, X11, and specific
   NVIDIA/AMD/Intel GPU paths are supported by design/packaging but not CI-tested in this
   run. (**open**)
3. **Flatpak bundle** – `flatpak-builder` and `org.freedesktop.Sdk//24.08` are not
   installed on the audit host; the Flatpak manifest and build script are provided but a
   `.flatpak` bundle was not built locally (RPM, DEB and AppImage were built and verified).
   (**open**)
4. **FUSE inside Flatpak** – requires `--device=all` and host permissions for
   `fusermount3`; if FUSE is blocked in the sandbox, HORIZON reports compatibility mode.

## Minecraft / Fabric engine

5. **Real Microsoft login not executed against live Microsoft servers** – no operator
   Azure public client id exists in this environment. The flow is implemented (OAuth2
   Authorization Code + PKCE S256, state, loopback redirect `http://localhost:<port>/callback`,
   refresh, XUID from XSTS `xid`, entitlements 401 handling) and tested against a local mock
   of all endpoints; `horizon auth check` diagnoses operator readiness and the REAL endpoints
   were probed without credentials (`real_auth_probe`, ignored): reachability and parsed real
   OAuth/Xbox errors. A real sign-in needs an operator-registered public client id (personal
   Microsoft accounts, redirect URI `http://localhost/callback`, no client secret; exact
   steps in `docs/AUTH.md`) and a Microsoft account that owns Minecraft: Java Edition. No
   client id was invented or copied from another launcher. A first real login attempt in
   A16/A17 reached Microsoft, Xbox Live and XSTS successfully with an operator-registered
   personal app, but `authentication/login_with_xbox` answered HTTP 403
   `Invalid app registration, see https://aka.ms/AppRegInfo`: Mojang manually allow-lists
   third-party applications for the Java Edition game service APIs
   (`https://aka.ms/mce-reviewappid`). HORIZON now reports this exact case with the review
   hint. Real login therefore remains blocked until the operator's app is approved by
   Mojang (or an already allow-listed client is used). (**open**; external Mojang review)
6. **Real Minecraft client execution & real modpacks** – A15 verified the real install and
   launch of Minecraft 1.21.11 + Fabric 0.20.1 + JRE 21.0.13.1 through FUSE on the host
   GPU/Wayland desktop with a synthetic QA session token (expected 401 auth/Realms noise).
   A17 ran real Modrinth `.mrpack` packs end-to-end (import, hash/file verification on FUSE,
   real client launch with Fabric + mods, XTest gameplay with screenshots/video, in-game
   save & clean quit, world export + stats/NBT verification, backup, restore, relaunch;
   details in `PROGRESS.md` A17). Gameplay ran on an isolated Xephyr 854x480 virtual X
   server with Mesa llvmpipe software OpenGL to avoid interfering with the active desktop
   session; interactive host-GPU gameplay with real modpacks, audio hardware and versions
   requiring Java 25 (26.x) were not exercised. (**partially validated**)
7. **Legacy versions (< 1.7.2)** – versions with asset indexes that lack per-object data
   ("legacy"/"pre-1.6" indexes) are not fully mapped; a warning is emitted. Old beta/alpha
   versions that rely on the old `minecraftArguments` string and legacy natives are
   supported in code and unit-tested with synthetic data.
8. **Fabric dependency diagnostics** – jar-in-jar nested modules (`META-INF/jars/*.jar`)
   are scanned up to depth 2 (budget: 512 jars, 64 MiB each) for their ids and versions
   (Fabric API modules, `c2me-base`, ...), and `mixinextras` is treated as provided by
   Fabric Loader >= 0.15. Instances imported before this A17 fix keep their previously
   stored metadata until re-imported/reinstalled. `--with-deps` auto-install still relies
   on Modrinth dependency metadata or installed ids/provides; local JARs without metadata
   are reported by `horizon mod deps`, not auto-downloaded.
9. **CurseForge** – requires an operator API key; files whose authors disabled third-party
   downloads are refused with instructions to install manually. Real API calls were not
   executed against CurseForge servers (tested against a local mock).

## Storage / VFS

10. **Compatibility mode decrypted staging** – worlds and observed logs are briefly
    plaintext in `$XDG_RUNTIME_DIR/horizon/staging/<session>` while the game runs; the
    mode is always reported and the staging dir is tmpfs on typical desktops. Crash
    recovery via `.horizon-compat.json` / `horizon vfs recover`.
11. **Compatibility mode COW** – plain store symlinks bypass FUSE copy-on-write, so a mod
    mutating files under `libraries/` in compat mode could alter a shared read-only pool
    object if it explicitly chmods/overwrites it. FUSE mode breaks links on write. (**open
    limitation of fallback mode**)
12. **HENC crash semantics** – extending a file writes data chunks before updating the
    header length; a crash between both steps can leave the last extension beyond the
    recorded plaintext length. No rollback journal inside HENC.
13. **Backups skip symlinks** – symlinks inside stores are skipped during backup with a
    warning; manifest-recognised files are backed up.
14. **HLOG block length prefix** – on-disk ciphertext length is not authenticated directly;
    tampering is detected by AEAD/AAD or triggers bounded resynchronisation.
15. **Mods writing outside the instance dir** – absolute paths outside the logical game
    directory are outside VFS control (true for any user-space launcher).

## Licensing / updater

16. **Payment provider** – only the HMAC-authenticated webhook interface and documented
    payload schema exist; no real payment provider SDK/checkout is integrated (by
    requirement).
17. **License key delivery** – for `payment.succeeded` the backend returns the generated
    license key in the webhook response; a production integration must deliver it through
    the provider's fulfillment flow.
18. **TLS termination** – the license backend serves HTTP and is intended to run behind a
    TLS 1.3 reverse proxy (client enforces TLS 1.3); loopback HTTP is allowed only with
    `license.allow_insecure_http=true` for development/tests.
19. **Updater is CLI-binary focused** – `horizon update apply` replaces the running
    `horizon` executable; package-managed installs (RPM/DEB/Flatpak/AppImage) should
    update via the package manager instead.

## Logs / AI

20. **Mods may still write log files** – vanilla Log4j2 file logging is disabled via
    config; files created by mods under logical `logs/` are detected and reported, not
    prevented.


## A16 / A17 notes

21. **QA synthetic session UUID (test fixture)** – the ignored `real_env_seed` helper must
    use a UUID that does not resolve to a different real Mojang profile. Vanilla 1.21.11
    fetches the player profile by UUID from Mojang's session server; when the resolved name
    differs from `--username`, the integrated server's `isSingleplayerOwner` check fails and
    leaving a singleplayer world hangs forever on "Saving world" (reproduced with vanilla
    and modded clients; the old fixture used Notch's UUID 069a79f4-...). The fixture now
    uses the offline UUID of "HorizonDev" (`b293e557-8df0-393f-81ca-f06a69f99b77`). Not a
    product bug: real Microsoft logins have matching UUID and name.
22. **Lenient `fabric.mod.json`** – real mods ship UTF-8 BOMs and raw newlines/tabs inside
    JSON strings (seen in `vanilla-finest`: `macos-input-fixes`, `picturemode` and two more).
    `parse_mod_jar` now strips a BOM and escapes raw control characters inside strings, like
    Fabric Loader's lenient parser. Other Gson leniency (comments, single quotes, unquoted
    keys, trailing commas) is not implemented and would be rejected; none was present in
    the tested packs.
23. **Real-client automation scope** – A17 saves/quits via the in-game pause menu ("Save and
    Quit to Title") followed by `WM_DELETE_WINDOW` at the title screen (or directly by
    `WM_DELETE_WINDOW` on packs with heavily modded pause menus, e.g. Vanilla Finest); input
    via XTest on an isolated Xephyr display with llvmpipe. Physical GPU rendering, audio
    output, Wayland-native input, Realms/multiplayer and real Microsoft session behaviour
    were not part of the automated gameplay runs.
24. **Mods with built-in auto-updaters replace files in `mods/` at runtime** – observed with
    FlashbackSettings in Vanilla Finest: the mod downloaded 1.21.11-1.2.2, wrote
    `.autoupdate/state.json` and replaced its own JAR (`flashbacksettings-fabric-1.2.0.jar`)
    through the FUSE mount. The mods store contains the new JAR and the client launches, but
    HORIZON's mod registry still records the pre-update filename/version until the instance
    is re-imported or the mod is reinstalled.
25. **VFS mount visibility fallback** – since A17.1 the unified FUSE game directory exists
    only in the supervisor's/game's private user+mount namespace (hidden from the host
    filesystem). Since A17.2 the game's `PATH` starts with an `xdg-open` shim that maps
    folder requests under the merged game directory (e.g. Minecraft's "Open Resource Pack
    Folder") to the physical backing store and launches the opener through the user's
    systemd manager (host mount namespace), so a file manager started from inside the game
    no longer inherits the private namespace and shows the merged view. On systems where
    unprivileged user namespaces are disabled (`unshare` fails) the supervisor logs a
    warning and falls back to mounting in the host mount namespace, where the merged
    `mods/config/saves/...` view is visible while the game runs again. Compatibility mode
    (`--compat`) also exposes a staging directory by design. A process that deliberately
    navigates to the session's `game_dir` path from inside the game namespace (e.g. a mod
    spawning a custom helper without `xdg-open`) can still see the merged view there.
    Individual store files (e.g. mod JARs in the separate mods store) remain ordinary
    files of the invoking user and are still readable by that user/root – the game must be
    able to read them.
