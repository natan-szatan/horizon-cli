# HORIZON packaging

All packages install two binaries into `/usr/bin` (or AppDir/Flatpak equivalents):

- `horizon` – the CLI
- `horizon-license-server` – the separate commercial licensing backend

User data is **never** placed in package-managed directories: instances, registries,
stores, config and logs live in XDG user directories. Installing, upgrading or removing
a package therefore never deletes or migrates instances. The registry applies forward-only
SQLite schema migrations on first start; keep a copy of `~/.local/share/.horizon-registry/`
and the store base roots for backups.

Runtime dependencies (all optional at runtime except glibc):
- `fusermount3` (`fuse3` / `fuse` package) and `/dev/fuse` for FUSE mode; otherwise the
  launcher reports and uses compatibility mode.
- `secret-tool` (`libsecret-tools` / `libsecret`) for Secret Service token storage;
  otherwise an encrypted 0600 fallback file is used.
- `xdg-open` (optional, for `horizon auth login --open`).
- Network access for Mojang/Fabric/Adoptium/Modrinth/license endpoints.

No root privileges are required to launch the game or manage instances.

## RPM

```bash
packaging/rpm/build_rpm.sh <horizon-bin> <horizon-license-server-bin> <project-root> dist
sudo dnf install dist/horizon-0.1.0-1.*.rpm
sudo dnf remove horizon
```

## DEB

`build_deb.sh` uses `dpkg-deb` when available; otherwise it assembles the `.deb` with
`ar` + `tar` (no Debian tooling required).

```bash
packaging/deb/build_deb.sh <horizon-bin> <horizon-license-server-bin> <project-root> dist
sudo apt install ./dist/horizon_0.1.0_amd64.deb
sudo apt remove horizon
```

## AppImage

```bash
packaging/appimage/build_appimage.sh <horizon-bin> <horizon-license-server-bin> <project-root> dist
./dist/HORIZON-0.1.0-x86_64.AppImage --version
```

The AppDir is built with the real appimagetool binary (downloaded once into
`packaging/appimage/.cache/`). The AppImage relies on host `fusermount3` + `/dev/fuse` for
FUSE mode (compatibility mode otherwise); it is not bundled with an AppImage runtime
`libfuse` because HORIZON uses the pure-Rust `fuser` session and the system `fusermount3`.

## Flatpak

`packaging/flatpak/org.horizon.Horizon.json` is a complete manifest for
`org.freedesktop.Platform//24.08` using prebuilt binaries as sources. Building requires
`flatpak-builder` and the SDK runtime:

```bash
packaging/flatpak/build_flatpak.sh <horizon-bin> <horizon-license-server-bin> <project-root> dist
flatpak install --user dist/HORIZON-0.1.0-x86_64.flatpak
```

The manifest grants `--device=all` (for `/dev/fuse`), filesystem access and network so the
FUSE VFS and detached supervisor work. Without `fusermount3`/`/dev/fuse` access inside the
sandbox, HORIZON reports compatibility mode.

## Configuration migration on upgrade

- Registry: `PRAGMA user_version`; newer versions run forward migrations; a registry
  created by a newer schema is refused instead of being modified.
- Config JSON unknown fields are preserved by serde defaults where possible; new keys get
  defaults. Back up `~/.config/horizon/config.json` before major upgrades.
- Instances and stores are untouched by package upgrades (see `docs/STORAGE.md` for
  `storage rebuild-index` if the registry is lost).
