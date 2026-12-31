#!/usr/bin/env bash
# Prepare a Flatpak build directory and build org.horizon.Horizon with flatpak-builder.
# NOTE: flatpak-builder + the org.freedesktop.Sdk runtime are required. They are
# not installed on the A0 audit host; the manifest is provided for CI/packagers.
# FUSE note: inside the Flatpak sandbox /dev/fuse is exposed by --device=all and
# home is writable, so the FUSE VFS works when the host permits unprivileged FUSE;
# otherwise HORIZON reports and uses its compatibility mode.
# Usage: packaging/flatpak/build_flatpak.sh <horizon-bin> <license-server-bin> <project-root> <out-dir>
set -euo pipefail
HORIZON_BIN="${1:?horizon binary}"
LICENSE_BIN="${2:?license-server binary}"
ROOT="${3:?project root}"
OUT="${4:-$ROOT/dist}"
if ! command -v flatpak-builder >/dev/null 2>&1; then
  echo "flatpak-builder is not installed; cannot build the Flatpak bundle." >&2
  echo "Install flatpak-builder and org.freedesktop.Sdk//24.08, then re-run this script." >&2
  exit 2
fi
BUILD="$ROOT/packaging/flatpak/.build"
rm -rf "$BUILD"
mkdir -p "$BUILD/docs" "$OUT"
cp "$HORIZON_BIN" "$LICENSE_BIN" "$ROOT/PROGRESS.md" "$ROOT/KNOWN_ISSUES.md" "$ROOT/README.md" "$BUILD/"
cp -r "$ROOT/docs/." "$BUILD/docs/"
cp "$ROOT/packaging/appimage/.build/HORIZON.AppDir/horizon.desktop" "$BUILD/horizon.desktop"
cp "$ROOT/packaging/appimage/.build/HORIZON.AppDir/horizon.png" "$BUILD/horizon.png"
cp "$ROOT/packaging/flatpak/org.horizon.Horizon.json" "$BUILD/"
cd "$BUILD"
flatpak-builder --force-clean --repo="$BUILD/repo" "$BUILD/build" org.horizon.Horizon.json
flatpak build-bundle "$BUILD/repo" "$OUT/HORIZON-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)-x86_64.flatpak" org.horizon.Horizon
ls -l "$OUT"/*.flatpak
