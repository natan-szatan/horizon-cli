#!/usr/bin/env bash
# Build release binaries and distribution packages (where tooling is available).
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/horizon-target}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build --release -p horizon-cli -p horizon-license-server
REL="$CARGO_TARGET_DIR/release"
mkdir -p dist
if command -v rpmbuild >/dev/null 2>&1; then
  bash packaging/rpm/build_rpm.sh "$REL/horizon" "$REL/horizon-license-server" "$ROOT" "$ROOT/dist"
else
  echo "rpmbuild not found; skipping RPM" >&2
fi
bash packaging/deb/build_deb.sh "$REL/horizon" "$REL/horizon-license-server" "$ROOT" "$ROOT/dist"
bash packaging/appimage/build_appimage.sh "$REL/horizon" "$REL/horizon-license-server" "$ROOT" "$ROOT/dist"
if command -v flatpak-builder >/dev/null 2>&1; then
  bash packaging/flatpak/build_flatpak.sh "$REL/horizon" "$REL/horizon-license-server" "$ROOT" "$ROOT/dist"
else
  echo "flatpak-builder not found; Flatpak manifest prepared in packaging/flatpak (bundle not built)" >&2
fi
ls -la dist
