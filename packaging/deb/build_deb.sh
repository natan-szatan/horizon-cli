#!/usr/bin/env bash
# Build the HORIZON .deb package. Uses dpkg-deb when available, otherwise
# constructs the ar archive directly (ar + tar), so no Debian tooling is required.
# Usage: packaging/deb/build_deb.sh <horizon-bin> <license-server-bin> <project-root> <out-dir>
set -euo pipefail
HORIZON_BIN="${1:?horizon binary}"
LICENSE_BIN="${2:?license-server binary}"
ROOT="${3:?project root}"
OUT="${4:-$ROOT/dist}"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
STAGE="$(mktemp -d /tmp/horizon-deb-XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/horizon_${VERSION}_${ARCH}"
mkdir -p "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/usr/share/doc/horizon"
install -m755 "$HORIZON_BIN" "$PKG/usr/bin/horizon"
install -m755 "$LICENSE_BIN" "$PKG/usr/bin/horizon-license-server"
cp -r "$ROOT/docs/." "$PKG/usr/share/doc/horizon/"
cp "$ROOT/PROGRESS.md" "$ROOT/KNOWN_ISSUES.md" "$ROOT/README.md" "$PKG/usr/share/doc/horizon/"
cat > "$PKG/DEBIAN/control" <<EOF
Package: horizon
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: HORIZON <noreply@horizon.invalid>
Installed-Size: $(du -sk "$PKG/usr" | cut -f1)
Depends: libc6 (>= 2.34), fuse3 | fuse
Recommends: libsecret-tools, xdg-utils
Description: HORIZON CLI - commercial Minecraft Fabric launcher
 Native Linux command-line launcher for Minecraft Java Edition with Fabric
 Loader support. Uses twelve independent component stores per instance,
 FUSE3 virtual filesystem with reported compatibility fallback, XChaCha20-
 Poly1305 encrypted private stores and HLOG diagnostics, detached process
 supervisor, Microsoft authentication, Ed25519 commercial licensing and a
 signed updater.
EOF
cat > "$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
# Package upgrades never touch user instances or configuration: all runtime
# state lives in XDG directories ($XDG_DATA_HOME, $XDG_CONFIG_HOME, ...).
# The registry applies forward-only SQLite schema migrations on first start.
exit 0
EOF
cat > "$PKG/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
exit 0
EOF
chmod 0755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/prerm"
(cd "$PKG" && find usr -type f -exec md5sum {} + > DEBIAN/md5sums)
mkdir -p "$OUT"
if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --build --root-owner-group "$PKG" "$OUT/horizon_${VERSION}_${ARCH}.deb"
else
  # Manual Debian package assembly: ar(debian-binary, control.tar.gz, data.tar.gz)
  WORK="$STAGE/ar"
  mkdir -p "$WORK"
  printf '2.0\n' > "$WORK/debian-binary"
  tar -C "$PKG/DEBIAN" -czf "$WORK/control.tar.gz" .
  tar -C "$PKG" --exclude=./DEBIAN -czf "$WORK/data.tar.gz" .
  (cd "$WORK" && ar rcs "$OUT/horizon_${VERSION}_${ARCH}.deb" debian-binary control.tar.gz data.tar.gz)
fi
ls -l "$OUT"/horizon_"${VERSION}"_*.deb
