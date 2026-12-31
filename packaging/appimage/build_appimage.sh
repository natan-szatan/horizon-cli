#!/usr/bin/env bash
# Build a HORIZON AppImage (type-2) from the release binary.
# Usage: packaging/appimage/build_appimage.sh <horizon-bin> <license-server-bin> <project-root> <out-dir>
# Requires network access the first time to fetch appimagetool into packaging/appimage/.cache.
set -euo pipefail
HORIZON_BIN="${1:?horizon binary}"
LICENSE_BIN="${2:?license-server binary}"
ROOT="${3:?project root}"
OUT="${4:-$ROOT/dist}"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
ARCH="${ARCH:-x86_64}"
APPDIR="$ROOT/packaging/appimage/.build/HORIZON.AppDir"
rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/doc/horizon" "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/256x256/apps"
install -m755 "$HORIZON_BIN" "$APPDIR/usr/bin/horizon"
install -m755 "$LICENSE_BIN" "$APPDIR/usr/bin/horizon-license-server"
cp -r "$ROOT/docs/." "$APPDIR/usr/share/doc/horizon/"
cp "$ROOT/PROGRESS.md" "$ROOT/KNOWN_ISSUES.md" "$ROOT/README.md" "$APPDIR/usr/share/doc/horizon/"

cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/horizon" "$@"
EOF
chmod 0755 "$APPDIR/AppRun"

cat > "$APPDIR/horizon.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=HORIZON CLI
Comment=Commercial Minecraft Fabric launcher with distributed storage
Exec=horizon
Icon=horizon
Terminal=true
Categories=Game;
EOF
cp "$APPDIR/horizon.desktop" "$APPDIR/usr/share/applications/horizon.desktop"

# Generate a simple 256x256 PNG icon using only Python's stdlib (zlib + struct).
python3 - "$APPDIR/usr/share/icons/hicolor/256x256/apps/horizon.png" <<'PY'
import struct, sys, zlib
w = h = 256
rows = []
for y in range(h):
    row = bytearray([0])
    for x in range(w):
        # Dark navy background with an amber horizon line and cyan sun.
        r, g, b, a = 16, 22, 38, 255
        if 150 <= y <= 162:
            r, g, b = 245, 166, 35
        dx, dy = x - 128, y - 128
        if 28 <= (dx * dx + dy * dy) ** 0.5 <= 52 and y < 150:
            r, g, b = 64, 196, 255
        row += bytes((r, g, b, a))
    rows.append(bytes(row))
raw = b"".join(rows)
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
open(sys.argv[1], "wb").write(png)
PY
cp "$APPDIR/usr/share/icons/hicolor/256x256/apps/horizon.png" "$APPDIR/horizon.png"
cp "$APPDIR/horizon.png" "$APPDIR/.DirIcon"

CACHE="$ROOT/packaging/appimage/.cache"
mkdir -p "$CACHE"
TOOL="$CACHE/appimagetool"
if [ ! -x "$TOOL" ]; then
  echo "Fetching appimagetool..."
  curl -sSL --max-time 120 -o "$CACHE/appimagetool" \
    "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${ARCH}.AppImage"
  chmod +x "$CACHE/appimagetool"
fi
mkdir -p "$OUT"
OUTFILE="$OUT/HORIZON-${VERSION}-${ARCH}.AppImage"
# appimagetool itself is an AppImage; run it extracted when FUSE is unavailable.
if "$TOOL" --version >/dev/null 2>&1; then
  ARCH="$ARCH" "$TOOL" --no-appstream "$APPDIR" "$OUTFILE"
else
  (cd "$CACHE" && "$TOOL" --appimage-extract >/dev/null 2>&1 || true)
  ARCH="$ARCH" "$CACHE/squashfs-root/AppRun" --no-appstream "$APPDIR" "$OUTFILE"
fi
chmod +x "$OUTFILE"
ls -l "$OUTFILE"
