#!/usr/bin/env bash
# Build the HORIZON RPM from an already-built release binary.
# Usage: packaging/rpm/build_rpm.sh <horizon-bin> <license-server-bin> <project-root> <out-dir>
set -euo pipefail
HORIZON_BIN="${1:?horizon binary}"
LICENSE_BIN="${2:?license-server binary}"
ROOT="${3:?project root}"
OUT="${4:-$ROOT/dist}"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
TOP="$(mktemp -d /tmp/horizon-rpm-XXXXXX)"
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
cp "$HORIZON_BIN" "$TOP/SOURCES/horizon"
cp "$LICENSE_BIN" "$TOP/SOURCES/horizon-license-server"
cp -r "$ROOT/docs" "$TOP/SOURCES/docs"
cp "$ROOT/PROGRESS.md" "$ROOT/KNOWN_ISSUES.md" "$ROOT/README.md" "$TOP/SOURCES/"
rpmbuild -bb \
  --define "_topdir $TOP" \
  --define "horizon_version $VERSION" \
  --define "_build_id_links none" \
  --define "debug_package %{nil}" \
  "$ROOT/packaging/rpm/horizon.spec"
mkdir -p "$OUT"
cp "$TOP"/RPMS/x86_64/horizon-"$VERSION"-*.rpm "$OUT/"
ls -l "$OUT"/horizon-"$VERSION"-*.rpm
