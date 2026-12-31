#!/usr/bin/env bash
# HORIZON test suite runner. Building the CLI binary first is required for the
# CLI end-to-end test (it locates the binary next to the test executable).
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/horizon-target}"
cd "$(dirname "$0")/.."
cargo build -p horizon-cli
cargo test --workspace -- --test-threads=1
