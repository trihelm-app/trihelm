#!/usr/bin/env bash
# Render all Rune headless scenes into desktop (1280x800 @2x) and mobile (390x844) snapshots.
# Usage: .github/scripts/capture-screenshots.sh [OUT_DIR]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${1:-$ROOT/docs/screenshots}"
BIN="${TRIHELM_BIN:-$ROOT/client/target/debug/trihelm}"

if [ ! -x "$BIN" ]; then
  echo "trihelm binary not found: $BIN (build it with: cd client && cargo +1.99.1 build --locked)" >&2
  exit 1
fi

DESKTOP_SCENES=(
  onboarding login overview overview-dark servers remote monitor terminal terminal-tty terminal-profiles
  security settings confirm stepup docker network network-interfaces network-ports
  network-firewall files files-upload files-disks files-trash files-search services logs packages host-users policies resources palette collapsed
)
MOBILE_SCENES=(overview servers remote monitor docker network files files-upload logs packages host-users policies settings palette)

mkdir -p "$OUT/mobile"
for scene in "${DESKTOP_SCENES[@]}"; do
  echo "desktop: $scene"
  "$BIN" --snap "$OUT/$scene.png" --scene "$scene" --size 1280x800 >/dev/null
done
for scene in "${MOBILE_SCENES[@]}"; do
  echo "mobile: $scene"
  "$BIN" --snap "$OUT/mobile/$scene.png" --scene "$scene" --size 390x844 --scale 1 >/dev/null
done
echo "SCREENSHOTS_OK out=$OUT"
