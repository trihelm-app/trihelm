#!/usr/bin/env bash
# Build the Trihelm Rune web client (wasm32) and render its index.html with content hashes.
#
# Usage: .github/scripts/web-build.sh [--out DIR] [--dev] [--size] [--opt] [--size-report]
# Default output: dist/web
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CLIENT="$ROOT/client"
OUT="$ROOT/dist/web"
RUNE_ARGS=()

while (($#)); do
  case "$1" in
    --out)
      OUT="${2:?--out needs a directory}"
      shift 2
      ;;
    --out=*)
      OUT="${1#--out=}"
      shift
      ;;
    --dev|--size|--opt|--size-report|--report-json)
      RUNE_ARGS+=("$1")
      shift
      ;;
    -h|--help)
      sed -n '2,5p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      exit 2
      ;;
  esac
done

export RUSTUP_TOOLCHAIN="${TRIHELM_WEB_TOOLCHAIN:-1.99.1}"
if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo not found; install rustup with toolchain ${RUSTUP_TOOLCHAIN}" >&2
  exit 1
fi
if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "wasm-bindgen CLI not found; install it with: cargo install wasm-bindgen-cli --version 0.2.130 --locked" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT")"
OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"

echo "==> locating Rune web tooling"
META="$(cargo metadata --format-version 1 --locked --manifest-path "$CLIENT/Cargo.toml")"
RUNE_MANIFEST="$(printf '%s' "$META" | python3 -c '
import json, sys
m = json.load(sys.stdin)
p = next((p for p in m["packages"] if p["name"] == "rune"), None)
if p is None:
    sys.exit("rune package not found in client dependencies")
print(p["manifest_path"])
')"
RUNE_SCRIPT="$(cd "$(dirname "$RUNE_MANIFEST")/../.." && pwd)/scripts/web-build.sh"
if [ ! -f "$RUNE_SCRIPT" ]; then
  echo "Rune web-build.sh not found at $RUNE_SCRIPT" >&2
  exit 1
fi

echo "==> building trihelm-client for wasm32 (${RUNE_ARGS[*]:-release})"
(
  cd "$CLIENT"
  "$RUNE_SCRIPT" trihelm-client --no-html --out "$OUT" "${RUNE_ARGS[@]}"
)

echo "==> rendering web/index.html"
cp "$ROOT/client/web/favicon.svg" "$OUT/favicon.svg"
python3 - "$ROOT/client/web/index.html" "$OUT" <<'PY'
import gzip
import hashlib
import pathlib
import sys

template = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
for required in ("app.js", "app_bg.wasm"):
    if not (out / required).is_file():
        sys.exit(f"web build did not produce {required}")

def digest(name: str) -> str:
    return hashlib.sha256((out / name).read_bytes()).hexdigest()[:16]

html = template.read_text(encoding="utf-8")
html = html.replace("__JS_HASH__", digest("app.js")).replace("__WASM_HASH__", digest("app_bg.wasm"))
if "__JS_HASH__" in html or "__WASM_HASH__" in html:
    sys.exit("unreplaced placeholder in index.html template")
(out / "index.html").write_text(html, encoding="utf-8")

for stale in out.rglob("*.gz"):
    if stale.is_file():
        stale.unlink()
for path in sorted(out.rglob("*")):
    if not path.is_file() or path.suffix not in (".js", ".wasm", ".json", ".css", ".svg"):
        continue
    if path.stat().st_size < 1024:
        continue
    target = path.with_name(path.name + ".gz")
    with open(target, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0) as gz:
            gz.write(path.read_bytes())
PY

echo "WEB_BUILD_OK out=$OUT"
