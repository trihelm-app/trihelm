#!/usr/bin/env bash
# Build and sign an update manifest for the Trihelm client.
# Usage: .github/scripts/make-update.sh <new-trihelm.exe> <version> [updates-dir] [notes]
# Signing key (never passed in argv): $TRIHELM_UPDATE_SIGNING_KEY (hex),
# $TRIHELM_UPDATE_SIGNING_KEY_FILE, or ~/.config/trihelm/update-signing.key.
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <new-trihelm.exe> <version> [updates-dir] [notes]" >&2
  exit 2
fi

EXE="$1"
VERSION="$2"
DIR="${3:-/var/lib/trihelm/updates}"
NOTES="${4:-Обновление Trihelm $VERSION}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
DEFAULT_KEY_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/trihelm/update-signing.key"

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]]; then
  echo "некорректная версия: $VERSION (ожидается X.Y.Z или X.Y.Z-pre)" >&2
  exit 2
fi
if [ ! -f "$EXE" ] || [ ! -r "$EXE" ]; then
  echo "файл не найден или недоступен: $EXE" >&2
  exit 2
fi
for tool in python3 cargo; do
  command -v "$tool" >/dev/null 2>&1 || { echo "нужен $tool" >&2; exit 1; }
done

PINNED_PUBLIC_KEY="14056e5de55f7cde36bb1742180b302813fbd5446c3a267e05616d000c771a28"
KEY_FILE="${TRIHELM_UPDATE_SIGNING_KEY_FILE:-$DEFAULT_KEY_FILE}"

run_tool() {
  env -u TRIHELM_UPDATE_SIGNING_KEY -u TRIHELM_UPDATE_SIGNING_KEY_FILE -u TRIHELM_UPDATE_EPHEMERAL \
    cargo run --locked -q -p trihelm-client-core --example update_tool -- "$@"
}

EPHEMERAL=0
if [ -n "${TRIHELM_UPDATE_SIGNING_KEY:-}" ]; then
  SIGNING_KEY="$TRIHELM_UPDATE_SIGNING_KEY"
  # Do not let cargo (or its build scripts) inherit the secret through env.
  unset TRIHELM_UPDATE_SIGNING_KEY
elif [ -r "$KEY_FILE" ]; then
  SIGNING_KEY="$(tr -d '[:space:]' < "$KEY_FILE")"
elif [ "${TRIHELM_UPDATE_EPHEMERAL:-0}" = "1" ]; then
  KEYGEN="$(cd "$REPO" && run_tool keygen)"
  SIGNING_KEY="$(printf '%s\n' "$KEYGEN" | sed -n 's/^secret_hex=//p')"
  EPHEMERAL=1
  echo "предупреждение: ключ подписи не задан, используется эфемерный ключ (dry-run)" >&2
else
  echo "нет ключа подписи: задайте TRIHELM_UPDATE_SIGNING_KEY или положите ключ в $KEY_FILE" >&2
  exit 1
fi
SIGNING_KEY="$(printf '%s' "$SIGNING_KEY" | tr -d '[:space:]')"
export -n SIGNING_KEY 2>/dev/null || true
if [[ ! "$SIGNING_KEY" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "ключ подписи некорректен: нужен 64-символьный hex" >&2
  exit 1
fi

mkdir -p "$DIR"
DIR="$(cd "$DIR" && pwd)"
if command -v flock >/dev/null 2>&1; then
  exec 9<"$DIR"
  if ! flock -w 120 9; then
    echo "каталог обновлений занят другим процессом: $DIR" >&2
    exit 1
  fi
fi

STAGE="$(mktemp -d "$DIR/.update-stage.XXXXXX")"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT
chmod 700 "$STAGE"

NAME="trihelm-$VERSION.exe"
install -m 0644 "$EXE" "$STAGE/$NAME"

SHA_SIZE="$(cd "$REPO" && run_tool sha "$STAGE/$NAME")"
read -r SHA SIZE <<<"$SHA_SIZE"
if [[ ! "$SHA" =~ ^[0-9a-f]{64}$ ]] || [[ ! "$SIZE" =~ ^[0-9]+$ ]]; then
  echo "не удалось получить sha256 и размер пакета" >&2
  exit 1
fi

python3 - "$STAGE/latest.json" "$VERSION" "$NAME" "$SHA" "$SIZE" "$NOTES" <<'PY'
import json
import sys

out_path, version, name, sha, size, notes = sys.argv[1:7]
manifest = {
    "version": version,
    "url": f"/updates/{name}",
    "sha256": sha,
    "size": int(size),
    "notes": notes,
    "signature": "",
}
payload = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(payload)
PY

# The secret goes to update_tool only over stdin, never argv/env.
(
  cd "$REPO"
  printf '%s\n' "$SIGNING_KEY" | run_tool sign "$STAGE/latest.json"
  PUBLIC="$(printf '%s\n' "$SIGNING_KEY" | run_tool public)"
  PUBLIC="$(printf '%s' "$PUBLIC" | tr -d '[:space:]')"
  if [[ ! "$PUBLIC" =~ ^[0-9a-f]{64}$ ]]; then
    echo "не удалось получить публичный ключ из секрета" >&2
    exit 1
  fi
  if [ "$EPHEMERAL" != "1" ] && [ "$PUBLIC" != "$PINNED_PUBLIC_KEY" ]; then
    echo "публичный ключ подписи не совпадает с закреплённым: $PUBLIC" >&2
    exit 1
  fi
  run_tool verify "$STAGE/latest.json" "$PUBLIC"
)

chmod 0644 "$STAGE/$NAME" "$STAGE/latest.json"
mv -f "$STAGE/$NAME" "$DIR/$NAME"
mv -f "$STAGE/latest.json" "$DIR/latest.json"
echo "Готово: $DIR/latest.json -> /updates/$NAME ($SIZE байт, sha256 $SHA)"
