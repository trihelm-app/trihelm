#!/usr/bin/env bash
# Build the production Trihelm image and verify the safe Docker profile:
# init -> serve -> health -> TLS /api/v1/info -> embedded web bundle -> Docker CLI -> fingerprint.
# Uses a temporary data directory; never touches host /var/lib/trihelm or the real container.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

IMAGE="${TRIHELM_SMOKE_IMAGE:-trihelm-smoke:local}"
SUFFIX="$$-$RANDOM"
NAME="trihelm-smoke-$SUFFIX"
UID_NUM="$(id -u)"
GID_NUM="$(id -g)"
DOCKER_GID="$(stat -c '%g' /var/run/docker.sock)"
# Named volumes work both on a local Docker daemon and through a forwarded docker
# socket : container-side /tmp paths are not visible to the host.
DATA_VOLUME="trihelm-smoke-data-$SUFFIX"
HOME_VOLUME="trihelm-smoke-home-$SUFFIX"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm -f "$DATA_VOLUME" "$HOME_VOLUME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> build $IMAGE (uid=$UID_NUM gid=$GID_NUM)"
docker build -q \
  --build-arg "TRIHELM_UID=$UID_NUM" \
  --build-arg "TRIHELM_GID=$GID_NUM" \
  -f deploy/docker/Dockerfile \
  -t "$IMAGE" .

echo "==> init"
SMOKE_PASSWORD="trihelm-smoke-$(date +%s)-correct-horse"
INIT_OUT="$(printf '%s\n' "$SMOKE_PASSWORD" | docker run --rm -i \
  -v "$DATA_VOLUME:/var/lib/trihelm" \
  -v "$HOME_VOLUME:/home/admin" \
  "$IMAGE" init)"
printf '%s\n' "$INIT_OUT" | grep -q 'TOTP secret:'
printf '%s\n' "$INIT_OUT" | grep -q 'Резервные коды'
INIT_UID="$(docker run --rm \
  -v "$DATA_VOLUME:/var/lib/trihelm" \
  --entrypoint sh "$IMAGE" -c \
  'test -f /var/lib/trihelm/trihelm.db && test -f /var/lib/trihelm/master.key && stat -c %u /var/lib/trihelm/trihelm.db')"
test "$INIT_UID" = "$UID_NUM"

echo "==> start"
docker run -d --name "$NAME" \
  -v "$DATA_VOLUME:/var/lib/trihelm" \
  -v "$HOME_VOLUME:/home/admin" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --group-add "$DOCKER_GID" \
  -e TRIHELM_NAME=smoke-server \
  -e TRIHELM_FILES_ROOTS=/home/admin \
  -e TRIHELM_TLS_SAN_IPS=127.0.0.1 \
  "$IMAGE" serve >/dev/null

PORT=9443
READY=0
for _ in $(seq 1 40); do
  if docker exec "$NAME" bash -c 'exec 3<>/dev/tcp/127.0.0.1/8788' >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.25
done
if [ "$READY" -ne 1 ]; then
  echo "agent did not start" >&2
  docker logs "$NAME" >&2 || true
  exit 1
fi

echo "==> health + info"
INFO="$(docker exec "$NAME" curl -fsS --max-time 5 "https://127.0.0.1:$PORT/api/v1/info" --insecure)"
printf '%s\n' "$INFO" | grep -q '"name":"smoke-server"'
printf '%s\n' "$INFO" | grep -q '"firewall":false'
printf '%s\n' "$INFO" | grep -q '"services":false'
printf '%s\n' "$INFO" | grep -q '"docker":true'

echo "==> web client"
WEB_INDEX="$(docker exec "$NAME" curl -fsS --max-time 5 "https://127.0.0.1:$PORT/" --insecure)"
printf '%s\n' "$WEB_INDEX" | grep -q '<title>Trihelm</title>'
WASM_HEADERS="$(docker exec "$NAME" curl -fsSI --max-time 5 "https://127.0.0.1:$PORT/app_bg.wasm" --insecure | tr -d '\r')"
printf '%s\n' "$WASM_HEADERS" | grep -qi '^content-type: application/wasm$'
printf '%s\n' "$WASM_HEADERS" | grep -qi '^x-frame-options: DENY$'
docker exec "$NAME" curl -fsS --max-time 5 -o /dev/null "https://127.0.0.1:$PORT/app.js" --insecure

echo "==> docker socket"
docker exec "$NAME" docker ps --format '{{.Names}}' >/dev/null

echo "==> fingerprint"
FP="$(docker run --rm -v "$DATA_VOLUME:/var/lib/trihelm" "$IMAGE" fingerprint)"
[ "${#FP}" -eq 64 ]

echo "DOCKER_SMOKE_OK port=$PORT fingerprint=${FP:0:12}…"
