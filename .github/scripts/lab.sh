#!/usr/bin/env bash
# Persistent Trihelm test lab: agent container published on loopback by default
# (opt-in LAN via TRIHELM_LAB_BIND=0.0.0.0) and a client-e2e container.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
COMPOSE=(docker compose -f deploy/lab/docker-compose.yml)
BIND="${TRIHELM_LAB_BIND:-127.0.0.1}"
case "${1:-up}" in
  up)
    "${COMPOSE[@]}" up -d --build agent
    echo "waiting for agent..."
    for _ in $(seq 1 120); do
      if docker exec trihelm-lab-agent test -s /shared/fingerprint 2>/dev/null; then break; fi
      sleep 0.5
    done
    "${COMPOSE[@]}" exec -T agent test -s /shared/fingerprint
    if [ "$BIND" = "127.0.0.1" ] || [ "$BIND" = "localhost" ]; then
      echo "agent is up on https://127.0.0.1:19443 (container port 9443)"
      echo "LAN access is opt-in: TRIHELM_LAB_BIND=0.0.0.0 ./.github/scripts/lab.sh up"
    elif [ "$BIND" = "0.0.0.0" ]; then
      echo "agent is up on LAN port 19443 (container port 9443); use this host's LAN IP"
    else
      echo "agent is up on https://$BIND:19443 (container port 9443)"
    fi
    "$0" creds
    ;;
  down)
    "${COMPOSE[@]}" down --remove-orphans
    ;;
  reset)
    "${COMPOSE[@]}" down -v --remove-orphans
    "$ROOT/.github/scripts/lab.sh" up
    ;;
  test)
    "${COMPOSE[@]}" run --rm client-e2e
    ;;
  creds)
    docker exec trihelm-lab-agent sh -c 'echo "fingerprint: $(cat /shared/fingerprint)"; echo "totp_secret: $(cat /shared/totp_secret 2>/dev/null || true)"; echo "password: ${TRIHELM_PASSWORD:-trihelm-e2e-passphrase}"'
    echo
    echo "init output (QR and otpauth URI):"
    docker exec trihelm-lab-agent sh -c 'cat /shared/init.txt 2>/dev/null || echo "(already initialized; secret above)"'
    ;;
  status)
    docker ps --filter name=trihelm-lab --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
    state="$(docker inspect -f '{{.State.Status}}' trihelm-lab-agent 2>/dev/null || echo missing)"
    echo "agent container: $state"
    if docker exec trihelm-lab-agent timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8788' 2>/dev/null; then
      echo "health endpoint: reachable on 127.0.0.1:8788"
    else
      echo "health endpoint: unavailable"
    fi
    ;;
  logs)
    "${COMPOSE[@]}" logs -f agent
    ;;
  *)
    echo "usage: $0 {up|down|reset|test|creds|status|logs}" >&2
    exit 2
    ;;
esac
