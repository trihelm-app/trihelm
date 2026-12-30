#!/usr/bin/env bash
# Two-container end-to-end test: agent and client-test on separate Docker containers/netns.
set -euo pipefail
cd "$(dirname "$0")/../.."
COMPOSE=(docker compose -f deploy/e2e/docker-compose.yml)

cleanup() {
  local code=$?
  trap - EXIT INT TERM
  "${COMPOSE[@]}" logs --no-color agent 2>/dev/null | tail -20 || true
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up --build --abort-on-container-exit --exit-code-from client-test
