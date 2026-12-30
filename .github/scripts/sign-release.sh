#!/usr/bin/env bash
# Sign SHA256SUMS with the release Ed25519 key, or with a throwaway key in --dry-run mode.
#
# Usage: .github/scripts/sign-release.sh <SHA256SUMS> [--dry-run]
# Env: TRIHELM_RELEASE_SIGNING_KEY (64 hex chars, never passed in argv if read from stdin below)
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: $0 <SHA256SUMS> [--dry-run]" >&2
  exit 2
fi

FILE="$1"
MODE="${2:-}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Public half of the update/release signing key embedded in the client (client/src/net.rs).
PINNED_PUBLIC_KEY="${TRIHELM_RELEASE_PUBLIC_KEY:-14056e5de55f7cde36bb1742180b302813fbd5446c3a267e05616d000c771a28}"
SIG="$FILE.sig"

run_tool() {
  if [ -n "${UPDATE_TOOL:-}" ]; then
    env -u TRIHELM_RELEASE_SIGNING_KEY "$UPDATE_TOOL" "$@"
  else
    env -u TRIHELM_RELEASE_SIGNING_KEY \
      cargo run --locked -q --manifest-path "$ROOT/Cargo.toml" \
      -p trihelm-client-core --example update_tool -- "$@"
  fi
}

if [ ! -f "$FILE" ]; then
  echo "missing $FILE" >&2
  exit 1
fi

if [ -n "${TRIHELM_RELEASE_SIGNING_KEY:-}" ]; then
  SECRET="$TRIHELM_RELEASE_SIGNING_KEY"
  unset TRIHELM_RELEASE_SIGNING_KEY
  PUBLIC="$(printf '%s\n' "$SECRET" | run_tool public)"
  PUBLIC="$(printf '%s' "$PUBLIC" | tr -d '[:space:]')"
  if [ "$PUBLIC" != "$PINNED_PUBLIC_KEY" ]; then
    echo "release signing key does not match the pinned public key: got $PUBLIC" >&2
    exit 1
  fi
  printf '%s\n' "$SECRET" | run_tool sign-bytes "$FILE" "$SIG" >/dev/null
  run_tool verify-bytes "$FILE" "$SIG" "$PINNED_PUBLIC_KEY"
  echo "RELEASE_SIGNATURE=keyed public_key=$PUBLIC"
elif [ "$MODE" = "--dry-run" ]; then
  KEYGEN="$(run_tool keygen)"
  SECRET="$(printf '%s\n' "$KEYGEN" | sed -n 's/^secret_hex=//p')"
  PUBLIC="$(printf '%s\n' "$KEYGEN" | sed -n 's/^public_hex=//p')"
  if [ -z "$SECRET" ] || [ -z "$PUBLIC" ]; then
    echo "failed to generate dry-run signing key" >&2
    exit 1
  fi
  printf '%s\n' "$SECRET" | run_tool sign-bytes "$FILE" "$SIG" >/dev/null
  run_tool verify-bytes "$FILE" "$SIG" "$PUBLIC"
  echo "RELEASE_SIGNATURE=ephemeral-dry-run public_key=$PUBLIC"
else
  echo "TRIHELM_RELEASE_SIGNING_KEY is required to sign release checksums" >&2
  exit 1
fi
