#!/bin/sh
set -eu
i=0
while [ "$i" -lt 240 ]; do
  if [ -s /shared/fingerprint ] && [ -s /shared/totp_secret ]; then
    break
  fi
  i=$((i + 1))
  sleep 0.5
done
[ -s /shared/fingerprint ] || { echo "agent fingerprint not found" >&2; exit 1; }
[ -s /shared/totp_secret ] || { echo "agent totp secret not found" >&2; exit 1; }
export TRIHELM_PIN="$(cat /shared/fingerprint)"
export TRIHELM_TOTP_SECRET="$(cat /shared/totp_secret)"
export TRIHELM_URL="${TRIHELM_URL:-https://trihelm-agent:9443}"
export TRIHELM_PASSWORD="${TRIHELM_PASSWORD:-trihelm-e2e-passphrase}"
export TRIHELM_UPDATES_DIR=/shared/updates
exec /usr/local/bin/trihelm-e2e-client
