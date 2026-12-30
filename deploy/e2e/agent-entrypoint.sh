#!/bin/sh
set -eu
export HOME=/home/admin
cd /home/admin
mkdir -p /shared/updates

if [ ! -f /var/lib/trihelm/trihelm.db ]; then
  printf '%s\n' "${TRIHELM_PASSWORD:-trihelm-e2e-passphrase}" | \
    env -u TRIHELM_PASSWORD trihelm-agent init > /tmp/trihelm-init.txt
  grep '^TOTP secret:' /tmp/trihelm-init.txt | awk '{print $3}' > /shared/totp_secret
  chmod 644 /shared/totp_secret
  rm -f /tmp/trihelm-init.txt
fi

trihelm-agent fingerprint > /shared/fingerprint
chmod 644 /shared/fingerprint
echo "AGENT_READY fingerprint=$(cat /shared/fingerprint)"

exec trihelm-agent serve --config /etc/trihelm/trihelm.toml
