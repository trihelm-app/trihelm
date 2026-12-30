#!/bin/sh
# Entry point for the Trihelm container.
#   serve (default)  run trihelm-agent in the foreground
#   init/passwd/pair/fingerprint/totp/unblock/status
#                    run the corresponding trihelm-agent subcommand
#   anything else    exec as-is (e.g. trihelm-helper or bash)
set -eu

export HOME="${HOME:-/home/admin}"
export TRIHELM_CONFIG="${TRIHELM_CONFIG:-/etc/trihelm/trihelm.toml}"

if [ "$#" -eq 0 ]; then
  set -- serve
fi

case "$1" in
  -*) exec trihelm-agent serve "$@" ;;
  serve|init|passwd|pair|fingerprint|totp|unblock|status)
    exec trihelm-agent "$@"
    ;;
  *)
    exec "$@"
    ;;
esac
