# Package updates

Trihelm exposes OS package updates (Debian/Ubuntu `apt`) with a read-only listing and a
typed, step-up-gated upgrade through `trihelm-helper`.

## RPC / MCP methods

- `packages.list` (`packages.read`, read-only) — runs `apt list --upgradable` as the
  unprivileged agent user and returns `{packages: [{name, new_version, old_version?,
  arch?}], available, error?}`. Missing `apt` yields `available: false` with `error`
  instead of an RPC failure.
- `packages.upgrade` (`packages.control`, mutating, TOTP step-up, audited) — sends
  `HelperRequest::PackagesUpgrade` to `trihelm-helper`. The helper runs a fixed,
  non-interactive command with no client-supplied arguments:

  ```
  apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade
  ```

  with `DEBIAN_FRONTEND=noninteractive`, `LC_ALL=C`, a 300 s timeout and the configured
  `/usr/bin/apt-get` path. The response contains `ok`, `message` and the tail of
  stdout/stderr (16 KB).

The helper protocol remains typed: the new request variant has no fields, so a
compromised agent cannot pass arbitrary arguments to apt. Operator role includes
`packages.control`; viewer/ read-only tokens can list only. On nodes this works through
the fleet proxy (`fleet.node.rpc` method `packages.list` / `packages.upgrade`).

## UI

**Система → Пакеты** (`Ctrl+P`) lists upgradable packages with old/new versions and a
**Обновить пакеты** action: confirmation dialog first, then the TOTP step-up dialog if
the session is not elevated, then a panel with the upgrade result/output. Unavailable
apt or an empty update list are shown as explicit states.
