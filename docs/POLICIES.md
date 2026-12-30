# Declarative drift policies

Trihelm stores declarative desired-state assertions ("policies") and evaluates them against
read-only host observations. A failing policy is reported as **drift** with the observed
value; evaluation never changes services, packages, accounts, containers or files.

## Policy kinds

| Kind | Target | Read-only check |
| --- | --- | --- |
| `service_active` | systemd unit (`nginx.service`) | `systemctl is-active` (system scope by default, optional `user`) |
| `service_enabled` | systemd unit | `systemctl is-enabled` → must be `enabled` |
| `package_installed` | Debian package name | `dpkg-query -W -f=${Status}` → `install ok installed` |
| `user_exists` | local username | `/etc/passwd` entry exists |
| `group_exists` | local group name | `/etc/group` entry exists |
| `docker_container_running` | container name/id | `docker inspect --format {{.State.Running}}` → `true` |
| `file_exists` | absolute path | `symlink_metadata` succeeds |

Validation is strict: names 1–128 chars without control characters; systemd units must pass
the shared `valid_systemd_unit` allowlist; package names are lowercase Debian names;
accounts use the OS-name allowlist (`[a-z_][a-z0-9_-]{0,31}`); container targets allow
alphanumerics/`_.-`; `file_exists` requires an absolute path without `..` components.
`scope` (`system`/`user`) is only accepted for `service_*` kinds (defaults to `system`).
Policy names are unique case-insensitively and at most 200 policies are stored.

Each evaluation returns `state`: `ok`, `drift`, `error` (check could not run, e.g. missing
binary or unreadable account file), or `disabled` (counted as `skipped`). The report carries
`checked_at_ms`, counts (`total`, `ok`, `drift`, `errors`, `skipped`) and per-policy checks
with a human message and `observed` value. Policies live in the SQLite `policies` table, so
state backups include them automatically.

## RPC / MCP methods

| Method | Permission | Notes |
| --- | --- | --- |
| `policy.list` | `policy.read` | `{policies: [Policy]}` (read tokens/viewers may list) |
| `policy.evaluate` | `policy.read` | `{id?}` → `PolicyReport`; omitted id evaluates all |
| `policy.create` | `policy.control` | Mutating, audited. `{name, kind, target, scope?, enabled?}` |
| `policy.update` | `policy.control` | Mutating, audited. `{id, name?, kind?, target?, scope?, enabled?}` |
| `policy.delete` | `policy.control` | Mutating, audited. `{id}` → `{deleted}` |
| `policy.remediate` | `policy.control` | Mutating, audited, **step-up**. `{id?}` → `PolicyRemediateResponse`; evaluates policies, applies safe fixes and re-checks each one |

Mutation methods are exposed to MCP with mutating hints, require `policy.control` (owner,
admin, or a service token with that scope/domain; they do not require TOTP step-up because
checks are read-only), and are audited over WebSocket as well as HTTP/MCP. Policy methods
forwarded through `fleet.node.rpc` are authorized on the hub with the same permissions and
run against the selected node's policy store.

## Drift remediation

`policy.remediate` (owner/admin or a service token with `policy.control` and `elevated: true`)
first evaluates the selected policies (or one by `id`). Policies already `ok` or disabled are
skipped; evaluation errors are reported as `error`. For each drifted policy it applies one
fixed action and immediately re-checks the policy:

| Kind | Action | Verification |
| --- | --- | --- |
| `service_active` (scope `system`) | helper `SystemdAction start` | `systemctl is-active` → active |
| `service_enabled` (scope `system`) | helper `SystemdAction enable` | `systemctl is-enabled` → enabled |
| `package_installed` | helper `PackagesInstall` → `apt-get install -y --no-install-recommends …` | `dpkg-query` → installed |
| `user_exists` | helper `UsersCreate` → `useradd -m <name>` (locked account) | `/etc/passwd` contains account |
| `group_exists` | helper `GroupsCreate` → `groupadd <name>` | `/etc/group` contains group |
| `docker_container_running` | `docker start <target>` (fixed argv, 45 s timeout) | `docker inspect` → running |
| `file_exists` | not supported (`unsupported`) | manual file creation |
| `service_*` with scope `user` | not supported (`unsupported`) | manual `systemctl --user` |

Results have state `remediated`, `skipped`, `unsupported` or `error` with the action, message
and latest observed value. A successful action whose re-check still shows drift is reported as
`error` (never as remediated). Every run is audited as `policy.remediate`; passphrases are not
relevant here, and the helper still performs its own argv/ownership validation.

CLI requires `--yes` and the normal TOTP step-up:

```bash
trihelmctl --yes policy remediate             # all policies
trihelmctl --yes policy remediate pol_...     # single policy
```

Exit code is 1 if any result is `unsupported` or `error`; 0 when everything drifted was fixed
or skipped. The UI adds **Устранить дрейф** (all) and **Исправить** on drifted rows with a
confirmation dialog + step-up, and shows a remediation results panel.

## CLI

```bash
trihelmctl policy list
trihelmctl policy create "Nginx запущен" service_active nginx.service
trihelmctl policy create "Root account" user_exists root --disabled
trihelmctl policy update pol_... --disable --name "Root account"
trihelmctl policy delete pol_...
trihelmctl policy evaluate            # exit code 1 when drift > 0 or errors > 0
trihelmctl policy evaluate pol_...    # single policy (--json works for CI/agents)
trihelmctl --yes policy remediate     # fix drift with helper/docker actions + step-up
```

`policy evaluate` is CI-friendly: non-zero exit on drift/errors while `--json` still prints
the full report. Use a read-scoped API token (`read` grants `policy.read`) for monitoring
jobs and a `policy.control` token for automated policy updates.

## UI

New **Политики** screen (sidebar group «Система», `Ctrl+D`):

- summary of the last check (total/ok/drift/errors/skipped) with timestamp;
- policy rows with kind, target, enabled state and the last check state/message/observed;
- **Проверить** (all) and per-policy **Проверить**, **Выключить/Включить** and **Удалить**
  (confirmation) for owner/admin; read-only users can view and evaluate;
- **Устранить дрейф** (all) and **Исправить** on drifted rows with confirmation + step-up,
  followed by a remediation results panel (remediated/skipped/unsupported/error);
- **Добавить политику** form with kind selector, target placeholder, service scope and
  inline validation errors.

Remote nodes selected via Servers → «Управлять сервером» route `policy.*` calls to that
node through the hub proxy.

## Tests

- `crates/agent/src/policy.rs`: CRUD/validation/duplicates, fake `systemctl`/`dpkg-query`/
  `docker` binaries plus temp passwd/group/files covering ok/drift/disabled/single-policy
  evaluation, missing-binary errors and remediation (fixed actions, post-check, unsupported,
  failures).
- `crates/helper/src/server.rs`: `PackagesInstall` validates package names and invokes
  fixed `apt-get install -y --no-install-recommends ...` argv.
- `crates/agent/tests/fleet_api.rs`: RPC CRUD, permissions (read vs `policy.control`
  token), validation/not-found errors, step-up remediation and audit attribution.
- `crates/cli/tests/cli_e2e.rs`: CLI create/list/evaluate (exit 1 on drift)/update/delete
  and remediation (step-up, unsupported exit code).
- `client/src/app.rs`: policy actions/events and the rendered policies scene.
- Snapshots: `docs/screenshots/policies.png`, `docs/screenshots/mobile/policies.png`.
