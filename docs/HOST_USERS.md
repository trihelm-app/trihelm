# Host OS users and groups

Trihelm manages regular Linux accounts and groups (`/etc/passwd`, `/etc/group`,
`/etc/shadow`, `/etc/shells`) through typed `trihelm-helper` operations. Root, system
accounts (`uid < 1000`), `nobody` and the agent service account are listed as protected
and can never be modified or deleted from the panel. No password hashes are set through
the panel: new accounts start with a locked password, and unlocking only works when an
existing password hash is present.

## RPC / MCP methods

| Method | Permission | Notes |
| --- | --- | --- |
| `host.users.list` | `host.users.read` | Read-only: returns users, groups, protected/system flags, locked state, supplementary groups and `/etc/shells`. Missing helper returns `{available:false, error}` instead of failing. |
| `host.users.create` | `host.users.control` | Mutating, TOTP step-up, audited. Runs fixed `useradd -m [-s shell] [-G groups] username`. |
| `host.users.update` | `host.users.control` | Mutating, TOTP step-up, audited. Changes `shell`, password lock state (`locked`) and/or replaces supplementary groups (`groups: []` clears them). |
| `host.users.delete` | `host.users.control` | Mutating, TOTP step-up, audited. `remove_home` runs `userdel -r` only for a standard `/home/<username>` directory; otherwise `userdel`. |
| `host.groups.create` | `host.users.control` | Mutating, TOTP step-up, audited. `groupadd name`. |
| `host.groups.delete` | `host.users.control` | Mutating, TOTP step-up, audited. Rejects system/protected groups and groups used as a primary group. |

Validation and safety:

- Names must match `[a-z_][a-z0-9_-]{0,31}`; shells must be absolute paths present in
  `/etc/shells` and on disk; every group must already exist; max 64 supplementary groups.
- Commands are invoked directly with fixed argument arrays (no shell), `LC_ALL=C`, a 30 s
  timeout and allowlisted binaries in `HelperServerConfig` (`useradd_path`,
  `usermod_path`, `userdel_path`, `groupadd_path`, `groupdel_path`, `etc_dir`).
- Unlock is refused when shadow has no real hash (`!`, `!*`, `*`), avoiding accidental
  passwordless accounts. Primary group is removed from the supplementary list and protected
  groups (`sudo`, `adm`, `admin`, `users`, `docker`, `wheel`, `shadow`, `staff`, …) cannot be
  deleted.
- Changes are audited with the method name and summary; the helper still enforces the full
  validation itself.

## CLI

```bash
trihelmctl host-users list
trihelmctl host-users create alice --shell /bin/bash --groups devs,sudo
trihelmctl host-users update alice --shell /usr/sbin/nologin --lock lock --groups devs
trihelmctl --yes host-users delete alice          # user only
trihelmctl --yes host-users delete alice --remove-home
trihelmctl host-users group-create ops
trihelmctl --yes host-users group-delete ops
```

Mutating commands use the same TOTP step-up helper flow as services/firewall
(`--step-up-stdin` for non-interactive sessions); `delete`/`group-delete` require
confirmation (`--yes` non-interactively).

## UI

**Система → Пользователи ОС** (`Ctrl+U`, hidden in Docker safe profile where host
services are disabled) shows accounts with uid/gid, primary + supplementary groups, shell,
password lock state and system/protected flags; create-user form (username, shell, groups),
inline edit form (shell, supplementary groups), lock/unlock, delete, and group create/delete.
Mutation controls are shown to owner/admin only; read-only roles see the list.
