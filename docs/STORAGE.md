# Storage operations: RAID and LUKS

Trihelm can inspect disks/RAID/LUKS read-only (`storage.disks.list`, Files → Диски) and
perform explicit, root-helper-backed storage mutations through typed requests. Every write
operation requires owner/admin (or a service token with `storage.control`), TOTP step-up
and is audited; passphrases are redacted from `Debug`/audit output and sent to
`cryptsetup` only via stdin.

## RPC / MCP methods

| Method | Permission | Params | Effect |
| --- | --- | --- | --- |
| `storage.raid.create` | `storage.control` | `{name, level, devices: [..]}` | `mdadm --create /dev/md/<name> --run --metadata=1.2 --level=<level> --raid-devices=N <devices>` |
| `storage.raid.stop` | `storage.control` | `{name}` | `mdadm --stop /dev/md/<name>` |
| `storage.luks.format` | `storage.control` | `{device, passphrase}` | `cryptsetup luksFormat --batch-mode --type luks2 --pbkdf argon2id --key-file - <device>` |
| `storage.luks.open` | `storage.control` | `{device, mapper, passphrase}` | `cryptsetup open --type luks --key-file - <device> <mapper>` |
| `storage.luks.close` | `storage.control` | `{mapper}` | `cryptsetup close <mapper>` |

All five methods are mutating, audited, `ConfirmKind::StepUp`, exposed over HTTP JSON-RPC,
WebSocket and MCP (with mutating hints), and forward through `fleet.node.rpc` to a selected
node after hub-side permission/elevation checks.

## Validation and safety

- RAID name: `[A-Za-z0-9][A-Za-z0-9_-]{0,31}`; levels `raid0`, `raid1`, `raid4`, `raid5`,
  `raid6`, `raid10` with minimum disk counts (2/2/3/3/4/4; raid10 even, max 16), unique
  device paths matching the absolute `/dev/...` allowlist (no `..`, no options).
- LUKS mapper: `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`; passphrase 12–256 characters, ≤1024
  bytes, no control characters.
- `trihelm-helper` re-validates every request and, for real `/dev` paths, requires block
  devices. Devices mounted according to `/proc/mounts` or already members of an active
  RAID array according to `/proc/mdstat` are rejected. Stopping a mounted `/dev/md/<name>`
  is refused. Helper paths (`mdadm`, `cryptsetup`, mount/mdstat tables, test-only device
  root) are configurable in `HelperServerConfig`.
- Fixed argv only (no shell), `LC_ALL=C`, 45 s timeout per command. `cryptsetup` receives
  the passphrase as a binary stream on stdin with no trailing newline.

## CLI

```bash
trihelmctl --yes storage raid-create data raid1 /dev/sdb1 /dev/sdc1
trihelmctl --yes storage raid-stop data
trihelmctl --yes storage luks-format /dev/sdb1 --passphrase-stdin < pass.txt
trihelmctl storage luks-open /dev/sdb1 data --passphrase-stdin < pass.txt
trihelmctl --yes storage luks-close data
```

RAID create/stop and LUKS format require `--yes` (or interactive confirmation); mutating
commands use the standard TOTP step-up prompt/`--step-up-stdin`.

## UI

**Файлы → Диски → Операции с хранилищем** (owner/admin): buttons **Создать RAID**,
**Форматировать LUKS**, **Открыть LUKS** with inline forms (RAID name/level/devices,
device/mapper/passphrase), strong confirmation dialogs, step-up replay and result notice.
RAID arrays have **Остановить**, active LUKS volumes have **Закрыть**. Read-only users see
the inventory without mutation controls.

## Limitations

No partition table editing, filesystem creation/resize, SMART, RAID fail/remove/add-disk,
LUKS key-slot management or auto-mount/`crypttab` editing yet. `mdadm`/`cryptsetup` must be
installed on the host and available through `trihelm-helper`.

## Tests

- `crates/protocol/src/storage_ops.rs`: validators, redacted `SecretString` Debug, transparent
  serde.
- `crates/helper/src/server.rs`: validation, fake `mdadm`/`cryptsetup` argv/stdin checks,
  mounted-device and RAID-member refusal, passphrase redaction.
- `crates/modules/ops/src/storage.rs`: manifest/permission/step-up/validation and fake helper
  typed request verification.
- `crates/agent/tests/fleet_api.rs`: RPC step-up/permission/validation/helper errors and
  audit passphrase redaction.
- `crates/cli/tests/parse.rs`, `cli_e2e.rs`: parsing and RAID CLI e2e with fake helper.
- `client/src/app.rs`: storage forms/actions/events and Files→Диски scene controls; snapshot
  `docs/screenshots/files-disks.png`.
