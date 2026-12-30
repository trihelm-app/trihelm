# State backup and restore

Trihelm can create a consistent backup of its control-plane state, verify the archive,
download it in chunks and stage a deferred restore with an automatic safety backup. The
archive contains secrets (`master.key`, TLS private key, SQLite DB with token hashes and
encrypted TOTP secrets), so all backup operations require owner/admin (or a service token
with `backup.control`); create/download/restore additionally require TOTP step-up.

## Archive contents and format

`<data_dir>/backups/<id>.trhbak` (mode `0600`, directory `0700`, newest 20 kept) is a
self-describing binary archive:

- magic `TRHELMBAK1\n`, u32 BE manifest length, JSON manifest
  `{format_version: 1, created_at_ms, app_version, entries: [{path, size_bytes, sha256}]}`,
  then raw file payloads in entry order;
- allowed entries only: `trihelm.db` (consistent `VACUUM INTO` snapshot), `master.key`,
  `tls/cert.pem`, `tls/key.pem`, optional `ssh_profiles.json`, `firewall.json`,
  `opentunnel/state.json`;
- validation rejects wrong magic/version, oversized header/archive (128 MiB), duplicates,
  paths outside the allow-list (no traversal), wrong sizes/hashes and trailing bytes.

`trihelm.toml` is not inside the archive; back it up separately.

## RPC / MCP methods (`backup.control`, owner/admin/service)

| Method | Notes |
| --- | --- |
| `backup.list` | `{backups: [BackupInfo], pending_restore?}` |
| `backup.create` | Step-up + audited; snapshot DB, collect files, write archive, prune |
| `backup.verify` | `{id}` → validates archive without touching live state |
| `backup.download` | Step-up; `{id, offset?, limit?}` → base64 chunk ≤32 KiB + size/eof |
| `backup.restore` | Step-up + audited; `{id, confirm: true}`; creates a safety backup, validates the DB (`integrity_check`, `users` table), checks `master.key` length, stages files under `data_dir/restore-staging/` and writes `restore.pending.json` |

Restore is deliberately deferred: live state is never replaced under a running agent.
On the next agent start (before opening the DB/loading `master.key`),
`apply_pending_restore` moves current managed files (including SQLite WAL/SHM sidecars) to
`<data_dir>/pre-restore-<staged_at_ms>/`, installs staged files, then removes the marker
and staging directory. Missing optional files from the archive are moved aside rather than
left stale. Restart the agent (`systemctl restart trihelm-agent` or container restart) to
apply a staged restore.

## UI

**Настройки → Резервные копии** (owner/admin) lists backups (id, created date, size, file
count), pending restore marker, **Создать копию**, **Проверить** and **Восстановить**
(confirmation dialog + TOTP step-up; restore stages and reminds to restart the agent),
shows verification text and the latest action result. Download remains available via CLI
and `backup.download` RPC.

## CLI

```bash
trihelmctl backup list
trihelmctl backup create              # TOTP step-up, prints id/size/sha256
trihelmctl backup verify <id>
trihelmctl backup download <id> --output trihelm-backup.trhbak
trihelmctl --yes backup restore <id>  # stage restore; restart the agent afterwards
```

`trihelmctl backup create/download/restore` use the standard interactive TOTP prompt (or
`--step-up-stdin`). `restore` requires confirmation (`--yes` non-interactively).
