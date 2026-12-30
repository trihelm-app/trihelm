# File transfer (upload / download)

Trihelm supports chunked binary file transfers through the existing file jail (`fs.*`).
All paths still go through the configured roots and the deny-list (`.ssh`, `.gnupg`,
Trihelm state, `/proc`, `/sys/kernel`, `/root`, panel config and data directory).

## RPC / MCP methods

- `fs.download` (`fs.read`, read-only) — `{path, offset?, limit?}`. Returns
  `{path, size, offset, length, eof, content_base64}`. Chunks are at most 32 KiB
  (`limit` is clamped to `1..=32768`); there is no 8 MiB preview limit. Clients loop
  from `offset = 0` until `eof` is true.
- `fs.upload.begin` (`fs.control`) — `{path, overwrite?}`. Validates the target path
  like other file mutations, rejects existing targets unless `overwrite` is set, and
  requires TOTP step-up for overwrite. Creates a hidden `0600` staging file
  `.trihelm-upload-<id>.part` next to the target and returns `{upload_id, path}`.
- `fs.upload.chunk` (`fs.control`) — `{upload_id, offset, content_base64}`. Enforces
  sequential offsets, 32 KiB max decoded chunk, 512 MiB max total and a 60 minute
  session TTL (max 16 concurrent sessions). Returns `{upload_id, written}`.
- `fs.upload.finish` (`fs.control`, audited) — `{upload_id}`. Re-checks the jail and
  destination directory, flushes and `fsync`s the staging file, then atomically renames
  it into place (overwriting keeps the old file as a sibling backup until the rename
  succeeds). Returns `{entry}` as `FileEntry`. Nothing appears at the target path
  until finish succeeds. Overwriting an existing symlink replaces the link itself,
  never its target.

Errors use the standard RPC codes (`ERR_ALREADY_EXISTS`, `ERR_STEP_UP_REQUIRED`,
`ERR_CONFLICT` for wrong offset/expired state, `ERR_PAYLOAD_TOO_LARGE`,
`ERR_NOT_FOUND` for a missing/expired upload session).

## CLI

```bash
# Upload (32 KiB chunks); overwrite requires --yes and TOTP step-up
trihelmctl files upload ./report.pdf /home/admin/report.pdf
trihelmctl --yes files upload ./report.pdf /home/admin/report.pdf --overwrite

# Download (chunked); default saves into the current directory
trihelmctl files download /home/admin/report.pdf --output ./report.pdf
trihelmctl files download /home/admin/report.pdf --output -   # raw bytes to stdout
```

`--json` prints a summary; `--output -` is incompatible with `--json`. Existing
local outputs are not overwritten without `--overwrite`; partial downloads use a
`.trihelm-part-*` temp file that is removed on failure.

## Desktop UI

On **Файлы**:

- **Загрузить** (header) opens a dialog for the local path, optional remote file name
  and conflict policy (`Не заменять` / `Заменять`). Overwrite triggers the usual TOTP
  step-up dialog before the transfer starts.
- **Скачать** in the file preview header downloads the selected file in 32 KiB chunks
  to `TRIHELM_DOWNLOAD_DIR`, else `~/Downloads` when it exists, else the home
  directory, choosing a non-clobbering `name (2).ext` path automatically. A toast
  shows the saved local path and size.

The web/wasm client shows an explicit error for file transfer; use the desktop client,
CLI, HTTP JSON-RPC or MCP from automation.
