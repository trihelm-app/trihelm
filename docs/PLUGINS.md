# Out-of-process plugins

Trihelm can extend its agent API with executable plugins stored under
`<data_dir>/plugins/<id>/`. Each plugin has a `plugin.json` manifest and runs one-shot as the
**unprivileged agent user** (never root or `trihelm-helper`) for every call, speaking one
line of JSON-RPC 2.0 over stdin/stdout. No dynamic loading into the agent process.

## Manifest (`plugin.json`)

```json
{
  "id": "hello",
  "name": "Hello plugin",
  "version": "0.1.0",
  "description": "Example external plugin",
  "executable": "run.sh",
  "args": [],
  "timeout_ms": 2000,
  "methods": [
    {"name": "greet", "description": "Read-only greeting", "read_only": true},
    {"name": "echo", "description": "Mutating example", "read_only": false}
  ]
}
```

Validation rules:

- `id`: `[a-z0-9][a-z0-9_-]{0,31}`, must match the plugin directory name;
- `name` 1–64 chars, `version` 1–32 chars, `description` ≤500 chars, no control characters;
- `executable`: relative path inside the plugin directory (no `..`, no absolute path, no
  symlink escape; canonical path must stay inside the plugin directory; must be an executable
  file on Unix);
- `args`: ≤16 arguments of ≤256 bytes; `timeout_ms`: 100–30000 (default 5000);
- `methods`: 1–32 unique names `[a-z0-9][a-z0-9_.-]{0,63}` with `read_only` flag.

The example plugin lives in [examples/plugins/hello](../examples/plugins/hello): copy the
directory to `/var/lib/trihelm/plugins/hello` (or `<data_dir>/plugins/hello`) and refresh.

## Invocation protocol

The agent spawns the executable with the manifest args, working directory = plugin directory,
and a minimal environment (`PATH`, `HOME=<plugin dir>`, `LC_ALL=C.UTF-8`,
`TRIHELM_PLUGIN_ID=<id>`); the inherited environment is cleared. It writes one request line:

```json
{"jsonrpc":"2.0","id":1,"method":"greet","params":{"name":"world"}}
```

and expects one JSON response line on stdout (max 1 MiB; request params max 256 KiB):

```json
{"jsonrpc":"2.0","id":1,"result":{"greeting":"Hello, world!","plugin":"hello"}}
```

- `{"error":{"code":...,"message":"..."}}` → RPC error (`ERR_INTERNAL` with the plugin
  message);
- invalid JSON, missing `result`, non-zero exit status, timeout (process is killed), oversized
  request/response or missing executable → clear error; stderr tail is included (capped).

## RPC / MCP methods

| Method | Permission | Notes |
| --- | --- | --- |
| `plugin.list` | `plugins.read` | Lists valid plugins with methods/warnings for broken directories; read tokens can call it |
| `plugin.call` | dynamic | `{plugin, method, params?}`; `read_only: true` methods need `plugins.read`; mutating methods need `plugins.control` **and TOTP step-up** (or an elevated token); audited |

Every `plugin.call` is audited (`keys: plugin,method,params` only, never values). Over MCP the
two generic tools `plugin.list` and `plugin.call` are exposed so agents can discover methods
and invoke them; `tools/call` uses the same permission/step-up/audit path. Forwarding
`plugin.call` via `fleet.node.rpc` is conservatively restricted to callers with
`plugins.control` and fresh elevation; the node still validates the plugin/method.

## CLI

```bash
trihelmctl plugin list
trihelmctl plugin call hello greet --params '{"name":"world"}'
trihelmctl plugin call hello echo --params -   # JSON params from stdin
```

Mutating plugin methods use the standard TOTP step-up flow (`--step-up-stdin` in scripts);
with `--json` the raw `PluginCallResponse` is printed.

## UI

**Настройки → Плагины**: list of installed plugins with methods marked `read-only` /
`mutating`, warnings for broken plugin directories, refresh button, JSON params form and a
pretty-printed result/error panel. The backend enforces permissions and step-up for every
call; the UI does not cache results.

## Limitations and security model

- Plugins are trusted operator-installed code running with the agent's privileges (files,
  Docker socket if available, network) — install only code you trust. They cannot become root
  through Trihelm; use the typed helper modules for privileged host operations.
- One-shot process per call: no persistent plugin daemons, event subscriptions or UI
  contributions yet; plugin manifests/executables are not included in the state backup
  archive (back up `<data_dir>/plugins` separately).
- A plugin may keep child processes or files; the agent kills the process on timeout and
  limits stdout size.

## Tests

- `crates/agent/src/plugin.rs`: manifest/path validation, traversal/symlink escape refusal,
  executable check, discovery warnings, one-shot JSON-RPC success/RPC error/bad JSON/timeout,
  env/args isolation.
- `crates/agent/tests/fleet_api.rs`: RPC list/call, read vs mutating permissions, step-up,
  unknown plugin/method, audit.
- `crates/cli/src/commands/plugin.rs`, `tests/parse.rs`: rendering and argument parsing.
- `client/src/app.rs`: plugin actions/events and Settings panel keys; snapshots
  `docs/screenshots/settings.png` / `mobile/settings.png`.
