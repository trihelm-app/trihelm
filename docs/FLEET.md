# Fleet and automation

Trihelm can manage multiple servers from one hub and exposes the same permissioned RPC
surface over HTTP JSON-RPC, MCP and `trihelmctl`.

## Topology

- Every server runs `trihelm-agent`. Any agent can act as a hub; the hub lists itself as the
  `local` node plus all enrolled remote nodes.
- A new node enrolls with a single-use join token and then keeps an **outbound** WebSocket to
  the hub (`/api/v1/fleet/node`). No inbound ports, port-forwarding or NAT rules are needed on
  the remote node; only the hub must be reachable by the node.

## Connect a server to a hub

1. On the hub, issue a join token (UI: **Серверы → Подключить сервер**, or CLI/API):

   ```sh
   trihelmctl fleet join-token
   ```

   The token is single-use, valid for one hour by default and shown once. Creating it needs
   TOTP step-up.

2. On the new server add to `/etc/trihelm/trihelm.toml` (or use environment variables):

   ```toml
   [fleet]
   hub_url = "https://192.0.2.10:9443"
   hub_pin = "<sha256 fingerprint of the hub certificate>"
   join_token = "trihelm_join_..."
   ```

   Environment equivalents: `TRIHELM_FLEET_HUB_URL`, `TRIHELM_FLEET_HUB_PIN`,
   `TRIHELM_FLEET_JOIN_TOKEN`.

3. Restart `trihelm-agent`. On first start it exchanges the join token once for a persistent
   node credential stored in `<data_dir>/fleet_identity.json` (mode 0600), then connects
   outbound. `join_token` can be removed from the config afterwards.

4. Verify on the hub:

   ```sh
   trihelmctl fleet nodes
   trihelmctl fleet exec <node_id> monitor.snapshot.get
   ```

Revoke a node from the Servers screen, or:

```sh
trihelmctl fleet revoke <node_id>
```

Revocation disconnects the node and invalidates its credential; reconnecting requires a new
joining flow: remove `<data_dir>/fleet_identity.json` on the node, install a fresh `join_token`
in its config and restart the agent. Forwarded calls preserve the hub caller's TOTP elevation,
so step-up-protected node methods stay protected.

## Manage a remote server from the UI

On the **Серверы** screen select a node and click **Управлять сервером**. The shell shows an
active-server banner ("Управление сервером: &lt;name&gt; через хаб"); until you click
**Вернуться на локальный**:

- Host screens (Overview, Monitor, Services, Terminal, Docker, Network, Files, Resources)
  send their RPCs through `fleet.node.rpc` to the selected node. Hub-local surfaces (Security
  account/devices/audit, Settings, Servers) keep talking to the hub.
- Monitor telemetry is polled from the node at 1 Hz (local hub push notifications are ignored).
- Terminal sessions are created/listed/closed on the node; the terminal WebSocket is proxied
  through the hub route `/api/v1/ws/fleet/terminal/{node_id}/{session_id}` using a ticket bound
  to `fleet:{node_id}:{session_id}`. Node-side session ownership uses a stable synthetic
  device id (`hub:<hub device id>`), and the hub forwards the caller's device id with every
  proxied RPC so sessions stay owned by the same hub device across calls.
- If the active node is revoked or disappears from the fleet list, the UI returns to the
  local hub automatically.

Remote terminal stream frames travel over the existing outbound node WebSocket as multiplexed
`terminal_*` messages (`FleetStreamMessage` in `crates/protocol/src/fleet.rs`); terminal bytes
are base64 in JSON text frames and each stream has a hub-allocated id with node-ownership
checks so one node cannot inject frames into another node's stream.

## API tokens (automation identity)

API tokens are scoped credentials for scripts, CLI agents and MCP clients. Create them from an
elevated owner session (login/pairing; `token create` prompts for TOTP step-up if needed):

```sh
trihelmctl token create deploy-bot --scopes "read,docker,fleet"
trihelmctl token create deploy-blog --scopes "read,docker,project:blog"
trihelmctl token create ops --scopes "*" --elevated
trihelmctl token list
trihelmctl token revoke <token_id>
```

- Empty scopes default to `read`.
- Scopes are additive: `read` (all `.read/.list/.get` methods), a domain (`docker`,
  `services`, `files`, `network`, `firewall`, `fleet`, …), an exact permission
  (`docker.control`) or `*`.
- Resource selectors `project:<name>` (or `project:*`) restrict a token to matching
  Docker Compose projects/stacks; project-scoped tokens can only call project-aware
  Docker/stack and fleet transport methods, the restriction is enforced on every call
  (and propagated to remote nodes through `fleet.node.rpc`); see docs/AUTH.md.
- Methods that require TOTP step-up (Compose actions, file mutations, firewall apply, process
  signals, join-token creation) are rejected for non-elevated tokens; mark the token
  `--elevated` only for trusted automation.
- Tokens cannot mint other tokens, pair devices, or change account settings.
- The secret (`trihelm_pat_...`) is shown once; only its HMAC and display prefix are stored.
  Every HTTP/MCP call is audited as `token:<name>`.

## Fleet health history

The hub persists health samples for the local node and every enrolled node (30-day
retention, 1 sample/minute in the background) plus online/offline transition markers on
node attach/detach. Each forwarded `monitor.snapshot.get` probe also records a sample, so
selecting a node in the Servers screen updates its history immediately.

- `fleet.node.history` (`fleet.read`, read-only): `{node_id, hours?}` (hours 1..168,
  default 24) returns oldest-first `points` (up to 2000 newest points in the window) with
  `ts_ms`, `online`, optional `cpu_pct`, `mem_used`, `mem_total`, `uptime_s`, plus
  time-weighted `uptime_pct`. Team node grants apply to operator/viewer callers, and a
  revoked/unknown node returns `ERR_NOT_FOUND` (revocation also deletes its history).
- Servers screen detail panel shows 24h availability/facts and CPU/memory area charts
  (downsampled to 120 points) for both the local hub and remote nodes.
- CLI: `trihelmctl fleet history <node_id> [--hours N]` (JSON with `--json`).
- Stored in the `fleet_health` SQLite table (indexed by timestamp, pruned on insert).

## Non-interactive CLI

`trihelmctl` accepts `--url`, `--pin` and `--token` (or `TRIHELM_TOKEN`) without a saved
profile:

```sh
trihelmctl --json --url https://server:9443 --pin "$PIN" --token "$TRIHELM_TOKEN" \
  rpc monitor.snapshot.get --params '{}'

trihelmctl --json --url ... --pin ... --token ... rpc fleet.node.rpc \
  --params '{"node_id":"node_...","method":"docker.containers.list","params":{}}'

trihelmctl --json ... fleet nodes
trihelmctl --json ... fleet exec node_... monitor.snapshot.get
```

`rpc --params -` reads JSON from stdin.

## HTTP JSON-RPC

`POST /api/v1/rpc` takes one JSON-RPC 2.0 request (`jsonrpc`, `id`, `method`, `params`) with
`Authorization: Bearer <session access token or API token>` and returns a JSON-RPC response:

```sh
curl -sS https://server:9443/api/v1/rpc \
  -H "Authorization: Bearer $TRIHELM_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"fleet.nodes.list","params":{}}'
```

Session access tokens also work; API tokens are recommended for unattended use. Errors use the
same numeric codes as the WebSocket protocol (`1002` forbidden, `1003` step-up required, `1005`
not found, …). Authentication failures are HTTP 401.

## MCP (LLM agents)

`POST /api/v1/mcp` is a stateless MCP Streamable HTTP endpoint returning JSON responses
(`initialize`, `tools/list`, `tools/call`, `ping`). Tools map one-to-one to Trihelm RPC
methods (`docker.containers.list` → `trihelm_docker__containers__list`), are filtered by the
token's scopes, annotated with read-only/destructive hints and carry a structured schema for
`fleet.node.rpc`.

Example client config (Streamable HTTP transport with static bearer header):

```json
{
  "mcpServers": {
    "trihelm": {
      "type": "http",
      "url": "https://server:9443/api/v1/mcp",
      "headers": { "Authorization": "Bearer trihelm_pat_..." }
    }
  }
}
```

Tools that need step-up return an error tool result unless the token is elevated. See
`docs/ADR-0001-fleet-control-plane.md` for the model, threat notes and remaining roadmap.
