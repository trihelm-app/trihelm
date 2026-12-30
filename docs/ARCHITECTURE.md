# Architecture

Trihelm is a hub-and-spoke fleet control plane for servers: any agent can act as a hub that
lists itself (`local`) and outbound-enrolled nodes, while desktop, web, CLI, HTTP JSON-RPC and
MCP clients share one permissioned RPC registry.

```text
desktop / web / trihelmctl / HTTP /api/v1/rpc / MCP /api/v1/mcp
                         │
                         ▼
              trihelm-agent (hub) ── fleet registry + proxy (SQLite)
                    │                         ▲
                    │ local modules           │ outbound node WS (/api/v1/fleet/node)
                    ▼                         │ (node-initiated, NAT-friendly)
              local node agent(s) ◄───────────┘ remote trihelm-agent + join token
```

```text
Rune desktop (native) ─┐
Rune web (wasm32) ─────┼── HTTPS + WS JSON-RPC 2.0 ── trihelm-agent (unprivileged)
trihelmctl (CLI) ────────┘                                 │
                                                         ├── modules: system, terminal,
                                                         │   docker, services, files,
                                                         │   network, firewall, resources
                                                         │
                                                         └── Unix socket (typed JSON)
                                                              trihelm-helper (root,
                                                              systemd actions + nftables)
```

## Components

- **`crates/protocol`** — shared API/RPC types, capabilities, error codes.
- **`crates/core`** — module trait/registry, event bus, audit store.
- **`crates/agent`** — axum HTTPS API, WebSocket RPC/terminal, auth (Argon2id + TOTP + pairing
  + step-up + scoped API tokens), SQLite state, TLS identity/pinning, update feed, module
  wiring, shared RPC dispatch (`rpc_dispatch.rs`), stateless HTTP JSON-RPC + MCP
  (`http_rpc.rs`), fleet hub (`fleet.rs`, `fleet_ws.rs`) and outbound node connector
  (`fleet_connector.rs`).
- **`crates/helper`** — root helper on `/run/trihelm/helper.sock`, typed operations only, no
  shell, `SO_PEERCRED`, systemd socket activation.
- **`crates/modules/*`** — system telemetry/processes; PTY terminal + SSH profiles; Docker,
  services, files jail/trash, network/firewall; resources.
- **`crates/client-core`** — desktop API client, pinned TLS, sessions/token storage,
  RPC/terminal clients, update verification.
- **`crates/cli`** — `trihelmctl`: same API and permissions, JSON output.
- **`client/`** — Rune UI shared by desktop and web: views, screens, navigation, motion,
  theme, headless scenes/tests, a small library target for the wasm entry point, and
  `web_core.rs` (browser fetch/WebSocket transport that implements the same client contract
  using the cookie session). `client/web/` holds the web HTML template and favicon; the agent
  serves the built bundle from `web_dir` (`TRIHELM_WEB_DIR`) at `/` with SPA fallback, correct
  MIME types, hashed-asset caching, precompressed gzip assets and a no-JS fallback notice.

## Fleet and automation

- **Fleet:** `fleet.nodes.list` returns `local` + enrolled nodes; `fleet.join_token.create`
  (requires TOTP step-up) issues a single-use join token; a node posts it to
  `POST /api/v1/fleet/enroll` once and receives a persistent node token (hashed on the hub).
  The node connects outbound to `GET /api/v1/fleet/node` (Bearer node token) and answers
  JSON-RPC requests forwarded by `fleet.node.rpc`. `fleet.node.revoke` disconnects and
  invalidates the node. Hub forwarding carries the caller's step-up state, so node-side TOTP
  gates still apply. Identity lives in `<data_dir>/fleet_identity.json` (0600).
- **Automation:** API tokens (`trihelm_pat_...`) are created/listed/revoked only from an
  elevated owner session (`/api/v1/auth/tokens`), stored as HMAC + prefix. Scopes are additive
  (`read`, domain, exact permission, `*`) and tokens never manage tokens/devices. Elevated
  tokens are explicit. `POST /api/v1/rpc` and `POST /api/v1/mcp` share the module registry,
  permissions, step-up gates and audit log with `/api/v1/ws`; MCP tools are filtered by scope
  and annotated for agents.
- **UI:** the Servers screen lists the fleet, issues join tokens, probes remote nodes via
  `fleet.node.rpc` (`core.hello` + `monitor.snapshot.get`) and revokes nodes. Deep remote
  operations are exposed through `fleet.node.rpc` (CLI/API/MCP) until interactive screens
  are proxied per node.

## Trust boundaries

- The agent runs unprivileged. It never holds root tokens and cannot execute arbitrary root
  commands. `trihelm-helper` accepts only validated typed requests and is protected by systemd
  sandboxing and `SO_PEERCRED`.
- Desktop clients pin the agent TLS SHA-256 fingerprint. The web client relies on the
  browser HTTPS trust store (self-signed certificate warning, or a trusted certificate from a
  reverse proxy/ACME); browsers cannot pin certificates.
- Desktop access/refresh tokens stay in the OS store; web tokens never reach JavaScript and
  live only in `HttpOnly; Secure; SameSite=Strict` cookies scoped to `/api/v1` and
  `/api/v1/auth`. The agent accepts cookie auth only together with the `X-Trihelm-Web: 1`
  header, serves no CORS headers and answers the same origin, which blocks cross-site cookie
  requests (CSRF). Access tokens are short-lived; refresh rotates; destructive operations
  require step-up TOTP.
- File operations are restricted to configured roots with canonicalization and symlink escape
  checks; `/proc`, `/sys/kernel`, `/root`, `.ssh`, `.gnupg`, Trihelm state and `/etc/trihelm` are
  denied.
- Firewall changes target only Trihelm's own table with ownership validation, protected ports and
  confirm-to-keep rollback.
- Docker safe profile mounts the Docker socket and file roots explicitly; capabilities hide
  host-only sections. Host helper integration is explicit, never implicit.

## Deployment

See [deploy/systemd](../deploy/systemd) + [deploy/scripts/install.sh](../deploy/scripts/install.sh)
for host systemd install, and [deploy/docker/README.md](../deploy/docker/README.md) for the
Docker safe profile. The web client bundle is built with `./.github/scripts/web-build.sh`
(`dist/web`); Docker images and Linux server release tarballs include it, and `install.sh`
installs it into `/opt/trihelm/web` when present. The detailed operational runbook is
[RUNBOOK.md](RUNBOOK.md); browser-trusted HTTPS (reverse proxy/ACME, self-signed trust,
Docker port publishing) is covered in [DEPLOYMENT.md](DEPLOYMENT.md).
