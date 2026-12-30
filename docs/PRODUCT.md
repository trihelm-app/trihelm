# Trihelm product truth

Trihelm is a self-hosted control plane for Linux servers and Docker hosts. One binary
(`trihelm-agent`) runs on each server; any agent can act as a hub that other servers join
outbound, without opening inbound ports or poking NAT holes. The same product is usable
from a native desktop app, a same-origin web UI, `trihelmctl`, a scoped HTTP JSON-RPC API,
and an MCP endpoint for LLM agents.

## Who it is for

- People who run a home lab or a small fleet of Linux boxes (2–20 servers) and want a
  single place to watch health, inspect processes, browse the journald log, manage
  Docker/Compose and deploy stacks, edit files, inspect network/firewall state, open a
  terminal and operate systemd services.
- Operators and coding agents that need a stable, permissioned automation surface instead
  of screen-scraping a web UI or wiring raw SSH keys.

## Core model

- **Direct and fleet multi-server access.** The native desktop client keeps saved server
  profiles (name, address, certificate fingerprint) in Settings and switches between
  standalone agents locally without revoking trusted devices; token storage is per
  profile. Hub-enrolled nodes remain available for outbound/NAT fleets.
- **Hub + nodes.** A hub is a normal agent plus a fleet registry (`fleet.nodes.list`,
  `fleet.join_token.create`, `fleet.node.rpc`, `fleet.node.revoke`). Every server is
  listed; the hub itself is node `local`. Remote nodes enroll once with a single-use join
  token and keep an outbound authenticated WebSocket to the hub; forwarded calls preserve
  the caller's TOTP step-up state. Revoking a node disconnects it and invalidates its token.
- **Fleet history, not just live dots.** The hub samples local and enrolled node health
  into SQLite (30-day retention) and exposes `fleet.node.history`; the Servers screen
  shows availability plus CPU/memory charts for every server, including offline
  transitions recorded on attach/detach.
- **State is portable and recoverable.** Owner/admin can create, verify and download a
  consistent backup (SQLite snapshot + master key + TLS/optional state) and stage a
  deferred restore with an automatic safety copy; restore applies before the next agent
  start and never swaps the database or keys underneath a running process.
- **Built-in HTTPS edge.** A domain-to-upstream TLS reverse proxy with SNI certificates
  and Let's Encrypt ACME HTTP-01 issuance (self-signed mode for LAN) can be managed from
  Settings, CLI and RPC without installing Caddy/nginx; routes, certificates and ACME
  account keys live under `<data_dir>/proxy`.
- **Remote access without inbound ports.** The agent embeds the `anomalyco/opentunnel`
  client and can publish its loopback-only web/API surface behind a public TLS route
  (`https://<random>.<id>.opentunnel.xyz`) with one owner/admin button in Settings
  (TOTP step-up); the URL is not authentication — Trihelm login/RBAC/token scopes and
  audit stay mandatory.
- **Host operations stay on the node.** Telemetry, processes, Docker/Compose, files jail
  with chunked upload/download, systemd services, journald log browser, OS package
  updates, host OS users/groups, storage inventory and RAID/LUKS mutations, firewall table
  ownership, network inventory and terminal are executed by the node's local unprivileged
  agent (plus typed root helper for systemd/nftables/fixed-argument apt-get/useradd/usermod/
  mdadm/cryptsetup with step-up; LUKS passphrases travel only via stdin).
- **Desired state is declarative, drift is visible and fixable.** Policies assert that
  services are active/enabled, packages are installed, accounts/groups exist, Docker
  containers run and files exist; evaluation is read-only and reports ok/drift/error/skipped
  with observed values via RPC, MCP and CLI (exit code 1 on drift). A separate step-up
  `policy.remediate` operation applies safe fixed actions (systemd start/enable, apt-get
  install, useradd/groupadd, docker start), re-checks the result and reports what was fixed;
  the «Политики» UI shows results and offers «Устранить дрейф».
- **Alerts reach people where they work.** Trigger/resolve transitions are delivered as
  signed JSON webhooks and/or SMTP email (STARTTLS/implicit TLS, validated recipients,
  tracked status/test delivery) with status/test RPC+MCP and Settings UI.
- **Automation is first-class.** Scoped API tokens (`trihelm_pat_...`) authenticate HTTP
  JSON-RPC (`POST /api/v1/rpc`), MCP Streamable HTTP (`POST /api/v1/mcp`) and the CLI.
  Scopes are additive: `read`, `*`, a domain (`docker`, `fleet`, `services`, …), or an exact
  permission (`docker.control`); `project:<name>` resource scopes restrict a token to
  matching compose projects/stacks on every call (including through the fleet proxy), and
  are managed with the owner-only Settings → API-токены UI. Tokens are read-only unless
  granted more, never manage
  tokens/devices, and cannot call TOTP step-up methods unless explicitly created elevated
  (`elevated: true`, which itself requires an elevated owner session). Every HTTP/MCP call
  is audited with `token:<name>` actor attribution.
- **Extensible without recompiling.** Operator-installed executable plugins under
  `data_dir/plugins` expose methods over one-shot JSON-RPC stdio as the unprivileged agent
  user; read-only methods need `plugins.read`, mutating methods require `plugins.control`
  and TOTP step-up, every call is audited and discoverable via RPC/MCP/CLI/Settings.
- **MCP for agents.** `tools/list` exposes only methods allowed by the token's scopes, with
  read-only/destructive hints and a structured schema for `fleet.node.rpc`; `tools/call`
  maps each tool back to the same registry, permission checks, step-up gates and audit log
  as the interactive UI.
- **RBAC + OIDC/SSO.** A local owner account (`admin`, Argon2id password + TOTP/recovery,
  step-up) remains the root of trust; OIDC users are provisioned on login with roles
  `admin`/`operator`/`viewer` from provider claims (optional email-domain allow-list;
  `owner` claim clamped unless explicitly allowed). Roles are resolved per request across
  WebSocket, HTTP RPC, MCP and fleet forwarding; owner-only user administration
  (`users.list`/`users.role.update`/`users.delete`) requires step-up and UI lives in
  Settings → Пользователи. **Teams** group users and grant access to remote fleet nodes
  (local hub is always visible; owner/admin see all; grants apply per request and are
  managed in Settings → Команды). API tokens stay scoped service credentials.

## Surfaces

- **Desktop (Rune native, Windows first)** and **Web (Rune WASM served by the agent)** share
  all screens, palette, motion and theme. `trihelmctl` exposes the same operations with
  JSON output. The Servers screen lists the fleet, issues join tokens, probes remote nodes
  through the hub and revokes nodes. Choosing **Управлять сервером** switches host screens
  and terminal sessions to that node through the hub proxy (with a clear active-server banner
  and one-click return to the local hub); Security/Settings/Servers remain hub-local.
- **Deployments:** systemd host install (full host capabilities), Docker safe profile
  (container-bounded capabilities advertised via capability flags), and fleet member mode
  (`[fleet] hub_url`, `hub_pin`, `join_token` in `trihelm.toml`).

## Non-goals

- Multi-tenant SaaS/billing, replacing Kubernetes/CI, or running the agent as root by
  default. Docker safe profile never grants host root implicitly.
