# ADR 0001: Fleet control plane with agent-native API and MCP

- Status: accepted (implemented on `feat/fleet-control-plane`)
- Date: 2026-12-27

## Context: hard critique of the v1 model

Trihelm v1 shipped a polished single-server panel with a strong security core: an
unprivileged agent, typed root helper, filesystem jail, firewall table ownership, TOTP +
step-up, device pairing, append-only audit, pinned TLS, desktop/web/CLI clients and a clean
release pipeline. Compared with Cockpit and Portainer it still lost on product model:

**What Cockpit does better**
- Host breadth: storage (disks, RAID, LUKS, mounts), users/groups, network configuration,
  firewall, package updates, journald/log search, VMs, containers/Podman, SELinux,
  hardware inventory, systemd units and a browser terminal — all from one web origin.
- Distro-native installation and zero-friction browser entry; multi-machine switching via
  Cockpit dashboard/SSH host switcher.

**What Portainer does better**
- A control plane, not a per-server page: environments, one UI for many clusters/hosts, an
  outbound Edge Agent for NAT/firewalled sites, Edge Stacks.
- Deploy model: Stacks/compose, app templates, registries, image update indicators,
  GitOps/webhooks, change windows/policies.
- Access model: users/teams, RBAC across environments, LDAP/OAuth/AD, API tokens, activity
  and authentication logs, syslog export.
- Fleet governance: policies and drift remediation.

**Where v1 Trihelm was structurally wrong**
1. **Single-server gravity.** One agent + one owner was treated as the product. Client
   config stored one `base_url`/pin; there was no node registry, no enrollment, no fleet
   inventory, no way to reach a server behind NAT. This is the main reason it cannot
   replace a server panel for anyone with more than one machine.
2. **Not agent-friendly despite being a developer tool.** Auth was built around interactive
   devices (password + TOTP + pairing + WS tickets). There were no scoped API tokens, no
   stateless HTTP JSON-RPC, no MCP server, and `trihelmctl` required a saved interactive
   session. An AI agent or CI job could not call Trihelm without simulating a human.
3. **Dated host management surface vs Cockpit.** No users/groups, package updates,
   journald log browser, RAID/LUKS, VMs, or configurable network/firewall/SSH management.
   Files has list/read/write/search/trash but no upload/download workflow; storage shows
   disks only.
4. **Dated deployment surface vs Portainer.** Docker support could inspect containers and
   control existing Compose projects, but there was no stack deploy from Git, app catalog,
   registry credential management or image update signals — only manual compose actions.
5. **No sharing/access model.** One owner and devices; no team roles, no per-scope
   automation credentials, no SSO/OIDC/LDAP, no federated audit.
6. **Operational blind spots.** Alerts stayed inside the local UI (no webhook/email
   delivery), no backup/restore of panel state, no drift/idempotent desired-state model, no
   built-in ACME/reverse proxy (documentation only), no plugin/add-on mechanism beyond
   compile-time Rust modules, no outbound remote access (OpenTunnel skeleton existed only
   as a loopback listener).
7. **Onboarding/install friction.** systemd/Docker/Windows artifacts existed, but there
   was no one-line join flow for a new server and no clear hub puzzle piece.

## Decision

Pivot the product model from "a panel on one server" to **a hub-and-spoke fleet control
plane with an agent-native API**, while keeping the security core intact.

1. **Any agent is a hub; remote nodes dial out.** Nodes enroll with a single-use join token
   (`POST /api/v1/fleet/enroll`) and keep an outbound authenticated WebSocket to
   `/api/v1/fleet/node`. No inbound ports or tunnel service are required on nodes. Hub RPCs:
   `fleet.nodes.list` (includes `local`), `fleet.join_token.create` (TOTP step-up required),
   `fleet.node.rpc` (forwards one call preserving caller elevation), `fleet.node.revoke`.
   Node tokens and join tokens are HMAC-hashed at rest; revocation disconnects and rejects
   the node immediately.
2. **Scoped API tokens as the automation identity.** `trihelm_pat_...` tokens are created
   by an elevated owner session, stored as HMAC + display prefix, listable, revocable and
   audited. Scopes: `read`, `*`, domain (`docker`) or exact permission. Tokens cannot use
   token/device management endpoints; step-up methods require `elevated: true` on the token.
3. **Stateless HTTP JSON-RPC + MCP.** `POST /api/v1/rpc` executes one RPC per HTTP request.
   `POST /api/v1/mcp` implements MCP Streamable HTTP (`initialize`, `tools/list`,
   `tools/call`, `ping`) over the same registry, filtering tools by the caller's scopes and
   annotating read-only/destructive hints. Both transports use the same dispatch, audit
   and error model as the WebSocket `/api/v1/ws`.
4. **CLI automation.** `trihelmctl --url --pin --token` (or `TRIHELM_TOKEN`) with `rpc`,
   `token create/list/revoke`, and `fleet nodes/join-token/exec/revoke`; interactive sessions
   keep working unchanged and auto step-up where applicable.
5. **UI fleet surface.** A new Servers screen in the shared Rune UI lists the hub and nodes
   with live status, issues join tokens (with the existing step-up dialog), probes remote
   nodes through the hub (hostname/CPU/memory/uptime), and revokes nodes. The incumbent
   monochrome instrument design is preserved; the scene is covered by headless snapshots at
   1280×800 and 390×844.

## Consequences

- Security posture stays conservative: unprivileged agent + typed helper unchanged; tokens
  are opt-in, least-privilege by default (empty scopes => `read`), cannot mint credentials,
  and elevated tokens are explicit. HTTP/MCP calls always write audit events.
- The hub is a single point of control for fleet inventory; if it is offline, nodes keep
  running locally and their UIs/APIs stay available directly (only hub-proxied calls fail).
- `fleet.nodes.list` carries last advertised metadata and online state, probes are on
  demand, and `fleet_health` persists bounded health history samples (30 days) for
  local and enrolled nodes; the hub still does not mirror full live telemetry.

- UI remote management (implemented after the first slice): selecting **Управлять сервером**
  on a node routes all host screens and terminal sessions through the hub proxy, with an
  active-server banner and automatic fallback to the local hub on revocation. Hub-local
  surfaces (Security, Settings, Servers) stay on the hub. Remote terminal streaming reuses the
  outbound node WebSocket via multiplexed `FleetStreamMessage` frames and a hub ticket bound
  to `fleet:{node_id}:{session_id}`; node-side ownership uses a synthetic `hub:<device_id>`
  identity forwarded with RPC calls.

## Follow-up roadmap

1. Team/project objects and per-node grant scopes for tokens (individual RBAC roles +
   OIDC/SSO are now implemented; see docs/AUTH.md).
2. Remaining operational parity (persistent fleet health history and webhook/email alert
   delivery are now implemented).
3. Host parity items from Cockpit: package updates, journald logs, user/group management,
   upload/download in Files and storage RAID/LUKS inventory plus write operations are
   implemented (docs/STORAGE.md).
4. Portainer parity for deployment: Git-backed stacks, app templates, registry creds and
   image update indicators are implemented; declarative policy/drift checks and safe
   fixed-action remediation are implemented in docs/POLICIES.md.
5. Public launch polish (built-in TLS reverse proxy + ACME is implemented in
   docs/PROXY.md; embedded OpenTunnel remote access in docs/OPENTUNNEL.md; state
   backup/restore in docs/BACKUP.md; desktop profile switcher in docs/PROFILES.md;
   out-of-process executable plugins in docs/PLUGINS.md).
