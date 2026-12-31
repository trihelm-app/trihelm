# Changelog

All notable user-visible changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions use
[Semantic Versioning](https://semver.org/).

## 0.1.4 — 2026-12-31

### Fixed

- Server self-update now really waits 2 seconds before restarting the agent: the helper
  server config used by `trihelm-helper` was still hardcoding 600 ms. The desktop client
  also proceeds with its own update when the server restart closes the WebSocket before
  the `updates.apply` response arrives, instead of leaving the old client running.

## 0.1.3 — 2026-12-31

Intermediate update-pipeline release; superseded by 0.1.4.

## 0.1.2 — 2026-12-31

### Fixed

- Updated the locked `zbus`/`zvariant` D-Bus dependencies to patched releases
  (`zbus 5.19.2`, `zvariant 5.15.2`) to clear the dependency-advisory audit.
- Confirming “Обновить всё и перезапустить” no longer exits the desktop client
  immediately; it now stays alive for the server update and TOTP step-up, and closes only
  after the updated client package is staged and ready to replace the executable.

## 0.1.1 — 2026-12-31

Maintenance release with no functional changes. Published to verify the signed one-click
update from 0.1.0.

## 0.1.0 — 2026-12-31

First public release: agent (monitoring, terminal, Docker/Compose, services, files, network,
firewall, security), `trihelmctl`, Rune desktop and web clients, systemd installer, Ansible
role, Docker E2E lab, Windows packaging and one-click GitHub Releases updates.

### Added

- One-click GitHub Releases auto-update: the agent verifies the pinned Ed25519 signature of
  `latest.json` and `SHA256SUMS` plus SHA-256 digests, stages the signed client `.exe` for
  `/updates/`, and installs the server archive through `trihelm-helper` (safe extraction,
  atomic replacement under `/opt/trihelm` with backups, health watcher and rollback).
  RPC/MCP methods `updates.status`, `updates.check`, `updates.apply` (step-up, audit, fleet
  forwarding) and a Settings panel with a single “Update all and restart” button for desktop
  and web clients; GitHub Release workflow publishes `latest.json` and `trihelm-<version>.exe`
  and sets the build version from the tag. Public-product repository refresh: minimal root,
  docs under `.github/`, private reports/plans removed, personal IP/service fixtures replaced
  and screenshots regenerated, GitHub-hosted CI + Scorecard, deterministic release versioning.
- Fleet control plane: any agent can act as a hub; remote servers enroll once with a
  single-use join token and keep an outbound WebSocket `/api/v1/fleet/node` (no inbound
  ports). RPC methods `fleet.nodes.list` (includes `local`), `fleet.join_token.create`,
  `fleet.node.rpc` (preserves caller TOTP step-up) and `fleet.node.revoke`; config
  `[fleet] hub_url/hub_pin/join_token` and `TRIHELM_FLEET_*` env overrides; enrollment
  endpoint `POST /api/v1/fleet/enroll`.
- Scoped API tokens (`trihelm_pat_...`): HMAC-at-rest storage, additive scopes (`read`,
  domain, exact permission, `*`), explicit elevated flag gated by owner step-up,
  list/revoke endpoints under `/api/v1/auth/tokens`, audit attribution `token:<name>`.
- Agent-native transports: stateless HTTP JSON-RPC `POST /api/v1/rpc` and MCP Streamable
  HTTP `POST /api/v1/mcp` (`initialize`, `tools/list` filtered by token scopes with
  read-only/destructive annotations and structured `fleet.node.rpc` schema, `tools/call`)
  built on the shared registry/permission/step-up/audit dispatch.
- CLI automation: global `--url`, `--pin`, `--token` (`TRIHELM_TOKEN`) flags, `rpc`,
  `token create/list/revoke`, `fleet nodes/join-token/exec/revoke`.
- Servers screen in the shared Rune UI (desktop + web): fleet table with online state,
  join-token panel (step-up flow), remote probe summary via hub and node revocation;
  `scene_servers` headless snapshots at 1280×800 and 390×844.
- Remote UI management through the hub: **Управлять сервером** on the Servers screen selects
  a node, shows an active-server banner, routes host screens via `fleet.node.rpc`, polls node
  telemetry at 1 Hz, auto-falls back to the local hub when the node is revoked/removed, and
  proxies remote terminal sessions over multiplexed `FleetStreamMessage` frames on the node
  WebSocket (composite `fleet:{node}:{session}` ticket, forwarded hub device ownership).
- Alert webhook notifications (`[[notify.webhooks]]`, `TRIHELM_NOTIFY_WEBHOOK_URL/SECRET`):
  alert transitions (trigger and resolve) POST signed JSON with HMAC-SHA256
  `X-Trihelm-Signature`, 3 retries, loopback-only HTTP exception; `notify.status` /
  `notify.test` RPC + MCP tools with masked hosts and delivery counters; Settings →
  Уведомления panel with status and test delivery.
- RBAC + OIDC/SSO: multi-user migration (users table without single-row constraint,
  devices/pairing user ownership), OIDC authorization-code + PKCE flow with discovery,
  token exchange, userinfo claims, nonce/state validation and role claim mapping
  (`admin`/`operator`/`viewer`, optional allowed email domains); roles enforced on every
  request across WS/HTTP/MCP/fleet forwarding; owner-only `users.list`,
  `users.role.update`, `users.delete` with step-up; web **Войти через SSO** button and
  Settings → Пользователи role/delete UI.
- Teams and per-node fleet grants: teams/team_members/team_nodes storage, owner-only
  `teams.list/create/delete/members.set/nodes.set` RPC+MCP tools, immediate enforcement of
  node visibility and `fleet.node.rpc` access for operator/viewer users, owner/admin-only
  join-token/revocation, and Settings → Команды и доступ к узлам UI.
- Compose stacks / app catalog: managed stacks under `<data_dir>/stacks/<project>`
  with metadata, built-in templates (Nginx, Uptime Kuma, Vaultwarden, Redis), inline
  compose and Git clone deploy with validation and `docker compose up -d`, RPC
  `docker.templates.list` / `docker.stacks.list` / `docker.stack.deploy` (step-up,
  audited), Docker screen **Каталог стеков**, and docs/STACKS.md.
- Journald log browser: RPC/MCP `logs.journal.query` (scope, lines, since, priority,
  unit, grep; validated args, 80 KB tail, graceful unavailable error), new «Журнал»
  screen with system/user scope, filters and monospace log view.
- Package updates: `packages.list` (read-only apt upgradable parser), fieldless
  `HelperRequest::PackagesUpgrade` running fixed noninteractive apt-get args with 300 s
  timeout, `packages.upgrade` RPC (packages.control, step-up, audit), «Пакеты» screen
  with confirmation/step-up/output, tests and docs/PACKAGES.md.
- Docker screen Git stack form, managed-stack redeploy action (template/Git stacks) and
  stack `.env` variables: validated env map (0600 `.env`, values never listed), key-only
  `env_keys` metadata, Git env input and preservation on redeploy.
- File transfer: chunked `fs.download`, staged atomic `fs.upload.begin/chunk/finish`
  (32 KiB chunks, 512 MiB cap, TTL, symlink-safe overwrite with step-up), CLI
  `files upload` / `files download` (`--output -` raw stdout), desktop Files upload
  dialog and preview download to Downloads, tests and docs/FILES.md.
- Project-level resource scoping: `project:<name>`/`project:*` token scopes with
  per-request Docker project filtering/blocking (containers, container ops, compose,
  stacks), centralized project-aware method allowlist, MCP tools filtering, forwarded
  project scopes on remote fleet calls (`core.hello.project_scopes`), and owner-only
  Settings → API-токены UI (list/revoke/create with scopes, projects, elevated, one-time
  secret and TOTP step-up).
- Remote access via OpenTunnel: embedded anomalyco/opentunnel 0.7 client in the agent,
  `tunnel.status`/`tunnel.enable`/`tunnel.disable` (owner/admin, TOTP step-up, audit),
  on-demand loopback-only listener (or `loopback_bind`), persisted route/identity and
  auto-resume, Settings panel with one-click enable/disable and public URL, CLI
  `trihelmctl tunnel status|enable|disable`, tests and docs/OPENTUNNEL.md.
- Persistent fleet health history: `fleet_health` SQLite samples with 30-day retention,
  background local/remote sampling (60s) + attach/detach markers + probe-triggered
  samples, `fleet.node.history` RPC with hours clamp/time-weighted uptime/team access
  checks, Servers detail charts (CPU/memory), CLI `fleet history`, tests.
- Host OS users/groups: typed helper `UsersList`/`UsersCreate`/`UsersUpdate`/`UsersDelete`/
  `GroupsCreate`/`GroupsDelete` (fixed argv, `/etc/shells` and group validation, protected
  root/system/agent accounts, safe password lock/unlock), `host.users.*`/`host.groups.*`
  RPC with TOTP step-up + audit, `trihelmctl host-users`, new «Пользователи ОС» screen
  (`Ctrl+U`), fake-helper tests, docs/HOST_USERS.md.
- Email alert delivery: `[notify.email]` SMTP channel (STARTTLS/TLS with system roots,
  loopback-only `none`, AUTH PLAIN/LOGIN, UTF-8 RFC 2047 subject, validation limits),
  status/test fields in `notify.status`/`notify.test` and Settings UI, fake SMTP tests.
- State backup/restore: `.trhbak` archives with SQLite snapshot + master.key + TLS/state
  files, validation/verification/chunked download, staged deferred restore applied at
  startup with automatic `pre-restore-*` safety copy, `backup.*` RPC (step-up/audit),
  Settings → «Резервные копии» UI (list/create/verify/restore), `trihelmctl backup
  list/create/verify/download/restore`, tests and docs/BACKUP.md.
- Storage RAID/LUKS read-only inventory in `storage.disks.list` (mdstat parser + sysfs
  LUKS scan), Files → Диски panels, CLI `disks` tables and parser tests.
- Desktop server profiles: native client Settings → «Профили серверов» lists, adds,
  switches and deletes saved servers (name/address/fingerprint) without revoking devices;
  per-profile token storage (multi-profile 0600 `tokens.json` with legacy migration,
  Credential Manager on Windows), local-only switching with onboarding fallback, tests,
  snapshots and docs/PROFILES.md.
- Declarative drift policies: SQLite-backed policy assertions (service active/enabled,
  package installed, user/group exists, Docker container running, file exists) with strict
  validation and read-only evaluation reporting ok/drift/error/skipped plus observed values;
  `policy.list/evaluate/create/update/delete` RPC + MCP tools (`policy.read` /
  `policy.control`, audited mutations incl. WebSocket hub-local calls), fleet forwarding
  authorization, `trihelmctl policy list/create/update/delete/evaluate` (exit code 1 on
  drift), new «Политики» screen (Ctrl+D) with summary/rows/form, tests and docs/POLICIES.md.
- Storage write operations via typed helper: RAID create/stop and LUKS2 format/open/close
  with strict validation, mounted-device/RAID-member preflight, fixed argv, stdin
  passphrases redacted from Debug/audit; `storage.*` RPC/MCP (step-up, audit, fleet
  forwarding), `trihelmctl storage` CLI and Files → Диски operation forms/buttons, tests and
  docs/STORAGE.md.
- Policy remediation: `policy.remediate` (step-up, audit) applies safe fixed actions for
  drifted policies — helper `systemctl start/enable`, `PackagesInstall` (`apt-get install`),
  `useradd`/`groupadd`, fixed `docker start` — then re-checks each policy and returns
  remediated/skipped/unsupported/error results; `policy remediate --yes` CLI, Policies
  screen «Устранить дрейф»/«Исправить» buttons and results panel, tests/docs.
- Out-of-process plugins: `data_dir/plugins/<id>/plugin.json` manifests, one-shot JSON-RPC
  over stdio (env cleared, cwd isolated, timeouts/output limits), `plugin.list`/`plugin.call`
  RPC/MCP with read-only vs plugins.control+step-up enforcement and audit, CLI `plugin
  list|call`, Settings → «Плагины» panel, example plugin and docs/PLUGINS.md.
- Built-in TLS reverse proxy + ACME: routes domain → http://upstream with SNI certificates,
  self-signed or Let's Encrypt HTTP-01 (ES256 JWS ACME client, account key, CSR/finalize,
  challenge listener), persisted state/certs under data_dir/proxy, RPC/MCP
  proxy.status/enable/disable/route.set/route.delete/cert.issue (step-up, audit, fleet
  forwarding), CLI `proxy`, Settings panel, tests and docs/PROXY.md.
- Product docs: `docs/PRODUCT.md`, `docs/DESIGN.md`, `docs/ADR-0001-fleet-control-plane.md`,
  `docs/FLEET.md`, `docs/NOTIFY.md`, `docs/AUTH.md`, `docs/STACKS.md`, `docs/PACKAGES.md`,
  `docs/FILES.md`.
- Rune web client: the shared client views compiled for `wasm32` (WebGPU with CPU fallback)
  and served by the agent from the same origin (`web_dir` / `TRIHELM_WEB_DIR`). Browser
  transport implements same-origin fetch, WebSocket JSON-RPC and terminal streams with
  session restore, password+TOTP and pairing-code login; native desktop behavior is
  unchanged. `./.github/scripts/web-build.sh` builds the bundle (HTML template with hashed assets,
  favicon, no-JS/unsupported-browser fallback, deterministic `.gz` siblings); Docker images,
  Linux server release archives and the release workflow include it.
- `GET /api/v1/auth/session` for restoring a web session from cookies, and the
  `WebSessionResponse` shape used by cookie-authenticated auth endpoints.
- Web auth endpoints issued with `X-Trihelm-Web: 1` set `trihelm_access` (`HttpOnly; Secure;
  SameSite=Strict; Path=/api/v1`) and `trihelm_refresh` (`Path=/api/v1/auth`) cookies; logout
  clears them (and legacy Panel cookies), and cookie auth never exposes tokens to JavaScript.
- Production Docker image and `deploy/docker/docker-compose.yml` safe profile with
  entrypoint, Trihelm config, `.env.example`, smoke test and deployment guide.
- Capability flags for constrained deployments: the server advertises unavailable
  sections in `GET /api/v1/info`; the Rune client hides unavailable navigation screens,
  palette commands and the Firewall tab instead of showing broken views.
- `TRIHELM_TLS_SAN_IPS`, `TRIHELM_TLS_SAN_DNS` and `TRIHELM_NAME` environment overrides.
- Open-source project foundation: MIT `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`, issue/PR templates, English README summary and release workflow.
- Release hardening: deterministic archives (`.github/scripts/release_archive.py`), Ed25519-signed
  `SHA256SUMS` (`.github/scripts/sign-release.sh`, verification via `update_tool verify-bytes`),
  Windows per-user Inno Setup installer (`deploy/windows/trihelm.iss`) plus Authenticode
  signing hooks, dry-run `workflow_dispatch` release path, release guide `docs/RELEASE.md`,
  and CI access/contrast/compact-shell gates.

### Changed

- Repository presentation refreshed in a public-product style: centered README with
  logo, badges, navigation, screenshots, screen matrix, install paths (systemd tarball, Docker
  safe profile, Windows installer/portable, web), operations table, security callouts and
  collapsible configuration; full English README; `.github/assets` logo variants and desktop +
  mobile screenshots; issue/PR templates in Russian, labels sync, CODEOWNERS, Dependabot,
  CodeQL/cargo-audit security workflow, PR title check, screenshots capture workflow and repository maintenance workflow;
  `.editorconfig`, `.gitattributes`, `.cargo/clippy.toml` and `.cargo/deny.toml`; `install.sh`
  now auto-detects binaries and the web bundle in the release tarball layout.
- Product polish: responsive web shell for narrow viewports (off-canvas navigation drawer,
  compact top bar, stacked overview/monitor/services/network/security/settings/resources
  layouts, horizontally scrollable dense tables and topology, master-detail Files preview);
  interactive topology nodes and published ports with a details bar; command palette
  categories/metadata plus searchable container, service, file and port entries and quick
  actions (open, restart with confirmation, new terminal); PTY size follows the console layout
  and updates the session `cols×rows` badge; deterministic demo fixtures share one reference
  date (`2026-12-20 16:42 UTC`); large directory/trash rendering and palette entity lists are
  capped with explanatory notes; runtime accessibility and contrast audit added for every
  scene at desktop and mobile widths; deployment guide for browser-trusted HTTPS added in
  `docs/DEPLOYMENT.md`.
- Full technical rename from Panel to Trihelm: crates (`trihelm-*`), binaries
  (`trihelm-agent`, `trihelm-helper`, `trihelmctl`, desktop `trihelm`), environment variables
  (`TRIHELM_*`), default paths (`/etc/trihelm/trihelm.toml`, `/var/lib/trihelm`,
  `/var/log/trihelm`, `/opt/trihelm`, `/run/trihelm/helper.sock`, `/usr/share/trihelm/web`),
  systemd units, Docker project/service/volume, nftables table (`inet trihelm`) and comment
  prefixes (`managed-by:trihelm`, `trihelm:*`), WebSocket subprotocols (`trihelm.rpc.v1`,
  `trihelm.ticket.*`), database (`trihelm.db`), cookies (`trihelm_access`/`trihelm_refresh`),
  header `X-Trihelm-Web`, web config key, client config directories, Windows Credential
  Manager service and CLI config directory; UI, docs and packaging use Trihelm.
- Migration compatibility: the agent accepts legacy `PANEL_*` env variables and
  `/etc/panel/panel.toml`; the server accepts legacy `X-Panel-Web`, `panel_*` cookies and
  `panel.rpc.v1`/`panel.ticket.*` WebSocket subprotocols (echoing the matching subprotocol),
  and clears both new and legacy cookies on logout; desktop/CLI/web local configs and the legacy
  `panel.db` migrate on first use; `install.sh` migrates old config/state/logs/web/systemd
  units and keeps `panel-agent`/`panel`/`panel-helper` symlink aliases; compose accepts
  legacy `PANEL_*` values. Legacy `inet panel` nftables table and Docker `panel-data` volume
  need the manual migration steps documented in `docs/RUNBOOK.md` and `deploy/docker/README.md`.
- Client transport split into shared types, native worker and browser implementation; the
  client now builds as a library used by both the desktop binary and the web entry point.
  Web onboarding starts at the same-origin login step and skips address/fingerprint entry;
  settings explain that the web client updates with the server.
- `install.sh` installs a web bundle from `dist/web`/`TRIHELM_WEB_BUNDLE` into `/opt/trihelm/web`
  when present; Ansible exposes optional `trihelm_web_bundle_src`/`trihelm_web_dir`; the host
  config template points `web_dir` at `/opt/trihelm/web`.
- Global chrome moved into the sidebar: health (EKG + ping), theme, settings, logout,
  update notice and command palette; the top bar was removed. Settings now contains only
  server/session details, hotkeys, updates and about.
- Motion audit fixes: clean overlay close without ghosting, root-level screen modals,
  instant sidebar label hide / delayed label reveal, per-slot segmented crossfade,
  chart fill + stroke draw, soft swap for login/TTY, safe destructive confirmations.
- Screen layout audit fixes across Overview, Monitor, Security, Files, Network, Docker,
  Services, Resources and Terminal for 1080×720 and 1280×800.

### Fixed

- The release workflow locates Inno Setup 7 as well as Inno Setup 6 when building the
  Windows installer, and no longer trips `pipefail` while previewing the server archive
  listing or checksum signature.
- A failed server update now clears systemd's `start-limit-hit` before restarting the
  restored services, so rollback after a crashing agent comes back online automatically;
  live-verified with a signed broken test archive.
- `deploy/scripts/install.sh` and the Ansible role now install `trihelmctl` alongside the
  agent and helper and expose `/usr/local/bin/trihelmctl`; the Linux desktop build updates the
  server without trying to replace itself with the Windows desktop package from `latest.json`.
- OpenTunnel's on-demand loopback HTTP listener now uses
  `into_make_service_with_connect_info`, so auth/RPC handlers behind the tunnel receive
  client addresses instead of failing with HTTP 500 (login and session refresh over the
  public tunnel worked only on the configured `loopback_bind` path before).

### Security

- Web sessions use HttpOnly/Secure/SameSite=Strict cookies with path scoping; cookie
  authentication requires the explicit `X-Trihelm-Web: 1` header (no CORS, rejecting cookie
  requests without it). The web bundle is served with `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, no-cache HTML and
  immutable caching for content-hashed assets; path traversal outside `web_dir` is rejected.
- Destructive confirmation dialogs focus Cancel by default; Enter does not trigger
  delete/signal/logout.
- SSH profile deletion now requires confirmation.
- Docker safe profile defaults to `services = false` and `firewall = false` and never
  runs privileged host operations implicitly.
