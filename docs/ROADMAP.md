# Trihelm roadmap to public release

Public release is intentionally gated on product polish, not on a date. The release is ready
when the gates below pass and the product is pleasant to install and use.

## Product shape

Trihelm is one HTTP/WS server (`trihelm-agent` + typed root helper `trihelm-helper`) with thin
clients sharing one UI/protocol:

- **Desktop**: Rune native app (Windows first; Linux/macOS builds as supported).
- **Web**: Rune app compiled to WASM/WebGPU with CPU fallback, served by the agent on the
  same HTTPS origin (same Rune views; browser transport and cookie session).
- **CLI**: `trihelmctl` using the same API and permissions.

Deployment modes:

1. **systemd host install** — full host functionality (systemd, nftables, host shell,
   files, Docker).
2. **Docker safe profile** — one container with agent + CLI + Docker socket + mounted file
   roots; container metrics/network/shell; explicit capability flags hide unavailable host
   sections. Host helper remains opt-in and is never implicitly privileged.
3. Future: optional remote access (OpenTunnel) and hosted/multi-node scenarios.

## Phases

### 1. Foundation and audit fixes (done)

- Design system, neutral theme, seamless surfaces, Iconoir, sidebar shell, animations.
- Behaviour audits and frame-by-frame motion audit; fixes committed.
- Production Docker safe profile, capability flags, smoke test, open-source documents and CI.

### 2. Rune web client (done)

- [x] Shared Rune library target builds the same views for native and `wasm32` targets; the
  platform transport is split into native (`trihelm-client-core`) and browser (`web_core.rs`)
  implementations behind one client contract.
- [x] Browser transport: same-origin fetch + WebSocket RPC/terminal, TLS via standard browser
  trust (no certificate pinning in browsers), HttpOnly/Secure/SameSite=Strict cookie session
  (`trihelm_access`, `trihelm_refresh`), `X-Trihelm-Web: 1` CSRF guard and no CORS.
- [x] Agent serves the static Rune web bundle from `web_dir`/`TRIHELM_WEB_DIR` (with no-JS and
  unsupported-browser notices, SPA fallback, correct MIME types, content-hashed caching and
  framing protection).
- [x] Browser auth/pairing flow: same-origin onboarding without address or pin, password+TOTP
  and pairing code, session restore after reload, logout clearing cookies.
- [x] Web build in CI, Docker image, Linux server tarball and release workflow; wasm clippy
  gate; Docker smoke checks the served bundle.

### 3. Product polish before release (done)

- [x] Android/desktop/mobile narrow layouts only where they serve a real use case; web responsive
  shell (compact top bar + navigation drawer below 760 px, stacked screens, horizontally
  scrollable tables and topology, master-detail Files/Docker on narrow viewports).
- [x] Complete error/loading/empty states using one component vocabulary; capability-aware
  screens.
- [x] Fix remaining known P3 audit items: shared fixture reference date, interactive topology
  (node/publication selection and details), palette metadata/categories and entity/quick
  actions, PTY resize tracking with console-derived size badge.
- [x] Accessibility checks: explicit labels/label-in-name, focus targets, reduced motion,
  runtime Rune structural + contrast audit clean on all scenes at 1280 and 390 px.
- [x] Deployment guide for trusted HTTPS in browsers: [DEPLOYMENT.md](DEPLOYMENT.md) covers
  Caddy/nginx + ACME, self-signed certificate trust stores, Docker publishing and WebSocket
  proxy requirements.
- [x] Performance: 1 Hz telemetry updates keep the shell idle between ticks, file/trash lists
  and palette entity entries are capped with search/notes, large terminal logs stay fast, and
  the headless debug renderer stays responsive for 200-process monitor and 200-row directory
  views.

### 5. Fleet control plane and agent-native API (done on `feat/fleet-control-plane`)

Critique against Cockpit/Portainer and the revised model are recorded in
[ADR-0001-fleet-control-plane.md](ADR-0001-fleet-control-plane.md).

- [x] Hub + outbound node enrollment: single-use join tokens, persistent node tokens, live
  WebSocket control channel (no inbound ports on nodes), `fleet.nodes.list` with `local`,
  `fleet.node.rpc` with step-up preservation, `fleet.node.revoke`, `fleet.join_token.create`.
- [x] Scoped API tokens (`trihelm_pat_...`): HMAC-at-rest, additive scopes (`read`, domain,
  exact, `*`), explicit `elevated`, session-only management, audit attribution.
- [x] Agent-native transports: stateless `POST /api/v1/rpc` and MCP Streamable HTTP
  `POST /api/v1/mcp` (`initialize`, `tools/list` scope-filtered with annotations, `tools/call`)
  sharing one dispatch/permission/step-up/audit path with WebSocket.
- [x] CLI automation: `--url/--pin/--token` (+ `TRIHELM_TOKEN`), `rpc`, `token create/list/revoke`,
  `fleet nodes/join-token/exec/revoke`.
- [x] UI Servers screen in the shared Rune client: fleet table, join-token panel with step-up,
  remote probe summary through the hub, revoke; headless scene snapshots 1280×800 / 390×844.
- [x] Docs: [FLEET.md](FLEET.md), ADR, [PRODUCT.md](PRODUCT.md), [DESIGN.md](DESIGN.md), architecture and READMEs.
- [x] Remote UI management: selecting "Управлять сервером" routes all host screens and
  terminal sessions through the hub proxy (active-server banner, 1 Hz node telemetry poll,
  multiplexed terminal stream over the node WebSocket, composite terminal ticket, synthetic
  hub device ownership, automatic fallback when the node is revoked/removed).
- [x] Alert delivery: signed JSON webhook notifications on alert trigger/resolve with HMAC,
  retries, status/test RPC+MCP methods and Settings → Уведомления UI.
- [x] RBAC + OIDC/SSO: multi-user schema migration, OIDC authorization-code + PKCE flow
  with userinfo claim mapping (roles owner/admin/operator/viewer, email-domain allow-list),
  per-request role enforcement across WS/HTTP/MCP/fleet proxy, owner-only user
  administration RPC (`users.list`/`users.role.update`/`users.delete`) with step-up,
  device ownership scoping, web SSO button and Settings → Пользователи UI.
- [x] Teams and per-node grants: teams/team_members/team_nodes tables, immediate node
  visibility/call enforcement for operator/viewer roles, owner-only teams.* RPC/MCP and
  Settings → Команды UI with member/node toggles; fleet join-token/revoke restricted to
  owner/admin/service.
- [x] Compose stacks / app catalog: managed stack directory with metadata, built-in
  template catalog (Nginx, Uptime Kuma, Vaultwarden, Redis), inline compose and Git clone
  deploy (`docker.stack.deploy`, step-up + audit), `docker.templates.list` /
  `docker.stacks.list`, Docker screen catalog section and [STACKS.md](STACKS.md).
- [x] Journald log browser: `logs.journal.query` (scope system/user, lines, since,
  priority, unit, grep allow-listed journalctl args), new «Журнал» screen (nav group
  Система, Ctrl+L) with filters and formatted log output, tests with fake journalctl,
  desktop/mobile snapshots.
- [x] Package updates: read-only `packages.list` via `apt list --upgradable`, typed
  fieldless `HelperRequest::PackagesUpgrade` (fixed apt-get upgrade args, noninteractive,
  300 s timeout), `packages.upgrade` with TOTP step-up/audit, «Пакеты» screen with confirm
  + step-up + output, helper/ops tests with fake apt-get/apt, docs/PACKAGES.md.
- [x] Stack UI for Git/redeploy: Git stack form (project/url/ref/compose_path) and
  managed-stack redeploy action for template/Git sources.
- [x] Stack env variables: validated `env` map written to `.env` (0600), key-only
  `env_keys` in stack metadata/list, Git UI env input, Git redeploy preserves `.env`.
- [x] File transfer: chunked `fs.download` (32 KiB chunks, base64) and staged
  `fs.upload.begin`/`chunk`/`finish` (32 KiB chunks, 512 MiB max, 60 min TTL, atomic
  commit, symlink-safe overwrite with step-up), CLI `files upload/download`, desktop UI
  upload dialog + preview download, tests and docs/FILES.md.
- [x] Project-level resource scoping: `project:<name>` / `project:*` token scopes
  enforced per request (Docker containers/compose/stacks filtered and cross-project
  actions denied, centralized project-method allowlist, MCP tools/list filtered,
  scopes propagated through `fleet.node.rpc` to nodes), Settings → API-токены UI with
  create/list/revoke and project selectors, tests and docs/AUTH.md.
- [x] OpenTunnel remote access: embedded `opentunnel` 0.7 client in the agent, owner/admin
  `tunnel.status`/`tunnel.enable`/`tunnel.disable` with TOTP step-up and audit, dynamic
  loopback-only listener (or configured `loopback_bind`), persisted random route/identity,
  Settings button with live phase/public URL/error, CLI `trihelmctl tunnel`, offline tests
  and docs/OPENTUNNEL.md.
- [x] Persistent fleet health history: `fleet_health` table with 30-day retention,
  background sampling of local + online nodes every 60s, online/offline transition
  markers on attach/detach, probe-triggered samples, `fleet.node.history` RPC (hours
  1..168, time-weighted uptime, node/team access checks), Servers UI 24h facts and
  CPU/memory charts, CLI `fleet history`, tests/docs/FLEET.md.
- [x] Host OS users/groups: typed helper ops for list/create/update/delete users and
  groups (safe `useradd`/`usermod`/`userdel`/`groupadd`/`groupdel` argv, shell from
  `/etc/shells`, protected root/system/agent accounts, safe unlock rules, group
  validation), `host.users.*`/`host.groups.*` RPC with step-up/audit, CLI
  `host-users`, new «Пользователи ОС» screen, helper/module/agent tests and
  docs/HOST_USERS.md.
- [x] Email alert delivery: `[notify.email]` SMTP channel with STARTTLS/implicit TLS
  (system roots) or loopback-only plaintext, AUTH PLAIN/LOGIN, RFC 2047 UTF-8 subjects,
  dot-stuffed bodies, validation/limits, `notify.status`/`notify.test` email status+test,
  Settings UI email row/test result, fake SMTP integration tests and docs/NOTIFY.md.
- [x] State backup/restore: self-describing archive (SQLite `VACUUM INTO` snapshot +
  `master.key` + TLS/optional state files, 0600, newest 20 kept), `backup.list/create/
  verify/download/restore` RPC with step-up/audit, archive path/size/SHA-256 validation,
  DB integrity + master.key checks, deferred restore applied on next agent start with
  automatic pre-restore safety copy, Settings → «Резервные копии» UI, `trihelmctl backup`
  commands, unit/integration tests and docs/BACKUP.md.
- [x] Storage RAID/LUKS read-only inventory: `/proc/mdstat` parser and sysfs
  `dm-*` LUKS scan in `storage.disks.list` (arrays state/level/members/failed, LUKS
  name/path/backing/size/active), Files → Диски panels, CLI `disks` tables, parser tests.
  Write operations (mdadm create/assemble/stop, cryptsetup open/close) are not included.
- [x] Desktop server profile switcher: **Настройки → Профили серверов** (native client)
  lists saved servers (name/address/fingerprint), adds validated profiles, switches
  locally without revoking the device, restores each profile's saved token and deletes
  non-active profiles with their local token; per-profile 0600 FileStore with legacy
  migration (Keyring on Windows), tests and docs/PROFILES.md.
- [x] Declarative drift policies: SQLite-backed policies with seven read-only assertion
  kinds (`service_active`, `service_enabled`, `package_installed`, `user_exists`,
  `group_exists`, `docker_container_running`, `file_exists`), strict validation,
  `policy.list/evaluate/create/update/delete` RPC/MCP with `policy.read`/`policy.control`
  and audit (including WebSocket hub-local auditing), fleet forwarding authorization,
  `trihelmctl policy` CLI with exit code 1 on drift, new «Политики» screen (Ctrl+D)
  with summary/rows/form, tests and docs/POLICIES.md.
- [x] Storage RAID/LUKS write operations: typed helper ops `RaidCreate`, `RaidStop`,
  `LuksFormat`, `LuksOpen`, `LuksClose` with strict name/level/device/mapper/passphrase
  validation, block-device/mounts/mdstat preflight, fixed argv and stdin passphrases
  (`SecretString` redacted Debug); `storage.raid.create/stop`, `storage.luks.format/open/
  close` RPC/MCP (`storage.control`, step-up, audit, fleet-forwardable), CLI `storage`
  commands, Files → Диски operations UI with confirmations, tests and docs/STORAGE.md.
- [x] Policy remediation: `policy.remediate` (`policy.control`, TOTP step-up, audit,
  fleet-forwardable) applies fixed actions for drifted policies (helper `systemctl
  start/enable`, `apt-get install` via new `PackagesInstall`, `useradd`/`groupadd`, fixed
  `docker start`), re-checks each affected policy, reports remediated/skipped/unsupported/
  error; file_exists and user-scope services stay manual. CLI `policy remediate --yes`
  (exit 1 on unsupported/error), Policies screen buttons + results panel, docs/tests.
- [x] Out-of-process plugins: `<data_dir>/plugins/<id>/plugin.json` manifests with strict
  id/path/executable/arg/timeout/method validation, one-shot JSON-RPC 2.0 over stdio with
  env clearing, isolated cwd, 256 KiB request / 1 MiB output limits and kill-on-timeout;
  `plugin.list`/`plugin.call` RPC+MCP (`plugins.read` for read-only methods, `plugins.control`
  + TOTP step-up for mutating, audited, safe fleet forwarding), CLI `plugin list|call`,
  Settings → «Плагины» panel with params/result UI, example plugin and docs/PLUGINS.md.
- [x] Built-in TLS reverse proxy + ACME: `[proxy]` config, domain/upstream validation,
  persistent routes/certs under `<data_dir>/proxy`, SNI rustls resolver, HTTPS reverse
  proxy to http://upstream with forwarded headers/body limit, HTTP-01 challenge listener,
  RFC 8555 ACME client (ES256 JWS via ring, account key, HTTP-01, CSR/finalize, cert
  download), `proxy.status/enable/disable/route.set/route.delete/cert.issue` RPC/MCP with
  step-up/audit/fleet authorization, CLI `proxy`, Settings panel, mock-ACME and TLS proxy
  tests, docs/PROXY.md.
- [x] One-click updates from GitHub Releases: signed `latest.json` + `trihelm-<version>.exe`
  release assets; `updates.status/check/apply` RPC/MCP/UI (TOTP step-up for server install);
  `trihelm-helper` verifies checksums, extracts safely and replaces `/opt/trihelm` with backups
  and a health-check rollback watcher; desktop “Обновить всё и перезапустить” and web server
  update button; release workflow sets version from tag.
- [ ] Next: optional WebSocket proxying/auto-renewal for proxy.

### 4. Open-source release gates

- [x] Documentation: README (RU/EN), quick start, deployment guide, architecture/security docs,
  troubleshooting and refreshed desktop/mobile snapshots (`docs/screenshots/`).
- [x] Reproducible builds and releases: pinned toolchains/Rune rev, Windows installer
  (`deploy/windows/trihelm.iss`) and portable zip, Linux server tarballs, deterministic
  archives, Ed25519-signed checksums, Authenticode signing hooks, changelog, upgrade path
  (`docs/RELEASE.md`).
- [x] CI green on Linux, Windows, Docker smoke/E2E, web build and security audit;
  repository; local packaging/signing dry-run passed. A tag-triggered release dry-run on GitHub
  still requires the signing/Windows-certificate secrets below.
- [x] Security review: secrets handling, default configs, Docker profile, dependency advisories
  (`cargo audit`: no vulnerabilities; 3 unmaintained transitive keyring crates documented),
  threat model and hardening checklist documented in `SECURITY.md`.
- [x] Governance: LICENSE, CONTRIBUTING (with maintainer policy), CODE_OF_CONDUCT, issue/PR
  templates, `SECURITY.md`.

**External setup still required before tagging a public release:** configure the repository
secrets `TRIHELM_RELEASE_SIGNING_KEY` (public half must match the pinned key),
`WINDOWS_CERT_PFX_BASE64` and `WINDOWS_CERT_PASSWORD` for Authenticode signing, then run the
Release workflow in dry-run mode and publish the public demo. See [RELEASE.md](RELEASE.md).

## Explicit non-goals for v1

- Multi-tenant cloud/SaaS or billing.
- Replacing Kubernetes/CI platforms.
- Root agent by default; Docker profile granting host root implicitly.
