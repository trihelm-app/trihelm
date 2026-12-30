<div align="center">

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img src="assets/logo.svg" alt="Trihelm" width="200">
</picture>

# Trihelm

**Self-hosted control panel for your home server**<br>
Rust agent, typed privileged helper, and Rune desktop + web clients sharing one interface.

[![Version](https://img.shields.io/github/v/release/trihelm-app/trihelm?include_prereleases&style=flat-square&label=version&color=2d333b)](https://github.com/trihelm-app/trihelm/releases)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2d333b?style=flat-square&logo=githubactions&logoColor=white)](https://github.com/trihelm-app/trihelm/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.100-2d333b?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20·%20Windows%20·%20Web-2d333b?style=flat-square&logo=linux&logoColor=white)](https://github.com/trihelm-app/trihelm/releases)
[![Docker](https://img.shields.io/badge/Docker-safe%20profile-2d333b?style=flat-square&logo=docker&logoColor=white)](../deploy/docker/README.md)
[![License](https://img.shields.io/badge/license-MIT-2d333b?style=flat-square)](../LICENSE)

[Install](#install) · [Screens](#screens) · [Features](#features) · [Managing](#managing) · [Security](#security) · [Configuration](#configuration) · [Documentation](#documentation) · [Русский](README.md)

[Report a bug](https://github.com/trihelm-app/trihelm/issues/new?template=bug.yml) · [Suggest an improvement](https://github.com/trihelm-app/trihelm/issues/new?template=feature.yml) · [Discussions](https://github.com/trihelm-app/trihelm/discussions)

<br>

<img src="assets/app-overview.png" alt="Trihelm: server overview" width="100%">

</div>

<br>

Trihelm is a server control plane for Debian 13: one hub plus outbound-enrolled nodes,
monitoring, systemd services, a real terminal, Docker and Compose, network topology and
firewall, file management with trash, security and audit. Nodes dial out to the hub themselves
(no inbound ports or NAT rules). Automation and AI agents get scoped API tokens, HTTP JSON-RPC
(`POST /api/v1/rpc`), MCP (`POST /api/v1/mcp`) and non-interactive `trihelmctl`. The agent runs
unprivileged; privileged operations cross a typed Unix socket to `trihelm-helper`, with no
shell and no arbitrary commands.

One Rune interface builds both as a native desktop app (Windows first, Linux for verification)
and as a wasm32 web client served by the agent from the same origin. Monochrome shell with
light/dark/system themes, responsive narrow layouts, and one protocol for desktop, web, and
`trihelmctl`.

> [!NOTE]
> The project is under active development. Public release readiness is tracked in
> [docs/ROADMAP.md](../docs/ROADMAP.md); signed builds and artifact verification are described in
> [docs/RELEASE.md](../docs/RELEASE.md).

## Install

### Server: systemd (full host features)

Requires Debian 13, an `admin` user with `sudo`, and `nftables`.

From the release tarball:

```sh
tar -xzf trihelm-server-linux-x64.tar.gz
cd trihelm-server-linux-x64-v0.1.0
sudo deploy/scripts/install.sh
trihelm-agent init          # password, TOTP, recovery codes
trihelm-agent fingerprint   # TLS fingerprint for desktop clients
```

From source:

```sh
sudo apt-get install -y nftables git
git clone https://github.com/trihelm-app/trihelm.git
cd trihelm
sudo deploy/scripts/install.sh
trihelm-agent init
trihelm-agent fingerprint
```

The installer atomically installs `trihelm-agent`, `trihelm-helper`, systemd units and the web
bundle into `/opt/trihelm`, enables the helper socket, waits for `/health`, and rolls back the
previous binaries on failure. Ansible and manual installation are covered in
[docs/RUNBOOK.md](../docs/RUNBOOK.md).

Open `https://<server-address>:9443/` in a browser or connect the desktop client with the address
and fingerprint. For a browser-trusted HTTPS certificate (Caddy/nginx + ACME or an internal CA)
see [docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md).

### Docker (safe profile)

One container with the agent, `trihelmctl`, Docker CLI and the bundled web client. Docker and
Compose work, mounted file roots are available, and monitor/network/terminal reflect the container
view; systemd services and firewall are hidden via capabilities.

```sh
cd deploy/docker
cp .env.example .env   # TRIHELM_UID, TRIHELM_GID, DOCKER_GID, TRIHELM_TLS_SAN_IPS
docker compose run --rm trihelm init
docker compose up -d
docker compose run --rm trihelm fingerprint
```

Capability matrix, volumes and limitations: [deploy/docker/README.md](../deploy/docker/README.md).

### Desktop client (Windows)

Prebuilt packages are published in [Releases](https://github.com/trihelm-app/trihelm/releases):

| File | Description |
| --- | --- |
| `trihelm-setup-x64.exe` | Per-user installer (no admin rights), Start Menu shortcut |
| `trihelm-windows-x64.zip` | Portable build: unpack `trihelm.exe` and run |

The client uses a static CRT and starts on a clean Windows 11 without the Visual C++
Redistributable. It verifies signed update manifests (Ed25519 + SHA-256) and can update itself
from Settings. Verify `SHA256SUMS` and `SHA256SUMS.sig` as described in
[docs/RELEASE.md](../docs/RELEASE.md).

Build the Linux desktop client from source for verification:

```sh
cd client
cargo build --release --locked
./target/release/trihelm
```

### Web client

Nothing extra to deploy: the agent serves the compiled wasm bundle from the same origin
(`web_dir` / `TRIHELM_WEB_DIR`, `/usr/share/trihelm/web` in Docker). Sign in with password + TOTP
or a pairing code; sessions use `HttpOnly; Secure; SameSite=Strict` cookies while the desktop
client keeps certificate pinning. Build the bundle with:

```sh
./.github/scripts/web-build.sh --out dist/web
TRIHELM_WEB_DIR="$PWD/dist/web" trihelm-agent serve --config /etc/trihelm/trihelm.toml
```

<p align="right"><a href="#trihelm">back to top</a></p>

## Screens

Every screen is the same Rune interface on desktop and web. The collapsible sidebar (208↔56 px)
holds global chrome: connection health with EKG/ping, theme switch, and the `Ctrl+K` command
palette. On narrow viewports navigation becomes a drawer and screens collapse to one column.

<p align="center">
  <img src="assets/app-monitor.png" alt="Trihelm: monitor" width="49%">
  <img src="assets/app-docker.png" alt="Trihelm: Docker and Compose" width="49%">
</p>

| Screen | What it does |
| --- | --- |
| **Overview** | CPU/memory/disk/network, load chart, active alerts, recent audit events |
| **Servers** | Fleet: local hub and enrolled nodes, status, one-time join token, remote probe through the hub, revocation |
| **Monitor** | 1 Hz telemetry, 24 cores, memory/swap/PSI, 15 min…90 d history, processes with sorting, filtering, details and step-up signals |
| **Services** | systemd user/system units, properties, logs with filters, start/stop/restart/reload/enable/disable/reset-failed |
| **Journal** | Global systemd journal (system/user) with since, priority, unit and text filters |
| **Packages** | Read-only apt upgradable list and system upgrade through trihelm-helper with TOTP step-up |
| **OS users** | Local users and groups through trihelm-helper: create/delete, shell, groups, password lock, step-up |
| **Terminal** | `admin` PTY shell with `sudo` and `systemctl --user`, tabs, TTY mode, reconnect with replay, SSH profiles |
| **Docker** | Containers and Compose projects, details without `Env`, ports/mounts/networks, stats, filtered logs, confirmed actions |
| **Network** | Interactive topology host → interfaces → Docker → containers, ports, routes/DNS, connections, firewall with confirm-to-keep |
| **Files** | `[files] roots` jail, search, preview, mkdir/rename/move/copy with conflict policy, chunked upload/download, trash and restore, disks |
| **Resources** | Load summary, top processes by CPU and memory |
| **Security** | Password change, TOTP re-enrollment, recovery codes, devices and revocation, pairing, audit log |
| **Settings** | Server and session, one-click OpenTunnel remote access, project-scoped API tokens, users and teams, notifications, hotkeys, signed update check/install, about |

<p align="center">
  <img src="assets/app-network.png" alt="Trihelm: network topology" width="49%">
  <img src="assets/app-files.png" alt="Trihelm: files" width="49%">
</p>

<p align="center">
  <img src="assets/mobile-overview.png" alt="Trihelm mobile: overview" width="19%">
  <img src="assets/mobile-monitor.png" alt="Trihelm mobile: monitor" width="19%">
  <img src="assets/mobile-docker.png" alt="Trihelm mobile: Docker" width="19%">
  <img src="assets/mobile-network.png" alt="Trihelm mobile: network" width="19%">
  <img src="assets/mobile-palette.png" alt="Trihelm mobile: command palette" width="19%">
</p>

More desktop (1280×800, 1080×720) and mobile (390×844) snapshots live in
[docs/screenshots](../docs/screenshots/).

<p align="right"><a href="#trihelm">back to top</a></p>

## Features

<table>
<tr><th width="220">Area</th><th>Highlights</th></tr>
<tr><td><b>Auth and sessions</b></td><td>Argon2id password, mandatory TOTP and recovery codes, one-time pairing, trusted devices, rotating refresh tokens, revocation, brute-force/TOTP replay protection, audit log</td></tr>
<tr><td><b>Privileges</b></td><td>Unprivileged <code>admin</code> agent; system services and nftables only through <code>trihelm-helper</code> with <code>SO_PEERCRED</code>, typed protocol and TOTP step-up</td></tr>
<tr><td><b>Clients</b></td><td>Rune desktop (Windows/Linux), Rune web (wasm32, WebGPU + CPU fallback), <code>trihelmctl</code>; shared HTTPS/1.1 + WebSocket JSON-RPC 2.0 and terminal WS protocol</td></tr>
<tr><td><b>Command palette</b></td><td><code>Ctrl+K</code>: screens, theme, sidebar, refresh, search over containers/services/files/ports, quick actions (open, confirmed restart, new terminal)</td></tr>
<tr><td><b>Motion and accessibility</b></td><td>Rune springs/crossfades, Reduce Motion, focus rings, semantic labels; Rune structural + contrast audit is clean on all scenes at 1280×800 and 390×844</td></tr>
<tr><td><b>Firewall</b></td><td>Own <code>inet trihelm</code> table (<code>managed-by:trihelm</code>), block/restrict rules by port/CIDR, protected ports, ruleset preview, 60-second confirm-to-keep rollback</td></tr>
<tr><td><b>Data and secrets</b></td><td><code>master.key</code> and SQLite under <code>/var/lib/trihelm</code>, SSH profiles without passwords, canonicalized file jail with symlink rejection, metadata trash, atomic overwrite</td></tr>
<tr><td><b>Deployment</b></td><td>systemd + Ansible + rollback-capable <code>install.sh</code>, Docker safe profile with capabilities, loopback HTTP listener for proxy/tunnel, CI (Linux, Windows, wasm, Docker E2E/smoke)</td></tr>
</table>

> [!TIP]
> For a browser-trusted HTTPS setup, put Caddy or nginx with ACME in front of the agent's loopback
> listener — examples and a verification checklist are in [docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md).

<p align="right"><a href="#trihelm">back to top</a></p>

## Managing

Main actions are available both in the UI and from the CLI. `trihelmctl` uses the same permissions
and step-up flow; secrets are read from stdin only.

<table>
<tr><th width="260">Action</th><th width="360">In the UI</th><th>Command</th></tr>
<tr><td>Server status</td><td>Overview or Monitor</td><td><code>trihelmctl --profile server status</code></td></tr>
<tr><td>Processes</td><td>Monitor → process table</td><td><code>trihelmctl --profile server processes --sort cpu --limit 20</code></td></tr>
<tr><td>systemd services</td><td>Services → properties and log</td><td><code>trihelmctl --profile server services list --scope user</code></td></tr>
<tr><td>Terminal</td><td>Terminal → new tab</td><td><code>trihelmctl --profile server ssh list</code></td></tr>
<tr><td>Docker and Compose</td><td>Docker → container or project</td><td><code>trihelmctl --profile server docker ps</code></td></tr>
<tr><td>Network and topology</td><td>Network → Topology / Ports / Interfaces</td><td><code>trihelmctl --profile server net topology</code></td></tr>
<tr><td>Firewall</td><td>Network → Firewall → preview and apply</td><td><code>trihelmctl --profile server firewall status</code></td></tr>
<tr><td>Files and trash</td><td>Files → Files / Disks / Trash</td><td><code>trihelmctl --profile server files ls /home/admin</code></td></tr>
<tr><td>Diagnostics</td><td>Settings → server and session</td><td><code>trihelmctl --profile server doctor</code></td></tr>
<tr><td>Audit</td><td>Security → audit log</td><td><code>trihelmctl --profile server audit</code></td></tr>
</table>

CLI login (password and TOTP/recovery code on two lines via stdin):

```sh
cargo build --release --locked -p trihelmctl
printf '%s\n%s\n' "$TRIHELM_PASSWORD" "$TOTP_CODE" | target/release/trihelmctl login \
  --password-stdin --profile server --url https://192.0.2.10:9443 --pin "$TRIHELM_PIN"
target/release/trihelmctl --profile server --json services list --scope user
```

Hotkeys: <kbd>Ctrl</kbd>+<kbd>K</kbd> — command palette,
<kbd>Ctrl</kbd>+<kbd>1</kbd>…<kbd>0</kbd> — screens, <kbd>Esc</kbd> — close top layer. In terminal
TTY mode <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>Tab</kbd> returns to the input line.

<p align="right"><a href="#trihelm">back to top</a></p>

## Security

> [!WARNING]
> The terminal is a real `admin` shell with `sudo` access, and the Docker safe profile mounts
> `/var/run/docker.sock`, which is root-equivalent over the Docker API. Do not expose the panel
> to the internet without HTTPS, a strong password and TOTP; use a VPN or trusted reverse proxy
> for remote access.

- The desktop client pins the agent's TLS certificate SHA-256 fingerprint. Browsers cannot pin
  certificates, so the web client uses standard HTTPS validation and `HttpOnly; Secure;
  SameSite=Strict` cookies; cookie requests require `X-Trihelm-Web: 1` and CORS is disabled.
- Dangerous actions (delete, overwrite, process signals, system services, firewall, Compose)
  require confirmation and fresh TOTP step-up; destructive confirmations focus Cancel by default.
- `trihelm-helper` accepts only validated typed requests, checks `SO_PEERCRED`, uses no shell and
  runs under systemd sandboxing.
- Protect `master.key` and `/var/lib/trihelm` backups like root access; never copy the key into
  shared folders. Threat model, residual risks and a hardening checklist: [SECURITY.md](SECURITY.md).

<p align="right"><a href="#trihelm">back to top</a></p>

## Configuration

Main config: `/etc/trihelm/trihelm.toml` (or a mounted file in Docker). All parameters are
documented in [deploy/trihelm.toml](../deploy/trihelm.toml) and
[deploy/docker/trihelm.toml](../deploy/docker/trihelm.toml).

<details>
<summary><b>File roots and listeners</b></summary>

<br>

```toml
[files]
roots = ["/home/admin"]          # file operations stay inside these roots

bind = "0.0.0.0:9443"            # LAN TLS listener
health_bind = "127.0.0.1:8788"   # /health on loopback only
# loopback_bind = "127.0.0.1:8787" # plain HTTP only for a local proxy/tunnel
web_dir = "/opt/trihelm/web"     # bundled web client
```

`TRIHELM_*` env variables override paths, TLS SANs (`TRIHELM_TLS_SAN_IPS`,
`TRIHELM_TLS_SAN_DNS`) and file roots (`TRIHELM_FILES_ROOTS`). Roots are canonicalized; symlink
escapes, `.ssh`, `.gnupg`, `/proc`, `/root` and Trihelm state are denied.

</details>

<details>
<summary><b>Docker safe profile and capabilities</b></summary>

<br>

The Docker profile disables system services and firewall by default:

```toml
[capabilities]
services = false
firewall = false
```

The agent advertises capabilities in `GET /api/v1/info`, so desktop and web hide unavailable
screens, buttons and palette commands instead of showing errors. Host helper/nftables
integration is explicit opt-in; see [deploy/docker/README.md](../deploy/docker/README.md).

</details>

<details>
<summary><b>Browser HTTPS and reverse proxy</b></summary>

<br>

The web client opens from the same origin as the API. For a trusted certificate enable
`loopback_bind` and place Caddy/nginx in front of the agent; Caddy obtains ACME certificates
automatically, nginx needs `proxy_http_version 1.1` and WebSocket upgrade headers. Ready configs,
self-signed certificate trust and a verification checklist are in [docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md).

</details>

<details>
<summary><b>Updates and signed builds</b></summary>

<br>

Updates ship as signed GitHub Releases with no external update server. The agent reads
`latest.json` from `releases/latest/download/latest.json`, verifies the Ed25519 manifest and
SHA-256, caches the client `.exe` for `/updates/`, and updates the server through
`trihelm-helper` from **Settings → “Update all and restart”** (backup, `/health` check, rollback on
failure) together with the desktop client. The web client can update the server with one button.
Manual manifest generation is `.github/scripts/make-update.sh`; release archives, `latest.json`,
`SHA256SUMS.sig`, the Windows installer and the dry-run workflow are described in
[docs/RELEASE.md](../docs/RELEASE.md).

</details>

<p align="right"><a href="#trihelm">back to top</a></p>

## Documentation

- [docs/FLEET.md](../docs/FLEET.md) — multi-server hub, node enrollment, API tokens, HTTP JSON-RPC and MCP
- [docs/NOTIFY.md](../docs/NOTIFY.md) — alert webhook delivery, HMAC signatures and test delivery
- [docs/AUTH.md](../docs/AUTH.md) — RBAC roles, OIDC/SSO login and user administration
- [docs/STACKS.md](../docs/STACKS.md) — app catalog and deploying compose stacks from templates/compose/Git
- [docs/PACKAGES.md](../docs/PACKAGES.md) — OS package updates: read-only list and helper-run apt-get upgrade with step-up
- [docs/FILES.md](../docs/FILES.md) — chunked file upload/download (RPC, CLI, desktop UI)
- [docs/OPENTUNNEL.md](../docs/OPENTUNNEL.md) — remote access via the embedded OpenTunnel (one-click in Settings)
- [docs/HOST_USERS.md](../docs/HOST_USERS.md) — local OS users and groups via typed helper
- [docs/BACKUP.md](../docs/BACKUP.md) — Trihelm state backups and deferred restore
- [docs/PROFILES.md](../docs/PROFILES.md) — desktop client server profiles (multiple standalone servers)
- [docs/POLICIES.md](../docs/POLICIES.md) — declarative drift policies (RPC/MCP/CLI/UI)
- [docs/STORAGE.md](../docs/STORAGE.md) — RAID and LUKS storage operations via typed helper (step-up, CLI, UI)
- [docs/PLUGINS.md](../docs/PLUGINS.md) — out-of-process executable plugins (JSON-RPC over stdio, RPC/MCP/CLI/UI)
- [docs/PROXY.md](../docs/PROXY.md) — built-in TLS reverse proxy and ACME HTTP-01
- [docs/ADR-0001-fleet-control-plane.md](../docs/ADR-0001-fleet-control-plane.md) — critique vs Cockpit/Portainer and the chosen model
- [docs/RUNBOOK.md](../docs/RUNBOOK.md) — installation, operations, migration from Panel, tests and labs
- [docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md) — trusted HTTPS, Caddy/nginx + ACME, Docker and proxies
- [docs/RELEASE.md](../docs/RELEASE.md) — release process, signatures, reproducible builds, upgrades
- [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) — components, protocol and trust boundaries
- [SECURITY.md](SECURITY.md) — security policy, threat model and hardening checklist
- [CONTRIBUTING.md](CONTRIBUTING.md) — development, tests, PRs and maintainer policy
- [CHANGELOG.md](CHANGELOG.md) — release history

<p align="right"><a href="#trihelm">back to top</a></p>

## Development

The root workspace uses Rust 1.100.1; the client and web target use Rust 1.99.1 and a pinned Rune
revision. Web builds also need `wasm32-unknown-unknown` and `wasm-bindgen-cli 0.2.130`.

```sh
# root workspace: agent, helper, modules, CLI
cargo +1.100.1 fmt --all --check
cargo +1.100.1 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.100.1 test --workspace --locked

# Rune client and snapshots
cd client
cargo +1.99.1 fmt --all --check
cargo +1.99.1 clippy --all-targets --locked -- -D warnings
cargo +1.99.1 test --locked
cargo +1.99.1 build --locked
./target/debug/trihelm --snap ../docs/screenshots/overview.png --scene overview --size 1280x800

# web client (wasm32)
cargo +1.99.1 clippy --lib --target wasm32-unknown-unknown --locked -- -D warnings
../.github/scripts/web-build.sh --out ../dist/web
cd ..

# Docker E2E and smoke
./.github/scripts/e2e.sh
./.github/scripts/docker-smoke.sh
```

Layout: `crates/{protocol,core,helper,agent,modules,cli,client-core,testkit}`, client in
`client/` (desktop + wasm/lib), deployment in `deploy/` (systemd, Ansible, Docker, VM lab),
screen snapshots in `docs/screenshots/`. Details: [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).

<p align="right"><a href="#trihelm">back to top</a></p>

## Support

- Bugs and ideas — [Issues](https://github.com/trihelm-app/trihelm/issues) via templates.
- Setup and usage questions — [Discussions](https://github.com/trihelm-app/trihelm/discussions).
- Vulnerabilities — privately via [GitHub Security Advisories](https://github.com/trihelm-app/trihelm/security/advisories/new), never in public issues.

## License

MIT — see [LICENSE](../LICENSE). Third-party fonts and icons keep their own licenses (Golos Text,
JetBrains Mono, Iconoir Regular).
