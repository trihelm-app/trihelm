# Trihelm in Docker (safe profile)

The Docker image packages `trihelm-agent`, `trihelmctl`, the Docker CLI, the Trihelm
configuration and the compiled Rune web client (`/usr/share/trihelm/web`). It is one
supported server deployment alongside the systemd installation; it is not a privileged
host copy.

## Quick start

From the repository root (the compose file builds from the repository context):

```bash
cd deploy/docker
cp .env.example .env
# Match the host user and socket group, then set TRIHELM_TLS_SAN_IPS to the LAN IP:
#   TRIHELM_UID=$(id -u admin)
#   TRIHELM_GID=$(id -g admin)
#   DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)
#   TRIHELM_TLS_SAN_IPS=192.0.2.10
$EDITOR .env

# One-time account initialization (TOTP secret + recovery codes are printed once).
docker compose run --rm trihelm init

docker compose up -d
docker compose ps
docker compose logs --tail=50 trihelm
```

`TRIHELM_UID`/`TRIHELM_GID` must match the host directories mounted as file roots so
the container can read/write them; `DOCKER_GID` must match the host Docker socket
group. The data volume `trihelm-data` lives at `/var/lib/trihelm` and contains the
database, `master.key`, TLS certificate, firewall state and trash. Back it up as
one unit; never copy `master.key` into a shared folder.

Connect the desktop client to `https://<host>:9443` with the fingerprint from:

```bash
docker compose run --rm trihelm fingerprint
```

Or open the built-in web client at `https://<host>:9443/` in a browser. There is no address
or fingerprint to enter: the page is served by the agent itself, uses the browser's HTTPS
trust and signs in with password + TOTP or a pairing code (`docker compose run --rm trihelm
pair`). A self-signed certificate shows a browser warning until you accept it or put the
agent behind a trusted certificate/reverse proxy; cookies are `Secure`, so use HTTPS (plain
HTTP works only on localhost).

Useful commands:

```bash
docker compose run --rm trihelm status
docker compose run --rm trihelm passwd
docker compose run --rm trihelm pair
docker compose exec trihelm trihelmctl --profile local info
```

## What works in the safe profile

| Feature | Status | Notes |
| --- | --- | --- |
| Web client (`/`) | works | Rune wasm bundle served from `/usr/share/trihelm/web`; cookie session, password+TOTP and pairing; capabilities are respected |
| Auth, pairing, TOTP, step-up, audit | works | Same security model as systemd deployment |
| Updates feed | works | Mount signed manifests/packages at `/var/lib/trihelm/updates` |
| Docker / Compose | works | `/var/run/docker.sock` is mounted; host `docker` CLI is in the image |
| Files | works | Only mounted roots; path jail still applies |
| Monitor, Network, Resources | container view | `/proc`, `/sys` and network reflect the container unless host namespaces are added explicitly |
| Terminal | container shell | Runs as the unprivileged `admin` user inside the container; it is not a host shell |
| Services (systemd) | hidden | No host systemd bus inside the container; `[capabilities] services = false` |
| Firewall (nftables) | hidden | No host helper/network namespace; `[capabilities] firewall = false` |

The agent advertises these capabilities in `GET /api/v1/info`; both desktop and web clients
hide unavailable sections and palette entries instead of showing broken screens.
To change the defaults, mount a custom `/etc/trihelm/trihelm.toml` with
`[capabilities]` overrides.

### Web client

The image builds `./.github/scripts/web-build.sh` in a separate stage and sets
`TRIHELM_WEB_DIR=/usr/share/trihelm/web`; compose passes `${TRIHELM_WEB_DIR:-/usr/share/trihelm/web}`
through, and setting `TRIHELM_WEB_DIR=` (empty) disables serving the browser client. Static
assets are served on the same origin as the API with SPA fallback, cache headers and a
no-JS/unsupported-browser notice. Browser sessions use HttpOnly/Secure/SameSite=Strict
cookies and the `X-Trihelm-Web: 1` CSRF header; the desktop client keeps certificate pinning
and bearer tokens.

## Host integration later (optional)

For systemd/nftables control from a container, the host must run
`trihelm-helper` via systemd (it needs real root, `CAP_NET_ADMIN` and the host
systemd/nftables stack). That is not enabled by this safe profile. The image
still ships `/usr/local/bin/trihelm-helper` so an operator can extract it for a
host installation; mounting `/run/trihelm/helper.sock` alone is not enough for
`systemctl list/show` because those run inside the container.

## Migration from Panel

The compose project, service, container and volume are renamed to `trihelm` /
`trihelm-data`. Old `PANEL_*` variables in an existing `.env` still work as fallbacks.
An existing `panel-data` volume is not moved automatically: stop the old stack, copy the
data into a new `trihelm-data` volume (or temporarily mount the old volume at
`/var/lib/trihelm`), then run `docker compose up -d`. The firewall now uses the `inet trihelm`
nftables table; if the old `inet panel` table exists, remove it after confirming the new
rules (`sudo nft delete table inet panel`).

## Verification

```bash
./.github/scripts/docker-smoke.sh
```

The smoke script builds the image with the current uid/gid, initializes a
temporary data directory, starts the container, checks `/health` and
`/api/v1/info` over TLS, verifies Docker socket access, the fingerprint and the embedded
web bundle (`/` HTML and `/app_bg.wasm` with `application/wasm`).
