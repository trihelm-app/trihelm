# Deployment and trusted HTTPS for the web client

Trihelm works in three deployment shapes:

1. **systemd host install** — `trihelm-agent` + `trihelm-helper` on Debian 13 (full host features).
2. **Docker safe profile** — one container with Docker socket and explicit file roots
   (`deploy/docker/`); systemd services and nftables are hidden unless explicitly wired.
3. **Behind a reverse proxy** — the same agent, with TLS terminated by a proxy that has a
   certificate browsers already trust (Let's Encrypt/ACME or an internal CA).

The desktop client keeps SHA-256 certificate pinning: it trusts one agent fingerprint and does
not use the OS trust store. The **web client** runs in a browser, where certificate pinning is
not available; it relies on standard browser HTTPS validation and keeps its session in
`HttpOnly; Secure; SameSite=Strict` cookies (`trihelm_access`, `trihelm_refresh`). Therefore the
web client must be served over HTTPS that the browser trusts, or from `http://127.0.0.1` /
`http://localhost` during local development (browsers treat loopback as a secure context).

Never expose the optional plain HTTP `loopback_bind` listener beyond loopback: it serves the
full API and relies on the same authentication, but it must only be reachable by a local tunnel
or reverse proxy.

## Listeners and ports

| Listener | Default | Purpose |
| --- | --- | --- |
| TLS LAN listener (`bind`) | `0.0.0.0:9443` | desktop clients, web client, API, WebSocket RPC/terminal |
| Health (`health_bind`) | `127.0.0.1:8788` | `/health` liveness check |
| Plain HTTP API (`loopback_bind`) | disabled; e.g. `127.0.0.1:8787` | optional startup target for a local reverse proxy / OpenTunnel; loopback addresses only (OpenTunnel also opens a dynamic loopback listener on demand) |

All API traffic uses HTTPS/1.1 + WebSocket. HTTP/2, gRPC and raw TCP are not part of the
protocol; a reverse proxy may accept HTTP/2 from browsers and must speak HTTP/1.1 with
WebSocket upgrade support to the agent.

The agent generates a self-signed ECDSA P-256 certificate on first start in
`<data_dir>/tls/cert.pem` and `key.pem` with SANs `localhost`, hostname, `127.0.0.1`, the
detected LAN IP and `tls.san_ips` / `tls.san_dns` (or `TRIHELM_TLS_SAN_IPS` /
`TRIHELM_TLS_SAN_DNS` in Docker). Existing certificates can be mounted with
`[tls] cert_path` / `key_path` instead. Keep the private key readable only by the agent user
(`0600`).

## Option A: accept or trust the agent's self-signed certificate

This is the zero-configuration LAN setup.

- **Desktop:** works as designed — no warning, the client checks the fingerprint from
  `trihelm-agent fingerprint` (or `docker compose run --rm trihelm fingerprint`).
- **Browser (quick LAN use):** open `https://<host>:9443/`, verify the certificate fingerprint
  once in the browser dialog, and proceed. The warning appears again in new browser profiles or
  after the certificate is regenerated.
- **Browser (trusted locally):** import `tls/cert.pem` into the OS/browser trust store on each
  client machine, for example:
  - Debian/Ubuntu: copy to `/usr/local/share/ca-certificates/trihelm.crt` and run
    `sudo update-ca-certificates`; Chrome/Chromium on Linux also uses the NSS database:
    `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n Trihelm -i trihelm.crt`.
  - Windows (admin PowerShell): `certutil -addstore -f Root cert.pem`; import in
    `certmgr.msc` under *Trusted Root Certification Authorities* if needed.
  - macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain cert.pem`.
  - Firefox keeps its own store unless `security.enterprise_roots.enabled` is `true`; import
    the certificate under Settings → Privacy & Security → Certificates.

Regenerating `tls/` changes the fingerprint; re-run `trihelm-agent fingerprint` and update
desktop clients and browser trust.

For production or remote access prefer Option B: a browser-trusted certificate is easier to
rotate and avoids the self-signed warning.

## Option B: reverse proxy with ACME / trusted certificate

Put Caddy, nginx or another HTTP/1.1 + WebSocket proxy in front of the agent, with a publicly
trusted certificate for a DNS name pointing to the host (Let's Encrypt via HTTP-01 or DNS-01,
or a certificate from your internal CA). Keep the agent's port reachable only on LAN or
loopback.

### 1. Enable the loopback HTTP listener

In `/etc/trihelm/trihelm.toml` uncomment/set:

```toml
loopback_bind = "127.0.0.1:8787"
```

The agent rejects non-loopback addresses for this listener. Restart it:

```bash
sudo systemctl restart trihelm-agent
```

In Docker, publish that listener only on host loopback and enable it in the mounted config:

```yaml
# deploy/docker/docker-compose.yml (override or local compose)
services:
  trihelm:
    ports:
      - "127.0.0.1:8787:8787"
    volumes:
      - ./trihelm.toml:/etc/trihelm/trihelm.toml:ro
```

```toml
# mounted trihelm.toml
loopback_bind = "127.0.0.1:8787"
```

Alternatively proxy directly to the agent's HTTPS listener on `9443` and tell the proxy to skip
verification of the self-signed upstream certificate (nginx `proxy_ssl_verify off;`, Caddy
`transport http { tls_insecure_skip_verify }`). The plain loopback listener avoids any
certificate verification ambiguity and is the recommended upstream.

### 2. Caddy (automatic ACME)

Caddy obtains and renews certificates automatically and handles WebSockets without extra
headers:

```caddyfile
trihelm.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

With ports 80/443 reachable from the internet, `caddy run` / the Caddy systemd service gets a
certificate via ACME automatically. For a LAN-only name use a DNS-01 challenge plugin or
`tls internal` with Caddy's root CA distributed to client machines. Keep uploads small
(default request body limit is fine); do not cache `/api/*` or `/updates/*` in an intermediate
proxy.

### 3. nginx + certbot

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name trihelm.example.com;

    ssl_certificate     /etc/letsencrypt/live/trihelm.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/trihelm.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket RPC and terminal streams are long-lived.
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_buffering off;
    }
}
```

Obtain the certificate with `sudo certbot --nginx -d trihelm.example.com` (or
`certbot certonly --dns-...` for DNS-01 / wildcard / internal names), then
`sudo nginx -t && sudo systemctl reload nginx`. Caddy or nginx may negotiate HTTP/2 with the
browser; the upstream block above stays HTTP/1.1, which is what the agent speaks.

If TLS is terminated at the agent directly (no proxy), set `[tls] cert_path` and `key_path` to
a trusted certificate/key pair and keep `bind = "0.0.0.0:9443"` (or `:443` if running as a
privileged service, not recommended for the unprivileged agent).

### 4. Docker port publishing

Compose publishes `9443` publicly by default. For a host reverse proxy, publish only loopback
ports (`127.0.0.1:9443:9443` or `127.0.0.1:8787:8787`) and let Caddy/nginx own 443. Do not map
the loopback listener to `0.0.0.0`.

## Verification checklist

```bash
# Health is loopback-only:
curl -fsS http://127.0.0.1:8788/health

# Through the proxy: HTML shell, wasm bundle and WebSocket-capable headers.
curl -fsSI https://trihelm.example.com/ | head
curl -fsS  https://trihelm.example.com/api/v1/info | head

# Or directly on the agent's self-signed listener:
curl -kfsS https://127.0.0.1:9443/api/v1/info | head
```

In the browser:

1. Open the proxy URL and verify there is no certificate warning.
2. DevTools → Network: `POST /api/v1/auth/session` / login responses set
   `trihelm_access` (`Path=/api/v1`) and `trihelm_refresh` (`Path=/api/v1/auth`) with `HttpOnly`,
   `Secure`, `SameSite=Strict`.
3. WebSocket `/api/v1/ws` and `/api/v1/ws/terminal/<id>` return `101 Switching Protocols` and
   stay connected through the proxy (no repeated reconnect every few seconds).
4. Logout clears the cookies and returns to onboarding.

Desktop clients still require the agent fingerprint; proxying the web UI does not invalidate
existing desktop pinning. If the proxy is the only exposed endpoint, desktop clients can connect
to the proxy host only if they are configured to pin the proxy certificate fingerprint, or keep
using the direct LAN listener on `9443`.

## Troubleshooting

- **Browser shows self-signed warning / cookies not sent:** the web client must use an HTTPS
  origin the browser trusts. Plain HTTP works only on loopback. Check that no proxy strips
  `Secure` or rewrites `/api` paths.
- **Login works but live updates/terminal reconnect:** the proxy is not forwarding WebSocket
  upgrades or is buffering/timeout-limited. Ensure `proxy_http_version 1.1`, `Upgrade` /
  `Connection` headers, and long read timeouts.
- **413 / truncated uploads:** not applicable to the built-in web client (no uploads yet), but
  raise `client_max_body_size` if another client uses large requests.
- **404 on `/`:** the web bundle is missing. Build it with `./.github/scripts/web-build.sh --out dist/web`,
  set `web_dir`/`TRIHELM_WEB_DIR` to that directory (Docker uses `/usr/share/trihelm/web`).
- **ACME HTTP-01 fails behind Docker:** let the host proxy bind ports 80/443, not the container;
  for LAN-only names use DNS-01 or `tls internal` plus a distributed root CA.
- **Certificate rotation:** desktop clients must update their pin (`trihelm-agent fingerprint`);
  browser-trusted certificates rotate transparently through the proxy/ACME.
