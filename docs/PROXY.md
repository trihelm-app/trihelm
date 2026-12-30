# Built-in TLS reverse proxy and ACME

Trihelm can terminate TLS and reverse-proxy domains to local HTTP upstreams without an
external Caddy/nginx. Routes map `domain -> http://host[:port]`; certificates are served by
SNI from `<data_dir>/proxy/certs/<domain>.{cert,key}.pem` (`0600`), and Let's Encrypt
certificates are issued with ACME HTTP-01 (RFC 8555) using a persisted ES256 account key
(`<data_dir>/proxy/acme_account.key`, `0600`). The proxy is disabled by default.

## Configuration (`[proxy]` in `trihelm.toml`)

```toml
[proxy]
enabled = false                       # initial desired state (enable/disable persisted in proxy/state.json)
https_bind = "0.0.0.0:443"
http_bind = "0.0.0.0:80"              # ACME HTTP-01 listener only
acme_email = "admin@example.com"      # required for proxy.cert.issue
acme_directory_url = "https://acme-v02.api.letsencrypt.org/directory"
```

Ports 80/443 are privileged on Linux; either grant the agent `CAP_NET_BIND_SERVICE` or use
high ports with a firewall/port-forward. `http_bind` serves only
`/.well-known/acme-challenge/<token>` for HTTP-01; all other requests return 404. Upstream
targets must be plain `http://host[:port]` (no path, query, credentials or HTTPS upstream
yet). WebSocket upgrades are not proxied yet.

## Routes and certificates

- Domains are normalized lowercase DNS names (at least two labels, no wildcard/port,
  labels 1–63 chars, no leading/trailing hyphen); upstream validation rejects non-http
  schemes, paths, credentials, invalid ports; up to 100 routes.
- `tls_mode = "self_signed"` generates a self-signed rcgen certificate for the domain on
  save (browser warning unless trusted; useful for LAN/local tests).
- `tls_mode = "acme"` requires `proxy.cert.issue` after the route is added.
- The HTTPS listener matches SNI against installed route certificates and falls back to a
  default self-signed certificate for unknown names; requests with unknown `Host` return 404.
- HTTP proxying forwards method/path/query/headers/body (16 MiB limit), strips hop-by-hop
  headers, sets `X-Forwarded-Proto: https` and `X-Forwarded-Host`, 30 s upstream timeout and
  returns 502 on upstream failures. No automatic certificate renewal scheduler yet;
  re-run `proxy.cert.issue`/`trihelmctl proxy issue` to renew.

## ACME HTTP-01 flow

`AcmeClient` (ES256 JWS via ring P-256 fixed signatures, canonical JWK thumbprint) performs
`directory -> newAccount (terms agreed, contact email) -> newOrder -> authz -> http-01
challenge (token.keyAuthorization published on http_bind) -> poll authz -> CSR (P-256) ->
finalize -> certificate download`, cleans up the challenge token even on error, validates
directory URLs (https or loopback http for tests), persists the account key and supports
badNonce retry. Status endpoints/errors from ACME are surfaced verbatim (`detail`).

## RPC / MCP methods

| Method | Permission | Notes |
| --- | --- | --- |
| `proxy.status` | `proxy.read` | running/enabled, binds + actual addresses, ACME config, routes + certificate presence, last_error |
| `proxy.enable` / `proxy.disable` | `proxy.control` + TOTP step-up | start/stop HTTP-01 + HTTPS listeners; desired state persisted |
| `proxy.route.set` | `proxy.control` + step-up | `{domain, upstream, tls_mode?}`; upsert route, self_signed generates cert |
| `proxy.route.delete` | `proxy.control` + step-up | delete route + cert files |
| `proxy.cert.issue` | `proxy.control` + step-up | issue/renew certificate for an `acme` route (proxy must be running) |

All mutations are audited over WS/HTTP/MCP and can be forwarded through `fleet.node.rpc`
with hub-side permission/elevation checks (`proxy.status` needs `proxy.read`).

## CLI

```bash
trihelmctl proxy status
trihelmctl proxy enable
trihelmctl proxy route-set app.example.com http://127.0.0.1:8080 --tls acme
trihelmctl proxy issue app.example.com
trihelmctl --yes proxy route-delete app.example.com
trihelmctl proxy disable
```

## UI

**Настройки → Reverse proxy и ACME**: status, binds/actual addresses, ACME email warning,
routes with certificate state, enable/disable, add-route form (domain, upstream, acme /
self-signed), issue/renew and delete buttons with confirmation + step-up replay and result
notice.

## Tests

- `crates/protocol/src/proxy.rs`: domain/upstream validation.
- `crates/agent/src/acme.rs`: full mock ACME server that verifies ES256 JWS signatures with
  ring, validates the HTTP-01 key authorization, issues a real rcgen certificate, checks
  account key permissions/persistence and challenge cleanup.
- `crates/agent/src/proxy.rs`: manager enable/disable on ephemeral loopback ports,
  self-signed route certificate, HTTPS SNI + upstream forwarding + X-Forwarded-Proto,
  HTTP-01 challenge listener, route validation/delete, state persistence.
- `crates/agent/tests/fleet_api.rs`: RPC permissions/step-up/validation/enable/disable.
- `crates/cli/src/commands/proxy.rs` + `tests/parse.rs`: rendering and parsing.
- `client/src/app.rs`: proxy actions/events and Settings panel keys.
