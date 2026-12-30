# Remote access via OpenTunnel

Trihelm embeds the [`anomalyco/opentunnel`](https://github.com/anomalyco/opentunnel) client
(`opentunnel` 0.7 crate) in `trihelm-agent`. Remote access is enabled/disabled with one
button in **Настройки → Удалённый доступ (OpenTunnel)** (owner/admin, TOTP step-up), with
no separate CLI, systemd user service or inbound port on the server.

## How it works

- On enable, the agent creates or reuses a tunnel identity under
  `<data_dir>/opentunnel/<profile>/` (private key, token, certificate; `0600`) and holds
  the outbound bridge WebSocket to the OpenTunnel relay. TLS for visitors terminates
  locally in the agent; the relay never sees plaintext or the private key.
- The route forwards to a loopback-only plain HTTP Trihelm listener. When
  `loopback_bind` is configured, that startup listener is used. Otherwise the agent
  binds `127.0.0.1:8787` on demand (falling back to an ephemeral loopback port if 8787 is
  busy) and stops it on disable/error. No non-loopback listener is opened.
- The public URL is `https://<route>.<tunnel-hostname>` where `<route>` is a random
  16-hex label persisted in `<data_dir>/opentunnel/state.json` (`0600`) unless
  `[opentunnel] route_name` is configured. The route name is the only secret part of the
  URL; **the URL is not authentication** — Trihelm login (password + TOTP, optional OIDC),
  RBAC, API token scopes, step-up and audit all still apply to every request. Requests
  arriving through the tunnel look like loopback to the agent, and Trihelm never trusts
  `Host`, loopback addresses or forwarding headers.
- The browser web client works over the tunnel URL with the public tunnel certificate
  (TLS 1.2/1.3, HTTP/1.1 + WebSocket; HTTP/2/gRPC/UDP are not part of the Trihelm
  protocol). The desktop client pins the agent certificate and is intended for LAN/direct
  addresses; use the browser over OpenTunnel.
- Enabled state is persisted in `state.json`: after an agent restart an enabled tunnel is
  started again automatically. Disabling stops the route and dynamic loopback listener
  but keeps the identity, so re-enabling restores the same URL.

## RPC / MCP / CLI

| Method | Permission | Notes |
| --- | --- | --- |
| `tunnel.status` | `tunnel.control` | `{enabled, phase, url?, target?, last_error?, connected_at?, connections}` |
| `tunnel.enable` | `tunnel.control` | Mutating, TOTP step-up, audited; returns immediately with `phase: connecting`, then the background task provisions/attaches the tunnel |
| `tunnel.disable` | `tunnel.control` | Mutating, TOTP step-up, audited; stops the tunnel and loopback listener |

All three are restricted to owner/admin sessions and service tokens with the `tunnel`
scope (`trihelmctl token create ... --scopes "tunnel" --elevated`). Phases: `disabled`,
`connecting`, `connected`, `reconnecting`, `error`. `last_error` carries a non-secret
failure reason (for example an API outage or an invalid route).

```bash
trihelmctl tunnel status
trihelmctl tunnel enable     # may prompt for TOTP from stdin with --step-up-stdin
trihelmctl tunnel disable
```

## Configuration

```toml
[opentunnel]
# Optional: self-hosted OpenTunnel API (default https://opentunnel.xyz)
# api = "https://tunnel.example.org"
# Optional extra CA PEM for the connection to the OpenTunnel API/bridge
# ca_cert = "/etc/ssl/opentunnel-ca.pem"
# Profile name / identity directory under <data_dir>/opentunnel (default "trihelm")
profile = "trihelm"
# Optional fixed route label; omit for a generated 16-hex route name
# route_name = "home"
```

Environment overrides: `TRIHELM_OPENTUNNEL_API`, `TRIHELM_OPENTUNNEL_CA_CERT`,
`TRIHELM_OPENTUNNEL_PROFILE`, `TRIHELM_OPENTUNNEL_ROUTE`.

## Limits and caveats

- OpenTunnel relays TLS with SNI and forwards opaque TCP to the local client; Trihelm
  uses HTTPS/1.1 + WebSocket, which fits. HTTP/2, gRPC, HTTP/3/QUIC/UDP and non-TLS TCP
  cannot pass through.
- The hosted relay sees SNI (tunnel id and route name), traffic volume and timing, but not
  HTTP plaintext. The route URL should still be treated as a secret and shared carefully.
- Creating a new tunnel identity asks the relay to issue a certificate (ACME via the
  relay); the first enable can take longer than subsequent ones. If certificate issuance
  or attachment fails, the panel shows the error and **Повторить** retries in the
  background.
- Live end-to-end attachment to the hosted `opentunnel.xyz` relay is not exercised by
  automated tests (they use offline/injected code paths); verify in your network after
  deployment.
