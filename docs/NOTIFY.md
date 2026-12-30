# Alert notifications (webhooks and email)

Trihelm delivers resource alert transitions (trigger and resolve) as signed JSON
webhook POSTs and/or SMTP emails. No notification is sent when neither channel is
configured.

## Email delivery (SMTP)

Alerts can also be delivered as UTF-8 plain-text emails. Configure `[notify.email]` in
`trihelm.toml`:

```toml
[notify.email]
smtp_host = "smtp.example.org"
smtp_port = 587                  # 465 for security = "tls"
security = "starttls"            # "starttls" (default), "tls" (implicit TLS) or "none" (loopback only)
username = "trihelm@example.org" # optional; AUTH PLAIN with LOGIN fallback
password = "app-password"
from = "trihelm@example.org"
to = ["ops@example.org", "oncall@example.org"]  # max 20
subject_prefix = "[Trihelm]"
timeout_s = 8
```

Environment overrides: `TRIHELM_NOTIFY_EMAIL_HOST`, `_PORT`, `_SECURITY`, `_USERNAME`,
`_PASSWORD`, `_FROM`, `_TO` (comma-separated). Empty `smtp_host` (or an empty `to`) disables
email delivery.

- Subjects are RFC 2047 base64-encoded UTF-8; bodies are `text/plain; charset=utf-8` with
  CRLF and dot-stuffing. Header/address validation rejects control characters, whitespace,
  malformed addresses and more than 20 recipients. `security = "none"` is accepted only for
  loopback SMTP (tests/local relays); `starttls` and `tls` use the system trust store.
- The SMTP session runs with bounded connect, per-command and total timeouts; delivery
  state is tracked separately from webhooks (`webhooks` and `email` in `notify.status`).
  Alert trigger/resolve both send a message; email test deliveries do not increment the
  delivered counter.
- `notify.test` sends a test event to every configured webhook and to the email channel; the
  response contains `results` (webhooks) and optional `email: {ok, recipients, error?}`.
- Webhook and email channels can be enabled independently or together; `configured` is true
  when at least one channel has targets. Credentials are never returned by status/test RPC.

## Configuration

Add one or more webhook blocks to `/etc/trihelm/trihelm.toml`:

```toml
[[notify.webhooks]]
url = "https://hooks.example.com/trihelm"
secret = "long-random-signing-secret"   # optional, recommended

[[notify.webhooks]]
url = "http://127.0.0.1:9000/alerts"    # http is allowed only for loopback relays
timeout_s = 8                           # optional global per-attempt timeout, 1..30 s
```

Environment override for a single webhook: `TRIHELM_NOTIFY_WEBHOOK_URL`,
`TRIHELM_NOTIFY_WEBHOOK_SECRET`.

URLs must be `https://` (or `http://` on loopback only), without embedded
credentials. Redirects are not followed. Delivery retries failed attempts (non-2xx
or network errors) three times with short backoff; each attempt has its own timeout.

## Payload and signature

```json
{
  "source": "trihelm",
  "server": "server",
  "event": "alert",
  "sent_at_ms": 1797784920000,
  "alert": {
    "rule": "cpu_high",
    "severity": "warning",
    "active": true,
    "value": 91.5,
    "threshold": 90.0,
    "since_ms": 1797784860000,
    "title": "Высокая загрузка CPU",
    "message": "Загрузка CPU 92% дольше 60 с"
  }
}
```

Headers: `X-Trihelm-Event` (`alert` or `test`), `X-Trihelm-Timestamp`, and when a
secret is configured:

```
X-Trihelm-Signature: sha256=<hex HMAC-SHA256(secret, exact_request_body)>
```

Verify the HMAC over the raw body bytes before parsing JSON. `alert.active=false`
means the alert has resolved.

## Status and test delivery

- UI: **Настройки → Уведомления** shows masked webhook hosts, signing flag,
  delivered/failed counters, last attempt/error and a **Проверить доставку** button.
- RPC: `notify.status` (permission `notify.read`) and `notify.test` (permission
  `notify.control`; sends a signed `event: "test"` payload and returns per-webhook
  results). Over MCP these are exposed as `trihelm_notify__status` and
  `trihelm_notify__test`.

`notify.*` methods always run on the local agent/hub even when a remote node is
selected for host management.
