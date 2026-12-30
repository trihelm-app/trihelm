# RBAC and OIDC / SSO

Trihelm keeps one local owner account (`admin`, password + TOTP, id `1`) and can
provision additional **OIDC** users mapped to RBAC roles.

## Roles

| Role | RPC permission | Capabilities |
| --- | --- | --- |
| `owner` | `*` (local account only) | Everything, owner-only user/token management, local account security |
| `admin` | `*` | All host/fleet operations; cannot manage API tokens, users, or account credentials |
| `operator` | `read` + `monitor.control`, `services.control`, `docker.control`, `terminal.open`, `fs.control`, `firewall.control` | Read-only views plus day-to-day operations; destructive methods still require step-up (for OIDC sessions the IdP login starts a fresh elevation window) |
| `viewer` | `read` | `.read` / `.list` / `.get` methods only |

Role changes take effect on the user's next request because sessions resolve the role
from the `users` table on every authentication. OIDC users can pair devices
(`pair/start` binds the code to the caller's user id), change nothing in account
security (owner-only), and their devices are revoked when the user is deleted.
Hub-local methods (`users.*`, `notify.*`, `fleet.*`, `audit.list`) stay on the hub when a
remote node is selected; `users.*` and token management are always owner-only.

## OIDC configuration

```toml
[oidc]
enabled = true
issuer = "https://id.example.org"
client_id = "trihelm"
client_secret = "..."                       # or keep in env/file secret; never commit
redirect_uri = "https://server:9443/api/v1/auth/oidc/callback"
scopes = ["openid", "profile", "email"]
role_claim = "roles"                        # string or array of roles
default_role = "viewer"
allowed_email_domains = ["example.org"]     # optional allow-list
allow_owner = false                         # claim "owner" is clamped to admin unless true
```

Environment overrides: `TRIHELM_OIDC_ENABLED`, `TRIHELM_OIDC_ISSUER`,
`TRIHELM_OIDC_CLIENT_ID`, `TRIHELM_OIDC_CLIENT_SECRET`, `TRIHELM_OIDC_REDIRECT_URI`,
`TRIHELM_OIDC_ROLE_CLAIM`, `TRIHELM_OIDC_DEFAULT_ROLE`.

Flow: `GET /api/v1/auth/oidc/login?redirect=/` → provider authorization endpoint
(PKCE `S256`, `state`, `nonce`) → `GET /api/v1/auth/oidc/callback` exchanges the code
with client credentials + PKCE, fetches claims from the provider's `userinfo` endpoint
over TLS, cross-checks the `id_token` nonce, upserts the user by `sub`, issues a device
+ session cookies (`trihelm_access`/`trihelm_refresh`) and redirects back into the app.
The browser UI shows **Войти через SSO** on the password step when `/api/v1/info`
advertises `capabilities.oidc`. Secrets are never returned by status endpoints.

## Project-scoped API tokens

API tokens can be restricted to specific Docker Compose projects/stacks with a
`project:<name>` scope (`project:*` allows every compose project; the name must be a
valid compose project name `[A-Za-z0-9][A-Za-z0-9_.-]{0,62}`). Project selectors are
resource restrictions, not permissions: combine them with the usual permission scopes,
for example:

```bash
trihelmctl token create deploy-blog --scopes "read,docker,project:blog"
trihelmctl token create deploy-blog-node --scopes "docker,fleet,project:blog" --elevated
```

A project-scoped token may only call project-aware methods: `core.hello`,
`core.modules.list`, `fleet.nodes.list`, `fleet.node.rpc`, `docker.templates.list`,
`docker.containers.list`, `docker.container.get/logs/stats/action`,
`docker.compose.list/action`, `docker.stacks.list` and `docker.stack.deploy`. Any other
method (monitor, files, terminal, services, packages, notifications, audit, users, teams,
token management) is rejected with `ERR_FORBIDDEN` even if `read` or `*` would otherwise
allow it. MCP `tools/list` hides methods outside this allowlist.

Enforcement happens per request at the resource boundary:

- `docker.containers.list` filters containers by the `com.docker.compose.project` label
  (containers without a compose project are hidden from restricted tokens);
- container get/logs/stats/action resolve the container's project with
  `docker inspect --format '{{json .Config.Labels}}'` and reject containers outside the
  token's projects before touching Docker;
- `docker.compose.list` and `docker.stacks.list` filter projects/stacks;
  `docker.compose.action` and `docker.stack.deploy` reject other projects before running
  Docker/git or writing stack files;
- across the fleet hub, the caller's project scopes are forwarded with
  `fleet.node.rpc` (`trihelm_project_scopes`) and applied on the node in addition to the
  hub-side permission/step-up/allowlist checks, so a remote call cannot escape its
  project scope; `core.hello` reports `project_scopes`.

The owner-only **Настройки → API-токены** panel lists active tokens, revokes them, and
creates new ones with permission scopes, project selectors, optional `elevated` flag and
one-time secret display (creation requires TOTP step-up).

## Teams and per-node grants

Team/team/team_members/team_nodes tables form the per-environment RBAC layer. The local
hub (`local`) is always visible to every role; remote fleet nodes are visible and callable
through `fleet.node.rpc` only if a team containing the user has been granted that node.
`owner` and `admin` see every node; API tokens with `fleet` scope keep the permissions
granted at token creation. Grants are evaluated per request, so adding/removing a node
from a team takes effect immediately without re-login.

Teams are managed by the owner in **Настройки → Команды и доступ к узлам** (toggle users
and remote nodes per team) or via owner-only RPC: `teams.list`, `teams.create`,
`teams.delete`, `teams.members.set` `{team_id, user_ids}`, `teams.nodes.set`
`{team_id, node_ids}`. Joining tokens and node revocation stay limited to owner/admin.

## User administration

Owner only (Web UI: **Настройки → Пользователи**, or RPC with step-up):

- `users.list` — local owner + OIDC users with roles/source.
- `users.role.update` `{id, role}` (`admin`/`operator`/`viewer`) — updates an OIDC user;
  the IdP claim remains authoritative on the next login.
- `users.delete` `{id}` — deletes an OIDC user, revokes all their devices/sessions and
  closes their terminal sessions. The local owner cannot be deleted or demoted.

The owner account stays local: password, TOTP recovery codes, change-password and
TOTP re-enrollment are restricted to the local owner session. OIDC role updates and
deletions require an elevated owner session (fresh TOTP step-up).
