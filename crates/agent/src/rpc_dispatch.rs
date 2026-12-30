//! Transport-independent JSON-RPC dispatch shared by WebSocket, HTTP `/api/v1/rpc`,
//! MCP tools, and fleet hub/node forwarding.

use std::sync::Arc;

use serde_json::{Value, json};
use trihelm_core::{CallContext, summarize_params};
use trihelm_protocol::{
    ApiTokenInfo, ERR_FORBIDDEN, ERR_STEP_UP_REQUIRED, FleetJoinTokenCreateRequest, HelloResult,
    PROTOCOL_VERSION, RpcError, UserInfo,
};

use crate::auth::{AuthContext, role_permissions};
use crate::server::{AppState, record_audit};

/// Authenticated caller: an interactive device session or a scoped API token.
#[derive(Debug, Clone)]
pub enum Principal {
    Session(AuthContext),
    Token(ApiTokenInfo),
}

impl Principal {
    pub fn call_context(&self, now: u64) -> CallContext {
        match self {
            Principal::Session(ctx) => CallContext {
                user: ctx.user.clone(),
                device_id: Some(ctx.device_id.clone()),
                elevated_until: ctx.elevated_until,
                now_ms: now,
                permissions: role_permissions(&ctx.user.role)
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                project_scopes: Vec::new(),
            },
            Principal::Token(info) => {
                let mut permissions = Vec::new();
                let mut project_scopes = Vec::new();
                for scope in &info.scopes {
                    if let Some(pattern) = scope.strip_prefix("project:") {
                        if !pattern.is_empty() && !project_scopes.iter().any(|p| p == pattern) {
                            project_scopes.push(pattern.to_string());
                        }
                    } else {
                        permissions.push(scope.clone());
                    }
                }
                CallContext {
                    user: UserInfo {
                        username: format!("token:{}", info.name),
                        role: "service".into(),
                    },
                    device_id: Some(info.id.clone()),
                    elevated_until: if info.elevated { u64::MAX } else { 0 },
                    now_ms: now,
                    permissions,
                    project_scopes,
                }
            }
        }
    }

    pub fn actor(&self) -> String {
        match self {
            Principal::Session(ctx) => ctx.user.username.clone(),
            Principal::Token(info) => format!("token:{}", info.name),
        }
    }

    pub fn audit_id(&self) -> Option<String> {
        match self {
            Principal::Session(ctx) => Some(ctx.device_id.clone()),
            Principal::Token(info) => Some(info.id.clone()),
        }
    }

    pub fn is_token(&self) -> bool {
        matches!(self, Principal::Token(_))
    }
}

/// Documentation entry for a method callable over RPC/MCP.
#[derive(Debug, Clone)]
pub struct MethodDoc {
    pub name: &'static str,
    pub permission: &'static str,
    pub mutating: bool,
    pub step_up: bool,
    pub description: std::borrow::Cow<'static, str>,
}

const fn doc(
    name: &'static str,
    permission: &'static str,
    mutating: bool,
    step_up: bool,
    description: &'static str,
) -> MethodDoc {
    MethodDoc {
        name,
        permission,
        mutating,
        step_up,
        description: std::borrow::Cow::Borrowed(description),
    }
}

/// Core methods that exist outside the module registry.
pub const CORE_METHODS: &[MethodDoc] = &[
    doc(
        "core.hello",
        "",
        false,
        false,
        "Return server version, protocol, modules, caller identity, scopes and elevation state.",
    ),
    doc(
        "core.modules.list",
        "",
        false,
        false,
        "List registered Trihelm modules and UI contributions.",
    ),
    doc(
        "audit.list",
        "audit.read",
        false,
        false,
        "Read audit events. Params: {limit?, before_id?}.",
    ),
];

/// Built-in TLS reverse proxy and ACME certificate methods.
pub const PROXY_METHODS: &[MethodDoc] = &[
    doc(
        "proxy.status",
        "proxy.read",
        false,
        false,
        "Reverse proxy runtime status, binds, ACME settings and routes.",
    ),
    doc(
        "proxy.enable",
        "proxy.control",
        true,
        true,
        "Enable the built-in reverse proxy listeners (step-up).",
    ),
    doc(
        "proxy.disable",
        "proxy.control",
        true,
        true,
        "Disable the built-in reverse proxy listeners (step-up).",
    ),
    doc(
        "proxy.route.set",
        "proxy.control",
        true,
        true,
        "Create/update a domain -> http://upstream route. Params: {domain, upstream, tls_mode?: acme|self_signed} (step-up).",
    ),
    doc(
        "proxy.route.delete",
        "proxy.control",
        true,
        true,
        "Delete a reverse proxy route and its certificate files. Params: {domain} (step-up).",
    ),
    doc(
        "proxy.cert.issue",
        "proxy.control",
        true,
        true,
        "Issue/renew a Let's Encrypt certificate with ACME HTTP-01 (proxy must be enabled and route tls_mode=acme). Params: {domain} (step-up).",
    ),
];

/// Built-in GitHub Releases based self-update methods.
pub const UPDATES_METHODS: &[MethodDoc] = &[
    doc(
        "updates.status",
        "updates.read",
        false,
        false,
        "Return current agent version, update source repository, cached latest release and availability.",
    ),
    doc(
        "updates.check",
        "updates.read",
        false,
        false,
        "Fetch and verify the latest signed GitHub release manifest and cache the client update package.",
    ),
    doc(
        "updates.apply",
        "updates.control",
        true,
        true,
        "Install the verified server release through trihelm-helper with backups and health rollback (owner/admin/service, step-up).",
    ),
];

/// Out-of-process executable plugin methods (`<data_dir>/plugins/<id>/plugin.json`).
pub const PLUGIN_METHODS: &[MethodDoc] = &[
    doc(
        "plugin.list",
        "plugins.read",
        false,
        false,
        "List installed out-of-process plugins from data_dir/plugins with their methods and any manifest warnings.",
    ),
    doc(
        "plugin.call",
        "plugins.read",
        true,
        false,
        "Invoke one plugin method over one-shot JSON-RPC stdio. Params: {plugin, method, params?}. Methods marked read_only need plugins.read; mutating methods need plugins.control and TOTP step-up.",
    ),
];

/// Owner/admin/service state backup and restore methods.
pub const BACKUP_METHODS: &[MethodDoc] = &[
    doc(
        "backup.list",
        "backup.control",
        false,
        false,
        "List state backups under data_dir/backups and any pending restore marker.",
    ),
    doc(
        "backup.verify",
        "backup.control",
        false,
        false,
        "Validate a backup archive (magic, format, path allow-list, sizes and SHA-256). Params: {id}.",
    ),
    doc(
        "backup.create",
        "backup.control",
        true,
        true,
        "Create a consistent backup archive (SQLite snapshot + master.key + TLS/optional state files). Requires owner/admin step-up.",
    ),
    doc(
        "backup.download",
        "backup.control",
        false,
        true,
        "Download a backup archive in <=32 KiB base64 chunks. Params: {id, offset?, limit?}. Requires step-up.",
    ),
    doc(
        "backup.restore",
        "backup.control",
        true,
        true,
        "Validate a backup, create a safety backup and stage a deferred restore applied on next agent start. Params: {id, confirm: true}. Requires step-up.",
    ),
];

/// Declarative drift/policy methods stored in the agent database.
pub const POLICY_METHODS: &[MethodDoc] = &[
    doc(
        "policy.list",
        "policy.read",
        false,
        false,
        "List declarative drift policies with kind, target, scope and enabled state.",
    ),
    doc(
        "policy.evaluate",
        "policy.read",
        false,
        false,
        "Evaluate all policies (or one by id) against read-only host observations and return ok/drift/error/skipped counts. Params: {id?}.",
    ),
    doc(
        "policy.create",
        "policy.control",
        true,
        false,
        "Create a drift policy. Kinds: service_active, service_enabled, package_installed, user_exists, group_exists, docker_container_running, file_exists. Params: {name, kind, target, scope?, enabled?}.",
    ),
    doc(
        "policy.update",
        "policy.control",
        true,
        false,
        "Update a drift policy (name/kind/target/scope/enabled). Params: {id, ...fields}.",
    ),
    doc(
        "policy.delete",
        "policy.control",
        true,
        false,
        "Delete a drift policy. Params: {id}.",
    ),
    doc(
        "policy.remediate",
        "policy.control",
        true,
        true,
        "Repair drifted policies with safe actions (systemd start/enable, apt-get install, useradd/groupadd, docker start), re-check them and return per-policy results. Requires step-up. Params: {id?}.",
    ),
];

/// Hub-side fleet methods handled outside the module registry.
pub const FLEET_METHODS: &[MethodDoc] = &[
    doc(
        "fleet.nodes.list",
        "fleet.read",
        false,
        false,
        "List servers (local + remote nodes) known to this Trihelm hub with online state, version and capabilities.",
    ),
    doc(
        "fleet.node.history",
        "fleet.read",
        false,
        false,
        "Read persisted fleet health history for local or remote node. Params: {node_id, hours?} (hours 1..168, default 24).",
    ),
    doc(
        "fleet.node.rpc",
        "fleet.control",
        true,
        false,
        "Forward a Trihelm RPC call to a connected remote node. Params: {node_id, method, params}.",
    ),
    doc(
        "fleet.node.revoke",
        "fleet.control",
        true,
        false,
        "Revoke a remote node credential and disconnect it. Params: {node_id}.",
    ),
    doc(
        "fleet.join_token.create",
        "fleet.control",
        true,
        true,
        "Create a one-time join token so another server can enroll itself with this hub. Params: {expires_in_s?}.",
    ),
];

/// Embedded OpenTunnel remote access methods (owner/admin/service only).
pub const TUNNEL_METHODS: &[MethodDoc] = &[
    doc(
        "tunnel.status",
        "tunnel.control",
        false,
        false,
        "Return OpenTunnel remote access status: persisted enabled flag, phase, public URL, loopback target and active connections.",
    ),
    doc(
        "tunnel.enable",
        "tunnel.control",
        true,
        true,
        "Enable OpenTunnel remote access: create/reuse the tunnel identity and route to the loopback listener. Requires owner/admin step-up.",
    ),
    doc(
        "tunnel.disable",
        "tunnel.control",
        true,
        true,
        "Disable OpenTunnel remote access, stopping the route and dynamic loopback listener. Requires owner/admin step-up.",
    ),
];

/// Alert notification methods handled by the agent (webhook delivery status/test).
pub const NOTIFY_METHODS: &[MethodDoc] = &[
    doc(
        "notify.status",
        "notify.read",
        false,
        false,
        "List configured alert webhooks with masked host, signing flag and last delivery state.",
    ),
    doc(
        "notify.test",
        "notify.control",
        true,
        false,
        "Send a signed test event to every configured alert webhook and return per-webhook results.",
    ),
];

/// Owner-only user administration methods (OIDC-provisioned accounts).
pub const USER_METHODS: &[MethodDoc] = &[
    doc(
        "users.list",
        "users.read",
        false,
        false,
        "List local and OIDC user accounts with their RBAC roles (owner only).",
    ),
    doc(
        "users.role.update",
        "users.control",
        true,
        true,
        "Change an OIDC user's role (admin/operator/viewer); requires owner step-up. Params: {id, role}.",
    ),
    doc(
        "users.delete",
        "users.control",
        true,
        true,
        "Delete an OIDC user and revoke all their devices; requires owner step-up. Params: {id}.",
    ),
];

/// Owner-only team and per-node grant methods.
pub const TEAM_METHODS: &[MethodDoc] = &[
    doc(
        "teams.list",
        "teams.read",
        false,
        false,
        "List teams with member user ids and granted fleet node ids (owner only).",
    ),
    doc(
        "teams.create",
        "teams.control",
        true,
        false,
        "Create a team. Params: {name}.",
    ),
    doc(
        "teams.delete",
        "teams.control",
        true,
        false,
        "Delete a team and its grants. Params: {id}.",
    ),
    doc(
        "teams.members.set",
        "teams.control",
        true,
        false,
        "Replace a team's members. Params: {team_id, user_ids: [..]}.",
    ),
    doc(
        "teams.nodes.set",
        "teams.control",
        true,
        false,
        "Replace the remote node ids granted to a team (`local` is always allowed). Params: {team_id, node_ids: [..]}.",
    ),
];

/// Short human descriptions for common methods. Unknown methods still get a useful
/// generated description from their permission/mutating metadata.
pub fn method_description(name: &str, mutating: bool, permission: &str) -> String {
    let known = match name {
        "monitor.snapshot.get" => {
            "Read current CPU, memory, disk, network, load and uptime snapshot."
        }
        "monitor.processes.list" => {
            "List processes sorted by CPU or memory. Params: {sort?, limit?, filter?}."
        }
        "monitor.history.get" => "Read rolled-up resource history. Params: {range?}.",
        "monitor.alerts.list" => "List active and recent resource alerts.",
        "backup.list" => "List state backups and pending restore marker.",
        "backup.verify" => "Verify a state backup archive. Params: {id}.",
        "backup.create" => "Create a state backup archive (step-up).",
        "backup.download" => "Download backup archive chunks. Params: {id, offset?, limit?}.",
        "backup.restore" => "Stage a deferred restore from backup (step-up, confirm: true).",
        "policy.list" => "List declarative drift policies.",
        "policy.evaluate" => {
            "Evaluate drift policies against read-only host observations. Params: {id?}."
        }
        "policy.create" => "Create a drift policy. Params: {name, kind, target, scope?, enabled?}.",
        "policy.update" => "Update a drift policy. Params: {id, ...fields}.",
        "policy.delete" => "Delete a drift policy. Params: {id}.",
        "policy.remediate" => "Repair drifted policies and re-check them (step-up). Params: {id?}.",
        "proxy.status" => "Built-in reverse proxy and ACME status.",
        "updates.status" => "Self-update status and cached release availability.",
        "updates.check" => "Check GitHub Releases for a signed Trihelm update.",
        "updates.apply" => "Install the verified server update via trihelm-helper (step-up).",
        "proxy.enable" => "Enable built-in reverse proxy (step-up).",
        "proxy.disable" => "Disable built-in reverse proxy (step-up).",
        "proxy.route.set" => "Set reverse proxy route. Params: {domain, upstream, tls_mode?}.",
        "proxy.route.delete" => "Delete reverse proxy route. Params: {domain}.",
        "proxy.cert.issue" => {
            "Issue ACME HTTP-01 certificate for a route (step-up). Params: {domain}."
        }
        "plugin.list" => "List installed out-of-process plugins and their methods.",
        "plugin.call" => {
            "Invoke a plugin method. Params: {plugin, method, params?}; mutating methods require step-up."
        }
        "fleet.node.history" => {
            "Persisted health history for local/remote node. Params: {node_id, hours?}."
        }
        "tunnel.status" => {
            "OpenTunnel remote access status: enabled, phase, URL, target, connections."
        }
        "tunnel.enable" => {
            "Enable OpenTunnel remote access (owner/admin step-up; starts embedded tunnel)."
        }
        "tunnel.disable" => "Disable OpenTunnel remote access (owner/admin step-up).",
        "docker.containers.list" => "List Docker containers with image, state and published ports.",
        "docker.container.get" => "Inspect one Docker container. Params: {id}.",
        "docker.container.logs" => "Read container logs. Params: {id, tail?}.",
        "docker.container.stats" => "Read container CPU/memory/network stats. Params: {id}.",
        "docker.container.action" => "Start/stop/restart/remove a container. Params: {id, action}.",
        "docker.compose.list" => "List Docker Compose projects.",
        "docker.compose.action" => {
            "Run a Compose action (up/down/restart/pull). Params: {project, action}."
        }
        "services.list" => "List systemd services.",
        "services.action" => "Start/stop/restart a systemd service. Params: {unit, action}.",
        "files.list" => "List a directory inside configured file roots. Params: {path}.",
        "files.read" => "Read a file inside configured file roots. Params: {path}.",
        "files.write" => "Write a file inside configured file roots. Params: {path, content}.",
        "net.interfaces.list" => "List network interfaces and addresses.",
        "net.ports.list" => "List listening TCP/UDP ports.",
        "net.topology.get" => "Read network/container topology graph.",
        "firewall.status" => "Read Trihelm-managed firewall rules.",
        "resources.summary.get" => "Read resource summary with top CPU/memory processes.",
        "audit.list" => "Read audit events. Params: {limit?, before_id?}.",
        "core.hello" => {
            "Return server version, protocol, modules, caller identity and elevation state."
        }
        "core.modules.list" => "List registered Trihelm modules and UI contributions.",
        _ => "",
    };
    if !known.is_empty() {
        return known.to_string();
    }
    format!(
        "Trihelm RPC method `{name}` ({}; permission `{permission}`). Pass a JSON object matching the method params.",
        if mutating { "mutating" } else { "read-only" }
    )
}

/// Dispatch one RPC method after authentication. This is the single source of truth for
/// method exposure over WebSocket, HTTP and fleet links.
/// Methods available to a caller restricted by `project:<name>` token scopes. Anything
/// outside Docker/stream stacks (and the transport/core discovery methods) is denied so
/// a project token cannot read or mutate unrelated host resources even with `read`.
pub fn project_scoped_method_allowed(method: &str) -> bool {
    matches!(
        method,
        "core.hello"
            | "core.modules.list"
            | "fleet.nodes.list"
            | "fleet.node.rpc"
            | "docker.containers.list"
            | "docker.container.get"
            | "docker.container.logs"
            | "docker.container.stats"
            | "docker.container.action"
            | "docker.compose.list"
            | "docker.compose.action"
            | "docker.templates.list"
            | "docker.stacks.list"
            | "docker.stack.deploy"
    )
}

pub async fn execute_rpc(
    state: &Arc<AppState>,
    ctx: &CallContext,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    if ctx.is_project_scoped() && !project_scoped_method_allowed(method) {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Токен ограничен проектами: метод недоступен",
        ));
    }
    match method {
        "core.hello" => {
            let hello = HelloResult {
                server_version: trihelm_protocol::VERSION.into(),
                protocol: PROTOCOL_VERSION,
                modules: state.registry.manifests().to_vec(),
                user: ctx.user.clone(),
                permissions: ctx.permissions.clone(),
                project_scopes: ctx.project_scopes.clone(),
                elevated: ctx.is_elevated(),
                elevated_until: ctx.elevated_until,
            };
            serde_json::to_value(hello).map_err(|e| RpcError::internal(e.to_string()))
        }
        "core.modules.list" => serde_json::to_value(state.registry.manifests())
            .map_err(|e| RpcError::internal(e.to_string())),
        "core.subscribe" | "core.unsubscribe" => Err(RpcError::new(
            trihelm_protocol::ERR_INVALID_STATE,
            "подписки доступны только через WebSocket /api/v1/ws",
        )),
        "audit.list" => {
            if !ctx.has_permission("audit.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            #[derive(serde::Deserialize)]
            struct P {
                #[serde(default)]
                limit: Option<u32>,
                #[serde(default)]
                before_id: Option<i64>,
            }
            let p: P = serde_json::from_value(if params.is_null() { json!({}) } else { params })
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let rows = state
                .audit
                .list(p.limit.unwrap_or(100), p.before_id)
                .await
                .map_err(|e| RpcError::internal(e.to_string()))?;
            Ok(json!({"events": rows}))
        }
        "teams.list" => {
            if ctx.user.role != "owner" {
                return Err(RpcError::new(ERR_FORBIDDEN, "Доступно только владельцу"));
            }
            let teams = state
                .auth
                .list_teams()
                .await
                .map_err(|e| RpcError::internal(e.to_string()))?;
            Ok(json!({ "teams": teams }))
        }
        "teams.create" => {
            if ctx.user.role != "owner" {
                return Err(RpcError::new(ERR_FORBIDDEN, "Доступно только владельцу"));
            }
            let req: trihelm_protocol::TeamCreateRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let team = state.auth.create_team(&req).await.map_err(map_auth_error)?;
            Ok(json!({ "team": team }))
        }
        "teams.delete" => {
            if ctx.user.role != "owner" {
                return Err(RpcError::new(ERR_FORBIDDEN, "Доступно только владельцу"));
            }
            let req: trihelm_protocol::TeamIdRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let deleted = state
                .auth
                .delete_team(req.id)
                .await
                .map_err(map_auth_error)?;
            Ok(json!({ "deleted": deleted }))
        }
        "teams.members.set" => {
            if ctx.user.role != "owner" {
                return Err(RpcError::new(ERR_FORBIDDEN, "Доступно только владельцу"));
            }
            let req: trihelm_protocol::TeamMembersRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let updated = state
                .auth
                .set_team_members(&req)
                .await
                .map_err(map_auth_error)?;
            Ok(json!({ "updated": updated }))
        }
        "teams.nodes.set" => {
            if ctx.user.role != "owner" {
                return Err(RpcError::new(ERR_FORBIDDEN, "Доступно только владельцу"));
            }
            let req: trihelm_protocol::TeamNodesRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let updated = state
                .auth
                .set_team_nodes(&req)
                .await
                .map_err(map_auth_error)?;
            Ok(json!({ "updated": updated }))
        }
        "users.list" => {
            if ctx.user.role != "owner" {
                return Err(RpcError::new(ERR_FORBIDDEN, "Доступно только владельцу"));
            }
            let users = state
                .auth
                .list_users()
                .await
                .map_err(|e| RpcError::internal(e.to_string()))?;
            serde_json::to_value(trihelm_protocol::UserListResponse { users })
                .map_err(|e| RpcError::internal(e.to_string()))
        }
        "users.role.update" => {
            if ctx.user.role != "owner" {
                return Err(RpcError::new(ERR_FORBIDDEN, "Доступно только владельцу"));
            }
            if !ctx.is_elevated() {
                return Err(RpcError::new(
                    ERR_STEP_UP_REQUIRED,
                    "Требуется подтверждение TOTP",
                ));
            }
            let req: trihelm_protocol::UserRoleUpdateRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let updated = state
                .auth
                .update_user_role(req.id, &req.role)
                .await
                .map_err(map_auth_error)?;
            Ok(json!({ "updated": updated }))
        }
        "users.delete" => {
            if ctx.user.role != "owner" {
                return Err(RpcError::new(ERR_FORBIDDEN, "Доступно только владельцу"));
            }
            if !ctx.is_elevated() {
                return Err(RpcError::new(
                    ERR_STEP_UP_REQUIRED,
                    "Требуется подтверждение TOTP",
                ));
            }
            #[derive(serde::Deserialize)]
            struct P {
                id: i64,
            }
            let p: P = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let devices = state.auth.delete_user(p.id).await.map_err(map_auth_error)?;
            for dev in &devices {
                let _ = state.revoked_tx.send(dev.clone());
                state.terminal.close_device_sessions(dev);
            }
            Ok(json!({ "deleted": !devices.is_empty() || p.id != 1, "revoked_devices": devices }))
        }
        "notify.status" => {
            if !ctx.has_permission("notify.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            serde_json::to_value(state.notifier.status())
                .map_err(|e| RpcError::internal(e.to_string()))
        }
        "notify.test" => {
            if !ctx.has_permission("notify.control") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            if !state.notifier.has_targets() {
                return Err(RpcError::invalid_params(
                    "уведомления не настроены: добавьте [[notify.webhooks]] или [notify.email] в trihelm.toml",
                ));
            }
            serde_json::to_value(state.notifier.send_test().await)
                .map_err(|e| RpcError::internal(e.to_string()))
        }
        "backup.list" => {
            check_backup_access(ctx, false)?;
            Ok(json!(crate::backup::list_backups(&state.config.data_dir)))
        }
        "backup.verify" => {
            check_backup_access(ctx, false)?;
            let req: trihelm_protocol::BackupIdRequest =
                serde_json::from_value(if params.is_null() { json!({}) } else { params })
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            Ok(json!(crate::backup::verify_backup(
                &state.config.data_dir,
                req.id.trim()
            )))
        }
        "backup.create" => {
            check_backup_access(ctx, true)?;
            let info = crate::backup::create_backup(
                &state.pool,
                &state.config.data_dir,
                trihelm_protocol::VERSION,
            )
            .await
            .map_err(RpcError::internal)?;
            serde_json::to_value(info).map_err(|e| RpcError::internal(e.to_string()))
        }
        "backup.download" => {
            check_backup_access(ctx, true)?;
            let req: trihelm_protocol::BackupDownloadRequest =
                serde_json::from_value(if params.is_null() { json!({}) } else { params })
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let resp = crate::backup::download_backup(&state.config.data_dir, &req)
                .map_err(|e| RpcError::new(trihelm_protocol::ERR_INVALID_STATE, e))?;
            serde_json::to_value(resp).map_err(|e| RpcError::internal(e.to_string()))
        }
        "backup.restore" => {
            check_backup_access(ctx, true)?;
            let req: trihelm_protocol::BackupRestoreRequest =
                serde_json::from_value(if params.is_null() { json!({}) } else { params })
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            if !req.confirm {
                return Err(RpcError::invalid_params(
                    "восстановление требует явного confirm: true",
                ));
            }
            let safety = crate::backup::create_backup(
                &state.pool,
                &state.config.data_dir,
                trihelm_protocol::VERSION,
            )
            .await
            .map_err(|e| {
                RpcError::internal(format!(
                    "не удалось создать страховочную копию перед восстановлением: {e}"
                ))
            })?;
            let pending = crate::backup::stage_restore(&state.config.data_dir, req.id.trim())
                .await
                .map_err(|e| RpcError::new(trihelm_protocol::ERR_INVALID_STATE, e))?;
            let resp = crate::backup::restore_response(pending, Some(safety.id));
            serde_json::to_value(resp).map_err(|e| RpcError::internal(e.to_string()))
        }
        "proxy.status" => {
            if !ctx.has_permission("proxy.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            serde_json::to_value(state.proxy.status().await)
                .map_err(|e| RpcError::internal(e.to_string()))
        }
        "proxy.enable" | "proxy.disable" => {
            check_proxy_control(ctx, true)?;
            let status = if method == "proxy.enable" {
                state.proxy.enable().await
            } else {
                state.proxy.disable().await
            }
            .map_err(map_proxy_error)?;
            serde_json::to_value(status).map_err(|e| RpcError::internal(e.to_string()))
        }
        "proxy.route.set" => {
            check_proxy_control(ctx, true)?;
            let req: trihelm_protocol::ProxyRouteSetRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let resp = state.proxy.set_route(&req).await.map_err(map_proxy_error)?;
            serde_json::to_value(resp).map_err(|e| RpcError::internal(e.to_string()))
        }
        "proxy.route.delete" => {
            check_proxy_control(ctx, true)?;
            let req: trihelm_protocol::ProxyDeleteRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let resp = state
                .proxy
                .delete_route(&req)
                .await
                .map_err(map_proxy_error)?;
            serde_json::to_value(resp).map_err(|e| RpcError::internal(e.to_string()))
        }
        "proxy.cert.issue" => {
            check_proxy_control(ctx, true)?;
            let req: trihelm_protocol::ProxyIssueRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let resp = state.proxy.issue(&req).await.map_err(map_proxy_error)?;
            serde_json::to_value(resp).map_err(|e| RpcError::internal(e.to_string()))
        }
        "updates.status" => {
            if !ctx.has_permission("updates.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let status = state.updates.status().await;
            serde_json::to_value(status).map_err(|e| RpcError::internal(e.to_string()))
        }
        "updates.check" => {
            if !ctx.has_permission("updates.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let status = state.updates.check().await.map_err(map_update_error)?;
            serde_json::to_value(status).map_err(|e| RpcError::internal(e.to_string()))
        }
        "updates.apply" => {
            check_updates_control(ctx, true)?;
            let response = state.updates.apply().await.map_err(map_update_error)?;
            serde_json::to_value(response).map_err(|e| RpcError::internal(e.to_string()))
        }
        "plugin.list" => {
            if !ctx.has_permission("plugins.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let list = crate::plugin::list_plugins(&state.config.data_dir);
            serde_json::to_value(list).map_err(|e| RpcError::internal(e.to_string()))
        }
        "plugin.call" => {
            let req: trihelm_protocol::PluginCallRequest =
                serde_json::from_value(if params.is_null() { json!({}) } else { params })
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let method =
                crate::plugin::method_info(&state.config.data_dir, &req.plugin, &req.method)
                    .map_err(map_plugin_error)?;
            if method.read_only {
                if !ctx.has_permission("plugins.read") {
                    return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
                }
            } else {
                if !ctx.has_permission("plugins.control") {
                    return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
                }
                if !ctx.is_elevated() {
                    return Err(RpcError::new(
                        ERR_STEP_UP_REQUIRED,
                        "Требуется подтверждение TOTP",
                    ));
                }
            }
            let response = crate::plugin::call_plugin(&state.config.data_dir, &req)
                .await
                .map_err(map_plugin_error)?;
            serde_json::to_value(response).map_err(|e| RpcError::internal(e.to_string()))
        }
        "policy.list" => {
            if !ctx.has_permission("policy.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let list = crate::policy::list_policies(&state.pool)
                .await
                .map_err(map_policy_error)?;
            serde_json::to_value(list).map_err(|e| RpcError::internal(e.to_string()))
        }
        "policy.evaluate" => {
            if !ctx.has_permission("policy.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let req: trihelm_protocol::PolicyEvaluateRequest =
                serde_json::from_value(if params.is_null() { json!({}) } else { params })
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let report = crate::policy::evaluate_policies(
                &state.pool,
                &crate::policy::PolicyEnv::default(),
                req.id.as_deref(),
            )
            .await
            .map_err(map_policy_error)?;
            serde_json::to_value(report).map_err(|e| RpcError::internal(e.to_string()))
        }
        "policy.create" => {
            if !ctx.has_permission("policy.control") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let req: trihelm_protocol::PolicyCreateRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let created = crate::policy::create_policy(&state.pool, &req)
                .await
                .map_err(map_policy_error)?;
            serde_json::to_value(created).map_err(|e| RpcError::internal(e.to_string()))
        }
        "policy.update" => {
            if !ctx.has_permission("policy.control") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let req: trihelm_protocol::PolicyUpdateRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let updated = crate::policy::update_policy(&state.pool, &req)
                .await
                .map_err(map_policy_error)?;
            serde_json::to_value(updated).map_err(|e| RpcError::internal(e.to_string()))
        }
        "policy.delete" => {
            if !ctx.has_permission("policy.control") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let req: trihelm_protocol::PolicyIdRequest =
                serde_json::from_value(if params.is_null() { json!({}) } else { params })
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let resp = crate::policy::delete_policy(&state.pool, &req.id)
                .await
                .map_err(map_policy_error)?;
            serde_json::to_value(resp).map_err(|e| RpcError::internal(e.to_string()))
        }
        "policy.remediate" => {
            if !ctx.has_permission("policy.control") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            if !ctx.is_elevated() {
                return Err(RpcError::new(
                    ERR_STEP_UP_REQUIRED,
                    "Требуется подтверждение TOTP",
                ));
            }
            let req: trihelm_protocol::PolicyRemediateRequest =
                serde_json::from_value(if params.is_null() { json!({}) } else { params })
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let helper = Some(
                trihelm_helper::HelperClient::new(state.config.helper_socket.clone())
                    .with_timeout(std::time::Duration::from_secs(300)),
            );
            let remediator = crate::policy::HelperRemediator::new(helper);
            let response = crate::policy::remediate_policies(
                &state.pool,
                &crate::policy::PolicyEnv::default(),
                &remediator,
                req.id.as_deref(),
            )
            .await
            .map_err(map_policy_error)?;
            serde_json::to_value(response).map_err(|e| RpcError::internal(e.to_string()))
        }
        "tunnel.status" => {
            check_tunnel_access(ctx)?;
            serde_json::to_value(state.tunnel.status())
                .map_err(|e| RpcError::internal(e.to_string()))
        }
        "tunnel.enable" => {
            check_tunnel_access(ctx)?;
            if !ctx.is_elevated() {
                return Err(RpcError::new(
                    ERR_STEP_UP_REQUIRED,
                    "Требуется подтверждение TOTP",
                ));
            }
            let status = state
                .tunnel
                .enable()
                .await
                .map_err(|e| RpcError::new(trihelm_protocol::ERR_INVALID_STATE, e))?;
            serde_json::to_value(status).map_err(|e| RpcError::internal(e.to_string()))
        }
        "tunnel.disable" => {
            check_tunnel_access(ctx)?;
            if !ctx.is_elevated() {
                return Err(RpcError::new(
                    ERR_STEP_UP_REQUIRED,
                    "Требуется подтверждение TOTP",
                ));
            }
            let status = state
                .tunnel
                .disable()
                .await
                .map_err(|e| RpcError::new(trihelm_protocol::ERR_INVALID_STATE, e))?;
            serde_json::to_value(status).map_err(|e| RpcError::internal(e.to_string()))
        }
        "fleet.nodes.list" => {
            if !ctx.has_permission("fleet.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let mut nodes = state
                .fleet
                .list_nodes()
                .await
                .map_err(|e| RpcError::internal(e.to_string()))?;
            // The hub is itself a managed server; list it first as the local node.
            let local_modules = state
                .registry
                .manifests()
                .iter()
                .map(|m| trihelm_protocol::ModuleSummary {
                    id: m.id.clone(),
                    version: m.version.clone(),
                    ui: m.ui.clone(),
                })
                .collect();
            nodes.insert(
                0,
                trihelm_protocol::FleetNodeInfo {
                    id: "local".into(),
                    name: state.config.name.clone(),
                    online: true,
                    version: Some(trihelm_protocol::VERSION.into()),
                    protocol: Some(PROTOCOL_VERSION),
                    created_at: state.started_at_ms,
                    last_seen_at: trihelm_protocol::now_ms(),
                    modules: local_modules,
                    capabilities: crate::server::capabilities_of(state),
                },
            );
            if matches!(ctx.user.role.as_str(), "operator" | "viewer") {
                let granted = match &ctx.device_id {
                    Some(dev) => match state.auth.device_user_id(dev).await {
                        Ok(Some(uid)) => state
                            .auth
                            .granted_nodes_for_user(uid)
                            .await
                            .unwrap_or_default(),
                        _ => Vec::new(),
                    },
                    None => Vec::new(),
                };
                nodes.retain(|n| n.id == "local" || granted.iter().any(|g| g == &n.id));
            }
            Ok(json!({"nodes": nodes}))
        }
        "fleet.node.history" => {
            if !ctx.has_permission("fleet.read") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let req: trihelm_protocol::FleetNodeHistoryRequest =
                serde_json::from_value(if params.is_null() { json!({}) } else { params })
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let node_id = req.node_id.trim().to_string();
            if node_id.is_empty() {
                return Err(RpcError::invalid_params("node_id обязателен"));
            }
            if node_id != "local" {
                let exists = state
                    .fleet
                    .list_nodes()
                    .await
                    .map_err(|e| RpcError::internal(e.to_string()))?
                    .iter()
                    .any(|node| node.id == node_id);
                if !exists {
                    return Err(RpcError::new(
                        trihelm_protocol::ERR_NOT_FOUND,
                        format!("узел не найден: {node_id}"),
                    ));
                }
            }
            if !fleet_node_access_allowed(state, ctx, &node_id).await {
                return Err(RpcError::new(ERR_FORBIDDEN, "узел не выдан вашим командам"));
            }
            let history = state
                .fleet
                .node_history(&node_id, req.hours)
                .await
                .map_err(|e| RpcError::internal(e.to_string()))?;
            serde_json::to_value(history).map_err(|e| RpcError::internal(e.to_string()))
        }
        "fleet.node.rpc" => {
            if !ctx.has_permission("fleet.control") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let req: trihelm_protocol::FleetNodeRpcRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            if req.method.starts_with("fleet.") || req.method.starts_with("core.subscribe") {
                return Err(RpcError::invalid_params(
                    "нельзя пересылать служебные методы через fleet.node.rpc",
                ));
            }
            authorize_forwarded_call(state, ctx, &req.method)?;
            if !fleet_node_access_allowed(state, ctx, &req.node_id).await {
                return Err(RpcError::new(ERR_FORBIDDEN, "узел не выдан вашим командам"));
            }
            let caller = crate::fleet::FleetCaller {
                elevated: ctx.is_elevated(),
                device_id: ctx.device_id.as_deref(),
                project_scopes: &ctx.project_scopes,
            };
            let result = if req.node_id == "local" {
                Box::pin(execute_rpc(state, ctx, &req.method, req.params)).await
            } else {
                state
                    .fleet
                    .call_node(
                        &req.node_id,
                        &req.method,
                        req.params,
                        &caller,
                        std::time::Duration::from_secs(30),
                    )
                    .await
                    .map_err(|e| match e {
                        crate::fleet::FleetError::NotFound(m) => {
                            RpcError::new(trihelm_protocol::ERR_NOT_FOUND, m)
                        }
                        crate::fleet::FleetError::Offline(m) => {
                            RpcError::new(trihelm_protocol::ERR_INVALID_STATE, m)
                        }
                        crate::fleet::FleetError::Timeout(m) => {
                            RpcError::new(trihelm_protocol::ERR_INVALID_STATE, m)
                        }
                        crate::fleet::FleetError::Rpc(e) => e,
                        crate::fleet::FleetError::Validation(m) => RpcError::invalid_params(m),
                        crate::fleet::FleetError::Internal(m) => RpcError::internal(m),
                    })
            };
            if result.is_ok()
                && req.method == "monitor.snapshot.get"
                && let Ok(value) = &result
                && let Ok(snapshot) =
                    serde_json::from_value::<trihelm_protocol::MonitorSnapshot>(value.clone())
            {
                let _ = state
                    .fleet
                    .record_health_point(
                        &req.node_id,
                        &trihelm_protocol::FleetHealthPoint::from_snapshot(
                            trihelm_protocol::now_ms(),
                            &snapshot,
                        ),
                    )
                    .await;
            }
            result
        }
        "fleet.join_token.create" => {
            if !ctx.has_permission("fleet.control")
                || !matches!(ctx.user.role.as_str(), "owner" | "admin" | "service")
            {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            if !ctx.is_elevated() {
                return Err(RpcError::new(
                    ERR_STEP_UP_REQUIRED,
                    "Требуется подтверждение TOTP",
                ));
            }
            let req: FleetJoinTokenCreateRequest = if params.is_null() {
                FleetJoinTokenCreateRequest::default()
            } else {
                serde_json::from_value(params)
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?
            };
            let created = state
                .fleet
                .create_join_token(req.expires_in_s)
                .await
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            serde_json::to_value(created).map_err(|e| RpcError::internal(e.to_string()))
        }
        "fleet.node.revoke" => {
            if !ctx.has_permission("fleet.control")
                || !matches!(ctx.user.role.as_str(), "owner" | "admin" | "service")
            {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            let req: trihelm_protocol::FleetNodeRevokeRequest = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let revoked = state
                .fleet
                .revoke_node(&req.node_id)
                .await
                .map_err(|e| RpcError::internal(e.to_string()))?;
            Ok(json!({"revoked": revoked}))
        }
        _ => state.registry.call(method, ctx.clone(), params).await,
    }
}

/// Owner/admin/service see every node; operator/viewer only local + nodes granted to
/// one of their teams. Evaluated on each request so team changes apply immediately.
async fn fleet_node_access_allowed(
    state: &Arc<AppState>,
    ctx: &CallContext,
    node_id: &str,
) -> bool {
    if node_id == "local" || !matches!(ctx.user.role.as_str(), "operator" | "viewer") {
        return true;
    }
    match &ctx.device_id {
        Some(dev) => match state.auth.device_user_id(dev).await {
            Ok(Some(uid)) => state
                .auth
                .user_can_access_node(uid, node_id)
                .await
                .unwrap_or(false),
            _ => false,
        },
        None => false,
    }
}

/// Backup archives contain master.key and the full auth/fleet database: only owner/admin
/// sessions and service tokens with `backup.control` may use them; secret-bearing operations
/// require TOTP step-up.
fn check_backup_access(ctx: &CallContext, require_elevated: bool) -> Result<(), RpcError> {
    if !ctx.has_permission("backup.control")
        || !matches!(ctx.user.role.as_str(), "owner" | "admin" | "service")
    {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Доступно владельцу и администратору",
        ));
    }
    if require_elevated && !ctx.is_elevated() {
        return Err(RpcError::new(
            ERR_STEP_UP_REQUIRED,
            "Требуется подтверждение TOTP",
        ));
    }
    Ok(())
}

/// OpenTunnel exposes the panel publicly, so only owner/admin sessions and tokens with
/// `tunnel.control` (role service) may read status or toggle it.
fn check_tunnel_access(ctx: &CallContext) -> Result<(), RpcError> {
    if !ctx.has_permission("tunnel.control")
        || !matches!(ctx.user.role.as_str(), "owner" | "admin" | "service")
    {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Доступно владельцу и администратору",
        ));
    }
    Ok(())
}

/// Enforce the hub caller's scopes and step-up state before a call is delegated to a
/// node. The node executes forwarded calls as an owner-equivalent transport, so without
/// this check a narrowly scoped API token with `fleet` would gain full node access.
fn map_update_error(e: crate::update::UpdateError) -> RpcError {
    match e {
        crate::update::UpdateError::Invalid(m) => RpcError::invalid_params(m),
        crate::update::UpdateError::State(m) => {
            RpcError::new(trihelm_protocol::ERR_INVALID_STATE, m)
        }
        crate::update::UpdateError::Helper(m) => RpcError::internal(m),
        crate::update::UpdateError::Internal(m) => RpcError::internal(m),
    }
}

fn check_updates_control(ctx: &CallContext, require_elevated: bool) -> Result<(), RpcError> {
    if !ctx.has_permission("updates.control")
        || !matches!(ctx.user.role.as_str(), "owner" | "admin" | "service")
    {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Доступно владельцу и администратору",
        ));
    }
    if require_elevated && !ctx.is_elevated() {
        return Err(RpcError::new(
            ERR_STEP_UP_REQUIRED,
            "Требуется подтверждение TOTP",
        ));
    }
    Ok(())
}

fn map_proxy_error(e: crate::proxy::ProxyError) -> RpcError {
    match e {
        crate::proxy::ProxyError::Invalid(m) => RpcError::invalid_params(m),
        crate::proxy::ProxyError::NotFound(m) => RpcError::new(trihelm_protocol::ERR_NOT_FOUND, m),
        crate::proxy::ProxyError::State(m) => RpcError::new(trihelm_protocol::ERR_INVALID_STATE, m),
        crate::proxy::ProxyError::Internal(m) => RpcError::internal(m),
    }
}

fn check_proxy_control(ctx: &CallContext, require_elevated: bool) -> Result<(), RpcError> {
    if !ctx.has_permission("proxy.control")
        || !matches!(ctx.user.role.as_str(), "owner" | "admin" | "service")
    {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Доступно владельцу и администратору",
        ));
    }
    if require_elevated && !ctx.is_elevated() {
        return Err(RpcError::new(
            ERR_STEP_UP_REQUIRED,
            "Требуется подтверждение TOTP",
        ));
    }
    Ok(())
}

fn map_plugin_error(e: crate::plugin::PluginError) -> RpcError {
    match e {
        crate::plugin::PluginError::Invalid(m) => RpcError::invalid_params(m),
        crate::plugin::PluginError::NotFound(m) => {
            RpcError::new(trihelm_protocol::ERR_NOT_FOUND, m)
        }
        crate::plugin::PluginError::Timeout(m) => {
            RpcError::new(trihelm_protocol::ERR_INVALID_STATE, m)
        }
        crate::plugin::PluginError::Failed(m) => RpcError::internal(m),
    }
}

fn map_policy_error(e: crate::policy::PolicyError) -> RpcError {
    match e {
        crate::policy::PolicyError::Invalid(m) => RpcError::invalid_params(m),
        crate::policy::PolicyError::NotFound(m) => {
            RpcError::new(trihelm_protocol::ERR_NOT_FOUND, m)
        }
        crate::policy::PolicyError::Internal(m) => RpcError::internal(m),
    }
}

fn map_auth_error(e: crate::auth::AuthError) -> RpcError {
    match e {
        crate::auth::AuthError::Validation(m) => RpcError::invalid_params(m),
        crate::auth::AuthError::Forbidden(m) => RpcError::new(ERR_FORBIDDEN, m),
        crate::auth::AuthError::NotFound(m) => RpcError::new(trihelm_protocol::ERR_NOT_FOUND, m),
        crate::auth::AuthError::StepUpRequired => {
            RpcError::new(ERR_STEP_UP_REQUIRED, "Требуется подтверждение TOTP")
        }
        other => RpcError::internal(other.to_string()),
    }
}

fn authorize_forwarded_call(
    state: &Arc<AppState>,
    ctx: &CallContext,
    method: &str,
) -> Result<(), RpcError> {
    if ctx.is_project_scoped() && !project_scoped_method_allowed(method) {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Токен ограничен проектами: метод недоступен",
        ));
    }
    match method {
        "core.hello" | "core.modules.list" => Ok(()),
        "policy.list" | "policy.evaluate" => {
            if ctx.has_permission("policy.read") {
                Ok(())
            } else {
                Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"))
            }
        }
        "policy.create" | "policy.update" | "policy.delete" | "policy.remediate" => {
            if ctx.has_permission("policy.control") {
                if method == "policy.remediate" && !ctx.is_elevated() {
                    return Err(RpcError::new(
                        ERR_STEP_UP_REQUIRED,
                        "Требуется подтверждение TOTP",
                    ));
                }
                Ok(())
            } else {
                Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"))
            }
        }
        "proxy.status" => {
            if ctx.has_permission("proxy.read") {
                Ok(())
            } else {
                Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"))
            }
        }
        "updates.status" | "updates.check" => {
            if ctx.has_permission("updates.read") {
                Ok(())
            } else {
                Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"))
            }
        }
        "updates.apply" => check_updates_control(ctx, true),
        "proxy.enable" | "proxy.disable" | "proxy.route.set" | "proxy.route.delete"
        | "proxy.cert.issue" => check_proxy_control(ctx, true),
        "plugin.list" => {
            if ctx.has_permission("plugins.read") {
                Ok(())
            } else {
                Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"))
            }
        }
        "plugin.call" => {
            if !ctx.has_permission("plugins.control") {
                return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
            }
            if !ctx.is_elevated() {
                return Err(RpcError::new(
                    ERR_STEP_UP_REQUIRED,
                    "Требуется подтверждение TOTP",
                ));
            }
            Ok(())
        }
        "audit.list" => {
            if ctx.has_permission("audit.read") {
                Ok(())
            } else {
                Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"))
            }
        }
        _ => match state.registry.meta(method) {
            Some(meta) => {
                if !ctx.has_permission(meta.permission) {
                    return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
                }
                if meta.confirm == trihelm_core::ConfirmKind::StepUp && !ctx.is_elevated() {
                    return Err(RpcError::new(
                        ERR_STEP_UP_REQUIRED,
                        "Требуется подтверждение TOTP",
                    ));
                }
                Ok(())
            }
            // Hub may have a module disabled locally that the node runs; only the owner
            // session can invoke unlisted methods, and the node still enforces step-up.
            None if ctx.user.role == "owner" => Ok(()),
            None => Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав")),
        },
    }
}

/// Method catalog visible to a principal (for MCP tools/list and discovery).
pub fn visible_methods(state: &Arc<AppState>, ctx: &CallContext) -> Vec<MethodDoc> {
    let mut out = Vec::new();
    for doc in CORE_METHODS {
        if ctx.is_project_scoped() && !project_scoped_method_allowed(doc.name) {
            continue;
        }
        if doc.permission.is_empty() || ctx.has_permission(doc.permission) {
            out.push(doc.clone());
        }
    }
    for name in state.registry.method_names() {
        let Some(meta) = state.registry.meta(name) else {
            continue;
        };
        if !ctx.has_permission(meta.permission) {
            continue;
        }
        if ctx.is_project_scoped() && !project_scoped_method_allowed(name) {
            continue;
        }
        out.push(MethodDoc {
            name,
            permission: meta.permission,
            mutating: meta.mutating,
            step_up: meta.confirm == trihelm_core::ConfirmKind::StepUp,
            description: std::borrow::Cow::Owned(method_description(
                name,
                meta.mutating,
                meta.permission,
            )),
        });
    }
    for doc in FLEET_METHODS
        .iter()
        .chain(TUNNEL_METHODS)
        .chain(BACKUP_METHODS)
        .chain(NOTIFY_METHODS)
        .chain(USER_METHODS)
        .chain(TEAM_METHODS)
        .chain(POLICY_METHODS)
        .chain(PLUGIN_METHODS)
        .chain(PROXY_METHODS)
        .chain(UPDATES_METHODS)
    {
        if ctx.is_project_scoped() && !project_scoped_method_allowed(doc.name) {
            continue;
        }
        if ctx.has_permission(doc.permission) {
            out.push(doc.clone());
        }
    }
    out.sort_by(|a, b| a.name.cmp(b.name));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

/// Record an audit event for an RPC call made over a stateless transport.
pub async fn audit_call(
    state: &Arc<AppState>,
    principal: &Principal,
    method: &str,
    params: &Value,
    result: &Result<Value, RpcError>,
    elapsed_ms: u64,
    remote_addr: Option<String>,
) {
    let summary = summarize_params(method, params);
    let actor = principal.actor();
    let device_id = principal.audit_id();
    match result {
        Ok(_) => {
            record_audit(
                state,
                &actor,
                device_id.as_deref(),
                method,
                summary,
                "ok",
                None,
                elapsed_ms,
                remote_addr,
            )
            .await;
        }
        Err(e) => {
            record_audit(
                state,
                &actor,
                device_id.as_deref(),
                method,
                summary,
                "error",
                Some(&e.message),
                elapsed_ms,
                remote_addr,
            )
            .await;
        }
    }
}

/// Hub-local mutating methods have no registry metadata, so the WebSocket dispatcher uses
/// this list to record the same audit trail as HTTP/MCP calls.
pub fn hub_local_method_audited(method: &str) -> bool {
    matches!(
        method,
        "backup.create"
            | "backup.restore"
            | "tunnel.enable"
            | "tunnel.disable"
            | "notify.test"
            | "users.role.update"
            | "users.delete"
            | "teams.create"
            | "teams.delete"
            | "teams.members.set"
            | "teams.nodes.set"
            | "policy.create"
            | "policy.update"
            | "policy.delete"
            | "policy.remediate"
            | "plugin.call"
            | "proxy.enable"
            | "proxy.disable"
            | "proxy.route.set"
            | "proxy.route.delete"
            | "proxy.cert.issue"
            | "updates.apply"
    )
}
