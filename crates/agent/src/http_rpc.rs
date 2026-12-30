//! Stateless HTTP JSON-RPC (`/api/v1/rpc`) and MCP Streamable HTTP (`/api/v1/mcp`)
//! endpoints for automation and LLM agents. Both share the exact same method registry,
//! permissions, step-up gates and audit log as the interactive WebSocket transport.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use trihelm_protocol::{
    API_TOKEN_PREFIX, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, RpcError, RpcRequest, RpcResponse,
    now_ms,
};

use crate::rpc_dispatch::{Principal, audit_call, execute_rpc, visible_methods};
use crate::server::{
    AppState, LEGACY_ACCESS_COOKIE, WEB_ACCESS_COOKIE, auth_error_response, bearer, cookie_value,
    is_web_request,
};

const SUPPORTED_MCP_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_MCP_VERSION: &str = "2025-03-26";

/// Resolve a bearer/cookie credential into either a session or a scoped API token.
pub async fn require_principal(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Principal, Response> {
    let raw = if let Some(token) = bearer(headers) {
        token
    } else if is_web_request(headers) {
        cookie_value(headers, WEB_ACCESS_COOKIE)
            .or_else(|| cookie_value(headers, LEGACY_ACCESS_COOKIE))
            .ok_or_else(|| auth_error_response(crate::auth::AuthError::InvalidTicket))?
    } else {
        return Err(auth_error_response(crate::auth::AuthError::InvalidTicket));
    };
    if raw.starts_with(API_TOKEN_PREFIX) {
        match state.auth.authenticate_api_token(&raw).await {
            Ok(info) => Ok(Principal::Token(info)),
            Err(e) => Err(auth_error_response(e)),
        }
    } else {
        match state.auth.authenticate(&raw).await {
            Ok(ctx) => Ok(Principal::Session(ctx)),
            Err(e) => Err(auth_error_response(e)),
        }
    }
}

fn json_error(status: StatusCode, code: i32, message: &str) -> Response {
    let resp = RpcResponse::err(Value::Null, RpcError::new(code, message));
    (status, Json(resp)).into_response()
}

/// `POST /api/v1/rpc`: one JSON-RPC 2.0 request per HTTP call. Authenticated with a
/// session access token/cookie or an API token (`Authorization: Bearer trihelm_pat_...`).
pub async fn rpc_http_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RpcRequest>,
) -> Response {
    if req.jsonrpc != "2.0" {
        return json_error(
            StatusCode::OK,
            ERR_INVALID_PARAMS,
            "поле jsonrpc должно быть \"2.0\"",
        );
    }
    let principal = match require_principal(&state, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let method = req.method.clone();
    let params = req.params.clone().unwrap_or(Value::Null);
    let ctx = principal.call_context(now_ms());
    let started = Instant::now();
    let result = execute_rpc(&state, &ctx, &method, params.clone()).await;
    let elapsed = started.elapsed().as_millis() as u64;
    audit_call(
        &state,
        &principal,
        &method,
        &params,
        &result,
        elapsed,
        Some(addr.to_string()),
    )
    .await;
    let Some(id) = req.id else {
        return StatusCode::ACCEPTED.into_response();
    };
    let resp = match result {
        Ok(v) => RpcResponse::ok(id, v),
        Err(e) => RpcResponse::err(id, e),
    };
    Json(resp).into_response()
}

/// MCP tool name for a Trihelm method (`docker.containers.list` -> `trihelm_docker__containers__list`).
pub fn tool_name(method: &str) -> String {
    format!("trihelm_{}", method.replace('.', "__"))
}

/// Reverse [`tool_name`].
pub fn tool_method(name: &str) -> Option<String> {
    let rest = name.strip_prefix("trihelm_")?;
    Some(rest.replace("__", "."))
}

fn mcp_tool_list(state: &Arc<AppState>, principal: &Principal) -> Value {
    let ctx = principal.call_context(now_ms());
    let tools: Vec<Value> = visible_methods(state, &ctx)
        .into_iter()
        .map(|doc| {
            let mut description = doc.description.into_owned();
            let flags = match (doc.mutating, doc.step_up) {
                (false, _) => "read-only".to_string(),
                (true, true) => "mutating; requires TOTP step-up unless the API token is elevated".into(),
                (true, false) => "mutating".into(),
            };
            if !doc.permission.is_empty() {
                description.push_str(&format!(" [{flags}; permission: {}]", doc.permission));
            } else {
                description.push_str(&format!(" [{flags}]"));
            }
            let schema = if doc.name == "fleet.node.rpc" {
                json!({
                    "type": "object",
                    "properties": {
                        "node_id": {"type": "string", "description": "Target node id from fleet.nodes.list"},
                        "method": {"type": "string", "description": "RPC method to invoke on the node"},
                        "params": {"type": "object", "description": "Method params"}
                    },
                    "required": ["node_id", "method"]
                })
            } else {
                json!({"type": "object", "additionalProperties": true})
            };
            json!({
                "name": tool_name(doc.name),
                "description": description,
                "inputSchema": schema,
                "annotations": {
                    "readOnlyHint": !doc.mutating,
                    "destructiveHint": doc.mutating,
                    "idempotentHint": !doc.mutating,
                    "openWorldHint": false
                }
            })
        })
        .collect();
    json!({"tools": tools})
}

async fn mcp_tools_call(
    state: &Arc<AppState>,
    principal: &Principal,
    params: Value,
    remote_addr: Option<String>,
) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return json!({
            "content": [{"type": "text", "text": "tools/call требует name"}],
            "isError": true
        });
    };
    let Some(method) = tool_method(name) else {
        return json!({
            "content": [{"type": "text", "text": format!("неизвестный инструмент: {name}")}],
            "isError": true
        });
    };
    let ctx = principal.call_context(now_ms());
    // Check that the method is exposed to this principal (registry + permissions).
    if !visible_methods(state, &ctx)
        .iter()
        .any(|d| d.name == method)
    {
        return json!({
            "content": [{"type": "text", "text": format!("инструмент недоступен: {name}")}],
            "isError": true
        });
    }
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let args = if arguments.is_null() {
        json!({})
    } else {
        arguments
    };
    let started = Instant::now();
    let result = execute_rpc(state, &ctx, &method, args.clone()).await;
    let elapsed = started.elapsed().as_millis() as u64;
    audit_call(
        state,
        principal,
        &method,
        &args,
        &result,
        elapsed,
        remote_addr,
    )
    .await;
    match result {
        Ok(value) => {
            let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "null".into());
            let mut out = json!({
                "content": [{"type": "text", "text": text}],
                "isError": false
            });
            if value.is_object() || value.is_array() {
                out["structuredContent"] = value;
            }
            out
        }
        Err(e) => json!({
            "content": [{"type": "text", "text": format!("[{}] {}", e.code, e.message)}],
            "isError": true
        }),
    }
}

/// `POST /api/v1/mcp`: stateless MCP Streamable HTTP endpoint (JSON responses).
pub async fn mcp_http_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let principal = match require_principal(&state, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    if method.is_empty() {
        return json_error(StatusCode::OK, ERR_INVALID_PARAMS, "MCP требует method");
    }
    // Notifications (initialized, cancelled, ...) have no id and need no JSON-RPC reply.
    if id.is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    let id = id.unwrap_or(Value::Null);
    let result: Result<Value, RpcError> = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MCP_VERSION);
            let version = if SUPPORTED_MCP_VERSIONS.contains(&requested) {
                requested
            } else {
                DEFAULT_MCP_VERSION
            };
            Ok(json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "trihelm", "version": trihelm_protocol::VERSION},
                "instructions": "Trihelm server control plane. Tools map to Trihelm RPC methods and honor the API token's scopes. Pass method params directly as tool arguments. Use fleet nodes tools to manage multiple servers from a hub."
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(mcp_tool_list(&state, &principal)),
        "tools/call" => {
            Ok(mcp_tools_call(&state, &principal, params, Some(addr.to_string())).await)
        }
        other => Err(RpcError::new(
            ERR_METHOD_NOT_FOUND,
            format!("MCP метод не найден: {other}"),
        )),
    };
    let resp = match result {
        Ok(v) => RpcResponse::ok(id, v),
        Err(e) => RpcResponse::err(id, e),
    };
    let mut response = Json(resp).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// `POST /api/v1/fleet/enroll`: exchange a one-time join token for node credentials.
pub async fn fleet_enroll_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<trihelm_protocol::FleetEnrollRequest>,
) -> Response {
    let started = Instant::now();
    match state.fleet.enroll(&req).await {
        Ok(resp) => {
            crate::server::record_audit(
                &state,
                "fleet-enroll",
                None,
                "fleet.enroll",
                Some(format!("node:{}", resp.node_id)),
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            Json(resp).into_response()
        }
        Err(e) => {
            crate::server::record_audit(
                &state,
                "fleet-enroll",
                None,
                "fleet.enroll",
                None,
                "error",
                Some(&e.to_string()),
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            (
                StatusCode::BAD_REQUEST,
                Json(trihelm_protocol::ApiError::new(
                    "validation_error",
                    e.to_string(),
                )),
            )
                .into_response()
        }
    }
}

/// `GET /api/v1/auth/tokens`, `POST /api/v1/auth/tokens`, `DELETE /api/v1/auth/tokens/{id}`.
pub async fn tokens_list_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let (ctx, _) = match crate::server::require_session_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(e) = crate::auth::AuthService::require_owner(&ctx) {
        return auth_error_response(e);
    }
    match state.auth.list_api_tokens().await {
        Ok(tokens) => Json(json!({"tokens": tokens})).into_response(),
        Err(e) => auth_error_response(e),
    }
}

pub async fn token_create_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<trihelm_protocol::ApiTokenCreateRequest>,
) -> Response {
    let started = Instant::now();
    let (ctx, _) = match crate::server::require_session_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(e) = crate::auth::AuthService::require_owner(&ctx) {
        return auth_error_response(e);
    }
    // Long-lived credentials require fresh TOTP step-up, matching device pairing.
    if !ctx.elevated(now_ms()) {
        return auth_error_response(crate::auth::AuthError::StepUpRequired);
    }
    match state.auth.create_api_token(&req).await {
        Ok(created) => {
            crate::server::record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.token.create",
                Some(format!(
                    "name:{} scopes:{} elevated:{}",
                    created.info.name,
                    created.info.scopes.join(","),
                    created.info.elevated
                )),
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            Json(created).into_response()
        }
        Err(e) => auth_error_response(e),
    }
}

pub async fn token_revoke_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let (ctx, _) = match crate::server::require_session_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(e) = crate::auth::AuthService::require_owner(&ctx) {
        return auth_error_response(e);
    }
    match state.auth.revoke_api_token(&id).await {
        Ok(revoked) => {
            crate::server::record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.token.revoke",
                Some(format!("id:{id}")),
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            Json(json!({"revoked": revoked})).into_response()
        }
        Err(e) => auth_error_response(e),
    }
}
