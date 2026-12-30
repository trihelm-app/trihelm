//! Control WebSocket: JSON-RPC 2.0 over a one-time ticket.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use trihelm_core::{CallContext, summarize_params};
use trihelm_protocol::{
    ApiError, LEGACY_RPC_SUBPROTOCOL, LEGACY_TICKET_SUBPROTOCOL_PREFIX, RPC_SUBPROTOCOL, RpcError,
    RpcNotification, RpcRequest, RpcResponse, SubscribeParams, TICKET_SUBPROTOCOL_PREFIX,
    TicketPurpose, now_ms,
};

use crate::auth::role_permissions;
use crate::rpc_dispatch::{execute_rpc, hub_local_method_audited};
use crate::server::{AppState, auth_error_response, record_audit};

const ALLOWED_TOPICS: &[&str] = &["monitor", "terminal", "audit"];

/// Extract the selected RPC subprotocol and one-time ticket from `Sec-WebSocket-Protocol`.
/// Legacy pre-rename names (`panel.rpc.v1`, `panel.ticket.*`) are accepted during migration.
pub fn extract_ws_ticket(headers: &HeaderMap) -> Option<(Option<&'static str>, Option<String>)> {
    let raw = headers.get("sec-websocket-protocol")?.to_str().ok()?;
    let mut rpc: Option<&'static str> = None;
    let mut ticket = None;
    for part in raw.split(',') {
        let p = part.trim();
        if p == RPC_SUBPROTOCOL {
            rpc = Some(RPC_SUBPROTOCOL);
        } else if p == LEGACY_RPC_SUBPROTOCOL {
            rpc = rpc.or(Some(LEGACY_RPC_SUBPROTOCOL));
        } else if let Some(t) = p
            .strip_prefix(TICKET_SUBPROTOCOL_PREFIX)
            .or_else(|| p.strip_prefix(LEGACY_TICKET_SUBPROTOCOL_PREFIX))
        {
            ticket = Some(t.to_string());
        }
    }
    Some((rpc, ticket))
}

/// Axum handler for `GET /api/v1/ws`.
pub async fn rpc_ws_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some((rpc, ticket)) = extract_ws_ticket(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(ApiError::new("invalid_ticket", "Нет билета WebSocket")),
        )
            .into_response();
    };
    let Some(rpc_protocol) = rpc else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(ApiError::new(
                "bad_subprotocol",
                "Нужен субпротокол trihelm.rpc.v1",
            )),
        )
            .into_response();
    };
    let Some(ticket) = ticket else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(ApiError::new("invalid_ticket", "Нет билета WebSocket")),
        )
            .into_response();
    };
    match state
        .auth
        .consume_ws_ticket(&ticket, TicketPurpose::Rpc, None)
        .await
    {
        Ok(t) => ws
            .protocols([rpc_protocol])
            .max_message_size(64 * 1024)
            .on_upgrade(move |socket| handle_rpc_socket(socket, state, t))
            .into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn handle_rpc_socket(socket: WebSocket, state: Arc<AppState>, ticket: crate::auth::WsTicket) {
    let device_id = ticket.device_id.clone();
    let (mut sender, mut receiver) = socket.split();
    let mut events = state.events.subscribe();
    let mut revoked = state.revoked_tx.subscribe();
    let mut subscriptions: HashSet<String> = HashSet::new();
    let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut liveness = tokio::time::interval(Duration::from_secs(30));
    liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let parsed: Result<RpcRequest, _> = serde_json::from_str(&text);
                        match parsed {
                            Ok(req) => {
                                let id = req.id.clone();
                                let method = req.method.clone();
                                let params = req.params.clone().unwrap_or(Value::Null);
                                let started = std::time::Instant::now();
                                let result = dispatch(&state, &ticket, &mut subscriptions, &method, params.clone()).await;
                                let elapsed = started.elapsed().as_millis() as u64;
                                // Audit mutating module methods (and any method that opts in)
                                // plus hub-local mutations and fleet calls (token creation,
                                // remote forwarding).
                                let audit_method = method.starts_with("fleet.")
                                    || hub_local_method_audited(&method)
                                    || state.registry.meta(&method).is_some_and(|meta| meta.audit);
                                if audit_method {
                                        let summary = summarize_params(&method, &params);
                                        match &result {
                                            Ok(_) => record_audit(&state, &ticket.user.username, Some(&device_id), &method, summary, "ok", None, elapsed, None).await,
                                            Err(e) => record_audit(&state, &ticket.user.username, Some(&device_id), &method, summary, "error", Some(&e.message), elapsed, None).await,
                                        }
                                    }
                                if let Some(id) = id {
                                    let resp = match result {
                                        Ok(v) => RpcResponse::ok(id, v),
                                        Err(e) => RpcResponse::err(id, e),
                                    };
                                    let text = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                                    if sender.send(Message::Text(text.into())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                let resp = RpcResponse::err(Value::Null, RpcError::new(trihelm_protocol::ERR_PARSE, format!("Некорректный JSON: {e}")));
                                if sender.send(Message::Text(serde_json::to_string(&resp).unwrap_or_default().into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if sender.send(Message::Pong(p)).await.is_err() { break; }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
            ev = events.recv() => {
                match ev {
                    Ok(ev) => {
                        if subscriptions.contains(&ev.topic) {
                            let note = RpcNotification::new(ev.method, ev.payload);
                            if let Ok(text) = serde_json::to_string(&note)
                                && sender.send(Message::Text(text.into())).await.is_err() { break; }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // Slow consumer: tell the client to resync by closing.
                        let note = RpcNotification::new("core.resync_required", json!({"reason": "slow_consumer"}));
                        if let Ok(text) = serde_json::to_string(&note) {
                            let _ = sender.send(Message::Text(text.into())).await;
                        }
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            rev = revoked.recv() => {
                match rev {
                    Ok(dev) if dev == device_id => {
                        let note = RpcNotification::new("core.revoked", json!({"reason": "device_revoked"}));
                        if let Ok(text) = serde_json::to_string(&note) {
                            let _ = sender.send(Message::Text(text.into())).await;
                        }
                        let _ = sender.send(Message::Close(None)).await;
                        break;
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if !state.auth.device_active(&device_id).await {
                            let _ = sender.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {}
                }
            }
            _ = heartbeat.tick() => {
                if sender.send(Message::Ping(Bytes::new())).await.is_err() { break; }
            }
            _ = liveness.tick() => {
                if !state.auth.device_active(&device_id).await {
                    let note = RpcNotification::new("core.revoked", json!({"reason": "device_revoked"}));
                    if let Ok(text) = serde_json::to_string(&note) {
                        let _ = sender.send(Message::Text(text.into())).await;
                    }
                    let _ = sender.send(Message::Close(None)).await;
                    break;
                }
            }
        }
    }
}

async fn dispatch(
    state: &Arc<AppState>,
    ticket: &crate::auth::WsTicket,
    subs: &mut HashSet<String>,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let device_id = ticket.device_id.clone();
    if !state.auth.device_active(&device_id).await {
        return Err(RpcError::new(
            trihelm_protocol::ERR_UNAUTHORIZED,
            "Устройство отозвано",
        ));
    }
    match method {
        "core.subscribe" => {
            let p: SubscribeParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let mut subscribed = Vec::new();
            for t in p.topics {
                if ALLOWED_TOPICS.contains(&t.as_str()) {
                    subs.insert(t.clone());
                    subscribed.push(t);
                }
            }
            Ok(json!({"subscribed": subscribed}))
        }
        "core.unsubscribe" => {
            let p: SubscribeParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            for t in &p.topics {
                subs.remove(t);
            }
            Ok(json!({"unsubscribed": p.topics}))
        }
        _ => {
            let elevated_until = state.auth.device_elevation(&device_id).await;
            let ctx = CallContext {
                user: ticket.user.clone(),
                device_id: Some(device_id),
                elevated_until,
                now_ms: now_ms(),
                permissions: role_permissions(&ticket.user.role)
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                project_scopes: Vec::new(),
            };
            execute_rpc(state, &ctx, method, params).await
        }
    }
}
