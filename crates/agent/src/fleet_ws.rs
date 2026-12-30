//! Hub-side fleet WebSockets: outbound node control endpoint `/api/v1/fleet/node`,
//! node stream routing, and the remote terminal proxy `/api/v1/ws/fleet/terminal/...`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use trihelm_protocol::{
    ApiError, ERR_METHOD_NOT_FOUND, FleetNodeMessage, FleetStreamMessage, RpcError, RpcResponse,
    TerminalControl, TicketPurpose,
};

use crate::rpc_ws::extract_ws_ticket;
use crate::server::{AppState, auth_error_response, bearer};

/// Authenticate the node by its persistent bearer token and upgrade to a control socket.
pub async fn fleet_node_ws_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiError::new("invalid_token", "Нужен Bearer-токен узла")),
        )
            .into_response();
    };
    match state.fleet.authenticate_node(&token).await {
        Ok((node_id, _name)) => ws
            .max_message_size(256 * 1024)
            .on_upgrade(move |socket| handle_node_socket(socket, state, node_id))
            .into_response(),
        Err(e) => (
            StatusCode::UNAUTHORIZED,
            Json(ApiError::new("invalid_token", e.to_string())),
        )
            .into_response(),
    }
}

async fn handle_node_socket(socket: WebSocket, state: Arc<AppState>, node_id: String) {
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let conn_id = match state.fleet.attach(&node_id, out_tx.clone()).await {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(node = %node_id, error = %e, "fleet node attach failed");
            return;
        }
    };
    drop(out_tx);
    let (mut sink, mut stream) = socket.split();
    let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let Ok(msg) = serde_json::from_str::<Value>(&text) else { continue };
                        if let Some(ty) = msg.get("type").and_then(Value::as_str)
                            && ty.starts_with("terminal_")
                        {
                            if let Ok(parsed) = serde_json::from_value::<FleetStreamMessage>(msg) {
                                state.fleet.handle_stream_message(&node_id, parsed);
                            }
                            continue;
                        }
                        if let Some(ty) = msg.get("type").and_then(Value::as_str) {
                            match serde_json::from_value::<FleetNodeMessage>(msg.clone()) {
                                Ok(parsed) => {
                                    if let Err(e) = state.fleet.handle_node_message(&node_id, &parsed).await {
                                        tracing::warn!(node = %node_id, error = %e, "fleet node message failed");
                                    }
                                    if ty == "hello" {
                                        let welcome = json!({
                                            "type": "welcome",
                                            "node_id": node_id,
                                            "hub_version": trihelm_protocol::VERSION,
                                        });
                                        let _ = sink.send(Message::Text(welcome.to_string().into())).await;
                                    }
                                }
                                Err(e) => tracing::warn!(node = %node_id, error = %e, "bad fleet node message"),
                            }
                        } else if msg.get("id").is_some()
                            && (msg.get("result").is_some() || msg.get("error").is_some())
                        {
                            state.fleet.handle_node_response(&node_id, &msg);
                        } else if let Some(id) = msg.get("id").cloned() {
                            // Nodes never drive the hub in v1; reply with a structured error.
                            let resp = RpcResponse::err(
                                id,
                                RpcError::new(ERR_METHOD_NOT_FOUND, "узел не может вызывать методы хаба"),
                            );
                            let text = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                            if sink.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if sink.send(Message::Pong(p)).await.is_err() { break; }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
            outbound = out_rx.recv() => {
                match outbound {
                    Some(text) => {
                        if sink.send(Message::Text(text.into())).await.is_err() { break; }
                    }
                    None => {
                        // Connection entry was removed (revoked or replaced): close gracefully.
                        let _ = sink.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            _ = heartbeat.tick() => {
                if sink.send(Message::Ping(Default::default())).await.is_err() { break; }
            }
        }
    }
    state.fleet.detach(&node_id, conn_id).await;
    tracing::info!(node = %node_id, "fleet node disconnected");
}

/// Authenticate a remote-terminal WebSocket ticket and upgrade to the hub proxy.
/// The ticket is bound to the composite key `fleet:{node_id}:{session_id}`.
pub async fn fleet_terminal_ws_handler(
    State(state): State<Arc<AppState>>,
    Path((node_id, session_id)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some((rpc, ticket)) = extract_ws_ticket(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiError::new("invalid_ticket", "Нет билета WebSocket")),
        )
            .into_response();
    };
    let Some(rpc_protocol) = rpc else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new(
                "bad_subprotocol",
                "Нужен субпротокол trihelm.rpc.v1",
            )),
        )
            .into_response();
    };
    let Some(ticket) = ticket else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiError::new("invalid_ticket", "Нет билета WebSocket")),
        )
            .into_response();
    };
    let ticket_key = format!("fleet:{node_id}:{session_id}");
    let consumed = match state
        .auth
        .consume_ws_ticket(&ticket, TicketPurpose::Terminal, Some(&ticket_key))
        .await
    {
        Ok(t) => t,
        Err(e) => return auth_error_response(e),
    };
    let cursor = query.get("cursor").and_then(|s| s.parse::<u64>().ok());
    ws.protocols([rpc_protocol])
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| {
            handle_fleet_terminal_socket(
                socket,
                state,
                node_id,
                session_id,
                consumed.device_id,
                cursor,
            )
        })
        .into_response()
}

async fn handle_fleet_terminal_socket(
    socket: WebSocket,
    state: Arc<AppState>,
    node_id: String,
    session_id: String,
    device_id: String,
    cursor: Option<u64>,
) {
    let (mut sender, mut receiver) = socket.split();
    // The node binds terminal ownership to `hub:<device_id>` for forwarded RPCs too.
    let remote_device = format!("hub:{device_id}");
    let (stream_id, mut stream_rx) = match state
        .fleet
        .open_terminal_stream(&node_id, &session_id, &remote_device, cursor)
        .await
    {
        Ok(v) => v,
        Err(_) => {
            let _ = sender.send(Message::Close(None)).await;
            return;
        }
    };
    let mut revoked = state.revoked_tx.subscribe();
    let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut liveness = tokio::time::interval(Duration::from_secs(30));
    liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            frame = stream_rx.recv() => {
                match frame {
                    Some(FleetStreamMessage::TerminalOutput { data_b64, .. }) => {
                        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&data_b64) else { break };
                        if sender.send(Message::Binary(Bytes::from(bytes))).await.is_err() { break; }
                    }
                    Some(FleetStreamMessage::TerminalControl { control, .. }) => {
                        if let Ok(text) = serde_json::to_string(&control)
                            && sender.send(Message::Text(text.into())).await.is_err() { break; }
                    }
                    Some(FleetStreamMessage::TerminalClosed { .. })
                    | Some(FleetStreamMessage::TerminalError { .. })
                    | None => {
                        let _ = sender.send(Message::Close(None)).await;
                        break;
                    }
                    Some(_) => {}
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        let msg = FleetStreamMessage::TerminalInput {
                            stream_id,
                            data_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
                        };
                        if state.fleet.send_stream(&node_id, stream_id, &msg).await.is_err() { break; }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(ctrl) = serde_json::from_str::<TerminalControl>(&text) {
                            match ctrl {
                                TerminalControl::Resize { cols, rows } => {
                                    let msg = FleetStreamMessage::TerminalResize { stream_id, cols, rows };
                                    if state.fleet.send_stream(&node_id, stream_id, &msg).await.is_err() { break; }
                                }
                                TerminalControl::Ping => {
                                    if let Ok(t) = serde_json::to_string(&TerminalControl::Pong) {
                                        let _ = sender.send(Message::Text(t.into())).await;
                                    }
                                }
                                _ => {}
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
            rev = revoked.recv() => {
                match rev {
                    Ok(dev) if dev == device_id => {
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
                    let _ = sender.send(Message::Close(None)).await;
                    break;
                }
            }
        }
    }
    state.fleet.close_stream(&node_id, stream_id).await;
}
