//! Terminal WebSocket: raw PTY bytes as binary frames, JSON control frames as text.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use trihelm_module_terminal::SessionEvent;
use trihelm_protocol::{ApiError, TerminalControl, TicketPurpose};

use crate::rpc_ws::extract_ws_ticket;
use crate::server::{AppState, auth_error_response};

pub async fn terminal_ws_handler(
    State(state): State<Arc<AppState>>,
    Path(session_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !state.config.terminal.enabled {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(ApiError::new("not_found", "Терминал отключён")),
        )
            .into_response();
    }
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
    let consumed = match state
        .auth
        .consume_ws_ticket(&ticket, TicketPurpose::Terminal, Some(&session_id))
        .await
    {
        Ok(t) => t,
        Err(e) => return auth_error_response(e),
    };
    let cursor = query.get("cursor").and_then(|s| s.parse::<u64>().ok());
    ws.protocols([rpc_protocol])
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| {
            handle_terminal_socket(socket, state, session_id, consumed.device_id, cursor)
        })
        .into_response()
}

async fn handle_terminal_socket(
    socket: WebSocket,
    state: Arc<AppState>,
    session_id: String,
    device_id: String,
    cursor: Option<u64>,
) {
    let attachment = match state.terminal.attach(&session_id, &device_id, cursor) {
        Ok(a) => a,
        Err(_) => {
            let mut socket = socket;
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
    };
    let (mut sender, mut receiver) = socket.split();
    let mut events = attachment.events.resubscribe();
    let mut revoked = state.revoked_tx.subscribe();
    let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut liveness = tokio::time::interval(Duration::from_secs(30));
    liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Replay bytes that were produced before this attach, then a meta frame with the cursor.
    if !attachment.replay.is_empty()
        && sender
            .send(Message::Binary(Bytes::from(attachment.replay.clone())))
            .await
            .is_err()
    {
        state
            .terminal
            .detach(&session_id, &device_id, attachment.epoch);
        return;
    }
    let meta = TerminalControl::Meta {
        seq: attachment.current_seq,
        replay: !attachment.replay.is_empty(),
        stale: attachment.stale,
    };
    if let Ok(text) = serde_json::to_string(&meta)
        && sender.send(Message::Text(text.into())).await.is_err()
    {
        state
            .terminal
            .detach(&session_id, &device_id, attachment.epoch);
        return;
    }
    if attachment.exited {
        let exit = TerminalControl::Exit {
            code: attachment.exit_code.unwrap_or(-1),
        };
        if let Ok(text) = serde_json::to_string(&exit) {
            let _ = sender.send(Message::Text(text.into())).await;
        }
        state
            .terminal
            .detach(&session_id, &device_id, attachment.epoch);
        return;
    }
    let mut next_seq = attachment.current_seq;

    loop {
        tokio::select! {
            ev = events.recv() => {
                match ev {
                    Ok(SessionEvent::Data { seq_start, data }) => {
                        let end = seq_start + data.len() as u64;
                        if end <= next_seq {
                            continue;
                        }
                        let slice: &[u8] = if seq_start < next_seq {
                            &data[(next_seq - seq_start) as usize..]
                        } else {
                            &data
                        };
                        if sender.send(Message::Binary(Bytes::copy_from_slice(slice))).await.is_err() {
                            break;
                        }
                        next_seq = end;
                    }
                    Ok(SessionEvent::Exited { code }) => {
                        let exit = TerminalControl::Exit { code: code.unwrap_or(-1) };
                        if let Ok(text) = serde_json::to_string(&exit) {
                            let _ = sender.send(Message::Text(text.into())).await;
                        }
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // The client will reconnect with the cursor it has acknowledged.
                        let _ = sender.send(Message::Close(None)).await;
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        let _ = attachment.write_input(&bytes);
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(ctrl) = serde_json::from_str::<TerminalControl>(&text) {
                            match ctrl {
                                TerminalControl::Resize { cols, rows } => {
                                    let _ = attachment.resize(cols, rows);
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
    state
        .terminal
        .detach(&session_id, &device_id, attachment.epoch);
}
