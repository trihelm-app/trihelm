//! Control WebSocket client: JSON-RPC 2.0 requests, notifications, reconnect and resubscribe.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use trihelm_protocol::{
    ERR_INVALID_STATE, RPC_SUBPROTOCOL, RpcError, RpcNotification, TICKET_SUBPROTOCOL_PREFIX,
    TicketPurpose,
};

use crate::api::ApiClient;
use crate::error::ClientError;
use crate::session::{Session, reconnect_delay};
use crate::tls::pinned_tls_config;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Connecting,
    Connected,
    Reconnecting { attempt: u32 },
    Closed,
}

enum Cmd {
    Request {
        id: u64,
        method: String,
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    Cancel {
        id: u64,
    },
    Close,
}

type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn ws_connect(api: &ApiClient, ticket: &str) -> Result<Ws, ClientError> {
    let url = api.ws_url("/api/v1/ws");
    let mut req = url
        .into_client_request()
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("{RPC_SUBPROTOCOL}, {TICKET_SUBPROTOCOL_PREFIX}{ticket}")
            .parse()
            .map_err(|e| ClientError::Protocol(format!("header: {e}")))?,
    );
    let tls = pinned_tls_config(api.pin()).map_err(ClientError::Tls)?;
    let connector = Connector::Rustls(Arc::new(tls));
    let connected = tokio::time::timeout(
        Duration::from_secs(8),
        tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector)),
    )
    .await
    .map_err(|_| ClientError::Timeout)?
    .map_err(|e| ClientError::Transport(format!("websocket: {e}")))?;
    Ok(connected.0)
}

/// JSON-RPC control client with automatic reconnect.
pub struct RpcClient {
    cmd_tx: mpsc::Sender<Cmd>,
    notifications: broadcast::Sender<RpcNotification>,
    state: watch::Receiver<ConnectionState>,
    next_id: AtomicU64,
    /// Active subscription topics, replayed automatically after every reconnect.
    topics: Arc<parking_lot::Mutex<HashSet<String>>>,
}

impl RpcClient {
    /// Connect and wait until the first WebSocket connection is established.
    pub async fn connect(session: Arc<Session>) -> Result<Self, ClientError> {
        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let (notifications, _) = broadcast::channel(512);
        let (state_tx, state_rx) = watch::channel(ConnectionState::Connecting);
        let (ready_tx, ready_rx) = oneshot::channel();
        let topics: Arc<parking_lot::Mutex<HashSet<String>>> =
            Arc::new(parking_lot::Mutex::new(HashSet::new()));
        tokio::spawn(run_loop(
            session,
            cmd_rx,
            notifications.clone(),
            state_tx,
            Some(ready_tx),
            topics.clone(),
        ));
        match timeout(Duration::from_secs(10), ready_rx).await {
            Ok(Ok(Ok(()))) => Ok(Self {
                cmd_tx,
                notifications,
                state: state_rx,
                next_id: AtomicU64::new(1),
                topics,
            }),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(ClientError::Disconnected),
            Err(_) => Err(ClientError::Timeout),
        }
    }

    pub fn notifications(&self) -> broadcast::Receiver<RpcNotification> {
        self.notifications.subscribe()
    }

    pub fn state(&self) -> watch::Receiver<ConnectionState> {
        self.state.clone()
    }

    pub fn current_state(&self) -> ConnectionState {
        self.state.borrow().clone()
    }

    /// Send a JSON-RPC request and wait for the response.
    pub async fn request(&self, method: &str, params: Value) -> Result<Value, ClientError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::Request {
                id,
                method: method.to_string(),
                params,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ClientError::Disconnected)?;
        match timeout(Duration::from_secs(20), reply_rx).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err(e))) => Err(ClientError::Rpc(e)),
            Ok(Err(_)) => Err(ClientError::Disconnected),
            Err(_) => {
                // Drop the pending waiter so a slow/stalled request doesn't leak in the map.
                let _ = self.cmd_tx.send(Cmd::Cancel { id }).await;
                Err(ClientError::Timeout)
            }
        }
    }

    /// Subscribe to event topics (`monitor`, `terminal`, `audit`). Survives reconnects.
    pub async fn subscribe(&self, topics: &[&str]) -> Result<Value, ClientError> {
        {
            let mut set = self.topics.lock();
            for t in topics {
                set.insert((*t).to_string());
            }
        }
        let res = self
            .request("core.subscribe", json!({ "topics": topics }))
            .await;
        if res.is_err() {
            let mut set = self.topics.lock();
            for t in topics {
                set.remove(*t);
            }
        }
        res
    }

    pub async fn unsubscribe(&self, topics: &[&str]) -> Result<Value, ClientError> {
        let res = self
            .request("core.unsubscribe", json!({ "topics": topics }))
            .await;
        if res.is_ok() {
            let mut set = self.topics.lock();
            for t in topics {
                set.remove(*t);
            }
        }
        res
    }

    pub async fn shutdown(&self) {
        let _ = self.cmd_tx.send(Cmd::Close).await;
    }
}

async fn send_json(ws: &mut Ws, value: &Value) -> Result<(), ()> {
    let text = serde_json::to_string(value).map_err(|_| ())?;
    ws.send(Message::Text(text.into())).await.map_err(|_| ())
}

fn subscribe_frame(topics: &HashSet<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": 0, "method": "core.subscribe", "params": {"topics": topics.iter().cloned().collect::<Vec<_>>()}})
}

async fn run_loop(
    session: Arc<Session>,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    notifications: broadcast::Sender<RpcNotification>,
    state_tx: watch::Sender<ConnectionState>,
    mut ready_tx: Option<oneshot::Sender<Result<(), ClientError>>>,
    topics: Arc<parking_lot::Mutex<HashSet<String>>>,
) {
    let mut attempt = 0u32;
    let mut closing = false;
    loop {
        if closing {
            state_tx.send_replace(ConnectionState::Closed);
            return;
        }
        let ticket = match session.ws_ticket(TicketPurpose::Rpc, None).await {
            Ok(t) => t.ticket,
            Err(e) => {
                if e.is_unauthorized() {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(e));
                    } else {
                        // The device was revoked or the refresh token expired: tell the
                        // worker so it can tear the session down instead of reconnecting forever.
                        let _ = notifications.send(RpcNotification::new(
                            "core.revoked",
                            json!({"reason": "unauthorized"}),
                        ));
                    }
                    state_tx.send_replace(ConnectionState::Closed);
                    return;
                }
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(e));
                    state_tx.send_replace(ConnectionState::Closed);
                    return;
                }
                state_tx.send_replace(ConnectionState::Reconnecting { attempt });
                if wait_backoff(reconnect_delay(attempt), &mut cmd_rx).await {
                    closing = true;
                }
                attempt = attempt.saturating_add(1);
                continue;
            }
        };
        let mut ws = match ws_connect(&session.api, &ticket).await {
            Ok(ws) => ws,
            Err(e) => {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(e));
                    state_tx.send_replace(ConnectionState::Closed);
                    return;
                }
                state_tx.send_replace(ConnectionState::Reconnecting { attempt });
                if wait_backoff(reconnect_delay(attempt), &mut cmd_rx).await {
                    closing = true;
                }
                attempt = attempt.saturating_add(1);
                continue;
            }
        };

        attempt = 0;
        state_tx.send_replace(ConnectionState::Connected);
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Ok(()));
        }
        let active_topics = topics.lock().clone();
        if !active_topics.is_empty() {
            let _ = send_json(&mut ws, &subscribe_frame(&active_topics)).await;
        }
        let mut pending: HashMap<u64, oneshot::Sender<Result<Value, RpcError>>> = HashMap::new();
        let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_rx = tokio::time::Instant::now();

        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(Cmd::Request { id, method, params, reply }) => {
                            pending.insert(id, reply);
                            let frame = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
                            if send_json(&mut ws, &frame).await.is_err() {
                                if let Some(tx) = pending.remove(&id) {
                                    let _ = tx.send(Err(RpcError::new(ERR_INVALID_STATE, "соединение потеряно")));
                                }
                                break;
                            }
                        }
                        Some(Cmd::Cancel { id }) => {
                            pending.remove(&id);
                        }
                        Some(Cmd::Close) | None => {
                            let _ = ws.close(None).await;
                            closing = true;
                            break;
                        }
                    }
                }
                msg = ws.next() => {
                    match msg {
                        Some(Ok(Message::Text(text))) => {
                            last_rx = tokio::time::Instant::now();
                            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                                if let Some(id) = v.get("id").and_then(|x| x.as_u64()) {
                                    if let Some(tx) = pending.remove(&id) {
                                        if let Some(err) = v.get("error") {
                                            let e = RpcError {
                                                code: err.get("code").and_then(|c| c.as_i64()).unwrap_or(-32603) as i32,
                                                message: err.get("message").and_then(|m| m.as_str()).unwrap_or("RPC error").to_string(),
                                                data: err.get("data").cloned(),
                                            };
                                            let _ = tx.send(Err(e));
                                        } else {
                                            let _ = tx.send(Ok(v.get("result").cloned().unwrap_or(Value::Null)));
                                        }
                                    }
                                } else if let Ok(note) = serde_json::from_value::<RpcNotification>(v) {
                                    let _ = notifications.send(note);
                                }
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            last_rx = tokio::time::Instant::now();
                            if ws.send(Message::Pong(p)).await.is_err() { break; }
                        }
                        Some(Ok(Message::Pong(_))) => {
                            last_rx = tokio::time::Instant::now();
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(_)) => break,
                        _ => { last_rx = tokio::time::Instant::now(); }
                    }
                }
                _ = heartbeat.tick() => {
                    if last_rx.elapsed() > Duration::from_secs(45) {
                        let _ = ws.close(None).await;
                        break;
                    }
                    if ws.send(Message::Ping(Bytes::new())).await.is_err() { break; }
                }
            }
        }
        for (_, tx) in pending.drain() {
            let _ = tx.send(Err(RpcError::new(ERR_INVALID_STATE, "соединение потеряно")));
        }
        if closing {
            state_tx.send_replace(ConnectionState::Closed);
            return;
        }
        state_tx.send_replace(ConnectionState::Reconnecting { attempt });
        // Wait a bit before reconnecting, but still react to Close commands.
        if wait_backoff(reconnect_delay(attempt), &mut cmd_rx).await {
            closing = true;
        }
        attempt = attempt.saturating_add(1);
    }
}

/// Sleep for the reconnect backoff without dropping queued requests; requests fail fast
/// with Disconnected, Close wakes the loop immediately.
async fn wait_backoff(delay: Duration, cmd_rx: &mut mpsc::Receiver<Cmd>) -> bool {
    let deadline = tokio::time::Instant::now() + delay;
    loop {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return false,
            cmd = cmd_rx.recv() => match cmd {
                Some(Cmd::Request { reply, .. }) => {
                    let _ = reply.send(Err(RpcError::new(ERR_INVALID_STATE, "соединение потеряно")));
                }
                Some(Cmd::Cancel { .. }) => {}
                Some(Cmd::Close) | None => return true,
            }
        }
    }
}
