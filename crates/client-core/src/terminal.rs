//! Terminal WebSocket client with cursor-based resume and automatic reconnect.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{broadcast, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use trihelm_protocol::{
    RPC_SUBPROTOCOL, TICKET_SUBPROTOCOL_PREFIX, TerminalControl, TicketPurpose,
};

use crate::error::ClientError;
use crate::session::{Session, reconnect_delay};
use crate::tls::pinned_tls_config;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TermEvent {
    /// Raw terminal output bytes.
    Output(Vec<u8>),
    /// Cursor marker after attach/replay.
    Meta { seq: u64, replay: bool, stale: bool },
    /// Process exit code.
    Exit(i32),
    /// Connection lost; client is reconnecting automatically.
    Reconnecting { attempt: u32 },
    /// Session ended (closed or TTL expired).
    Closed,
}

enum TermCmd {
    Input(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

fn ticket_session_id(session_id: &str, node_id: Option<&str>) -> String {
    match node_id {
        Some(node) => format!("fleet:{node}:{session_id}"),
        None => session_id.to_string(),
    }
}

fn terminal_ws_path(session_id: &str, node_id: Option<&str>, cursor: Option<u64>) -> String {
    let base = match node_id {
        Some(node) => format!("/api/v1/ws/fleet/terminal/{node}/{session_id}"),
        None => format!("/api/v1/ws/terminal/{session_id}"),
    };
    match cursor {
        Some(c) => format!("{base}?cursor={c}"),
        None => base,
    }
}

async fn ws_connect_terminal(
    session: &Session,
    session_id: &str,
    ticket: &str,
    cursor: Option<u64>,
    node_id: Option<&str>,
) -> Result<Ws, ClientError> {
    let path = terminal_ws_path(session_id, node_id, cursor);
    let url = session.api.ws_url(&path);
    let mut req = url
        .into_client_request()
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("{RPC_SUBPROTOCOL}, {TICKET_SUBPROTOCOL_PREFIX}{ticket}")
            .parse()
            .map_err(|e| ClientError::Protocol(format!("header: {e}")))?,
    );
    let tls = pinned_tls_config(session.api.pin()).map_err(ClientError::Tls)?;
    let connector = Connector::Rustls(Arc::new(tls));
    let connected = tokio::time::timeout(
        Duration::from_secs(8),
        tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector)),
    )
    .await
    .map_err(|_| ClientError::Timeout)?
    .map_err(|e| ClientError::Transport(format!("terminal websocket: {e}")))?;
    Ok(connected.0)
}

/// Live terminal connection. Created via [`TerminalClient::connect`].
pub struct TerminalClient {
    cmd_tx: mpsc::Sender<TermCmd>,
    events: broadcast::Sender<TermEvent>,
    connected: Arc<AtomicBool>,
    /// Receiver subscribed before the reader task starts, so early frames (Meta/replay) are never lost.
    initial: parking_lot::Mutex<Option<broadcast::Receiver<TermEvent>>>,
}

impl TerminalClient {
    /// Connect to an existing local terminal session. `cursor` is the next byte offset
    /// the caller already has.
    pub async fn connect(
        session: Arc<Session>,
        session_id: String,
        cursor: Option<u64>,
    ) -> Result<Self, ClientError> {
        Self::connect_node(session, session_id, cursor, None).await
    }

    /// Connect to a terminal session on `node_id` through the fleet hub, or locally when
    /// `node_id` is `None`. Tickets and WebSocket paths are bound to that target.
    pub async fn connect_node(
        session: Arc<Session>,
        session_id: String,
        cursor: Option<u64>,
        node_id: Option<String>,
    ) -> Result<Self, ClientError> {
        // Establish the first connection before returning so immediate input works.
        let ticket_key = ticket_session_id(&session_id, node_id.as_deref());
        let ticket = session
            .ws_ticket(TicketPurpose::Terminal, Some(&ticket_key))
            .await?;
        let ws = ws_connect_terminal(
            &session,
            &session_id,
            &ticket.ticket,
            cursor,
            node_id.as_deref(),
        )
        .await?;
        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let (events, _) = broadcast::channel(1024);
        let initial = events.subscribe();
        let connected = Arc::new(AtomicBool::new(true));
        tokio::spawn(run_terminal(
            session,
            session_id,
            node_id,
            ws,
            cursor,
            cmd_rx,
            events.clone(),
            connected.clone(),
        ));
        Ok(Self {
            cmd_tx,
            events,
            connected,
            initial: parking_lot::Mutex::new(Some(initial)),
        })
    }

    /// Event stream for this terminal. The first call returns the receiver that was
    /// subscribed before the connection task started, so no early frame is missed.
    pub fn events(&self) -> broadcast::Receiver<TermEvent> {
        self.initial
            .lock()
            .take()
            .unwrap_or_else(|| self.events.subscribe())
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// Send terminal input. Returns false when disconnected or when the command queue is full.
    /// Input larger than one safe WebSocket frame (server cap is 64 KiB) is split into chunks.
    pub fn send_input(&self, data: Vec<u8>) -> bool {
        if data.is_empty() || !self.is_connected() {
            return false;
        }
        const CHUNK: usize = 16 * 1024;
        let chunks: Vec<&[u8]> = data.chunks(CHUNK).collect();
        if self.cmd_tx.capacity() < chunks.len() {
            return false;
        }
        for chunk in chunks {
            if self
                .cmd_tx
                .try_send(TermCmd::Input(chunk.to_vec()))
                .is_err()
            {
                return false;
            }
        }
        true
    }

    pub fn resize(&self, cols: u16, rows: u16) -> bool {
        if !self.is_connected() {
            return false;
        }
        self.cmd_tx.try_send(TermCmd::Resize { cols, rows }).is_ok()
    }

    pub async fn close(&self) {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.cmd_tx.send(TermCmd::Close).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_terminal(
    session: Arc<Session>,
    session_id: String,
    node_id: Option<String>,
    mut ws: Ws,
    mut cursor: Option<u64>,
    mut cmd_rx: mpsc::Receiver<TermCmd>,
    events: broadcast::Sender<TermEvent>,
    connected: Arc<AtomicBool>,
) {
    let mut attempt = 0u32;
    let mut closing = false;
    'outer: loop {
        let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_rx = tokio::time::Instant::now();
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(TermCmd::Input(data)) => {
                            if ws.send(Message::Binary(Bytes::from(data))).await.is_err() { break; }
                        }
                        Some(TermCmd::Resize { cols, rows }) => {
                            let frame = serde_json::to_string(&TerminalControl::Resize { cols, rows }).unwrap_or_default();
                            if ws.send(Message::Text(frame.into())).await.is_err() { break; }
                        }
                        Some(TermCmd::Close) | None => {
                            let _ = ws.close(None).await;
                            break 'outer;
                        }
                    }
                }
                msg = ws.next() => {
                    match msg {
                        Some(Ok(Message::Binary(data))) => {
                            last_rx = tokio::time::Instant::now();
                            let data = data.to_vec();
                            if let Some(c) = cursor.as_mut() { *c = c.saturating_add(data.len() as u64); }
                            let _ = events.send(TermEvent::Output(data));
                        }
                        Some(Ok(Message::Text(text))) => {
                            last_rx = tokio::time::Instant::now();
                            if let Ok(ctrl) = serde_json::from_str::<TerminalControl>(&text) {
                                match ctrl {
                                    TerminalControl::Meta { seq, replay, stale } => {
                                        cursor = Some(seq);
                                        let _ = events.send(TermEvent::Meta { seq, replay, stale });
                                    }
                                    TerminalControl::Exit { code } => {
                                        let _ = events.send(TermEvent::Exit(code));
                                        break 'outer;
                                    }
                                    TerminalControl::Ping => {
                                        let _ = ws.send(Message::Text(serde_json::to_string(&TerminalControl::Pong).unwrap_or_default().into())).await;
                                    }
                                    _ => {}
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
        connected.store(false, Ordering::SeqCst);
        if closing {
            break;
        }
        // Connection lost: reconnect with cursor until the session expires.
        loop {
            let _ = events.send(TermEvent::Reconnecting { attempt });
            let delay = reconnect_delay(attempt);
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(TermCmd::Close) | None => { closing = true; break; }
                        Some(TermCmd::Input(_)) | Some(TermCmd::Resize { .. }) => { /* dropped while disconnected */ }
                    }
                }
            }
            if closing {
                break;
            }
            let ticket_key = ticket_session_id(&session_id, node_id.as_deref());
            let ticket = match session
                .ws_ticket(TicketPurpose::Terminal, Some(&ticket_key))
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    // Auth/session errors are terminal; transport/5xx errors are retried.
                    if matches!(e.status(), Some(401 | 403 | 404 | 410)) {
                        closing = true;
                        break;
                    }
                    attempt = attempt.saturating_add(1);
                    if attempt >= 10 {
                        closing = true;
                        break;
                    }
                    continue;
                }
            };
            match ws_connect_terminal(
                &session,
                &session_id,
                &ticket.ticket,
                cursor,
                node_id.as_deref(),
            )
            .await
            {
                Ok(new_ws) => {
                    ws = new_ws;
                    connected.store(true, Ordering::SeqCst);
                    attempt = 0;
                    continue 'outer;
                }
                Err(_) => {
                    attempt = attempt.saturating_add(1);
                    if attempt >= 10 {
                        closing = true;
                        break;
                    }
                }
            }
        }
        if closing {
            break;
        }
    }
    connected.store(false, Ordering::SeqCst);
    let _ = events.send(TermEvent::Closed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_terminal_ticket_and_path_are_scoped_to_node() {
        assert_eq!(ticket_session_id("s1", None), "s1");
        assert_eq!(ticket_session_id("s1", Some("node_a")), "fleet:node_a:s1");
        assert_eq!(
            terminal_ws_path("s1", None, Some(5)),
            "/api/v1/ws/terminal/s1?cursor=5"
        );
        assert_eq!(
            terminal_ws_path("s1", Some("node_a"), Some(5)),
            "/api/v1/ws/fleet/terminal/node_a/s1?cursor=5"
        );
        assert_eq!(
            terminal_ws_path("s1", Some("node_a"), None),
            "/api/v1/ws/fleet/terminal/node_a/s1"
        );
    }
}
