//! Fleet hub: enrollment, node registry and request/response forwarding over outbound
//! node WebSockets. A hub is also a normal agent, so it manages local + remote servers.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::sync::{mpsc, oneshot};
use trihelm_protocol::{
    Capabilities, FLEET_JOIN_TOKEN_PREFIX, FLEET_NODE_TOKEN_PREFIX, FleetEnrollRequest,
    FleetEnrollResponse, FleetHealthPoint, FleetJoinTokenCreated, FleetNodeHistoryResponse,
    FleetNodeInfo, FleetNodeMessage, FleetStreamMessage, ModuleSummary, RpcError, now_ms,
};

use crate::auth::AuthError;
use crate::crypto::{MasterKey, random_token};

/// Health points older than this are pruned on insert (30 days at 1 sample/minute).
const HEALTH_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const HEALTH_HISTORY_MAX_POINTS: usize = 2000;

/// Fleet hub errors mapped onto RPC errors by the dispatcher.
#[derive(Debug, thiserror::Error)]
pub enum FleetError {
    #[error("узел не найден: {0}")]
    NotFound(String),
    #[error("узел не в сети: {0}")]
    Offline(String),
    #[error("таймаут ответа узла: {0}")]
    Timeout(String),
    #[error("ошибка RPC узла: {0}")]
    Rpc(RpcError),
    #[error("некорректные данные: {0}")]
    Validation(String),
    #[error("внутренняя ошибка: {0}")]
    Internal(String),
}

impl From<sqlx::Error> for FleetError {
    fn from(e: sqlx::Error) -> Self {
        Self::Internal(format!("database: {e}"))
    }
}

impl From<AuthError> for FleetError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Validation(m) => Self::Validation(m),
            other => Self::Internal(other.to_string()),
        }
    }
}

struct NodeConn {
    conn_id: u64,
    out_tx: mpsc::UnboundedSender<String>,
}

type PendingReply = oneshot::Sender<Result<Value, RpcError>>;
type PendingCall = (String, PendingReply);

struct StreamEntry {
    node_id: String,
    tx: mpsc::UnboundedSender<FleetStreamMessage>,
}

/// Caller attributes forwarded from the hub to a remote node RPC.
pub struct FleetCaller<'a> {
    pub elevated: bool,
    pub device_id: Option<&'a str>,
    pub project_scopes: &'a [String],
}

pub struct FleetHub {
    pool: SqlitePool,
    master: Arc<MasterKey>,
    connections: RwLock<HashMap<String, NodeConn>>,
    /// Pending forwarded calls keyed by hub request id, with the owning node id so one
    /// node can never answer another node's pending call.
    pending: Mutex<HashMap<u64, PendingCall>>,
    /// Live multiplexed streams (remote terminals) keyed by hub stream id.
    streams: Mutex<HashMap<u64, StreamEntry>>,
    next_id: AtomicU64,
    next_conn_id: AtomicU64,
    next_stream_id: AtomicU64,
}

impl FleetHub {
    pub fn new(pool: SqlitePool, master: Arc<MasterKey>) -> Self {
        Self {
            pool,
            master,
            connections: RwLock::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            next_conn_id: AtomicU64::new(1),
            next_stream_id: AtomicU64::new(1),
        }
    }

    /// Resolve an online node's outbound frame channel, distinguishing unknown/revoked
    /// nodes from known-but-offline nodes.
    async fn connection_tx(
        &self,
        node_id: &str,
    ) -> Result<mpsc::UnboundedSender<String>, FleetError> {
        let out_tx = {
            let conns = self.connections.read();
            conns.get(node_id).map(|c| c.out_tx.clone())
        };
        if let Some(out_tx) = out_tx {
            return Ok(out_tx);
        }
        let exists = sqlx::query_as::<_, (String,)>(
            "SELECT id FROM fleet_nodes WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;
        if exists.is_some() {
            Err(FleetError::Offline(node_id.to_string()))
        } else {
            Err(FleetError::NotFound(node_id.to_string()))
        }
    }

    fn drop_node_streams(&self, node_id: &str) {
        self.streams
            .lock()
            .retain(|_, entry| entry.node_id != node_id);
    }

    /// Create a one-time join token (default 1 hour, max 24 hours).
    pub async fn create_join_token(
        &self,
        expires_in_s: Option<u64>,
    ) -> Result<FleetJoinTokenCreated, FleetError> {
        let ttl = expires_in_s.unwrap_or(3600);
        if !(60..=86_400).contains(&ttl) {
            return Err(FleetError::Validation(
                "срок жизни join-токена должен быть от 60 до 86400 секунд".into(),
            ));
        }
        let now = now_ms();
        let token = format!("{FLEET_JOIN_TOKEN_PREFIX}{}", random_token(24));
        let hmac = self.master.hash_secret("fleet_join", &token);
        let expires_at = now.saturating_add(ttl * 1000);
        sqlx::query(
            "INSERT INTO fleet_join_tokens (token_hmac, created_at, expires_at) VALUES (?, ?, ?)",
        )
        .bind(&hmac)
        .bind(now as i64)
        .bind(expires_at as i64)
        .execute(&self.pool)
        .await?;
        Ok(FleetJoinTokenCreated { token, expires_at })
    }

    /// Exchange a one-time join token for a persistent node credential.
    pub async fn enroll(
        &self,
        req: &FleetEnrollRequest,
    ) -> Result<FleetEnrollResponse, FleetError> {
        if !req.join_token.starts_with(FLEET_JOIN_TOKEN_PREFIX) {
            return Err(FleetError::Validation("некорректный join-токен".into()));
        }
        let name: String = req
            .name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let name = if name.is_empty() {
            "node".to_string()
        } else {
            name
        };
        let now = now_ms();
        let join_hmac = self.master.hash_secret("fleet_join", &req.join_token);
        let mut tx = self.pool.begin().await?;
        let consumed = sqlx::query(
            "UPDATE fleet_join_tokens SET used_at = ? \
             WHERE token_hmac = ? AND used_at IS NULL AND expires_at > ?",
        )
        .bind(now as i64)
        .bind(&join_hmac)
        .bind(now as i64)
        .execute(&mut *tx)
        .await?;
        if consumed.rows_affected() != 1 {
            return Err(FleetError::Validation(
                "join-токен недействителен, использован или просрочен".into(),
            ));
        }
        let node_id = format!("node_{}", random_token(9));
        let node_token = format!("{FLEET_NODE_TOKEN_PREFIX}{}", random_token(32));
        let node_hmac = self.master.hash_secret("fleet_node", &node_token);
        let caps = serde_json::to_string(&req.capabilities)
            .map_err(|e| FleetError::Internal(e.to_string()))?;
        let modules =
            serde_json::to_string(&req.modules).map_err(|e| FleetError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO fleet_nodes \
             (id, name, token_hmac, created_at, last_seen_at, version, protocol, capabilities, modules) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&node_id)
        .bind(&name)
        .bind(&node_hmac)
        .bind(now as i64)
        .bind(now as i64)
        .bind(&req.version)
        .bind(i64::from(req.protocol))
        .bind(&caps)
        .bind(&modules)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(FleetEnrollResponse {
            node_id,
            node_token,
        })
    }

    /// Verify a node credential for WebSocket attachment. Returns `(node_id, name)`.
    pub async fn authenticate_node(
        &self,
        node_token: &str,
    ) -> Result<(String, String), FleetError> {
        if !node_token.starts_with(FLEET_NODE_TOKEN_PREFIX) {
            return Err(FleetError::Validation("некорректный токен узла".into()));
        }
        let hmac = self.master.hash_secret("fleet_node", node_token);
        let row = sqlx::query_as::<_, (String, String)>(
            "SELECT id, name FROM fleet_nodes WHERE token_hmac = ? AND revoked_at IS NULL",
        )
        .bind(&hmac)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| FleetError::Validation("узел не найден или отозван".into()))?;
        Ok(row)
    }

    /// Register a live node connection; returns a connection id for safe detach.
    pub async fn attach(
        &self,
        node_id: &str,
        out_tx: mpsc::UnboundedSender<String>,
    ) -> Result<u64, FleetError> {
        let exists = sqlx::query_as::<_, (String,)>(
            "SELECT id FROM fleet_nodes WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;
        if exists.is_none() {
            return Err(FleetError::NotFound(node_id.to_string()));
        }
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::SeqCst);
        self.connections
            .write()
            .insert(node_id.to_string(), NodeConn { conn_id, out_tx });
        let now = now_ms();
        sqlx::query("UPDATE fleet_nodes SET last_seen_at = ? WHERE id = ?")
            .bind(now as i64)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        let _ = self
            .record_health_point(node_id, &FleetHealthPoint::transition(now, true))
            .await;
        Ok(conn_id)
    }

    pub async fn detach(&self, node_id: &str, conn_id: u64) {
        let removed = {
            let mut conns = self.connections.write();
            if conns.get(node_id).is_some_and(|c| c.conn_id == conn_id) {
                conns.remove(node_id);
                true
            } else {
                false
            }
        };
        if removed {
            self.drop_node_streams(node_id);
            let _ = self
                .record_health_point(node_id, &FleetHealthPoint::transition(now_ms(), false))
                .await;
        }
    }

    /// Apply a hello/heartbeat message from a connected node.
    pub async fn handle_node_message(
        &self,
        node_id: &str,
        msg: &FleetNodeMessage,
    ) -> Result<(), FleetError> {
        let now = now_ms();
        match msg {
            FleetNodeMessage::Hello {
                name,
                version,
                protocol,
                modules,
                capabilities,
            } => {
                let name: String = name
                    .trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(64)
                    .collect();
                let caps = serde_json::to_string(capabilities)
                    .map_err(|e| FleetError::Internal(e.to_string()))?;
                let mods = serde_json::to_string(modules)
                    .map_err(|e| FleetError::Internal(e.to_string()))?;
                sqlx::query(
                    "UPDATE fleet_nodes SET name = ?, version = ?, protocol = ?, \
                     capabilities = ?, modules = ?, last_seen_at = ? \
                     WHERE id = ? AND revoked_at IS NULL",
                )
                .bind(if name.is_empty() {
                    "node".to_string()
                } else {
                    name
                })
                .bind(version)
                .bind(i64::from(*protocol))
                .bind(&caps)
                .bind(&mods)
                .bind(now as i64)
                .bind(node_id)
                .execute(&self.pool)
                .await?;
            }
            FleetNodeMessage::Heartbeat { .. } | FleetNodeMessage::Welcome { .. } => {
                sqlx::query("UPDATE fleet_nodes SET last_seen_at = ? WHERE id = ?")
                    .bind(now as i64)
                    .bind(node_id)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }

    /// Route a JSON-RPC response from a node to its waiting caller.
    pub fn handle_node_response(&self, node_id: &str, value: &Value) {
        let Some(id) = value.get("id").and_then(Value::as_u64) else {
            tracing::warn!(node = %node_id, "fleet response without numeric id");
            return;
        };
        let Some((owner, tx)) = self.pending.lock().remove(&id) else {
            return;
        };
        if owner != node_id {
            // Put it back for the rightful node; ignore spoofed/cross-node replies.
            self.pending.lock().insert(id, (owner, tx));
            tracing::warn!(node = %node_id, "fleet response owner mismatch");
            return;
        }
        let result = if let Some(err) = value.get("error") {
            match serde_json::from_value::<RpcError>(err.clone()) {
                Ok(e) => Err(e),
                Err(_) => Err(RpcError::internal("некорректная ошибка узла")),
            }
        } else {
            Ok(value.get("result").cloned().unwrap_or(Value::Null))
        };
        let _ = tx.send(result);
    }

    /// Forward one RPC call to a connected node and await its response.
    pub async fn call_node(
        &self,
        node_id: &str,
        method: &str,
        params: Value,
        caller: &FleetCaller<'_>,
        timeout: Duration,
    ) -> Result<Value, FleetError> {
        let out_tx = self.connection_tx(node_id).await?;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(id, (node_id.to_string(), tx));
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
            "trihelm_elevated": caller.elevated,
            // Node-side modules (terminal ownership, etc.) bind resources to a stable
            // synthetic device id derived from the hub caller's device/token id.
            "trihelm_device_id": caller.device_id,
            // Project-restricted callers stay restricted on the remote node as well.
            "trihelm_project_scopes": caller.project_scopes,
        });
        if out_tx.send(msg.to_string()).is_err() {
            self.pending.lock().remove(&id);
            return Err(FleetError::Offline(node_id.to_string()));
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err(e))) => Err(FleetError::Rpc(e)),
            Ok(Err(_)) => Err(FleetError::Offline(node_id.to_string())),
            Err(_) => {
                self.pending.lock().remove(&id);
                Err(FleetError::Timeout(node_id.to_string()))
            }
        }
    }

    /// Open a remote terminal stream on `node_id`. Returns the hub stream id and a receiver
    /// for frames coming back from the node.
    pub async fn open_terminal_stream(
        &self,
        node_id: &str,
        session_id: &str,
        device_id: &str,
        cursor: Option<u64>,
    ) -> Result<(u64, mpsc::UnboundedReceiver<FleetStreamMessage>), FleetError> {
        let out_tx = self.connection_tx(node_id).await?;
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::unbounded_channel();
        self.streams.lock().insert(
            stream_id,
            StreamEntry {
                node_id: node_id.to_string(),
                tx,
            },
        );
        let msg = FleetStreamMessage::TerminalOpen {
            stream_id,
            session_id: session_id.to_string(),
            device_id: device_id.to_string(),
            cursor,
        };
        let text = serde_json::to_string(&msg).map_err(|e| FleetError::Internal(e.to_string()))?;
        if out_tx.send(text).is_err() {
            self.streams.lock().remove(&stream_id);
            return Err(FleetError::Offline(node_id.to_string()));
        }
        Ok((stream_id, rx))
    }

    /// Send a frame (input, resize, close) to a node for an open stream.
    pub async fn send_stream(
        &self,
        node_id: &str,
        stream_id: u64,
        msg: &FleetStreamMessage,
    ) -> Result<(), FleetError> {
        {
            let streams = self.streams.lock();
            match streams.get(&stream_id) {
                Some(entry) if entry.node_id == node_id => {}
                Some(_) => return Err(FleetError::Offline(node_id.to_string())),
                None => return Err(FleetError::Offline(node_id.to_string())),
            }
        }
        let out_tx = self.connection_tx(node_id).await?;
        let text = serde_json::to_string(msg).map_err(|e| FleetError::Internal(e.to_string()))?;
        if out_tx.send(text).is_err() {
            self.streams.lock().remove(&stream_id);
            return Err(FleetError::Offline(node_id.to_string()));
        }
        Ok(())
    }

    /// Close and forget a stream, telling the node to detach the terminal if still open.
    pub async fn close_stream(&self, node_id: &str, stream_id: u64) {
        let existed = self.streams.lock().remove(&stream_id).is_some();
        if !existed {
            return;
        }
        if let Ok(out_tx) = self.connection_tx(node_id).await
            && let Ok(text) =
                serde_json::to_string(&FleetStreamMessage::TerminalClose { stream_id })
        {
            let _ = out_tx.send(text);
        }
    }

    /// Route a stream frame from a node to the waiting hub-side stream reader.
    pub fn handle_stream_message(&self, node_id: &str, msg: FleetStreamMessage) {
        let stream_id = msg.stream_id();
        let tx = {
            let mut streams = self.streams.lock();
            match streams.get(&stream_id) {
                Some(entry) if entry.node_id == node_id => {
                    if matches!(
                        &msg,
                        FleetStreamMessage::TerminalClosed { .. }
                            | FleetStreamMessage::TerminalError { .. }
                    ) {
                        streams.remove(&stream_id).map(|e| e.tx)
                    } else {
                        Some(entry.tx.clone())
                    }
                }
                Some(_) => {
                    tracing::warn!(node = %node_id, stream_id, "fleet stream owner mismatch");
                    None
                }
                None => None,
            }
        };
        if let Some(tx) = tx {
            let _ = tx.send(msg);
        }
    }

    /// List active nodes with live connection state.
    pub async fn list_nodes(&self) -> Result<Vec<FleetNodeInfo>, FleetError> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                i64,
                Option<String>,
                Option<i64>,
                String,
                String,
                i64,
                i64,
            ),
        >(
            "SELECT id, name, created_at, version, protocol, capabilities, modules, last_seen_at, revoked_at \
             FROM fleet_nodes WHERE revoked_at IS NULL ORDER BY name COLLATE NOCASE ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        let online: Vec<String> = self.connections.read().keys().cloned().collect();
        Ok(rows
            .into_iter()
            .map(
                |(id, name, created_at, version, protocol, caps, modules, last_seen_at, _)| {
                    let capabilities: Capabilities =
                        serde_json::from_str(&caps).unwrap_or_default();
                    let modules: Vec<ModuleSummary> =
                        serde_json::from_str(&modules).unwrap_or_default();
                    FleetNodeInfo {
                        online: online.iter().any(|n| n == &id),
                        id,
                        name,
                        version,
                        protocol: protocol.map(|p| p.max(0) as u16),
                        created_at: created_at.max(0) as u64,
                        last_seen_at: last_seen_at.max(0) as u64,
                        modules,
                        capabilities,
                    }
                },
            )
            .collect())
    }

    /// Persist one health point (transition marker or telemetry sample) and prune points
    /// older than the 30-day retention window.
    pub async fn record_health_point(
        &self,
        node_id: &str,
        point: &FleetHealthPoint,
    ) -> Result<(), FleetError> {
        if node_id.is_empty() || node_id.len() > 128 {
            return Err(FleetError::Validation("некорректный id узла".into()));
        }
        sqlx::query(
            "INSERT OR REPLACE INTO fleet_health \
             (node_id, ts_ms, online, cpu_pct, mem_used, mem_total, uptime_s) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(node_id)
        .bind(point.ts_ms.min(i64::MAX as u64) as i64)
        .bind(if point.online { 1i64 } else { 0i64 })
        .bind(point.cpu_pct.map(f64::from))
        .bind(point.mem_used.map(|v| v.min(i64::MAX as u64) as i64))
        .bind(point.mem_total.map(|v| v.min(i64::MAX as u64) as i64))
        .bind(point.uptime_s.map(|v| v.min(i64::MAX as u64) as i64))
        .execute(&self.pool)
        .await?;
        let cutoff = now_ms().saturating_sub(HEALTH_RETENTION_MS);
        sqlx::query("DELETE FROM fleet_health WHERE ts_ms < ?")
            .bind(cutoff as i64)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Read persisted health history for one node. `hours` is clamped to 1..=168
    /// (default 24) and at most the newest 2000 points inside the window are returned.
    pub async fn node_history(
        &self,
        node_id: &str,
        hours: Option<u32>,
    ) -> Result<FleetNodeHistoryResponse, FleetError> {
        let hours = hours.unwrap_or(24).clamp(1, 168);
        let now = now_ms();
        let cutoff = now.saturating_sub(u64::from(hours) * 3_600_000);
        let rows =
            sqlx::query_as::<_, (i64, i64, Option<f64>, Option<i64>, Option<i64>, Option<i64>)>(
                "SELECT ts_ms, online, cpu_pct, mem_used, mem_total, uptime_s FROM fleet_health \
             WHERE node_id = ? AND ts_ms >= ? ORDER BY ts_ms DESC LIMIT ?",
            )
            .bind(node_id)
            .bind(cutoff as i64)
            .bind(HEALTH_HISTORY_MAX_POINTS as i64)
            .fetch_all(&self.pool)
            .await?;
        let mut points: Vec<FleetHealthPoint> = rows
            .into_iter()
            .rev()
            .map(
                |(ts_ms, online, cpu_pct, mem_used, mem_total, uptime_s)| FleetHealthPoint {
                    ts_ms: ts_ms.max(0) as u64,
                    online: online != 0,
                    cpu_pct: cpu_pct.map(|v| v as f32),
                    mem_used: mem_used.map(|v| v.max(0) as u64),
                    mem_total: mem_total.map(|v| v.max(0) as u64),
                    uptime_s: uptime_s.map(|v| v.max(0) as u64),
                },
            )
            .collect();
        let uptime_pct = history_uptime_pct(&points, now);
        // Keep the vector mutable-friendly for future downsampling without tripping lints.
        points.shrink_to_fit();
        Ok(FleetNodeHistoryResponse {
            node_id: node_id.to_string(),
            hours,
            points,
            uptime_pct,
        })
    }

    /// Revoke a node and drop its live connection. Returns true if a node was revoked.
    pub async fn revoke_node(&self, node_id: &str) -> Result<bool, FleetError> {
        let res = sqlx::query(
            "UPDATE fleet_nodes SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(now_ms() as i64)
        .bind(node_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() > 0 {
            self.connections.write().remove(node_id);
            self.drop_node_streams(node_id);
            let _ = sqlx::query("DELETE FROM fleet_health WHERE node_id = ?")
                .bind(node_id)
                .execute(&self.pool)
                .await;
            return Ok(true);
        }
        Ok(false)
    }
}

/// Time-weighted online share between points inside the window; the last point's state
/// extends to `now`. Falls back to the sample ratio when all points share one timestamp.
fn history_uptime_pct(points: &[FleetHealthPoint], now: u64) -> Option<f32> {
    if points.is_empty() {
        return None;
    }
    let mut online_ms = 0u64;
    let mut total_ms = 0u64;
    for (index, point) in points.iter().enumerate() {
        let end = points
            .get(index + 1)
            .map(|next| next.ts_ms)
            .unwrap_or_else(|| now.max(point.ts_ms));
        let duration = end.saturating_sub(point.ts_ms);
        total_ms = total_ms.saturating_add(duration);
        if point.online {
            online_ms = online_ms.saturating_add(duration);
        }
    }
    if total_ms == 0 {
        let online = points.iter().filter(|p| p.online).count();
        return Some(online as f32 / points.len() as f32 * 100.0);
    }
    Some(((online_ms as f64 / total_ms as f64) * 100.0).clamp(0.0, 100.0) as f32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(ts_ms: u64, online: bool) -> FleetHealthPoint {
        FleetHealthPoint::transition(ts_ms, online)
    }

    #[test]
    fn uptime_is_time_weighted_and_handles_edge_cases() {
        assert_eq!(history_uptime_pct(&[], 10), None);
        // Single online point uses the sample ratio fallback.
        assert_eq!(history_uptime_pct(&[point(100, true)], 100), Some(100.0));
        // Online for 1000ms, offline for 3000ms, online afterwards up to now=5000.
        let points = vec![point(1000, true), point(2000, false), point(5000, true)];
        let pct = history_uptime_pct(&points, 6000).unwrap();
        assert!((pct - 40.0).abs() < 0.01, "{pct}");
        // Only offline points -> 0%.
        let points = vec![point(1000, false), point(2000, false)];
        assert_eq!(history_uptime_pct(&points, 3000), Some(0.0));
    }
}
