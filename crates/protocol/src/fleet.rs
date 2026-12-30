//! Fleet hub-and-spoke wire types: one hub controls its local agent and remote nodes
//! that dial out to the hub (NAT-friendly, no inbound ports on remote nodes).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::{Capabilities, ModuleSummary};
use crate::terminal::TerminalControl;

/// Prefix of a one-time join token shown once by `fleet.join_token.create`.
pub const FLEET_JOIN_TOKEN_PREFIX: &str = "trihelm_join_";
/// Prefix of a persistent node credential issued by hub enrollment.
pub const FLEET_NODE_TOKEN_PREFIX: &str = "trihelm_node_";

/// A node known to the hub, with its last advertised metadata and live connection state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetNodeInfo {
    pub id: String,
    pub name: String,
    /// Live connection state (true while the node's outbound control channel is open).
    pub online: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub protocol: Option<u16>,
    pub created_at: u64,
    pub last_seen_at: u64,
    #[serde(default)]
    pub modules: Vec<ModuleSummary>,
    #[serde(default)]
    pub capabilities: Capabilities,
}

/// `fleet.nodes.list` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetNodeListResponse {
    pub nodes: Vec<FleetNodeInfo>,
}

/// One persisted fleet health sample: either an online/offline transition without stats or
/// a telemetry snapshot from `monitor.snapshot.get`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FleetHealthPoint {
    pub ts_ms: u64,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_pct: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_s: Option<u64>,
}

impl FleetHealthPoint {
    /// Transition marker recorded when a node connects/disconnects.
    pub fn transition(ts_ms: u64, online: bool) -> Self {
        Self {
            ts_ms,
            online,
            cpu_pct: None,
            mem_used: None,
            mem_total: None,
            uptime_s: None,
        }
    }

    /// Telemetry sample from a monitor snapshot (local or fetched through the hub).
    pub fn from_snapshot(ts_ms: u64, snapshot: &crate::MonitorSnapshot) -> Self {
        Self {
            ts_ms,
            online: true,
            cpu_pct: Some(snapshot.cpu.total_pct),
            mem_used: Some(snapshot.mem.used),
            mem_total: Some(snapshot.mem.total),
            uptime_s: Some(snapshot.uptime_s),
        }
    }
}

/// `fleet.node.history` params: node id (`local` or enrolled node) and optional window
/// in hours (1..=168, default 24).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetNodeHistoryRequest {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub hours: Option<u32>,
}

/// Persisted health history for one node, oldest point first (bounded to 2000 points).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FleetNodeHistoryResponse {
    pub node_id: String,
    pub hours: u32,
    pub points: Vec<FleetHealthPoint>,
    /// Time-weighted share of online time inside the returned window (0..100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_pct: Option<f32>,
}

/// `fleet.join_token.create` params.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetJoinTokenCreateRequest {
    /// Lifetime in seconds (default 3600, max 86400).
    #[serde(default)]
    pub expires_in_s: Option<u64>,
}

/// `fleet.join_token.create` result. `token` is shown exactly once.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetJoinTokenCreated {
    pub token: String,
    pub expires_at: u64,
}

/// `fleet.node.rpc` params: forward one RPC call to a connected node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FleetNodeRpcRequest {
    pub node_id: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// `fleet.node.revoke` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetNodeRevokeRequest {
    pub node_id: String,
}

/// `POST /api/v1/fleet/enroll` request sent by a node on first startup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetEnrollRequest {
    pub join_token: String,
    pub name: String,
    pub version: String,
    pub protocol: u16,
    #[serde(default)]
    pub modules: Vec<ModuleSummary>,
    #[serde(default)]
    pub capabilities: Capabilities,
}

/// `POST /api/v1/fleet/enroll` response. `node_token` is shown exactly once.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetEnrollResponse {
    pub node_id: String,
    pub node_token: String,
}

/// Control messages exchanged on `/api/v1/fleet/node` after the node WebSocket opens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FleetNodeMessage {
    Hello {
        name: String,
        version: String,
        protocol: u16,
        modules: Vec<ModuleSummary>,
        capabilities: Capabilities,
    },
    Welcome {
        node_id: String,
        hub_version: String,
    },
    Heartbeat {
        ts_ms: u64,
    },
}

/// Multiplexed stream frames carried over the fleet node WebSocket (distinct from the
/// JSON-RPC request/response frames by their `type` field). Terminal bytes are base64.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FleetStreamMessage {
    TerminalOpen {
        stream_id: u64,
        session_id: String,
        /// Synthetic node-side device id (`hub:<hub device id>`), stable across reconnects.
        device_id: String,
        cursor: Option<u64>,
    },
    TerminalInput {
        stream_id: u64,
        data_b64: String,
    },
    TerminalResize {
        stream_id: u64,
        cols: u16,
        rows: u16,
    },
    TerminalControl {
        stream_id: u64,
        control: TerminalControl,
    },
    TerminalOutput {
        stream_id: u64,
        data_b64: String,
    },
    TerminalClose {
        stream_id: u64,
    },
    TerminalClosed {
        stream_id: u64,
    },
    TerminalError {
        stream_id: u64,
        message: String,
    },
}

impl FleetStreamMessage {
    pub fn stream_id(&self) -> u64 {
        match self {
            Self::TerminalOpen { stream_id, .. }
            | Self::TerminalInput { stream_id, .. }
            | Self::TerminalResize { stream_id, .. }
            | Self::TerminalControl { stream_id, .. }
            | Self::TerminalOutput { stream_id, .. }
            | Self::TerminalClose { stream_id, .. }
            | Self::TerminalClosed { stream_id, .. }
            | Self::TerminalError { stream_id, .. } => *stream_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_message_is_tagged_and_carries_stream_id() {
        let msg = FleetStreamMessage::TerminalControl {
            stream_id: 7,
            control: TerminalControl::Meta {
                seq: 3,
                replay: false,
                stale: false,
            },
        };
        let json = serde_json::to_value(&msg).unwrap();
        assert_eq!(json["type"], "terminal_control");
        assert_eq!(msg.stream_id(), 7);
        assert_eq!(
            serde_json::from_value::<FleetStreamMessage>(json).unwrap(),
            msg
        );
    }

    #[test]
    fn node_message_is_tagged() {
        let msg = FleetNodeMessage::Heartbeat { ts_ms: 42 };
        let json = serde_json::to_value(&msg).unwrap();
        assert_eq!(json["type"], "heartbeat");
        assert_eq!(
            serde_json::from_value::<FleetNodeMessage>(json).unwrap(),
            msg
        );
    }

    #[test]
    fn node_info_defaults_missing_metadata() {
        let node: FleetNodeInfo = serde_json::from_value(serde_json::json!({
            "id": "n1",
            "name": "node",
            "online": false,
            "created_at": 1,
            "last_seen_at": 2
        }))
        .unwrap();
        assert!(node.modules.is_empty());
        assert!(node.version.is_none());
    }
}
