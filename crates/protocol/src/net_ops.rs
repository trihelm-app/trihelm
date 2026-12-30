//! Wire types for network topology, routes/DNS and unified port inventory.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TopologyNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub subtitle: Option<String>,
    pub status: String,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TopologyEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TopologyResponse {
    pub generated_at_ms: u64,
    #[serde(default)]
    pub nodes: Vec<TopologyNode>,
    #[serde(default)]
    pub edges: Vec<TopologyEdge>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetRoute {
    pub destination: String,
    #[serde(default)]
    pub gateway: Option<String>,
    pub interface: String,
    #[serde(default)]
    pub metric: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetDns {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub search: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetRoutesResponse {
    #[serde(default)]
    pub routes: Vec<NetRoute>,
    #[serde(default)]
    pub default_gateway: Option<String>,
    #[serde(default)]
    pub dns: NetDns,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnifiedPort {
    pub proto: String,
    pub bind_addr: String,
    pub port: u16,
    pub scope: String,
    pub owner_kind: String,
    #[serde(default)]
    pub owner_name: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub container_port: Option<u16>,
    #[serde(default)]
    pub process: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortInventoryResponse {
    #[serde(default)]
    pub ports: Vec<UnifiedPort>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topology_defaults_accept_minimal_payload() {
        let node: TopologyNode = serde_json::from_str(
            r#"{"id":"host","kind":"host","label":"server","status":"online"}"#,
        )
        .unwrap();
        assert_eq!(node.id, "host");
        assert!(node.subtitle.is_none());
        assert!(node.meta.is_empty());

        let edge: TopologyEdge = serde_json::from_str(
            r#"{"id":"e1","from":"host","to":"iface:eth0","kind":"has_interface"}"#,
        )
        .unwrap();
        assert!(edge.label.is_none());
        assert!(edge.meta.is_empty());
    }

    #[test]
    fn unified_port_roundtrips_optional_fields() {
        let port = UnifiedPort {
            proto: "tcp".into(),
            bind_addr: "0.0.0.0".into(),
            port: 8080,
            scope: "any".into(),
            owner_kind: "docker".into(),
            owner_name: Some("web".into()),
            pid: Some(42),
            container_id: Some("abc".into()),
            container_name: Some("web".into()),
            project: Some("shop".into()),
            container_port: Some(80),
            process: Some("docker-proxy".into()),
        };
        let json = serde_json::to_string(&port).unwrap();
        let back: UnifiedPort = serde_json::from_str(&json).unwrap();
        assert_eq!(port, back);
    }
}
