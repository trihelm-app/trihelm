//! Typed wire protocol for the Trihelm firewall backbone.
//!
//! The model is intentionally small: a rule either blocks all traffic to a
//! `proto/port`, or restricts it to an allowlist of source IPs/CIDRs. Absence
//! of a rule means the port is not filtered by Trihelm.

use serde::{Deserialize, Serialize};

/// What a firewall rule does to matching traffic.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    /// Drop all traffic to the port.
    Block,
    /// Drop traffic to the port unless the source is in `sources`.
    Restrict,
}

/// One typed port-protection rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRule {
    pub id: String,
    pub action: FirewallAction,
    /// `"tcp"` or `"udp"`.
    pub proto: String,
    pub port: u16,
    /// Source IPs/CIDRs for `restrict`; must be empty for `block`.
    #[serde(default)]
    pub sources: Vec<String>,
}

/// Pending confirm-to-keep transaction shown in `firewall.status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingInfo {
    pub tx_id: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallStatusResponse {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub pending: Option<PendingInfo>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallPreviewRequest {
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallPreviewResponse {
    pub ruleset: String,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub protected_ok: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallApplyRequest {
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallApplyResponse {
    pub tx_id: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallConfirmRequest {
    pub tx_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallCancelRequest {
    pub tx_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallConfirmResponse {
    pub ok: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallCancelResponse {
    pub ok: bool,
    pub revision: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_serializes_snake_case() {
        assert_eq!(
            serde_json::to_string(&FirewallAction::Block).unwrap(),
            "\"block\""
        );
        assert_eq!(
            serde_json::to_string(&FirewallAction::Restrict).unwrap(),
            "\"restrict\""
        );
    }

    #[test]
    fn rule_roundtrips() {
        let rule = FirewallRule {
            id: "web".into(),
            action: FirewallAction::Restrict,
            proto: "tcp".into(),
            port: 8080,
            sources: vec!["192.0.2.0/24".into()],
        };
        let json = serde_json::to_string(&rule).unwrap();
        let back: FirewallRule = serde_json::from_str(&json).unwrap();
        assert_eq!(rule, back);
        let missing_sources: FirewallRule =
            serde_json::from_str(r#"{"id":"a","action":"block","proto":"udp","port":53}"#).unwrap();
        assert!(missing_sources.sources.is_empty());
    }
}
