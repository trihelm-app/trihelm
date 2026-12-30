//! Declarative drift/policy check wire types.

use serde::{Deserialize, Serialize};

/// Built-in policy assertion kinds. Each kind encodes the desired state.
pub const POLICY_KINDS: &[&str] = &[
    "service_active",
    "service_enabled",
    "package_installed",
    "user_exists",
    "group_exists",
    "docker_container_running",
    "file_exists",
];

pub fn valid_policy_kind(kind: &str) -> bool {
    POLICY_KINDS.contains(&kind)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub enabled: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyCreateRequest {
    pub name: String,
    pub kind: String,
    pub target: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyUpdateRequest {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyIdRequest {
    #[serde(default)]
    pub id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyListResponse {
    #[serde(default)]
    pub policies: Vec<Policy>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyDeleteResponse {
    pub deleted: bool,
}

/// One evaluated policy assertion. `state` is `ok`, `drift`, `error` or `disabled`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyCheck {
    pub policy_id: String,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub state: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyReport {
    pub checked_at_ms: u64,
    pub total: usize,
    pub ok: usize,
    pub drift: usize,
    pub errors: usize,
    pub skipped: usize,
    pub checks: Vec<PolicyCheck>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyEvaluateRequest {
    #[serde(default)]
    pub id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyRemediateRequest {
    #[serde(default)]
    pub id: Option<String>,
}

/// One remediation attempt. `state` is `remediated`, `skipped`, `unsupported` or `error`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyRemediation {
    pub policy_id: String,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub action: String,
    pub state: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyRemediateResponse {
    pub remediated_at_ms: u64,
    pub total: usize,
    pub remediated: usize,
    pub skipped: usize,
    pub unsupported: usize,
    pub errors: usize,
    pub results: Vec<PolicyRemediation>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_kinds_are_stable_snake_case() {
        assert!(valid_policy_kind("service_active"));
        assert!(valid_policy_kind("file_exists"));
        assert!(!valid_policy_kind("ServiceActive"));
        assert!(!POLICY_KINDS.is_empty());
    }

    #[test]
    fn create_request_defaults_enabled_and_scope() {
        let req: PolicyCreateRequest = serde_json::from_str(
            r#"{"name":"nginx","kind":"service_enabled","target":"nginx.service"}"#,
        )
        .unwrap();
        assert!(req.scope.is_none());
        assert!(req.enabled.is_none());
    }
}
