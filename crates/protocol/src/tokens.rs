//! Scoped API tokens for automation, CLI agents and MCP clients.

use serde::{Deserialize, Serialize};

/// Prefix of a Trihelm personal access token. Only these strings are looked up in the
/// API-token table; browser session tokens never use this prefix.
pub const API_TOKEN_PREFIX: &str = "trihelm_pat_";

/// Public metadata of an API token (the secret is returned once on creation).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiTokenInfo {
    pub id: String,
    pub name: String,
    /// First characters of the token, safe to show in lists for identification.
    pub prefix: String,
    /// Permission scopes: `read`, `*`, a domain (`docker`), or an exact permission
    /// (`docker.control`). `project:<name>` (or `project:*`) limits the token to
    /// matching compose projects/stacks; project-scoped tokens can only call
    /// project-aware Docker/stack and fleet transport methods. A token without
    /// explicit scopes is read-only.
    pub scopes: Vec<String>,
    /// Whether the token may call methods that normally require TOTP step-up.
    pub elevated: bool,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub last_used_at: Option<u64>,
    pub revoked_at: Option<u64>,
}

/// `POST /api/v1/auth/tokens`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiTokenCreateRequest {
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub elevated: bool,
    /// Optional lifetime in days; omitted means no expiry.
    #[serde(default)]
    pub expires_in_days: Option<u32>,
}

/// Response to token creation. `token` is shown exactly once.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiTokenCreated {
    pub token: String,
    pub info: ApiTokenInfo,
}

/// `GET /api/v1/auth/tokens`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiTokenListResponse {
    pub tokens: Vec<ApiTokenInfo>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_info_roundtrips_with_absent_expiry() {
        let info = ApiTokenInfo {
            id: "t1".into(),
            name: "ci".into(),
            prefix: "trihelm_pat_abc".into(),
            scopes: vec!["read".into(), "docker.control".into()],
            elevated: false,
            created_at: 1,
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert_eq!(serde_json::from_str::<ApiTokenInfo>(&json).unwrap(), info);
        assert!(API_TOKEN_PREFIX.starts_with("trihelm_"));
    }
}
