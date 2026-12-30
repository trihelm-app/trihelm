//! Authentication, pairing and device REST types (`/api/v1/auth/*`).

use serde::{Deserialize, Serialize};

use crate::module::UiContribution;

/// Public server information returned by `GET /api/v1/info`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
    pub protocol_min: u16,
    pub protocol_max: u16,
    #[serde(default)]
    pub modules: Vec<ModuleSummary>,
    #[serde(default)]
    pub capabilities: Capabilities,
}

/// Compact module description included in [`ServerInfo`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleSummary {
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub ui: Option<UiContribution>,
}

fn default_true() -> bool {
    true
}

/// Feature flags advertised by the agent.
/// Missing flags on older servers default to permissive for firewall and off for others.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capabilities {
    #[serde(default)]
    pub monitor: bool,
    #[serde(default)]
    pub terminal: bool,
    #[serde(default)]
    pub pairing: bool,
    #[serde(default)]
    pub updates: bool,
    #[serde(default)]
    pub docker: bool,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub files: bool,
    #[serde(default)]
    pub services: bool,
    #[serde(default)]
    pub resources: bool,
    #[serde(default = "default_true")]
    pub firewall: bool,
    /// OIDC/SSO login is configured on this server.
    #[serde(default)]
    pub oidc: bool,
}

impl Default for Capabilities {
    fn default() -> Self {
        Self {
            monitor: false,
            terminal: false,
            pairing: false,
            updates: false,
            docker: false,
            network: false,
            files: false,
            services: false,
            resources: false,
            firewall: true,
            oidc: false,
        }
    }
}

/// Second-factor methods.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MfaMethod {
    Totp,
    Recovery,
}

impl MfaMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            MfaMethod::Totp => "totp",
            MfaMethod::Recovery => "recovery",
        }
    }
}

/// `POST /api/v1/auth/password/verify`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordVerifyRequest {
    /// Optional; Trihelm has a single owner account named `admin` in v1.
    #[serde(default)]
    pub username: Option<String>,
    pub password: String,
}

/// Response with a short-lived MFA ticket. No session exists until MFA succeeds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordVerifyResponse {
    pub mfa_ticket: String,
    pub methods: Vec<String>,
    pub expires_in: u64,
}

/// `POST /api/v1/auth/mfa/verify`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MfaVerifyRequest {
    pub mfa_ticket: String,
    pub method: MfaMethod,
    pub code: String,
    pub device_name: String,
}

/// `POST /api/v1/auth/refresh`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

/// Access + refresh token pair. Refresh tokens rotate on every use.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub access_expires_in: u64,
    pub refresh_expires_in: u64,
    pub device: DeviceInfo,
    pub user: UserInfo,
}

/// Response returned to the same-origin web client when tokens are stored in
/// HttpOnly cookies instead of being exposed to JavaScript.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebSessionResponse {
    pub user: UserInfo,
    pub device: DeviceInfo,
    pub access_expires_in: u64,
    pub refresh_expires_in: u64,
}

impl WebSessionResponse {
    pub fn from_pair(pair: &TokenPair) -> Self {
        Self {
            user: pair.user.clone(),
            device: pair.device.clone(),
            access_expires_in: pair.access_expires_in,
            refresh_expires_in: pair.refresh_expires_in,
        }
    }
}

/// `POST /api/v1/auth/pair/start` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairStartResponse {
    pub code: String,
    pub expires_in: u64,
}

/// `POST /api/v1/auth/pair/complete`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairCompleteRequest {
    pub code: String,
    pub device_name: String,
}

/// Purpose of a one-time WebSocket ticket.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TicketPurpose {
    Rpc,
    Terminal,
}

impl TicketPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            TicketPurpose::Rpc => "rpc",
            TicketPurpose::Terminal => "terminal",
        }
    }
}

/// `POST /api/v1/auth/ws-ticket`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WsTicketRequest {
    pub purpose: TicketPurpose,
    #[serde(default)]
    pub session_id: Option<String>,
}

/// One-time ticket for WebSocket upgrade.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WsTicketResponse {
    pub ticket: String,
    pub expires_in: u64,
}

/// `POST /api/v1/auth/step-up`: re-confirm TOTP or recovery code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepUpRequest {
    pub method: MfaMethod,
    pub code: String,
}

/// Step-up response; `elevated_until` is Unix milliseconds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepUpResponse {
    pub elevated_until: u64,
}

/// A trusted device (paired client).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub created_at: u64,
    pub last_seen_at: u64,
    #[serde(default)]
    pub current: bool,
}

/// Public user information.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserInfo {
    pub username: String,
    pub role: String,
}

/// Managed account entry for the owner's user administration UI/RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserAccountInfo {
    pub id: i64,
    pub username: String,
    pub role: String,
    /// `"local"` (owner) or `"oidc"`.
    pub auth_source: String,
    pub created_at: u64,
}

/// `users.list` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserListResponse {
    pub users: Vec<UserAccountInfo>,
}

/// `users.role.update` params. Allowed roles: admin, operator, viewer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserRoleUpdateRequest {
    pub id: i64,
    pub role: String,
}

/// Team grouping users and granting access to fleet nodes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamInfo {
    pub id: i64,
    pub name: String,
    pub created_at: u64,
    #[serde(default)]
    pub members: Vec<i64>,
    #[serde(default)]
    pub nodes: Vec<String>,
}

/// `teams.list` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamListResponse {
    pub teams: Vec<TeamInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamCreateRequest {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamIdRequest {
    pub id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamMembersRequest {
    pub team_id: i64,
    pub user_ids: Vec<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamNodesRequest {
    pub team_id: i64,
    pub node_ids: Vec<String>,
}

/// `GET /api/v1/auth/devices`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceInfo>,
}

/// `POST /api/v1/auth/totp/reenroll` response (new secret shown once).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpReenrollResponse {
    pub totp_secret_base32: String,
    pub otpauth_uri: String,
}

/// `POST /api/v1/auth/recovery-codes/regenerate` response (codes shown once).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryCodesResponse {
    pub codes: Vec<String>,
}

/// `POST /api/v1/auth/password/change`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

/// Error envelope used by every REST and JSON-RPC failure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApiError {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl ApiError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_info_defaults_are_additive() {
        let info: ServerInfo = serde_json::from_str(
            r#"{"name":"server","version":"0.1.0","protocol_min":1,"protocol_max":1}"#,
        )
        .unwrap();
        assert!(info.modules.is_empty());
        assert!(!info.capabilities.monitor);
    }

    #[test]
    fn token_pair_roundtrip() {
        let pair = TokenPair {
            access_token: "a".into(),
            refresh_token: "r".into(),
            access_expires_in: 900,
            refresh_expires_in: 5_184_000,
            device: DeviceInfo {
                id: "d1".into(),
                name: "PC".into(),
                created_at: 1,
                last_seen_at: 2,
                current: true,
            },
            user: UserInfo {
                username: "admin".into(),
                role: "owner".into(),
            },
        };
        let json = serde_json::to_string(&pair).unwrap();
        assert_eq!(serde_json::from_str::<TokenPair>(&json).unwrap(), pair);
    }

    #[test]
    fn mfa_method_serializes_snake_case() {
        assert_eq!(serde_json::to_string(&MfaMethod::Totp).unwrap(), "\"totp\"");
        assert_eq!(
            serde_json::from_str::<MfaMethod>("\"recovery\"").unwrap(),
            MfaMethod::Recovery
        );
    }

    #[test]
    fn api_error_omits_none_details() {
        let e = ApiError::new("invalid_credentials", "Неверный логин или пароль");
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains("details"));
    }
}
