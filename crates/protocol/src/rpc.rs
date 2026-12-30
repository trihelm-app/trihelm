//! JSON-RPC 2.0 envelope and application error codes.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ERR_PARSE: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_INTERNAL: i32 = -32603;

/// Application error codes (inside the JSON-RPC server error range).
pub const ERR_UNAUTHORIZED: i32 = 1001;
pub const ERR_FORBIDDEN: i32 = 1002;
pub const ERR_STEP_UP_REQUIRED: i32 = 1003;
pub const ERR_RATE_LIMITED: i32 = 1004;
pub const ERR_NOT_FOUND: i32 = 1005;
pub const ERR_CONFLICT: i32 = 1006;
pub const ERR_INVALID_STATE: i32 = 1007;
pub const ERR_ALREADY_EXISTS: i32 = 1008;
pub const ERR_PAYLOAD_TOO_LARGE: i32 = 1009;

/// JSON-RPC error object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(ERR_INVALID_PARAMS, message)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(ERR_METHOD_NOT_FOUND, format!("Метод не найден: {method}"))
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ERR_FORBIDDEN, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ERR_NOT_FOUND, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ERR_INTERNAL, message)
    }

    pub fn step_up_required() -> Self {
        Self::new(
            ERR_STEP_UP_REQUIRED,
            "Требуется повторное подтверждение TOTP",
        )
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for RpcError {}

/// Incoming JSON-RPC request (notification when `id` is absent).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpcRequest {
    #[serde(default = "default_jsonrpc")]
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

fn default_jsonrpc() -> String {
    "2.0".into()
}

/// Outgoing JSON-RPC success response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: default_jsonrpc(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, error: RpcError) -> Self {
        Self {
            jsonrpc: default_jsonrpc(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Outgoing JSON-RPC notification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl RpcNotification {
    pub fn new(method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: default_jsonrpc(),
            method: method.into(),
            params: Some(params),
        }
    }
}

/// `core.hello` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HelloResult {
    pub server_version: String,
    pub protocol: u16,
    pub modules: Vec<crate::ModuleManifest>,
    pub user: crate::UserInfo,
    pub permissions: Vec<String>,
    /// Project restriction from `project:<name>` token scopes (empty = unrestricted).
    #[serde(default)]
    pub project_scopes: Vec<String>,
    pub elevated: bool,
    pub elevated_until: u64,
}

/// `core.subscribe` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscribeParams {
    pub topics: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_without_id_is_notification() {
        let r: RpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"core.hello"}"#).unwrap();
        assert!(r.id.is_none());
        assert!(r.params.is_none());
    }

    #[test]
    fn response_serializes_result_only() {
        let r = RpcResponse::ok(Value::from(1), serde_json::json!({"ok":true}));
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"result\""));
        assert!(!s.contains("\"error\""));
    }

    #[test]
    fn error_helpers_set_codes() {
        assert_eq!(RpcError::step_up_required().code, ERR_STEP_UP_REQUIRED);
        assert_eq!(RpcError::method_not_found("x").code, ERR_METHOD_NOT_FOUND);
    }
}
