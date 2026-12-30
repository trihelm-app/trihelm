//! Alert notification webhook wire types.

use serde::{Deserialize, Serialize};

/// Delivery state of one configured webhook (URL secrets are never returned).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookStatus {
    pub index: usize,
    /// Host (and non-default port) of the target, safe to display.
    pub host: String,
    pub signed: bool,
    pub last_attempt_ms: Option<u64>,
    pub last_ok: Option<bool>,
    pub last_error: Option<String>,
    pub delivered: u64,
    pub failed: u64,
}

/// Delivery state of the configured SMTP email channel (no credentials are returned).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmailStatus {
    pub configured: bool,
    pub host: String,
    pub port: u16,
    /// `starttls`, `tls` or `none` (loopback only).
    pub security: String,
    pub recipients: usize,
    pub last_attempt_ms: Option<u64>,
    pub last_ok: Option<bool>,
    pub last_error: Option<String>,
    pub delivered: u64,
    pub failed: u64,
}

/// `notify.status` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotifyStatusResponse {
    pub configured: bool,
    pub webhooks: Vec<WebhookStatus>,
    #[serde(default)]
    pub email: Option<EmailStatus>,
}

/// Outcome of a test delivery to one webhook.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookTestResult {
    pub index: usize,
    pub host: String,
    pub ok: bool,
    pub status: Option<u16>,
    pub error: Option<String>,
}

/// Outcome of a test delivery to the email channel.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmailTestResult {
    pub ok: bool,
    pub recipients: usize,
    pub error: Option<String>,
}

/// `notify.test` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotifyTestResponse {
    pub results: Vec<WebhookTestResult>,
    #[serde(default)]
    pub email: Option<EmailTestResult>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_roundtrip() {
        let r = NotifyStatusResponse {
            configured: true,
            webhooks: vec![WebhookStatus {
                index: 0,
                host: "hooks.example".into(),
                signed: true,
                last_attempt_ms: Some(1),
                last_ok: Some(true),
                last_error: None,
                delivered: 2,
                failed: 0,
            }],
            email: None,
        };
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<NotifyStatusResponse>(&s).unwrap(), r);
    }
}
