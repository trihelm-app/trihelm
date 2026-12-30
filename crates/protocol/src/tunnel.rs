//! Remote access via OpenTunnel (embedded outbound tunnel client).

use serde::{Deserialize, Serialize};

/// `tunnel.status` / `tunnel.enable` / `tunnel.disable` response. No secrets are included;
/// the public URL embeds the random route name and should still be treated as sensitive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelStatusResponse {
    /// Whether remote access is desired (persisted across restarts).
    pub enabled: bool,
    /// `disabled`, `connecting`, `connected`, `reconnecting` or `error`.
    pub phase: String,
    #[serde(default)]
    pub url: Option<String>,
    /// Local loopback target the tunnel forwards to (e.g. `127.0.0.1:8787`).
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub connected_at: Option<u64>,
    #[serde(default)]
    pub connections: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_roundtrips_and_defaults_optional_fields() {
        let status = TunnelStatusResponse {
            enabled: true,
            phase: "connected".into(),
            url: Some("https://abc.example.opentunnel.xyz".into()),
            target: Some("127.0.0.1:8787".into()),
            last_error: None,
            connected_at: Some(42),
            connections: 2,
        };
        let json = serde_json::to_string(&status).unwrap();
        let parsed: TunnelStatusResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, status);
        let minimal: TunnelStatusResponse =
            serde_json::from_str(r#"{"enabled":false,"phase":"disabled"}"#).unwrap();
        assert!(minimal.url.is_none() && minimal.connections == 0);
    }
}
