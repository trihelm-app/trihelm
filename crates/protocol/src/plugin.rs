//! Out-of-process plugin protocol types (one-shot JSON-RPC over stdio).

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginMethod {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub methods: Vec<PluginMethod>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub methods: Vec<PluginMethod>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginListResponse {
    #[serde(default)]
    pub plugins: Vec<PluginInfo>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginCallRequest {
    pub plugin: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginCallResponse {
    pub plugin: String,
    pub method: String,
    pub result: Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_manifest_defaults_and_call_request_serde() {
        let manifest: PluginManifest = serde_json::from_str(
            r#"{"id":"hello","name":"Hello","version":"0.1.0","executable":"run.sh"}"#,
        )
        .unwrap();
        assert!(manifest.args.is_empty());
        assert!(manifest.methods.is_empty());
        assert!(manifest.timeout_ms.is_none());
        let req: PluginCallRequest =
            serde_json::from_str(r#"{"plugin":"hello","method":"greet"}"#).unwrap();
        assert_eq!(req.params, Value::Null);
        let resp = PluginCallResponse {
            plugin: "hello".into(),
            method: "greet".into(),
            result: serde_json::json!({"ok": true}),
        };
        let round: PluginCallResponse =
            serde_json::from_str(&serde_json::to_string(&resp).unwrap()).unwrap();
        assert_eq!(round, resp);
    }
}
