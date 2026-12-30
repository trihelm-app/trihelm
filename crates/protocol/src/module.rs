//! Module manifest and UI contribution types.

use serde::{Deserialize, Serialize};

/// A screen contribution registered by a module. The client maps `screen` to a
/// compiled Rune screen; unknown screens show an "update the client" placeholder.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UiContribution {
    pub screen: String,
    pub title: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub order: u32,
}

/// A permission a module may require for its RPC methods.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionSpec {
    pub id: String,
    pub description: String,
}

/// Static description of a module, returned in `core.hello`/`core.modules.list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleManifest {
    pub id: String,
    pub version: String,
    pub protocol_min: u16,
    #[serde(default)]
    pub permissions: Vec<PermissionSpec>,
    #[serde(default)]
    pub ui: Option<UiContribution>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_roundtrip() {
        let m = ModuleManifest {
            id: "system".into(),
            version: "0.1.0".into(),
            protocol_min: 1,
            permissions: vec![PermissionSpec {
                id: "monitor.read".into(),
                description: "Просмотр метрик".into(),
            }],
            ui: Some(UiContribution {
                screen: "monitor".into(),
                title: "Монитор".into(),
                icon: "activity".into(),
                order: 20,
            }),
        };
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(serde_json::from_str::<ModuleManifest>(&s).unwrap(), m);
    }
}
