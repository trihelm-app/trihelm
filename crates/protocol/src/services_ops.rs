//! Wire types for service details (`services.show`).

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct ServicesShowRequest {
    pub name: String,
    pub scope: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceDetail {
    pub name: String,
    pub scope: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
    #[serde(default)]
    pub fragment_path: Option<String>,
    #[serde(default)]
    pub unit_file_state: Option<String>,
    #[serde(default)]
    pub main_pid: Option<u32>,
    #[serde(default)]
    pub exec_main: Option<String>,
    #[serde(default)]
    pub memory_current: Option<u64>,
    #[serde(default)]
    pub tasks_current: Option<u64>,
    #[serde(default)]
    pub result: Option<String>,
}
