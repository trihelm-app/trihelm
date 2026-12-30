//! Wire types for Docker container details, stats, logs filters and compose control.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerPort {
    #[serde(default)]
    pub host_ip: Option<String>,
    #[serde(default)]
    pub host_port: Option<u16>,
    pub container_port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerMount {
    pub kind: String,
    pub source: String,
    pub destination: String,
    pub rw: bool,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerDetail {
    pub id: String,
    pub name: String,
    pub image: String,
    pub image_id: String,
    pub command: String,
    pub state: String,
    pub status: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub health: Option<String>,
    #[serde(default)]
    pub restart_policy: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub ports: Vec<ContainerPort>,
    #[serde(default)]
    pub mounts: Vec<ContainerMount>,
    #[serde(default)]
    pub networks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerGetRequest {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerStatsRequest {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContainerStats {
    pub cpu_pct: f32,
    pub mem_used_bytes: u64,
    pub mem_limit_bytes: u64,
    pub mem_pct: f32,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub blk_read_bytes: u64,
    pub blk_write_bytes: u64,
    pub pids: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeProject {
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub config_files: Vec<String>,
    #[serde(default)]
    pub running: u32,
    #[serde(default)]
    pub total: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeListResponse {
    #[serde(default)]
    pub projects: Vec<ComposeProject>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeActionRequest {
    pub project: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeActionResponse {
    pub ok: bool,
    pub message: String,
    pub output: String,
}

/// Built-in compose application template for the stack catalog.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackTemplate {
    pub id: String,
    pub title: String,
    pub description: String,
    pub category: String,
    /// Suggested valid compose project name.
    pub default_project: String,
    pub compose_yaml: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackTemplateListResponse {
    pub templates: Vec<StackTemplate>,
}

/// Managed stack written under `<data_dir>/stacks/<project>/`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackInfo {
    pub project: String,
    /// `"template"`, `"compose"` or `"git"`.
    pub source: String,
    pub directory: String,
    pub compose_file: String,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub git_url: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    /// Names of variables written to `.env` in the stack directory (secrets are not listed).
    #[serde(default)]
    pub env_keys: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackListResponse {
    pub stacks: Vec<StackInfo>,
    #[serde(default)]
    pub error: Option<String>,
}

/// `docker.stack.deploy` params.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackDeployRequest {
    /// Compose project name (also the managed directory name).
    pub project: String,
    /// `template`, `compose` (inline YAML) or `git`.
    pub source: String,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub compose_yaml: Option<String>,
    /// Git clone URL: https, ssh, git@, loopback http or absolute local path.
    #[serde(default)]
    pub git_url: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    /// Compose file path inside the repository (defaults to the common names).
    #[serde(default)]
    pub compose_path: Option<String>,
    /// Environment variables written to `<stack>/.env` (KEY=VALUE, max 100 entries).
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackDeployResponse {
    pub ok: bool,
    pub message: String,
    pub output: String,
    pub project: String,
    pub source: String,
    pub compose_file: String,
}
