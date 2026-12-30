//! Wire types for the Docker, network, files, services and resources modules.

use serde::{Deserialize, Serialize};

use crate::monitor::{MonitorSnapshot, ProcessInfo};

// ---- Docker ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerSummary {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    #[serde(default)]
    pub ports: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainersResponse {
    #[serde(default)]
    pub containers: Vec<ContainerSummary>,
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerActionRequest {
    pub id: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerLogsRequest {
    pub id: String,
    #[serde(default)]
    pub tail: Option<u32>,
    #[serde(default)]
    pub since: Option<u64>,
    #[serde(default)]
    pub timestamps: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerLogsResponse {
    pub logs: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpsActionResponse {
    pub ok: bool,
    pub message: String,
}

// ---- Network ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetInterface {
    pub name: String,
    #[serde(default)]
    pub addrs: Vec<String>,
    pub mac: String,
    pub state: String,
    pub mtu: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(default)]
    pub speed_mbps: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InterfacesResponse {
    pub interfaces: Vec<NetInterface>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetPort {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    pub state: String,
    #[serde(default)]
    pub process: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortsResponse {
    pub ports: Vec<NetPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetConnection {
    pub proto: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    #[serde(default)]
    pub process: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionsResponse {
    pub connections: Vec<NetConnection>,
}

// ---- Files ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub mtime_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsListRequest {
    pub path: String,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsListResponse {
    pub path: String,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub roots: Vec<String>,
    pub entries: Vec<FileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsReadRequest {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsReadResponse {
    pub path: String,
    pub size: u64,
    pub content: String,
    pub binary: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsDeleteRequest {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsDeleteResponse {
    pub ok: bool,
    pub trashed_to: Option<String>,
    #[serde(default)]
    pub trash_id: Option<String>,
}

// ---- Services ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    pub scope: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServicesListRequest {
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServicesResponse {
    pub scope: String,
    pub services: Vec<ServiceInfo>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceLogsRequest {
    pub name: String,
    pub scope: String,
    #[serde(default)]
    pub lines: Option<u32>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub priority: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceLogsResponse {
    pub name: String,
    pub logs: String,
}

/// `logs.journal.query` params: global journald log browser filters.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalQueryRequest {
    /// `system` (default) or `user`.
    #[serde(default)]
    pub scope: Option<String>,
    /// Number of lines from the end (default 200, clamped 1..=2000).
    #[serde(default)]
    pub lines: Option<u32>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub unit: Option<String>,
    /// Optional `journalctl --grep` pattern.
    #[serde(default)]
    pub grep: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalQueryResponse {
    pub scope: String,
    pub logs: String,
    #[serde(default)]
    pub error: Option<String>,
}

/// One upgradable OS package (read-only apt list).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageUpdate {
    pub name: String,
    pub new_version: String,
    #[serde(default)]
    pub old_version: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackagesListResponse {
    pub packages: Vec<PackageUpdate>,
    pub available: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackagesUpgradeResponse {
    pub ok: bool,
    pub message: String,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceActionRequest {
    pub name: String,
    pub scope: String,
    pub action: String,
}

// ---- Resources ----

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ResourcesResponse {
    pub snapshot: MonitorSnapshot,
    #[serde(default)]
    pub top_cpu: Vec<ProcessInfo>,
    #[serde(default)]
    pub top_mem: Vec<ProcessInfo>,
}
