//! Monitor wire types: snapshots, processes, history, alerts.

use serde::{Deserialize, Serialize};

/// CPU utilisation percentages and static characteristics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct CpuStats {
    pub total_pct: f32,
    pub user_pct: f32,
    pub system_pct: f32,
    pub iowait_pct: f32,
    pub steal_pct: f32,
    pub cores_pct: Vec<f32>,
    pub load: [f32; 3],
    pub freq_mhz: u32,
    pub temp_c: Option<f32>,
    pub core_temps_c: Vec<Option<f32>>,
}

/// Memory and swap counters in bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct MemStats {
    pub total: u64,
    pub used: u64,
    pub available: u64,
    pub cached: u64,
    pub free: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub swap_free: u64,
}

/// Pressure stall information (percent averages).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PsiStats {
    pub cpu_some10: f32,
    pub cpu_some60: f32,
    pub cpu_some300: f32,
    pub mem_some10: f32,
    pub mem_full10: f32,
    pub io_some10: f32,
    pub io_full10: f32,
}

/// Per-block-device I/O rates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DiskIo {
    pub dev: String,
    pub read_bps: u64,
    pub write_bps: u64,
    pub read_iops: f32,
    pub write_iops: f32,
    pub util_pct: f32,
    pub await_ms: f32,
}

/// Filesystem usage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct MountInfo {
    pub mount: String,
    pub dev: String,
    pub fs: String,
    pub total: u64,
    pub used: u64,
    pub avail: u64,
    pub used_pct: f32,
    pub inode_used_pct: Option<f32>,
}

/// Per-interface network counters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct NetStats {
    pub name: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_total: u64,
    pub tx_total: u64,
    pub rx_errs: u64,
    pub tx_errs: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
    pub operstate: String,
    pub speed_mbps: Option<u32>,
}

/// Socket summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SocketsStats {
    pub used: u32,
    pub tcp_inuse: u32,
    pub tcp_estab: u32,
    pub tcp_tw: u32,
    pub udp_inuse: u32,
    pub listening_ports: u32,
}

/// One hwmon sensor reading.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sensor {
    pub id: String,
    pub chip: String,
    pub label: String,
    /// `"temp"` or `"fan"`.
    pub kind: String,
    pub value: f32,
    pub unit: String,
    pub crit: Option<f32>,
}

/// Temperatures selected for the UI (package + per-core).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Temps {
    pub package_c: Option<f32>,
    pub package_crit_c: Option<f32>,
    pub cores: Vec<Option<f32>>,
    pub max_c: Option<f32>,
}

/// One monitor snapshot (normally 1 Hz).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct MonitorSnapshot {
    pub ts_ms: u64,
    pub seq: u64,
    pub uptime_s: u64,
    pub hostname: String,
    pub cpu: CpuStats,
    pub mem: MemStats,
    pub psi: Option<PsiStats>,
    pub disks: Vec<DiskIo>,
    pub mounts: Vec<MountInfo>,
    pub nets: Vec<NetStats>,
    pub sockets: SocketsStats,
    pub sensors: Vec<Sensor>,
    pub temps: Temps,
}

/// One process row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub start_time: u64,
    pub name: String,
    pub cmd: String,
    pub user: String,
    pub state: String,
    pub threads: u32,
    pub cpu_pct: f32,
    pub rss_bytes: u64,
    pub cpu_time_ms: u64,
}

/// `monitor.processes.list` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessesRequest {
    #[serde(default = "default_sort")]
    pub sort: String,
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default)]
    pub filter: String,
}

fn default_sort() -> String {
    "cpu".into()
}
fn default_limit() -> u32 {
    200
}

impl Default for ProcessesRequest {
    fn default() -> Self {
        Self {
            sort: default_sort(),
            limit: default_limit(),
            filter: String::new(),
        }
    }
}

/// `monitor.processes.list` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessesResponse {
    pub ts_ms: u64,
    pub total: u32,
    pub procs: Vec<ProcessInfo>,
}

/// `monitor.process.signal` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessSignalRequest {
    pub pid: u32,
    pub start_time: u64,
    /// `SIGTERM`, `SIGKILL`, `SIGHUP`, `SIGINT` or `SIGUSR1`.
    pub signal: String,
}

/// `monitor.process.signal` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessSignalResponse {
    pub pid: u32,
    pub signal: String,
}

/// History window.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum HistoryRange {
    #[serde(rename = "15m")]
    M15,
    #[serde(rename = "1h")]
    H1,
    #[serde(rename = "24h")]
    H24,
    #[serde(rename = "7d")]
    D7,
    #[serde(rename = "30d")]
    D30,
    #[serde(rename = "90d")]
    D90,
}

impl HistoryRange {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "15m" => Some(Self::M15),
            "1h" => Some(Self::H1),
            "24h" => Some(Self::H24),
            "7d" => Some(Self::D7),
            "30d" => Some(Self::D30),
            "90d" => Some(Self::D90),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::M15 => "15m",
            Self::H1 => "1h",
            Self::H24 => "24h",
            Self::D7 => "7d",
            Self::D30 => "30d",
            Self::D90 => "90d",
        }
    }

    pub fn duration_ms(self) -> u64 {
        match self {
            Self::M15 => 15 * 60 * 1000,
            Self::H1 => 60 * 60 * 1000,
            Self::H24 => 24 * 60 * 60 * 1000,
            Self::D7 => 7 * 24 * 60 * 60 * 1000,
            Self::D30 => 30 * 24 * 60 * 60 * 1000,
            Self::D90 => 90 * 24 * 60 * 60 * 1000,
        }
    }
}

/// Maximum number of series accepted by `monitor.history.get`.
pub const MAX_HISTORY_METRICS: usize = 32;

/// Maximum total points returned across all series in one `monitor.history.get` response.
pub const MAX_HISTORY_POINTS: usize = 10_000;

/// `monitor.history.get` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryRequest {
    pub range: String,
    #[serde(default)]
    pub metrics: Vec<String>,
}

/// One series of `[timestamp_ms, value]` points.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Series {
    pub name: String,
    pub unit: String,
    pub points: Vec<[f64; 2]>,
}

/// `monitor.history.get` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HistoryResponse {
    pub range: String,
    /// `"1s"`, `"1m"` or `"1h"`.
    pub step: String,
    pub series: Vec<Series>,
}

/// Alert state change / current alert row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertEvent {
    pub rule: String,
    /// `"warning"` or `"critical"`.
    pub severity: String,
    pub active: bool,
    pub value: f32,
    pub threshold: f32,
    pub since_ms: u64,
    pub title: String,
    pub message: String,
}

/// `monitor.alerts.list` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertsResponse {
    pub active: Vec<AlertEvent>,
    pub recent: Vec<AlertEvent>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_range_roundtrip() {
        for r in [
            HistoryRange::M15,
            HistoryRange::H1,
            HistoryRange::H24,
            HistoryRange::D7,
            HistoryRange::D30,
            HistoryRange::D90,
        ] {
            assert_eq!(HistoryRange::parse(r.as_str()), Some(r));
            let s = serde_json::to_string(&r).unwrap();
            assert_eq!(serde_json::from_str::<HistoryRange>(&s).unwrap(), r);
        }
        assert_eq!(HistoryRange::parse("nope"), None);
    }

    #[test]
    fn snapshot_roundtrip() {
        let snap = MonitorSnapshot {
            ts_ms: 1_767_225_600_000,
            seq: 7,
            uptime_s: 42,
            hostname: "server".into(),
            cpu: CpuStats {
                total_pct: 12.5,
                cores_pct: vec![1.0, 2.0],
                load: [0.5, 0.4, 0.3],
                ..Default::default()
            },
            mem: MemStats {
                total: 1024,
                used: 512,
                ..Default::default()
            },
            ..Default::default()
        };
        let s = serde_json::to_string(&snap).unwrap();
        assert_eq!(serde_json::from_str::<MonitorSnapshot>(&s).unwrap(), snap);
    }

    #[test]
    fn processes_request_defaults() {
        let r: ProcessesRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(r.sort, "cpu");
        assert_eq!(r.limit, 200);
        assert!(r.filter.is_empty());
    }

    #[test]
    fn process_signal_roundtrip() {
        let r = ProcessSignalRequest {
            pid: 42,
            start_time: 12345,
            signal: "SIGTERM".into(),
        };
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<ProcessSignalRequest>(&s).unwrap(), r);
    }
}
