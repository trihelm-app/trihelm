//! Terminal session wire types.

use serde::{Deserialize, Serialize};

/// Public description of a terminal session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalSessionInfo {
    pub id: String,
    pub title: String,
    pub cwd: String,
    pub cols: u16,
    pub rows: u16,
    pub created_at: u64,
    pub attached: bool,
    pub exited: bool,
    pub exit_code: Option<i32>,
}

/// `terminal.sessions.create` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalCreateRequest {
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    /// Id of a saved [`SshProfile`] to open an interactive SSH session instead of a local shell.
    #[serde(default)]
    pub ssh_profile: Option<String>,
}

fn default_cols() -> u16 {
    120
}
fn default_rows() -> u16 {
    32
}

impl Default for TerminalCreateRequest {
    fn default() -> Self {
        Self {
            cols: default_cols(),
            rows: default_rows(),
            ssh_profile: None,
        }
    }
}

/// Saved SSH connection profile (never contains passwords or other secrets;
/// password auth happens interactively inside the PTY).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub key_path: Option<String>,
    pub created_at_ms: u64,
}

/// `terminal.profiles.create` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshProfileCreateRequest {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub key_path: Option<String>,
}

/// `terminal.profiles.list` result.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshProfileListResponse {
    #[serde(default)]
    pub profiles: Vec<SshProfile>,
}

/// `terminal.profiles.delete` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshProfileDeleteRequest {
    pub id: String,
}

/// `terminal.profiles.delete` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshProfileDeleteResponse {
    pub deleted: bool,
}

/// `terminal.sessions.create` result. The client requests a one-time
/// terminal ticket via `POST /api/v1/auth/ws-ticket` with `session_id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalCreateResponse {
    pub session_id: String,
    pub ws_path: String,
    pub info: TerminalSessionInfo,
}

/// `terminal.sessions.list` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalListResponse {
    pub sessions: Vec<TerminalSessionInfo>,
}

/// `terminal.sessions.close` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalCloseRequest {
    pub session_id: String,
}

/// JSON control frames sent as WebSocket text frames on the terminal socket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TerminalControl {
    Resize {
        cols: u16,
        rows: u16,
    },
    Ping,
    Pong,
    Exit {
        code: i32,
    },
    /// Output sequence marker; sent once after attach/replay.
    Meta {
        seq: u64,
        #[serde(default)]
        replay: bool,
        /// True when the requested cursor was older than the ring buffer (client must reset).
        #[serde(default)]
        stale: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_control_roundtrip() {
        let c = TerminalControl::Resize {
            cols: 100,
            rows: 30,
        };
        let s = serde_json::to_string(&c).unwrap();
        assert_eq!(s, r#"{"type":"resize","cols":100,"rows":30}"#);
        assert_eq!(serde_json::from_str::<TerminalControl>(&s).unwrap(), c);
        let m: TerminalControl = serde_json::from_str(r#"{"type":"meta","seq":5}"#).unwrap();
        assert_eq!(
            m,
            TerminalControl::Meta {
                seq: 5,
                replay: false,
                stale: false
            }
        );
    }

    #[test]
    fn create_request_defaults() {
        let r: TerminalCreateRequest = serde_json::from_str("{}").unwrap();
        assert_eq!((r.cols, r.rows), (120, 32));
        assert_eq!(r.ssh_profile, None);
        let r: TerminalCreateRequest =
            serde_json::from_str(r#"{"cols":90,"rows":20,"ssh_profile":"p1"}"#).unwrap();
        assert_eq!(r.ssh_profile.as_deref(), Some("p1"));
    }

    #[test]
    fn ssh_profile_roundtrip() {
        let p = SshProfile {
            id: "p1".into(),
            name: "Дом".into(),
            host: "192.0.2.10".into(),
            port: 22,
            user: "admin".into(),
            key_path: Some("/home/admin/.ssh/id_ed25519".into()),
            created_at_ms: 42,
        };
        let s = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<SshProfile>(&s).unwrap(), p);
        let list = SshProfileListResponse { profiles: vec![p] };
        let s = serde_json::to_string(&list).unwrap();
        assert_eq!(
            serde_json::from_str::<SshProfileListResponse>(&s).unwrap(),
            list
        );
        let req: SshProfileCreateRequest =
            serde_json::from_str(r#"{"name":"Дом","host":"server","port":22,"user":"admin"}"#)
                .unwrap();
        assert_eq!(req.key_path, None);
    }
}
