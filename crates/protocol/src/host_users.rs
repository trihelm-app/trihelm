//! Host OS users/groups management (typed helper operations, Debian/Ubuntu style).

use serde::{Deserialize, Serialize};

/// One local account from `/etc/passwd` + `/etc/shadow` + `/etc/group`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostUser {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub primary_group: String,
    #[serde(default)]
    pub gecos: String,
    #[serde(default)]
    pub home: String,
    pub shell: String,
    /// Password is locked (`!`/`*` prefix in `/etc/shadow` or absent).
    pub locked: bool,
    /// System account (uid < 1000 or nobody): list-only, mutations rejected.
    #[serde(default)]
    pub system: bool,
    /// Ui/helper protection: root, system accounts, the agent account and uid 65534.
    #[serde(default)]
    pub protected: bool,
    /// Supplementary groups (not the primary group).
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostGroup {
    pub name: String,
    pub gid: u32,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub system: bool,
}

/// `host.users.list` response. Missing helper returns `available: false` with `error`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostUsersListResponse {
    pub available: bool,
    #[serde(default)]
    pub users: Vec<HostUser>,
    #[serde(default)]
    pub groups: Vec<HostGroup>,
    /// Shells from `/etc/shells` (or the built-in fallback list).
    #[serde(default)]
    pub shells: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostUserCreateRequest {
    pub username: String,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostUserUpdateRequest {
    pub username: String,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub locked: Option<bool>,
    /// Replacement set of supplementary groups; `Some([])` clears them.
    #[serde(default)]
    pub groups: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostUserDeleteRequest {
    pub username: String,
    /// Also remove the home directory (`/home/<user>` only).
    #[serde(default)]
    pub remove_home: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostGroupRequest {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostUserActionResponse {
    pub ok: bool,
    pub message: String,
}
