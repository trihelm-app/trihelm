//! Typed wire protocol between `trihelm-agent` and the privileged `trihelm-helper`.

use serde::{Deserialize, Serialize};

/// Version of the helper request/response envelope protocol.
pub const HELPER_PROTOCOL_VERSION: u16 = 1;

/// Typed operations accepted by `trihelm-helper`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperRequest {
    Ping,
    SystemdAction {
        scope: String,
        unit: String,
        action: String,
    },
    NftApply {
        ruleset: String,
    },
    NftRead,
    /// Run a fixed non-interactive `apt-get upgrade` (no arguments from clients).
    PackagesUpgrade,
    /// Install validated Debian packages (`apt-get install -y --no-install-recommends ...`).
    PackagesInstall {
        packages: Vec<String>,
    },
    /// Read local accounts/groups/shells (`/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/shells`).
    UsersList,
    /// Create a regular account (`useradd -m [-s shell] [-G groups] username`).
    UsersCreate {
        username: String,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default)]
        groups: Vec<String>,
    },
    /// Update shell, password lock state and/or supplementary groups (`usermod`).
    UsersUpdate {
        username: String,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default)]
        locked: Option<bool>,
        #[serde(default)]
        groups: Option<Vec<String>>,
    },
    /// Delete a regular account (`userdel [-r] username`).
    UsersDelete {
        username: String,
        #[serde(default)]
        remove_home: bool,
    },
    /// Create a regular group (`groupadd name`).
    GroupsCreate {
        name: String,
    },
    /// Delete a regular group (`groupdel name`).
    GroupsDelete {
        name: String,
    },
    /// Create a Linux mdadm RAID array (`mdadm --create /dev/md/<name> ...`).
    RaidCreate {
        name: String,
        level: String,
        devices: Vec<String>,
    },
    /// Stop an active Linux mdadm RAID array (`mdadm --stop /dev/md/<name>`).
    RaidStop {
        name: String,
    },
    /// Format a block device with LUKS2 (`cryptsetup luksFormat`, passphrase via stdin).
    LuksFormat {
        device: String,
        passphrase: crate::storage_ops::SecretString,
    },
    /// Open a LUKS container (`cryptsetup open`, passphrase via stdin).
    LuksOpen {
        device: String,
        mapper: String,
        passphrase: crate::storage_ops::SecretString,
    },
    /// Close an active LUKS mapper (`cryptsetup close <mapper>`).
    LuksClose {
        mapper: String,
    },
    /// Verify a signed Trihelm server update archive and install agent/helper/ctl/web
    /// atomically with backups and a post-restart health watcher.
    TrihelmInstall {
        version: String,
        archive_path: String,
        checksums_path: String,
        signature_path: String,
        health_url: String,
    },
}

/// One request line sent by the agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelperEnvelope {
    pub v: u16,
    pub id: u64,
    pub request: HelperRequest,
}

/// One response line sent by the helper.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelperResponse {
    pub v: u16,
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Conservative allowlist for systemd unit names passed as a single argv value.
pub fn valid_systemd_unit(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '-'))
}

/// Allowlisted systemd actions.
pub fn valid_system_action(action: &str) -> bool {
    matches!(
        action,
        "start" | "stop" | "restart" | "reload" | "enable" | "disable" | "reset-failed"
    )
}

/// Debian package name allowlist (`[a-z0-9][a-z0-9+.-]{0,127}`).
pub fn valid_package_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    first_ok
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
        })
}

/// Conservative allowlist for local account/group names (`[a-z_][a-z0-9_-]{0,31}`).
pub fn valid_os_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 32 {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Basic shell path allowlist validation; the helper additionally requires the shell to
/// exist and be listed in `/etc/shells`.
pub fn valid_os_shell(shell: &str) -> bool {
    if shell.is_empty() || shell.len() > 128 || !shell.starts_with('/') || shell == "/" {
        return false;
    }
    if shell
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'+' | b'-')))
    {
        return false;
    }
    !shell.split('/').any(|part| part == ".." || part == ".")
}

/// Absolute path accepted by the helper (no NUL, no `..`, bounded length).
pub fn valid_helper_absolute_path(path: &str) -> bool {
    path.len() <= 4096
        && path.starts_with('/')
        && !path.contains('\0')
        && !path.split('/').any(|part| part == "..")
}

/// Health endpoint the updater watcher may poll: loopback HTTP only.
pub fn valid_update_health_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let Some((host_port, path)) = rest.split_once('/') else {
        return false;
    };
    if path != "health" {
        return false;
    }
    let port = if let Some(port) = host_port.strip_prefix("127.0.0.1:") {
        port
    } else if let Some(port) = host_port.strip_prefix("[::1]:") {
        port
    } else {
        return false;
    };
    port.parse::<u16>().is_ok_and(|p| p > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_os_names_and_shells() {
        assert!(valid_os_name("alice"));
        assert!(valid_os_name("_svc-1"));
        assert!(!valid_os_name("Alice"));
        assert!(!valid_os_name("-bad"));
        assert!(!valid_os_name("bad name"));
        assert!(!valid_os_name(&"a".repeat(33)));
        assert!(valid_os_shell("/bin/bash"));
        assert!(valid_os_shell("/usr/bin/zsh"));
        assert!(!valid_os_shell("bash"));
        assert!(!valid_os_shell("/bin/bash -c"));
        assert!(!valid_os_shell("/bin/../evil"));
        assert!(!valid_os_shell("/"));
    }
}
