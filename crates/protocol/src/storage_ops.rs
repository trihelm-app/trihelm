//! Wire types for block devices, partitions and mounted filesystems.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskPartition {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub fs_type: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub mount_point: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskDevice {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub rotational: bool,
    #[serde(default)]
    pub removable: bool,
    #[serde(default)]
    pub partitions: Vec<DiskPartition>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StorageMount {
    pub source: String,
    pub target: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub used_pct: f32,
    #[serde(default)]
    pub inodes_total: u64,
    #[serde(default)]
    pub inodes_used: u64,
}

/// One Linux software RAID array from `/proc/mdstat`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RaidArray {
    pub device: String,
    pub name: String,
    #[serde(default)]
    pub level: String,
    /// `active`, `degraded` or `inactive`.
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub raid_disks: u32,
    #[serde(default)]
    pub active_disks: u32,
    #[serde(default)]
    pub failed_disks: u32,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub members: Vec<String>,
}

/// One device-mapper LUKS volume discovered from `/sys/block/dm-*/dm/uuid`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LuksVolume {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub backing_device: Option<String>,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DisksResponse {
    #[serde(default)]
    pub devices: Vec<DiskDevice>,
    #[serde(default)]
    pub mounts: Vec<StorageMount>,
    /// Read-only software RAID inventory (`/proc/mdstat`).
    #[serde(default)]
    pub raids: Vec<RaidArray>,
    /// Read-only LUKS/dm-crypt inventory from sysfs.
    #[serde(default)]
    pub luks: Vec<LuksVolume>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Write operations on storage devices (RAID arrays and LUKS containers).
///
/// Passphrases are wrapped in [`SecretString`] so `Debug` output never leaks them; serde
/// serializes the wrapper transparently as a normal JSON string.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

/// Ordered list of supported Linux mdadm RAID levels.
pub const RAID_LEVELS: &[&str] = &["raid0", "raid1", "raid4", "raid5", "raid6", "raid10"];

pub fn valid_raid_level(level: &str) -> bool {
    RAID_LEVELS.contains(&level)
}

pub fn raid_min_devices(level: &str) -> usize {
    match level {
        "raid0" | "raid1" => 2,
        "raid4" | "raid5" => 3,
        "raid6" | "raid10" => 4,
        _ => usize::MAX,
    }
}

/// mdadm array name: `[A-Za-z0-9][A-Za-z0-9_-]{0,31}`; mapped to `/dev/md/<name>`.
pub fn valid_raid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Conservative absolute block-device path allowlist (no traversal, no option injection).
pub fn valid_block_device_path(device: &str) -> bool {
    if !device.starts_with("/dev/") || device.len() > 128 || device.contains("//") {
        return false;
    }
    let rest = &device[5..];
    if rest.is_empty() || rest.ends_with('/') {
        return false;
    }
    if device[1..]
        .split('/')
        .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return false;
    }
    device
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
}

/// dm-crypt mapper name: `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`.
pub fn valid_luks_mapper(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// LUKS passphrase: 12–256 characters, 1024 bytes max, no control characters.
pub fn valid_luks_passphrase(passphrase: &str) -> bool {
    let chars = passphrase.chars().count();
    (12..=256).contains(&chars)
        && passphrase.len() <= 1024
        && !passphrase.chars().any(char::is_control)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RaidCreateRequest {
    pub name: String,
    pub level: String,
    #[serde(default)]
    pub devices: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RaidStopRequest {
    pub name: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LuksFormatRequest {
    pub device: String,
    pub passphrase: SecretString,
}

impl fmt::Debug for LuksFormatRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LuksFormatRequest")
            .field("device", &self.device)
            .field("passphrase", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LuksOpenRequest {
    pub device: String,
    pub mapper: String,
    pub passphrase: SecretString,
}

impl fmt::Debug for LuksOpenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LuksOpenRequest")
            .field("device", &self.device)
            .field("mapper", &self.mapper)
            .field("passphrase", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LuksCloseRequest {
    pub mapper: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageActionResponse {
    pub ok: bool,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_validators_reject_injection_and_bad_values() {
        assert!(valid_raid_name("data0"));
        assert!(valid_raid_name("nvme-raid_1"));
        assert!(!valid_raid_name(""));
        assert!(!valid_raid_name("-rf"));
        assert!(!valid_raid_name("data/0"));
        assert!(!valid_raid_name(&"a".repeat(33)));
        for level in ["raid0", "raid1", "raid4", "raid5", "raid6", "raid10"] {
            assert!(valid_raid_level(level));
        }
        assert!(!valid_raid_level("linear"));
        assert!(!valid_raid_level("--help"));
        assert_eq!(raid_min_devices("raid6"), 4);
        assert!(valid_block_device_path("/dev/sda1"));
        assert!(valid_block_device_path("/dev/disk/by-id/ata-Samsung_870"));
        assert!(valid_block_device_path("/dev/nvme0n1p1"));
        for bad in [
            "sda1",
            "/dev/",
            "/dev/../etc/passwd",
            "/dev/sda1 ",
            "/dev/sda1;rm",
            "/dev//sda1",
            "/dev/sda1/",
        ] {
            assert!(!valid_block_device_path(bad), "{bad}");
        }
        assert!(valid_luks_mapper("cryptdata"));
        assert!(valid_luks_mapper("data-1"));
        assert!(!valid_luks_mapper("-x"));
        assert!(!valid_luks_mapper(""));
        assert!(!valid_luks_mapper(&"a".repeat(65)));
        assert!(valid_luks_passphrase("trihelm-e2e-passphrase"));
        assert!(!valid_luks_passphrase("short"));
        assert!(!valid_luks_passphrase("passphrase\nwith newline"));
        assert!(!valid_luks_passphrase(&"x".repeat(257)));
    }

    #[test]
    fn secrets_redact_debug_and_serialize_transparently() {
        let req = LuksFormatRequest {
            device: "/dev/sdb".into(),
            passphrase: SecretString::new("super secret passphrase"),
        };
        assert!(!format!("{req:?}").contains("super secret"));
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"passphrase\":\"super secret passphrase\""));
        let round: LuksFormatRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(round.passphrase.expose(), "super secret passphrase");
        let open = LuksOpenRequest {
            device: "/dev/sdb".into(),
            mapper: "data".into(),
            passphrase: SecretString::new("super secret passphrase"),
        };
        assert!(!format!("{open:?}").contains("super secret"));
    }
}
