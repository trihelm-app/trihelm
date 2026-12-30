//! State backup/restore wire types.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupEntryInfo {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupInfo {
    pub id: String,
    pub created_at_ms: u64,
    pub size_bytes: u64,
    pub sha256: String,
    pub app_version: String,
    pub entries: Vec<BackupEntryInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingRestoreInfo {
    pub backup_id: String,
    pub staged_at_ms: u64,
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupListResponse {
    #[serde(default)]
    pub backups: Vec<BackupInfo>,
    #[serde(default)]
    pub pending_restore: Option<PendingRestoreInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupIdRequest {
    #[serde(default)]
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupVerifyResponse {
    pub ok: bool,
    pub id: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub entries: Vec<BackupEntryInfo>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupDownloadRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupDownloadResponse {
    pub id: String,
    pub size_bytes: u64,
    pub offset: u64,
    pub length: u64,
    pub eof: bool,
    pub content_base64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupRestoreRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupRestoreResponse {
    pub ok: bool,
    pub message: String,
    pub restart_required: bool,
    #[serde(default)]
    pub safety_backup: Option<String>,
    #[serde(default)]
    pub pending_restore: Option<PendingRestoreInfo>,
}
