//! Wire types for file operations, search and trash.

use serde::{Deserialize, Serialize};

use crate::ops::FileEntry;

/// What to do when an operation's target already exists.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    #[default]
    Fail,
    Overwrite,
    KeepBoth,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsMkdirRequest {
    /// Existing parent directory.
    pub path: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsRenameRequest {
    pub path: String,
    pub new_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsMoveRequest {
    pub paths: Vec<String>,
    pub dest_dir: String,
    #[serde(default)]
    pub on_conflict: ConflictPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsCopyRequest {
    pub paths: Vec<String>,
    pub dest_dir: String,
    #[serde(default)]
    pub on_conflict: ConflictPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsEntryResponse {
    pub entry: FileEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsEntryResult {
    pub source: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsBatchResponse {
    pub results: Vec<FsEntryResult>,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsSearchRequest {
    pub root: String,
    pub query: String,
    #[serde(default = "default_search_limit")]
    pub limit: u32,
}

fn default_search_limit() -> u32 {
    200
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsSearchResponse {
    #[serde(default)]
    pub entries: Vec<FileEntry>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrashEntry {
    pub id: String,
    pub name: String,
    pub original_path: String,
    pub kind: String,
    pub size: u64,
    pub deleted_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrashListResponse {
    #[serde(default)]
    pub entries: Vec<TrashEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsRestoreRequest {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsTrashDeleteRequest {
    pub id: String,
}

/// Chunked file download (`fs.download`): returns up to 32 KiB of raw bytes per call.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsDownloadRequest {
    pub path: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsDownloadResponse {
    pub path: String,
    pub size: u64,
    pub offset: u64,
    pub length: u64,
    pub eof: bool,
    pub content_base64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsUploadBeginRequest {
    /// Full target file path inside a configured file root.
    pub path: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsUploadBeginResponse {
    pub upload_id: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsUploadChunkRequest {
    pub upload_id: String,
    pub offset: u64,
    pub content_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsUploadChunkResponse {
    pub upload_id: String,
    pub written: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsUploadFinishRequest {
    pub upload_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsUploadFinishResponse {
    pub entry: FileEntry,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_policy_uses_snake_case_and_fail_default() {
        let req: FsMoveRequest =
            serde_json::from_str(r#"{"paths":["/a"],"dest_dir":"/b"}"#).unwrap();
        assert_eq!(req.on_conflict, ConflictPolicy::Fail);
        let req: FsCopyRequest =
            serde_json::from_str(r#"{"paths":[],"dest_dir":"/b","on_conflict":"keep_both"}"#)
                .unwrap();
        assert_eq!(req.on_conflict, ConflictPolicy::KeepBoth);
        assert_eq!(
            serde_json::to_string(&ConflictPolicy::Overwrite).unwrap(),
            r#""overwrite""#
        );
    }

    #[test]
    fn search_limit_defaults_to_200() {
        let req: FsSearchRequest = serde_json::from_str(r#"{"root":"/a","query":"x"}"#).unwrap();
        assert_eq!(req.limit, 200);
    }

    #[test]
    fn delete_response_trash_id_defaults_for_old_payloads() {
        let resp: crate::FsDeleteResponse =
            serde_json::from_str(r#"{"ok":true,"trashed_to":"/trash/x"}"#).unwrap();
        assert!(resp.trash_id.is_none());
    }
}
