//! State backup/restore: consistent SQLite snapshot + secrets/TLS/config files in a
//! self-describing archive, verification, chunked download and deferred (restart-time)
//! restore with an automatic pre-restore safety backup.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use trihelm_protocol::{
    BackupDownloadRequest, BackupDownloadResponse, BackupEntryInfo, BackupInfo, BackupListResponse,
    BackupRestoreResponse, BackupVerifyResponse, PendingRestoreInfo, now_ms,
};

use crate::config::AppConfig;
use crate::crypto::random_token;

const MAGIC: &[u8] = b"TRHELMBAK1\n";
const FORMAT_VERSION: u32 = 1;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_HEADER_BYTES: u32 = 1024 * 1024;
const MAX_ENTRIES: usize = 32;
const MAX_BACKUPS: usize = 20;
const DOWNLOAD_CHUNK: usize = 32 * 1024;
const PENDING_FILE: &str = "restore.pending.json";
const STAGING_DIR: &str = "restore-staging";

/// Files allowed inside a backup archive. Only these paths are ever read, extracted or
/// moved during restore; archive paths are validated against this list.
const ARCHIVE_PATHS: &[&str] = &[
    "trihelm.db",
    "master.key",
    "tls/cert.pem",
    "tls/key.pem",
    "ssh_profiles.json",
    "firewall.json",
    "opentunnel/state.json",
];

/// Current-state paths moved aside before applying a pending restore (includes WAL/SHM
/// sidecars so a stale SQLite WAL can never be paired with a restored main DB).
fn managed_paths() -> Vec<&'static str> {
    vec![
        "trihelm.db",
        "trihelm.db-wal",
        "trihelm.db-shm",
        "master.key",
        "tls/cert.pem",
        "tls/key.pem",
        "ssh_profiles.json",
        "firewall.json",
        "opentunnel/state.json",
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArchiveManifest {
    format_version: u32,
    created_at_ms: u64,
    app_version: String,
    entries: Vec<BackupEntryInfo>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn valid_backup_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id.starts_with("bak_")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn backups_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("backups")
}

fn archive_path(data_dir: &Path, id: &str) -> Result<PathBuf, String> {
    if !valid_backup_id(id) {
        return Err("некорректный id резервной копии".into());
    }
    Ok(backups_dir(data_dir).join(format!("{id}.trhbak")))
}

fn allowed_path(path: &str) -> bool {
    ARCHIVE_PATHS.contains(&path)
}

fn ensure_dir_private(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("не удалось создать {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::crypto::write_private_file(path, bytes)
        .map_err(|e| format!("не удалось записать {}: {e}", path.display()))
}

fn encode_archive(manifest: &ArchiveManifest, payloads: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let header = serde_json::to_vec(manifest).map_err(|e| format!("manifest: {e}"))?;
    if header.len() > MAX_HEADER_BYTES as usize {
        return Err("слишком большой заголовок архива".into());
    }
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(&header);
    for payload in payloads {
        out.extend_from_slice(payload);
    }
    if out.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err("резервная копия превышает лимит 128 МиБ".into());
    }
    Ok(out)
}

fn decode_archive(bytes: &[u8]) -> Result<(ArchiveManifest, Vec<Vec<u8>>), String> {
    if bytes.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err("архив превышает лимит 128 МиБ".into());
    }
    if !bytes.starts_with(MAGIC) {
        return Err("неизвестный формат архива".into());
    }
    let rest = &bytes[MAGIC.len()..];
    if rest.len() < 4 {
        return Err("усечённый заголовок архива".into());
    }
    let header_len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
    if header_len == 0 || header_len > MAX_HEADER_BYTES {
        return Err("некорректная длина заголовка архива".into());
    }
    let header_end = 4usize
        .checked_add(header_len as usize)
        .ok_or_else(|| "переполнение заголовка".to_string())?;
    if rest.len() < header_end {
        return Err("усечённый заголовок архива".into());
    }
    let manifest: ArchiveManifest = serde_json::from_slice(&rest[4..header_end])
        .map_err(|e| format!("некорректный manifest архива: {e}"))?;
    if manifest.format_version != FORMAT_VERSION {
        return Err(format!(
            "неподдерживаемая версия формата архива: {}",
            manifest.format_version
        ));
    }
    if manifest.entries.is_empty() || manifest.entries.len() > MAX_ENTRIES {
        return Err("некорректное число файлов в архиве".into());
    }
    let mut seen = std::collections::HashSet::new();
    for entry in &manifest.entries {
        if !allowed_path(&entry.path) {
            return Err(format!("запрещённый путь в архиве: {}", entry.path));
        }
        if !seen.insert(entry.path.as_str()) {
            return Err(format!("дублирующийся путь в архиве: {}", entry.path));
        }
        if entry.size_bytes > MAX_ARCHIVE_BYTES {
            return Err("слишком большой файл в архиве".into());
        }
    }
    let mut payloads = Vec::with_capacity(manifest.entries.len());
    let mut cursor = header_end;
    for entry in &manifest.entries {
        let end = cursor
            .checked_add(entry.size_bytes as usize)
            .ok_or_else(|| "переполнение размера архива".to_string())?;
        if end > rest.len() {
            return Err(format!(
                "архив усечён: не хватает данных для {}",
                entry.path
            ));
        }
        let payload = rest[cursor..end].to_vec();
        if sha256_hex(&payload) != entry.sha256 {
            return Err(format!("несовпадение SHA-256 для {}", entry.path));
        }
        payloads.push(payload);
        cursor = end;
    }
    if cursor != rest.len() {
        return Err("в архиве есть лишние данные после файлов".into());
    }
    Ok((manifest, payloads))
}

/// Create a consistent backup under `<data_dir>/backups/<id>.trhbak` (mode 0600).
/// Returns metadata; old backups beyond the newest 20 are pruned.
pub async fn create_backup(
    pool: &SqlitePool,
    data_dir: &Path,
    app_version: &str,
) -> Result<BackupInfo, String> {
    let backup_dir = backups_dir(data_dir);
    ensure_dir_private(&backup_dir)?;
    let nonce = random_token(6);
    let snapshot = backup_dir.join(format!(".dbsnap-{}-{nonce}", std::process::id()));
    // Ensure a stale temp snapshot from a crashed attempt cannot be reused.
    let _ = std::fs::remove_file(&snapshot);
    if let Err(e) = sqlx::query("VACUUM INTO ?1")
        .bind(snapshot.to_string_lossy().to_string())
        .execute(pool)
        .await
    {
        let _ = std::fs::remove_file(&snapshot);
        return Err(format!("не удалось сделать снимок базы данных: {e}"));
    }
    let now = now_ms();
    let mut entries: Vec<BackupEntryInfo> = Vec::new();
    let mut payloads: Vec<Vec<u8>> = Vec::new();
    let snapshot_bytes = std::fs::read(&snapshot).map_err(|e| {
        let _ = std::fs::remove_file(&snapshot);
        format!("не удалось прочитать снимок базы: {e}")
    })?;
    let _ = std::fs::remove_file(&snapshot);
    entries.push(BackupEntryInfo {
        path: "trihelm.db".into(),
        size_bytes: snapshot_bytes.len() as u64,
        sha256: sha256_hex(&snapshot_bytes),
    });
    payloads.push(snapshot_bytes);
    for path in ARCHIVE_PATHS.iter().skip(1) {
        let file = data_dir.join(path);
        if !file.is_file() {
            continue;
        }
        let meta = std::fs::symlink_metadata(&file)
            .map_err(|e| format!("не удалось прочитать {}: {e}", file.display()))?;
        if !meta.file_type().is_file() {
            continue;
        }
        let bytes = std::fs::read(&file)
            .map_err(|e| format!("не удалось прочитать {}: {e}", file.display()))?;
        entries.push(BackupEntryInfo {
            path: (*path).to_string(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
        });
        payloads.push(bytes);
    }
    if !entries.iter().any(|e| e.path == "master.key") {
        return Err("в data_dir нет master.key: резервная копия неполная".into());
    }
    let manifest = ArchiveManifest {
        format_version: FORMAT_VERSION,
        created_at_ms: now,
        app_version: app_version.to_string(),
        entries,
    };
    let archive = encode_archive(&manifest, &payloads)?;
    let id = format!("bak_{now}_{}", random_token(5));
    let path = archive_path(data_dir, &id)?;
    write_private(&path, &archive)?;
    let info = BackupInfo {
        id,
        created_at_ms: now,
        size_bytes: archive.len() as u64,
        sha256: sha256_hex(&archive),
        app_version: manifest.app_version,
        entries: manifest.entries,
    };
    prune_backups(data_dir);
    Ok(info)
}

fn prune_backups(data_dir: &Path) {
    let dir = backups_dir(data_dir);
    let Ok(read) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut files: Vec<(u64, PathBuf)> = read
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let name = path.file_name()?.to_str()?;
            if !name.ends_with(".trhbak") || !name.starts_with("bak_") {
                return None;
            }
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            Some((mtime, path))
        })
        .collect();
    if files.len() <= MAX_BACKUPS {
        return;
    }
    files.sort_by_key(|(mtime, _)| *mtime);
    let remove_count = files.len() - MAX_BACKUPS;
    for (_, path) in files.into_iter().take(remove_count) {
        let _ = std::fs::remove_file(path);
    }
}

fn read_archive_file(data_dir: &Path, id: &str) -> Result<(PathBuf, Vec<u8>), String> {
    let path = archive_path(data_dir, id)?;
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|_| format!("резервная копия не найдена: {id}"))?;
    if !meta.file_type().is_file() {
        return Err("резервная копия не является обычным файлом".into());
    }
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err("резервная копия превышает лимит 128 МиБ".into());
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("не удалось прочитать архив: {e}"))?;
    Ok((path, bytes))
}

pub fn read_backup_info(data_dir: &Path, id: &str) -> Result<BackupInfo, String> {
    let path = archive_path(data_dir, id)?;
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|_| format!("резервная копия не найдена: {id}"))?;
    if !meta.file_type().is_file() || meta.len() > MAX_ARCHIVE_BYTES {
        return Err("некорректный файл резервной копии".into());
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("не удалось прочитать архив: {e}"))?;
    let (manifest, _) = decode_archive(&bytes)?;
    Ok(BackupInfo {
        id: id.to_string(),
        created_at_ms: manifest.created_at_ms,
        size_bytes: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
        app_version: manifest.app_version,
        entries: manifest.entries,
    })
}

pub fn list_backups(data_dir: &Path) -> BackupListResponse {
    let mut backups = Vec::new();
    if let Ok(read) = std::fs::read_dir(backups_dir(data_dir)) {
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(id) = name.strip_suffix(".trhbak") else {
                continue;
            };
            if !valid_backup_id(id) {
                continue;
            }
            if let Ok(info) = read_backup_info(data_dir, id) {
                backups.push(info);
            }
        }
    }
    backups.sort_by(|a, b| {
        b.created_at_ms
            .cmp(&a.created_at_ms)
            .then_with(|| b.id.cmp(&a.id))
    });
    BackupListResponse {
        backups,
        pending_restore: pending_restore_info(data_dir),
    }
}

pub fn verify_backup(data_dir: &Path, id: &str) -> BackupVerifyResponse {
    match read_backup_info(data_dir, id) {
        Ok(info) => BackupVerifyResponse {
            ok: true,
            id: id.to_string(),
            size_bytes: info.size_bytes,
            sha256: info.sha256,
            entries: info.entries,
            error: None,
        },
        Err(error) => BackupVerifyResponse {
            ok: false,
            id: id.to_string(),
            size_bytes: 0,
            sha256: String::new(),
            entries: Vec::new(),
            error: Some(error),
        },
    }
}

pub fn download_backup(
    data_dir: &Path,
    req: &BackupDownloadRequest,
) -> Result<BackupDownloadResponse, String> {
    let (_path, bytes) = read_archive_file(data_dir, req.id.trim())?;
    let size = bytes.len() as u64;
    let offset = req.offset.unwrap_or(0);
    if req.limit == Some(0) {
        return Err("limit должен быть положительным".into());
    }
    let limit = req
        .limit
        .unwrap_or(DOWNLOAD_CHUNK as u32)
        .min(DOWNLOAD_CHUNK as u32) as usize;
    let slice: &[u8] = if offset >= size {
        &[]
    } else {
        let start = offset as usize;
        let end = start.saturating_add(limit).min(bytes.len());
        &bytes[start..end]
    };
    let length = slice.len() as u64;
    Ok(BackupDownloadResponse {
        id: req.id.trim().to_string(),
        size_bytes: size,
        offset,
        length,
        eof: offset.saturating_add(length) >= size,
        content_base64: base64::engine::general_purpose::STANDARD.encode(slice),
    })
}

fn pending_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PENDING_FILE)
}

pub fn pending_restore_info(data_dir: &Path) -> Option<PendingRestoreInfo> {
    let text = std::fs::read_to_string(pending_path(data_dir)).ok()?;
    serde_json::from_str(&text).ok()
}

async fn validate_restored_db(data_dir: &Path, bytes: &[u8], nonce: &str) -> Result<(), String> {
    let tmp = backups_dir(data_dir).join(format!(".verify-{nonce}.db"));
    ensure_dir_private(&backups_dir(data_dir))?;
    std::fs::write(&tmp, bytes).map_err(|e| format!("не удалось записать временную БД: {e}"))?;
    let result = async {
        use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
        let opts = SqliteConnectOptions::new()
            .filename(&tmp)
            .create_if_missing(false)
            .read_only(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .map_err(|e| format!("не удалось открыть БД из архива: {e}"))?;
        let check: (String,) = sqlx::query_as("PRAGMA integrity_check")
            .fetch_one(&pool)
            .await
            .map_err(|e| format!("ошибка проверки целостности БД: {e}"))?;
        if check.0 != "ok" {
            return Err(format!(
                "БД в архиве не прошла integrity_check: {}",
                check.0
            ));
        }
        let user_table: Option<(String,)> =
            sqlx::query_as("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
                .fetch_optional(&pool)
                .await
                .map_err(|e| format!("ошибка чтения схемы БД: {e}"))?;
        if user_table.is_none() {
            return Err("в БД из архива нет таблицы users".into());
        }
        pool.close().await;
        Ok::<(), String>(())
    }
    .await;
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Validate the archive and stage its files plus `restore.pending.json`. Live state is not
/// touched until the agent next starts (`apply_pending_restore`).
pub async fn stage_restore(data_dir: &Path, id: &str) -> Result<PendingRestoreInfo, String> {
    let id = id.trim().to_string();
    let (_path, bytes) = read_archive_file(data_dir, &id)?;
    let (manifest, payloads) = decode_archive(&bytes)?;
    let master = manifest
        .entries
        .iter()
        .zip(payloads.iter())
        .find(|(entry, _)| entry.path == "master.key")
        .map(|(_, payload)| payload)
        .ok_or_else(|| "в архиве отсутствует master.key".to_string())?;
    if master.len() != crate::crypto::MASTER_KEY_LEN {
        return Err(format!(
            "некорректный master.key в архиве: {} байт (ожидалось {})",
            master.len(),
            crate::crypto::MASTER_KEY_LEN
        ));
    }
    let db_bytes = manifest
        .entries
        .iter()
        .zip(payloads.iter())
        .find(|(entry, _)| entry.path == "trihelm.db")
        .map(|(_, payload)| payload)
        .ok_or_else(|| "в архиве отсутствует trihelm.db".to_string())?;
    validate_restored_db(data_dir, db_bytes, &random_token(4)).await?;
    let staging_root = data_dir.join(STAGING_DIR);
    let tmp_stage = data_dir.join(format!(".{STAGING_DIR}-{}", random_token(4)));
    ensure_dir_private(&tmp_stage)?;
    for (entry, payload) in manifest.entries.iter().zip(payloads.iter()) {
        let target = tmp_stage.join(&entry.path);
        if let Some(parent) = target.parent() {
            ensure_dir_private(parent)?;
        }
        write_private(&target, payload)?;
    }
    let _ = std::fs::remove_dir_all(&staging_root);
    std::fs::rename(&tmp_stage, &staging_root)
        .map_err(|e| format!("не удалось подготовить staging восстановления: {e}"))?;
    ensure_dir_private(&staging_root)?;
    let pending = PendingRestoreInfo {
        backup_id: id,
        staged_at_ms: now_ms(),
        entries: manifest
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect(),
    };
    let json = serde_json::to_vec_pretty(&pending)
        .map_err(|e| format!("не удалось сериализовать restore.pending: {e}"))?;
    write_private(&pending_path(data_dir), &json)?;
    Ok(pending)
}

/// Move old managed files to `pre-restore-<ts>/` and install staged files. Called at agent
/// startup before opening the DB or loading master.key; idempotent when no marker exists.
pub fn apply_pending_restore(config: &AppConfig) -> anyhow::Result<bool> {
    let data_dir = &config.data_dir;
    let marker = pending_path(data_dir);
    if !marker.is_file() {
        return Ok(false);
    }
    let text = std::fs::read_to_string(&marker)?;
    let pending: PendingRestoreInfo = serde_json::from_str(&text)?;
    let staging = data_dir.join(STAGING_DIR);
    if !staging.is_dir() {
        anyhow::bail!("restore.pending указывает на отсутствующий каталог восстановления");
    }
    let safety = data_dir.join(format!("pre-restore-{}", pending.staged_at_ms));
    std::fs::create_dir_all(&safety)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&safety, std::fs::Permissions::from_mode(0o700));
    }
    let move_if_exists = |src: &Path, dst: &Path| -> anyhow::Result<()> {
        if src.exists() {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::rename(src, dst)?;
        }
        Ok(())
    };
    for rel in managed_paths() {
        let current = data_dir.join(rel);
        let saved = safety.join(rel);
        move_if_exists(&current, &saved)?;
    }
    for rel in ARCHIVE_PATHS {
        let staged = staging.join(rel);
        if staged.is_file() {
            let target = data_dir.join(rel);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // Re-check the path is exactly one of the allowed relative paths.
            if !allowed_path(rel) {
                anyhow::bail!("запрещённый путь при восстановлении: {rel}");
            }
            std::fs::rename(&staged, &target)?;
        }
    }
    let _ = std::fs::remove_dir_all(&staging);
    let _ = std::fs::remove_file(&marker);
    tracing::info!(
        backup = %pending.backup_id,
        pre_restore = %safety.display(),
        "restored Trihelm state from pending backup"
    );
    Ok(true)
}

/// Build the restore RPC response metadata after staging.
pub fn restore_response(
    pending: PendingRestoreInfo,
    safety_backup: Option<String>,
) -> BackupRestoreResponse {
    BackupRestoreResponse {
        ok: true,
        message: "Восстановление подготовлено. Перезапустите trihelm-agent, чтобы применить его; текущее состояние сохранено в pre-restore.".into(),
        restart_required: true,
        safety_backup,
        pending_restore: Some(pending),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_data() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        (dir, data)
    }

    #[tokio::test]
    async fn archive_roundtrip_verify_download_and_corruption_detection() {
        let (_dir, data) = temp_data();
        let db = crate::storage::open_db(&data.join("trihelm.db"))
            .await
            .unwrap();
        write_private(&data.join("master.key"), &[7u8; 32]).unwrap();
        std::fs::create_dir_all(data.join("tls")).unwrap();
        write_private(&data.join("tls/cert.pem"), b"cert").unwrap();
        write_private(&data.join("tls/key.pem"), b"key").unwrap();
        write_private(&data.join("ssh_profiles.json"), b"[]").unwrap();
        let info = create_backup(&db, &data, "test-version").await.unwrap();
        assert!(valid_backup_id(&info.id));
        assert!(info.size_bytes > 0);
        assert_eq!(info.app_version, "test-version");
        let paths: Vec<&str> = info.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"trihelm.db"));
        assert!(paths.contains(&"master.key"));
        assert!(paths.contains(&"tls/cert.pem"));
        assert!(paths.contains(&"ssh_profiles.json"));
        assert!(!paths.contains(&"firewall.json"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(backups_dir(&data).join(format!("{}.trhbak", info.id)))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let verify = verify_backup(&data, &info.id);
        assert!(verify.ok, "{:?}", verify.error);
        assert_eq!(verify.sha256, info.sha256);
        let listed = list_backups(&data);
        assert_eq!(listed.backups.len(), 1);
        assert!(listed.pending_restore.is_none());

        let mut received = Vec::new();
        let mut offset = 0u64;
        loop {
            let chunk = download_backup(
                &data,
                &BackupDownloadRequest {
                    id: info.id.clone(),
                    offset: Some(offset),
                    limit: Some(1_000_000),
                },
            )
            .unwrap();
            assert!(chunk.length <= 32 * 1024);
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(chunk.content_base64.as_bytes())
                .unwrap();
            received.extend_from_slice(&bytes);
            offset += chunk.length;
            if chunk.eof {
                break;
            }
            assert!(chunk.length > 0);
        }
        assert_eq!(received.len() as u64, info.size_bytes);
        assert_eq!(sha256_hex(&received), info.sha256);
        let archive_path = backups_dir(&data).join(format!("{}.trhbak", info.id));
        let mut raw = std::fs::read(&archive_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        std::fs::write(&archive_path, &raw).unwrap();
        let bad = verify_backup(&data, &info.id);
        assert!(!bad.ok);
        assert!(bad.error.unwrap_or_default().contains("SHA-256"));
        assert!(
            download_backup(
                &data,
                &BackupDownloadRequest {
                    id: "../etc/passwd".into(),
                    offset: None,
                    limit: None
                }
            )
            .is_err()
        );
        db.close().await;
    }

    #[test]
    fn decode_rejects_traversal_duplicate_and_trailing_bytes() {
        let manifest = ArchiveManifest {
            format_version: 1,
            created_at_ms: 1,
            app_version: "t".into(),
            entries: vec![BackupEntryInfo {
                path: "../etc/passwd".into(),
                size_bytes: 0,
                sha256: sha256_hex(&[]),
            }],
        };
        let archive = encode_archive(&manifest, &[Vec::new()]).unwrap();
        assert!(
            decode_archive(&archive)
                .unwrap_err()
                .contains("запрещённый путь")
        );
        let manifest = ArchiveManifest {
            format_version: 1,
            created_at_ms: 1,
            app_version: "t".into(),
            entries: vec![
                BackupEntryInfo {
                    path: "master.key".into(),
                    size_bytes: 1,
                    sha256: sha256_hex(b"x"),
                },
                BackupEntryInfo {
                    path: "master.key".into(),
                    size_bytes: 1,
                    sha256: sha256_hex(b"x"),
                },
            ],
        };
        let archive = encode_archive(&manifest, &[b"x".to_vec(), b"x".to_vec()]).unwrap();
        assert!(
            decode_archive(&archive)
                .unwrap_err()
                .contains("дублирующийся")
        );
        let manifest = ArchiveManifest {
            format_version: 1,
            created_at_ms: 1,
            app_version: "t".into(),
            entries: vec![BackupEntryInfo {
                path: "master.key".into(),
                size_bytes: 1,
                sha256: sha256_hex(b"x"),
            }],
        };
        let mut archive = encode_archive(&manifest, &[b"x".to_vec()]).unwrap();
        archive.push(0);
        assert!(
            decode_archive(&archive)
                .unwrap_err()
                .contains("лишние данные")
        );
    }

    #[tokio::test]
    async fn staged_restore_is_applied_on_restart_with_safety_copy() {
        let (_dir, data) = temp_data();
        let db = crate::storage::open_db(&data.join("trihelm.db"))
            .await
            .unwrap();
        write_private(&data.join("master.key"), &[1u8; 32]).unwrap();
        write_private(&data.join("ssh_profiles.json"), b"old").unwrap();
        let info = create_backup(&db, &data, "v1").await.unwrap();
        db.close().await;

        // Mutate live state after the backup.
        write_private(&data.join("master.key"), &[2u8; 32]).unwrap();
        write_private(&data.join("ssh_profiles.json"), b"new").unwrap();
        write_private(&data.join("firewall.json"), b"stale-firewall").unwrap();

        let pending = stage_restore(&data, &info.id).await.unwrap();
        assert_eq!(pending.backup_id, info.id);
        assert!(pending_restore_info(&data).is_some());
        // Live files are untouched until restart.
        assert_eq!(std::fs::read(data.join("master.key")).unwrap(), [2u8; 32]);

        let cfg = AppConfig {
            data_dir: data.clone(),
            ..Default::default()
        };
        assert!(apply_pending_restore(&cfg).unwrap());
        assert_eq!(std::fs::read(data.join("master.key")).unwrap(), [1u8; 32]);
        assert_eq!(
            std::fs::read(data.join("ssh_profiles.json")).unwrap(),
            b"old"
        );
        // A file missing from the archive is moved aside, not left stale in live state.
        assert!(!data.join("firewall.json").exists());
        let safety = data.join(format!("pre-restore-{}", pending.staged_at_ms));
        assert_eq!(std::fs::read(safety.join("master.key")).unwrap(), [2u8; 32]);
        assert_eq!(
            std::fs::read(safety.join("firewall.json")).unwrap(),
            b"stale-firewall"
        );
        assert!(pending_restore_info(&data).is_none());
        assert!(!apply_pending_restore(&cfg).unwrap());
    }

    #[tokio::test]
    async fn restore_rejects_bad_master_key_and_garbage_database() {
        let (_dir, data) = temp_data();
        let db = crate::storage::open_db(&data.join("trihelm.db"))
            .await
            .unwrap();
        db.close().await;
        let bad_manifest = ArchiveManifest {
            format_version: 1,
            created_at_ms: 1,
            app_version: "t".into(),
            entries: vec![
                BackupEntryInfo {
                    path: "master.key".into(),
                    size_bytes: 3,
                    sha256: sha256_hex(b"bad"),
                },
                BackupEntryInfo {
                    path: "trihelm.db".into(),
                    size_bytes: 3,
                    sha256: sha256_hex(b"bad"),
                },
            ],
        };
        let archive = encode_archive(&bad_manifest, &[b"bad".to_vec(), b"bad".to_vec()]).unwrap();
        ensure_dir_private(&backups_dir(&data)).unwrap();
        write_private(&archive_path(&data, "bak_test_bad").unwrap(), &archive).unwrap();
        let err = stage_restore(&data, "bak_test_bad").await.unwrap_err();
        assert!(err.contains("master.key"), "{err}");

        let bad_manifest = ArchiveManifest {
            format_version: 1,
            created_at_ms: 1,
            app_version: "t".into(),
            entries: vec![
                BackupEntryInfo {
                    path: "master.key".into(),
                    size_bytes: 32,
                    sha256: sha256_hex(&[9u8; 32]),
                },
                BackupEntryInfo {
                    path: "trihelm.db".into(),
                    size_bytes: 3,
                    sha256: sha256_hex(b"bad"),
                },
            ],
        };
        let archive =
            encode_archive(&bad_manifest, &[[9u8; 32].to_vec(), b"bad".to_vec()]).unwrap();
        write_private(&archive_path(&data, "bak_test_bad_db").unwrap(), &archive).unwrap();
        let err = stage_restore(&data, "bak_test_bad_db").await.unwrap_err();
        assert!(err.contains("integrity") || err.contains("БД"), "{err}");
    }
}
