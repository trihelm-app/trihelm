//! Trash with an atomic JSON metadata index, restore and permanent cleanup.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use trihelm_core::CallContext;
use trihelm_protocol::{
    ERR_CONFLICT, ERR_FORBIDDEN, ERR_INTERNAL, ERR_NOT_FOUND, FsDeleteRequest, FsDeleteResponse,
    FsEntryResponse, FsRestoreRequest, FsTrashDeleteRequest, TrashEntry, TrashListResponse, now_ms,
};

use super::FilesState;
use super::jail::{
    MAX_COPY_BYTES, MAX_COPY_ENTRIES, check_allowed, check_in_roots, contains_denied_descendant,
    copy_verify_remove, ensure_not_root, ensure_supported, file_entry, io_err, is_exdev_error,
    kind_of, move_exdev_aware, move_noreplace, remove_path, resolve_entry, validate_copy_tree,
    validate_name,
};

static TRASH_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TrashIndex {
    #[serde(default)]
    entries: Vec<TrashEntry>,
}

/// Trash item names are unique, bounded and safe as a single path component.
fn trash_name(name: &str) -> String {
    let mut end = name.len().min(180);
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    let seq = TRASH_SEQ.fetch_add(1, Ordering::SeqCst);
    format!("{}-{}-{seq}-{}", now_ms(), std::process::id(), &name[..end])
}

fn ensure_trash_dir(dir: &Path) -> Result<(), trihelm_protocol::RpcError> {
    fs::create_dir_all(dir).map_err(io_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn load_index(dir: &Path) -> Result<TrashIndex, trihelm_protocol::RpcError> {
    let path = dir.join("index.json");
    match fs::read_to_string(&path) {
        Ok(text) => {
            let value: Value = serde_json::from_str(&text).map_err(|e| {
                trihelm_protocol::RpcError::new(
                    ERR_INTERNAL,
                    format!("Повреждён индекс корзины: {e}"),
                )
            })?;
            if value.is_array() {
                let entries: Vec<TrashEntry> = serde_json::from_value(value).map_err(|e| {
                    trihelm_protocol::RpcError::new(
                        ERR_INTERNAL,
                        format!("Повреждён индекс корзины: {e}"),
                    )
                })?;
                Ok(TrashIndex { entries })
            } else {
                serde_json::from_value(value).map_err(|e| {
                    trihelm_protocol::RpcError::new(
                        ERR_INTERNAL,
                        format!("Повреждён индекс корзины: {e}"),
                    )
                })
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TrashIndex::default()),
        Err(e) => Err(io_err(e)),
    }
}

/// Write the index atomically: exclusive temp file in the same directory,
/// fsync, then rename over `index.json`.
fn store_index(dir: &Path, index: &TrashIndex) -> Result<(), trihelm_protocol::RpcError> {
    let tmp = dir.join(format!(
        "index.json.tmp-{}-{}",
        std::process::id(),
        TRASH_SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let data = serde_json::to_vec_pretty(index)
        .map_err(|e| trihelm_protocol::RpcError::new(ERR_INTERNAL, e.to_string()))?;
    let result = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
        fs::rename(&tmp, dir.join("index.json"))?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(e));
    }
    Ok(())
}

fn unique_trash_id(dir: &Path, index: &TrashIndex, name: &str) -> String {
    loop {
        let id = trash_name(name);
        if !dir.join(&id).exists() && !index.entries.iter().any(|e| e.id == id) {
            return id;
        }
    }
}

fn tree_size(root: &Path, meta: &fs::Metadata) -> u64 {
    if !meta.is_dir() {
        return meta.len();
    }
    let mut total = 0u64;
    let mut count = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(rd) = fs::read_dir(&path) else {
            continue;
        };
        for item in rd.flatten() {
            count += 1;
            if count > 100_000 {
                return total;
            }
            let child = item.path();
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(child);
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

pub(crate) async fn delete(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, trihelm_protocol::RpcError> {
    let req: FsDeleteRequest = serde_json::from_value(params)
        .map_err(|e| trihelm_protocol::RpcError::invalid_params(e.to_string()))?;
    let dd = state.data_dir();
    let roots = state.roots.clone();
    let path = resolve_entry(&req.path, &roots, dd.as_deref())?;
    ensure_not_root(&path, &roots)?;
    let meta = fs::symlink_metadata(&path).map_err(io_err)?;
    ensure_supported(&meta)?;
    if meta.is_dir() && contains_denied_descendant(&path, dd.as_deref()) {
        return Err(trihelm_protocol::RpcError::new(
            ERR_FORBIDDEN,
            "Каталог содержит закрытые для панели файлы",
        ));
    }
    let dir = state.trash_dir();
    let lock = state.trash_lock.clone();
    tokio::task::spawn_blocking(move || -> Result<Value, trihelm_protocol::RpcError> {
        let _guard = lock.lock();
        ensure_trash_dir(&dir)?;
        let mut index = load_index(&dir)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "item".into());
        let id = unique_trash_id(&dir, &index, &name);
        let dest = dir.join(&id);
        let size = tree_size(&path, &meta);
        let kind = kind_of(meta.file_type()).to_string();
        move_to_trash(&path, &dest, dd.as_deref())?;
        let entry = TrashEntry {
            id: id.clone(),
            name,
            original_path: path.to_string_lossy().to_string(),
            kind,
            size,
            deleted_at_ms: now_ms(),
        };
        commit_trash_entry(&dir, &mut index, entry, &dest, &path)?;
        Ok(json!(FsDeleteResponse {
            ok: true,
            trashed_to: Some(dest.to_string_lossy().to_string()),
            trash_id: Some(id),
        }))
    })
    .await
    .map_err(|e| trihelm_protocol::RpcError::internal(format!("Удаление прервано: {e}")))?
}

fn trash_move_error(e: std::io::Error) -> trihelm_protocol::RpcError {
    if e.raw_os_error() == Some(36) {
        trihelm_protocol::RpcError::new(ERR_CONFLICT, "Слишком длинное имя файла для корзины")
    } else if e.kind() == std::io::ErrorKind::Unsupported {
        trihelm_protocol::RpcError::new(ERR_CONFLICT, "Этот тип файла нельзя переместить в корзину")
    } else {
        io_err(e)
    }
}

/// Move a path into the trash. Cross-filesystem moves (for example when
/// data_dir is on another mount or filesystem) validate the same copy limits
/// as fs.copy, then copy and remove the source. If source cleanup fails
/// partway, the complete trash copy is kept instead of being deleted so the
/// only intact copy is never lost.
fn move_to_trash(
    src: &Path,
    dst: &Path,
    data_dir: Option<&Path>,
) -> Result<(), trihelm_protocol::RpcError> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if is_exdev_error(&e) => trash_copy_fallback(src, dst, data_dir),
        Err(e) => Err(trash_move_error(e)),
    }
}

fn trash_copy_fallback(
    src: &Path,
    dst: &Path,
    data_dir: Option<&Path>,
) -> Result<(), trihelm_protocol::RpcError> {
    validate_copy_tree(src, MAX_COPY_ENTRIES, MAX_COPY_BYTES, data_dir)?;
    copy_verify_remove(src, dst).map_err(trash_move_error)
}

/// Persist the new index entry. If writing the index fails, move the item back
/// to its original location with an EXDEV-aware helper so a cross-filesystem
/// trash still rolls back without stranding the file.
fn commit_trash_entry(
    dir: &Path,
    index: &mut TrashIndex,
    entry: TrashEntry,
    dest: &Path,
    original: &Path,
) -> Result<(), trihelm_protocol::RpcError> {
    index.entries.push(entry);
    if let Err(e) = store_index(dir, index) {
        index.entries.pop();
        if let Err(rb) = move_exdev_aware(dest, original) {
            return Err(trihelm_protocol::RpcError::new(
                e.code,
                format!(
                    "{} (не удалось вернуть файл из корзины: {})",
                    e.message, rb.message
                ),
            ));
        }
        return Err(e);
    }
    Ok(())
}

pub(crate) async fn list(
    state: &FilesState,
    _ctx: CallContext,
    _params: Value,
) -> Result<Value, trihelm_protocol::RpcError> {
    let dir = state.trash_dir();
    let _guard = state.trash_lock.lock();
    if !dir.exists() {
        return Ok(json!(TrashListResponse::default()));
    }
    let index = load_index(&dir)?;
    Ok(json!(TrashListResponse {
        entries: index.entries,
    }))
}

pub(crate) async fn restore(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, trihelm_protocol::RpcError> {
    let req: FsRestoreRequest = serde_json::from_value(params)
        .map_err(|e| trihelm_protocol::RpcError::invalid_params(e.to_string()))?;
    validate_name(&req.id)?;
    let dd = state.data_dir();
    let roots = state.roots.clone();
    let dir = state.trash_dir();
    let _guard = state.trash_lock.lock();
    if !dir.exists() {
        return Err(trihelm_protocol::RpcError::new(
            ERR_NOT_FOUND,
            "Элемент корзины не найден",
        ));
    }
    let mut index = load_index(&dir)?;
    let pos = index
        .entries
        .iter()
        .position(|e| e.id == req.id)
        .ok_or_else(|| {
            trihelm_protocol::RpcError::new(ERR_NOT_FOUND, "Элемент корзины не найден")
        })?;
    let entry = index.entries[pos].clone();
    let trash_path = dir.join(&entry.id);
    if fs::symlink_metadata(&trash_path).is_err() {
        return Err(trihelm_protocol::RpcError::new(
            ERR_NOT_FOUND,
            "Файл корзины отсутствует",
        ));
    }
    let original = Path::new(&entry.original_path);
    if !original.is_absolute() {
        return Err(trihelm_protocol::RpcError::invalid_params(
            "Некорректный исходный путь",
        ));
    }
    let leaf = original
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| trihelm_protocol::RpcError::invalid_params("Некорректный исходный путь"))?;
    validate_name(leaf)?;
    let parent = original
        .parent()
        .ok_or_else(|| trihelm_protocol::RpcError::invalid_params("Некорректный исходный путь"))?;
    let canon_parent = fs::canonicalize(parent).map_err(io_err)?;
    check_allowed(&canon_parent, dd.as_deref())?;
    check_in_roots(&canon_parent, &roots)?;
    let parent_meta = fs::metadata(&canon_parent).map_err(io_err)?;
    if !parent_meta.is_dir() {
        return Err(trihelm_protocol::RpcError::invalid_params(
            "Родительский каталог не существует",
        ));
    }
    let target = canon_parent.join(leaf);
    super::jail::check_write_target(&target, dd.as_deref())?;
    check_in_roots(&target, &roots)?;
    if fs::symlink_metadata(&target).is_ok() {
        return Err(trihelm_protocol::RpcError::new(
            ERR_CONFLICT,
            "Файл уже существует в месте восстановления",
        ));
    }
    move_noreplace(&trash_path, &target)?;
    index.entries.remove(pos);
    store_index(&dir, &index)?;
    let meta = fs::symlink_metadata(&target).map_err(io_err)?;
    Ok(json!(FsEntryResponse {
        entry: file_entry(leaf.to_string(), &target, &meta),
    }))
}

pub(crate) async fn trash_delete(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, trihelm_protocol::RpcError> {
    let req: FsTrashDeleteRequest = serde_json::from_value(params)
        .map_err(|e| trihelm_protocol::RpcError::invalid_params(e.to_string()))?;
    validate_name(&req.id)?;
    let dir = state.trash_dir();
    let lock = state.trash_lock.clone();
    tokio::task::spawn_blocking(move || -> Result<Value, trihelm_protocol::RpcError> {
        let _guard = lock.lock();
        if !dir.exists() {
            return Err(trihelm_protocol::RpcError::new(
                ERR_NOT_FOUND,
                "Элемент корзины не найден",
            ));
        }
        let mut index = load_index(&dir)?;
        let pos = index
            .entries
            .iter()
            .position(|e| e.id == req.id)
            .ok_or_else(|| {
                trihelm_protocol::RpcError::new(ERR_NOT_FOUND, "Элемент корзины не найден")
            })?;
        remove_path(&dir.join(&req.id)).map_err(io_err)?;
        index.entries.remove(pos);
        store_index(&dir, &index)?;
        Ok(json!({"ok": true}))
    })
    .await
    .map_err(|e| trihelm_protocol::RpcError::internal(format!("Удаление прервано: {e}")))?
}

pub(crate) async fn empty(
    state: &FilesState,
    _ctx: CallContext,
    _params: Value,
) -> Result<Value, trihelm_protocol::RpcError> {
    let dir = state.trash_dir();
    let lock = state.trash_lock.clone();
    tokio::task::spawn_blocking(move || -> Result<Value, trihelm_protocol::RpcError> {
        let _guard = lock.lock();
        if !dir.exists() {
            return Ok(json!({"ok": true, "removed": 0}));
        }
        let _index = load_index(&dir)?;
        let mut removed = 0usize;
        let rd = fs::read_dir(&dir).map_err(io_err)?;
        for item in rd {
            let item = item.map_err(io_err)?;
            let name = item.file_name();
            if name == "index.json" {
                continue;
            }
            remove_path(&item.path()).map_err(io_err)?;
            removed += 1;
        }
        store_index(&dir, &TrashIndex::default())?;
        Ok(json!({"ok": true, "removed": removed}))
    })
    .await
    .map_err(|e| trihelm_protocol::RpcError::internal(format!("Очистка корзины прервана: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trash_names_are_unique_and_bounded() {
        let long = "я".repeat(300);
        let a = trash_name(&long);
        let b = trash_name(&long);
        assert_ne!(a, b);
        assert!(a.len() < 240);
    }

    #[test]
    fn trash_copy_fallback_enforces_copy_limits() {
        let tmp = tempfile::tempdir().unwrap();
        let many = tmp.path().join("many");
        fs::create_dir_all(&many).unwrap();
        for i in 0..2000 {
            fs::write(many.join(format!("f{i:04}")), b"").unwrap();
        }
        let dst = tmp.path().join("trash-item");
        let err = trash_copy_fallback(&many, &dst, None).unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_PAYLOAD_TOO_LARGE);
        assert!(!dst.exists());

        let big = tmp.path().join("big.bin");
        let f = fs::File::create(&big).unwrap();
        f.set_len(MAX_COPY_BYTES + 1).unwrap();
        drop(f);
        let dst = tmp.path().join("trash-big");
        let err = trash_copy_fallback(&big, &dst, None).unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_PAYLOAD_TOO_LARGE);
        assert!(!dst.exists());
    }

    #[test]
    fn index_failure_rolls_back_trash_move_to_original_path() {
        let tmp = tempfile::tempdir().unwrap();
        let original = tmp.path().join("original.txt");
        fs::write(&original, b"keep me").unwrap();
        let dir = tmp.path().join("trash");
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("item-1");
        fs::rename(&original, &dest).unwrap();
        // Make store_index fail after the move: index.json is a directory.
        fs::create_dir(dir.join("index.json")).unwrap();
        let mut index = TrashIndex::default();
        let entry = TrashEntry {
            id: "item-1".into(),
            name: "original.txt".into(),
            original_path: original.to_string_lossy().to_string(),
            kind: "file".into(),
            size: 7,
            deleted_at_ms: 1,
        };
        let err = commit_trash_entry(&dir, &mut index, entry, &dest, &original).unwrap_err();
        assert_ne!(err.code, 0);
        assert!(index.entries.is_empty());
        assert!(!dest.exists(), "trash copy moved back");
        assert_eq!(fs::read(&original).unwrap(), b"keep me");
    }

    #[test]
    fn index_supports_object_and_legacy_array_forms() {
        let tmp = std::env::temp_dir().join(format!(
            "panel-trash-index-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let entry = TrashEntry {
            id: "id1".into(),
            name: "a.txt".into(),
            original_path: "/a.txt".into(),
            kind: "file".into(),
            size: 1,
            deleted_at_ms: 2,
        };
        fs::write(
            tmp.join("index.json"),
            serde_json::to_vec(&vec![entry.clone()]).unwrap(),
        )
        .unwrap();
        assert_eq!(load_index(&tmp).unwrap().entries.len(), 1);
        store_index(
            &tmp,
            &TrashIndex {
                entries: vec![entry],
            },
        )
        .unwrap();
        assert_eq!(load_index(&tmp).unwrap().entries.len(), 1);
        let leftovers: Vec<_> = fs::read_dir(&tmp)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n != "index.json")
            .collect();
        assert!(leftovers.is_empty());
        fs::remove_dir_all(&tmp).unwrap();
    }
}
