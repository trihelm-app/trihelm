//! File operations: listing, reading, mkdir, rename, move, copy and search.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};
use trihelm_core::CallContext;
use trihelm_protocol::{
    ERR_ALREADY_EXISTS, ERR_CONFLICT, ERR_FORBIDDEN, ERR_INVALID_STATE, ERR_NOT_FOUND,
    ERR_PAYLOAD_TOO_LARGE, ERR_RATE_LIMITED, FileEntry, FsBatchResponse, FsCopyRequest,
    FsDownloadRequest, FsDownloadResponse, FsEntryResponse, FsEntryResult, FsListRequest,
    FsListResponse, FsMkdirRequest, FsMoveRequest, FsReadRequest, FsReadResponse, FsRenameRequest,
    FsSearchRequest, FsSearchResponse, FsUploadBeginRequest, FsUploadBeginResponse,
    FsUploadChunkRequest, FsUploadChunkResponse, FsUploadFinishRequest, FsUploadFinishResponse,
    RpcError,
};

use super::jail::{
    MAX_COPY_BYTES, MAX_COPY_ENTRIES, check_allowed, check_in_roots, check_write_target,
    commit_staged_upload, contains_denied_descendant, copy_tree, ensure_not_root, ensure_supported,
    file_entry, io_err, move_path, prepare_target, resolve_entry, resolve_read, resolve_read_path,
    resolve_write_dir, validate_copy_tree, validate_name, validate_path_str,
};
use super::{FilesState, SEARCH_MAX_RESULTS, SEARCH_MAX_VISITED};

const MAX_ENTRIES: usize = 1000;
const MAX_READ: usize = 64 * 1024;
const MAX_TRANSFER_CHUNK: usize = 32 * 1024;
const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_UPLOAD_SESSIONS: usize = 16;
const UPLOAD_TTL: Duration = Duration::from_secs(60 * 60);

pub(crate) struct UploadState {
    target: std::path::PathBuf,
    name: String,
    tmp: std::path::PathBuf,
    file: Option<fs::File>,
    written: u64,
    overwrite: bool,
    created: Instant,
}

impl Drop for UploadState {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.tmp);
    }
}

pub(crate) async fn list(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsListRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let dd = state.data_dir();
    let dir = if req.path.is_empty() {
        let root = state
            .roots
            .first()
            .ok_or_else(|| RpcError::new(ERR_FORBIDDEN, "Файловые корни не настроены"))?;
        resolve_read_path(root, &state.roots, dd.as_deref())?
    } else {
        resolve_read(&req.path, &state.roots, dd.as_deref())?
    };
    let meta = fs::metadata(&dir).map_err(io_err)?;
    if !meta.is_dir() {
        return Err(RpcError::invalid_params("Это не каталог"));
    }
    let rd = fs::read_dir(&dir).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            RpcError::new(ERR_FORBIDDEN, "Нет доступа к каталогу")
        }
        _ => io_err(e),
    })?;
    let mut entries = Vec::new();
    for item in rd.flatten() {
        let name = item.file_name().to_string_lossy().to_string();
        if !req.hidden && name.starts_with('.') {
            continue;
        }
        let path = item.path();
        // Hide denied entries (for example the panel config or .ssh) from listings.
        if check_allowed(&path, dd.as_deref()).is_err() {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        entries.push(file_entry(name, &path, &meta));
        if entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    entries.sort_by(|a, b| {
        (a.kind != "dir")
            .cmp(&(b.kind != "dir"))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    let parent = dir
        .parent()
        .filter(|p| {
            !p.as_os_str().is_empty()
                && fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false)
                && check_allowed(p, dd.as_deref()).is_ok()
                && check_in_roots(p, &state.roots).is_ok()
        })
        .map(|p| p.to_string_lossy().to_string());
    let roots = state
        .roots
        .iter()
        .map(|r| r.to_string_lossy().to_string())
        .collect();
    Ok(json!(FsListResponse {
        path: dir.to_string_lossy().to_string(),
        parent,
        roots,
        entries,
    }))
}

pub(crate) async fn read(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsReadRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let dd = state.data_dir();
    let path = resolve_read(&req.path, &state.roots, dd.as_deref())?;
    let meta = fs::metadata(&path).map_err(io_err)?;
    if !meta.is_file() {
        return Err(RpcError::invalid_params("Это не файл"));
    }
    let size = meta.len();
    if size > 8 * 1024 * 1024 {
        return Err(RpcError::new(
            ERR_PAYLOAD_TOO_LARGE,
            "Файл больше 8 МиБ; откройте его через терминал",
        ));
    }
    let bytes = fs::read(&path).map_err(io_err)?;
    let truncated = bytes.len() > MAX_READ;
    let slice = if truncated {
        &bytes[..MAX_READ]
    } else {
        &bytes[..]
    };
    let binary = slice.contains(&0);
    let content = if binary {
        String::new()
    } else {
        String::from_utf8_lossy(slice).to_string()
    };
    Ok(json!(FsReadResponse {
        path: path.to_string_lossy().to_string(),
        size,
        content,
        binary,
        truncated,
    }))
}

pub(crate) async fn download(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsDownloadRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if req.limit == Some(0) {
        return Err(RpcError::invalid_params("limit должен быть положительным"));
    }
    let dd = state.data_dir();
    let path = resolve_read(&req.path, &state.roots, dd.as_deref())?;
    let meta = fs::metadata(&path).map_err(io_err)?;
    if !meta.is_file() {
        return Err(RpcError::invalid_params("Это не файл"));
    }
    let size = meta.len();
    let offset = req.offset.unwrap_or(0);
    let limit = req
        .limit
        .unwrap_or(MAX_TRANSFER_CHUNK as u32)
        .min(MAX_TRANSFER_CHUNK as u32) as usize;
    let mut bytes = Vec::new();
    if offset < size {
        let mut file = fs::File::open(&path).map_err(io_err)?;
        file.seek(SeekFrom::Start(offset)).map_err(io_err)?;
        file.take(limit as u64)
            .read_to_end(&mut bytes)
            .map_err(io_err)?;
    }
    let length = bytes.len() as u64;
    Ok(json!(FsDownloadResponse {
        path: path.to_string_lossy().to_string(),
        size,
        offset,
        length,
        eof: offset.saturating_add(length) >= size,
        content_base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
    }))
}

fn resolve_upload_target(
    state: &FilesState,
    path: &str,
) -> Result<(std::path::PathBuf, String), RpcError> {
    let p = validate_path_str(path)?;
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| RpcError::invalid_params("Некорректное имя файла"))?
        .to_string();
    validate_name(&name)?;
    let parent = p
        .parent()
        .and_then(|p| p.to_str())
        .ok_or_else(|| RpcError::invalid_params("Некорректный путь"))?;
    let dd = state.data_dir();
    let canon_parent = resolve_write_dir(parent, &state.roots, dd.as_deref())?;
    let target = canon_parent.join(&name);
    check_write_target(&target, dd.as_deref())?;
    check_in_roots(&target, &state.roots)?;
    Ok((target, name))
}

pub(crate) async fn upload_begin(
    state: &FilesState,
    ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsUploadBeginRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let (target, name) = resolve_upload_target(state, &req.path)?;
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if !req.overwrite {
            return Err(RpcError::new(ERR_ALREADY_EXISTS, "Файл уже существует"));
        }
        if !ctx.is_elevated() {
            return Err(RpcError::step_up_required());
        }
        if meta.is_dir() {
            return Err(RpcError::new(
                ERR_CONFLICT,
                "Нельзя перезаписать каталог файлом",
            ));
        }
    }
    let parent = target
        .parent()
        .ok_or_else(|| RpcError::invalid_params("Некорректный путь"))?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let tmp = parent.join(format!(".trihelm-upload-{id}.part"));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&tmp).map_err(io_err)?;
    let now = Instant::now();
    let mut uploads = state.uploads.lock();
    uploads.retain(|_, st| now.duration_since(st.created) < UPLOAD_TTL);
    if uploads.len() >= MAX_UPLOAD_SESSIONS {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(RpcError::new(
            ERR_RATE_LIMITED,
            "Слишком много активных загрузок; завершите текущие",
        ));
    }
    uploads.insert(
        id.clone(),
        UploadState {
            target: target.clone(),
            name,
            tmp,
            file: Some(file),
            written: 0,
            overwrite: req.overwrite,
            created: now,
        },
    );
    Ok(json!(FsUploadBeginResponse {
        upload_id: id,
        path: target.to_string_lossy().to_string(),
    }))
}

pub(crate) async fn upload_chunk(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsUploadChunkRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let max_b64 = MAX_TRANSFER_CHUNK.div_ceil(3) * 4;
    if req.content_base64.len() > max_b64 {
        return Err(RpcError::new(
            ERR_PAYLOAD_TOO_LARGE,
            "Фрагмент больше 32 КиБ",
        ));
    }
    let data = base64::engine::general_purpose::STANDARD
        .decode(req.content_base64.as_bytes())
        .map_err(|_| RpcError::invalid_params("Некорректный base64"))?;
    if data.is_empty() {
        return Err(RpcError::invalid_params("Пустой фрагмент"));
    }
    if data.len() > MAX_TRANSFER_CHUNK {
        return Err(RpcError::new(
            ERR_PAYLOAD_TOO_LARGE,
            "Фрагмент больше 32 КиБ",
        ));
    }
    let mut uploads = state.uploads.lock();
    let Some(st) = uploads.get_mut(&req.upload_id) else {
        return Err(RpcError::new(
            ERR_NOT_FOUND,
            "Сессия загрузки не найдена или истекла",
        ));
    };
    if st.created.elapsed() >= UPLOAD_TTL {
        uploads.remove(&req.upload_id);
        return Err(RpcError::new(ERR_NOT_FOUND, "Сессия загрузки истекла"));
    }
    if req.offset != st.written {
        return Err(RpcError::new(
            ERR_CONFLICT,
            format!("Неверное смещение: ожидалось {}", st.written),
        ));
    }
    if st.written.saturating_add(data.len() as u64) > MAX_UPLOAD_BYTES {
        return Err(RpcError::new(ERR_PAYLOAD_TOO_LARGE, "Файл больше 512 МиБ"));
    }
    let file = st
        .file
        .as_mut()
        .ok_or_else(|| RpcError::new(ERR_INVALID_STATE, "Сессия загрузки закрыта"))?;
    file.write_all(&data).map_err(io_err)?;
    st.written += data.len() as u64;
    Ok(json!(FsUploadChunkResponse {
        upload_id: req.upload_id,
        written: st.written,
    }))
}

pub(crate) async fn upload_finish(
    state: &FilesState,
    ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsUploadFinishRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let mut st = {
        let mut uploads = state.uploads.lock();
        uploads
            .remove(&req.upload_id)
            .ok_or_else(|| RpcError::new(ERR_NOT_FOUND, "Сессия загрузки не найдена или истекла"))?
    };
    if st.created.elapsed() >= UPLOAD_TTL {
        return Err(RpcError::new(ERR_NOT_FOUND, "Сессия загрузки истекла"));
    }
    let dd = state.data_dir();
    check_write_target(&st.target, dd.as_deref())?;
    check_in_roots(&st.target, &state.roots)?;
    let parent = st
        .target
        .parent()
        .ok_or_else(|| RpcError::invalid_params("Некорректный путь"))?;
    let canon_parent = fs::canonicalize(parent).map_err(io_err)?;
    if canon_parent != parent {
        return Err(RpcError::new(
            ERR_CONFLICT,
            "Каталог назначения изменился во время загрузки",
        ));
    }
    if fs::symlink_metadata(&st.target).is_ok() {
        if !st.overwrite {
            return Err(RpcError::new(ERR_ALREADY_EXISTS, "Файл уже существует"));
        }
        if !ctx.is_elevated() {
            return Err(RpcError::step_up_required());
        }
    }
    if let Some(mut file) = st.file.take() {
        file.flush().map_err(io_err)?;
        file.sync_all().map_err(io_err)?;
    }
    commit_staged_upload(&st.tmp, &st.target, st.overwrite, dd.as_deref())?;
    let meta = fs::symlink_metadata(&st.target).map_err(io_err)?;
    if !meta.is_file() {
        return Err(RpcError::new(ERR_CONFLICT, "Это не обычный файл"));
    }
    Ok(json!(FsUploadFinishResponse {
        entry: file_entry(st.name.clone(), &st.target, &meta),
    }))
}

pub(crate) async fn mkdir(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsMkdirRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    validate_name(&req.name)?;
    let dd = state.data_dir();
    let parent = resolve_write_dir(&req.path, &state.roots, dd.as_deref())?;
    let target = parent.join(&req.name);
    super::jail::check_write_target(&target, dd.as_deref())?;
    check_in_roots(&target, &state.roots)?;
    fs::create_dir(&target).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => {
            RpcError::new(trihelm_protocol::ERR_ALREADY_EXISTS, "Файл уже существует")
        }
        _ => io_err(e),
    })?;
    let meta = fs::symlink_metadata(&target).map_err(io_err)?;
    Ok(json!(FsEntryResponse {
        entry: file_entry(req.name, &target, &meta),
    }))
}

pub(crate) async fn rename(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsRenameRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    validate_name(&req.new_name)?;
    let dd = state.data_dir();
    let roots = state.roots.clone();
    let src = resolve_entry(&req.path, &roots, dd.as_deref())?;
    ensure_not_root(&src, &roots)?;
    let meta = fs::symlink_metadata(&src).map_err(io_err)?;
    ensure_supported(&meta)?;
    if meta.is_dir() && contains_denied_descendant(&src, dd.as_deref()) {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Каталог содержит закрытые для панели файлы",
        ));
    }
    let parent = src
        .parent()
        .ok_or_else(|| RpcError::invalid_params("Нельзя переименовать корень"))?;
    let target = parent.join(&req.new_name);
    super::jail::check_write_target(&target, dd.as_deref())?;
    check_in_roots(&target, &roots)?;
    if fs::symlink_metadata(&target).is_ok() {
        return Err(RpcError::new(
            trihelm_protocol::ERR_ALREADY_EXISTS,
            "Имя уже занято",
        ));
    }
    fs::rename(&src, &target).map_err(io_err)?;
    let meta = fs::symlink_metadata(&target).map_err(io_err)?;
    Ok(json!(FsEntryResponse {
        entry: file_entry(req.new_name, &target, &meta),
    }))
}

pub(crate) async fn move_batch(
    state: &FilesState,
    ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsMoveRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if req.on_conflict == trihelm_protocol::ConflictPolicy::Overwrite && !ctx.is_elevated() {
        return Err(RpcError::step_up_required());
    }
    let dd = state.data_dir();
    let dest = resolve_write_dir(&req.dest_dir, &state.roots, dd.as_deref())?;
    let state = state.clone();
    tokio::task::spawn_blocking(move || {
        let dd = state.data_dir();
        let mut results = Vec::with_capacity(req.paths.len());
        for source in req.paths {
            let outcome = move_one(&state, dd.as_deref(), &source, &dest, req.on_conflict);
            match outcome {
                Ok(target) => results.push(FsEntryResult {
                    source,
                    target: Some(target.to_string_lossy().to_string()),
                    error: None,
                }),
                Err(e) => results.push(FsEntryResult {
                    source,
                    target: None,
                    error: Some(e.message),
                }),
            }
        }
        let ok = results.iter().all(|r| r.error.is_none());
        Ok(json!(FsBatchResponse { results, ok }))
    })
    .await
    .map_err(|e| RpcError::internal(format!("Операция прервана: {e}")))?
}

fn move_one(
    state: &FilesState,
    data_dir: Option<&Path>,
    source: &str,
    dest: &Path,
    policy: trihelm_protocol::ConflictPolicy,
) -> Result<std::path::PathBuf, RpcError> {
    let roots = &state.roots;
    let src = resolve_entry(source, roots, data_dir)?;
    ensure_not_root(&src, roots)?;
    let meta = fs::symlink_metadata(&src).map_err(io_err)?;
    ensure_supported(&meta)?;
    if meta.is_dir() {
        if contains_denied_descendant(&src, data_dir) {
            return Err(RpcError::new(
                ERR_FORBIDDEN,
                "Каталог содержит закрытые для панели файлы",
            ));
        }
        if dest == src || dest.starts_with(&src) {
            return Err(RpcError::new(
                ERR_CONFLICT,
                "Нельзя переместить каталог в самого себя",
            ));
        }
    }
    let target = prepare_target(&src, dest, policy, data_dir)?;
    let target_path = target.path().to_path_buf();
    move_path(&src, &target_path, data_dir)?;
    target.commit();
    Ok(target_path)
}

pub(crate) async fn copy_batch(
    state: &FilesState,
    ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsCopyRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if req.on_conflict == trihelm_protocol::ConflictPolicy::Overwrite && !ctx.is_elevated() {
        return Err(RpcError::step_up_required());
    }
    let dd = state.data_dir();
    let dest = resolve_write_dir(&req.dest_dir, &state.roots, dd.as_deref())?;
    let state = state.clone();
    tokio::task::spawn_blocking(move || {
        let dd = state.data_dir();
        let mut results = Vec::with_capacity(req.paths.len());
        for source in req.paths {
            let outcome = copy_one(&state, dd.as_deref(), &source, &dest, req.on_conflict);
            match outcome {
                Ok(target) => results.push(FsEntryResult {
                    source,
                    target: Some(target.to_string_lossy().to_string()),
                    error: None,
                }),
                Err(e) => results.push(FsEntryResult {
                    source,
                    target: None,
                    error: Some(e.message),
                }),
            }
        }
        let ok = results.iter().all(|r| r.error.is_none());
        Ok(json!(FsBatchResponse { results, ok }))
    })
    .await
    .map_err(|e| RpcError::internal(format!("Операция прервана: {e}")))?
}

fn copy_one(
    state: &FilesState,
    data_dir: Option<&Path>,
    source: &str,
    dest: &Path,
    policy: trihelm_protocol::ConflictPolicy,
) -> Result<std::path::PathBuf, RpcError> {
    let roots = &state.roots;
    let src = resolve_entry(source, roots, data_dir)?;
    ensure_not_root(&src, roots)?;
    let meta = fs::symlink_metadata(&src).map_err(io_err)?;
    ensure_supported(&meta)?;
    if meta.is_dir() {
        if contains_denied_descendant(&src, data_dir) {
            return Err(RpcError::new(
                ERR_FORBIDDEN,
                "Каталог содержит закрытые для панели файлы",
            ));
        }
        if dest == src || dest.starts_with(&src) {
            return Err(RpcError::new(
                ERR_CONFLICT,
                "Нельзя скопировать каталог в самого себя",
            ));
        }
    }
    validate_copy_tree(&src, MAX_COPY_ENTRIES, MAX_COPY_BYTES, data_dir)?;
    let target = prepare_target(&src, dest, policy, data_dir)?;
    let target_path = target.path().to_path_buf();
    copy_tree(&src, &target_path).map_err(io_err)?;
    target.commit();
    Ok(target_path)
}

fn search_walk(
    root: &Path,
    needle: &str,
    limit: usize,
    data_dir: Option<&Path>,
) -> FsSearchResponse {
    let mut entries: Vec<FileEntry> = Vec::new();
    let mut truncated = false;
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<fs::DirEntry> = rd.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for item in children {
            if visited >= SEARCH_MAX_VISITED {
                truncated = true;
                break;
            }
            visited += 1;
            let name = item.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let path = item.path();
            if check_allowed(&path, data_dir).is_err() {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if name.to_lowercase().contains(needle) {
                if entries.len() >= limit {
                    truncated = true;
                    break;
                }
                entries.push(file_entry(name, &path, &meta));
            }
            if ft.is_dir() {
                stack.push(path);
            }
        }
        if truncated {
            break;
        }
    }
    FsSearchResponse { entries, truncated }
}

pub(crate) async fn search(
    state: &FilesState,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: FsSearchRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let dd = state.data_dir();
    let root = resolve_read(&req.root, &state.roots, dd.as_deref())?;
    let meta = fs::metadata(&root).map_err(io_err)?;
    if !meta.is_dir() {
        return Err(RpcError::invalid_params("Это не каталог"));
    }
    let needle = req.query.to_lowercase();
    let limit = (req.limit as usize).clamp(1, SEARCH_MAX_RESULTS);
    let state = state.clone();
    let resp = tokio::task::spawn_blocking(move || {
        let dd = state.data_dir();
        search_walk(&root, &needle, limit, dd.as_deref())
    })
    .await
    .map_err(|e| RpcError::internal(format!("Поиск прерван: {e}")))?;
    Ok(json!(resp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn search_reports_not_found_root() {
        let state = super::super::test_state();
        let err = search(
            &state,
            trihelm_core::owner_ctx(false),
            json!({"root": "/definitely/not/here", "query": "x"}),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_NOT_FOUND);
    }
}
