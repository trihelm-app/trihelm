//! Path jail, name validation, conflict handling and recursive copy helpers.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use trihelm_protocol::{
    ConflictPolicy, ERR_ALREADY_EXISTS, ERR_CONFLICT, ERR_FORBIDDEN, ERR_INTERNAL, ERR_NOT_FOUND,
    ERR_PAYLOAD_TOO_LARGE, FileEntry, RpcError,
};

pub(crate) const MAX_COPY_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_COPY_ENTRIES: usize = 2000;

pub(crate) fn is_under(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

pub(crate) fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/home/admin"))
}

/// Paths the file browser must never expose, even to the authenticated owner:
/// Trihelm state and keys, credentials, proc/sys, root home. Both canonical and
/// lexical forms are kept so a symlinked HOME/data_dir cannot be bypassed by
/// resolving or not resolving the path.
fn denied_roots_with_home(home: &Path, data_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut lexical: Vec<PathBuf> = vec![
        PathBuf::from("/etc/trihelm"),
        PathBuf::from("/proc"),
        PathBuf::from("/sys/kernel"),
        PathBuf::from("/root"),
        PathBuf::from("/var/lib/trihelm"),
    ];
    if let Some(d) = data_dir {
        lexical.push(d.to_path_buf());
    }
    lexical.push(home.join(".config/trihelm"));
    // Legacy pre-rename client config directory remains protected as well.
    lexical.push(home.join(".config/panel"));
    lexical.push(home.join(".ssh"));
    lexical.push(home.join(".gnupg"));
    let mut roots = Vec::new();
    for root in lexical {
        let lexical = lexical_absolute(&root);
        let canonical = canonicalize_lenient(&root);
        for candidate in [lexical, canonical] {
            if !roots.contains(&candidate) {
                roots.push(candidate);
            }
        }
    }
    roots
}

pub(crate) fn denied_roots(data_dir: Option<&Path>) -> Vec<PathBuf> {
    denied_roots_with_home(&home_dir(), data_dir)
}

/// Canonicalize configured roots; empty configuration means the home directory.
pub(crate) fn canonical_roots(configured: &[PathBuf]) -> Vec<PathBuf> {
    let default_home = configured.is_empty();
    let source: Vec<PathBuf> = if default_home {
        vec![home_dir()]
    } else {
        configured.to_vec()
    };
    let mut out = Vec::new();
    for p in source {
        if !p.is_absolute() {
            continue;
        }
        match fs::canonicalize(&p) {
            Ok(c) => {
                if !out.contains(&c) {
                    out.push(c);
                }
            }
            Err(_) => {
                // A missing configured root cannot be used; default home falls back
                // to its lexical path so the jail is never accidentally open.
                if default_home && !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

fn path_variants(path: &Path) -> (PathBuf, PathBuf) {
    (lexical_absolute(path), canonicalize_lenient(path))
}

fn check_allowed_against(path: &Path, roots: &[PathBuf]) -> Result<(), RpcError> {
    let (lexical, canonical) = path_variants(path);
    if roots
        .iter()
        .any(|root| is_under(&lexical, root) || is_under(&canonical, root))
    {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Этот путь закрыт для просмотра из панели",
        ));
    }
    Ok(())
}

pub(crate) fn check_allowed(path: &Path, data_dir: Option<&Path>) -> Result<(), RpcError> {
    check_allowed_against(path, &denied_roots(data_dir))
}

pub(crate) fn check_in_roots(path: &Path, roots: &[PathBuf]) -> Result<(), RpcError> {
    if roots.iter().any(|root| is_under(path, root)) {
        Ok(())
    } else {
        Err(RpcError::new(
            ERR_FORBIDDEN,
            "Этот путь закрыт: он вне разрешённых корней",
        ))
    }
}

pub(crate) fn ensure_not_root(path: &Path, roots: &[PathBuf]) -> Result<(), RpcError> {
    if roots.iter().any(|root| path == root) {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Нельзя изменить сам разрешённый корень",
        ));
    }
    Ok(())
}

/// True when `path` is an ancestor of a denied root (for example `.config`
/// contains `.config/trihelm`). Moving or deleting such an ancestor would expose
/// or destroy protected state under a new path.
fn contains_denied_descendant_against(path: &Path, roots: &[PathBuf]) -> bool {
    let (lexical, canonical) = path_variants(path);
    roots.iter().any(|root| {
        (root != &lexical && is_under(root, &lexical))
            || (root != &canonical && is_under(root, &canonical))
    })
}

pub(crate) fn contains_denied_descendant(path: &Path, data_dir: Option<&Path>) -> bool {
    contains_denied_descendant_against(path, &denied_roots(data_dir))
}

/// Validate a path that an operation is about to create or overwrite. Besides
/// the deny-list itself, ancestors of protected paths must not be replaced.
pub(crate) fn check_write_target(path: &Path, data_dir: Option<&Path>) -> Result<(), RpcError> {
    check_allowed(path, data_dir)?;
    if contains_denied_descendant(path, data_dir) {
        return Err(RpcError::new(
            ERR_FORBIDDEN,
            "Этот путь закрыт: он содержит защищённые файлы панели",
        ));
    }
    Ok(())
}

pub(crate) fn has_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

pub(crate) fn validate_name(name: &str) -> Result<(), RpcError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 255
        || name.contains('/')
        || name.contains('\0')
        || has_control(name)
    {
        return Err(RpcError::invalid_params("Недопустимое имя"));
    }
    Ok(())
}

pub(crate) fn validate_path_str(path: &str) -> Result<&Path, RpcError> {
    if path.is_empty() || path.contains('\0') || has_control(path) {
        return Err(RpcError::invalid_params("Некорректный путь"));
    }
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err(RpcError::invalid_params("Нужен абсолютный путь"));
    }
    Ok(p)
}

pub(crate) fn io_err(e: std::io::Error) -> RpcError {
    match e.kind() {
        std::io::ErrorKind::NotFound => {
            RpcError::new(ERR_NOT_FOUND, format!("Путь не найден: {e}"))
        }
        std::io::ErrorKind::PermissionDenied => RpcError::new(ERR_FORBIDDEN, "Нет доступа"),
        std::io::ErrorKind::AlreadyExists => {
            RpcError::new(ERR_ALREADY_EXISTS, "Файл уже существует")
        }
        _ => RpcError::new(ERR_INTERNAL, e.to_string()),
    }
}

pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn lexical_absolute(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    normalize_lexical(&abs)
}

/// Resolve an existing path, or for a missing target canonicalize its nearest
/// existing ancestor and append the remaining lexical components.
pub(crate) fn canonicalize_lenient(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let normalized = lexical_absolute(path);
    let mut ancestor = normalized.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(&ancestor) {
            let mut out = canon;
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return normalize_lexical(&out);
        }
        let Some(name) = ancestor.file_name().map(|n| n.to_os_string()) else {
            return normalized;
        };
        suffix.push(name);
        match ancestor.parent() {
            Some(parent) => ancestor = parent.to_path_buf(),
            None => return normalized,
        }
    }
}

/// Resolve a path for reading/listing: canonicalized, inside a root and not denied.
pub(crate) fn resolve_read_path(
    path: &Path,
    roots: &[PathBuf],
    data_dir: Option<&Path>,
) -> Result<PathBuf, RpcError> {
    let canon = fs::canonicalize(path).map_err(io_err)?;
    check_allowed(&canon, data_dir)?;
    check_in_roots(&canon, roots)?;
    Ok(canon)
}

pub(crate) fn resolve_read(
    path: &str,
    roots: &[PathBuf],
    data_dir: Option<&Path>,
) -> Result<PathBuf, RpcError> {
    let p = validate_path_str(path)?;
    resolve_read_path(p, roots, data_dir)
}

/// Resolve an existing directory that will receive new entries (mkdir parent,
/// move/copy destination). Symlinks are resolved and must land inside a root.
pub(crate) fn resolve_write_dir(
    path: &str,
    roots: &[PathBuf],
    data_dir: Option<&Path>,
) -> Result<PathBuf, RpcError> {
    let canon = resolve_read(path, roots, data_dir)?;
    let meta = fs::metadata(&canon).map_err(io_err)?;
    if !meta.is_dir() {
        return Err(RpcError::invalid_params("Это не каталог"));
    }
    Ok(canon)
}

/// Resolve an existing entry's parent without following the final component.
/// The returned path is the canonical parent joined with the original leaf name,
/// so a symlink is operated on as a link and never as its target.
pub(crate) fn resolve_entry(
    path: &str,
    roots: &[PathBuf],
    data_dir: Option<&Path>,
) -> Result<PathBuf, RpcError> {
    let p = validate_path_str(path)?;
    let name = p
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| RpcError::invalid_params("Некорректное имя"))?;
    let parent = p
        .parent()
        .ok_or_else(|| RpcError::invalid_params("Нельзя оперировать корнем"))?;
    let canon_parent = fs::canonicalize(parent).map_err(io_err)?;
    check_allowed(&canon_parent, data_dir)?;
    check_in_roots(&canon_parent, roots)?;
    let candidate = canon_parent.join(name);
    check_allowed(&candidate, data_dir)?;
    check_in_roots(&candidate, roots)?;
    // Reject symlinks whose target resolves (or lexically points) into a denied root.
    if let Ok(target) = fs::canonicalize(&candidate) {
        check_allowed(&target, data_dir)?;
    }
    if let Ok(meta) = fs::symlink_metadata(&candidate)
        && meta.file_type().is_symlink()
        && let Ok(target) = fs::read_link(&candidate)
    {
        let abs = if target.is_absolute() {
            target
        } else {
            canon_parent.join(target)
        };
        check_allowed(&normalize_lexical(&abs), data_dir)?;
    }
    Ok(candidate)
}

pub(crate) fn kind_of(ft: fs::FileType) -> &'static str {
    if ft.is_dir() {
        "dir"
    } else if ft.is_file() {
        "file"
    } else if ft.is_symlink() {
        "symlink"
    } else {
        "other"
    }
}

pub(crate) fn mtime_ms(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn file_entry(name: String, path: &Path, meta: &fs::Metadata) -> FileEntry {
    FileEntry {
        name,
        path: path.to_string_lossy().to_string(),
        kind: kind_of(meta.file_type()).to_string(),
        size: if meta.is_dir() { 0 } else { meta.len() },
        mtime_ms: mtime_ms(meta),
    }
}

pub(crate) fn ensure_supported(meta: &fs::Metadata) -> Result<(), RpcError> {
    let ft = meta.file_type();
    if ft.is_file() || ft.is_dir() || ft.is_symlink() {
        Ok(())
    } else {
        Err(RpcError::new(
            ERR_CONFLICT,
            "Специальные файлы не поддерживаются",
        ))
    }
}

pub(crate) fn symlink_metadata_exists(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

pub(crate) fn keep_both_name(name: &str, n: u32) -> String {
    if let Some(idx) = name.rfind('.')
        && idx > 0
        && idx + 1 < name.len()
    {
        return format!("{} ({}).{}", &name[..idx], n, &name[idx + 1..]);
    }
    format!("{name} ({n})")
}

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

/// A prepared destination path. On overwrite an existing target is renamed to
/// a sibling backup instead of being deleted; dropping the plan before `commit`
/// removes any partial new target and restores the backup.
pub(crate) struct PreparedTarget {
    path: PathBuf,
    backup: Option<PathBuf>,
    committed: bool,
}

impl PreparedTarget {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
        if let Some(backup) = self.backup.take()
            && let Err(e) = remove_path_strict(&backup)
        {
            tracing::warn!(
                path = %backup.display(),
                error = %e,
                "failed to remove overwrite backup"
            );
        }
    }
}

impl Drop for PreparedTarget {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Err(e) = remove_path(&self.path) {
            tracing::warn!(
                path = %self.path.display(),
                error = %e,
                "failed to clean partial target during rollback"
            );
            return;
        }
        if let Some(backup) = self.backup.take()
            && let Err(e) = fs::rename(&backup, &self.path)
        {
            tracing::warn!(
                backup = %backup.display(),
                target = %self.path.display(),
                error = %e,
                "failed to restore overwrite backup"
            );
        }
    }
}

fn unique_backup_path(dest_dir: &Path) -> PathBuf {
    loop {
        let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dest_dir.join(format!(".panel-fs-backup-{}-{seq}", std::process::id()));
        if !symlink_metadata_exists(&candidate) {
            return candidate;
        }
    }
}

pub(crate) fn prepare_target(
    src: &Path,
    dest_dir: &Path,
    policy: ConflictPolicy,
    data_dir: Option<&Path>,
) -> Result<PreparedTarget, RpcError> {
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| RpcError::invalid_params("Некорректное имя"))?;
    validate_name(name)?;
    let target = dest_dir.join(name);
    check_write_target(&target, data_dir)?;
    let same = target == src;
    match policy {
        ConflictPolicy::Fail => {
            if symlink_metadata_exists(&target) {
                return Err(RpcError::new(
                    ERR_CONFLICT,
                    format!("Файл уже существует: {name}"),
                ));
            }
            Ok(PreparedTarget {
                path: target,
                backup: None,
                committed: false,
            })
        }
        ConflictPolicy::Overwrite => {
            if same {
                return Err(RpcError::new(
                    ERR_CONFLICT,
                    "Источник и назначение совпадают",
                ));
            }
            let backup = if symlink_metadata_exists(&target) {
                let backup = unique_backup_path(dest_dir);
                fs::rename(&target, &backup).map_err(io_err)?;
                Some(backup)
            } else {
                None
            };
            Ok(PreparedTarget {
                path: target,
                backup,
                committed: false,
            })
        }
        ConflictPolicy::KeepBoth => {
            if symlink_metadata_exists(&target) {
                for n in 2..=10_000u32 {
                    let candidate = dest_dir.join(keep_both_name(name, n));
                    check_write_target(&candidate, data_dir)?;
                    if !symlink_metadata_exists(&candidate) {
                        return Ok(PreparedTarget {
                            path: candidate,
                            backup: None,
                            committed: false,
                        });
                    }
                }
                return Err(RpcError::new(
                    ERR_CONFLICT,
                    "Не удалось подобрать свободное имя",
                ));
            }
            Ok(PreparedTarget {
                path: target,
                backup: None,
                committed: false,
            })
        }
    }
}

/// Atomically move a staged upload file into place. Unless `overwrite` is set an
/// existing target is rejected; overwriting keeps the previous file as a sibling
/// backup until the rename succeeds.
pub(crate) fn commit_staged_upload(
    tmp: &Path,
    target: &Path,
    overwrite: bool,
    data_dir: Option<&Path>,
) -> Result<(), RpcError> {
    check_write_target(target, data_dir)?;
    let dest_dir = target
        .parent()
        .ok_or_else(|| RpcError::invalid_params("Некорректное имя"))?;
    let mut backup = None;
    if symlink_metadata_exists(target) {
        if !overwrite {
            return Err(RpcError::new(ERR_ALREADY_EXISTS, "Файл уже существует"));
        }
        let meta = fs::symlink_metadata(target).map_err(io_err)?;
        if meta.is_dir() {
            return Err(RpcError::new(
                ERR_CONFLICT,
                "Нельзя перезаписать каталог файлом",
            ));
        }
        let b = unique_backup_path(dest_dir);
        fs::rename(target, &b).map_err(io_err)?;
        backup = Some(b);
    }
    match fs::rename(tmp, target) {
        Ok(()) => {
            if let Some(b) = backup
                && let Err(e) = remove_path_strict(&b)
            {
                tracing::warn!(
                    path = %b.display(),
                    error = %e,
                    "failed to remove upload overwrite backup"
                );
            }
            Ok(())
        }
        Err(e) => {
            if let Some(b) = backup {
                let _ = fs::rename(&b, target);
            }
            Err(io_err(e))
        }
    }
}

/// Recursively validate a copy tree without following symlinks.
pub(crate) fn validate_copy_tree(
    src: &Path,
    max_entries: usize,
    max_bytes: u64,
    data_dir: Option<&Path>,
) -> Result<(), RpcError> {
    let mut entries = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![src.to_path_buf()];
    while let Some(path) = stack.pop() {
        entries += 1;
        if entries > max_entries {
            return Err(RpcError::new(
                ERR_PAYLOAD_TOO_LARGE,
                "Слишком много файлов для копирования (лимит 2000)",
            ));
        }
        let meta = fs::symlink_metadata(&path).map_err(io_err)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            let rd = fs::read_dir(&path).map_err(io_err)?;
            for entry in rd {
                let entry = entry.map_err(io_err)?;
                let child = entry.path();
                if check_allowed(&child, data_dir).is_err() {
                    return Err(RpcError::new(
                        ERR_FORBIDDEN,
                        "Каталог содержит закрытые для панели файлы",
                    ));
                }
                stack.push(child);
            }
        } else if ft.is_file() {
            bytes = bytes.saturating_add(meta.len());
            if bytes > max_bytes {
                return Err(RpcError::new(
                    ERR_PAYLOAD_TOO_LARGE,
                    "Слишком большой объём копирования (лимит 512 МиБ)",
                ));
            }
        } else {
            return Err(RpcError::new(
                ERR_CONFLICT,
                "Специальные файлы не поддерживаются",
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn copy_file_nofollow(src: &Path, dst: &Path, meta: &fs::Metadata) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut inp = fs::OpenOptions::new();
    inp.read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    let mut srcf = inp.open(src)?;
    let mut outp = fs::OpenOptions::new();
    outp.write(true).create_new(true).mode(0o600);
    let mut dstf = outp.open(dst)?;
    std::io::copy(&mut srcf, &mut dstf)?;
    let perms = fs::Permissions::from_mode(meta.permissions().mode() & 0o7777);
    fs::set_permissions(dst, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn copy_file_nofollow(src: &Path, dst: &Path, _meta: &fs::Metadata) -> std::io::Result<()> {
    fs::copy(src, dst).map(|_| ())
}

/// Recursively copy a file, symlink or directory without following symlinks.
pub(crate) fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        #[cfg(unix)]
        {
            let target = fs::read_link(src)?;
            std::os::unix::fs::symlink(target, dst)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (src, dst);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "symlinks are not supported",
            ))
        }
    } else if ft.is_dir() {
        fs::create_dir(dst)?;
        let mut children: Vec<fs::DirEntry> = fs::read_dir(src)?.collect::<Result<_, _>>()?;
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        fs::set_permissions(dst, meta.permissions())?;
        Ok(())
    } else if ft.is_file() {
        copy_file_nofollow(src, dst, &meta)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unsupported file type",
        ))
    }
}

pub(crate) fn remove_path(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn remove_path_strict(path: &Path) -> std::io::Result<()> {
    remove_path(path)
}

/// Move a path without ever overwriting an existing destination.
pub(crate) fn move_noreplace(src: &Path, dst: &Path) -> Result<(), RpcError> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        match nix::fcntl::renameat2(
            nix::fcntl::AT_FDCWD,
            src,
            nix::fcntl::AT_FDCWD,
            dst,
            nix::fcntl::RenameFlags::RENAME_NOREPLACE,
        ) {
            Ok(()) => Ok(()),
            Err(nix::errno::Errno::EXDEV) => move_copy_fallback(src, dst),
            Err(nix::errno::Errno::EEXIST) => Err(RpcError::new(
                ERR_CONFLICT,
                "Файл уже существует в месте восстановления",
            )),
            Err(nix::errno::Errno::ENOENT) => Err(RpcError::new(ERR_NOT_FOUND, "Файл не найден")),
            Err(e) => Err(io_err(std::io::Error::from_raw_os_error(e as i32))),
        }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        move_copy_fallback(src, dst)
    }
}

pub(crate) fn is_exdev_error(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(nix::errno::Errno::EXDEV as i32)
}

/// Copy `src` to `dst` (which must not exist), verify that the destination is
/// present, then remove `src`. If removing `src` fails partway, keep the
/// complete copy at `dst` and report success with a warning: deleting `dst`
/// would throw away the only intact copy, while leaving source remnants is
/// recoverable. Callers must treat a successful return as "data is at dst".
pub(crate) fn copy_verify_remove(src: &Path, dst: &Path) -> std::io::Result<()> {
    if symlink_metadata_exists(dst) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "destination already exists",
        ));
    }
    if let Err(e) = copy_tree(src, dst) {
        let _ = remove_path(dst);
        return Err(e);
    }
    if let Err(e) = fs::symlink_metadata(dst) {
        let _ = remove_path(dst);
        return Err(e);
    }
    if let Err(e) = remove_path_strict(src) {
        tracing::warn!(
            source = %src.display(),
            destination = %dst.display(),
            error = %e,
            "copy succeeded but source cleanup failed partway; keeping destination copy"
        );
    }
    Ok(())
}

fn move_copy_fallback(src: &Path, dst: &Path) -> Result<(), RpcError> {
    if symlink_metadata_exists(dst) {
        return Err(RpcError::new(
            ERR_CONFLICT,
            "Файл уже существует в месте восстановления",
        ));
    }
    copy_verify_remove(src, dst).map_err(io_err)
}

/// Move a path across filesystem boundaries when needed (rename, else
/// copy+verified remove). Used for rollback and for trash restore.
pub(crate) fn move_exdev_aware(src: &Path, dst: &Path) -> Result<(), RpcError> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if is_exdev_error(&e) => copy_verify_remove(src, dst).map_err(io_err),
        Err(e) => Err(io_err(e)),
    }
}

/// Move across filesystem boundaries with copy-then-delete fallback (EXDEV).
pub(crate) fn move_path(src: &Path, dst: &Path, data_dir: Option<&Path>) -> Result<(), RpcError> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if is_exdev_error(&e) => {
            validate_copy_tree(src, MAX_COPY_ENTRIES, MAX_COPY_BYTES, data_dir)?;
            copy_verify_remove(src, dst).map_err(io_err)
        }
        Err(e) => Err(io_err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn denied_roots_cover_canonical_and_lexical_symlink_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let real_home = tmp.path().join("real-home");
        let data = tmp.path().join("real-data");
        fs::create_dir_all(real_home.join(".ssh")).unwrap();
        fs::create_dir_all(real_home.join(".config/panel")).unwrap();
        fs::create_dir_all(real_home.join(".gnupg")).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("master.key"), b"secret").unwrap();
        let home_link = tmp.path().join("home-link");
        let data_link = tmp.path().join("data-link");
        std::os::unix::fs::symlink(&real_home, &home_link).unwrap();
        std::os::unix::fs::symlink(&data, &data_link).unwrap();

        let roots = denied_roots_with_home(&home_link, Some(&data_link));
        for denied in [
            real_home.join(".ssh/id_rsa"),
            real_home.join(".gnupg/pubring.kbx"),
            real_home.join(".config/panel/trihelm.toml"),
            home_link.join(".ssh/id_rsa"),
            data.join("master.key"),
            data.join("future.key"),
            data_link.join("future.key"),
        ] {
            assert!(
                check_allowed_against(&denied, &roots).is_err(),
                "{} must be denied",
                denied.display()
            );
        }
        assert!(check_allowed_against(&real_home.join("notes.md"), &roots).is_ok());

        assert!(contains_denied_descendant_against(
            &real_home.join(".config"),
            &roots
        ));
        assert!(contains_denied_descendant_against(
            &home_link.join(".config"),
            &roots
        ));
        assert!(!contains_denied_descendant_against(
            &real_home.join("notes"),
            &roots
        ));

        let escape = tmp.path().join("escape");
        std::os::unix::fs::symlink(&data, &escape).unwrap();
        assert!(check_allowed_against(&escape.join("master.key"), &roots).is_err());
    }

    #[test]
    fn prepare_target_overwrite_backs_up_and_rolls_back_or_commits() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let dest_dir = tmp.path().join("dest");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dest_dir).unwrap();
        let src = src_dir.join("file.txt");
        fs::write(&src, b"new").unwrap();
        let target = dest_dir.join("file.txt");
        fs::write(&target, b"old").unwrap();

        let plan = prepare_target(&src, &dest_dir, ConflictPolicy::Overwrite, None).unwrap();
        assert_eq!(plan.path(), target.as_path());
        assert!(!target.exists(), "target is moved to backup, not deleted");
        drop(plan);
        assert_eq!(fs::read(&target).unwrap(), b"old");
        let leftovers: Vec<_> = fs::read_dir(&dest_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(".panel-fs-backup-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "rollback removes backup: {leftovers:?}"
        );

        let plan = prepare_target(&src, &dest_dir, ConflictPolicy::Overwrite, None).unwrap();
        fs::write(plan.path(), b"committed").unwrap();
        plan.commit();
        assert_eq!(fs::read(&target).unwrap(), b"committed");
        let leftovers: Vec<_> = fs::read_dir(&dest_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(".panel-fs-backup-"))
            .collect();
        assert!(leftovers.is_empty(), "commit cleans backup: {leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn copy_verify_remove_keeps_complete_copy_when_source_cleanup_fails() {
        use std::os::unix::fs::PermissionsExt;

        if nix::unistd::geteuid().is_root() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        let locked = src.join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(src.join("a.txt"), b"a").unwrap();
        fs::write(locked.join("b.txt"), b"b").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();

        copy_verify_remove(&src, &dst).unwrap();
        assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"a");
        assert_eq!(fs::read(dst.join("locked/b.txt")).unwrap(), b"b");

        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o700));
        let dst_locked = dst.join("locked");
        if dst_locked.exists() {
            let _ = fs::set_permissions(&dst_locked, fs::Permissions::from_mode(0o700));
        }
    }
}
