//! Files module: jail-scoped file browser, file operations, trash and disk inventory.

mod jail;
mod ops;
mod storage;
mod trash;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use trihelm_core::{ConfirmKind, Handler, MethodSpec, Module, ModuleCtx, ModuleRegistry};
use trihelm_protocol::{ModuleManifest, PermissionSpec, UiContribution};

pub use storage::{
    MountEntry, parse_mdstat, parse_mount_entries, read_luks_volumes, read_sys_block_devices,
};

use jail::canonical_roots;

pub(crate) const SEARCH_MAX_RESULTS: usize = 200;
pub(crate) const SEARCH_MAX_VISITED: usize = 2000;

#[derive(Clone)]
pub(crate) struct FilesState {
    pub(crate) roots: Arc<Vec<PathBuf>>,
    pub(crate) trash: Arc<Mutex<Option<PathBuf>>>,
    pub(crate) data_dir: Arc<Mutex<Option<PathBuf>>>,
    pub(crate) trash_lock: Arc<Mutex<()>>,
    pub(crate) uploads: Arc<Mutex<std::collections::HashMap<String, ops::UploadState>>>,
}

impl FilesState {
    pub(crate) fn data_dir(&self) -> Option<PathBuf> {
        self.data_dir.lock().clone()
    }

    pub(crate) fn trash_dir(&self) -> PathBuf {
        self.trash
            .lock()
            .clone()
            .unwrap_or_else(|| PathBuf::from("/var/lib/trihelm/trash"))
    }
}

pub struct FilesModule {
    state: FilesState,
}

impl Default for FilesModule {
    fn default() -> Self {
        Self::new()
    }
}

impl FilesModule {
    pub fn new() -> Self {
        Self::with_roots(Vec::new())
    }

    /// Build a module jailed to the configured roots (canonicalized).
    /// An empty list falls back to the agent user's home directory.
    pub fn with_roots(roots: Vec<PathBuf>) -> Self {
        Self {
            state: FilesState {
                roots: Arc::new(canonical_roots(&roots)),
                trash: Arc::new(Mutex::new(None)),
                data_dir: Arc::new(Mutex::new(None)),
                trash_lock: Arc::new(Mutex::new(())),
                uploads: Arc::new(Mutex::new(std::collections::HashMap::new())),
            },
        }
    }
}

#[async_trait]
impl Module for FilesModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "files".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![
                PermissionSpec {
                    id: "fs.read".into(),
                    description: "Просмотр каталогов, файлов и поиск".into(),
                },
                PermissionSpec {
                    id: "fs.control".into(),
                    description: "Изменение файлов, корзина и восстановление".into(),
                },
                PermissionSpec {
                    id: "storage.read".into(),
                    description: "Просмотр дисков и точек монтирования".into(),
                },
            ],
            ui: Some(UiContribution {
                screen: "files".into(),
                title: "Файлы".into(),
                icon: "folder".into(),
                order: 60,
            }),
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        macro_rules! reg_method {
            ($name:literal, $perm:literal, $mutating:expr, $audit:expr, $confirm:expr, $handler:path) => {{
                let st = self.state.clone();
                reg.register(MethodSpec {
                    name: $name,
                    permission: $perm,
                    mutating: $mutating,
                    confirm: $confirm,
                    audit: $audit,
                    handler: Handler::new(move |ctx, params| {
                        let st = st.clone();
                        async move { $handler(&st, ctx, params).await }
                    }),
                });
            }};
        }

        reg_method!(
            "fs.list",
            "fs.read",
            false,
            false,
            ConfirmKind::None,
            ops::list
        );
        reg_method!(
            "fs.read",
            "fs.read",
            false,
            false,
            ConfirmKind::None,
            ops::read
        );
        reg_method!(
            "fs.search",
            "fs.read",
            false,
            false,
            ConfirmKind::None,
            ops::search
        );
        reg_method!(
            "fs.delete",
            "fs.control",
            true,
            true,
            ConfirmKind::StepUp,
            trash::delete
        );
        reg_method!(
            "fs.mkdir",
            "fs.control",
            true,
            true,
            ConfirmKind::None,
            ops::mkdir
        );
        reg_method!(
            "fs.rename",
            "fs.control",
            true,
            true,
            ConfirmKind::None,
            ops::rename
        );
        reg_method!(
            "fs.move",
            "fs.control",
            true,
            true,
            ConfirmKind::None,
            ops::move_batch
        );
        reg_method!(
            "fs.copy",
            "fs.control",
            true,
            true,
            ConfirmKind::None,
            ops::copy_batch
        );
        reg_method!(
            "fs.trash.list",
            "fs.read",
            false,
            false,
            ConfirmKind::None,
            trash::list
        );
        reg_method!(
            "fs.trash.restore",
            "fs.control",
            true,
            true,
            ConfirmKind::None,
            trash::restore
        );
        reg_method!(
            "fs.trash.delete",
            "fs.control",
            true,
            true,
            ConfirmKind::StepUp,
            trash::trash_delete
        );
        reg_method!(
            "fs.trash.empty",
            "fs.control",
            true,
            true,
            ConfirmKind::StepUp,
            trash::empty
        );
        reg_method!(
            "fs.download",
            "fs.read",
            false,
            false,
            ConfirmKind::None,
            ops::download
        );
        reg_method!(
            "fs.upload.begin",
            "fs.control",
            true,
            false,
            ConfirmKind::None,
            ops::upload_begin
        );
        reg_method!(
            "fs.upload.chunk",
            "fs.control",
            true,
            false,
            ConfirmKind::None,
            ops::upload_chunk
        );
        reg_method!(
            "fs.upload.finish",
            "fs.control",
            true,
            true,
            ConfirmKind::None,
            ops::upload_finish
        );
        reg.register(MethodSpec {
            name: "storage.disks.list",
            permission: "storage.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(storage::disks_list),
        });
        Ok(())
    }

    async fn start(&self, ctx: ModuleCtx) -> anyhow::Result<()> {
        let dir = ctx.data_dir.join("trash");
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        *self.state.trash.lock() = Some(dir);
        *self.state.data_dir.lock() = Some(ctx.data_dir);
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn test_state() -> FilesState {
    FilesState {
        roots: Arc::new(vec![PathBuf::from("/tmp")]),
        trash: Arc::new(Mutex::new(None)),
        data_dir: Arc::new(Mutex::new(None)),
        trash_lock: Arc::new(Mutex::new(())),
        uploads: Arc::new(Mutex::new(std::collections::HashMap::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::jail::*;
    use super::*;
    use trihelm_protocol::{ERR_FORBIDDEN, now_ms};

    #[test]
    fn path_jail_checks_prefix() {
        let home = std::path::Path::new("/home/admin");
        assert!(is_under(
            std::path::Path::new("/home/admin/notes.txt"),
            home
        ));
        assert!(is_under(std::path::Path::new("/home/admin"), home));
        assert!(!is_under(
            std::path::Path::new("/home/admin2/notes.txt"),
            home
        ));
        assert!(!is_under(std::path::Path::new("/etc/passwd"), home));
    }

    #[test]
    fn rejects_bad_paths() {
        let roots = vec![PathBuf::from("/")];
        assert!(resolve_read("", &roots, None).is_err());
        assert!(resolve_read("relative/path", &roots, None).is_err());
        assert!(resolve_read("/tmp/a\0b", &roots, None).is_err());
        assert!(resolve_read("/tmp/a\nb", &roots, None).is_err());
    }

    #[test]
    fn denies_panel_secrets_and_proc() {
        let data = std::path::Path::new("/var/lib/trihelm");
        assert!(
            check_allowed(
                std::path::Path::new("/var/lib/trihelm/master.key"),
                Some(data)
            )
            .is_err()
        );
        assert!(check_allowed(std::path::Path::new("/proc/self/environ"), Some(data)).is_err());
        assert!(
            check_allowed(
                std::path::Path::new("/etc/trihelm/trihelm.toml"),
                Some(data)
            )
            .is_err()
        );
        assert!(check_allowed(std::path::Path::new("/home/admin/notes.md"), Some(data)).is_ok());
    }

    #[test]
    fn name_validation_accepts_and_rejects() {
        assert!(validate_name("normal.txt").is_ok());
        assert!(validate_name(&"x".repeat(255)).is_ok());
        for bad in ["", ".", "..", "a/b", "null\0", "line\n", &"x".repeat(256)] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn keep_both_names_preserve_extension() {
        assert_eq!(keep_both_name("a.txt", 2), "a (2).txt");
        assert_eq!(keep_both_name("notes", 2), "notes (2)");
        assert_eq!(keep_both_name(".bashrc", 2), ".bashrc (2)");
        assert_eq!(keep_both_name("archive.tar.gz", 3), "archive.tar (3).gz");
    }

    #[test]
    fn delete_resolution_checks_deny_list_and_symlink_targets() {
        let base = std::env::temp_dir().join(format!(
            "panel-fs-delete-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let data = base.join("trihelm-data");
        fs::create_dir_all(&data).unwrap();
        let secret = data.join("master.key");
        fs::write(&secret, b"secret").unwrap();
        let allowed = base.join("notes.txt");
        fs::write(&allowed, b"hello").unwrap();
        let roots = vec![fs::canonicalize(&base).unwrap()];
        let data_canon = fs::canonicalize(&data).unwrap();

        let err = resolve_entry(secret.to_str().unwrap(), &roots, Some(&data_canon)).unwrap_err();
        assert_eq!(err.code, ERR_FORBIDDEN);
        assert!(resolve_entry(allowed.to_str().unwrap(), &roots, Some(&data_canon)).is_ok());

        #[cfg(unix)]
        {
            let link = base.join("link-to-data");
            std::os::unix::fs::symlink(&data_canon, &link).unwrap();
            let err = resolve_entry(link.to_str().unwrap(), &roots, Some(&data_canon)).unwrap_err();
            assert_eq!(err.code, ERR_FORBIDDEN);
            let ssh_link = base.join("link-to-ssh");
            std::os::unix::fs::symlink(home_dir().join(".ssh"), &ssh_link).unwrap();
            let err =
                resolve_entry(ssh_link.to_str().unwrap(), &roots, Some(&data_canon)).unwrap_err();
            assert_eq!(err.code, ERR_FORBIDDEN);
        }
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn copy_tree_preserves_tree_and_links() {
        let tmp = std::env::temp_dir().join(format!("panel-fs-copy-{}", now_ms()));
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("a.txt"), b"hello").unwrap();
        fs::write(src.join("nested/b.txt"), b"world").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hostname", src.join("link")).unwrap();
        copy_tree(&src, &dst).unwrap();
        assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(dst.join("nested/b.txt")).unwrap(), b"world");
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(dst.join("link")).unwrap(),
            PathBuf::from("/etc/hostname")
        );
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn copy_validation_rejects_denied_descendants() {
        let base = std::env::temp_dir().join(format!(
            "panel-fs-copy-denied-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let data = base.join("data");
        let tree = base.join("tree");
        fs::create_dir_all(data.join("nested")).unwrap();
        fs::create_dir_all(&tree).unwrap();
        fs::write(data.join("master.key"), b"secret").unwrap();
        let err =
            validate_copy_tree(&base, MAX_COPY_ENTRIES, MAX_COPY_BYTES, Some(&data)).unwrap_err();
        assert_eq!(err.code, ERR_FORBIDDEN);
        let _ = tree;
        fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn list_without_configured_roots_is_forbidden() {
        let state = FilesState {
            roots: Arc::new(Vec::new()),
            trash: Arc::new(Mutex::new(None)),
            data_dir: Arc::new(Mutex::new(None)),
            trash_lock: Arc::new(Mutex::new(())),
            uploads: Arc::new(Mutex::new(std::collections::HashMap::new())),
        };
        let err = super::ops::list(
            &state,
            trihelm_core::owner_ctx(false),
            serde_json::json!({"path": ""}),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ERR_FORBIDDEN);
    }
}
