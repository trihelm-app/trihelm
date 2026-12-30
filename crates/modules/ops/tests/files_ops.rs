//! Behavioural tests for the files/storage module through the RPC registry.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::sync::watch;
use trihelm_core::{
    ConfirmKind, EventBus, Module, ModuleCtx, ModuleRegistry, NoopAudit, owner_ctx,
};
use trihelm_module_ops::FilesModule;
use trihelm_module_ops::files::{MountEntry, parse_mount_entries, read_sys_block_devices};
use trihelm_protocol::{
    ConflictPolicy, DisksResponse, ERR_CONFLICT, ERR_FORBIDDEN, ERR_STEP_UP_REQUIRED,
    FsBatchResponse, FsCopyRequest, FsDeleteRequest, FsDeleteResponse, FsEntryResponse,
    FsListResponse, FsMkdirRequest, FsMoveRequest, FsReadRequest, FsRenameRequest,
    FsRestoreRequest, FsSearchRequest, FsSearchResponse, FsTrashDeleteRequest, TrashListResponse,
};

struct Harness {
    _base: tempfile::TempDir,
    root: PathBuf,
    data_dir: PathBuf,
    trash_dir: PathBuf,
    module: Arc<FilesModule>,
    reg: ModuleRegistry,
}

impl Harness {
    async fn new() -> Self {
        Self::with_roots_and_data(false).await
    }

    async fn with_data_inside_root() -> Self {
        Self::with_roots_and_data(true).await
    }

    async fn with_roots_and_data(data_inside_root: bool) -> Self {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let data_dir = if data_inside_root {
            root.join("data")
        } else {
            base.path().join("data")
        };
        std::fs::create_dir_all(&data_dir).unwrap();
        Self::from_parts(base, root, data_dir, vec![]).await
    }

    async fn with_two_roots() -> Self {
        let base = tempfile::tempdir().unwrap();
        let root1 = base.path().join("root1");
        let root2 = base.path().join("root2");
        let data_dir = base.path().join("data");
        std::fs::create_dir_all(&root1).unwrap();
        std::fs::create_dir_all(&root2).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        Self::from_parts(base, root1, data_dir, vec![root2]).await
    }

    async fn from_parts(
        base: tempfile::TempDir,
        root: PathBuf,
        data_dir: PathBuf,
        extra_roots: Vec<PathBuf>,
    ) -> Self {
        let mut roots = vec![root.clone()];
        roots.extend(extra_roots);
        let module = Arc::new(FilesModule::with_roots(roots));
        let mut reg = ModuleRegistry::new();
        reg.add_manifest(module.manifest());
        module.register(&mut reg).unwrap();
        let (_tx, rx) = watch::channel(false);
        module
            .start(ModuleCtx {
                data_dir: data_dir.clone(),
                events: EventBus::new(16),
                audit: Arc::new(NoopAudit),
                shutdown: rx,
            })
            .await
            .unwrap();
        let trash_dir = data_dir.join("trash");
        Self {
            _base: base,
            root,
            data_dir,
            trash_dir,
            module,
            reg,
        }
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, trihelm_protocol::RpcError> {
        self.reg.call(method, owner_ctx(true), params).await
    }

    async fn call_unelevated(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, trihelm_protocol::RpcError> {
        self.reg.call(method, owner_ctx(false), params).await
    }

    fn path(&self, rel: &str) -> String {
        self.root.join(rel).to_string_lossy().to_string()
    }
}

fn assert_ok<T: serde::de::DeserializeOwned>(v: &Value) -> T {
    serde_json::from_value(v.clone()).unwrap()
}

#[tokio::test]
async fn registers_methods_with_expected_metadata() {
    let h = Harness::new().await;
    let manifest = h.module.manifest();
    assert_eq!(manifest.id, "files");
    for perm in ["fs.read", "fs.control", "storage.read"] {
        assert!(
            manifest.permissions.iter().any(|p| p.id == perm),
            "manifest must declare {perm}"
        );
    }
    for method in [
        "fs.mkdir",
        "fs.rename",
        "fs.move",
        "fs.copy",
        "fs.trash.restore",
    ] {
        let meta = h.reg.meta(method).expect(method);
        assert_eq!(meta.permission, "fs.control", "{method}");
        assert!(meta.mutating, "{method}");
        assert!(meta.audit, "{method}");
        assert_eq!(meta.confirm, ConfirmKind::None, "{method}");
    }
    for method in ["fs.delete", "fs.trash.delete", "fs.trash.empty"] {
        let meta = h.reg.meta(method).expect(method);
        assert_eq!(meta.permission, "fs.control", "{method}");
        assert!(meta.mutating, "{method}");
        assert!(meta.audit, "{method}");
        assert_eq!(meta.confirm, ConfirmKind::StepUp, "{method}");
    }
    for method in ["fs.search", "fs.trash.list", "fs.download"] {
        let meta = h.reg.meta(method).expect(method);
        assert_eq!(meta.permission, "fs.read", "{method}");
        assert!(!meta.mutating, "{method}");
        assert!(!meta.audit, "{method}");
        assert_eq!(meta.confirm, ConfirmKind::None, "{method}");
    }
    for method in ["fs.upload.begin", "fs.upload.chunk"] {
        let meta = h.reg.meta(method).expect(method);
        assert_eq!(meta.permission, "fs.control", "{method}");
        assert!(meta.mutating, "{method}");
        assert!(!meta.audit, "{method}");
        assert_eq!(meta.confirm, ConfirmKind::None, "{method}");
    }
    let finish = h.reg.meta("fs.upload.finish").expect("fs.upload.finish");
    assert_eq!(finish.permission, "fs.control");
    assert!(finish.mutating);
    assert!(finish.audit);
    assert_eq!(finish.confirm, ConfirmKind::None);
    let meta = h
        .reg
        .meta("storage.disks.list")
        .expect("storage.disks.list");
    assert_eq!(meta.permission, "storage.read");
    assert!(!meta.mutating);
    assert!(!meta.audit);
    assert_eq!(meta.confirm, ConfirmKind::None);
}

#[tokio::test]
async fn destructive_and_overwrite_methods_require_step_up() {
    let h = Harness::new().await;
    let file = h.root.join("victim.txt");
    std::fs::write(&file, b"victim").unwrap();

    let err = h
        .call_unelevated(
            "fs.delete",
            json!(FsDeleteRequest {
                path: file.to_string_lossy().to_string(),
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_STEP_UP_REQUIRED);
    assert!(file.exists(), "unelevated delete must not touch files");

    let deleted: FsDeleteResponse = assert_ok(
        &h.call(
            "fs.delete",
            json!(FsDeleteRequest {
                path: file.to_string_lossy().to_string(),
            }),
        )
        .await
        .unwrap(),
    );
    let trash_id = deleted.trash_id.unwrap();
    let err = h
        .call_unelevated(
            "fs.trash.delete",
            json!(FsTrashDeleteRequest {
                id: trash_id.clone(),
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_STEP_UP_REQUIRED);
    assert!(h.trash_dir.join(&trash_id).exists());
    let err = h
        .call_unelevated("fs.trash.empty", json!(null))
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_STEP_UP_REQUIRED);
    let listed: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    assert_eq!(listed.entries.len(), 1);

    let src = h.root.join("new.txt");
    std::fs::write(&src, b"new").unwrap();
    let dest = h.root.join("dest");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(dest.join("new.txt"), b"old").unwrap();

    for (method, params) in [
        (
            "fs.copy",
            json!(FsCopyRequest {
                paths: vec![src.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Overwrite,
            }),
        ),
        (
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![src.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Overwrite,
            }),
        ),
    ] {
        let err = h.call_unelevated(method, params).await.unwrap_err();
        assert_eq!(err.code, ERR_STEP_UP_REQUIRED, "{method}");
        assert_eq!(std::fs::read(dest.join("new.txt")).unwrap(), b"old");
        assert!(src.exists(), "unelevated {method} must not move source");
    }

    // Non-overwrite move/copy do not require elevation.
    let copy_keep = h
        .call_unelevated(
            "fs.copy",
            json!(FsCopyRequest {
                paths: vec![src.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::KeepBoth,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&copy_keep);
    assert!(batch.ok);
    assert_eq!(std::fs::read(dest.join("new.txt")).unwrap(), b"old");
    assert_eq!(std::fs::read(dest.join("new (2).txt")).unwrap(), b"new");
    let move_keep = h
        .call_unelevated(
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![src.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::KeepBoth,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&move_keep);
    assert!(batch.ok);
    assert_eq!(std::fs::read(dest.join("new (3).txt")).unwrap(), b"new");
    assert!(!src.exists());

    // Elevated overwrite succeeds, as do elevated trash delete/empty.
    let src2 = h.root.join("new.txt");
    std::fs::write(&src2, b"newer").unwrap();
    let copy_overwrite = h
        .call(
            "fs.copy",
            json!(FsCopyRequest {
                paths: vec![src2.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Overwrite,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&copy_overwrite);
    assert!(batch.ok);
    assert_eq!(std::fs::read(dest.join("new.txt")).unwrap(), b"newer");
    let move_overwrite = h
        .call(
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![src2.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Overwrite,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&move_overwrite);
    assert!(batch.ok);
    assert_eq!(std::fs::read(dest.join("new.txt")).unwrap(), b"newer");
    assert!(!src2.exists());
    h.call(
        "fs.trash.delete",
        json!(FsTrashDeleteRequest { id: trash_id }),
    )
    .await
    .unwrap();
    h.call("fs.trash.empty", json!(null)).await.unwrap();
    let listed: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    assert!(listed.entries.is_empty());
}

#[tokio::test]
async fn list_empty_path_uses_first_root_and_reports_roots_and_parent() {
    let h = Harness::new().await;
    let sub = h.root.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("file.txt"), b"x").unwrap();
    let canon_root = std::fs::canonicalize(&h.root).unwrap();
    let canon_sub = std::fs::canonicalize(&sub).unwrap();

    let listed: FsListResponse = assert_ok(&h.call("fs.list", json!({"path": ""})).await.unwrap());
    assert_eq!(listed.path, canon_root.to_string_lossy());
    assert_eq!(listed.roots, vec![canon_root.to_string_lossy().to_string()]);
    assert_eq!(
        listed.parent, None,
        "parent above the configured root is hidden"
    );
    assert!(listed.entries.iter().any(|e| e.name == "sub"));

    let listed_sub: FsListResponse = assert_ok(
        &h.call(
            "fs.list",
            json!({"path": sub.to_string_lossy().to_string()}),
        )
        .await
        .unwrap(),
    );
    assert_eq!(listed_sub.path, canon_sub.to_string_lossy());
    assert_eq!(
        listed_sub.parent,
        Some(canon_root.to_string_lossy().to_string())
    );
    assert!(listed_sub.entries.iter().any(|e| e.name == "file.txt"));

    let h2 = Harness::with_two_roots().await;
    let root1 = std::fs::canonicalize(&h2.root).unwrap();
    let root2 = std::fs::canonicalize(h2._base.path().join("root2")).unwrap();
    let multi: FsListResponse = assert_ok(&h2.call("fs.list", json!({"path": ""})).await.unwrap());
    assert_eq!(multi.path, root1.to_string_lossy());
    assert_eq!(multi.parent, None);
    let roots: Vec<String> = multi
        .roots
        .iter()
        .map(|r| {
            std::fs::canonicalize(r)
                .unwrap()
                .to_string_lossy()
                .to_string()
        })
        .collect();
    assert_eq!(roots.len(), 2);
    assert!(roots.contains(&root1.to_string_lossy().to_string()));
    assert!(roots.contains(&root2.to_string_lossy().to_string()));

    // Backward compatibility: old responses without `roots` deserialize.
    let legacy: FsListResponse = serde_json::from_value(json!({
        "path": "/home/admin",
        "parent": null,
        "entries": []
    }))
    .unwrap();
    assert!(legacy.roots.is_empty());
    let serialized = serde_json::to_value(&legacy).unwrap();
    assert_eq!(serialized["roots"], json!([]));
    let with_roots: FsListResponse = serde_json::from_value(json!({
        "path": "/home/admin",
        "parent": null,
        "roots": ["/home/admin"],
        "entries": []
    }))
    .unwrap();
    assert_eq!(with_roots.roots, vec!["/home/admin".to_string()]);
}

#[tokio::test]
async fn rejects_invalid_names_and_control_characters() {
    let h = Harness::new().await;
    let parent = h.path("");
    for bad in [
        "".to_string(),
        "a/b".into(),
        "nul\0byte".into(),
        "line\nbreak".into(),
        "tab\tchar".into(),
        ".".into(),
        "..".into(),
        "x".repeat(256),
    ] {
        let res = h
            .call(
                "fs.mkdir",
                json!(FsMkdirRequest {
                    path: parent.clone(),
                    name: bad.clone(),
                }),
            )
            .await;
        assert!(res.is_err(), "name {bad:?} must be rejected");
    }
    let ok = h
        .call(
            "fs.mkdir",
            json!(FsMkdirRequest {
                path: parent.clone(),
                name: "x".repeat(255),
            }),
        )
        .await
        .expect("255-byte name is valid");
    let entry: FsEntryResponse = assert_ok(&ok);
    assert_eq!(entry.entry.name.len(), 255);
    assert_eq!(entry.entry.kind, "dir");
    assert!(Path::new(&entry.entry.path).is_dir());

    // Control characters in a path argument are rejected too.
    let res = h
        .call("fs.list", json!({"path": format!("{parent}/bad\npath")}))
        .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn mkdir_creates_directory_and_rejects_existing() {
    let h = Harness::new().await;
    let parent = h.path("");
    let created = h
        .call(
            "fs.mkdir",
            json!(FsMkdirRequest {
                path: parent.clone(),
                name: "docs".into(),
            }),
        )
        .await
        .unwrap();
    let resp: FsEntryResponse = assert_ok(&created);
    assert_eq!(resp.entry.name, "docs");
    assert_eq!(resp.entry.kind, "dir");
    assert_eq!(resp.entry.path, h.path("docs"));
    assert!(h.root.join("docs").is_dir());

    let again = h
        .call(
            "fs.mkdir",
            json!(FsMkdirRequest {
                path: parent,
                name: "docs".into(),
            }),
        )
        .await;
    assert!(again.is_err());
}

#[tokio::test]
async fn path_jail_blocks_root_escape_and_symlink_escape() {
    let h = Harness::new().await;
    let outside = h._base.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let secret = outside.join("secret.txt");
    std::fs::write(&secret, b"top secret").unwrap();

    // Direct root escape.
    assert_eq!(
        h.call("fs.list", json!({"path": outside.to_string_lossy()}))
            .await
            .unwrap_err()
            .code,
        ERR_FORBIDDEN
    );
    assert!(
        h.call("fs.read", json!({"path": secret.to_string_lossy()}))
            .await
            .is_err()
    );
    assert!(
        h.call("fs.delete", json!({"path": secret.to_string_lossy()}))
            .await
            .is_err()
    );
    assert!(secret.exists(), "outside file must not be touched");

    #[cfg(unix)]
    {
        // Symlink inside root pointing outside root.
        let link = h.root.join("escape");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let res = h
            .call("fs.list", json!({"path": link.to_string_lossy()}))
            .await;
        assert_eq!(res.unwrap_err().code, ERR_FORBIDDEN);
        let res = h
            .call(
                "fs.read",
                json!({"path": link.join("secret.txt").to_string_lossy()}),
            )
            .await;
        assert!(res.is_err());

        // Writing through a symlinked parent must be denied.
        let res = h
            .call(
                "fs.mkdir",
                json!(FsMkdirRequest {
                    path: link.to_string_lossy().to_string(),
                    name: "newdir".into(),
                }),
            )
            .await;
        assert_eq!(res.unwrap_err().code, ERR_FORBIDDEN);
        assert!(!outside.join("newdir").exists());

        // Moving/copying into an outside destination is rejected.
        let src = h.root.join("notes.txt");
        std::fs::write(&src, b"hi").unwrap();
        for method in ["fs.move", "fs.copy"] {
            let params = if method == "fs.move" {
                json!(FsMoveRequest {
                    paths: vec![src.to_string_lossy().to_string()],
                    dest_dir: outside.to_string_lossy().to_string(),
                    on_conflict: ConflictPolicy::Fail,
                })
            } else {
                json!(trihelm_protocol::FsCopyRequest {
                    paths: vec![src.to_string_lossy().to_string()],
                    dest_dir: outside.to_string_lossy().to_string(),
                    on_conflict: ConflictPolicy::Fail,
                })
            };
            assert!(h.call(method, params).await.is_err(), "{method}");
        }
        assert!(src.exists());

        // Source outside root is rejected in the batch result.
        let dest = h.root.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        let res = h
            .call(
                "fs.move",
                json!(FsMoveRequest {
                    paths: vec![secret.to_string_lossy().to_string()],
                    dest_dir: dest.to_string_lossy().to_string(),
                    on_conflict: ConflictPolicy::Fail,
                }),
            )
            .await
            .unwrap();
        let batch: FsBatchResponse = assert_ok(&res);
        assert!(!batch.ok);
        assert_eq!(batch.results.len(), 1);
        assert!(batch.results[0].error.is_some());
        assert!(batch.results[0].target.is_none());
        assert!(secret.exists());
    }
}

#[tokio::test]
async fn deny_list_is_enforced_inside_configured_root() {
    let h = Harness::with_data_inside_root().await;
    std::fs::write(h.data_dir.join("master.key"), b"secret").unwrap();
    assert!(
        h.call("fs.list", json!({"path": h.data_dir.to_string_lossy()}))
            .await
            .is_err()
    );
    assert!(
        h.call(
            "fs.read",
            json!(FsReadRequest {
                path: h.data_dir.join("master.key").to_string_lossy().to_string(),
            })
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn multiple_roots_are_allowed_but_not_root_itself_for_mutations() {
    let h = Harness::with_two_roots().await;
    let root2 = h._base.path().join("root2");
    std::fs::write(root2.join("two.txt"), b"2").unwrap();
    let listed: FsListResponse = assert_ok(
        &h.call("fs.list", json!({"path": root2.to_string_lossy()}))
            .await
            .unwrap(),
    );
    assert!(listed.entries.iter().any(|e| e.name == "two.txt"));

    assert!(
        h.call("fs.delete", json!({"path": h.root.to_string_lossy()}))
            .await
            .is_err()
    );
    let res = h
        .call(
            "fs.rename",
            json!(FsRenameRequest {
                path: h.root.to_string_lossy().to_string(),
                new_name: "renamed".into(),
            }),
        )
        .await;
    assert!(res.is_err());
    assert!(h.root.is_dir());
}

#[tokio::test]
async fn rename_moves_file_and_rejects_conflicts() {
    let h = Harness::new().await;
    let src = h.root.join("a.txt");
    std::fs::write(&src, b"one").unwrap();
    let other = h.root.join("b.txt");
    std::fs::write(&other, b"two").unwrap();

    let res = h
        .call(
            "fs.rename",
            json!(FsRenameRequest {
                path: src.to_string_lossy().to_string(),
                new_name: "c.txt".into(),
            }),
        )
        .await
        .unwrap();
    let entry: FsEntryResponse = assert_ok(&res);
    assert_eq!(entry.entry.name, "c.txt");
    assert_eq!(entry.entry.path, h.path("c.txt"));
    assert!(!src.exists());
    assert_eq!(std::fs::read(h.root.join("c.txt")).unwrap(), b"one");

    // Invalid new name.
    assert!(
        h.call(
            "fs.rename",
            json!(FsRenameRequest {
                path: h.path("c.txt"),
                new_name: "bad/name".into(),
            })
        )
        .await
        .is_err()
    );
    // Existing target is refused without clobbering either file.
    assert!(
        h.call(
            "fs.rename",
            json!(FsRenameRequest {
                path: h.path("c.txt"),
                new_name: "b.txt".into(),
            })
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(h.root.join("c.txt")).unwrap(), b"one");
    assert_eq!(std::fs::read(h.root.join("b.txt")).unwrap(), b"two");
}

#[tokio::test]
async fn move_supports_conflict_policies_and_batch_results() {
    let h = Harness::new().await;
    let dest = h.root.join("dest");
    std::fs::create_dir_all(&dest).unwrap();

    let src1 = h.root.join("m1.txt");
    std::fs::write(&src1, b"one").unwrap();
    let res = h
        .call(
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![src1.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Fail,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(batch.ok);
    assert_eq!(batch.results.len(), 1);
    assert_eq!(
        batch.results[0].target.as_deref(),
        Some(dest.join("m1.txt").to_string_lossy().as_ref())
    );
    assert!(!src1.exists());
    assert_eq!(std::fs::read(dest.join("m1.txt")).unwrap(), b"one");

    // Fail policy leaves both files untouched.
    let src2 = h.root.join("m1.txt");
    std::fs::write(&src2, b"two").unwrap();
    let res = h
        .call(
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![src2.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Fail,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(!batch.ok);
    assert!(batch.results[0].error.is_some());
    assert_eq!(std::fs::read(dest.join("m1.txt")).unwrap(), b"one");
    assert_eq!(std::fs::read(&src2).unwrap(), b"two");

    // Overwrite policy replaces the destination and removes the source.
    let res = h
        .call(
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![src2.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Overwrite,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(batch.ok);
    assert_eq!(std::fs::read(dest.join("m1.txt")).unwrap(), b"two");
    assert!(!src2.exists());

    // KeepBoth policy creates "name (2).ext".
    let src3 = h.root.join("m1.txt");
    std::fs::write(&src3, b"three").unwrap();
    let res = h
        .call(
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![src3.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::KeepBoth,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(batch.ok);
    assert_eq!(
        batch.results[0].target.as_deref(),
        Some(dest.join("m1 (2).txt").to_string_lossy().as_ref())
    );
    assert_eq!(std::fs::read(dest.join("m1.txt")).unwrap(), b"two");
    assert_eq!(std::fs::read(dest.join("m1 (2).txt")).unwrap(), b"three");
    assert!(!src3.exists());

    // Another conflict with KeepBoth increments again.
    let src4 = h.root.join("m1.txt");
    std::fs::write(&src4, b"four").unwrap();
    let res = h
        .call(
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![src4.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::KeepBoth,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(
        batch.results[0]
            .target
            .as_deref()
            .unwrap()
            .ends_with("m1 (3).txt")
    );

    // One good and one missing item in a batch: partial success is reported.
    let src5 = h.root.join("m5.txt");
    std::fs::write(&src5, b"five").unwrap();
    let res = h
        .call(
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![src5.to_string_lossy().to_string(), h.path("missing.txt"),],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Fail,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(!batch.ok);
    assert_eq!(batch.results.len(), 2);
    assert!(batch.results[0].error.is_none());
    assert!(batch.results[1].error.is_some());
    assert!(dest.join("m5.txt").exists());
}

#[tokio::test]
async fn move_directory_into_itself_is_rejected() {
    let h = Harness::new().await;
    let dir = h.root.join("dir");
    std::fs::create_dir_all(dir.join("nested")).unwrap();
    std::fs::write(dir.join("file.txt"), b"x").unwrap();
    let res = h
        .call(
            "fs.move",
            json!(FsMoveRequest {
                paths: vec![dir.to_string_lossy().to_string()],
                dest_dir: dir.join("nested").to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Fail,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(!batch.ok);
    assert!(batch.results[0].error.is_some());
    assert!(dir.join("file.txt").exists());
    assert!(!dir.join("nested/dir").exists());
}

#[tokio::test]
async fn copy_is_recursive_preserves_links_and_supports_conflict_policies() {
    let h = Harness::new().await;
    let src_dir = h.root.join("tree");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();
    std::fs::write(src_dir.join("a.txt"), b"hello").unwrap();
    std::fs::write(src_dir.join("nested/b.txt"), b"world").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hostname", src_dir.join("link")).unwrap();
    let dest = h.root.join("dest");
    std::fs::create_dir_all(&dest).unwrap();

    let res = h
        .call(
            "fs.copy",
            json!(trihelm_protocol::FsCopyRequest {
                paths: vec![src_dir.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::KeepBoth,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(batch.ok);
    let copied = dest.join("tree");
    assert_eq!(std::fs::read(copied.join("a.txt")).unwrap(), b"hello");
    assert_eq!(
        std::fs::read(copied.join("nested/b.txt")).unwrap(),
        b"world"
    );
    #[cfg(unix)]
    assert_eq!(
        std::fs::read_link(copied.join("link")).unwrap(),
        PathBuf::from("/etc/hostname")
    );
    assert!(src_dir.join("a.txt").exists(), "copy leaves source intact");

    // KeepBoth on a second copy.
    let res = h
        .call(
            "fs.copy",
            json!(trihelm_protocol::FsCopyRequest {
                paths: vec![src_dir.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::KeepBoth,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(batch.ok);
    assert_eq!(
        batch.results[0].target.as_deref(),
        Some(dest.join("tree (2)").to_string_lossy().as_ref())
    );

    // Copy into itself is rejected.
    let res = h
        .call(
            "fs.copy",
            json!(trihelm_protocol::FsCopyRequest {
                paths: vec![src_dir.to_string_lossy().to_string()],
                dest_dir: src_dir.join("nested").to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Fail,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(!batch.ok);

    // Overwrite replaces file content.
    let single = h.root.join("single.txt");
    std::fs::write(&single, b"new").unwrap();
    let overwrite_dest = h.root.join("overwrite");
    std::fs::create_dir_all(&overwrite_dest).unwrap();
    std::fs::write(overwrite_dest.join("single.txt"), b"old").unwrap();
    let res = h
        .call(
            "fs.copy",
            json!(trihelm_protocol::FsCopyRequest {
                paths: vec![single.to_string_lossy().to_string()],
                dest_dir: overwrite_dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Overwrite,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(batch.ok);
    assert_eq!(
        std::fs::read(overwrite_dest.join("single.txt")).unwrap(),
        b"new"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn failed_overwrite_leaves_existing_destination_intact() {
    let h = Harness::new().await;
    let dest = h.root.join("dest");
    std::fs::create_dir_all(&dest).unwrap();
    let original = dest.join("tree");
    std::fs::write(&original, b"old destination").unwrap();

    let src = h.root.join("tree");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("new.txt"), b"new").unwrap();
    let fifo = src.join("pipe");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());

    let res = h
        .call(
            "fs.copy",
            json!(FsCopyRequest {
                paths: vec![src.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Overwrite,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(!batch.ok);
    assert!(batch.results[0].error.is_some());
    assert_eq!(std::fs::read(&original).unwrap(), b"old destination");
    assert!(!original.is_dir());
    let leftovers: Vec<_> = std::fs::read_dir(&dest)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with(".panel-fs-backup-"))
        .collect();
    assert!(leftovers.is_empty(), "no backup leftovers: {leftovers:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn copy_error_during_overwrite_restores_original_destination() {
    use std::os::unix::fs::PermissionsExt;

    if nix::unistd::geteuid().is_root() {
        return;
    }
    let h = Harness::new().await;
    let dest = h.root.join("dest");
    std::fs::create_dir_all(&dest).unwrap();
    let original = dest.join("secret");
    std::fs::write(&original, b"old destination").unwrap();

    let src = h.root.join("secret");
    std::fs::create_dir_all(&src).unwrap();
    let locked = src.join("locked.txt");
    std::fs::write(&locked, b"new").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

    let res = h
        .call(
            "fs.copy",
            json!(FsCopyRequest {
                paths: vec![src.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Overwrite,
            }),
        )
        .await
        .unwrap();
    let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600));
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(!batch.ok);
    assert!(batch.results[0].error.is_some());
    assert_eq!(std::fs::read(&original).unwrap(), b"old destination");
    assert!(!original.is_dir());
    let leftovers: Vec<_> = std::fs::read_dir(&dest)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with(".panel-fs-backup-"))
        .collect();
    assert!(leftovers.is_empty(), "no backup leftovers: {leftovers:?}");
}

#[tokio::test]
async fn overwrite_replaces_directory_and_cleans_backup() {
    let h = Harness::new().await;
    let dest = h.root.join("dest");
    std::fs::create_dir_all(dest.join("tree")).unwrap();
    std::fs::write(dest.join("tree/old.txt"), b"old").unwrap();
    let src = h.root.join("tree");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("new.txt"), b"new").unwrap();

    let res = h
        .call(
            "fs.copy",
            json!(FsCopyRequest {
                paths: vec![src.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Overwrite,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(batch.ok);
    assert_eq!(std::fs::read(dest.join("tree/new.txt")).unwrap(), b"new");
    assert!(!dest.join("tree/old.txt").exists());
    let leftovers: Vec<_> = std::fs::read_dir(&dest)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with(".panel-fs-backup-"))
        .collect();
    assert!(leftovers.is_empty(), "backup cleaned: {leftovers:?}");
}

#[tokio::test]
async fn copy_enforces_entry_and_size_limits() {
    let h = Harness::new().await;
    let dest = h.root.join("dest");
    std::fs::create_dir_all(&dest).unwrap();

    // Every entry counts, including the root of the copied tree: 2000 + 1 fails.
    let many = h.root.join("many");
    std::fs::create_dir_all(&many).unwrap();
    for i in 0..2000 {
        std::fs::write(many.join(format!("f{i:04}")), b"").unwrap();
    }
    let res = h
        .call(
            "fs.copy",
            json!(trihelm_protocol::FsCopyRequest {
                paths: vec![many.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Fail,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(!batch.ok, "2001 entries must exceed the copy limit");
    assert!(batch.results[0].error.is_some());
    assert!(!dest.join("many").exists());
    std::fs::remove_dir_all(&many).unwrap();

    // A sparse file larger than 512 MiB fails validation without copying.
    let big = h.root.join("big.bin");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(512 * 1024 * 1024 + 1).unwrap();
    drop(f);
    let res = h
        .call(
            "fs.copy",
            json!(trihelm_protocol::FsCopyRequest {
                paths: vec![big.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Fail,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(!batch.ok, "oversized copy must be rejected");
    assert!(batch.results[0].error.is_some());
    assert!(!dest.join("big.bin").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn special_files_are_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let h = Harness::new().await;
    let fifo = h.root.join("pipe");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());
    // Ensure mode is reachable for metadata calls.
    let _ = std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o600));

    assert!(
        h.call("fs.read", json!({"path": fifo.to_string_lossy()}))
            .await
            .is_err()
    );
    let dest = h.root.join("dest");
    std::fs::create_dir_all(&dest).unwrap();
    let res = h
        .call(
            "fs.copy",
            json!(trihelm_protocol::FsCopyRequest {
                paths: vec![fifo.to_string_lossy().to_string()],
                dest_dir: dest.to_string_lossy().to_string(),
                on_conflict: ConflictPolicy::Fail,
            }),
        )
        .await
        .unwrap();
    let batch: FsBatchResponse = assert_ok(&res);
    assert!(!batch.ok);
    assert!(batch.results[0].error.is_some());
    assert!(
        h.call("fs.delete", json!({"path": fifo.to_string_lossy()}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn search_matches_case_insensitively_and_respects_caps() {
    let h = Harness::new().await;
    std::fs::create_dir_all(h.root.join("a")).unwrap();
    std::fs::create_dir_all(h.root.join("b")).unwrap();
    std::fs::write(h.root.join("a/Report.txt"), b"1").unwrap();
    std::fs::write(h.root.join("b/report2.TXT"), b"2").unwrap();
    std::fs::write(h.root.join("a/other.md"), b"3").unwrap();
    std::fs::write(h.root.join(".hidden-report"), b"4").unwrap();
    std::fs::write(h.root.join("a/.hidden-report2"), b"5").unwrap();

    #[cfg(unix)]
    {
        let outside = h._base.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("report-outside.txt"), b"6").unwrap();
        std::os::unix::fs::symlink(&outside, h.root.join("escape")).unwrap();
    }

    let res = h
        .call(
            "fs.search",
            json!(FsSearchRequest {
                root: h.path(""),
                query: "REPORT".into(),
                limit: 200,
            }),
        )
        .await
        .unwrap();
    let search: FsSearchResponse = assert_ok(&res);
    let names: Vec<&str> = search.entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"Report.txt"));
    assert!(names.contains(&"report2.TXT"));
    assert!(names.iter().all(|n| !n.starts_with('.')));
    assert!(!names.contains(&"report-outside.txt"));
    assert!(!search.truncated);

    // Limit 1 returns one result and marks truncation.
    let res = h
        .call(
            "fs.search",
            json!(FsSearchRequest {
                root: h.path(""),
                query: "report".into(),
                limit: 1,
            }),
        )
        .await
        .unwrap();
    let search: FsSearchResponse = assert_ok(&res);
    assert_eq!(search.entries.len(), 1);
    assert!(search.truncated);

    // The server caps the requested limit at 200.
    let capped_dir = h.root.join("capped");
    std::fs::create_dir_all(&capped_dir).unwrap();
    for i in 0..250 {
        std::fs::write(capped_dir.join(format!("match-{i:03}")), b"").unwrap();
    }
    let res = h
        .call(
            "fs.search",
            json!(FsSearchRequest {
                root: capped_dir.to_string_lossy().to_string(),
                query: "match".into(),
                limit: 1000,
            }),
        )
        .await
        .unwrap();
    let search: FsSearchResponse = assert_ok(&res);
    assert_eq!(search.entries.len(), 200);
    assert!(search.truncated);

    // Root outside jail is rejected.
    assert!(
        h.call(
            "fs.search",
            json!(FsSearchRequest {
                root: h._base.path().to_string_lossy().to_string(),
                query: "x".into(),
                limit: 10,
            })
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn trash_metadata_list_restore_delete_and_empty() {
    let h = Harness::new().await;

    // Delete a file and check metadata/index.
    let file = h.root.join("note.txt");
    std::fs::write(&file, b"hello trash").unwrap();
    let deleted: FsDeleteResponse = assert_ok(
        &h.call(
            "fs.delete",
            json!(FsDeleteRequest {
                path: file.to_string_lossy().to_string(),
            }),
        )
        .await
        .unwrap(),
    );
    assert!(deleted.ok);
    let trash_id = deleted.trash_id.clone().expect("trash_id is returned");
    assert!(deleted.trashed_to.is_some());
    assert!(!file.exists());
    assert!(h.trash_dir.join(&trash_id).exists());
    let index_text = std::fs::read_to_string(h.trash_dir.join("index.json")).unwrap();
    let index_json: Value = serde_json::from_str(&index_text).unwrap();
    assert!(index_json.is_object() || index_json.is_array());

    let listed: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    assert_eq!(listed.entries.len(), 1);
    let entry = &listed.entries[0];
    assert_eq!(entry.id, trash_id);
    assert_eq!(entry.name, "note.txt");
    assert_eq!(entry.original_path, file.to_string_lossy());
    assert_eq!(entry.kind, "file");
    assert_eq!(entry.size, 11);
    assert!(entry.deleted_at_ms > 0);

    // Restore moves it back and removes the index entry.
    let restored: FsEntryResponse = assert_ok(
        &h.call(
            "fs.trash.restore",
            json!(FsRestoreRequest {
                id: trash_id.clone()
            }),
        )
        .await
        .unwrap(),
    );
    assert_eq!(restored.entry.path, file.to_string_lossy());
    assert_eq!(std::fs::read(&file).unwrap(), b"hello trash");
    assert!(!h.trash_dir.join(&trash_id).exists());
    let listed: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    assert!(listed.entries.is_empty());

    // Restore never overwrites an existing file.
    let deleted: FsDeleteResponse = assert_ok(
        &h.call(
            "fs.delete",
            json!(FsDeleteRequest {
                path: file.to_string_lossy().to_string(),
            }),
        )
        .await
        .unwrap(),
    );
    let id2 = deleted.trash_id.unwrap();
    std::fs::write(&file, b"new occupant").unwrap();
    let res = h
        .call(
            "fs.trash.restore",
            json!(FsRestoreRequest { id: id2.clone() }),
        )
        .await;
    assert_eq!(res.unwrap_err().code, ERR_CONFLICT);
    assert_eq!(std::fs::read(&file).unwrap(), b"new occupant");
    assert!(h.trash_dir.join(&id2).exists());
    let listed: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    assert_eq!(listed.entries.len(), 1);
    std::fs::remove_file(&file).unwrap();
    h.call("fs.trash.restore", json!(FsRestoreRequest { id: id2 }))
        .await
        .unwrap();
    assert!(file.exists());

    // Delete directory metadata includes recursive size and kind.
    let dir = h.root.join("folder");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("a"), b"1234").unwrap();
    std::fs::write(dir.join("sub/b"), b"56789").unwrap();
    let deleted: FsDeleteResponse = assert_ok(
        &h.call(
            "fs.delete",
            json!(FsDeleteRequest {
                path: dir.to_string_lossy().to_string(),
            }),
        )
        .await
        .unwrap(),
    );
    let listed: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    let dir_entry = listed
        .entries
        .iter()
        .find(|e| e.id == deleted.trash_id.clone().unwrap())
        .unwrap();
    assert_eq!(dir_entry.kind, "dir");
    assert_eq!(dir_entry.size, 9);

    // Trash delete physically removes only the trash entry.
    let res = h
        .call(
            "fs.trash.delete",
            json!(FsTrashDeleteRequest {
                id: deleted.trash_id.clone().unwrap(),
            }),
        )
        .await
        .unwrap();
    assert_eq!(res["ok"], true);
    assert!(!h.trash_dir.join(deleted.trash_id.unwrap()).exists());
    let listed: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    assert!(listed.entries.is_empty());
    // Path traversal in id is rejected.
    assert!(
        h.call(
            "fs.trash.delete",
            json!(FsTrashDeleteRequest { id: "../x".into() })
        )
        .await
        .is_err()
    );
    assert!(
        h.call(
            "fs.trash.restore",
            json!(FsRestoreRequest { id: "../x".into() })
        )
        .await
        .is_err()
    );

    // Empty clears all trash entries and leaves an empty index.
    for name in ["left1.txt", "left2.txt"] {
        let p = h.root.join(name);
        std::fs::write(&p, b"x").unwrap();
        h.call(
            "fs.delete",
            json!(FsDeleteRequest {
                path: p.to_string_lossy().to_string(),
            }),
        )
        .await
        .unwrap();
    }
    let before: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    assert_eq!(before.entries.len(), 2);
    let res = h.call("fs.trash.empty", json!(null)).await.unwrap();
    assert_eq!(res["ok"], true);
    let listed: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    assert!(listed.entries.is_empty());
    let leftovers: Vec<_> = std::fs::read_dir(&h.trash_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(leftovers, vec!["index.json".to_string()]);
}

#[tokio::test]
async fn trash_restore_rechecks_parent_root_and_denials() {
    let h = Harness::new().await;
    let sub = h.root.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let file = sub.join("f.txt");
    std::fs::write(&file, b"data").unwrap();
    let deleted: FsDeleteResponse = assert_ok(
        &h.call(
            "fs.delete",
            json!(FsDeleteRequest {
                path: file.to_string_lossy().to_string(),
            }),
        )
        .await
        .unwrap(),
    );
    let id = deleted.trash_id.unwrap();

    // Missing parent: restore fails and the trash entry remains.
    std::fs::remove_dir_all(&sub).unwrap();
    assert!(
        h.call(
            "fs.trash.restore",
            json!(FsRestoreRequest { id: id.clone() })
        )
        .await
        .is_err()
    );
    assert!(h.trash_dir.join(&id).exists());

    #[cfg(unix)]
    {
        // Parent replaced with a symlink outside the root: restore must not escape.
        let outside = h._base.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, &sub).unwrap();
        let res = h
            .call(
                "fs.trash.restore",
                json!(FsRestoreRequest { id: id.clone() }),
            )
            .await;
        assert!(res.is_err());
        assert!(!outside.join("f.txt").exists());
        assert!(h.trash_dir.join(&id).exists());
    }
    std::fs::remove_file(&sub).unwrap();
    std::fs::create_dir_all(&sub).unwrap();
    h.call("fs.trash.restore", json!(FsRestoreRequest { id }))
        .await
        .unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), b"data");
}

#[tokio::test]
async fn concurrent_deletes_keep_trash_index_consistent() {
    let h = Harness::new().await;
    let mut paths = Vec::new();
    for i in 0..8 {
        let p = h.root.join(format!("c{i}.txt"));
        std::fs::write(&p, format!("{i}")).unwrap();
        paths.push(p);
    }
    let futs = paths.iter().map(|p| {
        h.call(
            "fs.delete",
            json!(FsDeleteRequest {
                path: p.to_string_lossy().to_string(),
            }),
        )
    });
    let results = futures_util::future::join_all(futs).await;
    let mut ids = std::collections::HashSet::new();
    for r in results {
        let resp: FsDeleteResponse = assert_ok(&r.unwrap());
        assert!(ids.insert(resp.trash_id.unwrap()));
    }
    let listed: TrashListResponse = assert_ok(&h.call("fs.trash.list", json!(null)).await.unwrap());
    assert_eq!(listed.entries.len(), 8);
    assert_eq!(ids.len(), 8);
    let leftovers: Vec<String> = std::fs::read_dir(&h.trash_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("index.json.tmp"))
        .collect();
    assert!(leftovers.is_empty(), "temp index files must be cleaned up");
}

#[test]
fn parses_proc_mounts_and_filters_pseudo_filesystems() {
    let fixture = "\
sysfs /sys sysfs rw,nosuid 0 0
proc /proc proc rw 0 0
udev /dev devtmpfs rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/sda2 / ext4 rw,relatime 0 0
/dev/sda1 /boot/efi vfat rw,relatime 0 0
UUID=1234 /mnt/my\\040disk ext4 rw 0 0
server:/export /mnt/nfs nfs4 rw 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw 0 0
";
    let entries = parse_mount_entries(fixture);
    assert_eq!(
        entries,
        vec![
            MountEntry {
                source: "/dev/sda2".into(),
                target: "/".into(),
                fs_type: "ext4".into(),
            },
            MountEntry {
                source: "/dev/sda1".into(),
                target: "/boot/efi".into(),
                fs_type: "vfat".into(),
            },
            MountEntry {
                source: "UUID=1234".into(),
                target: "/mnt/my disk".into(),
                fs_type: "ext4".into(),
            },
            MountEntry {
                source: "server:/export".into(),
                target: "/mnt/nfs".into(),
                fs_type: "nfs4".into(),
            },
        ]
    );
}

#[test]
fn parses_fake_sys_block_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let sys = tmp.path().join("sys/block");
    let dev = sys.join("sda");
    std::fs::create_dir_all(dev.join("queue")).unwrap();
    std::fs::create_dir_all(dev.join("device")).unwrap();
    std::fs::write(dev.join("size"), "2048\n").unwrap();
    std::fs::write(dev.join("removable"), "0\n").unwrap();
    std::fs::write(dev.join("queue/rotational"), "1\n").unwrap();
    std::fs::write(dev.join("device/model"), " TEST DISK \n").unwrap();
    let part = dev.join("sda1");
    std::fs::create_dir_all(&part).unwrap();
    std::fs::write(part.join("size"), "1024\n").unwrap();
    std::fs::write(part.join("partition"), "1\n").unwrap();

    // A loop device should not show up as a physical disk.
    let loop_dev = sys.join("loop0");
    std::fs::create_dir_all(loop_dev.join("queue")).unwrap();
    std::fs::write(loop_dev.join("size"), "10\n").unwrap();

    let uuid_dir = tmp.path().join("by-uuid");
    std::fs::create_dir_all(&uuid_dir).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../../sda1", uuid_dir.join("abcd-1234")).unwrap();

    let entries = vec![MountEntry {
        source: "/dev/sda1".into(),
        target: "/boot/efi".into(),
        fs_type: "vfat".into(),
    }];
    let (devices, warnings) = read_sys_block_devices(&sys, &entries, &uuid_dir);
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    assert_eq!(devices.len(), 1);
    let d = &devices[0];
    assert_eq!(d.name, "sda");
    assert_eq!(d.path, "/dev/sda");
    assert_eq!(d.size_bytes, 2048 * 512);
    assert_eq!(d.model.as_deref(), Some("TEST DISK"));
    assert!(d.rotational);
    assert!(!d.removable);
    assert_eq!(d.partitions.len(), 1);
    let p = &d.partitions[0];
    assert_eq!(p.name, "sda1");
    assert_eq!(p.path, "/dev/sda1");
    assert_eq!(p.size_bytes, 1024 * 512);
    assert_eq!(p.fs_type.as_deref(), Some("vfat"));
    assert_eq!(p.mount_point.as_deref(), Some("/boot/efi"));
    #[cfg(unix)]
    assert_eq!(p.uuid.as_deref(), Some("abcd-1234"));

    // Missing sysfs directory yields a warning, not a panic.
    let (devices, warnings) = read_sys_block_devices(
        &tmp.path().join("missing"),
        &[],
        &tmp.path().join("missing-uuid"),
    );
    assert!(devices.is_empty());
    assert!(!warnings.is_empty());
}

#[tokio::test]
async fn storage_disks_list_smoke_test_on_real_host() {
    let h = Harness::new().await;
    let value = h.call("storage.disks.list", json!(null)).await.unwrap();
    let disks: DisksResponse = serde_json::from_value(value).unwrap();
    assert!(disks.mounts.iter().any(|m| m.target == "/"));
    let root = disks.mounts.iter().find(|m| m.target == "/").unwrap();
    assert!(root.total_bytes > 0);
    assert!(root.used_bytes <= root.total_bytes);
    assert!(root.inodes_total > 0);
    assert!(root.fs_type != "proc" && root.fs_type != "tmpfs");
    assert!(disks.devices.iter().all(|d| !d.name.starts_with("loop")));
    let _ = h._base;
    let _ = h.data_dir;
}

#[tokio::test]
async fn chunked_upload_then_download_roundtrip() {
    use base64::Engine as _;
    use trihelm_protocol::{
        ERR_NOT_FOUND, FsDownloadRequest, FsDownloadResponse, FsUploadBeginRequest,
        FsUploadBeginResponse, FsUploadChunkRequest, FsUploadChunkResponse, FsUploadFinishRequest,
        FsUploadFinishResponse,
    };

    let h = Harness::new().await;
    let target = h.path("payload.bin");
    let mut payload = Vec::with_capacity(80_000);
    for i in 0..80_000u32 {
        payload.push((i % 251) as u8);
    }

    let begun: FsUploadBeginResponse = assert_ok(
        &h.call(
            "fs.upload.begin",
            json!(FsUploadBeginRequest {
                path: target.clone(),
                overwrite: false,
            }),
        )
        .await
        .unwrap(),
    );
    assert_eq!(begun.path, target);
    let mut offset = 0u64;
    for chunk in payload.chunks(32 * 1024) {
        let resp: FsUploadChunkResponse = assert_ok(
            &h.call(
                "fs.upload.chunk",
                json!(FsUploadChunkRequest {
                    upload_id: begun.upload_id.clone(),
                    offset,
                    content_base64: base64::engine::general_purpose::STANDARD.encode(chunk),
                }),
            )
            .await
            .unwrap(),
        );
        offset += chunk.len() as u64;
        assert_eq!(resp.written, offset);
    }
    // Nothing is visible at the target until finish commits the staged file.
    assert!(!Path::new(&target).exists());
    let finished: FsUploadFinishResponse = assert_ok(
        &h.call(
            "fs.upload.finish",
            json!(FsUploadFinishRequest {
                upload_id: begun.upload_id.clone(),
            }),
        )
        .await
        .unwrap(),
    );
    assert_eq!(finished.entry.name, "payload.bin");
    assert_eq!(finished.entry.kind, "file");
    assert_eq!(finished.entry.size, payload.len() as u64);
    assert_eq!(std::fs::read(&target).unwrap(), payload);
    assert!(
        !std::fs::read_dir(&h.root)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains("trihelm-upload"))
    );
    // Finishing twice fails cleanly.
    let err = h
        .call(
            "fs.upload.finish",
            json!(FsUploadFinishRequest {
                upload_id: begun.upload_id.clone(),
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_NOT_FOUND);

    // Download in small custom chunks and reassemble.
    let mut received = Vec::new();
    let mut offset = 0u64;
    loop {
        let resp: FsDownloadResponse = assert_ok(
            &h.call(
                "fs.download",
                json!(FsDownloadRequest {
                    path: target.clone(),
                    offset: Some(offset),
                    limit: Some(10_000),
                }),
            )
            .await
            .unwrap(),
        );
        assert_eq!(resp.size, payload.len() as u64);
        assert_eq!(resp.offset, offset);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(resp.content_base64.as_bytes())
            .unwrap();
        assert_eq!(bytes.len() as u64, resp.length);
        assert!(resp.length <= 10_000);
        received.extend_from_slice(&bytes);
        offset += resp.length;
        if resp.eof {
            break;
        }
    }
    assert_eq!(received, payload);

    // Default limit is clamped to 32 KiB.
    let first: FsDownloadResponse = assert_ok(
        &h.call(
            "fs.download",
            json!(FsDownloadRequest {
                path: target.clone(),
                offset: None,
                limit: Some(1_000_000),
            }),
        )
        .await
        .unwrap(),
    );
    assert_eq!(first.length, 32 * 1024);
    assert!(!first.eof);
}

#[tokio::test]
async fn upload_security_guards_and_overwrite_step_up() {
    use base64::Engine as _;
    use trihelm_protocol::{
        ERR_ALREADY_EXISTS, ERR_CONFLICT, ERR_FORBIDDEN, ERR_STEP_UP_REQUIRED, FsDownloadRequest,
        FsUploadBeginRequest, FsUploadBeginResponse, FsUploadChunkRequest, FsUploadFinishRequest,
        FsUploadFinishResponse,
    };

    let h = Harness::new().await;
    let existing = h.path("existing.txt");
    std::fs::write(&existing, b"old content").unwrap();

    // No overwrite: begin rejects an existing target.
    let err = h
        .call(
            "fs.upload.begin",
            json!(FsUploadBeginRequest {
                path: existing.clone(),
                overwrite: false,
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_ALREADY_EXISTS);

    // Overwrite requires step-up at begin and never creates a temp file for it.
    let err = h
        .call_unelevated(
            "fs.upload.begin",
            json!(FsUploadBeginRequest {
                path: existing.clone(),
                overwrite: true,
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_STEP_UP_REQUIRED);

    // Overwrite with elevation succeeds and replaces content atomically.
    let begun: FsUploadBeginResponse = assert_ok(
        &h.call(
            "fs.upload.begin",
            json!(FsUploadBeginRequest {
                path: existing.clone(),
                overwrite: true,
            }),
        )
        .await
        .unwrap(),
    );
    let chunk = base64::engine::general_purpose::STANDARD.encode(b"new content");
    // Wrong offset, invalid base64 and oversized chunk are rejected.
    let err = h
        .call(
            "fs.upload.chunk",
            json!(FsUploadChunkRequest {
                upload_id: begun.upload_id.clone(),
                offset: 5,
                content_base64: chunk.clone(),
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_CONFLICT);
    let err = h
        .call(
            "fs.upload.chunk",
            json!(FsUploadChunkRequest {
                upload_id: begun.upload_id.clone(),
                offset: 0,
                content_base64: "not base64!".into(),
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
    let err = h
        .call(
            "fs.upload.chunk",
            json!(FsUploadChunkRequest {
                upload_id: begun.upload_id.clone(),
                offset: 0,
                content_base64: "A".repeat(50_000),
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, trihelm_protocol::ERR_PAYLOAD_TOO_LARGE);
    let _: trihelm_protocol::FsUploadChunkResponse = assert_ok(
        &h.call(
            "fs.upload.chunk",
            json!(FsUploadChunkRequest {
                upload_id: begun.upload_id.clone(),
                offset: 0,
                content_base64: chunk,
            }),
        )
        .await
        .unwrap(),
    );
    let finished: FsUploadFinishResponse = assert_ok(
        &h.call(
            "fs.upload.finish",
            json!(FsUploadFinishRequest {
                upload_id: begun.upload_id.clone(),
            }),
        )
        .await
        .unwrap(),
    );
    assert_eq!(finished.entry.size, 11);
    assert_eq!(std::fs::read(&existing).unwrap(), b"new content");
    assert!(
        !std::fs::read_dir(&h.root)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains("panel-fs-backup"))
    );

    // Upload to a path outside the jail / with traversal / into denied data_dir fails.
    let outside = h._base.path().join("outside.txt");
    for bad in [
        outside.to_string_lossy().to_string(),
        format!("{}/../escape.txt", h.root.display()),
        h.data_dir.join("secret.txt").to_string_lossy().to_string(),
    ] {
        let err = h
            .call(
                "fs.upload.begin",
                json!(FsUploadBeginRequest {
                    path: bad,
                    overwrite: false,
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_FORBIDDEN, "path must be rejected");
    }

    // Uploading over a directory is rejected.
    let dir = h.path("adir");
    std::fs::create_dir(&dir).unwrap();
    let err = h
        .call(
            "fs.upload.begin",
            json!(FsUploadBeginRequest {
                path: dir,
                overwrite: true,
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_CONFLICT);

    // Overwriting an existing symlink replaces the link, never its outside target.
    #[cfg(unix)]
    {
        let secret = h._base.path().join("outside-secret.txt");
        std::fs::write(&secret, b"keep").unwrap();
        let link = h.path("link.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let begun: FsUploadBeginResponse = assert_ok(
            &h.call(
                "fs.upload.begin",
                json!(FsUploadBeginRequest {
                    path: link.clone(),
                    overwrite: true,
                }),
            )
            .await
            .unwrap(),
        );
        let _: trihelm_protocol::FsUploadChunkResponse = assert_ok(
            &h.call(
                "fs.upload.chunk",
                json!(FsUploadChunkRequest {
                    upload_id: begun.upload_id.clone(),
                    offset: 0,
                    content_base64: base64::engine::general_purpose::STANDARD.encode(b"safe"),
                }),
            )
            .await
            .unwrap(),
        );
        let _: FsUploadFinishResponse = assert_ok(
            &h.call(
                "fs.upload.finish",
                json!(FsUploadFinishRequest {
                    upload_id: begun.upload_id,
                }),
            )
            .await
            .unwrap(),
        );
        assert_eq!(std::fs::read(&secret).unwrap(), b"keep");
        let meta = std::fs::symlink_metadata(&link).unwrap();
        assert!(meta.is_file() && !meta.file_type().is_symlink());
        assert_eq!(std::fs::read(&link).unwrap(), b"safe");
    }

    // Download still enforces the read jail and returns errors for missing paths.
    let secret = h.data_dir.join("secret.txt");
    std::fs::write(&secret, b"nope").unwrap();
    let err = h
        .call(
            "fs.download",
            json!(FsDownloadRequest {
                path: secret.to_string_lossy().to_string(),
                offset: None,
                limit: None,
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_FORBIDDEN);
    let err = h
        .call(
            "fs.download",
            json!(FsDownloadRequest {
                path: h.path("missing.bin"),
                offset: None,
                limit: None,
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, trihelm_protocol::ERR_NOT_FOUND);
}

#[test]
fn parses_mdstat_and_luks_sysfs() {
    use trihelm_module_ops::files::{parse_mdstat, read_luks_volumes};
    let text = "Personalities : [raid1] [raid6] [raid5] [raid4]\nmd0 : active raid1 sda1[0] sdb1[1](F)\n      976630464 blocks super 1.2 [2/1] [U_]\n\nmd1 : inactive sdc1[0](S)\n      100 blocks super 1.2\n\nunused devices: <none>\n";
    let raids = parse_mdstat(text);
    assert_eq!(raids.len(), 2);
    assert_eq!(raids[0].name, "md0");
    assert_eq!(raids[0].device, "/dev/md0");
    assert_eq!(raids[0].level, "raid1");
    assert_eq!(raids[0].state, "degraded");
    assert_eq!(raids[0].raid_disks, 2);
    assert_eq!(raids[0].active_disks, 1);
    assert_eq!(raids[0].failed_disks, 1);
    assert_eq!(raids[0].members, vec!["sda1", "sdb1"]);
    assert_eq!(raids[0].size_bytes, 976_630_464 * 1024);
    assert_eq!(raids[1].state, "inactive");
    assert_eq!(raids[1].failed_disks, 0);

    let dir = tempfile::tempdir().unwrap();
    let sys = dir.path().join("block");
    let dm = sys.join("dm-0");
    std::fs::create_dir_all(dm.join("dm")).unwrap();
    std::fs::create_dir_all(dm.join("slaves")).unwrap();
    std::fs::write(dm.join("dm/uuid"), "CRYPT-LUKS2-1234-abc\n").unwrap();
    std::fs::write(dm.join("dm/name"), "cryptdata\n").unwrap();
    std::fs::write(dm.join("size"), "2048\n").unwrap();
    std::fs::write(dm.join("slaves/sdb1"), "").unwrap();
    let dm1 = sys.join("dm-1");
    std::fs::create_dir_all(dm1.join("dm")).unwrap();
    std::fs::write(dm1.join("dm/uuid"), "LVM-xyz\n").unwrap();
    let volumes = read_luks_volumes(&sys);
    assert_eq!(volumes.len(), 1);
    assert_eq!(volumes[0].name, "cryptdata");
    assert_eq!(volumes[0].path, "/dev/mapper/cryptdata");
    assert_eq!(volumes[0].backing_device.as_deref(), Some("/dev/sdb1"));
    assert_eq!(volumes[0].size_bytes, 2048 * 512);
    assert!(volumes[0].active);
}
