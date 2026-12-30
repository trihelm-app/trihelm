//! Host OS users and groups: read-only accounts view and typed helper-backed mutations.

use async_trait::async_trait;
use serde_json::{Value, json};
use trihelm_core::{CallContext, ConfirmKind, Handler, MethodSpec, Module, ModuleRegistry};
use trihelm_helper::{HelperClient, HelperRequest};
use trihelm_protocol::{
    HostGroupRequest, HostUserActionResponse, HostUserCreateRequest, HostUserDeleteRequest,
    HostUserUpdateRequest, HostUsersListResponse, ModuleManifest, PermissionSpec, RpcError,
    UiContribution, valid_os_name, valid_os_shell,
};

#[derive(Clone)]
pub struct HostUsersModule {
    helper: Option<HelperClient>,
}

impl Default for HostUsersModule {
    fn default() -> Self {
        Self::new()
    }
}

impl HostUsersModule {
    pub fn new() -> Self {
        Self { helper: None }
    }

    pub fn with_helper(helper: HelperClient) -> Self {
        Self {
            helper: Some(helper),
        }
    }
}

fn helper_unavailable() -> RpcError {
    RpcError::new(
        trihelm_protocol::ERR_INTERNAL,
        "trihelm-helper недоступен: клиент helper не настроен",
    )
}

async fn list(
    _ctx: CallContext,
    _params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let Some(helper) = helper else {
        return Ok(json!(HostUsersListResponse {
            available: false,
            users: Vec::new(),
            groups: Vec::new(),
            shells: Vec::new(),
            error: Some("trihelm-helper недоступен: клиент helper не настроен".into()),
        }));
    };
    match helper.call(HelperRequest::UsersList).await {
        Ok(value) => match serde_json::from_value::<HostUsersListResponse>(value) {
            Ok(mut response) => {
                response.available = true;
                response.error = None;
                Ok(json!(response))
            }
            Err(e) => Ok(json!(HostUsersListResponse {
                available: false,
                users: Vec::new(),
                groups: Vec::new(),
                shells: Vec::new(),
                error: Some(format!("некорректный ответ helper: {e}")),
            })),
        },
        Err(e) => Ok(json!(HostUsersListResponse {
            available: false,
            users: Vec::new(),
            groups: Vec::new(),
            shells: Vec::new(),
            error: Some(e.to_string()),
        })),
    }
}

async fn call_mutation(
    ctx: CallContext,
    helper: Option<HelperClient>,
    request: HelperRequest,
    message: String,
) -> Result<Value, RpcError> {
    if !ctx.is_elevated() {
        return Err(RpcError::step_up_required());
    }
    let helper = helper.ok_or_else(helper_unavailable)?;
    helper
        .call(request)
        .await
        .map_err(|e| RpcError::new(trihelm_protocol::ERR_INTERNAL, e.to_string()))?;
    Ok(json!(HostUserActionResponse { ok: true, message }))
}

async fn create(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: HostUserCreateRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_os_name(&req.username) || req.username == "root" {
        return Err(RpcError::invalid_params("Некорректное имя пользователя"));
    }
    if let Some(shell) = &req.shell
        && !valid_os_shell(shell)
    {
        return Err(RpcError::invalid_params("Некорректный путь shell"));
    }
    if req.groups.len() > 64 || !req.groups.iter().all(|g| valid_os_name(g)) {
        return Err(RpcError::invalid_params("Некорректный список групп"));
    }
    let message = format!("Пользователь {} создан", req.username);
    call_mutation(
        ctx,
        helper,
        HelperRequest::UsersCreate {
            username: req.username,
            shell: req.shell,
            groups: req.groups,
        },
        message,
    )
    .await
}

async fn update(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: HostUserUpdateRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_os_name(&req.username) {
        return Err(RpcError::invalid_params("Некорректное имя пользователя"));
    }
    if let Some(shell) = &req.shell
        && !valid_os_shell(shell)
    {
        return Err(RpcError::invalid_params("Некорректный путь shell"));
    }
    if let Some(groups) = &req.groups
        && (groups.len() > 64 || !groups.iter().all(|g| valid_os_name(g)))
    {
        return Err(RpcError::invalid_params("Некорректный список групп"));
    }
    if req.shell.is_none() && req.locked.is_none() && req.groups.is_none() {
        return Err(RpcError::invalid_params(
            "Не указаны изменения пользователя",
        ));
    }
    let message = format!("Пользователь {} обновлён", req.username);
    call_mutation(
        ctx,
        helper,
        HelperRequest::UsersUpdate {
            username: req.username,
            shell: req.shell,
            locked: req.locked,
            groups: req.groups,
        },
        message,
    )
    .await
}

async fn delete(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: HostUserDeleteRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_os_name(&req.username) || req.username == "root" {
        return Err(RpcError::invalid_params("Некорректное имя пользователя"));
    }
    let message = if req.remove_home {
        format!(
            "Пользователь {} удалён вместе с домашним каталогом",
            req.username
        )
    } else {
        format!("Пользователь {} удалён", req.username)
    };
    call_mutation(
        ctx,
        helper,
        HelperRequest::UsersDelete {
            username: req.username,
            remove_home: req.remove_home,
        },
        message,
    )
    .await
}

async fn group_create(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: HostGroupRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_os_name(&req.name) {
        return Err(RpcError::invalid_params("Некорректное имя группы"));
    }
    let message = format!("Группа {} создана", req.name);
    call_mutation(
        ctx,
        helper,
        HelperRequest::GroupsCreate { name: req.name },
        message,
    )
    .await
}

async fn group_delete(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: HostGroupRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_os_name(&req.name) {
        return Err(RpcError::invalid_params("Некорректное имя группы"));
    }
    let message = format!("Группа {} удалена", req.name);
    call_mutation(
        ctx,
        helper,
        HelperRequest::GroupsDelete { name: req.name },
        message,
    )
    .await
}

#[async_trait]
impl Module for HostUsersModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "host_users".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![
                PermissionSpec {
                    id: "host.users.read".into(),
                    description: "Просмотр локальных пользователей и групп ОС".into(),
                },
                PermissionSpec {
                    id: "host.users.control".into(),
                    description:
                        "Создание/изменение/удаление пользователей и групп ОС через trihelm-helper с step-up"
                            .into(),
                },
            ],
            ui: Some(UiContribution {
                screen: "host-users".into(),
                title: "Пользователи ОС".into(),
                icon: "users".into(),
                order: 55,
            }),
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        let helper = self.helper.clone();
        reg.register(MethodSpec {
            name: "host.users.list",
            permission: "host.users.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let helper = helper.clone();
                async move { list(ctx, params, helper).await }
            }),
        });
        macro_rules! mutation {
            ($name:literal, $handler:path) => {{
                let helper = self.helper.clone();
                reg.register(MethodSpec {
                    name: $name,
                    permission: "host.users.control",
                    mutating: true,
                    confirm: ConfirmKind::StepUp,
                    audit: true,
                    handler: Handler::new(move |ctx, params| {
                        let helper = helper.clone();
                        async move { $handler(ctx, params, helper).await }
                    }),
                });
            }};
        }
        mutation!("host.users.create", create);
        mutation!("host.users.update", update);
        mutation!("host.users.delete", delete);
        mutation!("host.groups.create", group_create);
        mutation!("host.groups.delete", group_delete);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use trihelm_core::owner_ctx;

    fn write_exec(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        path
    }

    fn write_executable(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        write_exec(dir, name, body)
    }

    fn fixture_etc(dir: &Path) {
        let etc = dir.join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/bash\n\
             daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
             admin:x:1001:1001:Admin:/home/admin:/bin/bash\n\
             alice:x:1501:1501:Alice:/home/alice:/bin/bash\n\
             bob:x:1502:1502:Bob:/home/bob:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(
            etc.join("group"),
            "root:x:0:\n\
             sudo:x:27:alice\n\
             admin:x:1001:\n\
             alice:x:1501:\n\
             bob:x:1502:\n\
             devs:x:1503:alice,bob\n",
        )
        .unwrap();
        std::fs::write(
            etc.join("shadow"),
            "root:*:19000:0:99999:7:::\n\
             daemon:*:19000:0:99999:7:::\n\
             admin:!$6$hash$abcdefghijklmnopqrstuv:19000:0:99999:7:::\n\
             alice:$6$hash$abcdefghijklmnopqrstuv:19000:0:99999:7:::\n\
             bob:!:19000:0:99999:7:::\n",
        )
        .unwrap();
        std::fs::write(etc.join("shells"), "/bin/sh\n/bin/bash\n").unwrap();
    }

    #[tokio::test]
    async fn list_without_helper_is_unavailable_and_mutations_require_step_up() {
        let module = HostUsersModule::new();
        let mut reg = ModuleRegistry::new();
        module.register(&mut reg).unwrap();
        let listed = reg
            .call("host.users.list", owner_ctx(false), json!({}))
            .await
            .unwrap();
        let response: HostUsersListResponse = serde_json::from_value(listed).unwrap();
        assert!(!response.available);
        assert!(response.error.unwrap().contains("helper"));

        let err = reg
            .call(
                "host.users.create",
                owner_ctx(false),
                json!({"username": "carol"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_STEP_UP_REQUIRED);
        let err = reg
            .call(
                "host.users.create",
                owner_ctx(true),
                json!({"username": "Bad Name"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
        let err = reg
            .call(
                "host.users.update",
                owner_ctx(true),
                json!({"username": "alice"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
        let meta = reg.meta("host.users.delete").unwrap();
        assert_eq!(meta.permission, "host.users.control");
        assert!(meta.mutating && meta.audit);
        assert_eq!(meta.confirm, ConfirmKind::StepUp);
    }

    #[tokio::test]
    async fn fake_helper_roundtrip_users_and_groups() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fixture_etc(root);
        let socket = root.join("helper.sock");
        let log_bin = |name: &str| {
            let body = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                root.join(format!("{name}.log")).display()
            );
            write_executable(root, name, &body)
        };
        let config = trihelm_helper::HelperServerConfig {
            socket_path: socket.clone(),
            allow_uid: nix::unistd::Uid::effective().as_raw(),
            systemctl_path: root.join("systemctl"),
            nft_path: root.join("nft"),
            apt_get_path: root.join("apt-get"),
            useradd_path: log_bin("useradd"),
            usermod_path: log_bin("usermod"),
            userdel_path: log_bin("userdel"),
            groupadd_path: log_bin("groupadd"),
            groupdel_path: log_bin("groupdel"),
            mdadm_path: root.join("mdadm"),
            cryptsetup_path: root.join("cryptsetup"),
            block_device_root: None,
            mounts_path: root.join("mounts"),
            mdstat_path: root.join("mdstat"),
            etc_dir: root.join("etc"),
            socket_group: None,
            install_root: root.join("opt"),
            helper_bin: root.join("helper-bin"),
            systemd_run_path: root.join("systemd-run"),
            update_public_key: trihelm_protocol::update::UPDATE_PUBLIC_KEY.to_string(),
            update_watcher_delay_ms: 10,
        };
        let server = tokio::spawn(trihelm_helper::serve(config));
        for _ in 0..100 {
            if socket.exists() && tokio::net::UnixStream::connect(&socket).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let module = HostUsersModule::with_helper(HelperClient::new(&socket));
        let mut reg = ModuleRegistry::new();
        module.register(&mut reg).unwrap();

        let listed = reg
            .call("host.users.list", owner_ctx(false), json!({}))
            .await
            .unwrap();
        let response: HostUsersListResponse = serde_json::from_value(listed).unwrap();
        assert!(response.available, "{response:?}");
        assert!(response.error.is_none());
        let alice = response
            .users
            .iter()
            .find(|u| u.username == "alice")
            .unwrap();
        assert_eq!(alice.uid, 1501);
        assert!(!alice.locked);
        assert!(!alice.protected);
        assert_eq!(alice.groups, vec!["devs", "sudo"]);
        let root_user = response
            .users
            .iter()
            .find(|u| u.username == "root")
            .unwrap();
        assert!(root_user.protected && root_user.system && root_user.locked);
        let devs = response.groups.iter().find(|g| g.name == "devs").unwrap();
        assert_eq!(devs.members, vec!["alice", "bob"]);
        assert_eq!(response.shells, vec!["/bin/bash", "/bin/sh"]);

        let created = reg
            .call(
                "host.users.create",
                owner_ctx(true),
                json!({"username": "carol", "shell": "/bin/bash", "groups": ["devs"]}),
            )
            .await
            .unwrap();
        assert_eq!(created["ok"], true);
        let log = std::fs::read_to_string(root.join("useradd.log")).unwrap();
        assert_eq!(log.trim(), "-m -s /bin/bash -G devs carol");

        let updated = reg
            .call(
                "host.users.update",
                owner_ctx(true),
                json!({"username": "alice", "shell": "/bin/sh", "locked": true, "groups": ["devs"]}),
            )
            .await
            .unwrap();
        assert_eq!(updated["ok"], true);
        let log = std::fs::read_to_string(root.join("usermod.log")).unwrap();
        assert_eq!(log.trim(), "-s /bin/sh alice\n-L alice\n-G devs alice");
        // Root/system/protected accounts and invalid targets are rejected.
        let err = reg
            .call(
                "host.users.delete",
                owner_ctx(true),
                json!({"username": "root"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
        let err = reg
            .call(
                "host.users.update",
                owner_ctx(true),
                json!({"username": "daemon", "locked": true}),
            )
            .await
            .unwrap_err();
        assert!(err.message.contains("защищена"), "{}", err.message);
        let err = reg
            .call(
                "host.users.update",
                owner_ctx(true),
                json!({"username": "bob", "locked": false}),
            )
            .await
            .unwrap_err();
        assert!(err.message.contains("не задан пароль"), "{}", err.message);
        let err = reg
            .call(
                "host.users.create",
                owner_ctx(true),
                json!({"username": "dave", "shell": "/bin/zsh"}),
            )
            .await
            .unwrap_err();
        assert!(err.message.contains("shell"));

        let deleted = reg
            .call(
                "host.users.delete",
                owner_ctx(true),
                json!({"username": "alice", "remove_home": true}),
            )
            .await
            .unwrap();
        assert_eq!(deleted["ok"], true);
        let log = std::fs::read_to_string(root.join("userdel.log")).unwrap();
        assert_eq!(log.trim(), "-r alice");

        let group = reg
            .call(
                "host.groups.create",
                owner_ctx(true),
                json!({"name": "ops"}),
            )
            .await
            .unwrap();
        assert_eq!(group["ok"], true);
        assert_eq!(
            std::fs::read_to_string(root.join("groupadd.log"))
                .unwrap()
                .trim(),
            "ops"
        );
        let err = reg
            .call(
                "host.groups.delete",
                owner_ctx(true),
                json!({"name": "alice"}),
            )
            .await
            .unwrap_err();
        assert!(err.message.contains("основной"), "{}", err.message);
        let deleted_group = reg
            .call(
                "host.groups.delete",
                owner_ctx(true),
                json!({"name": "devs"}),
            )
            .await
            .unwrap();
        assert_eq!(deleted_group["ok"], true);
        assert_eq!(
            std::fs::read_to_string(root.join("groupdel.log"))
                .unwrap()
                .trim(),
            "devs"
        );
        let err = reg
            .call(
                "host.groups.delete",
                owner_ctx(true),
                json!({"name": "sudo"}),
            )
            .await
            .unwrap_err();
        assert!(err.message.contains("защищённая") || err.message.contains("системная"));
        server.abort();
    }
}
