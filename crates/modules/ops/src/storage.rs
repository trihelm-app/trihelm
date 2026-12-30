//! Storage mutations: Linux mdadm RAID arrays and LUKS2 containers through the typed
//! root helper (step-up, fixed argv, passphrase via stdin to cryptsetup).

use async_trait::async_trait;
use serde_json::{Value, json};
use trihelm_core::{CallContext, ConfirmKind, Handler, MethodSpec, Module, ModuleRegistry};
use trihelm_helper::{HelperClient, HelperRequest};
use trihelm_protocol::{
    LuksCloseRequest, LuksFormatRequest, LuksOpenRequest, ModuleManifest, PermissionSpec,
    RaidCreateRequest, RaidStopRequest, RpcError, StorageActionResponse, raid_min_devices,
    valid_block_device_path, valid_luks_mapper, valid_luks_passphrase, valid_raid_level,
    valid_raid_name,
};

#[derive(Clone)]
pub struct StorageModule {
    helper: Option<HelperClient>,
}

impl Default for StorageModule {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageModule {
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

async fn execute(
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
    Ok(json!(StorageActionResponse { ok: true, message }))
}

async fn raid_create(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: RaidCreateRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_raid_name(&req.name) {
        return Err(RpcError::invalid_params("Некорректное имя RAID-массива"));
    }
    if !valid_raid_level(&req.level) {
        return Err(RpcError::invalid_params("Некорректный уровень RAID"));
    }
    let min = raid_min_devices(&req.level);
    if req.devices.len() < min || req.devices.len() > 16 {
        return Err(RpcError::invalid_params(format!(
            "Для {} нужно от {min} до 16 устройств",
            req.level
        )));
    }
    if req.level == "raid10" && !req.devices.len().is_multiple_of(2) {
        return Err(RpcError::invalid_params(
            "RAID10 требует чётное число устройств",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for device in &req.devices {
        if !valid_block_device_path(device) {
            return Err(RpcError::invalid_params("Некорректный путь устройства"));
        }
        if !seen.insert(device.as_str()) {
            return Err(RpcError::invalid_params("Устройство указано несколько раз"));
        }
    }
    let message = format!("RAID-массив /dev/md/{} создан", req.name);
    execute(
        ctx,
        helper,
        HelperRequest::RaidCreate {
            name: req.name,
            level: req.level,
            devices: req.devices,
        },
        message,
    )
    .await
}

async fn raid_stop(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: RaidStopRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_raid_name(&req.name) {
        return Err(RpcError::invalid_params("Некорректное имя RAID-массива"));
    }
    let message = format!("RAID-массив /dev/md/{} остановлен", req.name);
    execute(
        ctx,
        helper,
        HelperRequest::RaidStop { name: req.name },
        message,
    )
    .await
}

async fn luks_format(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: LuksFormatRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_block_device_path(&req.device) {
        return Err(RpcError::invalid_params("Некорректный путь устройства"));
    }
    if !valid_luks_passphrase(req.passphrase.expose()) {
        return Err(RpcError::invalid_params(
            "Парольная фраза LUKS должна быть 12–256 символов без управляющих символов",
        ));
    }
    let message = format!("Устройство {} отформатировано в LUKS2", req.device);
    execute(
        ctx,
        helper,
        HelperRequest::LuksFormat {
            device: req.device,
            passphrase: req.passphrase,
        },
        message,
    )
    .await
}

async fn luks_open(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: LuksOpenRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_block_device_path(&req.device) {
        return Err(RpcError::invalid_params("Некорректный путь устройства"));
    }
    if !valid_luks_mapper(&req.mapper) {
        return Err(RpcError::invalid_params("Некорректное имя LUKS-тома"));
    }
    if !valid_luks_passphrase(req.passphrase.expose()) {
        return Err(RpcError::invalid_params(
            "Парольная фраза LUKS должна быть 12–256 символов без управляющих символов",
        ));
    }
    let message = format!("LUKS-том /dev/mapper/{} открыт", req.mapper);
    execute(
        ctx,
        helper,
        HelperRequest::LuksOpen {
            device: req.device,
            mapper: req.mapper,
            passphrase: req.passphrase,
        },
        message,
    )
    .await
}

async fn luks_close(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: LuksCloseRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_luks_mapper(&req.mapper) {
        return Err(RpcError::invalid_params("Некорректное имя LUKS-тома"));
    }
    let message = format!("LUKS-том /dev/mapper/{} закрыт", req.mapper);
    execute(
        ctx,
        helper,
        HelperRequest::LuksClose { mapper: req.mapper },
        message,
    )
    .await
}

#[async_trait]
impl Module for StorageModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "storage".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![PermissionSpec {
                id: "storage.control".into(),
                description:
                    "Создание/остановка RAID и операции LUKS через trihelm-helper с step-up".into(),
            }],
            ui: None,
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        macro_rules! mutation {
            ($name:literal, $handler:path) => {{
                let helper = self.helper.clone();
                reg.register(MethodSpec {
                    name: $name,
                    permission: "storage.control",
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
        mutation!("storage.raid.create", raid_create);
        mutation!("storage.raid.stop", raid_stop);
        mutation!("storage.luks.format", luks_format);
        mutation!("storage.luks.open", luks_open);
        mutation!("storage.luks.close", luks_close);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trihelm_core::owner_ctx;
    use trihelm_protocol::{ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_STEP_UP_REQUIRED};

    fn registry(helper: Option<HelperClient>) -> ModuleRegistry {
        let module = match helper {
            Some(h) => StorageModule::with_helper(h),
            None => StorageModule::new(),
        };
        let mut reg = ModuleRegistry::new();
        reg.add_manifest(module.manifest());
        module.register(&mut reg).unwrap();
        reg
    }

    #[tokio::test]
    async fn manifests_permissions_step_up_and_validation() {
        let reg = registry(None);
        let manifest = &reg.manifests()[0];
        assert_eq!(manifest.id, "storage");
        assert!(
            manifest
                .permissions
                .iter()
                .any(|p| p.id == "storage.control")
        );
        for method in [
            "storage.raid.create",
            "storage.raid.stop",
            "storage.luks.format",
            "storage.luks.open",
            "storage.luks.close",
        ] {
            let meta = reg.meta(method).unwrap();
            assert_eq!(meta.permission, "storage.control");
            assert!(meta.mutating && meta.audit);
            assert_eq!(meta.confirm, ConfirmKind::StepUp);
        }

        let err = reg
            .call(
                "storage.raid.create",
                owner_ctx(false),
                json!({"name": "data", "level": "raid1", "devices": ["/dev/sda1", "/dev/sdb1"]}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_STEP_UP_REQUIRED);

        for (method, params) in [
            (
                "storage.raid.create",
                json!({"name": "../x", "level": "raid1", "devices": ["/dev/sda1", "/dev/sdb1"]}),
            ),
            (
                "storage.raid.create",
                json!({"name": "data", "level": "raid1", "devices": ["/dev/sda1"]}),
            ),
            (
                "storage.raid.create",
                json!({"name": "data", "level": "raid10", "devices": ["/dev/sda1", "/dev/sdb1", "/dev/sdc1", "/dev/sdd1", "/dev/sde1"]}),
            ),
            (
                "storage.raid.create",
                json!({"name": "data", "level": "raid1", "devices": ["/dev/sda1", "/dev/sda1"]}),
            ),
            (
                "storage.luks.format",
                json!({"device": "/dev/sdb1", "passphrase": "short"}),
            ),
            (
                "storage.luks.format",
                json!({"device": "/dev/../sdb1", "passphrase": "trihelm-e2e-passphrase"}),
            ),
            (
                "storage.luks.open",
                json!({"device": "/dev/sdb1", "mapper": "-bad", "passphrase": "trihelm-e2e-passphrase"}),
            ),
            ("storage.luks.close", json!({"mapper": "bad name"})),
            ("storage.raid.stop", json!({"name": "bad name"})),
        ] {
            let err = reg.call(method, owner_ctx(true), params).await.unwrap_err();
            assert_eq!(err.code, ERR_INVALID_PARAMS, "{method}");
        }

        // Valid requests need the helper when none is configured.
        let err = reg
            .call(
                "storage.raid.create",
                owner_ctx(true),
                json!({"name": "data", "level": "raid1", "devices": ["/dev/sda1", "/dev/sdb1"]}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_INTERNAL);
        assert!(err.message.contains("helper"));
        let err = reg
            .call(
                "storage.luks.format",
                owner_ctx(true),
                json!({"device": "/dev/sdb1", "passphrase": "trihelm-e2e-passphrase"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_INTERNAL);
        assert!(err.message.contains("helper"));
    }

    #[tokio::test]
    async fn fake_helper_receives_typed_requests_and_redacts_passphrases() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let seen = std::sync::Arc::new(parking_lot::Mutex::new(Vec::<HelperRequest>::new()));
        let seen_task = seen.clone();
        let task = tokio::spawn(async move {
            for _ in 0..5 {
                let (stream, _) = listener.accept().await.unwrap();
                let seen = seen_task.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).await.unwrap();
                    let envelope: trihelm_protocol::HelperEnvelope =
                        serde_json::from_str(&line).unwrap();
                    seen.lock().push(envelope.request.clone());
                    let response = trihelm_protocol::HelperResponse {
                        v: envelope.v,
                        id: envelope.id,
                        ok: true,
                        result: Some(json!({"ok": true})),
                        error: None,
                    };
                    let mut out = serde_json::to_vec(&response).unwrap();
                    out.push(b'\n');
                    let mut stream = reader.into_inner();
                    stream.write_all(&out).await.unwrap();
                });
            }
        });
        let reg = registry(Some(HelperClient::new(&socket)));
        let pass = "trihelm-e2e-passphrase";

        let created = reg
            .call(
                "storage.raid.create",
                owner_ctx(true),
                json!({"name": "data", "level": "raid1", "devices": ["/dev/sda1", "/dev/sdb1"]}),
            )
            .await
            .unwrap();
        assert_eq!(created["ok"], true);
        assert!(
            created["message"]
                .as_str()
                .unwrap()
                .contains("/dev/md/data")
        );
        reg.call(
            "storage.luks.format",
            owner_ctx(true),
            json!({"device": "/dev/sdb1", "passphrase": pass}),
        )
        .await
        .unwrap();
        reg.call(
            "storage.luks.open",
            owner_ctx(true),
            json!({"device": "/dev/sdb1", "mapper": "data", "passphrase": pass}),
        )
        .await
        .unwrap();
        reg.call(
            "storage.luks.close",
            owner_ctx(true),
            json!({"mapper": "data"}),
        )
        .await
        .unwrap();
        reg.call(
            "storage.raid.stop",
            owner_ctx(true),
            json!({"name": "data"}),
        )
        .await
        .unwrap();
        task.await.unwrap();
        let seen = seen.lock().clone();
        assert_eq!(seen.len(), 5);
        assert!(matches!(seen[0], HelperRequest::RaidCreate { .. }));
        assert!(matches!(seen[1], HelperRequest::LuksFormat { .. }));
        assert!(matches!(seen[2], HelperRequest::LuksOpen { .. }));
        assert!(matches!(seen[3], HelperRequest::LuksClose { .. }));
        assert!(matches!(seen[4], HelperRequest::RaidStop { .. }));
        assert!(!format!("{seen:?}").contains(pass));
    }
}
