//! Resources module: one-call summary built from the system monitor collectors.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use trihelm_core::{CallContext, ConfirmKind, Handler, MethodSpec, Module, ModuleRegistry};
use trihelm_module_system::SystemModule;
use trihelm_protocol::{
    ModuleManifest, PermissionSpec, ProcessesRequest, ResourcesResponse, RpcError, UiContribution,
    now_ms,
};

pub struct ResourcesModule {
    system: Arc<SystemModule>,
}

impl ResourcesModule {
    pub fn new(system: Arc<SystemModule>) -> Self {
        Self { system }
    }
}

async fn summary(
    system: &Arc<SystemModule>,
    _ctx: CallContext,
    _params: Value,
) -> Result<Value, RpcError> {
    let snapshot = system
        .latest()
        .unwrap_or_else(|| system.sample_once(now_ms()).0);
    let top_cpu = system
        .processes(&ProcessesRequest {
            sort: "cpu".into(),
            limit: 8,
            filter: String::new(),
        })
        .procs;
    let top_mem = system
        .processes(&ProcessesRequest {
            sort: "mem".into(),
            limit: 8,
            filter: String::new(),
        })
        .procs;
    Ok(serde_json::to_value(ResourcesResponse {
        snapshot,
        top_cpu,
        top_mem,
    })
    .unwrap_or(Value::Null))
}

#[async_trait]
impl Module for ResourcesModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "resources".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![PermissionSpec {
                id: "resources.read".into(),
                description: "Просмотр сводки ресурсов".into(),
            }],
            ui: Some(UiContribution {
                screen: "resources".into(),
                title: "Ресурсы".into(),
                icon: "cpu".into(),
                order: 80,
            }),
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        let system = self.system.clone();
        reg.register(MethodSpec {
            name: "resources.summary.get",
            permission: "resources.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let system = system.clone();
                async move { summary(&system, ctx, params).await }
            }),
        });
        Ok(())
    }
}
