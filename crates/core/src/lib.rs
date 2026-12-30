//! Module contract, registry, event bus and audit types shared by the agent and modules.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::{broadcast, watch};
use trihelm_protocol::{
    ERR_FORBIDDEN, ERR_NOT_FOUND, ERR_STEP_UP_REQUIRED, ModuleManifest, RpcError, UserInfo, now_ms,
};

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Kind of confirmation required before a mutating method runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmKind {
    /// No confirmation required.
    None,
    /// Client must show a confirmation dialog; server records the action.
    Dialog,
    /// Client must have completed step-up (fresh TOTP) within the elevation window.
    StepUp,
}

/// Static metadata of an RPC method without the handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodMeta {
    pub permission: &'static str,
    pub mutating: bool,
    pub confirm: ConfirmKind,
    pub audit: bool,
}

/// Static description of an RPC method.
pub struct MethodSpec {
    pub name: &'static str,
    pub permission: &'static str,
    pub mutating: bool,
    pub confirm: ConfirmKind,
    pub audit: bool,
    pub handler: Handler,
}

type HandlerFn = dyn Fn(CallContext, Value) -> BoxFuture<Result<Value, RpcError>> + Send + Sync;

/// A registered RPC handler.
#[derive(Clone)]
pub struct Handler(Arc<HandlerFn>);

impl Handler {
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(CallContext, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, RpcError>> + Send + 'static,
    {
        Self(Arc::new(move |ctx, params| Box::pin(f(ctx, params))))
    }
}

/// Context of one RPC call, authenticated by the transport layer.
#[derive(Debug, Clone)]
pub struct CallContext {
    pub user: UserInfo,
    pub device_id: Option<String>,
    /// Unix ms until which step-up confirmation is valid (0 = not elevated).
    pub elevated_until: u64,
    pub now_ms: u64,
    pub permissions: Vec<String>,
    /// Project-level resource restriction (`project:<name>` token scopes). Empty means
    /// unrestricted; `"*"` allows every compose project. Enforced per request.
    pub project_scopes: Vec<String>,
}

impl CallContext {
    /// Owner may do everything. Other principals get an exact permission, a domain scope
    /// (`docker` grants every `docker.*` method), `*` (all permissions), or `read`
    /// (`.read`/`.list`/`.get` only). Scopes are additive.
    pub fn has_permission(&self, permission: &str) -> bool {
        if self.user.role == "owner" {
            return true;
        }
        let domain = permission.split_once('.').map(|(d, _)| d);
        let granted = self.permissions.iter().any(|p| {
            p == "*" || p == permission || (p != "read" && domain.is_some_and(|d| d == p.as_str()))
        });
        if granted {
            return true;
        }
        let read_only = permission.ends_with(".read")
            || permission.ends_with(".list")
            || permission.ends_with(".get");
        read_only && self.permissions.iter().any(|p| p == "read")
    }

    pub fn is_elevated(&self) -> bool {
        self.elevated_until > self.now_ms
    }

    /// True when the caller was issued project-restricted resource scopes.
    pub fn is_project_scoped(&self) -> bool {
        !self.project_scopes.is_empty()
    }

    /// True when `project` is inside the caller's project restriction. An empty
    /// restriction allows everything; `*` allows every compose project.
    pub fn allows_project(&self, project: &str) -> bool {
        self.project_scopes.is_empty()
            || self.project_scopes.iter().any(|p| p == "*" || p == project)
    }
}

/// Audit event written by the agent (SQLite + JSONL).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub ts_ms: u64,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params_summary: Option<String>,
    /// `"ok"` or `"error"`.
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
}

/// Sink for audit events; implemented by the agent.
pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}

/// A no-op audit sink for tests and standalone use.
pub struct NoopAudit;

impl AuditSink for NoopAudit {
    fn record(&self, _event: AuditEvent) {}
}

/// Event delivered to subscribed clients as a JSON-RPC notification.
#[derive(Debug, Clone)]
pub struct BusEvent {
    /// Subscription topic, e.g. `"monitor"`, `"terminal"`, `"audit"`.
    pub topic: String,
    /// JSON-RPC notification method, e.g. `"monitor.tick"`.
    pub method: String,
    pub payload: Value,
}

/// Broadcast event bus shared between modules and WebSocket sessions.
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<BusEvent>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    pub fn publish(&self, topic: impl Into<String>, method: impl Into<String>, payload: Value) {
        // No receivers is a normal state (no clients connected).
        let _ = self.tx.send(BusEvent {
            topic: topic.into(),
            method: method.into(),
            payload,
        });
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.tx.subscribe()
    }
}

/// Services available to a running module.
#[derive(Clone)]
pub struct ModuleCtx {
    pub data_dir: PathBuf,
    pub events: EventBus,
    pub audit: Arc<dyn AuditSink>,
    /// Becomes `true` when the agent begins graceful shutdown.
    pub shutdown: watch::Receiver<bool>,
}

impl ModuleCtx {
    pub fn is_shutdown(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Resolves when shutdown is requested.
    pub async fn cancelled(&self) {
        let mut rx = self.shutdown.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

/// A Trihelm feature module.
#[async_trait]
pub trait Module: Send + Sync {
    fn manifest(&self) -> ModuleManifest;
    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()>;
    async fn start(&self, _ctx: ModuleCtx) -> anyhow::Result<()> {
        Ok(())
    }
    async fn stop(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Registry of RPC methods contributed by modules.
#[derive(Default)]
pub struct ModuleRegistry {
    methods: HashMap<&'static str, MethodSpec>,
    manifests: Vec<ModuleManifest>,
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_manifest(&mut self, manifest: ModuleManifest) {
        self.manifests.push(manifest);
    }

    pub fn manifests(&self) -> &[ModuleManifest] {
        &self.manifests
    }

    pub fn register(&mut self, spec: MethodSpec) {
        self.methods.insert(spec.name, spec);
    }

    pub fn method_names(&self) -> Vec<&'static str> {
        let mut names: Vec<_> = self.methods.keys().copied().collect();
        names.sort_unstable();
        names
    }

    pub fn contains(&self, name: &str) -> bool {
        self.methods.contains_key(name)
    }

    /// Static metadata for a registered method (permission, audit, confirm).
    pub fn meta(&self, name: &str) -> Option<MethodMeta> {
        self.methods.get(name).map(|s| MethodMeta {
            permission: s.permission,
            mutating: s.mutating,
            confirm: s.confirm,
            audit: s.audit,
        })
    }

    /// Dispatch a method after checking permission and step-up requirements.
    pub async fn call(
        &self,
        name: &str,
        ctx: CallContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let spec = self
            .methods
            .get(name)
            .ok_or_else(|| RpcError::new(ERR_NOT_FOUND, format!("Метод не найден: {name}")))?;
        if !ctx.has_permission(spec.permission) {
            return Err(RpcError::new(ERR_FORBIDDEN, "Недостаточно прав"));
        }
        if spec.confirm == ConfirmKind::StepUp && !ctx.is_elevated() {
            return Err(RpcError::new(
                ERR_STEP_UP_REQUIRED,
                "Требуется повторное подтверждение TOTP",
            ));
        }
        let started = std::time::Instant::now();
        let result = (spec.handler.0)(ctx.clone(), params).await;
        let _elapsed: Duration = started.elapsed();
        result
    }
}

/// Helper to redact a JSON value for audit summaries: only keys and short scalars.
pub fn summarize_params(method: &str, params: &Value) -> Option<String> {
    let _ = method;
    match params {
        Value::Null => None,
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            Some(format!("keys: {}", keys.join(",")))
        }
        _ => Some("value".into()),
    }
}

/// Convenience for tests: build an owner call context.
pub fn owner_ctx(elevated: bool) -> CallContext {
    let now = now_ms();
    CallContext {
        user: UserInfo {
            username: "admin".into(),
            role: "owner".into(),
        },
        device_id: Some("test-device".into()),
        elevated_until: if elevated { now + 300_000 } else { 0 },
        now_ms: now,
        permissions: vec!["*".into()],
        project_scopes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use trihelm_protocol::{ERR_FORBIDDEN, ERR_NOT_FOUND, ERR_STEP_UP_REQUIRED, ModuleManifest};

    fn manifest(id: &str) -> ModuleManifest {
        ModuleManifest {
            id: id.into(),
            version: "0.1.0".into(),
            protocol_min: 1,
            permissions: vec![],
            ui: None,
        }
    }

    fn registry() -> ModuleRegistry {
        let mut reg = ModuleRegistry::new();
        reg.add_manifest(manifest("demo"));
        reg.register(MethodSpec {
            name: "demo.echo",
            permission: "demo.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(|_ctx, params| async move { Ok(json!({"echo": params})) }),
        });
        reg.register(MethodSpec {
            name: "demo.kill",
            permission: "demo.control",
            mutating: true,
            confirm: ConfirmKind::StepUp,
            audit: true,
            handler: Handler::new(|_ctx, _params| async move { Ok(json!({"killed": true})) }),
        });
        reg
    }

    #[tokio::test]
    async fn dispatches_registered_method() {
        let reg = registry();
        let out = reg
            .call("demo.echo", owner_ctx(false), json!({"x": 1}))
            .await
            .unwrap();
        assert_eq!(out, json!({"echo": {"x": 1}}));
        assert_eq!(reg.method_names(), vec!["demo.echo", "demo.kill"]);
        assert_eq!(reg.manifests()[0].id, "demo");
    }

    #[tokio::test]
    async fn unknown_method_returns_not_found() {
        let err = registry()
            .call("nope", owner_ctx(false), json!(null))
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_NOT_FOUND);
    }

    #[tokio::test]
    async fn viewer_cannot_call_mutating_method() {
        let mut ctx = owner_ctx(false);
        ctx.user.role = "viewer".into();
        ctx.permissions = vec!["read".into()];
        let err = registry()
            .call("demo.kill", ctx.clone(), json!(null))
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_FORBIDDEN);
        assert!(registry().call("demo.echo", ctx, json!(null)).await.is_ok());
    }

    #[test]
    fn domain_and_read_scopes_are_additive() {
        let mut ctx = owner_ctx(false);
        ctx.user.role = "service".into();
        ctx.permissions = vec!["read".into()];
        assert!(ctx.has_permission("docker.read"));
        assert!(ctx.has_permission("docker.list"));
        assert!(!ctx.has_permission("docker.control"));
        ctx.permissions = vec!["docker".into()];
        assert!(ctx.has_permission("docker.control"));
        assert!(!ctx.has_permission("services.control"));
        assert!(!ctx.has_permission("dockerfile.read"));
        ctx.permissions = vec!["*".into()];
        assert!(ctx.has_permission("anything.control"));
    }

    #[tokio::test]
    async fn step_up_method_requires_elevation() {
        let reg = registry();
        let err = reg
            .call("demo.kill", owner_ctx(false), json!(null))
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_STEP_UP_REQUIRED);
        assert!(
            reg.call("demo.kill", owner_ctx(true), json!(null))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn event_bus_delivers_by_topic() {
        let bus = EventBus::new(8);
        let mut rx = bus.subscribe();
        bus.publish("monitor", "monitor.tick", json!({"seq": 1}));
        let ev = rx.recv().await.unwrap();
        assert_eq!(ev.topic, "monitor");
        assert_eq!(ev.method, "monitor.tick");
        assert_eq!(ev.payload["seq"], 1);
    }

    #[test]
    fn summarize_never_leaks_values() {
        let s = summarize_params(
            "auth.password.verify",
            &json!({"password": "hunter2", "username": "admin"}),
        )
        .unwrap();
        assert!(!s.contains("hunter2"));
        assert!(s.contains("password"));
    }
}
