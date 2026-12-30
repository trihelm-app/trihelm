//! Agent HTTP/HTTPS + WebSocket server wiring and lifecycle.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use trihelm_core::{AuditEvent, EventBus, Module, ModuleCtx, ModuleRegistry};
use trihelm_module_ops::{
    DockerModule, FilesModule, FirewallModule, HostUsersModule, NetworkModule, ResourcesModule,
    ServicesModule, StorageModule,
};
use trihelm_module_system::{SystemConfig, SystemModule};
use trihelm_module_terminal::{TerminalConfig, TerminalModule};
use trihelm_protocol::{
    ApiError, Capabilities, ChangePasswordRequest, DeviceListResponse, MfaVerifyRequest,
    ModuleSummary, PairCompleteRequest, PasswordVerifyRequest, RecoveryCodesResponse,
    RefreshRequest, ServerInfo, StepUpRequest, TicketPurpose, TotpReenrollResponse,
    WebSessionResponse, WsTicketRequest, now_ms,
};

use crate::audit_store::AuditStore;
use crate::auth::{AuthContext, AuthError, AuthService};
use crate::config::AppConfig;
use crate::crypto::MasterKey;
use crate::fleet::FleetHub;
use crate::fleet_connector::spawn_fleet_connector;
use crate::http_rpc::{
    fleet_enroll_handler, mcp_http_handler, rpc_http_handler, token_create_handler,
    token_revoke_handler, tokens_list_handler,
};
use crate::notify::AlertNotifier;
use crate::rpc_ws::rpc_ws_handler;
use crate::storage::open_db;
use crate::terminal_ws::terminal_ws_handler;
use crate::tls::{TlsIdentity, ensure_identity};

const MAX_UPDATE_FILE_BYTES: u64 = 128 * 1024 * 1024;
const UPDATE_CHUNK_BYTES: usize = 64 * 1024;
/// Fixed audit actors for the unauthenticated password step: never use the
/// attacker-supplied username field as an audit actor.
const AUDIT_ACTOR_PASSWORD_OK: &str = "admin";
const AUDIT_ACTOR_PASSWORD_FAILED: &str = "unauthenticated";
const WEB_CLIENT_HEADER: &str = "x-trihelm-web";
const LEGACY_WEB_CLIENT_HEADER: &str = "x-panel-web";
pub(crate) const WEB_ACCESS_COOKIE: &str = "trihelm_access";
const WEB_REFRESH_COOKIE: &str = "trihelm_refresh";
pub(crate) const LEGACY_ACCESS_COOKIE: &str = "panel_access";
const LEGACY_REFRESH_COOKIE: &str = "panel_refresh";
const WEB_ACCESS_PATH: &str = "/api/v1";
const WEB_REFRESH_PATH: &str = "/api/v1/auth";

pub struct AppState {
    pub config: AppConfig,
    pub pool: sqlx::SqlitePool,
    pub auth: Arc<AuthService>,
    pub audit: Arc<AuditStore>,
    pub registry: Arc<ModuleRegistry>,
    pub events: EventBus,
    pub revoked_tx: broadcast::Sender<String>,
    pub system: Arc<SystemModule>,
    pub terminal: Arc<TerminalModule>,
    pub fleet: Arc<FleetHub>,
    pub tunnel: Arc<crate::tunnel::OpenTunnelManager>,
    pub proxy: Arc<crate::proxy::ProxyManager>,
    pub updates: Arc<crate::update::UpdateManager>,
    pub notifier: Arc<AlertNotifier>,
    pub oidc: Option<Arc<crate::oidc::OidcService>>,
    pub started_at_ms: u64,
}

pub struct AgentHandle {
    pub addr: SocketAddr,
    pub health_addr: SocketAddr,
    pub loopback_addr: Option<SocketAddr>,
    pub tls_fingerprint: Option<String>,
    pub state: Arc<AppState>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    tls_handle: Option<axum_server::Handle<SocketAddr>>,
    system: Arc<SystemModule>,
    terminal: Arc<TerminalModule>,
}

impl AgentHandle {
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.tls_handle.take() {
            h.graceful_shutdown(Some(Duration::from_millis(800)));
        }
        for t in &self.tasks {
            t.abort();
        }
        self.state.tunnel.shutdown().await;
        self.state.proxy.shutdown().await;
        let _ = self.terminal.stop().await;
        let _ = self.system.stop().await;
    }
}

pub fn load_or_create_master_key(config: &AppConfig) -> anyhow::Result<Arc<MasterKey>> {
    let path = config.master_key_path();
    if path.exists() {
        let bytes = std::fs::read(&path)?;
        let key = MasterKey::from_slice(&bytes).map_err(|e| anyhow::anyhow!(e))?;
        return Ok(Arc::new(key));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let key = MasterKey::generate();
    crate::crypto::write_private_file(&path, key.as_bytes())?;
    Ok(Arc::new(key))
}

/// Create the audit/auth stack for offline CLI commands (init, pair, unblock, totp).
pub async fn open_auth_offline(
    config: &AppConfig,
) -> anyhow::Result<(
    AuthService,
    Arc<MasterKey>,
    sqlx::SqlitePool,
    Arc<AuditStore>,
)> {
    std::fs::create_dir_all(&config.data_dir)?;
    std::fs::create_dir_all(&config.log_dir)?;
    crate::backup::apply_pending_restore(config)
        .map_err(|e| anyhow::anyhow!("применение отложенного восстановления: {e}"))?;
    let master = load_or_create_master_key(config)?;
    let pool = open_db(&config.db_path()).await?;
    let auth = AuthService::new(pool.clone(), master.clone(), config.auth.clone());
    let audit = AuditStore::new(pool.clone(), Some(config.audit_jsonl_path()));
    Ok((auth, master, pool, audit))
}

/// Start the full agent: storage, modules, HTTPS LAN listener, optional loopback
/// plain HTTP listener and health listener.
pub async fn start_agent(config: AppConfig) -> anyhow::Result<AgentHandle> {
    // Reject non-loopback loopback_bind before touching storage or sockets so
    // plaintext HTTP can never be exposed on the LAN.
    let loopback_bind = config.loopback_addr()?;
    // rustls needs a process-wide crypto provider for axum-server's rustls acceptor.
    let _ = rustls::crypto::ring::default_provider().install_default();
    std::fs::create_dir_all(&config.data_dir)?;
    std::fs::create_dir_all(&config.log_dir)?;
    if crate::backup::apply_pending_restore(&config)
        .map_err(|e| anyhow::anyhow!("применение отложенного восстановления: {e}"))?
    {
        tracing::info!("pending backup restore applied before startup");
    }
    let master = load_or_create_master_key(&config)?;
    let pool = open_db(&config.db_path()).await?;
    let audit = AuditStore::new(pool.clone(), Some(config.audit_jsonl_path()));
    let auth = Arc::new(AuthService::new(
        pool.clone(),
        master.clone(),
        config.auth.clone(),
    ));
    let fleet = Arc::new(FleetHub::new(pool.clone(), master));
    let tunnel = crate::tunnel::OpenTunnelManager::new(&config);
    let proxy = crate::proxy::ProxyManager::new(&config);
    let updates = crate::update::UpdateManager::new(&config);
    let notifier = AlertNotifier::new(&config.notify, config.name.clone())?;
    let oidc = crate::oidc::OidcService::new(config.oidc.clone(), auth.clone())
        .map_err(|e| anyhow::anyhow!(e))?;
    let events = EventBus::new(512);
    let (revoked_tx, _) = broadcast::channel(64);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let sys_cfg = SystemConfig {
        interval_ms: config.monitor.interval_ms,
        ring_len: config.monitor.ring_len,
        history_1m_days: config.monitor.history_1m_days,
        history_1h_days: config.monitor.history_1h_days,
        proc_limit: config.monitor.proc_limit,
        primary_iface: config.monitor.primary_iface.clone(),
    };
    let system = Arc::new(SystemModule::new(sys_cfg, pool.clone()));
    let term_cfg = TerminalConfig {
        enabled: config.terminal.enabled,
        shell: config.terminal.shell.clone(),
        max_sessions: config.terminal.max_sessions,
        detach_ttl_s: config.terminal.detach_ttl_s,
        ring_bytes: config.terminal.ring_bytes,
        cwd: config.terminal.cwd.clone(),
    };
    let terminal = Arc::new(TerminalModule::new(term_cfg));
    let docker = Arc::new(DockerModule::new().with_stacks_dir(config.data_dir.join("stacks")));
    let network = Arc::new(NetworkModule::new());
    let files = Arc::new(FilesModule::with_roots(config.files.roots.clone()));
    let services = Arc::new(ServicesModule::with_helper(
        trihelm_helper::HelperClient::new(config.helper_socket.clone()),
    ));
    let host_users = Arc::new(HostUsersModule::with_helper(
        trihelm_helper::HelperClient::new(config.helper_socket.clone()),
    ));
    let storage = Arc::new(StorageModule::with_helper(
        trihelm_helper::HelperClient::new(config.helper_socket.clone()),
    ));
    let mut firewall_bind_ports: Vec<u16> = Vec::new();
    for addr in [
        Some(config.bind.as_str()),
        Some(config.health_bind.as_str()),
        config.loopback_bind.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(port) = addr
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
        {
            firewall_bind_ports.push(port);
        }
    }
    let firewall = Arc::new(
        FirewallModule::new()
            .with_helper(trihelm_helper::HelperClient::new(
                config.helper_socket.clone(),
            ))
            .with_data_dir(config.data_dir.clone())
            .with_protected_ports(firewall_bind_ports),
    );
    let resources = Arc::new(ResourcesModule::new(system.clone()));

    let mut reg = ModuleRegistry::new();
    // Disabled modules stay out of the registry entirely so their RPC methods
    // (including process signaling and terminal creation) are not callable.
    if config.monitor.enabled {
        reg.add_manifest(system.manifest());
        system.register(&mut reg)?;
    }
    if config.terminal.enabled {
        reg.add_manifest(terminal.manifest());
        terminal.register(&mut reg)?;
    }
    let other_modules: [&dyn Module; 8] = [
        docker.as_ref(),
        network.as_ref(),
        files.as_ref(),
        services.as_ref(),
        host_users.as_ref(),
        storage.as_ref(),
        firewall.as_ref(),
        resources.as_ref(),
    ];
    for module in other_modules {
        reg.add_manifest(module.manifest());
        module.register(&mut reg)?;
    }
    let registry = Arc::new(reg);

    let state = Arc::new(AppState {
        config: config.clone(),
        pool: pool.clone(),
        auth: auth.clone(),
        audit: audit.clone(),
        registry: registry.clone(),
        events: events.clone(),
        revoked_tx: revoked_tx.clone(),
        system: system.clone(),
        terminal: terminal.clone(),
        fleet: fleet.clone(),
        tunnel: tunnel.clone(),
        proxy: proxy.clone(),
        updates: updates.clone(),
        notifier: notifier.clone(),
        oidc,
        started_at_ms: now_ms(),
    });

    let module_ctx = ModuleCtx {
        data_dir: config.data_dir.clone(),
        events: events.clone(),
        audit: audit.clone(),
        shutdown: shutdown_rx.clone(),
    };
    if config.monitor.enabled {
        system.start(module_ctx.clone()).await?;
    }
    if config.terminal.enabled {
        terminal.start(module_ctx.clone()).await?;
    }
    docker.start(module_ctx.clone()).await?;
    network.start(module_ctx.clone()).await?;
    files.start(module_ctx.clone()).await?;
    services.start(module_ctx.clone()).await?;
    firewall.start(module_ctx.clone()).await?;
    resources.start(module_ctx).await?;

    if proxy.should_autostart().await
        && let Err(e) = proxy.enable().await
    {
        tracing::error!(error = %e, "built-in reverse proxy failed to start");
    }
    let app = build_router(state.clone());
    state.tunnel.set_router(app.clone());
    let loopback_app = app.clone();
    let loopback_listener = match loopback_bind {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|e| anyhow::anyhow!("не удалось открыть loopback_bind {addr}: {e}"))?,
        ),
        None => None,
    };

    // Main listener: TLS on LAN (or plain HTTP when TLS is disabled for tests).
    let tls_identity: Option<TlsIdentity> = if config.tls.enabled {
        Some(ensure_identity(
            &config.tls_cert_path(),
            &config.tls_key_path(),
            &config.tls.san_ips,
            &config.tls.san_dns,
        )?)
    } else {
        None
    };
    let std_listener = std::net::TcpListener::bind(&config.bind)?;
    std_listener.set_nonblocking(true)?;
    let addr = std_listener.local_addr()?;
    let mut tasks = Vec::new();
    if let Some(connector) =
        spawn_fleet_connector(config.clone(), state.clone(), shutdown_rx.clone())
    {
        tasks.push(connector);
    }
    {
        let notifier = notifier.clone();
        let mut notifications = state.events.subscribe();
        let mut shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            notifier.run(&mut notifications, &mut shutdown).await;
        }));
    }
    {
        let health_state = state.clone();
        let shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            fleet_health_loop(health_state, shutdown).await;
        }));
    }
    let tls_handle;
    let fingerprint;
    if let Some(id) = &tls_identity {
        let rustls_cfg = axum_server::tls_rustls::RustlsConfig::from_pem(
            id.cert_pem.clone().into_bytes(),
            id.key_pem.clone().into_bytes(),
        )
        .await?;
        let handle = axum_server::Handle::<SocketAddr>::new();
        let h2 = handle.clone();
        let server = axum_server::from_tcp_rustls(std_listener, rustls_cfg)?;
        tasks.push(tokio::spawn(async move {
            let res = server
                .handle(h2)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await;
            if let Err(e) = res {
                tracing::error!("TLS server error: {e}");
            }
        }));
        tls_handle = Some(handle);
        fingerprint = Some(id.fingerprint.clone());
    } else {
        let listener = TcpListener::from_std(std_listener)?;
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        }));
        tls_handle = None;
        fingerprint = None;
    }

    // Separate loopback-only health listener (never routed through a tunnel).
    let health_app = build_health_router(state.clone());
    let health_listener = TcpListener::bind(&config.health_bind).await?;
    let health_addr = health_listener.local_addr()?;
    {
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(health_listener, health_app)
                .with_graceful_shutdown(async move {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        }));
    }

    // Optional plain HTTP API listener on loopback_bind (OpenTunnel target).
    // Same router and auth as the main listener: no Host/IP/loopback trust.
    let loopback_addr = if let Some(loopback_listener) = loopback_listener {
        let loopback_addr = loopback_listener.local_addr()?;
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let res = axum::serve(
                loopback_listener,
                loopback_app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
            if let Err(e) = res {
                tracing::error!("loopback HTTP server error: {e}");
            }
        }));
        Some(loopback_addr)
    } else {
        None
    };
    state.tunnel.set_configured_loopback(loopback_addr);
    state.tunnel.resume_if_enabled();

    Ok(AgentHandle {
        addr,
        health_addr,
        loopback_addr,
        tls_fingerprint: fingerprint,
        state,
        shutdown_tx,
        tasks,
        tls_handle,
        system,
        terminal,
    })
}

/// Collect one fleet health sample for the local hub (from the latest monitor snapshot)
/// and every online remote node (via `monitor.snapshot.get`). Failures are ignored;
/// online/offline transitions are recorded separately on attach/detach.
pub async fn sample_fleet_health(state: &Arc<AppState>) {
    let now = now_ms();
    if let Some(snapshot) = state.system.latest() {
        let _ = state
            .fleet
            .record_health_point(
                "local",
                &trihelm_protocol::FleetHealthPoint::from_snapshot(now, &snapshot),
            )
            .await;
    }
    let nodes = match state.fleet.list_nodes().await {
        Ok(nodes) => nodes,
        Err(_) => return,
    };
    for node in nodes.into_iter().filter(|n| n.online) {
        let caller = crate::fleet::FleetCaller {
            elevated: false,
            device_id: Some("hub-health-sampler"),
            project_scopes: &[],
        };
        if let Ok(value) = state
            .fleet
            .call_node(
                &node.id,
                "monitor.snapshot.get",
                Value::Null,
                &caller,
                Duration::from_secs(8),
            )
            .await
            && let Ok(snapshot) = serde_json::from_value::<trihelm_protocol::MonitorSnapshot>(value)
        {
            let _ = state
                .fleet
                .record_health_point(
                    &node.id,
                    &trihelm_protocol::FleetHealthPoint::from_snapshot(now_ms(), &snapshot),
                )
                .await;
        }
    }
}

async fn fleet_health_loop(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = interval.tick() => sample_fleet_health(&state).await,
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
        if *shutdown.borrow() {
            break;
        }
    }
}

pub fn build_health_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/health",
            get(|State(state): State<Arc<AppState>>| async move {
                let initialized = state.auth.is_initialized().await.unwrap_or(false);
                Json(json!({
                    "status": "ok",
                    "name": state.config.name,
                    "version": trihelm_protocol::VERSION,
                    "initialized": initialized,
                    "uptime_s": (now_ms().saturating_sub(state.started_at_ms)) / 1000,
                }))
            }),
        )
        .with_state(state)
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let terminal_enabled = state.config.terminal.enabled;
    let mut router = Router::new()
        .route("/api/v1/info", get(info_handler))
        .route(
            "/api/v1/auth/password/verify",
            post(password_verify_handler),
        )
        .route("/api/v1/auth/mfa/verify", post(mfa_verify_handler))
        .route("/api/v1/auth/refresh", post(refresh_handler))
        .route(
            "/api/v1/auth/oidc/login",
            get(crate::oidc::oidc_login_handler),
        )
        .route(
            "/api/v1/auth/oidc/callback",
            get(crate::oidc::oidc_callback_handler),
        )
        .route("/api/v1/auth/pair/start", post(pair_start_handler))
        .route("/api/v1/auth/pair/complete", post(pair_complete_handler))
        .route("/api/v1/auth/ws-ticket", post(ws_ticket_handler))
        .route("/api/v1/auth/step-up", post(step_up_handler))
        .route("/api/v1/auth/logout", post(logout_handler))
        .route("/api/v1/auth/session", get(web_session_handler))
        .route("/api/v1/auth/devices", get(devices_list_handler))
        .route("/api/v1/auth/devices/{id}", delete(device_delete_handler))
        .route(
            "/api/v1/auth/tokens",
            get(tokens_list_handler).post(token_create_handler),
        )
        .route("/api/v1/auth/tokens/{id}", delete(token_revoke_handler))
        .route("/api/v1/rpc", post(rpc_http_handler))
        .route("/api/v1/mcp", post(mcp_http_handler))
        .route("/api/v1/fleet/enroll", post(fleet_enroll_handler))
        .route(
            "/api/v1/fleet/node",
            get(crate::fleet_ws::fleet_node_ws_handler),
        )
        .route(
            "/api/v1/auth/password/change",
            post(password_change_handler),
        )
        .route(
            "/api/v1/auth/recovery-codes/regenerate",
            post(recovery_regenerate_handler),
        )
        .route("/api/v1/auth/totp/reenroll", post(totp_reenroll_handler))
        .route("/api/v1/ws", get(rpc_ws_handler))
        .route(
            "/api/v1/ws/fleet/terminal/{node_id}/{session_id}",
            get(crate::fleet_ws::fleet_terminal_ws_handler),
        );
    if terminal_enabled {
        router = router.route("/api/v1/ws/terminal/{session_id}", get(terminal_ws_handler));
    }
    router
        .route("/updates/{file}", get(updates_file_handler))
        .fallback(serve_web_asset)
        .layer(tower_http::limit::RequestBodyLimitLayer::new(64 * 1024))
        .with_state(state)
}

pub fn auth_error_response(e: AuthError) -> Response {
    let status = StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = ApiError::new(e.code(), e.public_message());
    let mut resp = (status, Json(body)).into_response();
    if let Some(secs) = e.retry_after()
        && let Ok(v) = HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

#[allow(clippy::too_many_arguments)]
pub async fn record_audit(
    state: &AppState,
    actor: &str,
    device_id: Option<&str>,
    method: &str,
    params_summary: Option<String>,
    result: &str,
    error: Option<&str>,
    duration_ms: u64,
    remote_addr: Option<String>,
) {
    let ev = AuditEvent {
        ts_ms: now_ms(),
        actor: actor.to_string(),
        device_id: device_id.map(|s| s.to_string()),
        method: method.to_string(),
        params_summary,
        result: result.to_string(),
        error: error.map(|s| s.to_string()),
        duration_ms,
        remote_addr,
    };
    if let Err(e) = state.audit.insert(&ev).await {
        tracing::error!(
            method = %ev.method,
            actor = %ev.actor,
            error = %e,
            "не удалось записать событие аудита"
        );
    }
}

pub(crate) fn bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = raw.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

pub(crate) fn is_web_request(headers: &HeaderMap) -> bool {
    [WEB_CLIENT_HEADER, LEGACY_WEB_CLIENT_HEADER]
        .iter()
        .any(|name| {
            headers
                .get(*name)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == "1")
        })
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|raw| {
            raw.split(',').any(|part| {
                let mut pieces = part.split(';');
                let token = pieces.next().unwrap_or("").trim();
                if !token.eq_ignore_ascii_case("gzip") {
                    return false;
                }
                !pieces.any(|param| {
                    let param = param.trim();
                    param
                        .strip_prefix("q=")
                        .or_else(|| param.strip_prefix("Q="))
                        .and_then(|q| q.trim().parse::<f32>().ok())
                        .is_some_and(|q| q <= 0.0)
                })
            })
        })
}

pub(crate) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(text) = raw.to_str() else { continue };
        for pair in text.split(';') {
            let Some((key, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if key.trim() == name && !value.is_empty() {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}

fn web_cookie(name: &str, value: &str, path: &str, max_age: u64) -> String {
    format!("{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; Secure; SameSite=Strict")
}

pub(crate) fn set_web_session_cookies(resp: &mut Response, pair: &trihelm_protocol::TokenPair) {
    if let Ok(access) = HeaderValue::from_str(&web_cookie(
        WEB_ACCESS_COOKIE,
        &pair.access_token,
        WEB_ACCESS_PATH,
        pair.access_expires_in,
    )) {
        resp.headers_mut().append(header::SET_COOKIE, access);
    }
    if let Ok(refresh) = HeaderValue::from_str(&web_cookie(
        WEB_REFRESH_COOKIE,
        &pair.refresh_token,
        WEB_REFRESH_PATH,
        pair.refresh_expires_in,
    )) {
        resp.headers_mut().append(header::SET_COOKIE, refresh);
    }
}

fn clear_web_session_cookies(resp: &mut Response) {
    for (name, path) in [
        (WEB_ACCESS_COOKIE, WEB_ACCESS_PATH),
        (WEB_REFRESH_COOKIE, WEB_REFRESH_PATH),
        (LEGACY_ACCESS_COOKIE, WEB_ACCESS_PATH),
        (LEGACY_REFRESH_COOKIE, WEB_REFRESH_PATH),
    ] {
        if let Ok(v) = HeaderValue::from_str(&web_cookie(name, "", path, 0)) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
}

/// Session-only auth for account management endpoints. API tokens are deliberately
/// rejected here so a leaked automation token cannot mint more tokens or devices.
pub(crate) async fn require_session_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(AuthContext, String), Response> {
    require_auth(state, headers).await
}

async fn require_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(AuthContext, String), Response> {
    let token = if let Some(token) = bearer(headers) {
        token
    } else if is_web_request(headers) {
        // Cookie auth is accepted only with the explicit same-origin client header; there is
        // no CORS configuration, so a cross-origin page cannot add this header. Combined with
        // SameSite=Strict this keeps state-changing cookie requests CSRF-resistant.
        cookie_value(headers, WEB_ACCESS_COOKIE)
            .or_else(|| cookie_value(headers, LEGACY_ACCESS_COOKIE))
            .ok_or_else(|| auth_error_response(AuthError::InvalidTicket))?
    } else {
        return Err(auth_error_response(AuthError::InvalidTicket));
    };
    match state.auth.authenticate(&token).await {
        Ok(ctx) => Ok((ctx, token)),
        Err(e) => Err(auth_error_response(e)),
    }
}

/// Effective capabilities advertised by this agent (config overrides for constrained
/// deployments, otherwise module defaults).
pub fn capabilities_of(state: &AppState) -> Capabilities {
    let c = &state.config.capabilities;
    Capabilities {
        monitor: c.monitor.unwrap_or(state.config.monitor.enabled),
        terminal: c.terminal.unwrap_or(state.config.terminal.enabled),
        pairing: true,
        updates: state.config.updates.dir.is_some(),
        docker: c.docker.unwrap_or(true),
        network: c.network.unwrap_or(true),
        files: c.files.unwrap_or(true),
        services: c.services.unwrap_or(true),
        resources: c.resources.unwrap_or(true),
        firewall: c.firewall.unwrap_or(true),
        oidc: state.oidc.is_some(),
    }
}

async fn info_handler(State(state): State<Arc<AppState>>) -> Json<ServerInfo> {
    let modules: Vec<ModuleSummary> = state
        .registry
        .manifests()
        .iter()
        .map(|m| ModuleSummary {
            id: m.id.clone(),
            version: m.version.clone(),
            ui: m.ui.clone(),
        })
        .collect();
    Json(ServerInfo {
        name: state.config.name.clone(),
        version: trihelm_protocol::VERSION.into(),
        protocol_min: trihelm_protocol::PROTOCOL_VERSION,
        protocol_max: trihelm_protocol::PROTOCOL_VERSION,
        modules,
        capabilities: capabilities_of(&state),
    })
}

async fn password_verify_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<PasswordVerifyRequest>,
) -> Response {
    let started = Instant::now();
    match state
        .auth
        .verify_password_from(Some(addr.ip()), req.username.as_deref(), &req.password)
        .await
    {
        Ok(resp) => {
            record_audit(
                &state,
                AUDIT_ACTOR_PASSWORD_OK,
                None,
                "auth.password.verify",
                None,
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            Json(resp).into_response()
        }
        Err(e) => {
            record_audit(
                &state,
                AUDIT_ACTOR_PASSWORD_FAILED,
                None,
                "auth.password.verify",
                None,
                "error",
                Some(e.code()),
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            auth_error_response(e)
        }
    }
}

async fn mfa_verify_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<MfaVerifyRequest>,
) -> Response {
    let started = Instant::now();
    let method = req.method;
    match state.auth.verify_mfa_from(Some(addr.ip()), &req).await {
        Ok(pair) => {
            record_audit(
                &state,
                &pair.user.username,
                Some(&pair.device.id),
                "auth.mfa.verify",
                Some(format!("method={}", method.as_str())),
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            if is_web_request(&headers) {
                let mut resp = Json(WebSessionResponse::from_pair(&pair)).into_response();
                set_web_session_cookies(&mut resp, &pair);
                resp
            } else {
                Json(pair).into_response()
            }
        }
        Err(e) => {
            record_audit(
                &state,
                "admin",
                None,
                "auth.mfa.verify",
                Some(format!("method={}", method.as_str())),
                "error",
                Some(e.code()),
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            auth_error_response(e)
        }
    }
}

async fn refresh_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RefreshRequest>,
) -> Response {
    let started = Instant::now();
    let web = is_web_request(&headers);
    let refresh_token = if web {
        match cookie_value(&headers, WEB_REFRESH_COOKIE)
            .or_else(|| cookie_value(&headers, LEGACY_REFRESH_COOKIE))
        {
            Some(token) => token,
            None => return auth_error_response(AuthError::InvalidTicket),
        }
    } else {
        req.refresh_token
    };
    match state
        .auth
        .refresh_from(Some(addr.ip()), &refresh_token)
        .await
    {
        Ok(pair) => {
            record_audit(
                &state,
                &pair.user.username,
                Some(&pair.device.id),
                "auth.refresh",
                None,
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            if web {
                let mut resp = Json(WebSessionResponse::from_pair(&pair)).into_response();
                set_web_session_cookies(&mut resp, &pair);
                resp
            } else {
                Json(pair).into_response()
            }
        }
        Err(e) => {
            record_audit(
                &state,
                "unknown",
                None,
                "auth.refresh",
                None,
                "error",
                Some(e.code()),
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            auth_error_response(e)
        }
    }
}

async fn pair_start_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let (ctx, _) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Creating a new long-lived credential requires fresh step-up.
    if !ctx.elevated(now_ms()) {
        return auth_error_response(AuthError::StepUpRequired);
    }
    match state
        .auth
        .pair_start_for_user(ctx.user_id, &ctx.user.username)
        .await
    {
        Ok(resp) => {
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.pair.start",
                None,
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            Json(resp).into_response()
        }
        Err(e) => auth_error_response(e),
    }
}

async fn pair_complete_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PairCompleteRequest>,
) -> Response {
    let started = Instant::now();
    match state
        .auth
        .pair_complete_from(Some(addr.ip()), &req.code, &req.device_name)
        .await
    {
        Ok(pair) => {
            record_audit(
                &state,
                &pair.user.username,
                Some(&pair.device.id),
                "auth.pair.complete",
                None,
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            if is_web_request(&headers) {
                let mut resp = Json(WebSessionResponse::from_pair(&pair)).into_response();
                set_web_session_cookies(&mut resp, &pair);
                resp
            } else {
                Json(pair).into_response()
            }
        }
        Err(e) => {
            record_audit(
                &state,
                "unknown",
                None,
                "auth.pair.complete",
                None,
                "error",
                Some(e.code()),
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            auth_error_response(e)
        }
    }
}

async fn ws_ticket_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WsTicketRequest>,
) -> Response {
    let (ctx, _) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if req.purpose == TicketPurpose::Terminal {
        let Some(sid) = req.session_id.as_deref() else {
            return auth_error_response(AuthError::Validation(
                "для терминала нужен session_id".into(),
            ));
        };
        // Remote terminal tickets are bound to `fleet:{node_id}:{session_id}`; ownership
        // is enforced by the node using the caller's synthetic hub device id.
        if let Some(rest) = sid.strip_prefix("fleet:") {
            let Some((node_id, node_session)) = rest.split_once(':') else {
                return auth_error_response(AuthError::Validation(
                    "некорректный идентификатор удалённой сессии".into(),
                ));
            };
            if node_id.is_empty() || node_session.is_empty() {
                return auth_error_response(AuthError::Validation(
                    "некорректный идентификатор удалённой сессии".into(),
                ));
            }
        } else {
            if !state.config.terminal.enabled {
                return auth_error_response(AuthError::Forbidden("терминал отключён".into()));
            }
            match state.terminal.session_owner(sid) {
                Some(owner) if owner == ctx.device_id => {}
                _ => {
                    return auth_error_response(AuthError::Forbidden(
                        "сессия терминала принадлежит другому устройству".into(),
                    ));
                }
            }
        }
    }
    match state
        .auth
        .issue_ws_ticket(&ctx, req.purpose, req.session_id.as_deref())
        .await
    {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn step_up_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<StepUpRequest>,
) -> Response {
    let started = Instant::now();
    let (ctx, _) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match state
        .auth
        .step_up_from(Some(addr.ip()), &ctx, req.method, &req.code)
        .await
    {
        Ok(resp) => {
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.step_up",
                Some(format!("method={}", req.method.as_str())),
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            Json(resp).into_response()
        }
        Err(e) => {
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.step_up",
                None,
                "error",
                Some(e.code()),
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            auth_error_response(e)
        }
    }
}

async fn logout_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let web = is_web_request(&headers);
    let (ctx, token) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => {
            // A web logout always clears the browser cookies, even when the access token is
            // already expired: the explicit X-Trihelm-Web header still guards against CSRF, and
            // leaving valid HttpOnly cookies behind would silently restore the session.
            let mut resp = r;
            if web {
                clear_web_session_cookies(&mut resp);
            }
            return resp;
        }
    };
    match state.auth.logout(&token).await {
        Ok(device_id) => {
            let _ = state.revoked_tx.send(device_id.clone());
            state.terminal.close_device_sessions(&device_id);
            record_audit(
                &state,
                &ctx.user.username,
                Some(&device_id),
                "auth.logout",
                None,
                "ok",
                None,
                0,
                Some(addr.to_string()),
            )
            .await;
            let mut resp = Json(json!({"ok": true})).into_response();
            if web {
                clear_web_session_cookies(&mut resp);
            }
            resp
        }
        Err(e) => {
            let mut resp = auth_error_response(e);
            if web {
                clear_web_session_cookies(&mut resp);
            }
            resp
        }
    }
}

async fn web_session_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (ctx, _) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let device = match state.auth.list_devices_for(&ctx).await {
        Ok(devices) => devices
            .into_iter()
            .find(|d| d.id == ctx.device_id)
            .unwrap_or(trihelm_protocol::DeviceInfo {
                id: ctx.device_id.clone(),
                name: ctx.device_name.clone(),
                created_at: 0,
                last_seen_at: 0,
                current: true,
            }),
        Err(e) => return auth_error_response(e),
    };
    Json(WebSessionResponse {
        user: ctx.user,
        device,
        access_expires_in: state.config.auth.access_ttl_s,
        refresh_expires_in: state.config.auth.refresh_ttl_s,
    })
    .into_response()
}

async fn devices_list_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (ctx, _) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match state.auth.list_devices_for(&ctx).await {
        Ok(devices) => Json(DeviceListResponse { devices }).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn device_delete_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let (ctx, _) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match state.auth.revoke_device_for(&ctx, &id).await {
        Ok(revoked) => {
            if revoked {
                let _ = state.revoked_tx.send(id.clone());
                state.terminal.close_device_sessions(&id);
            }
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.devices.revoke",
                Some(format!("device_id={id}")),
                "ok",
                None,
                0,
                Some(addr.to_string()),
            )
            .await;
            Json(json!({"revoked": revoked})).into_response()
        }
        Err(e) => auth_error_response(e),
    }
}

async fn password_change_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> Response {
    let (ctx, _) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match state
        .auth
        .change_password_from(
            Some(addr.ip()),
            &ctx,
            &req.current_password,
            &req.new_password,
        )
        .await
    {
        Ok(revoked) => {
            for id in revoked {
                let _ = state.revoked_tx.send(id.clone());
                state.terminal.close_device_sessions(&id);
            }
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.password.change",
                None,
                "ok",
                None,
                0,
                Some(addr.to_string()),
            )
            .await;
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => {
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.password.change",
                None,
                "error",
                Some(e.code()),
                0,
                Some(addr.to_string()),
            )
            .await;
            auth_error_response(e)
        }
    }
}

async fn recovery_regenerate_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let (ctx, _) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match state.auth.regenerate_recovery_codes(&ctx).await {
        Ok(RecoveryCodesResponse { codes }) => {
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.recovery.regenerate",
                None,
                "ok",
                None,
                0,
                Some(addr.to_string()),
            )
            .await;
            Json(RecoveryCodesResponse { codes }).into_response()
        }
        Err(e) => {
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.recovery.regenerate",
                None,
                "error",
                Some(e.code()),
                0,
                Some(addr.to_string()),
            )
            .await;
            auth_error_response(e)
        }
    }
}

async fn totp_reenroll_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<StepUpRequest>,
) -> Response {
    let (ctx, _) = match require_auth(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match state
        .auth
        .reenroll_totp_from(Some(addr.ip()), &ctx, req.method, &req.code)
        .await
    {
        Ok(res) => {
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.totp.reenroll",
                None,
                "ok",
                None,
                0,
                Some(addr.to_string()),
            )
            .await;
            Json(TotpReenrollResponse {
                totp_secret_base32: res.totp_secret_base32,
                otpauth_uri: res.otpauth_uri,
            })
            .into_response()
        }
        Err(e) => {
            record_audit(
                &state,
                &ctx.user.username,
                Some(&ctx.device_id),
                "auth.totp.reenroll",
                None,
                "error",
                Some(e.code()),
                0,
                Some(addr.to_string()),
            )
            .await;
            auth_error_response(e)
        }
    }
}

async fn serve_web_asset(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if uri.path() == "/api" || uri.path().starts_with("/api/") {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError::new("not_found", "Маршрут не найден")),
        )
            .into_response();
    }
    let Some(dir) = &state.config.web_dir else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError::new("not_found", "Веб-клиент не настроен")),
        )
            .into_response();
    };
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let raw = uri.path().trim_start_matches('/');
    let rel = if raw.is_empty() { "index.html" } else { raw };
    // Only serve files from the web bundle; no traversal, hidden files or absolute paths.
    if rel.contains("..")
        || rel.contains('\\')
        || rel.starts_with('/')
        || rel
            .split('/')
            .any(|part| part.is_empty() || part.starts_with('.'))
        || !rel
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut path = dir.join(rel);
    let mut spa_fallback = false;
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(_) if !rel.contains('.') => {
            path = dir.join("index.html");
            spa_fallback = true;
            match tokio::fs::read(&path).await {
                Ok(bytes) => bytes,
                Err(_) => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(ApiError::new("not_found", "Файл не найден")),
                    )
                        .into_response();
                }
            }
        }
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(ApiError::new("not_found", "Файл не найден")),
            )
                .into_response();
        }
    };
    let is_html = spa_fallback || rel == "index.html" || rel.ends_with(".html");
    let content_type = match path.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json") => "application/json",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    };
    let cache = if is_html {
        "no-cache"
    } else if rel.starts_with("snippets/") || rel.starts_with("app") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=300"
    };
    // The web build writes deterministic `.gz` siblings for compressible assets; serve them
    // when the browser accepts gzip so the wasm bundle transfers at roughly 40% of raw size.
    let (bytes, gzip) = if !is_html && accepts_gzip(&headers) {
        let mut gz_name = path.as_os_str().to_os_string();
        gz_name.push(".gz");
        match tokio::fs::read(std::path::PathBuf::from(gz_name)).await {
            Ok(gz) => (gz, true),
            Err(_) => (bytes, false),
        }
    } else {
        (bytes, false)
    };
    let content_length = bytes.len();
    let mut resp = if method == Method::HEAD {
        Response::new(axum::body::Body::empty())
    } else {
        Response::new(axum::body::Body::from(bytes))
    };
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    if let Ok(len) = HeaderValue::from_str(&content_length.to_string()) {
        headers.insert(header::CONTENT_LENGTH, len);
    }
    if gzip {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    if !is_html {
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    resp
}

async fn updates_file_handler(
    State(state): State<Arc<AppState>>,
    Path(file): Path<String>,
) -> Response {
    let Some(dir) = &state.config.updates.dir else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError::new("not_found", "Обновления не настроены")),
        )
            .into_response();
    };
    if file.is_empty()
        || file.len() > 128
        || file.contains("..")
        || file.contains('/')
        || file.contains('\\')
        || !file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new("bad_path", "Недопустимое имя файла")),
        )
            .into_response();
    }
    let path = dir.join(&file);
    let meta = match tokio::fs::metadata(&path).await {
        Ok(m) if m.is_file() => m,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(ApiError::new("not_found", "Файл не найден")),
            )
                .into_response();
        }
    };
    if meta.len() > MAX_UPDATE_FILE_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ApiError::new(
                "payload_too_large",
                "Файл обновления больше 128 МиБ",
            )),
        )
            .into_response();
    }
    let open_file = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(ApiError::new("not_found", "Файл не найден")),
            )
                .into_response();
        }
    };
    // Stream chunks instead of loading the whole package into memory, and keep
    // enforcing the size bound if the file grows while it is being sent.
    let body = stream::try_unfold((open_file, 0u64), |(mut file, mut total)| async move {
        let mut buf = vec![0u8; UPDATE_CHUNK_BYTES];
        let n = file.read(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        total += n as u64;
        if total > MAX_UPDATE_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "update file exceeded the maximum size",
            ));
        }
        buf.truncate(n);
        Ok(Some((Bytes::from(buf), (file, total))))
    });
    let ct = if file.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    };
    let mut resp = Response::new(axum::body::Body::from_stream(body));
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(len) = HeaderValue::from_str(&meta.len().to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, len);
    }
    resp
}

/// Small helper used by CLI `status`: read-only overview of configuration and DB state.
pub async fn status_json(config: &AppConfig) -> anyhow::Result<Value> {
    let initialized = if config.db_path().exists() {
        let pool = open_db(&config.db_path()).await?;
        let n: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&pool)
            .await?;
        n.0 > 0
    } else {
        false
    };
    let fingerprint = if config.tls_cert_path().exists() {
        std::fs::read_to_string(config.tls_cert_path())
            .ok()
            .and_then(|pem| crate::tls::pem_to_der(&pem))
            .map(|der| crate::tls::fingerprint_der(&der))
    } else {
        None
    };
    Ok(json!({
        "name": config.name,
        "bind": config.bind,
        "health_bind": config.health_bind,
        "data_dir": config.data_dir,
        "initialized": initialized,
        "tls_fingerprint": fingerprint,
        "version": trihelm_protocol::VERSION,
    }))
}
