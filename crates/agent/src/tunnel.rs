//! Embedded OpenTunnel remote access (`anomalyco/opentunnel` client crate).
//!
//! The agent holds an outbound bridge connection to the OpenTunnel relay, terminates TLS
//! locally and forwards decrypted HTTP/1.1 + WebSocket traffic to a loopback-only Trihelm
//! listener. No inbound ports are opened. Enabling/disabling is persisted so a previously
//! enabled tunnel reconnects after an agent restart.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use trihelm_protocol::TunnelStatusResponse;

use crate::config::{AppConfig, OpenTunnelSettings};

const DEFAULT_LOOPBACK_PORT: u16 = 8787;
const READY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedState {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    route: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Disabled,
    Connecting,
    Connected,
    Reconnecting,
    Error,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Disabled => "disabled",
            Phase::Connecting => "connecting",
            Phase::Connected => "connected",
            Phase::Reconnecting => "reconnecting",
            Phase::Error => "error",
        }
    }
}

struct Runtime {
    phase: Phase,
    url: Option<String>,
    target: Option<String>,
    last_error: Option<String>,
    connected_at: Option<u64>,
    connections: u32,
    tunnel: Option<opentunnel::Tunnel>,
    start_task: Option<tokio::task::JoinHandle<()>>,
    monitor_task: Option<tokio::task::JoinHandle<()>>,
    loopback_task: Option<tokio::task::JoinHandle<()>>,
    loopback_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    loopback_addr: Option<SocketAddr>,
    generation: u64,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            phase: Phase::Disabled,
            url: None,
            target: None,
            last_error: None,
            connected_at: None,
            connections: 0,
            tunnel: None,
            start_task: None,
            monitor_task: None,
            loopback_task: None,
            loopback_shutdown: None,
            loopback_addr: None,
            generation: 0,
        }
    }
}

fn stop_loopback_locked(rt: &mut Runtime) {
    if let Some(task) = rt.loopback_task.take() {
        task.abort();
    }
    if let Some(tx) = rt.loopback_shutdown.take() {
        let _ = tx.send(());
    }
    rt.loopback_addr = None;
}

fn valid_profile(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn valid_route_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn apply_status(rt: &mut Runtime, status: &opentunnel::Status) {
    rt.phase = match status.state {
        opentunnel::State::Connected => Phase::Connected,
        opentunnel::State::Connecting | opentunnel::State::WaitingRoutes => Phase::Connecting,
        opentunnel::State::Reconnecting => Phase::Reconnecting,
        opentunnel::State::Stopped => {
            if status.last_error.is_some() {
                Phase::Error
            } else {
                Phase::Reconnecting
            }
        }
    };
    rt.connections = u32::try_from(status.connections).unwrap_or(u32::MAX);
    if let Some(at) = status.connected_at {
        rt.connected_at = Some(at);
    }
    if status.last_error.is_some() {
        rt.last_error = status.last_error.clone();
    } else if rt.phase == Phase::Connected {
        rt.last_error = None;
    }
}

/// Manages one embedded OpenTunnel identity/route for this agent.
pub struct OpenTunnelManager {
    data_dir: PathBuf,
    settings: OpenTunnelSettings,
    state_path: PathBuf,
    router: Mutex<Option<Router>>,
    configured_loopback: Mutex<Option<SocketAddr>>,
    persisted: Mutex<PersistedState>,
    runtime: Mutex<Runtime>,
}

impl OpenTunnelManager {
    pub fn new(config: &AppConfig) -> Arc<Self> {
        let state_path = config.data_dir.join("opentunnel").join("state.json");
        let persisted = std::fs::read_to_string(&state_path)
            .ok()
            .and_then(|text| serde_json::from_str::<PersistedState>(&text).ok())
            .unwrap_or_default();
        Arc::new(Self {
            data_dir: config.data_dir.clone(),
            settings: config.opentunnel.clone(),
            state_path,
            router: Mutex::new(None),
            configured_loopback: Mutex::new(None),
            persisted: Mutex::new(persisted),
            runtime: Mutex::new(Runtime::default()),
        })
    }

    /// Provide the shared HTTP router used by the dynamic loopback listener.
    pub fn set_router(&self, router: Router) {
        *self.router.lock() = Some(router);
    }

    /// Actual address of the startup `loopback_bind` listener (when configured).
    pub fn set_configured_loopback(&self, addr: Option<SocketAddr>) {
        *self.configured_loopback.lock() = addr;
    }

    fn storage(&self) -> opentunnel::Storage {
        opentunnel::Storage::at(self.data_dir.join("opentunnel"))
    }

    fn save_state(&self, persisted: &PersistedState) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(persisted).map_err(|e| e.to_string())?;
        crate::crypto::write_private_file(&self.state_path, &text)
            .map_err(|e| format!("не удалось сохранить состояние OpenTunnel: {e}"))?;
        #[cfg(unix)]
        if let Some(parent) = self.state_path.parent() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    fn current_generation(&self, generation: u64) -> bool {
        self.runtime.lock().generation == generation
    }

    fn spawn_start(self: &Arc<Self>) -> Result<TunnelStatusResponse, String> {
        let mut rt = self.runtime.lock();
        if matches!(
            rt.phase,
            Phase::Connecting | Phase::Connected | Phase::Reconnecting
        ) {
            drop(rt);
            return Ok(self.status());
        }
        if let Some(task) = rt.start_task.take() {
            task.abort();
        }
        if let Some(task) = rt.monitor_task.take() {
            task.abort();
        }
        if let Some(tunnel) = rt.tunnel.take() {
            drop(tunnel);
        }
        stop_loopback_locked(&mut rt);
        rt.generation = rt.generation.wrapping_add(1);
        let generation = rt.generation;
        rt.phase = Phase::Connecting;
        rt.last_error = None;
        rt.url = None;
        rt.target = None;
        rt.connected_at = None;
        rt.connections = 0;
        let manager = Arc::clone(self);
        rt.start_task = Some(tokio::spawn(async move {
            manager.run_start(generation).await;
        }));
        drop(rt);
        Ok(self.status())
    }

    /// Validate configuration, persist `enabled=true`, ensure a route label and start the
    /// tunnel in the background. Returns quickly; poll `status()` for connection progress.
    pub async fn enable(self: &Arc<Self>) -> Result<TunnelStatusResponse, String> {
        let settings = self.settings.clone();
        let profile = settings.profile.trim();
        if !valid_profile(profile) {
            return Err(
                "некорректный профиль OpenTunnel: нужны строчные латинские буквы, цифры и дефис"
                    .into(),
            );
        }
        if let Some(api) = settings
            .api
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let url = reqwest::Url::parse(api)
                .map_err(|e| format!("некорректный OpenTunnel API URL: {e}"))?;
            if !matches!(url.scheme(), "https" | "http") {
                return Err("OpenTunnel API URL должен начинаться с https:// или http://".into());
            }
        }
        if let Some(ca) = settings
            .ca_cert
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
            && !ca.is_file()
        {
            return Err(format!(
                "файл CA для OpenTunnel не найден: {}",
                ca.display()
            ));
        }
        {
            let mut persisted = self.persisted.lock();
            let route = if let Some(custom) = settings
                .route_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !valid_route_name(custom) {
                    return Err(
                        "некорректное имя маршрута OpenTunnel: нужны строчные латинские буквы, цифры и дефис"
                            .into(),
                    );
                }
                custom.to_string()
            } else if let Some(existing) = persisted.route.clone().filter(|r| valid_route_name(r)) {
                existing
            } else {
                hex::encode(crate::crypto::random_bytes(8))
            };
            let next = PersistedState {
                enabled: true,
                route: Some(route),
            };
            self.save_state(&next)?;
            *persisted = next;
        }
        self.spawn_start()
    }

    /// Stop the tunnel, close the dynamic loopback listener and persist `enabled=false`.
    /// The OpenTunnel identity is kept so re-enabling restores the same URL.
    pub async fn disable(&self) -> Result<TunnelStatusResponse, String> {
        {
            let mut persisted = self.persisted.lock();
            let next = PersistedState {
                enabled: false,
                route: persisted.route.clone(),
            };
            self.save_state(&next)?;
            *persisted = next;
        }
        let tunnel = {
            let mut rt = self.runtime.lock();
            rt.generation = rt.generation.wrapping_add(1);
            if let Some(task) = rt.start_task.take() {
                task.abort();
            }
            if let Some(task) = rt.monitor_task.take() {
                task.abort();
            }
            stop_loopback_locked(&mut rt);
            let tunnel = rt.tunnel.take();
            rt.phase = Phase::Disabled;
            rt.url = None;
            rt.target = None;
            rt.last_error = None;
            rt.connected_at = None;
            rt.connections = 0;
            tunnel
        };
        if let Some(tunnel) = tunnel {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), tunnel.close()).await;
            });
        }
        Ok(self.status())
    }

    /// Best-effort auto-start after an agent restart if remote access was left enabled.
    pub fn resume_if_enabled(self: &Arc<Self>) {
        if !self.persisted.lock().enabled {
            return;
        }
        let _ = self.spawn_start();
    }

    /// Stop background work on agent shutdown without changing the persisted preference.
    pub async fn shutdown(&self) {
        let tunnel = {
            let mut rt = self.runtime.lock();
            rt.generation = rt.generation.wrapping_add(1);
            if let Some(task) = rt.start_task.take() {
                task.abort();
            }
            if let Some(task) = rt.monitor_task.take() {
                task.abort();
            }
            stop_loopback_locked(&mut rt);
            let tunnel = rt.tunnel.take();
            rt.phase = Phase::Disabled;
            rt.url = None;
            rt.target = None;
            rt.connections = 0;
            tunnel
        };
        if let Some(tunnel) = tunnel {
            let _ = tokio::time::timeout(Duration::from_secs(3), tunnel.close()).await;
        }
    }

    pub fn status(&self) -> TunnelStatusResponse {
        let enabled = self.persisted.lock().enabled;
        let mut rt = self.runtime.lock();
        if let Some(tunnel) = &rt.tunnel {
            let status = tunnel.status();
            apply_status(&mut rt, &status);
        }
        let phase = if !enabled && rt.phase == Phase::Error {
            Phase::Disabled
        } else {
            rt.phase
        };
        TunnelStatusResponse {
            enabled,
            phase: phase.as_str().into(),
            url: rt.url.clone(),
            target: rt.target.clone(),
            last_error: rt.last_error.clone(),
            connected_at: rt.connected_at,
            connections: rt.connections,
        }
    }

    async fn ensure_loopback(&self) -> Result<SocketAddr, String> {
        if let Some(addr) = *self.configured_loopback.lock() {
            return Ok(addr);
        }
        {
            let rt = self.runtime.lock();
            if let Some(addr) = rt.loopback_addr
                && rt
                    .loopback_task
                    .as_ref()
                    .is_some_and(|task| !task.is_finished())
            {
                return Ok(addr);
            }
        }
        let router = self
            .router
            .lock()
            .clone()
            .ok_or_else(|| "HTTP-роутер агента ещё не готов".to_string())?;
        let preferred = format!("127.0.0.1:{DEFAULT_LOOPBACK_PORT}");
        let listener = match tokio::net::TcpListener::bind(&preferred).await {
            Ok(listener) => listener,
            Err(_) => tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("не удалось открыть loopback-listener для OpenTunnel: {e}"))?,
        };
        let addr = listener
            .local_addr()
            .map_err(|e| format!("не удалось определить адрес loopback-listener: {e}"))?;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
        });
        let mut rt = self.runtime.lock();
        stop_loopback_locked(&mut rt);
        rt.loopback_addr = Some(addr);
        rt.loopback_task = Some(task);
        rt.loopback_shutdown = Some(tx);
        Ok(addr)
    }

    fn set_error(&self, generation: u64, message: String) {
        let mut rt = self.runtime.lock();
        if rt.generation != generation {
            return;
        }
        rt.tunnel = None;
        if let Some(task) = rt.monitor_task.take() {
            task.abort();
        }
        stop_loopback_locked(&mut rt);
        rt.phase = Phase::Error;
        rt.connections = 0;
        rt.target = None;
        rt.url = None;
        rt.last_error = Some(message);
    }

    async fn run_start(self: Arc<Self>, generation: u64) {
        if let Err(message) = self.start_inner(generation).await {
            self.set_error(generation, message);
        }
    }

    async fn start_inner(self: &Arc<Self>, generation: u64) -> Result<(), String> {
        let target = self.ensure_loopback().await?;
        if !self.current_generation(generation) {
            return Ok(());
        }
        let target_text = target.to_string();
        let profile = self.settings.profile.trim().to_string();
        let route = self
            .persisted
            .lock()
            .route
            .clone()
            .ok_or_else(|| "маршрут OpenTunnel не создан".to_string())?;
        let api = match self
            .settings
            .api
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                reqwest::Url::parse(raw)
                    .map_err(|e| format!("некорректный OpenTunnel API URL: {e}"))?,
            ),
            None => None,
        };
        let options = opentunnel::ClientOptions {
            api,
            storage: Some(self.storage()),
            ca_cert: self
                .settings
                .ca_cert
                .clone()
                .filter(|p| !p.as_os_str().is_empty()),
        };
        let client = opentunnel::Client::new(options);
        let identity = client
            .ensure(&profile)
            .await
            .map_err(|e| format!("OpenTunnel: {e}"))?;
        if !self.current_generation(generation) {
            return Ok(());
        }
        let mut routes = opentunnel::Routes::new();
        let route_value = opentunnel::Route::new(target_text.clone());
        route_value
            .validate(&route)
            .map_err(|e| format!("OpenTunnel: {e}"))?;
        routes.insert(route.clone(), route_value);
        let tunnel = client
            .connect(&profile, routes)
            .map_err(|e| format!("OpenTunnel: {e}"))?;
        let watch = tunnel.status_watch();
        let ready = tunnel.ready();
        let url = format!("https://{route}.{}", identity.hostname);
        {
            let mut rt = self.runtime.lock();
            if rt.generation != generation {
                return Ok(());
            }
            rt.tunnel = Some(tunnel);
            rt.url = Some(url);
            rt.target = Some(target_text);
            rt.phase = Phase::Connecting;
            if let Some(task) = rt.monitor_task.take() {
                task.abort();
            }
            let manager = Arc::clone(self);
            let monitor = tokio::spawn(async move {
                manager.monitor(generation, watch).await;
            });
            rt.monitor_task = Some(monitor);
        }
        match tokio::time::timeout(READY_TIMEOUT, ready).await {
            Ok(Ok(())) => {
                let mut rt = self.runtime.lock();
                if rt.generation == generation {
                    rt.phase = Phase::Connected;
                    rt.connected_at.get_or_insert_with(trihelm_protocol::now_ms);
                    rt.last_error = None;
                }
                Ok(())
            }
            Ok(Err(e)) => Err(format!("OpenTunnel: {e}")),
            Err(_) => Err(
                "OpenTunnel не подключился за 30 секунд (сертификат ещё выпускается? повторите позже)"
                    .into(),
            ),
        }
    }

    async fn monitor(
        self: Arc<Self>,
        generation: u64,
        mut watch: tokio::sync::watch::Receiver<opentunnel::Status>,
    ) {
        loop {
            if watch.changed().await.is_err() {
                break;
            }
            let status = watch.borrow_and_update().clone();
            let mut rt = self.runtime.lock();
            if rt.generation != generation {
                return;
            }
            if rt.phase != Phase::Disabled {
                apply_status(&mut rt, &status);
            }
        }
        let mut rt = self.runtime.lock();
        if rt.generation == generation && rt.phase != Phase::Disabled {
            rt.phase = Phase::Error;
            if rt.last_error.is_none() {
                rt.last_error = Some("туннель остановлен".into());
            }
            rt.connections = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_invalid_settings_before_persisting() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            data_dir: dir.path().join("data"),
            opentunnel: OpenTunnelSettings {
                profile: "BAD Profile".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let manager = OpenTunnelManager::new(&cfg);
        let err = manager.enable().await.unwrap_err();
        assert!(err.contains("профиль"), "{err}");
        assert!(!manager.status().enabled);

        let cfg = AppConfig {
            data_dir: dir.path().join("data2"),
            opentunnel: OpenTunnelSettings {
                route_name: Some("bad route".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let manager = OpenTunnelManager::new(&cfg);
        let err = manager.enable().await.unwrap_err();
        assert!(err.contains("маршрута"), "{err}");

        let cfg = AppConfig {
            data_dir: dir.path().join("data3"),
            opentunnel: OpenTunnelSettings {
                api: Some("ftp://example.test".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let manager = OpenTunnelManager::new(&cfg);
        let err = manager.enable().await.unwrap_err();
        assert!(err.contains("API URL"), "{err}");
    }

    #[tokio::test]
    async fn disable_persists_state_and_route_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let cfg = AppConfig {
            data_dir: data.clone(),
            ..Default::default()
        };
        let manager = OpenTunnelManager::new(&cfg);
        // Pre-seed persisted state to verify loading and disable persistence without network.
        std::fs::create_dir_all(data.join("opentunnel")).unwrap();
        let state = PersistedState {
            enabled: true,
            route: Some("a1b2c3d4e5f60718".into()),
        };
        manager.save_state(&state).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(data.join("opentunnel/state.json"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let manager = OpenTunnelManager::new(&cfg);
        let status = manager.status();
        assert!(status.enabled);
        assert_eq!(status.phase, "disabled");
        let disabled = manager.disable().await.unwrap();
        assert!(!disabled.enabled);
        assert_eq!(disabled.phase, "disabled");
        let reloaded = OpenTunnelManager::new(&cfg);
        assert!(!reloaded.status().enabled);
    }

    #[tokio::test]
    async fn dynamic_loopback_listener_serves_router_and_stops() {
        use axum::{Router, routing::get};
        let dir = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            data_dir: dir.path().join("data"),
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let manager = OpenTunnelManager::new(&cfg);
        manager.set_router(Router::new().route("/ping", get(|| async { "pong" })));
        let addr = manager.ensure_loopback().await.unwrap();
        assert!(addr.ip().is_loopback());
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        assert!(text.ends_with("pong"), "{text}");
        {
            let mut rt = manager.runtime.lock();
            stop_loopback_locked(&mut rt);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if tokio::net::TcpStream::connect(addr).await.is_err() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "dynamic loopback listener did not stop"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn dynamic_loopback_listener_provides_connect_info() {
        use axum::extract::ConnectInfo;
        use axum::{Router, routing::get};
        let dir = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            data_dir: dir.path().join("data"),
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let manager = OpenTunnelManager::new(&cfg);
        manager.set_router(Router::new().route(
            "/whoami",
            get(|ConnectInfo(addr): ConnectInfo<SocketAddr>| async move { addr.to_string() }),
        ));
        let addr = manager.ensure_loopback().await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        assert!(head.starts_with("HTTP/1.1 200"), "{text}");
        assert!(body.starts_with("127.0.0.1:"), "{body}");
        {
            let mut rt = manager.runtime.lock();
            stop_loopback_locked(&mut rt);
        }
    }
}
