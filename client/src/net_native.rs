//! Background network worker: owns the tokio runtime, Session, RpcClient and TerminalClient.
//! UI sends [`NetCmd`] and receives [`NetEvent`] via a channel + Rune waker.

#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

#[cfg(not(target_arch = "wasm32"))]
use base64::Engine as _;

use crate::net_types::*;
#[cfg(target_arch = "wasm32")]
use crate::trihelm_client_core::store::default_store;
#[cfg(target_arch = "wasm32")]
use crate::trihelm_client_core::terminal::TermEvent;
#[cfg(target_arch = "wasm32")]
use crate::trihelm_client_core::{
    self, ApiClient, ClientError, RpcClient, Session, TerminalClient,
};
use rune::Waker;
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
#[cfg(not(target_arch = "wasm32"))]
use trihelm_client_core::store::default_store;
#[cfg(not(target_arch = "wasm32"))]
use trihelm_client_core::terminal::TermEvent;
#[cfg(not(target_arch = "wasm32"))]
use trihelm_client_core::updater::{check_and_download, stage_update};
#[cfg(not(target_arch = "wasm32"))]
use trihelm_client_core::{ApiClient, ClientError, RpcClient, Session, TerminalClient};
use trihelm_protocol::*;

type TermSlot = Arc<parking_lot::Mutex<Option<Arc<TerminalClient>>>>;

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::spawn_local;

#[cfg(not(target_arch = "wasm32"))]
fn spawn_task<F>(fut: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(fut);
}

#[cfg(target_arch = "wasm32")]
fn spawn_task<F>(fut: F)
where
    F: std::future::Future<Output = ()> + 'static,
{
    spawn_local(fut);
}

#[cfg(target_arch = "wasm32")]
struct Stopwatch(f64);

#[cfg(target_arch = "wasm32")]
impl Stopwatch {
    fn start() -> Self {
        Self(js_sys::Date::now())
    }
    fn ms(&self) -> f32 {
        (js_sys::Date::now() - self.0).max(0.0) as f32
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct Stopwatch(Instant);

#[cfg(not(target_arch = "wasm32"))]
impl Stopwatch {
    fn start() -> Self {
        Self(Instant::now())
    }
    fn ms(&self) -> f32 {
        self.0.elapsed().as_secs_f32() * 1000.0
    }
}

/// Public key (hex, Ed25519) that signs client update manifests.
pub use trihelm_protocol::UPDATE_PUBLIC_KEY;

/// Methods that always run on the hub itself even when a remote node is selected for
/// host management (fleet control, core handshake and the hub security audit log).
fn is_hub_local_method(method: &str) -> bool {
    method.starts_with("fleet.")
        || method.starts_with("core.")
        || method.starts_with("notify.")
        || method.starts_with("users.")
        || method.starts_with("teams.")
        || method == "audit.list"
}

#[cfg(not(target_arch = "wasm32"))]
const FS_TRANSFER_CHUNK: usize = 32 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const FS_UPLOAD_MAX: u64 = 512 * 1024 * 1024;

/// Pick a non-clobbering local path in the download directory (`TRIHELM_DOWNLOAD_DIR`,
/// `~/Downloads` when present, otherwise home) and create it exclusively.
#[cfg(not(target_arch = "wasm32"))]
fn open_download_target(remote_path: &str) -> Result<(PathBuf, std::fs::File), String> {
    let dir = if let Some(custom) = std::env::var_os("TRIHELM_DOWNLOAD_DIR") {
        PathBuf::from(custom)
    } else {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        match home {
            Some(home) if home.join("Downloads").is_dir() => home.join("Downloads"),
            Some(home) => home,
            None => std::env::current_dir().map_err(|e| e.to_string())?,
        }
    };
    open_download_target_in(&dir, remote_path)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
fn download_target_test_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trihelm-dl-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[cfg(not(target_arch = "wasm32"))]
fn open_download_target_in(
    dir: &std::path::Path,
    remote_path: &str,
) -> Result<(PathBuf, std::fs::File), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("Не удалось создать каталог загрузок: {e}"))?;
    let raw = remote_path
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .unwrap_or("download");
    let name: String = raw
        .chars()
        .filter(|c| *c != '/' && *c != '\\' && !c.is_control())
        .collect();
    let name = if name.is_empty() || name == "." || name == ".." {
        "download".to_string()
    } else {
        name
    };
    let (stem, ext) = match name.rfind('.') {
        Some(idx) if idx > 0 => (&name[..idx], &name[idx..]),
        _ => (name.as_str(), ""),
    };
    for n in 1..=10_000u32 {
        let file_name = if n == 1 {
            name.clone()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let candidate = dir.join(file_name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => return Ok((candidate, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Не удалось создать файл: {e}")),
        }
    }
    Err("Не удалось подобрать свободное имя для скачанного файла".into())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod download_target_tests {
    use super::*;

    #[test]
    fn picks_unique_local_names_and_sanitizes_paths() {
        let dir = download_target_test_dir();
        let (first, _f1) = open_download_target_in(&dir, "/home/admin/report.pdf").unwrap();
        assert_eq!(first.file_name().unwrap(), "report.pdf");
        let (second, _f2) = open_download_target_in(&dir, "/home/admin/report.pdf").unwrap();
        assert_eq!(second.file_name().unwrap(), "report (2).pdf");
        let (third, _f3) = open_download_target_in(&dir, "/home/admin/..").unwrap();
        assert_eq!(third.file_name().unwrap(), "download");
        let (weird, _f4) =
            open_download_target_in(&dir, "/home/admin/bad\u{0007}name.bin").unwrap();
        assert_eq!(weird.file_name().unwrap(), "badname.bin");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

pub fn is_step_up_error(err: &ClientError) -> bool {
    match err {
        ClientError::Rpc(e) => e.code == STEP_UP_REQUIRED_CODE,
        ClientError::Api { error, .. } => error.code == "step_up_required",
        _ => false,
    }
}

/// Decide whether a failed RPC should open the step-up dialog or simply report an error.
/// When `allow_step_up` is false (replay after a successful step-up), never loop back to 1003.
pub fn step_up_outcome(
    action: PendingAction,
    err: &ClientError,
    allow_step_up: bool,
) -> FailureOutcome {
    if allow_step_up && is_step_up_error(err) {
        FailureOutcome::StepUp(action)
    } else {
        FailureOutcome::Error(err.message())
    }
}

/// Decide how a failed process signal call is reported. Replay after step-up passes
/// `allow_step_up = false` so another 1003 never loops back to the step-up dialog.
fn signal_failure(
    pid: u32,
    start_time: u64,
    signal: String,
    err: &ClientError,
    allow_step_up: bool,
) -> FailureOutcome {
    step_up_outcome(
        PendingAction::Signal {
            pid,
            start_time,
            signal,
        },
        err,
        allow_step_up,
    )
}

#[derive(Clone)]
struct Emitter {
    tx: std::sync::mpsc::Sender<NetEvent>,
    waker: Waker,
}

impl Emitter {
    fn send(&self, ev: NetEvent) {
        let _ = self.tx.send(ev);
        (self.waker)();
    }

    fn toast(&self, kind: ToastKind, text: impl Into<String>) {
        self.send(NetEvent::Toast {
            text: text.into(),
            kind,
        });
    }
}

/// Start the background worker. Returns the command sender, terminal input fast-path sender
/// and event receiver.
#[cfg(not(target_arch = "wasm32"))]
pub fn spawn(waker: Waker, data_dir: PathBuf) -> NetHandle {
    let (cmd_tx, cmd_rx) = unbounded_channel();
    let worker_tx = cmd_tx.clone();
    let (term_input_tx, mut term_input_rx) = unbounded_channel::<Vec<u8>>();
    let (evt_tx, evt_rx) = std::sync::mpsc::channel();
    let emitter = Emitter { tx: evt_tx, waker };
    let term_slot: TermSlot = Arc::new(parking_lot::Mutex::new(None));
    let thread_slot = term_slot.clone();
    std::thread::Builder::new()
        .name("panel-net".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(2)
                .thread_name("panel-net-rt")
                .build()
                .expect("tokio runtime");
            rt.block_on(async move {
                let input_slot = thread_slot.clone();
                spawn_task(async move {
                    while let Some(data) = term_input_rx.recv().await {
                        let current = input_slot.lock().clone();
                        if let Some(term) = current {
                            let _ = term.send_input(data);
                        }
                    }
                });
                worker(cmd_rx, worker_tx, emitter, data_dir, thread_slot).await;
            });
        })
        .expect("spawn panel-net thread");
    NetHandle {
        cmd_tx,
        term_input_tx,
        rx: evt_rx,
    }
}

#[cfg(target_arch = "wasm32")]
pub fn spawn(waker: Waker, data_dir: PathBuf) -> NetHandle {
    let (cmd_tx, cmd_rx) = unbounded_channel();
    let worker_tx = cmd_tx.clone();
    let (term_input_tx, mut term_input_rx) = unbounded_channel::<Vec<u8>>();
    let (evt_tx, evt_rx) = std::sync::mpsc::channel();
    let emitter = Emitter { tx: evt_tx, waker };
    let term_slot: TermSlot = Arc::new(parking_lot::Mutex::new(None));
    let input_slot = term_slot.clone();
    spawn_local(async move {
        spawn_local(async move {
            while let Some(data) = term_input_rx.recv().await {
                let current = input_slot.lock().clone();
                if let Some(term) = current {
                    let _ = term.send_input(data);
                }
            }
        });
        worker(cmd_rx, worker_tx, emitter, data_dir, term_slot).await;
    });
    NetHandle {
        cmd_tx,
        term_input_tx,
        rx: evt_rx,
    }
}

struct PendingLogin {
    api: Arc<ApiClient>,
    mfa_ticket: String,
    profile: String,
}

struct Worker {
    emitter: Emitter,
    data_dir: PathBuf,
    cmd_tx: UnboundedSender<NetCmd>,
    session: Option<Arc<Session>>,
    rpc: Option<Arc<RpcClient>>,
    term: Option<Arc<TerminalClient>>,
    term_slot: TermSlot,
    pending_login: Option<PendingLogin>,
    profile: String,
    term_gen: u64,
    session_gen: u64,
    /// Remote fleet node selected for host management (`None` = local hub).
    active_node: Option<String>,
    node_gen: u64,
    node_poll_count: u64,
}

async fn worker(
    mut cmd_rx: UnboundedReceiver<NetCmd>,
    cmd_tx: UnboundedSender<NetCmd>,
    emitter: Emitter,
    data_dir: PathBuf,
    term_slot: TermSlot,
) {
    let mut w = Worker {
        emitter,
        data_dir,
        cmd_tx,
        session: None,
        rpc: None,
        term: None,
        term_slot,
        pending_login: None,
        profile: "default".into(),
        term_gen: 0,
        session_gen: 0,
        active_node: None,
        node_gen: 0,
        node_poll_count: 0,
    };
    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            NetCmd::Restore {
                base_url,
                pin,
                profile,
            } => w.restore(base_url, pin, profile).await,
            NetCmd::SwitchProfile {
                profile,
                base_url,
                pin,
            } => w.switch_profile(profile, base_url, pin).await,
            NetCmd::ProfileDelete { profile } => {
                let store = default_store(&w.data_dir);
                if let Err(e) = store.clear(&profile) {
                    w.emitter.toast(
                        ToastKind::Error,
                        format!("Не удалось удалить профиль: {}", e.message()),
                    );
                }
            }
            NetCmd::BeginLogin {
                base_url,
                pin,
                password,
                profile,
            } => w.begin_login(base_url, pin, password, profile).await,
            NetCmd::CompleteLogin {
                method,
                code,
                device_name,
            } => w.complete_login(method, code, device_name).await,
            NetCmd::CheckServer { base_url, pin } => {
                let base_url = match trihelm_client_core::normalize_base_url(&base_url) {
                    Ok(u) => u,
                    Err(e) => {
                        w.emitter.send(NetEvent::LoginFailed(e));
                        continue;
                    }
                };
                let api = match ApiClient::new(&base_url, &pin) {
                    Ok(a) => a,
                    Err(e) => {
                        w.emitter.send(NetEvent::LoginFailed(e.message()));
                        continue;
                    }
                };
                match api.info().await {
                    Ok(info) => {
                        w.emitter.send(NetEvent::ServerInfo(info));
                        w.emitter.send(NetEvent::ServerChecked {
                            base_url,
                            pin: pin.trim().to_lowercase(),
                        })
                    }
                    Err(e) => w.emitter.send(NetEvent::LoginFailed(e.message())),
                }
            }
            NetCmd::FetchInfo => {
                let base_url = match &w.session {
                    Some(_) => continue,
                    None => {
                        #[cfg(target_arch = "wasm32")]
                        {
                            crate::net::web_origin()
                        }
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            String::new()
                        }
                    }
                };
                if base_url.is_empty() {
                    continue;
                }
                let api = match ApiClient::new(&base_url, "") {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                if let Ok(info) = api.info().await {
                    w.emitter.send(NetEvent::ServerInfo(info));
                }
            }
            NetCmd::Logout => w.logout().await,
            NetCmd::RemoteRevoked { generation } => {
                if generation == w.session_gen && w.session.is_some() {
                    w.remote_revoked().await;
                }
            }
            NetCmd::RefreshSnapshot => {
                if w.rpc.is_some() {
                    match w.call_result("monitor.snapshot.get", Value::Null).await {
                        Ok(v) => {
                            if let Ok(s) = serde_json::from_value::<MonitorSnapshot>(v) {
                                w.emitter.send(NetEvent::Snapshot(s));
                            }
                        }
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::RefreshProcesses {
                sort,
                limit,
                filter,
            } => {
                if w.rpc.is_some() {
                    match w
                        .call_result(
                            "monitor.processes.list",
                            json!({"sort": sort, "limit": limit, "filter": filter}),
                        )
                        .await
                    {
                        Ok(v) => {
                            if let Ok(p) = serde_json::from_value::<ProcessesResponse>(v) {
                                w.emitter.send(NetEvent::Processes(p));
                            }
                        }
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::History { range } => {
                if w.rpc.is_some() {
                    match w
                        .call_result(
                            "monitor.history.get",
                            json!({"range": range, "metrics": []}),
                        )
                        .await
                    {
                        Ok(v) => match serde_json::from_value::<HistoryResponse>(v) {
                            Ok(h) => w.emitter.send(NetEvent::History(h)),
                            Err(e) => w.emitter.send(NetEvent::HistoryFailed {
                                range,
                                message: format!("Некорректный ответ: {e}"),
                            }),
                        },
                        Err(e) => w.emitter.send(NetEvent::HistoryFailed {
                            range,
                            message: e.message(),
                        }),
                    }
                } else {
                    w.emitter.send(NetEvent::HistoryFailed {
                        range,
                        message: "Нет подключения к серверу".into(),
                    });
                }
            }
            NetCmd::RefreshAlerts => {
                if w.rpc.is_some() {
                    match w.call_result("monitor.alerts.list", Value::Null).await {
                        Ok(v) => {
                            if let Ok(a) = serde_json::from_value::<AlertsResponse>(v) {
                                w.emitter.send(NetEvent::Alerts(a));
                            }
                        }
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::RefreshDevices => {
                if let Some(session) = &w.session {
                    match session.devices().await {
                        Ok(d) => w.emitter.send(NetEvent::Devices(d)),
                        Err(e) => w.emitter.send(NetEvent::DevicesFailed(e.message())),
                    }
                } else {
                    w.emitter
                        .send(NetEvent::DevicesFailed("Нет подключения к серверу".into()));
                }
            }
            NetCmd::RefreshAudit => w.refresh_audit().await,
            NetCmd::Signal {
                pid,
                start_time,
                signal,
            } => w.signal(pid, start_time, signal, true).await,
            NetCmd::StepUpAnd {
                action,
                code,
                method,
            } => w.step_up_and(action, code, method).await,
            NetCmd::PairStart => {
                if let Some(session) = &w.session {
                    match session.pair_start().await {
                        Ok(p) => w.emitter.send(NetEvent::PairCode {
                            code: p.code,
                            expires_in: p.expires_in,
                        }),
                        Err(e) if e.is_step_up_required() => w
                            .emitter
                            .send(NetEvent::StepUpRequired(PendingAction::PairStart)),
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::RevokeDevice { id } => {
                if let Some(session) = &w.session {
                    match session.revoke_device(&id).await {
                        Ok(true) => {
                            w.emitter.toast(ToastKind::Success, "Устройство отозвано");
                            w.emitter.send(NetEvent::PairCodeCleared);
                            if let Ok(d) = session.devices().await {
                                w.emitter.send(NetEvent::Devices(d));
                            }
                        }
                        Ok(false) => w.emitter.toast(ToastKind::Info, "Устройство уже отозвано"),
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::ChangePassword {
                current,
                new_password,
            } => {
                if let Some(session) = &w.session {
                    match session.change_password(&current, &new_password).await {
                        Ok(()) => {
                            w.emitter.send(NetEvent::PasswordChanged);
                            w.emitter.toast(
                                ToastKind::Success,
                                "Пароль изменён; другие устройства отозваны",
                            );
                            if let Ok(d) = session.devices().await {
                                w.emitter.send(NetEvent::Devices(d));
                            }
                        }
                        Err(e) => {
                            let message = e.message();
                            w.emitter.send(NetEvent::ChangePasswordFailed(message));
                        }
                    }
                }
            }
            NetCmd::RegenerateRecovery => {
                if let Some(session) = &w.session {
                    match session.regenerate_recovery_codes().await {
                        Ok(codes) => w.emitter.send(NetEvent::RecoveryCodes(codes)),
                        Err(e) if e.is_step_up_required() => w
                            .emitter
                            .send(NetEvent::StepUpRequired(PendingAction::RegenerateRecovery)),
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::PairComplete {
                base_url,
                pin,
                code,
                device_name,
                profile,
            } => {
                let base_url = match trihelm_client_core::normalize_base_url(&base_url) {
                    Ok(u) => u,
                    Err(e) => {
                        w.emitter.send(NetEvent::LoginFailed(e));
                        continue;
                    }
                };
                let api = match ApiClient::new(&base_url, &pin) {
                    Ok(a) => Arc::new(a),
                    Err(e) => {
                        w.emitter.send(NetEvent::LoginFailed(format!(
                            "Проверьте отпечаток: {}",
                            e.message()
                        )));
                        continue;
                    }
                };
                let store = default_store(&w.data_dir);
                let name = if device_name.trim().is_empty() {
                    trihelm_client_core::default_device_name()
                } else {
                    device_name.trim().to_string()
                };
                match Session::pair_with_code(api, &profile, store, &code, &name).await {
                    Ok(session) => match w.after_login(session, false).await {
                        Ok(()) => {}
                        Err(e) => w.emitter.send(NetEvent::LoginFailed(e)),
                    },
                    Err(e) => w.emitter.send(NetEvent::LoginFailed(e.message())),
                }
            }
            NetCmd::ReenrollTotp { code, method } => {
                if let Some(session) = &w.session {
                    match session.reenroll_totp(method, &code).await {
                        Ok(r) => w.emitter.send(NetEvent::TotpReenrolled {
                            otpauth_uri: r.otpauth_uri,
                            secret: r.totp_secret_base32,
                        }),
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::TerminalCreate {
                cols,
                rows,
                ssh_profile,
            } => {
                if w.rpc.is_some() {
                    let params = terminal_create_params(cols, rows, ssh_profile.as_deref());
                    match w.call_result("terminal.sessions.create", params).await {
                        Ok(v) => match serde_json::from_value::<TerminalCreateResponse>(v) {
                            Ok(resp) => w.emitter.send(NetEvent::TerminalCreated(resp)),
                            Err(e) => w
                                .emitter
                                .toast(ToastKind::Error, format!("Некорректный ответ: {e}")),
                        },
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::TerminalList => {
                if w.rpc.is_some() {
                    match w.call_result("terminal.sessions.list", Value::Null).await {
                        Ok(v) => {
                            if let Ok(list) = serde_json::from_value::<TerminalListResponse>(v) {
                                w.emitter.send(NetEvent::TerminalList(list));
                            }
                        }
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::TerminalConnect { session_id } => w.terminal_connect(session_id).await,
            NetCmd::TerminalInput(data) => {
                if let Some(t) = &w.term {
                    t.send_input(data);
                }
            }
            NetCmd::TerminalResize { cols, rows } => {
                if let Some(t) = &w.term {
                    t.resize(cols, rows);
                }
            }
            NetCmd::TerminalKill { session_id } => {
                if w.rpc.is_some() {
                    match w
                        .call_result("terminal.sessions.close", json!({"session_id": session_id}))
                        .await
                    {
                        Ok(_) => {
                            w.emitter.send(NetEvent::TerminalRemoved {
                                session_id: session_id.clone(),
                            });
                            w.emitter.toast(ToastKind::Info, "Сессия терминала закрыта");
                        }
                        Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                    }
                }
            }
            NetCmd::TerminalProfilesList => w.refresh_profiles().await,
            NetCmd::TerminalProfileCreate {
                name,
                host,
                port,
                user,
                key_path,
            } => {
                if w.rpc.is_some() {
                    let params =
                        ssh_profile_create_params(&name, &host, port, &user, key_path.as_deref());
                    match w.call_result("terminal.profiles.create", params).await {
                        Ok(v) => match serde_json::from_value::<SshProfile>(v) {
                            Ok(profile) => {
                                w.emitter
                                    .toast(ToastKind::Success, profile_saved_toast(&profile.name));
                                w.emitter.send(NetEvent::TerminalProfileCreated(profile));
                                w.refresh_profiles().await;
                            }
                            Err(e) => {
                                let message = format!("Некорректный ответ: {e}");
                                w.emitter
                                    .send(NetEvent::TerminalProfileCreateFailed(message));
                            }
                        },
                        Err(e) => {
                            w.emitter
                                .send(NetEvent::TerminalProfileCreateFailed(e.message()));
                        }
                    }
                } else {
                    w.emitter.send(NetEvent::TerminalProfileCreateFailed(
                        "Нет подключения к серверу".into(),
                    ));
                }
            }
            NetCmd::TerminalProfileDelete { id } => {
                if w.rpc.is_some() {
                    match w
                        .call_result("terminal.profiles.delete", json!({"id": id}))
                        .await
                    {
                        Ok(v) => match serde_json::from_value::<SshProfileDeleteResponse>(v) {
                            Ok(resp) if resp.deleted => {
                                w.emitter.toast(ToastKind::Info, "Профиль SSH удалён");
                            }
                            Ok(_) => {
                                w.emitter.toast(ToastKind::Error, "Профиль SSH не найден");
                            }
                            Err(e) => w
                                .emitter
                                .toast(ToastKind::Error, format!("Некорректный ответ: {e}")),
                        },
                        Err(e) => {
                            w.emitter
                                .send(NetEvent::TerminalProfileDeleteFailed(e.message()));
                        }
                    }
                    w.refresh_profiles().await;
                } else {
                    w.emitter.send(NetEvent::TerminalProfileDeleteFailed(
                        "Нет подключения к серверу".into(),
                    ));
                }
            }
            NetCmd::CheckConnection => {
                if let Some(session) = &w.session {
                    let started = Stopwatch::start();
                    match session.info().await {
                        Ok(info) => {
                            let ms = started.ms();
                            w.emitter.send(NetEvent::Ping { ms: Some(ms) });
                            w.emitter.toast(
                                ToastKind::Success,
                                format!("Соединение в порядке: {} {}", info.name, info.version),
                            );
                        }
                        Err(e) => {
                            w.emitter.send(NetEvent::Ping { ms: None });
                            w.emitter.toast(ToastKind::Error, e.message());
                        }
                    }
                }
            }
            NetCmd::Ping => w.ping().await,
            NetCmd::DockerList => w.refresh_docker_containers().await,
            NetCmd::DockerAction { id, action } => {
                match w
                    .call_result(
                        "docker.container.action",
                        json!({"id": id, "action": action}),
                    )
                    .await
                {
                    Ok(v) => {
                        let msg = serde_json::from_value::<OpsActionResponse>(v)
                            .map(|r| r.message)
                            .unwrap_or_else(|_| "Готово".into());
                        w.emitter.toast(ToastKind::Success, msg);
                    }
                    Err(e) => w.emitter.toast(ToastKind::Error, e.message()),
                }
                w.refresh_docker_containers().await;
            }
            NetCmd::DockerGet { id } => {
                match w
                    .call_result("docker.container.get", json!({"id": id}))
                    .await
                {
                    Ok(v) => match serde_json::from_value::<ContainerDetail>(v) {
                        Ok(detail) => w.emitter.send(NetEvent::DockerDetail(detail)),
                        Err(e) => w.emitter.send(NetEvent::DockerDetailFailed(format!(
                            "Некорректный ответ: {e}"
                        ))),
                    },
                    Err(e) => w.emitter.send(NetEvent::DockerDetailFailed(e.message())),
                }
            }
            NetCmd::DockerStats { id } => {
                match w
                    .call_result("docker.container.stats", json!({"id": id}))
                    .await
                {
                    Ok(v) => match serde_json::from_value::<ContainerStats>(v) {
                        Ok(stats) => w.emitter.send(NetEvent::DockerStats(stats)),
                        Err(e) => w.emitter.send(NetEvent::DockerStatsFailed(format!(
                            "Некорректный ответ: {e}"
                        ))),
                    },
                    Err(e) => w.emitter.send(NetEvent::DockerStatsFailed(e.message())),
                }
            }
            NetCmd::DockerLogs {
                id,
                tail,
                since,
                timestamps,
            } => {
                let params = docker_logs_params(&id, tail, since, timestamps);
                match w.call_result("docker.container.logs", params).await {
                    Ok(v) => match serde_json::from_value::<ContainerLogsResponse>(v) {
                        Ok(r) => w.emitter.send(NetEvent::DockerLogs { id, logs: r.logs }),
                        Err(e) => w.emitter.send(NetEvent::DockerLogsFailed(format!(
                            "Некорректный ответ: {e}"
                        ))),
                    },
                    Err(e) => w.emitter.send(NetEvent::DockerLogsFailed(e.message())),
                }
            }
            NetCmd::ComposeList => w.refresh_docker_projects().await,
            NetCmd::ComposeAction { project, action } => {
                w.compose_action(project, action, true).await;
            }
            NetCmd::NetRefresh => {
                let result = async {
                    let i = w.call_result("net.interfaces.list", Value::Null).await?;
                    let p = w.call_result("net.ports.list", Value::Null).await?;
                    let c = w.call_result("net.connections.list", Value::Null).await?;
                    let interfaces: InterfacesResponse = serde_json::from_value(i)
                        .map_err(|e| trihelm_client_core::ClientError::Protocol(e.to_string()))?;
                    let ports: PortsResponse = serde_json::from_value(p)
                        .map_err(|e| trihelm_client_core::ClientError::Protocol(e.to_string()))?;
                    let connections: ConnectionsResponse = serde_json::from_value(c)
                        .map_err(|e| trihelm_client_core::ClientError::Protocol(e.to_string()))?;
                    Ok::<_, trihelm_client_core::ClientError>((interfaces, ports, connections))
                }
                .await;
                match result {
                    Ok((interfaces, ports, connections)) => w.emitter.send(NetEvent::NetData {
                        interfaces,
                        ports,
                        connections,
                    }),
                    Err(e) => w.emitter.send(NetEvent::OpsError {
                        target: "net".into(),
                        message: e.message(),
                    }),
                }
            }
            NetCmd::NetTopology => match w.call_result("net.topology.get", Value::Null).await {
                Ok(v) => match serde_json::from_value::<TopologyResponse>(v) {
                    Ok(r) => w.emitter.send(NetEvent::NetTopology(r)),
                    Err(e) => w.emitter.send(NetEvent::OpsError {
                        target: "net-topology".into(),
                        message: e.to_string(),
                    }),
                },
                Err(e) => w.emitter.send(NetEvent::OpsError {
                    target: "net-topology".into(),
                    message: e.message(),
                }),
            },
            NetCmd::FirewallStatus => w.refresh_firewall_status().await,
            NetCmd::FirewallPreview { rules } => w.firewall_preview(rules).await,
            NetCmd::FirewallApply { rules } => w.firewall_apply(rules, true).await,
            NetCmd::FirewallConfirm { tx_id } => w.firewall_confirm(tx_id, true).await,
            NetCmd::FirewallCancel { tx_id } => w.firewall_cancel(tx_id).await,
            NetCmd::NetRoutes => match w.call_result("net.routes.list", Value::Null).await {
                Ok(v) => match serde_json::from_value::<NetRoutesResponse>(v) {
                    Ok(r) => w.emitter.send(NetEvent::NetRoutes(r)),
                    Err(e) => w.emitter.send(NetEvent::OpsError {
                        target: "net-routes".into(),
                        message: e.to_string(),
                    }),
                },
                Err(e) => w.emitter.send(NetEvent::OpsError {
                    target: "net-routes".into(),
                    message: e.message(),
                }),
            },
            NetCmd::NetPortsInventory => {
                match w.call_result("net.ports.inventory", Value::Null).await {
                    Ok(v) => match serde_json::from_value::<PortInventoryResponse>(v) {
                        Ok(r) => w.emitter.send(NetEvent::NetPortsInventory(r)),
                        Err(e) => w.emitter.send(NetEvent::OpsError {
                            target: "net-ports".into(),
                            message: e.to_string(),
                        }),
                    },
                    Err(e) => w.emitter.send(NetEvent::OpsError {
                        target: "net-ports".into(),
                        message: e.message(),
                    }),
                }
            }
            NetCmd::FsList { path, hidden } => {
                match w
                    .call_result("fs.list", json!({"path": path, "hidden": hidden}))
                    .await
                {
                    Ok(v) => match serde_json::from_value::<FsListResponse>(v) {
                        Ok(r) => w.emitter.send(NetEvent::FsListed(r)),
                        Err(e) => w.emitter.send(NetEvent::OpsError {
                            target: format!("files:{path}"),
                            message: e.to_string(),
                        }),
                    },
                    Err(e) => w.emitter.send(NetEvent::OpsError {
                        target: format!("files:{path}"),
                        message: e.message(),
                    }),
                }
            }
            NetCmd::FsRead { path } => {
                match w.call_result("fs.read", json!({"path": path})).await {
                    Ok(v) => match serde_json::from_value::<FsReadResponse>(v) {
                        Ok(r) => w.emitter.send(NetEvent::FsRead(r)),
                        Err(e) => w.emitter.send(NetEvent::FsReadFailed(e.to_string())),
                    },
                    Err(e) => w.emitter.send(NetEvent::FsReadFailed(e.message())),
                }
            }
            NetCmd::FsDelete {
                path,
                refresh_path,
                hidden,
            } => {
                let name = path
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&path)
                    .to_string();
                w.fs_delete(path, refresh_path, hidden, name, true).await;
            }
            NetCmd::FsMkdir { path, name } => w.fs_mkdir(path, name).await,
            NetCmd::FsRename { path, new_name } => w.fs_rename(path, new_name).await,
            NetCmd::FsMove {
                paths,
                dest_dir,
                on_conflict,
            } => {
                w.fs_batch("fs.move", paths, dest_dir, on_conflict, "Перенесено", true)
                    .await;
            }
            NetCmd::FsCopy {
                paths,
                dest_dir,
                on_conflict,
            } => {
                w.fs_batch("fs.copy", paths, dest_dir, on_conflict, "Скопировано", true)
                    .await;
            }
            NetCmd::FsDownload { path } => w.fs_download(path).await,
            NetCmd::FsUpload {
                local_path,
                remote_path,
                overwrite,
            } => w.fs_upload(local_path, remote_path, overwrite, true).await,
            NetCmd::TokensRefresh => w.refresh_api_tokens().await,
            NetCmd::TokenCreate { request } => w.create_api_token(request, true).await,
            NetCmd::TokenRevoke { id } => w.revoke_api_token(id).await,
            NetCmd::TunnelStatus => w.refresh_tunnel_status().await,
            NetCmd::TunnelEnable => w.tunnel_enable(true).await,
            NetCmd::TunnelDisable => w.tunnel_disable(true).await,
            NetCmd::HostUsersRefresh => w.refresh_host_users().await,
            NetCmd::HostUserCreate { request } => {
                let params = serde_json::to_value(&request).unwrap_or(Value::Null);
                w.host_users_mutation(
                    "host.users.create",
                    params,
                    PendingAction::HostUserCreate { request },
                    "Пользователь создан",
                    true,
                )
                .await;
            }
            NetCmd::HostUserUpdate { request } => {
                let params = serde_json::to_value(&request).unwrap_or(Value::Null);
                w.host_users_mutation(
                    "host.users.update",
                    params,
                    PendingAction::HostUserUpdate { request },
                    "Пользователь обновлён",
                    true,
                )
                .await;
            }
            NetCmd::HostUserDelete { request } => {
                let params = serde_json::to_value(&request).unwrap_or(Value::Null);
                w.host_users_mutation(
                    "host.users.delete",
                    params,
                    PendingAction::HostUserDelete { request },
                    "Пользователь удалён",
                    true,
                )
                .await;
            }
            NetCmd::HostGroupCreate { name } => {
                w.host_users_mutation(
                    "host.groups.create",
                    json!({"name": name}),
                    PendingAction::HostGroupCreate { name },
                    "Группа создана",
                    true,
                )
                .await;
            }
            NetCmd::HostGroupDelete { name } => {
                w.host_users_mutation(
                    "host.groups.delete",
                    json!({"name": name}),
                    PendingAction::HostGroupDelete { name },
                    "Группа удалена",
                    true,
                )
                .await;
            }
            NetCmd::BackupsRefresh => w.refresh_backups().await,
            NetCmd::BackupCreate => w.backup_create(true).await,
            NetCmd::BackupVerify { id } => w.backup_verify(id).await,
            NetCmd::BackupRestore { id } => w.backup_restore(id, true).await,
            NetCmd::PoliciesRefresh => w.refresh_policies().await,
            NetCmd::PolicyCreate { request } => w.policy_create(request).await,
            NetCmd::PolicyUpdate { request } => w.policy_update(request).await,
            NetCmd::PolicyDelete { id } => w.policy_delete(id).await,
            NetCmd::PolicyEvaluate { id } => w.policy_evaluate(id).await,
            NetCmd::PolicyRemediate { id } => w.policy_remediate(id, true).await,
            NetCmd::PluginsRefresh => w.refresh_plugins().await,
            NetCmd::PluginCall {
                plugin,
                method,
                params,
            } => w.plugin_call(plugin, method, params, true).await,
            NetCmd::ProxyRefresh => w.refresh_proxy().await,
            NetCmd::ProxyEnable => w.proxy_action(PendingAction::ProxyEnable, true).await,
            NetCmd::ProxyDisable => w.proxy_action(PendingAction::ProxyDisable, true).await,
            NetCmd::ProxyRouteSet {
                domain,
                upstream,
                tls_mode,
            } => {
                w.proxy_action(
                    PendingAction::ProxyRouteSet {
                        domain,
                        upstream,
                        tls_mode,
                    },
                    true,
                )
                .await
            }
            NetCmd::ProxyRouteDelete { domain } => {
                w.proxy_action(PendingAction::ProxyRouteDelete { domain }, true)
                    .await
            }
            NetCmd::ProxyIssue { domain } => {
                w.proxy_action(PendingAction::ProxyIssue { domain }, true)
                    .await
            }
            NetCmd::StorageRaidCreate {
                name,
                level,
                devices,
            } => {
                w.storage_action(
                    PendingAction::StorageRaidCreate {
                        name,
                        level,
                        devices,
                    },
                    true,
                )
                .await
            }
            NetCmd::StorageRaidStop { name } => {
                w.storage_action(PendingAction::StorageRaidStop { name }, true)
                    .await
            }
            NetCmd::StorageLuksFormat { device, passphrase } => {
                w.storage_action(
                    PendingAction::StorageLuksFormat { device, passphrase },
                    true,
                )
                .await
            }
            NetCmd::StorageLuksOpen {
                device,
                mapper,
                passphrase,
            } => {
                w.storage_action(
                    PendingAction::StorageLuksOpen {
                        device,
                        mapper,
                        passphrase,
                    },
                    true,
                )
                .await
            }
            NetCmd::StorageLuksClose { mapper } => {
                w.storage_action(PendingAction::StorageLuksClose { mapper }, true)
                    .await
            }
            NetCmd::FsSearch { root, query } => {
                let params = fs_search_params(&root, &query);
                match w.call_result("fs.search", params).await {
                    Ok(v) => match serde_json::from_value::<FsSearchResponse>(v) {
                        Ok(response) => w.emitter.send(NetEvent::FsSearchResults {
                            root,
                            query,
                            response,
                        }),
                        Err(e) => w.emitter.send(NetEvent::FsSearchFailed {
                            root,
                            query,
                            message: format!("Некорректный ответ: {e}"),
                        }),
                    },
                    Err(e) => w.emitter.send(NetEvent::FsSearchFailed {
                        root,
                        query,
                        message: e.message(),
                    }),
                }
            }
            NetCmd::TrashList => w.refresh_trash().await,
            NetCmd::TrashRestore { id } => w.trash_restore(id).await,
            NetCmd::TrashDelete { id, name } => w.trash_delete(id, name, true).await,
            NetCmd::TrashEmpty => w.trash_empty(true).await,
            NetCmd::DisksList => match w.call_result("storage.disks.list", Value::Null).await {
                Ok(v) => match serde_json::from_value::<DisksResponse>(v) {
                    Ok(r) => w.emitter.send(NetEvent::DisksListed(r)),
                    Err(e) => w.emitter.send(NetEvent::OpsError {
                        target: "disks".into(),
                        message: e.to_string(),
                    }),
                },
                Err(e) => w.emitter.send(NetEvent::OpsError {
                    target: "disks".into(),
                    message: e.message(),
                }),
            },
            NetCmd::ServicesList { scope } => w.refresh_services_list(scope).await,
            NetCmd::ServicesShow { name, scope } => {
                match w
                    .call_result("services.show", json!({"name": name, "scope": scope}))
                    .await
                {
                    Ok(v) => match serde_json::from_value::<ServiceDetail>(v) {
                        Ok(detail) => w.emitter.send(NetEvent::ServiceDetail(detail)),
                        Err(e) => w.emitter.send(NetEvent::ServiceDetailFailed {
                            name,
                            scope,
                            message: format!("Некорректный ответ: {e}"),
                        }),
                    },
                    Err(e) => w.emitter.send(NetEvent::ServiceDetailFailed {
                        name,
                        scope,
                        message: e.message(),
                    }),
                }
            }
            NetCmd::ServicesLogs {
                name,
                scope,
                lines,
                since,
                priority,
            } => {
                let params = service_logs_params(&name, &scope, lines, since, priority);
                match w.call_result("services.logs", params).await {
                    Ok(v) => match serde_json::from_value::<ServiceLogsResponse>(v) {
                        Ok(r) => w.emitter.send(NetEvent::ServiceLogs {
                            name,
                            scope,
                            logs: r.logs,
                        }),
                        Err(e) => w.emitter.send(NetEvent::ServiceLogsFailed {
                            name,
                            scope,
                            message: format!("Некорректный ответ: {e}"),
                        }),
                    },
                    Err(e) => w.emitter.send(NetEvent::ServiceLogsFailed {
                        name,
                        scope,
                        message: e.message(),
                    }),
                }
            }
            NetCmd::ServiceAction {
                name,
                scope,
                action,
            } => {
                w.service_action(name, scope, action, true).await;
            }
            NetCmd::ResourcesRefresh => {
                match w.call_result("resources.summary.get", Value::Null).await {
                    Ok(v) => match serde_json::from_value::<ResourcesResponse>(v) {
                        Ok(r) => w.emitter.send(NetEvent::ResourcesData(r)),
                        Err(e) => w.emitter.send(NetEvent::OpsError {
                            target: "resources".into(),
                            message: e.to_string(),
                        }),
                    },
                    Err(e) => w.emitter.send(NetEvent::OpsError {
                        target: "resources".into(),
                        message: e.message(),
                    }),
                }
            }
            NetCmd::FleetRefresh => w.refresh_fleet_nodes().await,
            NetCmd::FleetJoinTokenCreate => w.create_fleet_join_token(true).await,
            NetCmd::FleetNodeRevoke { node_id } => w.revoke_fleet_node(node_id).await,
            NetCmd::FleetNodeProbe { node_id } => w.probe_fleet_node(node_id).await,
            NetCmd::FleetNodeHistory { node_id, hours } => {
                match w
                    .call_result(
                        "fleet.node.history",
                        json!({"node_id": node_id, "hours": hours}),
                    )
                    .await
                {
                    Ok(v) => match serde_json::from_value::<FleetNodeHistoryResponse>(v) {
                        Ok(history) => w.emitter.send(NetEvent::FleetHistory(history)),
                        Err(e) => w.emitter.send(NetEvent::FleetHistoryFailed {
                            node_id,
                            message: format!("Некорректный ответ: {e}"),
                        }),
                    },
                    Err(e) => w.emitter.send(NetEvent::FleetHistoryFailed {
                        node_id,
                        message: e.message(),
                    }),
                }
            }
            NetCmd::SetActiveNode { node_id } => w.set_active_node(node_id).await,
            NetCmd::NodePoll { generation } => w.node_poll(generation).await,
            NetCmd::NotifyRefresh => match w.call_result("notify.status", Value::Null).await {
                Ok(v) => match serde_json::from_value::<NotifyStatusResponse>(v) {
                    Ok(status) => w.emitter.send(NetEvent::NotifyStatus(status)),
                    Err(e) => w.emitter.send(NetEvent::NotifyStatusFailed(format!(
                        "Некорректный ответ: {e}"
                    ))),
                },
                Err(e) => w.emitter.send(NetEvent::NotifyStatusFailed(e.message())),
            },
            NetCmd::UsersRefresh => w.refresh_users().await,
            NetCmd::UserRoleSet { id, role } => w.user_role_set(id, role, true).await,
            NetCmd::UserDelete { id } => w.user_delete(id, true).await,
            NetCmd::PackagesList => match w.call_result("packages.list", Value::Null).await {
                Ok(v) => match serde_json::from_value::<PackagesListResponse>(v) {
                    Ok(resp) => w.emitter.send(NetEvent::PackagesListed(resp)),
                    Err(e) => w.emitter.send(NetEvent::PackagesListFailed(format!(
                        "Некорректный ответ: {e}"
                    ))),
                },
                Err(e) => w.emitter.send(NetEvent::PackagesListFailed(e.message())),
            },
            NetCmd::PackagesUpgrade => w.packages_upgrade(true).await,
            NetCmd::JournalQuery { request } => {
                let params = match serde_json::to_value(&request) {
                    Ok(v) => v,
                    Err(e) => {
                        w.emitter.send(NetEvent::JournalFailed(e.to_string()));
                        continue;
                    }
                };
                match w.call_result("logs.journal.query", params).await {
                    Ok(v) => match serde_json::from_value::<JournalQueryResponse>(v) {
                        Ok(resp) => w.emitter.send(NetEvent::Journal(resp)),
                        Err(e) => w
                            .emitter
                            .send(NetEvent::JournalFailed(format!("Некорректный ответ: {e}"))),
                    },
                    Err(e) => w.emitter.send(NetEvent::JournalFailed(e.message())),
                }
            }
            NetCmd::StackCatalogRefresh => w.refresh_stack_catalog().await,
            NetCmd::StackDeploy { request } => w.stack_deploy(request, true).await,
            NetCmd::TeamsRefresh => w.refresh_teams().await,
            NetCmd::TeamCreate { name } => {
                w.team_mutation("teams.create", json!({"name": name})).await
            }
            NetCmd::TeamDelete { id } => w.team_mutation("teams.delete", json!({"id": id})).await,
            NetCmd::TeamSetMembers { team_id, user_ids } => {
                w.team_mutation(
                    "teams.members.set",
                    json!({"team_id": team_id, "user_ids": user_ids}),
                )
                .await
            }
            NetCmd::TeamSetNodes { team_id, node_ids } => {
                w.team_mutation(
                    "teams.nodes.set",
                    json!({"team_id": team_id, "node_ids": node_ids}),
                )
                .await
            }
            NetCmd::NotifyTest => match w.call_result("notify.test", Value::Null).await {
                Ok(v) => match serde_json::from_value::<NotifyTestResponse>(v) {
                    Ok(resp) => w.emitter.send(NetEvent::NotifyTestDone(resp)),
                    Err(e) => w.emitter.send(NetEvent::NotifyTestFailed(format!(
                        "Некорректный ответ: {e}"
                    ))),
                },
                Err(e) => w.emitter.send(NetEvent::NotifyTestFailed(e.message())),
            },
            NetCmd::CheckUpdate => w.check_update().await,
            NetCmd::ApplyReleaseUpdate { client, server } => {
                w.apply_release_update(client, server, true).await
            }
            NetCmd::ApplyUpdate { path } => {
                let exe = match std::env::current_exe() {
                    Ok(e) => e,
                    Err(e) => {
                        w.emitter.send(NetEvent::UpdateApplyFailed(format!(
                            "Не удалось определить путь к приложению: {e}"
                        )));
                        continue;
                    }
                };
                match trihelm_client_core::updater::spawn_apply_helper(
                    std::path::Path::new(&path),
                    &exe,
                ) {
                    Ok(()) => w.emitter.send(NetEvent::UpdateApplying),
                    Err(e) => w.emitter.send(NetEvent::UpdateApplyFailed(format!(
                        "Не удалось запустить обновление: {}",
                        e.message()
                    ))),
                }
            }
        }
    }
}

impl Worker {
    fn set_term(&mut self, term: Option<Arc<TerminalClient>>) {
        *self.term_slot.lock() = term.clone();
        self.term = term;
    }

    fn take_term(&mut self) -> Option<Arc<TerminalClient>> {
        *self.term_slot.lock() = None;
        self.term.take()
    }

    async fn ping(&self) {
        let Some(session) = &self.session else {
            self.emitter.send(NetEvent::Ping { ms: None });
            return;
        };
        let started = Stopwatch::start();
        let ms = match session.info().await {
            Ok(_) => Some(started.ms()),
            Err(_) => None,
        };
        self.emitter.send(NetEvent::Ping { ms });
    }

    async fn call_result(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, trihelm_client_core::ClientError> {
        match &self.rpc {
            Some(rpc) => match &self.active_node {
                Some(node_id) if !is_hub_local_method(method) => {
                    rpc.request(
                        "fleet.node.rpc",
                        json!({"node_id": node_id, "method": method, "params": params}),
                    )
                    .await
                }
                _ => rpc.request(method, params).await,
            },
            None => Err(trihelm_client_core::ClientError::Disconnected),
        }
    }

    async fn set_active_node(&mut self, node_id: Option<String>) {
        if self.active_node == node_id {
            return;
        }
        if let Some(term) = self.take_term() {
            term.close().await;
        }
        self.node_gen = self.node_gen.wrapping_add(1);
        self.node_poll_count = 0;
        self.active_node = node_id.clone();
        if node_id.is_some() {
            let generation = self.node_gen;
            let cmd_tx = self.cmd_tx.clone();
            spawn_task(async move {
                loop {
                    #[cfg(not(target_arch = "wasm32"))]
                    tokio::time::sleep(Duration::from_millis(1000)).await;
                    #[cfg(target_arch = "wasm32")]
                    crate::trihelm_client_core::sleep_ms(1000).await;
                    if cmd_tx.send(NetCmd::NodePoll { generation }).is_err() {
                        break;
                    }
                }
            });
        }
    }

    async fn node_poll(&mut self, generation: u64) {
        if generation != self.node_gen || self.active_node.is_none() {
            return;
        }
        self.node_poll_count = self.node_poll_count.wrapping_add(1);
        if let Ok(v) = self.call_result("monitor.snapshot.get", Value::Null).await
            && let Ok(s) = serde_json::from_value::<MonitorSnapshot>(v)
        {
            self.emitter.send(NetEvent::NodeSnapshot(s));
        }
        if self.node_poll_count.is_multiple_of(15)
            && let Ok(v) = self.call_result("monitor.alerts.list", Value::Null).await
            && let Ok(a) = serde_json::from_value::<AlertsResponse>(v)
        {
            self.emitter.send(NetEvent::NodeAlerts(a));
        }
    }

    async fn refresh_docker_containers(&self) {
        match self
            .call_result("docker.containers.list", Value::Null)
            .await
        {
            Ok(v) => match serde_json::from_value::<ContainersResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::DockerContainers(r)),
                Err(e) => self.emitter.send(NetEvent::OpsError {
                    target: "docker".into(),
                    message: e.to_string(),
                }),
            },
            Err(e) => self.emitter.send(NetEvent::OpsError {
                target: "docker".into(),
                message: e.message(),
            }),
        }
    }

    async fn refresh_docker_projects(&self) {
        match self.call_result("docker.compose.list", Value::Null).await {
            Ok(v) => match serde_json::from_value::<ComposeListResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::DockerProjects(r)),
                Err(e) => self.emitter.send(NetEvent::OpsError {
                    target: "docker-compose".into(),
                    message: e.to_string(),
                }),
            },
            Err(e) => self.emitter.send(NetEvent::OpsError {
                target: "docker-compose".into(),
                message: e.message(),
            }),
        }
    }

    async fn refresh_services_list(&self, scope: String) {
        let target = format!("services:{scope}");
        match self
            .call_result("services.list", json!({"scope": scope}))
            .await
        {
            Ok(v) => match serde_json::from_value::<ServicesResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::ServicesListed(r)),
                Err(e) => self.emitter.send(NetEvent::OpsError {
                    target,
                    message: e.to_string(),
                }),
            },
            Err(e) => self.emitter.send(NetEvent::OpsError {
                target,
                message: e.message(),
            }),
        }
    }

    async fn refresh_fleet_nodes(&self) {
        match self.call_result("fleet.nodes.list", Value::Null).await {
            Ok(v) => match serde_json::from_value::<FleetNodeListResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::FleetNodes(r.nodes)),
                Err(e) => self.emitter.send(NetEvent::FleetNodesFailed(format!(
                    "Некорректный ответ: {e}"
                ))),
            },
            Err(e) => self.emitter.send(NetEvent::FleetNodesFailed(e.message())),
        }
    }

    async fn create_fleet_join_token(&self, allow_step_up: bool) {
        match self
            .call_result("fleet.join_token.create", json!({"expires_in_s": 3600}))
            .await
        {
            Ok(v) => match serde_json::from_value::<FleetJoinTokenCreated>(v) {
                Ok(t) => {
                    self.emitter.send(NetEvent::FleetJoinToken {
                        token: t.token,
                        expires_at: t.expires_at,
                    });
                    self.emitter
                        .toast(ToastKind::Success, "Одноразовый join-токен создан");
                }
                Err(e) => self.emitter.send(NetEvent::FleetActionFailed(format!(
                    "Некорректный ответ: {e}"
                ))),
            },
            Err(e) => match step_up_outcome(PendingAction::FleetJoinToken, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::FleetActionFailed(message));
                }
            },
        }
    }

    async fn revoke_fleet_node(&self, node_id: String) {
        match self
            .call_result("fleet.node.revoke", json!({"node_id": node_id}))
            .await
        {
            Ok(_) => {
                self.emitter.toast(ToastKind::Success, "Узел отозван");
                self.refresh_fleet_nodes().await;
            }
            Err(e) => self.emitter.send(NetEvent::FleetActionFailed(e.message())),
        }
    }

    async fn probe_fleet_node(&self, node_id: String) {
        let probe = async {
            let hello = self
                .call_result(
                    "fleet.node.rpc",
                    json!({"node_id": node_id, "method": "core.hello", "params": {}}),
                )
                .await
                .map_err(|e| e.message())?;
            let snap = self
                .call_result(
                    "fleet.node.rpc",
                    json!({"node_id": node_id, "method": "monitor.snapshot.get", "params": {}}),
                )
                .await
                .map_err(|e| e.message())?;
            let snap: MonitorSnapshot =
                serde_json::from_value(snap).map_err(|e| format!("Некорректный ответ: {e}"))?;
            let version = hello
                .get("server_version")
                .and_then(Value::as_str)
                .unwrap_or("—")
                .to_string();
            Ok::<FleetProbeSummary, String>(FleetProbeSummary {
                node_id: node_id.clone(),
                hostname: snap.hostname,
                version,
                uptime_s: snap.uptime_s,
                cpu_pct: snap.cpu.total_pct,
                mem_used: snap.mem.used,
                mem_total: snap.mem.total,
            })
        }
        .await;
        match probe {
            Ok(summary) => self.emitter.send(NetEvent::FleetProbe(summary)),
            Err(message) => self
                .emitter
                .send(NetEvent::FleetProbeFailed { node_id, message }),
        }
    }

    async fn packages_upgrade(&self, allow_step_up: bool) {
        match self.call_result("packages.upgrade", Value::Null).await {
            Ok(v) => match serde_json::from_value::<PackagesUpgradeResponse>(v) {
                Ok(resp) => {
                    self.emitter.send(NetEvent::PackagesUpgradeDone(resp));
                    if let Ok(list) = self.call_result("packages.list", Value::Null).await
                        && let Ok(parsed) = serde_json::from_value::<PackagesListResponse>(list)
                    {
                        self.emitter.send(NetEvent::PackagesListed(parsed));
                    }
                }
                Err(e) => {
                    self.emitter
                        .send(NetEvent::PackagesUpgradeDone(PackagesUpgradeResponse {
                            ok: false,
                            message: format!("Некорректный ответ: {e}"),
                            output: String::new(),
                        }))
                }
            },
            Err(e) => match step_up_outcome(PendingAction::PackagesUpgrade, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter
                        .send(NetEvent::PackagesUpgradeDone(PackagesUpgradeResponse {
                            ok: false,
                            message,
                            output: String::new(),
                        }));
                }
            },
        }
    }

    async fn refresh_stack_catalog(&self) {
        let templates = self.call_result("docker.templates.list", Value::Null).await;
        let stacks = self.call_result("docker.stacks.list", Value::Null).await;
        match (templates, stacks) {
            (Ok(tv), Ok(sv)) => {
                let parsed_t =
                    serde_json::from_value::<StackTemplateListResponse>(tv).map(|r| r.templates);
                let parsed_s = serde_json::from_value::<StackListResponse>(sv).map(|r| r.stacks);
                match (parsed_t, parsed_s) {
                    (Ok(templates), Ok(stacks)) => self
                        .emitter
                        .send(NetEvent::StackCatalog { templates, stacks }),
                    (Err(e), _) | (_, Err(e)) => self.emitter.send(NetEvent::StackCatalogFailed(
                        format!("Некорректный ответ: {e}"),
                    )),
                }
            }
            (Err(e), _) | (_, Err(e)) => {
                self.emitter.send(NetEvent::StackCatalogFailed(e.message()))
            }
        }
    }

    async fn stack_deploy(&self, request: StackDeployRequest, allow_step_up: bool) {
        let params = match serde_json::to_value(&request) {
            Ok(v) => v,
            Err(e) => {
                self.emitter.toast(ToastKind::Error, e.to_string());
                return;
            }
        };
        match self.call_result("docker.stack.deploy", params).await {
            Ok(v) => match serde_json::from_value::<StackDeployResponse>(v) {
                Ok(r) => {
                    self.emitter.send(NetEvent::DockerComposeOutput {
                        ok: r.ok,
                        message: r.message,
                        output: r.output,
                    });
                    self.refresh_stack_catalog().await;
                    self.refresh_docker_containers().await;
                    self.refresh_docker_projects().await;
                }
                Err(e) => self.emitter.send(NetEvent::DockerComposeOutput {
                    ok: false,
                    message: format!("Некорректный ответ: {e}"),
                    output: String::new(),
                }),
            },
            Err(e) => match step_up_outcome(
                PendingAction::StackDeploy {
                    request: request.clone(),
                },
                &e,
                allow_step_up,
            ) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::DockerComposeOutput {
                        ok: false,
                        message,
                        output: String::new(),
                    });
                }
            },
        }
    }

    async fn refresh_teams(&self) {
        match self.call_result("teams.list", Value::Null).await {
            Ok(v) => match serde_json::from_value::<TeamListResponse>(v) {
                Ok(list) => self.emitter.send(NetEvent::Teams(list.teams)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::TeamsFailed(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => self.emitter.send(NetEvent::TeamsFailed(e.message())),
        }
    }

    async fn team_mutation(&self, method: &str, params: Value) {
        match self.call_result(method, params).await {
            Ok(_) => self.refresh_teams().await,
            Err(e) => self.emitter.toast(ToastKind::Error, e.message()),
        }
    }

    async fn refresh_backups(&self) {
        match self.call_result("backup.list", Value::Null).await {
            Ok(v) => match serde_json::from_value::<BackupListResponse>(v) {
                Ok(list) => self.emitter.send(NetEvent::Backups(list)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::BackupsFailed(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => self.emitter.send(NetEvent::BackupsFailed(e.message())),
        }
    }

    async fn backup_create(&self, allow_step_up: bool) {
        match self.call_result("backup.create", Value::Null).await {
            Ok(v) => {
                let message = v
                    .get("id")
                    .and_then(Value::as_str)
                    .map(|id| format!("Создана резервная копия {id}"))
                    .unwrap_or_else(|| "Резервная копия создана".into());
                self.emitter.send(NetEvent::BackupActionDone(message));
                self.refresh_backups().await;
            }
            Err(e) => match step_up_outcome(PendingAction::BackupCreate, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::BackupActionFailed(message));
                }
            },
        }
    }

    async fn backup_verify(&self, id: String) {
        match self.call_result("backup.verify", json!({"id": id})).await {
            Ok(v) => match serde_json::from_value::<BackupVerifyResponse>(v) {
                Ok(resp) => self.emitter.send(NetEvent::BackupVerifyDone(resp)),
                Err(e) => self.emitter.send(NetEvent::BackupActionFailed(format!(
                    "Некорректный ответ: {e}"
                ))),
            },
            Err(e) => self.emitter.send(NetEvent::BackupActionFailed(e.message())),
        }
    }

    async fn backup_restore(&self, id: String, allow_step_up: bool) {
        match self
            .call_result("backup.restore", json!({"id": id, "confirm": true}))
            .await
        {
            Ok(v) => {
                let message = v
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("Восстановление подготовлено; перезапустите trihelm-agent")
                    .to_string();
                self.emitter.send(NetEvent::BackupActionDone(message));
                self.refresh_backups().await;
            }
            Err(e) => match step_up_outcome(PendingAction::BackupRestore { id }, &e, allow_step_up)
            {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::BackupActionFailed(message));
                }
            },
        }
    }

    async fn refresh_policies(&self) {
        match self.call_result("policy.list", Value::Null).await {
            Ok(v) => match serde_json::from_value::<PolicyListResponse>(v) {
                Ok(list) => self.emitter.send(NetEvent::Policies(list)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::PoliciesFailed(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => self.emitter.send(NetEvent::PoliciesFailed(e.message())),
        }
    }

    async fn policy_mutate(&self, method: &str, params: Value, message: String) {
        match self.call_result(method, params).await {
            Ok(_) => {
                self.emitter.send(NetEvent::PolicyActionDone(message));
                self.refresh_policies().await;
            }
            Err(e) => self.emitter.send(NetEvent::PolicyActionFailed(e.message())),
        }
    }

    async fn policy_create(&self, request: PolicyCreateRequest) {
        let params = match serde_json::to_value(&request) {
            Ok(v) => v,
            Err(e) => {
                self.emitter.send(NetEvent::PolicyActionFailed(format!(
                    "Некорректный запрос: {e}"
                )));
                return;
            }
        };
        let name = request.name.trim().to_string();
        self.policy_mutate(
            "policy.create",
            params,
            format!("Политика «{name}» создана"),
        )
        .await;
    }

    async fn policy_update(&self, request: PolicyUpdateRequest) {
        let params = match serde_json::to_value(&request) {
            Ok(v) => v,
            Err(e) => {
                self.emitter.send(NetEvent::PolicyActionFailed(format!(
                    "Некорректный запрос: {e}"
                )));
                return;
            }
        };
        let message = match request.enabled {
            Some(true) => "Политика включена".to_string(),
            Some(false) => "Политика выключена".to_string(),
            None => "Политика обновлена".to_string(),
        };
        self.policy_mutate("policy.update", params, message).await;
    }

    async fn policy_delete(&self, id: String) {
        self.policy_mutate(
            "policy.delete",
            json!({"id": id}),
            "Политика удалена".to_string(),
        )
        .await;
    }

    async fn policy_evaluate(&self, id: Option<String>) {
        let params = match id {
            Some(id) => json!({"id": id}),
            None => json!({}),
        };
        match self.call_result("policy.evaluate", params).await {
            Ok(v) => match serde_json::from_value::<PolicyReport>(v) {
                Ok(report) => self.emitter.send(NetEvent::PolicyEvaluated(report)),
                Err(e) => self.emitter.send(NetEvent::PolicyEvaluateFailed(format!(
                    "Некорректный ответ: {e}"
                ))),
            },
            Err(e) => self
                .emitter
                .send(NetEvent::PolicyEvaluateFailed(e.message())),
        }
    }

    async fn storage_action(&mut self, action: PendingAction, allow_step_up: bool) {
        let (method, params) = match &action {
            PendingAction::StorageRaidCreate {
                name,
                level,
                devices,
            } => (
                "storage.raid.create",
                json!({"name": name, "level": level, "devices": devices}),
            ),
            PendingAction::StorageRaidStop { name } => ("storage.raid.stop", json!({"name": name})),
            PendingAction::StorageLuksFormat { device, passphrase } => (
                "storage.luks.format",
                json!({"device": device, "passphrase": passphrase}),
            ),
            PendingAction::StorageLuksOpen {
                device,
                mapper,
                passphrase,
            } => (
                "storage.luks.open",
                json!({"device": device, "mapper": mapper, "passphrase": passphrase}),
            ),
            PendingAction::StorageLuksClose { mapper } => {
                ("storage.luks.close", json!({"mapper": mapper}))
            }
            _ => return,
        };
        match self.call_result(method, params).await {
            Ok(v) => {
                let message = v
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("Операция с хранилищем выполнена")
                    .to_string();
                self.emitter.send(NetEvent::StorageActionDone(message));
                let _ = self.cmd_tx.send(NetCmd::DisksList);
            }
            Err(e) => match step_up_outcome(action, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::StorageActionFailed(message));
                }
            },
        }
    }

    async fn policy_remediate(&mut self, id: Option<String>, allow_step_up: bool) {
        let params = match &id {
            Some(id) => json!({"id": id}),
            None => json!({}),
        };
        match self.call_result("policy.remediate", params).await {
            Ok(v) => match serde_json::from_value::<PolicyRemediateResponse>(v) {
                Ok(response) => {
                    self.emitter.send(NetEvent::PolicyRemediated(response));
                    self.refresh_policies().await;
                    self.policy_evaluate(None).await;
                }
                Err(e) => self.emitter.send(NetEvent::PolicyRemediateFailed(format!(
                    "Некорректный ответ: {e}"
                ))),
            },
            Err(e) => {
                match step_up_outcome(PendingAction::PolicyRemediate { id }, &e, allow_step_up) {
                    FailureOutcome::StepUp(action) => {
                        self.emitter.send(NetEvent::StepUpRequired(action));
                    }
                    FailureOutcome::Error(message) => {
                        self.emitter.send(NetEvent::PolicyRemediateFailed(message));
                    }
                }
            }
        }
    }

    async fn refresh_plugins(&self) {
        match self.call_result("plugin.list", Value::Null).await {
            Ok(v) => match serde_json::from_value::<PluginListResponse>(v) {
                Ok(list) => self.emitter.send(NetEvent::Plugins(list)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::PluginsFailed(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => self.emitter.send(NetEvent::PluginsFailed(e.message())),
        }
    }

    async fn plugin_call(
        &mut self,
        plugin: String,
        method: String,
        params: String,
        allow_step_up: bool,
    ) {
        let trimmed = params.trim();
        let value: Value =
            match serde_json::from_str(if trimmed.is_empty() { "{}" } else { trimmed }) {
                Ok(v) => v,
                Err(e) => {
                    self.emitter.send(NetEvent::PluginCallFailed(format!(
                        "Некорректный JSON параметров: {e}"
                    )));
                    return;
                }
            };
        match self
            .call_result(
                "plugin.call",
                json!({"plugin": &plugin, "method": &method, "params": value}),
            )
            .await
        {
            Ok(v) => match serde_json::from_value::<PluginCallResponse>(v) {
                Ok(response) => self.emitter.send(NetEvent::PluginCalled(response)),
                Err(e) => self.emitter.send(NetEvent::PluginCallFailed(format!(
                    "Некорректный ответ: {e}"
                ))),
            },
            Err(e) => match step_up_outcome(
                PendingAction::PluginCall {
                    plugin,
                    method,
                    params,
                },
                &e,
                allow_step_up,
            ) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::PluginCallFailed(message));
                }
            },
        }
    }

    async fn refresh_proxy(&self) {
        match self.call_result("proxy.status", Value::Null).await {
            Ok(v) => match serde_json::from_value::<ProxyStatusResponse>(v) {
                Ok(st) => self.emitter.send(NetEvent::ProxyStatus(st)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::ProxyFailed(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => self.emitter.send(NetEvent::ProxyFailed(e.message())),
        }
    }

    async fn proxy_action(&mut self, action: PendingAction, allow_step_up: bool) {
        let (method, params) = match &action {
            PendingAction::ProxyEnable => ("proxy.enable", json!({})),
            PendingAction::ProxyDisable => ("proxy.disable", json!({})),
            PendingAction::ProxyRouteSet {
                domain,
                upstream,
                tls_mode,
            } => (
                "proxy.route.set",
                json!({"domain": domain, "upstream": upstream, "tls_mode": tls_mode}),
            ),
            PendingAction::ProxyRouteDelete { domain } => {
                ("proxy.route.delete", json!({"domain": domain}))
            }
            PendingAction::ProxyIssue { domain } => ("proxy.cert.issue", json!({"domain": domain})),
            _ => return,
        };
        match self.call_result(method, params).await {
            Ok(v) => {
                self.emitter.send(NetEvent::ProxyActionDone(
                    v.get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("Готово")
                        .to_string(),
                ));
                self.refresh_proxy().await;
            }
            Err(e) => match step_up_outcome(action, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::ProxyFailed(message));
                }
            },
        }
    }

    async fn refresh_host_users(&self) {
        match self.call_result("host.users.list", Value::Null).await {
            Ok(v) => match serde_json::from_value::<HostUsersListResponse>(v) {
                Ok(response) => self.emitter.send(NetEvent::HostUsers(response)),
                Err(e) => self.emitter.send(NetEvent::HostUsersFailed(format!(
                    "Некорректный ответ: {e}"
                ))),
            },
            Err(e) => self.emitter.send(NetEvent::HostUsersFailed(e.message())),
        }
    }

    async fn host_users_mutation(
        &self,
        method: &str,
        params: Value,
        pending: PendingAction,
        fallback: &str,
        allow_step_up: bool,
    ) {
        match self.call_result(method, params).await {
            Ok(v) => {
                let message = v
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or(fallback)
                    .to_string();
                self.emitter.toast(ToastKind::Success, message.clone());
                self.emitter.send(NetEvent::HostUserActionDone(message));
                self.refresh_host_users().await;
            }
            Err(e) => match step_up_outcome(pending, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::HostUserActionFailed(message));
                }
            },
        }
    }

    async fn refresh_tunnel_status(&self) {
        match self.call_result("tunnel.status", Value::Null).await {
            Ok(v) => match serde_json::from_value::<TunnelStatusResponse>(v) {
                Ok(status) => self.emitter.send(NetEvent::TunnelStatus(status)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::TunnelFailed(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => self.emitter.send(NetEvent::TunnelFailed(e.message())),
        }
    }

    async fn tunnel_enable(&self, allow_step_up: bool) {
        match self.call_result("tunnel.enable", Value::Null).await {
            Ok(v) => match serde_json::from_value::<TunnelStatusResponse>(v) {
                Ok(status) => self.emitter.send(NetEvent::TunnelStatus(status)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::TunnelFailed(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => match step_up_outcome(PendingAction::TunnelEnable, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::TunnelFailed(message));
                }
            },
        }
    }

    async fn tunnel_disable(&self, allow_step_up: bool) {
        match self.call_result("tunnel.disable", Value::Null).await {
            Ok(v) => match serde_json::from_value::<TunnelStatusResponse>(v) {
                Ok(status) => self.emitter.send(NetEvent::TunnelStatus(status)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::TunnelFailed(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => match step_up_outcome(PendingAction::TunnelDisable, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::TunnelFailed(message));
                }
            },
        }
    }

    async fn refresh_api_tokens(&self) {
        let Some(session) = self.session.as_ref() else {
            self.emitter
                .send(NetEvent::ApiTokensFailed("Сессия не найдена".into()));
            return;
        };
        match session.list_api_tokens().await {
            Ok(tokens) => self.emitter.send(NetEvent::ApiTokens(tokens)),
            Err(e) => self.emitter.send(NetEvent::ApiTokensFailed(e.message())),
        }
    }

    async fn create_api_token(
        &self,
        request: trihelm_protocol::ApiTokenCreateRequest,
        allow_step_up: bool,
    ) {
        let Some(session) = self.session.as_ref() else {
            self.emitter
                .send(NetEvent::ApiTokenFailed("Сессия не найдена".into()));
            return;
        };
        match session.create_api_token(request.clone()).await {
            Ok(created) => {
                self.emitter.send(NetEvent::ApiTokenCreated(created));
                self.refresh_api_tokens().await;
            }
            Err(e) => {
                match step_up_outcome(PendingAction::TokenCreate { request }, &e, allow_step_up) {
                    FailureOutcome::StepUp(action) => {
                        self.emitter.send(NetEvent::StepUpRequired(action));
                    }
                    FailureOutcome::Error(message) => {
                        self.emitter.send(NetEvent::ApiTokenFailed(message));
                    }
                }
            }
        }
    }

    async fn revoke_api_token(&self, id: String) {
        let Some(session) = self.session.as_ref() else {
            self.emitter
                .toast(ToastKind::Error, "Сессия не найдена".to_string());
            return;
        };
        match session.revoke_api_token(&id).await {
            Ok(revoked) if revoked => {
                self.emitter.toast(ToastKind::Success, "API-токен отозван");
                self.refresh_api_tokens().await;
            }
            Ok(_) => self.emitter.toast(
                ToastKind::Error,
                "Токен не найден или уже отозван".to_string(),
            ),
            Err(e) => self.emitter.toast(ToastKind::Error, e.message()),
        }
    }

    async fn refresh_users(&self) {
        match self.call_result("users.list", Value::Null).await {
            Ok(v) => match serde_json::from_value::<UserListResponse>(v) {
                Ok(list) => self.emitter.send(NetEvent::Users(list.users)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::UsersFailed(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => self.emitter.send(NetEvent::UsersFailed(e.message())),
        }
    }

    async fn user_role_set(&self, id: i64, role: String, allow_step_up: bool) {
        match self
            .call_result("users.role.update", json!({"id": id, "role": role}))
            .await
        {
            Ok(_) => {
                self.emitter
                    .toast(ToastKind::Success, "Роль пользователя обновлена");
                self.refresh_users().await;
            }
            Err(e) => match step_up_outcome(
                PendingAction::UserRoleUpdate {
                    id,
                    role: role.clone(),
                },
                &e,
                allow_step_up,
            ) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.toast(ToastKind::Error, message);
                }
            },
        }
    }

    async fn user_delete(&self, id: i64, allow_step_up: bool) {
        match self.call_result("users.delete", json!({"id": id})).await {
            Ok(_) => {
                self.emitter
                    .toast(ToastKind::Success, "Пользователь удалён");
                self.refresh_users().await;
            }
            Err(e) => match step_up_outcome(
                PendingAction::UserDelete {
                    id,
                    username: String::new(),
                },
                &e,
                allow_step_up,
            ) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.toast(ToastKind::Error, message);
                }
            },
        }
    }

    async fn refresh_trash(&self) {
        match self.call_result("fs.trash.list", Value::Null).await {
            Ok(v) => match serde_json::from_value::<TrashListResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::FsTrashListed(r)),
                Err(e) => self.emitter.send(NetEvent::OpsError {
                    target: "trash".into(),
                    message: e.to_string(),
                }),
            },
            Err(e) => self.emitter.send(NetEvent::OpsError {
                target: "trash".into(),
                message: e.message(),
            }),
        }
    }

    async fn fs_delete(
        &self,
        path: String,
        refresh_path: String,
        hidden: bool,
        name: String,
        allow_step_up: bool,
    ) {
        let pending = PendingAction::FsDelete {
            path: path.clone(),
            refresh_path: refresh_path.clone(),
            name,
            hidden,
        };
        match self.call_result("fs.delete", json!({"path": path})).await {
            Ok(_) => self.emitter.send(NetEvent::FsOpResult {
                ok: true,
                message: "Файл перемещён в корзину".into(),
                refresh_trash: true,
            }),
            Err(e) => match step_up_outcome(pending, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::FsOpResult {
                        ok: false,
                        message,
                        refresh_trash: false,
                    });
                }
            },
        }
    }

    async fn fs_mkdir(&self, path: String, name: String) {
        match self
            .call_result("fs.mkdir", json!({"path": path, "name": name}))
            .await
        {
            Ok(v) => match serde_json::from_value::<FsEntryResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::FsOpResult {
                    ok: true,
                    message: format!("Папка создана: {}", r.entry.name),
                    refresh_trash: false,
                }),
                Err(e) => self.emitter.send(NetEvent::FsOpResult {
                    ok: false,
                    message: format!("Некорректный ответ: {e}"),
                    refresh_trash: false,
                }),
            },
            Err(e) => self.emitter.send(NetEvent::FsOpResult {
                ok: false,
                message: e.message(),
                refresh_trash: false,
            }),
        }
    }

    async fn fs_rename(&self, path: String, new_name: String) {
        match self
            .call_result("fs.rename", json!({"path": path, "new_name": new_name}))
            .await
        {
            Ok(v) => match serde_json::from_value::<FsEntryResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::FsOpResult {
                    ok: true,
                    message: format!("Переименовано: {}", r.entry.name),
                    refresh_trash: false,
                }),
                Err(e) => self.emitter.send(NetEvent::FsOpResult {
                    ok: false,
                    message: format!("Некорректный ответ: {e}"),
                    refresh_trash: false,
                }),
            },
            Err(e) => self.emitter.send(NetEvent::FsOpResult {
                ok: false,
                message: e.message(),
                refresh_trash: false,
            }),
        }
    }

    async fn fs_batch(
        &self,
        method: &str,
        paths: Vec<String>,
        dest_dir: String,
        on_conflict: ConflictPolicy,
        verb: &str,
        allow_step_up: bool,
    ) {
        let overwrite = on_conflict == ConflictPolicy::Overwrite;
        let pending = if method == "fs.move" {
            PendingAction::FsMove {
                paths: paths.clone(),
                dest_dir: dest_dir.clone(),
                on_conflict,
            }
        } else {
            PendingAction::FsCopy {
                paths: paths.clone(),
                dest_dir: dest_dir.clone(),
                on_conflict,
            }
        };
        let params = json!({
            "paths": paths,
            "dest_dir": dest_dir,
            "on_conflict": on_conflict,
        });
        match self.call_result(method, params).await {
            Ok(v) => match serde_json::from_value::<FsBatchResponse>(v) {
                Ok(resp) => {
                    let (ok, message) = fs_batch_summary(&resp, verb);
                    self.emitter.send(NetEvent::FsOpResult {
                        ok,
                        message,
                        refresh_trash: false,
                    });
                }
                Err(e) => self.emitter.send(NetEvent::FsOpResult {
                    ok: false,
                    message: format!("Некорректный ответ: {e}"),
                    refresh_trash: false,
                }),
            },
            Err(e) => {
                if overwrite {
                    match step_up_outcome(pending, &e, allow_step_up) {
                        FailureOutcome::StepUp(action) => {
                            self.emitter.send(NetEvent::StepUpRequired(action));
                        }
                        FailureOutcome::Error(message) => {
                            self.emitter.send(NetEvent::FsOpResult {
                                ok: false,
                                message,
                                refresh_trash: false,
                            });
                        }
                    }
                } else {
                    self.emitter.send(NetEvent::FsOpResult {
                        ok: false,
                        message: e.message(),
                        refresh_trash: false,
                    });
                }
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn fs_download_body(&self, path: &str, file: &mut std::fs::File) -> Result<u64, String> {
        let mut offset = 0u64;
        let mut total = 0u64;
        loop {
            let v = self
                .call_result(
                    "fs.download",
                    json!({
                        "path": path,
                        "offset": offset,
                        "limit": FS_TRANSFER_CHUNK,
                    }),
                )
                .await
                .map_err(|e| e.message())?;
            let resp: FsDownloadResponse =
                serde_json::from_value(v).map_err(|e| format!("Некорректный ответ: {e}"))?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(resp.content_base64.as_bytes())
                .map_err(|e| format!("Некорректный base64: {e}"))?;
            if bytes.len() as u64 != resp.length {
                return Err("Сервер вернул неверную длину фрагмента".into());
            }
            file.write_all(&bytes)
                .map_err(|e| format!("Ошибка записи локального файла: {e}"))?;
            total += bytes.len() as u64;
            offset += bytes.len() as u64;
            if resp.eof {
                break;
            }
            if bytes.is_empty() {
                return Err("Сервер вернул пустой фрагмент до конца файла".into());
            }
        }
        file.flush()
            .map_err(|e| format!("Ошибка сброса локального файла: {e}"))?;
        Ok(total)
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn fs_download(&self, path: String) {
        let (local_path, mut file) = match open_download_target(&path) {
            Ok(v) => v,
            Err(message) => {
                self.emitter
                    .send(NetEvent::FsDownloadFailed { path, message });
                return;
            }
        };
        let local_display = local_path.to_string_lossy().to_string();
        match self.fs_download_body(&path, &mut file).await {
            Ok(bytes) => {
                drop(file);
                self.emitter.send(NetEvent::FsDownloaded {
                    path,
                    local_path: local_display,
                    bytes,
                });
            }
            Err(message) => {
                drop(file);
                let _ = std::fs::remove_file(&local_path);
                self.emitter
                    .send(NetEvent::FsDownloadFailed { path, message });
            }
        }
    }

    #[cfg(target_arch = "wasm32")]
    async fn fs_download(&self, path: String) {
        self.emitter.send(NetEvent::FsDownloadFailed {
            path,
            message: "Скачивание файлов доступно в десктоп-клиенте".into(),
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn fs_upload_native(
        &self,
        local_path: &str,
        remote_path: &str,
        overwrite: bool,
        allow_step_up: bool,
    ) {
        let fail = |message: String| {
            self.emitter.send(NetEvent::FsUploadFailed {
                remote_path: remote_path.to_string(),
                message,
            });
        };
        let meta = match std::fs::metadata(local_path) {
            Ok(meta) => meta,
            Err(e) => {
                fail(format!("Локальный файл недоступен: {e}"));
                return;
            }
        };
        if !meta.is_file() {
            fail("Можно загрузить только обычный локальный файл".into());
            return;
        }
        if meta.len() > FS_UPLOAD_MAX {
            fail("Файл больше 512 МиБ".into());
            return;
        }
        let mut file = match std::fs::File::open(local_path) {
            Ok(f) => f,
            Err(e) => {
                fail(format!("Не удалось открыть локальный файл: {e}"));
                return;
            }
        };
        let pending = PendingAction::FsUpload {
            local_path: local_path.to_string(),
            remote_path: remote_path.to_string(),
            overwrite,
        };
        let begun = match self
            .call_result(
                "fs.upload.begin",
                json!({"path": remote_path, "overwrite": overwrite}),
            )
            .await
        {
            Ok(v) => match serde_json::from_value::<FsUploadBeginResponse>(v) {
                Ok(b) => b,
                Err(e) => {
                    fail(format!("Некорректный ответ: {e}"));
                    return;
                }
            },
            Err(e) => {
                match step_up_outcome(pending, &e, allow_step_up) {
                    FailureOutcome::StepUp(action) => {
                        self.emitter.send(NetEvent::StepUpRequired(action));
                    }
                    FailureOutcome::Error(message) => fail(message),
                }
                return;
            }
        };
        let mut offset = 0u64;
        let mut buf = vec![0u8; FS_TRANSFER_CHUNK];
        loop {
            let n = match file.read(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    fail(format!("Ошибка чтения локального файла: {e}"));
                    return;
                }
            };
            if n == 0 {
                break;
            }
            let b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
            let v = match self
                .call_result(
                    "fs.upload.chunk",
                    json!({
                        "upload_id": begun.upload_id,
                        "offset": offset,
                        "content_base64": b64,
                    }),
                )
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    fail(e.message());
                    return;
                }
            };
            let resp: FsUploadChunkResponse = match serde_json::from_value(v) {
                Ok(r) => r,
                Err(e) => {
                    fail(format!("Некорректный ответ: {e}"));
                    return;
                }
            };
            offset += n as u64;
            if resp.written != offset {
                fail(format!(
                    "Сервер подтвердил {} байт вместо {offset}",
                    resp.written
                ));
                return;
            }
        }
        let v = match self
            .call_result("fs.upload.finish", json!({"upload_id": begun.upload_id}))
            .await
        {
            Ok(v) => v,
            Err(e) => {
                fail(e.message());
                return;
            }
        };
        match serde_json::from_value::<FsUploadFinishResponse>(v) {
            Ok(done) => self.emitter.send(NetEvent::FsUploaded {
                remote_path: remote_path.to_string(),
                entry: done.entry,
            }),
            Err(e) => fail(format!("Некорректный ответ: {e}")),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn fs_upload(
        &self,
        local_path: String,
        remote_path: String,
        overwrite: bool,
        allow_step_up: bool,
    ) {
        self.fs_upload_native(&local_path, &remote_path, overwrite, allow_step_up)
            .await;
    }

    #[cfg(target_arch = "wasm32")]
    async fn fs_upload(
        &self,
        _local_path: String,
        remote_path: String,
        _overwrite: bool,
        _allow_step_up: bool,
    ) {
        self.emitter.send(NetEvent::FsUploadFailed {
            remote_path,
            message: "Загрузка файлов доступна в десктоп-клиенте".into(),
        });
    }

    async fn trash_restore(&self, id: String) {
        match self
            .call_result("fs.trash.restore", json!({"id": id}))
            .await
        {
            Ok(v) => match serde_json::from_value::<FsEntryResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::FsOpResult {
                    ok: true,
                    message: format!("Восстановлено: {}", r.entry.name),
                    refresh_trash: true,
                }),
                Err(e) => self.emitter.send(NetEvent::FsOpResult {
                    ok: false,
                    message: format!("Некорректный ответ: {e}"),
                    refresh_trash: false,
                }),
            },
            Err(e) => self.emitter.send(NetEvent::FsOpResult {
                ok: false,
                message: e.message(),
                refresh_trash: false,
            }),
        }
    }

    async fn trash_delete(&self, id: String, name: String, allow_step_up: bool) {
        let pending = PendingAction::TrashDelete {
            id: id.clone(),
            name,
        };
        match self.call_result("fs.trash.delete", json!({"id": id})).await {
            Ok(_) => self.emitter.send(NetEvent::FsOpResult {
                ok: true,
                message: "Удалено из корзины".into(),
                refresh_trash: true,
            }),
            Err(e) => match step_up_outcome(pending, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => self.emitter.send(NetEvent::FsOpResult {
                    ok: false,
                    message,
                    refresh_trash: false,
                }),
            },
        }
    }

    async fn service_action(
        &self,
        name: String,
        scope: String,
        action: String,
        allow_step_up: bool,
    ) {
        let pending = PendingAction::ServiceAction {
            name: name.clone(),
            scope: scope.clone(),
            action: action.clone(),
        };
        let mut succeeded = false;
        match self
            .call_result(
                "services.action",
                json!({"name": name, "scope": scope, "action": action}),
            )
            .await
        {
            Ok(v) => {
                let msg = serde_json::from_value::<OpsActionResponse>(v)
                    .map(|r| r.message)
                    .unwrap_or_else(|_| "Готово".into());
                self.emitter.toast(ToastKind::Success, msg);
                succeeded = true;
            }
            Err(e) => match step_up_outcome(pending, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action))
                }
                FailureOutcome::Error(message) => self.emitter.toast(ToastKind::Error, message),
            },
        }
        self.refresh_services_list(scope.clone()).await;
        if succeeded {
            match self
                .call_result("services.show", json!({"name": name, "scope": scope}))
                .await
            {
                Ok(v) => match serde_json::from_value::<ServiceDetail>(v) {
                    Ok(detail) => self.emitter.send(NetEvent::ServiceDetail(detail)),
                    Err(e) => self.emitter.send(NetEvent::ServiceDetailFailed {
                        name: name.clone(),
                        scope: scope.clone(),
                        message: format!("Некорректный ответ: {e}"),
                    }),
                },
                Err(e) => self.emitter.send(NetEvent::ServiceDetailFailed {
                    name: name.clone(),
                    scope: scope.clone(),
                    message: e.message(),
                }),
            }
        }
        self.emitter
            .send(NetEvent::ServiceActionFinished { name, scope });
    }

    async fn compose_action(&self, project: String, action: String, allow_step_up: bool) {
        let pending = PendingAction::ComposeAction {
            project: project.clone(),
            action: action.clone(),
        };
        match self
            .call_result(
                "docker.compose.action",
                json!({"project": project, "action": action}),
            )
            .await
        {
            Ok(v) => match serde_json::from_value::<ComposeActionResponse>(v) {
                Ok(resp) => {
                    let ok = resp.ok;
                    self.emitter.send(NetEvent::DockerComposeOutput {
                        ok,
                        message: resp.message,
                        output: resp.output,
                    });
                    if ok {
                        self.refresh_docker_containers().await;
                        self.refresh_docker_projects().await;
                    }
                }
                Err(e) => self.emitter.send(NetEvent::DockerComposeOutput {
                    ok: false,
                    message: format!("Некорректный ответ: {e}"),
                    output: String::new(),
                }),
            },
            Err(e) => match step_up_outcome(pending, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action))
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::DockerComposeOutput {
                        ok: false,
                        message,
                        output: String::new(),
                    })
                }
            },
        }
    }

    async fn trash_empty(&self, allow_step_up: bool) {
        match self.call_result("fs.trash.empty", Value::Null).await {
            Ok(v) => {
                let removed = v.get("removed").and_then(Value::as_u64).unwrap_or(0);
                self.emitter.send(NetEvent::FsOpResult {
                    ok: true,
                    message: trash_empty_message(removed),
                    refresh_trash: true,
                });
            }
            Err(e) => match step_up_outcome(PendingAction::TrashEmpty, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action))
                }
                FailureOutcome::Error(message) => self.emitter.send(NetEvent::FsOpResult {
                    ok: false,
                    message,
                    refresh_trash: false,
                }),
            },
        }
    }

    async fn refresh_firewall_status(&self) {
        match self.call_result("firewall.status", Value::Null).await {
            Ok(v) => match serde_json::from_value::<FirewallStatusResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::FirewallStatus(r)),
                Err(e) => self.emitter.send(NetEvent::OpsError {
                    target: "net-firewall".into(),
                    message: format!("Некорректный ответ: {e}"),
                }),
            },
            Err(e) => self.emitter.send(NetEvent::OpsError {
                target: "net-firewall".into(),
                message: e.message(),
            }),
        }
    }

    async fn firewall_preview(&self, rules: Vec<FirewallRule>) {
        match self
            .call_result("firewall.preview", json!({"rules": rules}))
            .await
        {
            Ok(v) => match serde_json::from_value::<FirewallPreviewResponse>(v) {
                Ok(r) => self.emitter.send(NetEvent::FirewallPreview(r)),
                Err(e) => self
                    .emitter
                    .send(NetEvent::FirewallError(format!("Некорректный ответ: {e}"))),
            },
            Err(e) => self.emitter.send(NetEvent::FirewallError(e.message())),
        }
    }

    async fn firewall_apply(&self, rules: Vec<FirewallRule>, allow_step_up: bool) {
        let pending = PendingAction::FirewallApply {
            rules: rules.clone(),
        };
        match self
            .call_result("firewall.apply", json!({"rules": rules}))
            .await
        {
            Ok(v) => match serde_json::from_value::<FirewallApplyResponse>(v) {
                Ok(r) => {
                    self.emitter.send(NetEvent::FirewallApplied {
                        tx_id: r.tx_id,
                        expires_at_ms: r.expires_at_ms,
                    });
                    self.refresh_firewall_status().await;
                }
                Err(e) => {
                    self.emitter
                        .send(NetEvent::FirewallError(format!("Некорректный ответ: {e}")));
                    self.refresh_firewall_status().await;
                }
            },
            Err(e) => match step_up_outcome(pending, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action))
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::FirewallError(message));
                    self.refresh_firewall_status().await;
                }
            },
        }
    }

    async fn firewall_confirm(&self, tx_id: String, allow_step_up: bool) {
        let pending = PendingAction::FirewallConfirm {
            tx_id: tx_id.clone(),
        };
        match self
            .call_result("firewall.confirm", json!({"tx_id": tx_id}))
            .await
        {
            Ok(v) => match serde_json::from_value::<FirewallConfirmResponse>(v) {
                Ok(r) if r.ok => {
                    self.emitter.send(NetEvent::FirewallConfirmed);
                    self.refresh_firewall_status().await;
                }
                Ok(_) => {
                    self.emitter.send(NetEvent::FirewallError(
                        "Сервер не подтвердил транзакцию".into(),
                    ));
                    self.refresh_firewall_status().await;
                }
                Err(e) => {
                    self.emitter
                        .send(NetEvent::FirewallError(format!("Некорректный ответ: {e}")));
                    self.refresh_firewall_status().await;
                }
            },
            Err(e) => match step_up_outcome(pending, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action))
                }
                FailureOutcome::Error(message) => {
                    self.emitter.send(NetEvent::FirewallError(message));
                    self.refresh_firewall_status().await;
                }
            },
        }
    }

    async fn firewall_cancel(&self, tx_id: String) {
        match self
            .call_result("firewall.cancel", json!({"tx_id": tx_id}))
            .await
        {
            Ok(v) => match serde_json::from_value::<FirewallCancelResponse>(v) {
                Ok(r) if r.ok => {
                    self.emitter.send(NetEvent::FirewallCancelled);
                    self.refresh_firewall_status().await;
                }
                Ok(_) => {
                    self.emitter.send(NetEvent::FirewallError(
                        "Сервер не отменил транзакцию".into(),
                    ));
                    self.refresh_firewall_status().await;
                }
                Err(e) => {
                    self.emitter
                        .send(NetEvent::FirewallError(format!("Некорректный ответ: {e}")));
                    self.refresh_firewall_status().await;
                }
            },
            Err(e) => {
                self.emitter.send(NetEvent::FirewallError(e.message()));
                self.refresh_firewall_status().await;
            }
        }
    }

    async fn restore(&mut self, base_url: String, pin: String, profile: String) {
        self.profile = profile.clone();
        let base_url = match trihelm_client_core::normalize_base_url(&base_url) {
            Ok(u) => u,
            Err(e) => {
                self.emitter.send(NetEvent::RestoreResult {
                    ok: false,
                    error: Some(e),
                });
                return;
            }
        };
        let store = default_store(&self.data_dir);
        match Session::restore(&base_url, &pin, &profile, store).await {
            Ok(Some(session)) => match self.after_login(session, true).await {
                Ok(()) => {}
                Err(e) => self.emitter.send(NetEvent::RestoreResult {
                    ok: false,
                    error: Some(e),
                }),
            },
            Ok(None) => self.emitter.send(NetEvent::RestoreResult {
                ok: false,
                error: None,
            }),
            Err(e) => self.emitter.send(NetEvent::RestoreResult {
                ok: false,
                error: Some(e.message()),
            }),
        }
    }

    /// Local profile switch: drop the running connection without revoking the device or
    /// clearing its saved token, then restore the target profile's saved session.
    async fn switch_profile(&mut self, profile: String, base_url: String, pin: String) {
        self.pending_login = None;
        self.active_node = None;
        self.node_gen = self.node_gen.wrapping_add(1);
        self.node_poll_count = 0;
        if let Some(t) = self.take_term() {
            t.close().await;
        }
        if let Some(rpc) = self.rpc.take() {
            rpc.shutdown().await;
        }
        self.session_gen = self.session_gen.wrapping_add(1);
        self.session = None;
        self.profile = profile.clone();
        self.restore(base_url, pin, profile).await;
    }

    async fn begin_login(
        &mut self,
        base_url: String,
        pin: String,
        password: String,
        profile: String,
    ) {
        self.pending_login = None;
        let base_url = match trihelm_client_core::normalize_base_url(&base_url) {
            Ok(u) => u,
            Err(e) => {
                self.emitter.send(NetEvent::LoginFailed(e));
                return;
            }
        };
        let pin = pin.trim().to_lowercase();
        let api = match ApiClient::new(&base_url, &pin) {
            Ok(a) => Arc::new(a),
            Err(e) => {
                self.emitter.send(NetEvent::LoginFailed(e.message()));
                return;
            }
        };
        match Session::login_begin(&api, &password).await {
            Ok(mfa_ticket) => {
                self.pending_login = Some(PendingLogin {
                    api,
                    mfa_ticket,
                    profile,
                });
                self.emitter
                    .send(NetEvent::LoginPasswordVerified { base_url, pin });
            }
            Err(e) => self.emitter.send(NetEvent::LoginFailed(e.message())),
        }
    }

    async fn complete_login(&mut self, method: MfaMethod, code: String, device_name: String) {
        let Some(pending) = self.pending_login.as_ref() else {
            self.emitter.send(NetEvent::LoginFailed(
                "Сессия входа истекла: введите пароль заново".into(),
            ));
            return;
        };
        let api = pending.api.clone();
        let mfa_ticket = pending.mfa_ticket.clone();
        let profile = pending.profile.clone();
        let store = default_store(&self.data_dir);
        let name = if device_name.trim().is_empty() {
            trihelm_client_core::default_device_name()
        } else {
            device_name.trim().to_string()
        };
        match Session::login_complete(api, &profile, store, &mfa_ticket, method, &code, &name).await
        {
            Ok(session) => {
                self.pending_login = None;
                if let Err(e) = self.after_login(session, false).await {
                    self.emitter.send(NetEvent::LoginFailed(e));
                }
            }
            Err(e) => self.emitter.send(NetEvent::LoginFailed(e.message())),
        }
    }

    async fn after_login(&mut self, session: Arc<Session>, restored: bool) -> Result<(), String> {
        self.pending_login = None;
        self.profile = session.profile.clone();
        self.session_gen = self.session_gen.wrapping_add(1);
        let generation = self.session_gen;
        let info = session.info().await.map_err(|e| e.message())?;
        let rpc = Arc::new(
            RpcClient::connect(session.clone())
                .await
                .map_err(|e| e.message())?,
        );
        let _ = rpc.subscribe(&["monitor"]).await;

        // Forward RPC notifications.
        let mut notes = rpc.notifications();
        let em = self.emitter.clone();
        let cmd_tx = self.cmd_tx.clone();
        spawn_task(async move {
            loop {
                match notes.recv().await {
                    Ok(n) => match n.method.as_str() {
                        "monitor.tick" => {
                            if let Some(p) = n.params
                                && let Ok(s) = serde_json::from_value::<MonitorSnapshot>(p)
                            {
                                em.send(NetEvent::Tick(s));
                            }
                        }
                        "monitor.alert" => {
                            if let Some(p) = n.params
                                && let Ok(a) = serde_json::from_value::<AlertEvent>(p)
                            {
                                em.send(NetEvent::Alert(a));
                            }
                        }
                        "core.revoked" => {
                            // Tear down the session on the worker; it closes RPC/terminal and emits LoggedOut.
                            let _ = cmd_tx.send(NetCmd::RemoteRevoked { generation });
                            break;
                        }
                        _ => {}
                    },
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        // Forward connection state changes.
        let mut state = rpc.state();
        let em = self.emitter.clone();
        spawn_task(async move {
            loop {
                if state.changed().await.is_err() {
                    break;
                }
                let s = state.borrow().clone();
                em.send(NetEvent::Connection(s));
            }
        });

        self.emitter.send(NetEvent::LoggedIn {
            user: session.user(),
            device: session.device(),
            info,
            restored,
        });
        self.session = Some(session.clone());
        self.rpc = Some(rpc.clone());
        self.active_node = None;
        self.node_gen = self.node_gen.wrapping_add(1);
        self.node_poll_count = 0;

        if let Ok(v) = self.call_result("monitor.snapshot.get", Value::Null).await
            && let Ok(s) = serde_json::from_value::<MonitorSnapshot>(v)
        {
            self.emitter.send(NetEvent::Snapshot(s));
        }
        if let Ok(v) = self
            .call_result(
                "monitor.processes.list",
                json!({"sort": "cpu", "limit": 200, "filter": ""}),
            )
            .await
            && let Ok(p) = serde_json::from_value::<ProcessesResponse>(v)
        {
            self.emitter.send(NetEvent::Processes(p));
        }
        if let Ok(v) = self.call_result("monitor.alerts.list", Value::Null).await
            && let Ok(a) = serde_json::from_value::<AlertsResponse>(v)
        {
            self.emitter.send(NetEvent::Alerts(a));
        }
        self.refresh_audit().await;
        if let Ok(d) = session.devices().await {
            self.emitter.send(NetEvent::Devices(d));
        }
        if let Ok(v) = self
            .call_result("terminal.sessions.list", Value::Null)
            .await
            && let Ok(list) = serde_json::from_value::<TerminalListResponse>(v)
        {
            self.emitter.send(NetEvent::TerminalList(list));
        }
        Ok(())
    }

    async fn logout(&mut self) {
        self.pending_login = None;
        self.active_node = None;
        self.node_gen = self.node_gen.wrapping_add(1);
        self.node_poll_count = 0;
        if let Some(t) = self.take_term() {
            t.close().await;
        }
        if let Some(rpc) = self.rpc.take() {
            rpc.shutdown().await;
        }
        let outcome = match self.session.take() {
            Some(session) => session.logout().await,
            None => Ok(trihelm_client_core::LogoutOutcome {
                server_revoked: true,
                local_cleared: true,
                server_error: None,
                local_error: None,
            }),
        };
        // Ignore any core.revoked notification queued by our own logout.
        self.session_gen = self.session_gen.wrapping_add(1);
        // Manual logout is never a remote revocation; the explicit toast below reports the outcome.
        self.emitter.send(NetEvent::LoggedOut { revoked: false });
        match outcome {
            Ok(out) => {
                if out.server_revoked && out.local_cleared {
                    self.emitter.toast(ToastKind::Info, "Вы вышли из панели");
                } else if out.server_revoked && !out.local_cleared {
                    let detail = out
                        .local_error
                        .unwrap_or_else(|| "не удалось очистить локальное хранилище".into());
                    self.emitter.toast(
                        ToastKind::Error,
                        format!(
                            "Вы вышли из панели, но локальный токен не удалён ({detail}). Закройте приложение и очистите хранилище."
                        ),
                    );
                } else if out.local_cleared {
                    let detail = out
                        .server_error
                        .unwrap_or_else(|| "сервер не ответил".into());
                    self.emitter.toast(
                        ToastKind::Error,
                        format!(
                            "Локальная сессия закрыта, но сервер не подтвердил отзыв устройства ({detail}). Проверьте список устройств после входа."
                        ),
                    );
                } else {
                    let server = out
                        .server_error
                        .unwrap_or_else(|| "сервер не ответил".into());
                    let local = out
                        .local_error
                        .unwrap_or_else(|| "ошибка локального хранилища".into());
                    self.emitter.toast(
                        ToastKind::Error,
                        format!(
                            "Сессия закрыта, но отзыв на сервере не подтверждён ({server}) и локальный токен не удалён ({local}). Закройте приложение и отзовите устройство вручную."
                        ),
                    );
                }
            }
            Err(e) => {
                self.emitter.toast(
                    ToastKind::Error,
                    format!("Не удалось завершить сеанс: {}", e.message()),
                );
            }
        }
    }

    /// The server revoked this device: stop all work, forget the dead token, notify UI.
    async fn remote_revoked(&mut self) {
        self.pending_login = None;
        self.active_node = None;
        self.node_gen = self.node_gen.wrapping_add(1);
        self.node_poll_count = 0;
        if let Some(t) = self.take_term() {
            t.close().await;
        }
        if let Some(rpc) = self.rpc.take() {
            rpc.shutdown().await;
        }
        if let Some(session) = self.session.take() {
            let _ = session.store.clear(&session.profile);
        }
        // Invalidate any in-flight terminal and notification streams from the old session.
        self.term_gen = self.term_gen.wrapping_add(1);
        self.session_gen = self.session_gen.wrapping_add(1);
        self.emitter.send(NetEvent::LoggedOut { revoked: true });
    }

    async fn refresh_audit(&self) {
        if let Some(rpc) = &self.rpc {
            match rpc.request("audit.list", json!({"limit": 100})).await {
                Ok(v) => {
                    let events = v
                        .get("events")
                        .and_then(|e| e.as_array())
                        .cloned()
                        .unwrap_or_default();
                    self.emitter.send(NetEvent::Audit(events));
                }
                Err(e) => self.emitter.send(NetEvent::AuditFailed(e.message())),
            }
        } else {
            self.emitter
                .send(NetEvent::AuditFailed("Нет подключения к серверу".into()));
        }
    }

    async fn signal(&self, pid: u32, start_time: u64, signal: String, allow_step_up: bool) {
        if self.rpc.is_none() {
            return;
        }
        match self
            .call_result(
                "monitor.process.signal",
                json!({"pid": pid, "start_time": start_time, "signal": signal}),
            )
            .await
        {
            Ok(_) => self.emitter.toast(
                ToastKind::Success,
                format!("Сигнал {signal} отправлен процессу {pid}"),
            ),
            Err(e) => match signal_failure(pid, start_time, signal, &e, allow_step_up) {
                FailureOutcome::StepUp(action) => {
                    self.emitter.send(NetEvent::StepUpRequired(action));
                }
                FailureOutcome::Error(message) => {
                    self.emitter.toast(ToastKind::Error, message);
                }
            },
        }
    }

    async fn step_up_and(&mut self, action: PendingAction, code: String, method: MfaMethod) {
        let Some(session) = &self.session else { return };
        match session.step_up(method, &code).await {
            Ok(_) => {
                self.emitter.send(NetEvent::StepUpSucceeded);
                match action {
                    PendingAction::Signal {
                        pid,
                        start_time,
                        signal,
                    } => self.signal(pid, start_time, signal, false).await,
                    PendingAction::PairStart => match session.pair_start().await {
                        Ok(p) => self.emitter.send(NetEvent::PairCode {
                            code: p.code,
                            expires_in: p.expires_in,
                        }),
                        Err(e) => self.emitter.toast(ToastKind::Error, e.message()),
                    },
                    PendingAction::RegenerateRecovery => {
                        match session.regenerate_recovery_codes().await {
                            Ok(codes) => self.emitter.send(NetEvent::RecoveryCodes(codes)),
                            Err(e) => self.emitter.toast(ToastKind::Error, e.message()),
                        }
                    }
                    PendingAction::Logout => self.logout().await,
                    PendingAction::RevokeDevice { id, .. } => {
                        match session.revoke_device(&id).await {
                            Ok(true) => {
                                self.emitter
                                    .toast(ToastKind::Success, "Устройство отозвано");
                                self.emitter.send(NetEvent::PairCodeCleared);
                                if let Ok(d) = session.devices().await {
                                    self.emitter.send(NetEvent::Devices(d));
                                }
                            }
                            Ok(false) => self
                                .emitter
                                .toast(ToastKind::Info, "Устройство уже отозвано"),
                            Err(e) => self.emitter.toast(ToastKind::Error, e.message()),
                        }
                    }
                    // Profile/policy deletion is confirmed locally and never requests step-up.
                    PendingAction::TerminalProfileDelete { .. }
                    | PendingAction::ServerProfileDelete { .. }
                    | PendingAction::PolicyDelete { .. } => {}
                    PendingAction::StorageRaidCreate { .. }
                    | PendingAction::StorageRaidStop { .. }
                    | PendingAction::StorageLuksFormat { .. }
                    | PendingAction::StorageLuksOpen { .. }
                    | PendingAction::StorageLuksClose { .. } => {
                        self.storage_action(action, false).await;
                    }
                    PendingAction::PolicyRemediate { id } => {
                        self.policy_remediate(id, false).await;
                    }
                    PendingAction::PluginCall {
                        plugin,
                        method,
                        params,
                    } => {
                        self.plugin_call(plugin, method, params, false).await;
                    }
                    PendingAction::ProxyEnable
                    | PendingAction::ProxyDisable
                    | PendingAction::ProxyRouteSet { .. }
                    | PendingAction::ProxyRouteDelete { .. }
                    | PendingAction::ProxyIssue { .. } => {
                        self.proxy_action(action, false).await;
                    }
                    PendingAction::TerminalKill { session_id } => {
                        if self.rpc.is_some() {
                            match self
                                .call_result(
                                    "terminal.sessions.close",
                                    json!({"session_id": session_id}),
                                )
                                .await
                            {
                                Ok(_) => {
                                    self.emitter.send(NetEvent::TerminalRemoved {
                                        session_id: session_id.clone(),
                                    });
                                    self.emitter
                                        .toast(ToastKind::Info, "Сессия терминала закрыта");
                                }
                                Err(e) => self.emitter.toast(ToastKind::Error, e.message()),
                            }
                        }
                    }
                    PendingAction::DockerAction { id, action, .. } => {
                        match self
                            .call_result(
                                "docker.container.action",
                                json!({"id": id, "action": action}),
                            )
                            .await
                        {
                            Ok(v) => {
                                let msg = serde_json::from_value::<OpsActionResponse>(v)
                                    .map(|r| r.message)
                                    .unwrap_or_else(|_| "Готово".into());
                                self.emitter.toast(ToastKind::Success, msg);
                            }
                            Err(e) => self.emitter.toast(ToastKind::Error, e.message()),
                        }
                        self.refresh_docker_containers().await;
                    }
                    PendingAction::ServiceAction {
                        name,
                        scope,
                        action,
                    } => {
                        self.service_action(name, scope, action, false).await;
                    }
                    PendingAction::ComposeAction { project, action } => {
                        self.compose_action(project, action, false).await;
                    }
                    PendingAction::TrashEmpty => {
                        self.trash_empty(false).await;
                    }
                    PendingAction::FirewallApply { rules } => {
                        self.firewall_apply(rules, false).await;
                    }
                    PendingAction::FirewallConfirm { tx_id } => {
                        self.firewall_confirm(tx_id, false).await;
                    }
                    PendingAction::FsMkdir { path, name } => {
                        self.fs_mkdir(path, name).await;
                    }
                    PendingAction::FsRename { path, new_name } => {
                        self.fs_rename(path, new_name).await;
                    }
                    PendingAction::FsMove {
                        paths,
                        dest_dir,
                        on_conflict,
                    } => {
                        self.fs_batch("fs.move", paths, dest_dir, on_conflict, "Перенесено", false)
                            .await;
                    }
                    PendingAction::FsCopy {
                        paths,
                        dest_dir,
                        on_conflict,
                    } => {
                        self.fs_batch(
                            "fs.copy",
                            paths,
                            dest_dir,
                            on_conflict,
                            "Скопировано",
                            false,
                        )
                        .await;
                    }
                    PendingAction::TrashRestore { id, .. } => {
                        self.trash_restore(id).await;
                    }
                    PendingAction::TrashDelete { id, name } => {
                        self.trash_delete(id, name, false).await;
                    }
                    PendingAction::ApplyUpdate { .. } => {
                        // Updates are applied from Settings confirmation, not step-up.
                    }
                    PendingAction::ApplyReleaseUpdate { client, server } => {
                        self.apply_release_update(client, server, false).await;
                    }
                    PendingAction::FleetJoinToken => {
                        self.create_fleet_join_token(false).await;
                    }
                    PendingAction::UserRoleUpdate { id, role } => {
                        self.user_role_set(id, role, false).await;
                    }
                    PendingAction::UserDelete { id, .. } => {
                        self.user_delete(id, false).await;
                    }
                    PendingAction::StackDeploy { request } => {
                        self.stack_deploy(request, false).await;
                    }
                    PendingAction::PackagesUpgrade => {
                        self.packages_upgrade(false).await;
                    }
                    PendingAction::FsDelete {
                        path,
                        refresh_path,
                        name,
                        hidden,
                    } => {
                        self.fs_delete(path, refresh_path, hidden, name, false)
                            .await;
                    }
                    PendingAction::FsUpload {
                        local_path,
                        remote_path,
                        overwrite,
                    } => {
                        self.fs_upload(local_path, remote_path, overwrite, false)
                            .await;
                    }
                    PendingAction::TokenCreate { request } => {
                        self.create_api_token(request, false).await;
                    }
                    PendingAction::TunnelEnable => {
                        self.tunnel_enable(false).await;
                    }
                    PendingAction::TunnelDisable => {
                        self.tunnel_disable(false).await;
                    }
                    PendingAction::HostUserCreate { request } => {
                        let params = serde_json::to_value(&request).unwrap_or(Value::Null);
                        self.host_users_mutation(
                            "host.users.create",
                            params,
                            PendingAction::HostUserCreate { request },
                            "Пользователь создан",
                            false,
                        )
                        .await;
                    }
                    PendingAction::HostUserUpdate { request } => {
                        let params = serde_json::to_value(&request).unwrap_or(Value::Null);
                        self.host_users_mutation(
                            "host.users.update",
                            params,
                            PendingAction::HostUserUpdate { request },
                            "Пользователь обновлён",
                            false,
                        )
                        .await;
                    }
                    PendingAction::HostUserDelete { request } => {
                        let params = serde_json::to_value(&request).unwrap_or(Value::Null);
                        self.host_users_mutation(
                            "host.users.delete",
                            params,
                            PendingAction::HostUserDelete { request },
                            "Пользователь удалён",
                            false,
                        )
                        .await;
                    }
                    PendingAction::HostGroupCreate { name } => {
                        self.host_users_mutation(
                            "host.groups.create",
                            json!({"name": name}),
                            PendingAction::HostGroupCreate { name },
                            "Группа создана",
                            false,
                        )
                        .await;
                    }
                    PendingAction::HostGroupDelete { name } => {
                        self.host_users_mutation(
                            "host.groups.delete",
                            json!({"name": name}),
                            PendingAction::HostGroupDelete { name },
                            "Группа удалена",
                            false,
                        )
                        .await;
                    }
                    PendingAction::BackupCreate => {
                        self.backup_create(false).await;
                    }
                    PendingAction::BackupRestore { id } => {
                        self.backup_restore(id, false).await;
                    }
                }
            }
            Err(e) => self.emitter.send(NetEvent::StepUpFailed(e.message())),
        }
    }

    async fn refresh_profiles(&self) {
        if self.rpc.is_none() {
            self.emitter.send(NetEvent::OpsError {
                target: "term-profiles".into(),
                message: "Нет подключения к серверу".into(),
            });
            return;
        }
        match self
            .call_result("terminal.profiles.list", Value::Null)
            .await
        {
            Ok(v) => match serde_json::from_value::<SshProfileListResponse>(v) {
                Ok(list) => self.emitter.send(NetEvent::TerminalProfiles(list.profiles)),
                Err(e) => self.emitter.send(NetEvent::OpsError {
                    target: "term-profiles".into(),
                    message: format!("Некорректный ответ: {e}"),
                }),
            },
            Err(e) => self.emitter.send(NetEvent::OpsError {
                target: "term-profiles".into(),
                message: e.message(),
            }),
        }
    }

    async fn terminal_connect(&mut self, session_id: String) {
        let Some(session) = self.session.clone() else {
            return;
        };
        if let Some(old) = self.take_term() {
            old.close().await;
        }
        self.term_gen = self.term_gen.wrapping_add(1);
        let generation = self.term_gen;
        match TerminalClient::connect_node(
            session,
            session_id.clone(),
            Some(0),
            self.active_node.clone(),
        )
        .await
        {
            Ok(client) => {
                let client = Arc::new(client);
                self.set_term(Some(client.clone()));
                self.emitter.send(NetEvent::TerminalConnected {
                    session_id,
                    generation,
                });
                let mut ev = client.events();
                let em = self.emitter.clone();
                spawn_task(async move {
                    loop {
                        match ev.recv().await {
                            Ok(TermEvent::Output(data)) => {
                                em.send(NetEvent::TerminalOutput { generation, data })
                            }
                            Ok(TermEvent::Meta { stale, .. }) => {
                                em.send(NetEvent::TerminalMeta { generation, stale })
                            }
                            Ok(TermEvent::Exit(code)) => {
                                em.send(NetEvent::TerminalExit { generation, code })
                            }
                            Ok(TermEvent::Reconnecting { attempt }) => {
                                em.send(NetEvent::TerminalReconnecting {
                                    generation,
                                    attempt,
                                })
                            }
                            Ok(TermEvent::Closed) => {
                                em.send(NetEvent::TerminalClosed { generation });
                                break;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
            }
            Err(e) => {
                let message = e.message();
                self.emitter.toast(
                    ToastKind::Error,
                    format!("Не удалось открыть терминал: {message}"),
                );
                self.emitter.send(NetEvent::TerminalConnectFailed {
                    session_id,
                    message,
                });
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", allow(clippy::needless_return))]
    async fn check_update(&self) {
        self.emitter.send(NetEvent::UpdateCheckStarted);
        let server_result = self.call_result("updates.check", Value::Null).await;
        let mut server_status: Option<UpdateStatusResponse> = None;
        if let Ok(v) = &server_result {
            match serde_json::from_value::<UpdateStatusResponse>(v.clone()) {
                Ok(st) => {
                    server_status = Some(st.clone());
                    self.emitter.send(NetEvent::ServerUpdateStatus(st));
                }
                Err(e) => {
                    self.emitter.send(NetEvent::UpdateStatus(format!(
                        "Некорректный ответ проверки обновлений: {e}"
                    )));
                    return;
                }
            }
        }

        if !client_self_update_supported() {
            match &server_result {
                Ok(_) => {
                    let text = match server_status.as_ref() {
                        Some(st) if st.server_update_available => format!(
                            "Доступно обновление сервера {}",
                            st.latest_version.as_deref().unwrap_or("")
                        ),
                        _ => "Установлена последняя версия".into(),
                    };
                    self.emitter.send(NetEvent::UpdateStatus(text));
                }
                Err(e) => {
                    self.emitter.send(NetEvent::UpdateStatus(format!(
                        "Не удалось проверить обновления: {}",
                        e.message()
                    )));
                }
            }
            return;
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let Some(session) = &self.session else {
                return;
            };
            match check_and_download(&session.api, UPDATE_PUBLIC_KEY, trihelm_protocol::VERSION)
                .await
            {
                Ok(Some(dl)) => {
                    let version = dl.manifest.version.clone();
                    match stage_update(&dl, &self.data_dir.join("updates")) {
                        Ok(path) => {
                            self.emitter.send(NetEvent::UpdateReady {
                                version: version.clone(),
                                path: path.display().to_string(),
                            });
                            let server_too = server_status.as_ref().is_some_and(|st| {
                                st.server_update_available
                                    && st.latest_version.as_deref() == Some(version.as_str())
                            });
                            let text = if server_too {
                                format!(
                                    "Доступно обновление {version} для сервера и клиента: загружено и проверено"
                                )
                            } else {
                                format!("Доступно обновление {version}: загружено и проверено")
                            };
                            self.emitter.send(NetEvent::UpdateStatus(text));
                        }
                        Err(e) => {
                            self.emitter.send(NetEvent::UpdateCleared);
                            self.emitter.send(NetEvent::UpdateStatus(format!(
                                "Ошибка подготовки обновления: {}",
                                e.message()
                            )));
                        }
                    }
                }
                Ok(None) => {
                    self.emitter.send(NetEvent::UpdateCleared);
                    let text = match server_status.as_ref() {
                        Some(st) if st.server_update_available => format!(
                            "Доступно обновление сервера {}",
                            st.latest_version.as_deref().unwrap_or("")
                        ),
                        _ => "Установлена последняя версия".into(),
                    };
                    self.emitter.send(NetEvent::UpdateStatus(text));
                }
                Err(e) => {
                    self.emitter.send(NetEvent::UpdateCleared);
                    let text = match &server_result {
                        Err(server_err) => {
                            format!("Не удалось проверить обновления: {}", server_err.message())
                        }
                        Ok(_) => format!("Не удалось проверить обновления: {}", e.message()),
                    };
                    self.emitter.send(NetEvent::UpdateStatus(text));
                }
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", allow(clippy::needless_return))]
    async fn apply_release_update(
        &mut self,
        client: Option<(String, String)>,
        server: Option<String>,
        allow_step_up: bool,
    ) {
        if let Some(version) = &server {
            let action = PendingAction::ApplyReleaseUpdate {
                client: client.clone(),
                server: server.clone(),
            };
            match self.call_result("updates.apply", json!({})).await {
                Ok(v) => {
                    if let Some(value) = v.get("status")
                        && let Ok(status) =
                            serde_json::from_value::<UpdateStatusResponse>(value.clone())
                    {
                        self.emitter.send(NetEvent::ServerUpdateStatus(status));
                    }
                    let msg = format!("Сервер обновляется до версии {version}…");
                    self.emitter.send(NetEvent::ServerUpdateApplying(msg));
                }
                Err(e) => match step_up_outcome(action, &e, allow_step_up) {
                    FailureOutcome::StepUp(action) => {
                        self.emitter.send(NetEvent::StepUpRequired(action));
                        return;
                    }
                    FailureOutcome::Error(message) => {
                        if client.is_some() && server_update_response_lost(&e) {
                            self.emitter.send(NetEvent::UpdateStatus(
                                "Сервер перезапускается; обновляю клиент…".into(),
                            ));
                        } else {
                            self.emitter.send(NetEvent::UpdateApplyFailed(message));
                            return;
                        }
                    }
                },
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        if client_self_update_supported()
            && let Some((version, path)) = client
        {
            let exe = match std::env::current_exe() {
                Ok(e) => e,
                Err(e) => {
                    self.emitter.send(NetEvent::UpdateApplyFailed(format!(
                        "Не удалось определить путь к приложению: {e}"
                    )));
                    return;
                }
            };
            match trihelm_client_core::updater::spawn_apply_helper(
                std::path::Path::new(&path),
                &exe,
            ) {
                Ok(()) => {
                    self.emitter.send(NetEvent::UpdateApplying);
                    self.emitter.send(NetEvent::UpdateStatus(format!(
                        "Обновление {version} установлено, перезапуск…"
                    )));
                }
                Err(e) => self.emitter.send(NetEvent::UpdateApplyFailed(format!(
                    "Не удалось запустить обновление: {}",
                    e.message()
                ))),
            }
        }
    }
}

/// Whether the release manifest's desktop package can replace this process.
/// Release `latest.json` ships the Windows desktop executable; other desktop
/// targets (Linux build for UI checks) still update the server only.
fn client_self_update_supported() -> bool {
    cfg!(target_os = "windows")
}

/// A server restart after `updates.apply` can close the WebSocket before the
/// response reaches the client; the server side may already be updated, so the
/// client update should still proceed instead of leaving the old client running.
fn server_update_response_lost(err: &ClientError) -> bool {
    match err {
        ClientError::Disconnected | ClientError::Timeout | ClientError::Transport(_) => true,
        ClientError::Rpc(e) => e.message.contains("соединение потеряно"),
        _ => false,
    }
}

/// Unused timeout helper kept for future update polling intervals.
#[allow(dead_code)]
pub fn update_interval() -> Duration {
    Duration::from_secs(24 * 3600)
}

#[cfg(test)]
mod tests {
    use super::*;
    use trihelm_protocol::{ApiError, ERR_INTERNAL, ERR_STEP_UP_REQUIRED, RpcError};

    #[test]
    fn client_self_update_is_only_supported_on_windows() {
        assert_eq!(client_self_update_supported(), cfg!(target_os = "windows"));
    }

    #[test]
    fn server_update_disconnect_does_not_block_client_update() {
        assert!(server_update_response_lost(&ClientError::Disconnected));
        assert!(server_update_response_lost(&ClientError::Timeout));
        let lost = ClientError::Rpc(RpcError::new(
            trihelm_protocol::ERR_INVALID_STATE,
            "соединение потеряно",
        ));
        assert!(server_update_response_lost(&lost));
        let denied = ClientError::Rpc(RpcError::new(ERR_INTERNAL, "отказано"));
        assert!(!server_update_response_lost(&denied));
    }

    fn rpc_step_up() -> ClientError {
        ClientError::Rpc(RpcError::new(
            ERR_STEP_UP_REQUIRED,
            "Требуется повторное подтверждение TOTP",
        ))
    }

    #[test]
    fn service_logs_params_include_lines_and_omit_empty_filters() {
        let params = service_logs_params(
            "demo-web.service",
            "user",
            500,
            Some("1 hour ago".into()),
            Some("err".into()),
        );
        assert_eq!(params["name"], "demo-web.service");
        assert_eq!(params["scope"], "user");
        assert_eq!(params["lines"], 500);
        assert_eq!(params["since"], "1 hour ago");
        assert_eq!(params["priority"], "err");

        let defaults = service_logs_params("x.service", "system", 120, Some("  ".into()), None);
        assert_eq!(defaults["lines"], 120);
        assert!(defaults.get("since").is_none());
        assert!(defaults.get("priority").is_none());
    }

    #[test]
    fn docker_logs_params_only_include_provided_filters() {
        let defaults = docker_logs_params("9f2c1a4b7e", None, None, None);
        assert_eq!(defaults, json!({"id": "9f2c1a4b7e"}));
        let full = docker_logs_params("9f2c1a4b7e", Some(50), Some(1_800_000_000), Some(true));
        assert_eq!(
            full,
            json!({
                "id": "9f2c1a4b7e",
                "tail": 50,
                "since": 1_800_000_000u64,
                "timestamps": true,
            })
        );
    }

    #[test]
    fn fs_search_params_and_batch_summary_map_to_messages() {
        let params = fs_search_params("/home/admin", "отчёт");
        assert_eq!(
            params,
            json!({"root": "/home/admin", "query": "отчёт", "limit": 200})
        );
        let ok = FsBatchResponse {
            ok: true,
            results: vec![
                FsEntryResult {
                    source: "/a".into(),
                    target: Some("/b/a".into()),
                    error: None,
                },
                FsEntryResult {
                    source: "/c".into(),
                    target: Some("/b/c".into()),
                    error: None,
                },
            ],
        };
        assert_eq!(
            fs_batch_summary(&ok, "Скопировано"),
            (true, "Скопировано: 2".into())
        );
        let partial = FsBatchResponse {
            ok: false,
            results: vec![FsEntryResult {
                source: "/a".into(),
                target: None,
                error: Some("Имя уже занято".into()),
            }],
        };
        let (is_ok, message) = fs_batch_summary(&partial, "Перенесено");
        assert!(!is_ok);
        assert!(message.contains("/a") && message.contains("Имя уже занято"));
    }

    #[test]
    fn trash_empty_message_covers_zero_and_count() {
        assert_eq!(trash_empty_message(0), "Корзина уже пуста");
        assert_eq!(trash_empty_message(3), "Корзина очищена, удалено: 3");
    }

    #[test]
    fn step_up_outcome_handles_rpc_1003_without_looping() {
        let action = PendingAction::ServiceAction {
            name: "nginx.service".into(),
            scope: "system".into(),
            action: "restart".into(),
        };
        assert!(is_step_up_error(&rpc_step_up()));
        assert_eq!(
            step_up_outcome(action.clone(), &rpc_step_up(), true),
            FailureOutcome::StepUp(action.clone())
        );
        // Replay after a successful step-up must not ask for step-up again.
        assert_eq!(
            step_up_outcome(action.clone(), &rpc_step_up(), false),
            FailureOutcome::Error("Требуется повторное подтверждение TOTP".into())
        );
        let other = ClientError::Rpc(RpcError::new(ERR_INTERNAL, "boom"));
        assert!(!is_step_up_error(&other));
        assert_eq!(
            step_up_outcome(action.clone(), &other, true),
            FailureOutcome::Error("boom".into())
        );
        let transport = ClientError::Transport("нет связи".into());
        assert_eq!(
            step_up_outcome(action, &transport, true),
            FailureOutcome::Error("сеть: нет связи".into())
        );
    }

    #[test]
    fn step_up_outcome_also_accepts_api_step_up_required() {
        let action = PendingAction::ComposeAction {
            project: "panel".into(),
            action: "restart".into(),
        };
        let err = ClientError::Api {
            status: 403,
            error: ApiError::new("step_up_required", "Нужен TOTP"),
        };
        assert!(is_step_up_error(&err));
        assert_eq!(
            step_up_outcome(action.clone(), &err, true),
            FailureOutcome::StepUp(action)
        );
    }

    #[test]
    fn pending_action_messages_cover_compose_and_trash() {
        let compose = PendingAction::ComposeAction {
            project: "panel".into(),
            action: "down".into(),
        };
        let msg = compose.step_up_message();
        assert!(msg.contains("panel") && msg.contains("down"));
        assert!(
            PendingAction::TrashEmpty
                .step_up_message()
                .contains("корзины")
        );
    }

    #[test]
    fn terminal_create_params_include_ssh_profile_only_when_set() {
        assert_eq!(
            terminal_create_params(120, 32, None),
            json!({"cols": 120, "rows": 32})
        );
        assert_eq!(
            terminal_create_params(90, 24, Some("  ")),
            json!({"cols": 90, "rows": 24})
        );
        assert_eq!(
            terminal_create_params(120, 32, Some("profile-1")),
            json!({"cols": 120, "rows": 32, "ssh_profile": "profile-1"})
        );
    }

    #[test]
    fn ssh_profile_create_params_omit_empty_key_path() {
        assert_eq!(
            ssh_profile_create_params("Дом", "server", 22, "admin", None),
            json!({"name": "Дом", "host": "server", "port": 22, "user": "admin"})
        );
        assert_eq!(
            ssh_profile_create_params("Дом", "server", 22, "admin", Some(" ")),
            json!({"name": "Дом", "host": "server", "port": 22, "user": "admin"})
        );
        assert_eq!(
            ssh_profile_create_params(
                "Дом",
                "192.0.2.10",
                2222,
                "admin",
                Some("/home/admin/.ssh/id_ed25519"),
            ),
            json!({
                "name": "Дом",
                "host": "192.0.2.10",
                "port": 2222,
                "user": "admin",
                "key_path": "/home/admin/.ssh/id_ed25519",
            })
        );
    }

    #[test]
    fn firewall_pending_actions_and_step_up_outcome() {
        let rules = vec![FirewallRule {
            id: "tcp-8080".into(),
            action: FirewallAction::Block,
            proto: "tcp".into(),
            port: 8080,
            sources: Vec::new(),
        }];
        let apply = PendingAction::FirewallApply {
            rules: rules.clone(),
        };
        let message = apply.step_up_message();
        assert!(message.contains("защиты портов"));
        assert!(message.contains("1"));
        let confirm = PendingAction::FirewallConfirm {
            tx_id: "tx-1".into(),
        };
        assert!(confirm.step_up_message().contains("firewall"));
        assert_eq!(
            step_up_outcome(apply.clone(), &rpc_step_up(), true),
            FailureOutcome::StepUp(apply.clone())
        );
        assert!(matches!(
            step_up_outcome(apply, &rpc_step_up(), false),
            FailureOutcome::Error(_)
        ));
        assert!(matches!(
            step_up_outcome(confirm, &ClientError::Transport("нет связи".into()), true),
            FailureOutcome::Error(ref message) if message.contains("нет связи")
        ));
    }
    #[test]
    fn hub_local_methods_stay_on_hub_when_remote_node_selected() {
        assert!(is_hub_local_method("fleet.nodes.list"));
        assert!(is_hub_local_method("fleet.node.rpc"));
        assert!(is_hub_local_method("core.hello"));
        assert!(is_hub_local_method("audit.list"));
        assert!(is_hub_local_method("notify.status"));
        assert!(is_hub_local_method("notify.test"));
        assert!(!is_hub_local_method("monitor.snapshot.get"));
        assert!(!is_hub_local_method("docker.containers.list"));
        assert!(!is_hub_local_method("terminal.sessions.create"));
        assert!(!is_hub_local_method("terminal.profiles.list"));
        assert!(!is_hub_local_method("services.action"));
        assert!(!is_hub_local_method("policy.list"));
        assert!(!is_hub_local_method("policy.evaluate"));
    }

    fn disconnected_worker() -> (Worker, std::sync::mpsc::Receiver<NetEvent>) {
        let (cmd_tx, _cmd_rx) = unbounded_channel();
        let (evt_tx, evt_rx) = std::sync::mpsc::channel();
        let waker: Waker = Arc::new(|| {});
        let worker = Worker {
            emitter: Emitter { tx: evt_tx, waker },
            data_dir: std::env::temp_dir(),
            cmd_tx,
            session: None,
            rpc: None,
            term: None,
            term_slot: Arc::new(parking_lot::Mutex::new(None)),
            pending_login: None,
            profile: "default".into(),
            term_gen: 0,
            session_gen: 0,
            active_node: None,
            node_gen: 0,
            node_poll_count: 0,
        };
        (worker, evt_rx)
    }

    fn drain_events(rx: &std::sync::mpsc::Receiver<NetEvent>) -> Vec<NetEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            out.push(ev);
        }
        out
    }

    #[test]
    fn signal_replay_branch_reports_error_without_asking_step_up() {
        let initial = signal_failure(2481, 1000, "SIGTERM".into(), &rpc_step_up(), true);
        assert_eq!(
            initial,
            FailureOutcome::StepUp(PendingAction::Signal {
                pid: 2481,
                start_time: 1000,
                signal: "SIGTERM".into(),
            })
        );
        let replay = signal_failure(2481, 1000, "SIGTERM".into(), &rpc_step_up(), false);
        assert_eq!(
            replay,
            FailureOutcome::Error("Требуется повторное подтверждение TOTP".into())
        );
    }

    #[test]
    fn files_step_up_outcomes_cover_raw_and_replay_paths() {
        let actions = [
            PendingAction::FsDelete {
                path: "/home/admin/a".into(),
                refresh_path: "/home/admin".into(),
                name: "a".into(),
                hidden: false,
            },
            PendingAction::FsMove {
                paths: vec!["/home/admin/a".into()],
                dest_dir: "/home/admin/b".into(),
                on_conflict: ConflictPolicy::Overwrite,
            },
            PendingAction::FsCopy {
                paths: vec!["/home/admin/a".into()],
                dest_dir: "/home/admin/b".into(),
                on_conflict: ConflictPolicy::Overwrite,
            },
            PendingAction::TrashDelete {
                id: "trash-1".into(),
                name: "a".into(),
            },
            PendingAction::TrashEmpty,
        ];
        for action in actions {
            assert_eq!(
                step_up_outcome(action.clone(), &rpc_step_up(), true),
                FailureOutcome::StepUp(action.clone())
            );
            assert!(matches!(
                step_up_outcome(action, &rpc_step_up(), false),
                FailureOutcome::Error(_)
            ));
        }
    }

    #[tokio::test]
    async fn firewall_error_paths_refresh_status() {
        let (worker, rx) = disconnected_worker();
        worker.firewall_apply(Vec::new(), false).await;
        let evs = drain_events(&rx);
        assert!(matches!(evs.first(), Some(NetEvent::FirewallError(_))));
        assert!(
            evs.iter().any(
                |ev| matches!(ev, NetEvent::OpsError { target, .. } if target == "net-firewall")
            )
        );

        let (worker, rx) = disconnected_worker();
        worker.firewall_confirm("tx-1".into(), false).await;
        let evs = drain_events(&rx);
        assert!(matches!(evs.first(), Some(NetEvent::FirewallError(_))));
        assert!(
            evs.iter().any(
                |ev| matches!(ev, NetEvent::OpsError { target, .. } if target == "net-firewall")
            )
        );

        let (worker, rx) = disconnected_worker();
        worker.firewall_cancel("tx-1".into()).await;
        let evs = drain_events(&rx);
        assert!(matches!(evs.first(), Some(NetEvent::FirewallError(_))));
        assert!(
            evs.iter().any(
                |ev| matches!(ev, NetEvent::OpsError { target, .. } if target == "net-firewall")
            )
        );
    }

    #[tokio::test]
    async fn file_replay_helpers_emit_op_results_on_errors() {
        let (worker, rx) = disconnected_worker();
        worker
            .fs_delete(
                "/home/admin/a".into(),
                "/home/admin".into(),
                false,
                "a".into(),
                false,
            )
            .await;
        let evs = drain_events(&rx);
        assert!(matches!(
            evs.as_slice(),
            [NetEvent::FsOpResult { ok: false, .. }]
        ));

        let (worker, rx) = disconnected_worker();
        worker
            .fs_mkdir("/home/admin".into(), "reports".into())
            .await;
        let evs = drain_events(&rx);
        assert!(matches!(
            evs.as_slice(),
            [NetEvent::FsOpResult { ok: false, .. }]
        ));

        let (worker, rx) = disconnected_worker();
        worker.fs_rename("/home/admin/a".into(), "b".into()).await;
        let evs = drain_events(&rx);
        assert!(matches!(
            evs.as_slice(),
            [NetEvent::FsOpResult { ok: false, .. }]
        ));

        let (worker, rx) = disconnected_worker();
        worker
            .fs_batch(
                "fs.move",
                vec!["/home/admin/a".into()],
                "/home/admin/b".into(),
                ConflictPolicy::Overwrite,
                "Перенесено",
                false,
            )
            .await;
        let evs = drain_events(&rx);
        assert!(matches!(
            evs.as_slice(),
            [NetEvent::FsOpResult { ok: false, .. }]
        ));

        let (worker, rx) = disconnected_worker();
        worker
            .fs_batch(
                "fs.copy",
                vec!["/home/admin/a".into()],
                "/home/admin/b".into(),
                ConflictPolicy::Overwrite,
                "Скопировано",
                false,
            )
            .await;
        let evs = drain_events(&rx);
        assert!(matches!(
            evs.as_slice(),
            [NetEvent::FsOpResult { ok: false, .. }]
        ));

        let (worker, rx) = disconnected_worker();
        worker.trash_restore("trash-1".into()).await;
        let evs = drain_events(&rx);
        assert!(matches!(
            evs.as_slice(),
            [NetEvent::FsOpResult { ok: false, .. }]
        ));

        let (worker, rx) = disconnected_worker();
        worker
            .trash_delete("trash-1".into(), "a".into(), false)
            .await;
        let evs = drain_events(&rx);
        assert!(matches!(
            evs.as_slice(),
            [NetEvent::FsOpResult { ok: false, .. }]
        ));

        let (worker, rx) = disconnected_worker();
        worker.trash_empty(false).await;
        let evs = drain_events(&rx);
        assert!(matches!(
            evs.as_slice(),
            [NetEvent::FsOpResult { ok: false, .. }]
        ));
    }
}
