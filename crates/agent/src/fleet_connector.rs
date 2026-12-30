//! Outbound fleet connector: enrolls this agent with a hub once, persists its node
//! credential, then maintains a NAT-friendly control WebSocket and executes forwarded
//! RPC calls against the local registry.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::Connector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use trihelm_core::CallContext;
use trihelm_module_terminal::{Attachment, SessionEvent};
use trihelm_protocol::{
    ApiError, FleetEnrollRequest, FleetEnrollResponse, FleetNodeMessage, FleetStreamMessage,
    ModuleSummary, PROTOCOL_VERSION, RpcResponse, TerminalControl, UserInfo, now_ms,
};

use crate::config::AppConfig;
use crate::rpc_dispatch::execute_rpc;
use crate::server::{AppState, capabilities_of, record_audit};
use crate::tls::pinned_client_config;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FleetIdentity {
    hub_url: String,
    node_id: String,
    node_token: String,
    name: String,
}

fn identity_path(config: &AppConfig) -> PathBuf {
    config.data_dir.join("fleet_identity.json")
}

fn is_loopback_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn validate_hub_url(hub_url: &str, pin: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(hub_url).map_err(|e| format!("некорректный hub_url: {e}"))?;
    match url.scheme() {
        "https" => {
            if pin.trim().is_empty() {
                return Err("для https hub_url нужен hub_pin (SHA-256 сертификата хаба)".into());
            }
            pinned_client_config(pin)?;
            Ok(url)
        }
        "http" if is_loopback_url(&url) => Ok(url),
        _ => Err("hub_url должен быть https:// (http допустим только для loopback)".into()),
    }
}

fn build_http(url: &reqwest::Url, pin: &str, timeout: Duration) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(8).min(timeout));
    if url.scheme() == "https" {
        let tls = pinned_client_config(pin)?;
        builder = builder.use_preconfigured_tls(tls);
    }
    builder.build().map_err(|e| e.to_string())
}

fn ws_url(hub_url: &str) -> Result<String, String> {
    let base = hub_url.trim_end_matches('/');
    let ws = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        return Err("hub_url должен начинаться с https:// или http://".into());
    };
    Ok(format!("{ws}/api/v1/fleet/node"))
}

fn modules_summary(state: &AppState) -> Vec<ModuleSummary> {
    state
        .registry
        .manifests()
        .iter()
        .map(|m| ModuleSummary {
            id: m.id.clone(),
            version: m.version.clone(),
            ui: m.ui.clone(),
        })
        .collect()
}

async fn enroll(
    config: &AppConfig,
    state: &AppState,
    url: &reqwest::Url,
) -> Result<FleetIdentity, String> {
    let join_token = config.fleet.join_token.trim();
    if join_token.is_empty() {
        return Err("нет fleet.join_token: получите join-токен на хабе и повторите".into());
    }
    let http = build_http(url, &config.fleet.hub_pin, Duration::from_secs(15))?;
    let body = FleetEnrollRequest {
        join_token: join_token.to_string(),
        name: config.name.clone(),
        version: trihelm_protocol::VERSION.to_string(),
        protocol: PROTOCOL_VERSION,
        modules: modules_summary(state),
        capabilities: capabilities_of(state),
    };
    let endpoint = format!(
        "{}/api/v1/fleet/enroll",
        config.fleet.hub_url.trim_end_matches('/')
    );
    let resp = http
        .post(&endpoint)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("POST /api/v1/fleet/enroll: {e}"))?;
    let status = resp.status();
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        let msg = serde_json::from_slice::<ApiError>(&bytes)
            .map(|e| e.message)
            .unwrap_or_else(|_| format!("HTTP {}", status.as_u16()));
        return Err(format!("хаб отклонил регистрацию: {msg}"));
    }
    let enrolled: FleetEnrollResponse = serde_json::from_slice(&bytes)
        .map_err(|e| format!("некорректный ответ регистрации: {e}"))?;
    Ok(FleetIdentity {
        hub_url: config.fleet.hub_url.trim_end_matches('/').to_string(),
        node_id: enrolled.node_id,
        node_token: enrolled.node_token,
        name: config.name.clone(),
    })
}

fn load_identity(config: &AppConfig) -> Option<FleetIdentity> {
    let path = identity_path(config);
    let text = std::fs::read_to_string(path).ok()?;
    let id: FleetIdentity = serde_json::from_str(&text).ok()?;
    if id.hub_url == config.fleet.hub_url.trim_end_matches('/') {
        Some(id)
    } else {
        None
    }
}

fn save_identity(config: &AppConfig, id: &FleetIdentity) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(id).map_err(|e| e.to_string())?;
    crate::crypto::write_private_file(&identity_path(config), &json).map_err(|e| e.to_string())
}

async fn connect_once(
    config: &AppConfig,
    state: &Arc<AppState>,
    identity: &FleetIdentity,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    let url = validate_hub_url(&config.fleet.hub_url, &config.fleet.hub_pin)?;
    let target = ws_url(&config.fleet.hub_url)?;
    let mut req = target
        .into_client_request()
        .map_err(|e| format!("websocket url: {e}"))?;
    req.headers_mut().insert(
        "authorization",
        format!("Bearer {}", identity.node_token)
            .parse()
            .map_err(|e| format!("auth header: {e}"))?,
    );
    let connector = if url.scheme() == "https" {
        Some(Connector::Rustls(Arc::new(pinned_client_config(
            &config.fleet.hub_pin,
        )?)))
    } else {
        None
    };
    let (ws, _resp) = tokio::time::timeout(
        Duration::from_secs(10),
        tokio_tungstenite::connect_async_tls_with_config(req, None, false, connector),
    )
    .await
    .map_err(|_| "таймаут подключения к хабу".to_string())?
    .map_err(|e| format!("websocket хаба: {e}"))?;
    let (mut sink, mut stream) = ws.split();

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<OutFrame>();
    let mut writer = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            let (msg, close) = match frame {
                OutFrame::Text(text) => (Message::Text(text.into()), false),
                OutFrame::Pong(payload) => (Message::Pong(payload), false),
                OutFrame::Close => (Message::Close(None), true),
            };
            if sink.send(msg).await.is_err() || close {
                break;
            }
        }
    });

    let streams: StreamMap = Arc::new(parking_lot::Mutex::new(HashMap::new()));

    let hello = FleetNodeMessage::Hello {
        name: config.name.clone(),
        version: trihelm_protocol::VERSION.to_string(),
        protocol: PROTOCOL_VERSION,
        modules: modules_summary(state),
        capabilities: capabilities_of(state),
    };
    let hello_text = serde_json::to_string(&hello).map_err(|e| e.to_string())?;
    let _ = out_tx.send(OutFrame::Text(hello_text));
    tracing::info!(hub = %config.fleet.hub_url, node_id = %identity.node_id, "fleet node connected");

    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut shutdown_requested = false;
    loop {
        tokio::select! {
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let Ok(msg) = serde_json::from_str::<Value>(&text) else { continue };
                        if let Some(ty) = msg.get("type").and_then(Value::as_str)
                            && ty.starts_with("terminal_")
                        {
                            if let Ok(stream_msg) = serde_json::from_value::<FleetStreamMessage>(msg) {
                                handle_inbound_stream(
                                    stream_msg,
                                    state.clone(),
                                    out_tx.clone(),
                                    streams.clone(),
                                );
                            }
                            continue;
                        }
                        let Some(method) = msg.get("method").and_then(Value::as_str) else { continue };
                        let Some(id) = msg.get("id").cloned() else { continue };
                        let params = msg.get("params").cloned().unwrap_or(Value::Null);
                        let elevated = msg.get("trihelm_elevated").and_then(Value::as_bool).unwrap_or(false);
                        // The hub is an owner-equivalent transport, but each forwarded call
                        // preserves the caller's step-up state so TOTP gates stay enforced,
                        // and its device identity so node-side session ownership stays stable.
                        let project_scopes: Vec<String> = msg
                            .get("trihelm_project_scopes")
                            .and_then(Value::as_array)
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .filter(|s| !s.is_empty() && s.len() <= 63)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let ctx = CallContext {
                            user: UserInfo { username: "fleet-hub".into(), role: "owner".into() },
                            device_id: msg
                                .get("trihelm_device_id")
                                .and_then(Value::as_str)
                                .map(|d| format!("hub:{d}")),
                            elevated_until: if elevated { u64::MAX } else { 0 },
                            now_ms: now_ms(),
                            permissions: vec!["*".into()],
                            project_scopes,
                        };
                        let started = Instant::now();
                        let result = execute_rpc(state, &ctx, method, params.clone()).await;
                        let elapsed = started.elapsed().as_millis() as u64;
                        match &result {
                            Ok(_) => record_audit(state, "fleet-hub", None, method, Some(format!("keys: {}", keys_of(&params))), "ok", None, elapsed, None).await,
                            Err(e) => record_audit(state, "fleet-hub", None, method, Some(format!("keys: {}", keys_of(&params))), "error", Some(&e.message), elapsed, None).await,
                        }
                        let resp = match result {
                            Ok(v) => RpcResponse::ok(id, v),
                            Err(e) => RpcResponse::err(id, e),
                        };
                        let text = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                        let _ = out_tx.send(OutFrame::Text(text));
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = out_tx.send(OutFrame::Pong(p));
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(format!("websocket: {e}")),
                }
            }
            _ = heartbeat.tick() => {
                let msg = json!({"type": "heartbeat", "ts_ms": now_ms()});
                let _ = out_tx.send(OutFrame::Text(msg.to_string()));
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    let _ = out_tx.send(OutFrame::Close);
                    shutdown_requested = true;
                    break;
                }
            }
        }
    }
    // Close terminal attachments and the writer before reporting disconnect/reconnect.
    streams.lock().clear();
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_millis(500), &mut writer).await;
    writer.abort();
    if shutdown_requested {
        Ok(())
    } else {
        Err("соединение с хабом закрыто".into())
    }
}

enum OutFrame {
    Text(String),
    Pong(Bytes),
    Close,
}

enum StreamCmd {
    Input(Vec<u8>),
    Resize(u16, u16),
}

type StreamMap = Arc<parking_lot::Mutex<HashMap<u64, mpsc::UnboundedSender<StreamCmd>>>>;

fn b64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn b64_decode(data: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(data).ok()
}

fn send_frame(out_tx: &mpsc::UnboundedSender<OutFrame>, msg: FleetStreamMessage) -> Result<(), ()> {
    let text = serde_json::to_string(&msg).map_err(|_| ())?;
    out_tx.send(OutFrame::Text(text)).map_err(|_| ())
}

fn handle_inbound_stream(
    msg: FleetStreamMessage,
    state: Arc<AppState>,
    out_tx: mpsc::UnboundedSender<OutFrame>,
    streams: StreamMap,
) {
    match msg {
        FleetStreamMessage::TerminalOpen {
            stream_id,
            session_id,
            device_id,
            cursor,
        } => match state.terminal.attach(&session_id, &device_id, cursor) {
            Ok(attachment) => {
                let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
                streams.lock().insert(stream_id, cmd_tx);
                spawn_terminal_stream(
                    state, out_tx, streams, stream_id, session_id, device_id, attachment, cmd_rx,
                );
            }
            Err(e) => {
                let _ = send_frame(
                    &out_tx,
                    FleetStreamMessage::TerminalError {
                        stream_id,
                        message: e.message,
                    },
                );
            }
        },
        FleetStreamMessage::TerminalInput {
            stream_id,
            data_b64,
        } => {
            if let Some(bytes) = b64_decode(&data_b64)
                && let Some(tx) = streams.lock().get(&stream_id).cloned()
            {
                let _ = tx.send(StreamCmd::Input(bytes));
            }
        }
        FleetStreamMessage::TerminalResize {
            stream_id,
            cols,
            rows,
        } => {
            if let Some(tx) = streams.lock().get(&stream_id).cloned() {
                let _ = tx.send(StreamCmd::Resize(cols, rows));
            }
        }
        FleetStreamMessage::TerminalClose { stream_id } => {
            // Dropping the command sender tells the stream task to detach and exit.
            streams.lock().remove(&stream_id);
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_terminal_stream(
    state: Arc<AppState>,
    out_tx: mpsc::UnboundedSender<OutFrame>,
    streams: StreamMap,
    stream_id: u64,
    session_id: String,
    device_id: String,
    attachment: Attachment,
    mut cmd_rx: mpsc::UnboundedReceiver<StreamCmd>,
) {
    tokio::spawn(async move {
        let epoch = attachment.epoch;
        let mut events = attachment.events.resubscribe();
        let mut next_seq = attachment.current_seq;
        let mut alive = true;
        if !attachment.replay.is_empty()
            && send_frame(
                &out_tx,
                FleetStreamMessage::TerminalOutput {
                    stream_id,
                    data_b64: b64_encode(&attachment.replay),
                },
            )
            .is_err()
        {
            alive = false;
        }
        if alive {
            let _ = send_frame(
                &out_tx,
                FleetStreamMessage::TerminalControl {
                    stream_id,
                    control: TerminalControl::Meta {
                        seq: attachment.current_seq,
                        replay: !attachment.replay.is_empty(),
                        stale: attachment.stale,
                    },
                },
            );
        }
        if alive && attachment.exited {
            let _ = send_frame(
                &out_tx,
                FleetStreamMessage::TerminalControl {
                    stream_id,
                    control: TerminalControl::Exit {
                        code: attachment.exit_code.unwrap_or(-1),
                    },
                },
            );
        } else if alive {
            loop {
                tokio::select! {
                    ev = events.recv() => match ev {
                        Ok(SessionEvent::Data { seq_start, data }) => {
                            let end = seq_start + data.len() as u64;
                            if end <= next_seq {
                                continue;
                            }
                            let slice: &[u8] = if seq_start < next_seq {
                                &data[(next_seq - seq_start) as usize..]
                            } else {
                                &data
                            };
                            if send_frame(
                                &out_tx,
                                FleetStreamMessage::TerminalOutput {
                                    stream_id,
                                    data_b64: b64_encode(slice),
                                },
                            )
                            .is_err()
                            {
                                break;
                            }
                            next_seq = end;
                        }
                        Ok(SessionEvent::Exited { code }) => {
                            let _ = send_frame(
                                &out_tx,
                                FleetStreamMessage::TerminalControl {
                                    stream_id,
                                    control: TerminalControl::Exit {
                                        code: code.unwrap_or(-1),
                                    },
                                },
                            );
                            break;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let _ = send_frame(
                                &out_tx,
                                FleetStreamMessage::TerminalClosed { stream_id },
                            );
                            break;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                    cmd = cmd_rx.recv() => match cmd {
                        Some(StreamCmd::Input(data)) => {
                            let _ = attachment.write_input(&data);
                        }
                        Some(StreamCmd::Resize(cols, rows)) => {
                            let _ = attachment.resize(cols, rows);
                        }
                        None => break,
                    },
                }
            }
        }
        state.terminal.detach(&session_id, &device_id, epoch);
        streams.lock().remove(&stream_id);
        let _ = send_frame(&out_tx, FleetStreamMessage::TerminalClosed { stream_id });
    });
}

fn keys_of(params: &Value) -> String {
    params
        .as_object()
        .map(|m| m.keys().cloned().collect::<Vec<_>>().join(","))
        .unwrap_or_default()
}

/// Start the fleet connector when `fleet.hub_url` is configured. Enrollment retries
/// forever with backoff; failures are logged and never crash the local agent.
pub fn spawn_fleet_connector(
    config: AppConfig,
    state: Arc<AppState>,
    shutdown: watch::Receiver<bool>,
) -> Option<JoinHandle<()>> {
    if config.fleet.hub_url.trim().is_empty() {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut shutdown = shutdown;
        let mut backoff = Duration::from_secs(1);
        loop {
            if *shutdown.borrow() {
                break;
            }
            let identity = match load_identity(&config) {
                Some(id) => id,
                None => {
                    let url = match validate_hub_url(&config.fleet.hub_url, &config.fleet.hub_pin) {
                        Ok(u) => u,
                        Err(e) => {
                            tracing::warn!(error = %e, "fleet connector config error");
                            if wait_or_shutdown(&mut shutdown, backoff).await {
                                break;
                            }
                            backoff = (backoff * 2).min(Duration::from_secs(30));
                            continue;
                        }
                    };
                    match enroll(&config, &state, &url).await {
                        Ok(id) => {
                            if let Err(e) = save_identity(&config, &id) {
                                tracing::error!(error = %e, "не удалось сохранить fleet identity");
                                if wait_or_shutdown(&mut shutdown, backoff).await {
                                    break;
                                }
                                continue;
                            }
                            tracing::info!(node_id = %id.node_id, "fleet node enrolled");
                            id
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "fleet enrollment failed");
                            if wait_or_shutdown(&mut shutdown, backoff).await {
                                break;
                            }
                            backoff = (backoff * 2).min(Duration::from_secs(30));
                            continue;
                        }
                    }
                }
            };
            let started = Instant::now();
            let res = connect_once(&config, &state, &identity, &mut shutdown).await;
            if *shutdown.borrow() {
                break;
            }
            if started.elapsed() > Duration::from_secs(10) {
                backoff = Duration::from_secs(1);
            }
            if let Err(e) = res {
                tracing::warn!(error = %e, "fleet node connection ended");
            }
            if wait_or_shutdown(&mut shutdown, backoff).await {
                break;
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }))
}

async fn wait_or_shutdown(shutdown: &mut watch::Receiver<bool>, duration: Duration) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(duration) => *shutdown.borrow(),
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}
