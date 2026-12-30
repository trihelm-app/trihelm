//! End-to-end alert webhook delivery: bus event -> signed POST with retry -> status/test RPC.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine as _;
use parking_lot::Mutex;
use serde_json::{Value, json};
use trihelm_agent::config::{
    AppConfig, AuthConfig, EmailConfig, NotificationSettings, TlsConfig, UpdateSettings,
    WebhookConfig,
};
use trihelm_agent::notify::signature_header;
use trihelm_agent::server::{AgentHandle, start_agent};
use trihelm_protocol::*;

#[derive(Clone)]
struct HookState {
    hits: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<(HeaderMap, String)>>>,
}

async fn hook(
    State(state): State<HookState>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    let n = state.hits.fetch_add(1, Ordering::SeqCst);
    state.received.lock().push((headers, body));
    // Fail the first delivery so the retry path is exercised.
    if n == 0 {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::NO_CONTENT
    }
}

struct TestNode {
    handle: AgentHandle,
    base: String,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn start_plain_with(settings: NotificationSettings) -> TestNode {
    let dir = tempfile::tempdir().unwrap();
    let cfg = AppConfig {
        name: "notify-node".into(),
        bind: "127.0.0.1:0".into(),
        health_bind: "127.0.0.1:0".into(),
        data_dir: dir.path().join("data"),
        log_dir: dir.path().join("logs"),
        auth: AuthConfig::for_tests(),
        tls: TlsConfig {
            enabled: false,
            ..Default::default()
        },
        updates: UpdateSettings::default(),
        notify: settings,
        ..Default::default()
    };
    {
        let (auth, _m, _p, _a) = trihelm_agent::server::open_auth_offline(&cfg)
            .await
            .unwrap();
        auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
    }
    let handle = start_agent(cfg).await.unwrap();
    TestNode {
        base: format!("http://{}", handle.addr),
        handle,
        http: reqwest::Client::new(),
        _dir: dir,
    }
}

async fn login(s: &TestNode) -> TokenPair {
    let pv: PasswordVerifyResponse = s
        .http
        .post(format!("{}/api/v1/auth/password/verify", s.base))
        .json(&json!({"password": "trihelm-e2e-passphrase"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = s.handle.state.auth.local_totp_code().await.unwrap();
    s.http
        .post(format!("{}/api/v1/auth/mfa/verify", s.base))
        .json(&json!({"mfa_ticket": pv.mfa_ticket, "method": "totp", "code": code, "device_name": "test"}))
        .send()
        .await
        .unwrap()
        .json::<TokenPair>()
        .await
        .unwrap()
}

async fn rpc_http(
    s: &TestNode,
    bearer: &str,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let resp: RpcResponse = s
        .http
        .post(format!("{}/api/v1/rpc", s.base))
        .bearer_auth(bearer)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    match resp.error {
        Some(e) => Err(e),
        None => Ok(resp.result.unwrap_or(Value::Null)),
    }
}

#[tokio::test]
async fn alert_webhook_delivery_retry_signature_status_and_test() {
    let hits = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/hook", post(hook))
        .with_state(HookState {
            hits: hits.clone(),
            received: received.clone(),
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let secret = "test-webhook-secret";
    let node = start_plain_with(NotificationSettings {
        webhooks: vec![WebhookConfig {
            url: format!("http://{addr}/hook"),
            secret: secret.into(),
        }],
        email: EmailConfig::default(),
        timeout_s: Some(5),
    })
    .await;
    let pair = login(&node).await;

    // Publish an alert bus event exactly as the system module does on a transition.
    let alert = AlertEvent {
        rule: "cpu_high".into(),
        severity: "warning".into(),
        active: true,
        value: 91.5,
        threshold: 90.0,
        since_ms: 1_700_000_000_000,
        title: "Высокая загрузка CPU".into(),
        message: "Загрузка CPU 92% дольше 60 с".into(),
    };
    node.handle.state.events.publish(
        "monitor",
        "monitor.alert",
        serde_json::to_value(&alert).unwrap(),
    );

    // First attempt gets 500, retry succeeds with 204: two webhook hits.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while hits.load(Ordering::SeqCst) < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2, "first hit must be retried");
    let (first_headers, first_raw) = received.lock()[0].clone();
    let second_raw = received.lock()[1].1.clone();
    assert_eq!(
        first_raw, second_raw,
        "each body is sent as the same serialized bytes"
    );
    let signature = first_headers
        .get("x-trihelm-signature")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(
        signature,
        signature_header(secret, first_raw.as_bytes()),
        "HMAC must cover the exact request body"
    );
    let first_body: Value = serde_json::from_str(&first_raw).unwrap();
    assert_eq!(first_body["source"], "trihelm");
    assert_eq!(first_body["server"], "notify-node");
    assert_eq!(first_body["event"], "alert");
    assert_eq!(first_body["alert"]["rule"], "cpu_high");
    assert_eq!(first_body["alert"]["active"], true);

    // Status RPC exposes masked host and successful delivery counters.
    let status = rpc_http(&node, &pair.access_token, "notify.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["configured"], true);
    assert_eq!(
        status["webhooks"][0]["host"],
        format!("127.0.0.1:{}", addr.port())
    );
    assert_eq!(status["webhooks"][0]["signed"], true);
    assert_eq!(status["webhooks"][0]["delivered"], 1);
    assert_eq!(status["webhooks"][0]["failed"], 0);
    assert_eq!(status["webhooks"][0]["last_ok"], true);

    // Test delivery is signed and reports HTTP 204; no retry needed on success.
    let before = hits.load(Ordering::SeqCst);
    let tested = rpc_http(&node, &pair.access_token, "notify.test", json!({}))
        .await
        .unwrap();
    assert_eq!(tested["results"][0]["ok"], true);
    assert_eq!(tested["results"][0]["status"], 204);
    assert_eq!(hits.load(Ordering::SeqCst), before + 1);
    let (last_headers, last_raw) = received.lock().last().cloned().unwrap();
    let last_body: Value = serde_json::from_str(&last_raw).unwrap();
    assert_eq!(last_body["event"], "test");
    assert_eq!(
        last_headers
            .get("x-trihelm-signature")
            .unwrap()
            .to_str()
            .unwrap(),
        signature_header(secret, last_raw.as_bytes())
    );

    // A read-only API token can inspect status but cannot trigger test deliveries.
    let step_code = {
        let secret = node
            .handle
            .state
            .auth
            .totp_secret_for_local()
            .await
            .unwrap();
        let step = now_ms() / 1000 / trihelm_agent::crypto::TOTP_PERIOD_S + 1;
        trihelm_agent::crypto::totp_code(&secret, step)
    };
    node.http
        .post(format!("{}/api/v1/auth/step-up", node.base))
        .bearer_auth(&pair.access_token)
        .json(&json!({"method": "totp", "code": step_code}))
        .send()
        .await
        .unwrap();
    let read_token: ApiTokenCreated = node
        .http
        .post(format!("{}/api/v1/auth/tokens", node.base))
        .bearer_auth(&pair.access_token)
        .json(&json!({"name": "watcher", "scopes": ["read"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let status = rpc_http(&node, &read_token.token, "notify.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["configured"], true);
    let denied = rpc_http(&node, &read_token.token, "notify.test", json!({}))
        .await
        .unwrap_err();
    assert_eq!(denied.code, ERR_FORBIDDEN);

    node.handle.shutdown().await;
}

async fn start_fake_smtp() -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = lines.clone();
    let task = tokio::spawn(async move {
        let mut counter = 0usize;
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let lines = captured.clone();
            let id = counter;
            counter += 1;
            tokio::spawn(async move {
                let (read_half, mut writer) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let _ = writer.write_all(b"220 test ESMTP\r\n").await;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let cmd = line.trim_end_matches(['\r', '\n']).to_string();
                    lines.lock().push(format!("{id}:{cmd}"));
                    let upper = cmd.to_ascii_uppercase();
                    if upper.starts_with("EHLO") {
                        let _ = writer
                            .write_all(b"250-test\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
                            .await;
                    } else if upper.starts_with("AUTH PLAIN") {
                        let _ = writer.write_all(b"235 2.7.0 auth ok\r\n").await;
                    } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                        let _ = writer.write_all(b"250 2.1.0 ok\r\n").await;
                    } else if upper == "DATA" {
                        let _ = writer.write_all(b"354 end with .\r\n").await;
                        loop {
                            let mut body_line = String::new();
                            if reader.read_line(&mut body_line).await.unwrap_or(0) == 0 {
                                break;
                            }
                            let trimmed = body_line.trim_end_matches(['\r', '\n']);
                            if trimmed == "." {
                                break;
                            }
                            lines.lock().push(format!("{id}:body:{trimmed}"));
                        }
                        let _ = writer.write_all(b"250 2.0.0 queued\r\n").await;
                    } else if upper == "QUIT" {
                        let _ = writer.write_all(b"221 2.0.0 bye\r\n").await;
                        break;
                    } else {
                        let _ = writer.write_all(b"250 ok\r\n").await;
                    }
                }
            });
        }
    });
    (addr, lines, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn email_alert_delivery_status_and_test() {
    let (smtp_addr, smtp_lines, smtp_task) = start_fake_smtp().await;
    let node = start_plain_with(NotificationSettings {
        webhooks: vec![],
        email: EmailConfig {
            smtp_host: "127.0.0.1".into(),
            smtp_port: smtp_addr.port(),
            security: "none".into(),
            username: "bot".into(),
            password: "secret".into(),
            from: "trihelm@example.test".into(),
            to: vec!["ops@example.test".into()],
            ..Default::default()
        },
        timeout_s: Some(5),
    })
    .await;
    let pair = login(&node).await;

    let alert = AlertEvent {
        rule: "cpu_high".into(),
        severity: "warning".into(),
        active: true,
        value: 91.5,
        threshold: 90.0,
        since_ms: 1_700_000_000_000,
        title: "Высокая загрузка CPU".into(),
        message: "Загрузка CPU 92% дольше 60 с".into(),
    };
    node.handle.state.events.publish(
        "monitor",
        "monitor.alert",
        serde_json::to_value(&alert).unwrap(),
    );

    let mail_from = "MAIL FROM:<trihelm@example.test>";
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !smtp_lines
        .lock()
        .iter()
        .any(|line| line.contains("Правило: cpu_high"))
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    {
        let lines = smtp_lines.lock().clone();
        assert!(
            lines.iter().any(|line| line.ends_with(mail_from)),
            "no MAIL FROM in {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.ends_with("RCPT TO:<ops@example.test>"))
        );
        let expected_auth = format!(
            "AUTH PLAIN {}",
            base64::engine::general_purpose::STANDARD.encode("\0bot\0secret")
        );
        assert!(
            lines.iter().any(|line| line.ends_with(&expected_auth)),
            "AUTH PLAIN missing: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("body:Rule") || line.contains("body:Правило: cpu_high")),
            "alert body missing: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("body:") && line.contains("Высокая загрузка CPU")),
            "alert title missing in body: {lines:?}"
        );
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut status = rpc_http(&node, &pair.access_token, "notify.status", json!({}))
        .await
        .unwrap();
    while status["email"]["delivered"] != 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(30)).await;
        status = rpc_http(&node, &pair.access_token, "notify.status", json!({}))
            .await
            .unwrap();
    }
    assert_eq!(status["configured"], true);
    assert_eq!(status["email"]["configured"], true);
    assert_eq!(status["email"]["host"], "127.0.0.1");
    assert_eq!(status["email"]["port"], smtp_addr.port());
    assert_eq!(status["email"]["security"], "none");
    assert_eq!(status["email"]["recipients"], 1);
    assert_eq!(status["email"]["delivered"], 1, "status: {status}");
    assert_eq!(status["email"]["failed"], 0, "status: {status}");
    assert_eq!(status["email"]["last_ok"], true);

    let tested = rpc_http(&node, &pair.access_token, "notify.test", json!({}))
        .await
        .unwrap();
    assert_eq!(tested["results"].as_array().unwrap().len(), 0);
    assert_eq!(tested["email"]["ok"], true);
    assert_eq!(tested["email"]["recipients"], 1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !smtp_lines
        .lock()
        .iter()
        .any(|line| line.contains("тестовое письмо Trihelm"))
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        smtp_lines
            .lock()
            .iter()
            .any(|line| line.contains("тестовое письмо Trihelm")),
        "test email body missing"
    );
    // Test deliveries do not increment alert delivered counters.
    let status = rpc_http(&node, &pair.access_token, "notify.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["email"]["delivered"], 1);
    smtp_task.abort();
}
