//! End-to-end agent tests over real TLS and WebSockets.
#![allow(deprecated)]

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_tungstenite::Connector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use trihelm_agent::config::{AppConfig, AuthConfig, TlsConfig, UpdateSettings};
use trihelm_agent::crypto::TOTP_PERIOD_S;
use trihelm_agent::server::{AgentHandle, start_agent};
use trihelm_protocol::*;

struct TestServer {
    handle: AgentHandle,
    base: String,
    ws_base: String,
    http: reqwest::Client,
    fingerprint: String,
    _dir: tempfile::TempDir,
}

async fn start_server() -> TestServer {
    start_server_with(|_| {}).await
}

async fn start_server_with(tweak: impl FnOnce(&mut AppConfig)) -> TestServer {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = AppConfig {
        name: "test-server".into(),
        bind: "127.0.0.1:0".into(),
        health_bind: "127.0.0.1:0".into(),
        data_dir: dir.path().join("data"),
        log_dir: dir.path().join("logs"),
        auth: AuthConfig::for_tests(),
        tls: TlsConfig {
            enabled: true,
            san_ips: vec!["127.0.0.1".into()],
            ..Default::default()
        },
        updates: UpdateSettings::default(),
        ..Default::default()
    };
    tweak(&mut cfg);
    // Initialize admin offline (before the agent starts).
    {
        let (auth, _m, _p, _a) = trihelm_agent::server::open_auth_offline(&cfg)
            .await
            .unwrap();
        auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
    }
    let handle = start_agent(cfg).await.unwrap();
    let base = format!("https://{}", handle.addr);
    let ws_base = format!("wss://{}", handle.addr);
    let fingerprint = handle.tls_fingerprint.clone().expect("tls fingerprint");
    let http = reqwest::Client::builder()
        .use_preconfigured_tls(insecure_client_config())
        .build()
        .unwrap();
    TestServer {
        handle,
        base,
        ws_base,
        http,
        fingerprint,
        _dir: dir,
    }
}

fn insecure_client_config() -> rustls::ClientConfig {
    #[derive(Debug)]
    struct NoVerify;
    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _e: &rustls::pki_types::CertificateDer<'_>,
            _i: &[rustls::pki_types::CertificateDer<'_>],
            _s: &rustls::pki_types::ServerName<'_>,
            _o: &[u8],
            _n: rustls::pki_types::UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &rustls::pki_types::CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &rustls::pki_types::CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth()
}

async fn login(s: &TestServer) -> TokenPair {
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
        .json(&json!({"mfa_ticket": pv.mfa_ticket, "method": "totp", "code": code, "device_name": "Тестовый ПК"}))
        .send()
        .await
        .unwrap()
        .json::<TokenPair>()
        .await
        .unwrap()
}

async fn next_totp(s: &TestServer) -> String {
    let secret = s.handle.state.auth.totp_secret_for_local().await.unwrap();
    let step = trihelm_protocol::now_ms() / 1000 / TOTP_PERIOD_S + 1;
    trihelm_agent::crypto::totp_code(&secret, step)
}

async fn ws_connect(
    s: &TestServer,
    path: &str,
    ticket: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let mut req = format!("{}{}", s.ws_base, path)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("{RPC_SUBPROTOCOL}, {TICKET_SUBPROTOCOL_PREFIX}{ticket}")
            .parse()
            .unwrap(),
    );
    let connector = Connector::Rustls(Arc::new(insecure_client_config()));
    let (ws, _resp) =
        tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector))
            .await
            .unwrap();
    ws
}

async fn rpc_call(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    ws.send(Message::Text(req.to_string().into()))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let msg = timeout(remaining, ws.next())
            .await
            .expect("rpc timeout")
            .expect("ws closed")
            .unwrap();
        if let Message::Text(text) = msg {
            let v: Value = serde_json::from_str(&text).unwrap();
            if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                return v;
            }
        }
    }
}

async fn open_rpc_ws(
    s: &TestServer,
    token: &TokenPair,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let t: WsTicketResponse = s
        .http
        .post(format!("{}/api/v1/auth/ws-ticket", s.base))
        .bearer_auth(&token.access_token)
        .json(&json!({"purpose": "rpc"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    ws_connect(s, "/api/v1/ws", &t.ticket).await
}

#[tokio::test]
async fn info_over_tls_and_plain_http_is_rejected() {
    let s = start_server().await;
    let info: ServerInfo = s
        .http
        .get(format!("{}/api/v1/info", s.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info.name, "test-server");
    assert_eq!(info.protocol_min, 1);
    assert_eq!(info.protocol_max, 1);
    let ids: Vec<&str> = info.modules.iter().map(|m| m.id.as_str()).collect();
    assert!(ids.contains(&"system") && ids.contains(&"terminal"));
    assert!(info.capabilities.monitor && info.capabilities.terminal && info.capabilities.pairing);
    assert_eq!(s.fingerprint.len(), 64);

    // Health lives on a separate loopback listener; /health on the main listener is 404.
    let health: Value = reqwest::Client::new()
        .get(format!("http://{}/health", s.handle.health_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["initialized"], true);
    let main_health = s
        .http
        .get(format!("{}/health", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(main_health.status(), 404);

    // Plain HTTP sent to the TLS port must not yield an HTTP response.
    let mut raw = tokio::net::TcpStream::connect(s.handle.addr).await.unwrap();
    raw.write_all(b"GET /api/v1/info HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 256];
    let n = timeout(Duration::from_secs(2), raw.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(
        !text.contains("200 OK"),
        "plain HTTP must not succeed on TLS port: {text:?}"
    );
}

#[tokio::test]
async fn loopback_listener_serves_same_api_over_plain_http_without_trust() {
    let s = start_server_with(|cfg| cfg.loopback_bind = Some("127.0.0.1:0".into())).await;
    let loopback_addr = s.handle.loopback_addr.expect("loopback listener");
    let base = format!("http://{loopback_addr}");
    let plain = reqwest::Client::new();

    // Same router: /api/v1/info returns valid JSON over plain HTTP.
    let info: ServerInfo = plain
        .get(format!("{base}/api/v1/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info.name, "test-server");
    assert_eq!(info.protocol_min, 1);

    // Health stays on its own listener; /health is 404 here.
    let health = plain.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), 404);

    // No loopback/Host trust: protected API rejects unauthenticated requests.
    for headers in [
        None,
        Some(("X-Forwarded-For", "127.0.0.1")),
        Some(("Host", "127.0.0.1:8787")),
    ] {
        let mut req = plain.get(format!("{base}/api/v1/auth/devices"));
        if let Some((k, v)) = headers {
            req = req.header(k, v);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(
            resp.status(),
            401,
            "unauthenticated loopback request must be 401"
        );
    }

    // Auth state is shared with the TLS listener; a valid token works here too.
    let pair = login(&s).await;
    let devices = plain
        .get(format!("{base}/api/v1/auth/devices"))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(devices.status(), 200);

    // Shutdown closes the loopback listener.
    s.handle.shutdown().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if tokio::net::TcpStream::connect(loopback_addr).await.is_err() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "loopback listener still accepting after shutdown"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn loopback_bind_rejects_non_loopback() {
    for bad in [
        "0.0.0.0:0",
        "192.0.2.1:0",
        "192.0.2.1:8787",
        "[::]:8787",
        "nope",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            name: "bad-loopback".into(),
            bind: "127.0.0.1:0".into(),
            health_bind: "127.0.0.1:0".into(),
            loopback_bind: Some(bad.into()),
            data_dir: dir.path().join("data"),
            log_dir: dir.path().join("logs"),
            auth: AuthConfig::for_tests(),
            tls: TlsConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let err = match start_agent(cfg).await {
            Ok(handle) => {
                handle.shutdown().await;
                panic!("loopback_bind {bad} must be rejected");
            }
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("loopback_bind"),
            "{bad}: unexpected error {err}"
        );
    }
}

#[tokio::test]
async fn full_auth_ws_monitor_and_terminal_flow() {
    let s = start_server().await;
    let pair = login(&s).await;
    assert_eq!(pair.device.name, "Тестовый ПК");
    assert_eq!(pair.user.username, "admin");

    // Devices list shows the current device.
    let devices: DeviceListResponse = s
        .http
        .get(format!("{}/api/v1/auth/devices", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(devices.devices.len(), 1);
    assert!(devices.devices[0].current);

    let mut ws = open_rpc_ws(&s, &pair).await;
    let hello = rpc_call(&mut ws, 1, "core.hello", json!(null)).await;
    assert_eq!(hello["result"]["protocol"], 1);
    assert_eq!(hello["result"]["user"]["username"], "admin");
    assert_eq!(hello["result"]["elevated"], false);

    // Subscribe and receive a live 1 Hz tick.
    let sub = rpc_call(&mut ws, 2, "core.subscribe", json!({"topics": ["monitor"]})).await;
    assert_eq!(sub["result"]["subscribed"], json!(["monitor"]));
    let tick = timeout(Duration::from_secs(4), async {
        loop {
            let msg = ws.next().await.unwrap().unwrap();
            if let Message::Text(text) = msg {
                let v: Value = serde_json::from_str(&text).unwrap();
                if v.get("method").and_then(|m| m.as_str()) == Some("monitor.tick") {
                    return v;
                }
            }
        }
    })
    .await
    .expect("monitor.tick within 4s");
    assert!(tick["params"]["mem"]["total"].as_u64().unwrap() > 0);
    assert!(
        !tick["params"]["cpu"]["cores_pct"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let snap = rpc_call(&mut ws, 3, "monitor.snapshot.get", json!(null)).await;
    assert!(snap["result"]["mem"]["total"].as_u64().unwrap() > 0);
    let procs = rpc_call(&mut ws, 4, "monitor.processes.list", json!({"limit": 5})).await;
    assert_eq!(procs["result"]["procs"].as_array().unwrap().len(), 5);
    let hist = rpc_call(
        &mut ws,
        5,
        "monitor.history.get",
        json!({"range": "15m", "metrics": ["cpu.total", "mem.used_pct"]}),
    )
    .await;
    assert_eq!(hist["result"]["step"], "1s");
    assert_eq!(hist["result"]["series"].as_array().unwrap().len(), 2);

    // Terminal: create session over RPC, get a scoped ticket over REST, connect WS.
    let created = rpc_call(
        &mut ws,
        6,
        "terminal.sessions.create",
        json!({"cols": 100, "rows": 30}),
    )
    .await;
    let session_id = created["result"]["session_id"]
        .as_str()
        .expect("session id")
        .to_string();
    assert!(
        created["result"]["ws_path"]
            .as_str()
            .unwrap()
            .ends_with(&session_id)
    );
    let ticket: WsTicketResponse = s
        .http
        .post(format!("{}/api/v1/auth/ws-ticket", s.base))
        .bearer_auth(&pair.access_token)
        .json(&json!({"purpose": "terminal", "session_id": session_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut tws = ws_connect(
        &s,
        &format!("/api/v1/ws/terminal/{session_id}"),
        &ticket.ticket,
    )
    .await;
    // First frame should be meta.
    let first = timeout(Duration::from_secs(3), tws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let meta: TerminalControl = serde_json::from_str(first.to_text().unwrap()).unwrap();
    assert!(matches!(meta, TerminalControl::Meta { .. }));
    tws.send(Message::Binary(bytes::Bytes::from_static(
        b"echo TERM_HELLO\n",
    )))
    .await
    .unwrap();
    let mut collected = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while !collected.contains("TERM_HELLO") {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let msg = timeout(remaining, tws.next())
            .await
            .expect("terminal output timeout")
            .unwrap()
            .unwrap();
        if let Message::Binary(b) = msg {
            collected.push_str(&String::from_utf8_lossy(&b));
        }
    }
    // Resize and ping work.
    tws.send(Message::Text(
        json!({"type": "resize", "cols": 120, "rows": 40})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    tws.send(Message::Text(json!({"type": "ping"}).to_string().into()))
        .await
        .unwrap();
    let pong = timeout(Duration::from_secs(2), async {
        loop {
            let m = tws.next().await.unwrap().unwrap();
            if let Message::Text(t) = m {
                let c: TerminalControl = serde_json::from_str(&t).unwrap();
                if c == TerminalControl::Pong {
                    return;
                }
            }
        }
    })
    .await;
    assert!(pong.is_ok(), "expected pong");
    let list = rpc_call(&mut ws, 7, "terminal.sessions.list", json!(null)).await;
    assert_eq!(list["result"]["sessions"][0]["cols"], 120);
    let closed = rpc_call(
        &mut ws,
        8,
        "terminal.sessions.close",
        json!({"session_id": session_id}),
    )
    .await;
    assert_eq!(closed["result"]["closed"], true);
    drop(tws);

    // Audit log contains auth and mutating terminal events.
    let audit = rpc_call(&mut ws, 9, "audit.list", json!({"limit": 50})).await;
    let methods: Vec<String> = audit["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["method"].as_str().unwrap().to_string())
        .collect();
    for expected in [
        "auth.password.verify",
        "auth.mfa.verify",
        "terminal.sessions.create",
        "terminal.sessions.close",
    ] {
        assert!(
            methods.iter().any(|m| m == expected),
            "audit missing {expected}: {methods:?}"
        );
    }
}

#[tokio::test]
async fn ws_requires_valid_ticket_and_ticket_is_single_use() {
    let s = start_server().await;
    let pair = login(&s).await;
    // Bad ticket → 401.
    let mut req = format!("{}/api/v1/ws", s.ws_base)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("{RPC_SUBPROTOCOL}, {TICKET_SUBPROTOCOL_PREFIX}bogus")
            .parse()
            .unwrap(),
    );
    let connector = Connector::Rustls(Arc::new(insecure_client_config()));
    let res =
        tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector)).await;
    assert!(res.is_err(), "bogus ticket must be rejected");

    // Valid ticket works once; reusing it fails.
    let t: WsTicketResponse = s
        .http
        .post(format!("{}/api/v1/auth/ws-ticket", s.base))
        .bearer_auth(&pair.access_token)
        .json(&json!({"purpose": "rpc"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut req = format!("{}/api/v1/ws", s.ws_base)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("{RPC_SUBPROTOCOL}, {TICKET_SUBPROTOCOL_PREFIX}{}", t.ticket)
            .parse()
            .unwrap(),
    );
    let connector = Connector::Rustls(Arc::new(insecure_client_config()));
    let ok = tokio_tungstenite::connect_async_tls_with_config(
        req.clone(),
        None,
        false,
        Some(connector.clone()),
    )
    .await;
    assert!(ok.is_ok());
    let again =
        tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector)).await;
    assert!(again.is_err(), "ticket must be single-use");
}

#[tokio::test]
async fn step_up_pairing_refresh_rotation_and_reuse_revocation() {
    let s = start_server().await;
    let pair = login(&s).await;
    // pair/start without step-up → 403 step_up_required.
    let resp = s
        .http
        .post(format!("{}/api/v1/auth/pair/start", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let body: ApiError = resp.json().await.unwrap();
    assert_eq!(body.code, "step_up_required");

    // Step-up with the next TOTP step.
    let code = next_totp(&s).await;
    let su: StepUpResponse = s
        .http
        .post(format!("{}/api/v1/auth/step-up", s.base))
        .bearer_auth(&pair.access_token)
        .json(&json!({"method": "totp", "code": code}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(su.elevated_until > trihelm_protocol::now_ms());

    // pair/start now works and pair/complete issues a second device.
    let ps: PairStartResponse = s
        .http
        .post(format!("{}/api/v1/auth/pair/start", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ps.expires_in, 300);
    let pair2: TokenPair = s
        .http
        .post(format!("{}/api/v1/auth/pair/complete", s.base))
        .json(&json!({"code": ps.code, "device_name": "Второй ПК"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pair2.device.name, "Второй ПК");
    assert_ne!(pair2.device.id, pair.device.id);
    // Pairing code is single-use.
    let reuse = s
        .http
        .post(format!("{}/api/v1/auth/pair/complete", s.base))
        .json(&json!({"code": ps.code, "device_name": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse.status(), 401);

    // Refresh rotates tokens; the old refresh token's reuse revokes the device family.
    let rotated: TokenPair = s
        .http
        .post(format!("{}/api/v1/auth/refresh", s.base))
        .json(&json!({"refresh_token": pair2.refresh_token}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(rotated.refresh_token, pair2.refresh_token);
    let reuse_refresh = s
        .http
        .post(format!("{}/api/v1/auth/refresh", s.base))
        .json(&json!({"refresh_token": pair2.refresh_token}))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse_refresh.status(), 401);
    // Rotated token is now dead too.
    let dead = s
        .http
        .post(format!("{}/api/v1/auth/refresh", s.base))
        .json(&json!({"refresh_token": rotated.refresh_token}))
        .send()
        .await
        .unwrap();
    assert_eq!(dead.status(), 401);

    // Revoke first device: its access token stops working and WS gets core.revoked.
    let mut ws = open_rpc_ws(&s, &pair).await;
    let del = s
        .http
        .delete(format!("{}/api/v1/auth/devices/{}", s.base, pair.device.id))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), 200);
    let msg = timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    if let Message::Text(t) = msg {
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["method"], "core.revoked");
    }
    let after = s
        .http
        .get(format!("{}/api/v1/auth/devices", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 401);
}

#[tokio::test]
async fn lockout_returns_429_with_retry_after() {
    let s = start_server().await;
    for _ in 0..5 {
        let resp = s
            .http
            .post(format!("{}/api/v1/auth/password/verify", s.base))
            .json(&json!({"password": "wrong"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
        let body: ApiError = resp.json().await.unwrap();
        assert_eq!(body.code, "invalid_credentials");
    }
    let resp = s
        .http
        .post(format!("{}/api/v1/auth/password/verify", s.base))
        .json(&json!({"password": "wrong"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    assert!(resp.headers().contains_key("retry-after"));
    let body: ApiError = resp.json().await.unwrap();
    assert_eq!(body.code, "rate_limited");
    // Even the right password is rejected while locked.
    let resp = s
        .http
        .post(format!("{}/api/v1/auth/password/verify", s.base))
        .json(&json!({"password": "trihelm-e2e-passphrase"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
}

#[tokio::test]
async fn updates_feed_serves_manifest_and_blocks_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let updates = dir.path().join("updates");
    std::fs::create_dir_all(&updates).unwrap();
    std::fs::write(updates.join("latest.json"), r#"{"version":"0.2.0"}"#).unwrap();
    std::fs::write(dir.path().join("secret.txt"), "nope").unwrap();
    let updates_clone = updates.clone();
    let s = start_server_with(move |cfg| cfg.updates.dir = Some(updates_clone.clone())).await;
    let resp = s
        .http
        .get(format!("{}/updates/latest.json", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(resp.text().await.unwrap().contains("0.2.0"));
    let big = std::fs::File::create(updates.join("too-big.bin")).unwrap();
    big.set_len(128 * 1024 * 1024 + 1).unwrap();
    let oversized = s
        .http
        .get(format!("{}/updates/too-big.bin", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(oversized.status(), 413);
    let traversal = s
        .http
        .get(format!("{}/updates/..%2Fsecret.txt", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(traversal.status(), 400);
    let missing = s
        .http
        .get(format!("{}/updates/nope.bin", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
}

#[tokio::test]
async fn disabled_terminal_hides_capability_methods_and_ws() {
    let s = start_server_with(|cfg| cfg.terminal.enabled = false).await;
    let info: ServerInfo = s
        .http
        .get(format!("{}/api/v1/info", s.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!info.capabilities.terminal);
    assert!(
        !info.modules.iter().any(|m| m.id == "terminal"),
        "disabled terminal must not be advertised"
    );
    let pair = login(&s).await;
    let mut ws = open_rpc_ws(&s, &pair).await;
    let created = rpc_call(
        &mut ws,
        1,
        "terminal.sessions.create",
        json!({"cols": 100, "rows": 30}),
    )
    .await;
    assert!(
        created.get("error").is_some(),
        "terminal method must not be callable: {created}"
    );
    let ticket = s
        .http
        .post(format!("{}/api/v1/auth/ws-ticket", s.base))
        .bearer_auth(&pair.access_token)
        .json(&json!({"purpose": "terminal", "session_id": "missing"}))
        .send()
        .await
        .unwrap();
    assert_eq!(ticket.status(), 403);
    let body: ApiError = ticket.json().await.unwrap();
    assert_eq!(body.code, "forbidden");
    let ws_resp = s
        .http
        .get(format!("{}/api/v1/ws/terminal/missing", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(ws_resp.status(), 404);
}

#[tokio::test]
async fn disabled_monitor_does_not_expose_process_signal() {
    let s = start_server_with(|cfg| cfg.monitor.enabled = false).await;
    let info: ServerInfo = s
        .http
        .get(format!("{}/api/v1/info", s.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!info.capabilities.monitor);
    assert!(
        !info.modules.iter().any(|m| m.id == "system"),
        "disabled monitor must not be advertised"
    );
    let pair = login(&s).await;
    let mut ws = open_rpc_ws(&s, &pair).await;
    let err = rpc_call(
        &mut ws,
        1,
        "monitor.process.signal",
        json!({"pid": 1, "start_time": 1, "signal": "SIGTERM"}),
    )
    .await;
    assert!(err.get("error").is_some(), "{err}");
}

#[tokio::test]
async fn password_verify_audit_uses_fixed_actors() {
    let s = start_server().await;
    let failed = s
        .http
        .post(format!("{}/api/v1/auth/password/verify", s.base))
        .json(&json!({"username": "evil-actor-name", "password": "wrong"}))
        .send()
        .await
        .unwrap();
    assert_eq!(failed.status(), 401);
    let pair = login(&s).await;
    let mut ws = open_rpc_ws(&s, &pair).await;
    let audit = rpc_call(&mut ws, 1, "audit.list", json!({"limit": 50})).await;
    let events = audit["result"]["events"].as_array().unwrap();
    let pv: Vec<&Value> = events
        .iter()
        .filter(|e| e["method"] == "auth.password.verify")
        .collect();
    assert!(
        pv.len() >= 2,
        "expected success and failure events: {events:?}"
    );
    for e in pv {
        let actor = e["actor"].as_str().unwrap();
        assert_ne!(actor, "evil-actor-name");
        match e["result"].as_str().unwrap() {
            "ok" => assert_eq!(actor, "admin"),
            "error" => assert_eq!(actor, "unauthenticated"),
            other => panic!("unexpected result {other}"),
        }
    }
}

#[tokio::test]
async fn logout_closes_ws_and_revokes_tokens() {
    let s = start_server().await;
    let pair = login(&s).await;
    let mut ws = open_rpc_ws(&s, &pair).await;
    let _ = rpc_call(&mut ws, 1, "core.hello", json!(null)).await;
    let resp = s
        .http
        .post(format!("{}/api/v1/auth/logout", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let msg = timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    if let Message::Text(t) = msg {
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["method"], "core.revoked");
    }
    let after = s
        .http
        .get(format!("{}/api/v1/auth/devices", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 401);
    let refresh = s
        .http
        .post(format!("{}/api/v1/auth/refresh", s.base))
        .json(&json!({"refresh_token": pair.refresh_token}))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh.status(), 401);
}

#[tokio::test]
async fn password_change_revokes_other_devices_and_keeps_current() {
    let s = start_server().await;
    let pair = login(&s).await;
    let code = next_totp(&s).await;
    let _: StepUpResponse = s
        .http
        .post(format!("{}/api/v1/auth/step-up", s.base))
        .bearer_auth(&pair.access_token)
        .json(&json!({"method": "totp", "code": code}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ps: PairStartResponse = s
        .http
        .post(format!("{}/api/v1/auth/pair/start", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pair2: TokenPair = s
        .http
        .post(format!("{}/api/v1/auth/pair/complete", s.base))
        .json(&json!({"code": ps.code, "device_name": "Другой"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = s.http.post(format!("{}/api/v1/auth/password/change", s.base)).bearer_auth(&pair.access_token).json(&json!({"current_password": "trihelm-e2e-passphrase", "new_password": "new very long password"})).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let ok = s
        .http
        .get(format!("{}/api/v1/auth/devices", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let other = s
        .http
        .get(format!("{}/api/v1/auth/devices", s.base))
        .bearer_auth(&pair2.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), 401);
    let old_pw = s
        .http
        .post(format!("{}/api/v1/auth/password/verify", s.base))
        .json(&json!({"password": "trihelm-e2e-passphrase"}))
        .send()
        .await
        .unwrap();
    assert_eq!(old_pw.status(), 401);
    let new_pw = s
        .http
        .post(format!("{}/api/v1/auth/password/verify", s.base))
        .json(&json!({"password": "new very long password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(new_pw.status(), 200);
}

fn set_cookies(resp: &reqwest::Response) -> Vec<String> {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect()
}

fn cookie_named<'a>(cookies: &'a [String], name: &str) -> &'a str {
    cookies
        .iter()
        .find(|c| c.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("missing cookie {name} in {cookies:?}"))
}

fn cookie_pair(raw: &str) -> String {
    raw.split(';').next().unwrap_or(raw).trim().to_string()
}

#[tokio::test]
async fn web_cookie_session_flow_and_csrf_guard() {
    let s = start_server().await;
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
    let resp = s
        .http
        .post(format!("{}/api/v1/auth/mfa/verify", s.base))
        .header("X-Trihelm-Web", "1")
        .json(&json!({
            "mfa_ticket": pv.mfa_ticket,
            "method": "totp",
            "code": code,
            "device_name": "Браузер"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cookies = set_cookies(&resp);
    let body: Value = resp.json().await.unwrap();
    assert!(body.get("access_token").is_none());
    assert!(body.get("refresh_token").is_none());
    let web_session: WebSessionResponse = serde_json::from_value(body).unwrap();
    assert_eq!(web_session.user.username, "admin");
    assert_eq!(web_session.device.name, "Браузер");
    assert_eq!(
        cookies.len(),
        2,
        "expected access+refresh cookies: {cookies:?}"
    );
    let access = cookie_named(&cookies, "trihelm_access").to_string();
    let refresh = cookie_named(&cookies, "trihelm_refresh").to_string();
    for secret_cookie in [&access, &refresh] {
        assert!(secret_cookie.contains("HttpOnly"));
        assert!(secret_cookie.contains("Secure"));
        assert!(secret_cookie.contains("SameSite=Strict"));
    }
    assert!(access.contains("Path=/api/v1;"));
    assert!(refresh.contains("Path=/api/v1/auth;"));
    let cookie_header = format!("{}; {}", cookie_pair(&access), cookie_pair(&refresh));

    // Cookie auth works on the session endpoint with the explicit client header.
    let session_resp = s
        .http
        .get(format!("{}/api/v1/auth/session", s.base))
        .header("X-Trihelm-Web", "1")
        .header("cookie", &cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(session_resp.status(), 200);
    let restored: WebSessionResponse = session_resp.json().await.unwrap();
    assert_eq!(restored.device.id, web_session.device.id);
    assert_eq!(restored.user.username, "admin");

    // CSRF guard: cookies alone or a non-1 header are not accepted.
    let no_header = s
        .http
        .get(format!("{}/api/v1/auth/devices", s.base))
        .header("cookie", &cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(no_header.status(), 401);
    let wrong_header = s
        .http
        .get(format!("{}/api/v1/auth/devices", s.base))
        .header("X-Trihelm-Web", "0")
        .header("cookie", &cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_header.status(), 401);
    let header_without_cookie = s
        .http
        .get(format!("{}/api/v1/auth/devices", s.base))
        .header("X-Trihelm-Web", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(header_without_cookie.status(), 401);

    let devices: DeviceListResponse = s
        .http
        .get(format!("{}/api/v1/auth/devices", s.base))
        .header("X-Trihelm-Web", "1")
        .header("cookie", &cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(devices.devices.len(), 1);
    assert!(devices.devices[0].current);

    // Legacy Panel header/cookie names still authenticate during the migration window.
    let legacy_header = format!(
        "panel_access={}; panel_refresh={}",
        cookie_pair(&access).trim_start_matches("trihelm_access="),
        cookie_pair(&refresh).trim_start_matches("trihelm_refresh=")
    );
    let legacy_session = s
        .http
        .get(format!("{}/api/v1/auth/session", s.base))
        .header("X-Panel-Web", "1")
        .header("cookie", legacy_header)
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_session.status(), 200);

    // Refresh reads the refresh cookie, rotates both cookies, and ignores the body token.
    let refreshed = s
        .http
        .post(format!("{}/api/v1/auth/refresh", s.base))
        .header("X-Trihelm-Web", "1")
        .header("cookie", &cookie_header)
        .json(&json!({"refresh_token": ""}))
        .send()
        .await
        .unwrap();
    assert_eq!(refreshed.status(), 200);
    let rotated_cookies = set_cookies(&refreshed);
    let rotated_body: Value = refreshed.json().await.unwrap();
    assert!(rotated_body.get("access_token").is_none());
    assert_eq!(rotated_cookies.len(), 2);
    let rotated_access = cookie_named(&rotated_cookies, "trihelm_access").to_string();
    let rotated_refresh = cookie_named(&rotated_cookies, "trihelm_refresh").to_string();
    assert_ne!(cookie_pair(&rotated_access), cookie_pair(&access));
    assert_ne!(cookie_pair(&rotated_refresh), cookie_pair(&refresh));
    let rotated_header = format!(
        "{}; {}",
        cookie_pair(&rotated_access),
        cookie_pair(&rotated_refresh)
    );
    let session_after = s
        .http
        .get(format!("{}/api/v1/auth/session", s.base))
        .header("X-Trihelm-Web", "1")
        .header("cookie", &rotated_header)
        .send()
        .await
        .unwrap();
    assert_eq!(session_after.status(), 200);

    // Refresh without the cookie is rejected even if a bearer-less body token is present.
    let refresh_no_cookie = s
        .http
        .post(format!("{}/api/v1/auth/refresh", s.base))
        .header("X-Trihelm-Web", "1")
        .json(&json!({"refresh_token": rotated_body.get("refresh_token").and_then(|v| v.as_str()).unwrap_or("")}))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_no_cookie.status(), 401);

    // Logout clears both cookies and revokes the session.
    let logout = s
        .http
        .post(format!("{}/api/v1/auth/logout", s.base))
        .header("X-Trihelm-Web", "1")
        .header("cookie", &rotated_header)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), 200);
    let cleared = set_cookies(&logout);
    assert_eq!(cleared.len(), 4);
    for raw in &cleared {
        assert!(raw.contains("Max-Age=0"), "cookie not cleared: {raw}");
        assert!(raw.contains("HttpOnly"));
    }
    let after_logout = s
        .http
        .get(format!("{}/api/v1/auth/session", s.base))
        .header("X-Trihelm-Web", "1")
        .header("cookie", &rotated_header)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), 401);

    // Even an already-expired/invalid cookie logout clears both cookies for web clients,
    // so reloading the page cannot restore a stale session.
    let stale_logout = s
        .http
        .post(format!("{}/api/v1/auth/logout", s.base))
        .header("X-Trihelm-Web", "1")
        .header("cookie", "trihelm_access=expired; trihelm_refresh=old")
        .send()
        .await
        .unwrap();
    assert_eq!(stale_logout.status(), 401);
    let stale_cleared = set_cookies(&stale_logout);
    assert_eq!(stale_cleared.len(), 4);
    for raw in &stale_cleared {
        assert!(raw.contains("Max-Age=0"), "cookie not cleared: {raw}");
    }
    // Without the web marker the cookie is not touched (CSRF guard).
    let native_logout = s
        .http
        .post(format!("{}/api/v1/auth/logout", s.base))
        .header("cookie", "trihelm_access=expired; trihelm_refresh=old")
        .send()
        .await
        .unwrap();
    assert_eq!(native_logout.status(), 401);
    assert!(set_cookies(&native_logout).is_empty());
}

#[tokio::test]
async fn web_session_refresh_without_cookie_is_unauthorized() {
    let s = start_server().await;
    let resp = s
        .http
        .post(format!("{}/api/v1/auth/refresh", s.base))
        .header("X-Trihelm-Web", "1")
        .json(&json!({"refresh_token": "not-a-cookie"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let session = s
        .http
        .get(format!("{}/api/v1/auth/session", s.base))
        .header("X-Trihelm-Web", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(session.status(), 401);
}

#[tokio::test]
async fn web_pair_complete_sets_cookies_and_returns_session() {
    let s = start_server().await;
    let pair = login(&s).await;
    let step_code = next_totp(&s).await;
    let su = s
        .http
        .post(format!("{}/api/v1/auth/step-up", s.base))
        .bearer_auth(&pair.access_token)
        .json(&json!({"method": "totp", "code": step_code}))
        .send()
        .await
        .unwrap();
    assert_eq!(su.status(), 200);
    let ps: PairStartResponse = s
        .http
        .post(format!("{}/api/v1/auth/pair/start", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = s
        .http
        .post(format!("{}/api/v1/auth/pair/complete", s.base))
        .header("X-Trihelm-Web", "1")
        .json(&json!({"code": ps.code, "device_name": "Веб-браузер"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cookies = set_cookies(&resp);
    assert_eq!(cookies.len(), 2);
    let body: Value = resp.json().await.unwrap();
    assert!(body.get("access_token").is_none());
    let session: WebSessionResponse = serde_json::from_value(body).unwrap();
    assert_eq!(session.device.name, "Веб-браузер");
    assert_ne!(session.device.id, pair.device.id);
}

#[tokio::test]
async fn web_static_bundle_mime_cache_fallback_and_traversal() {
    let web = tempfile::tempdir().unwrap();
    std::fs::write(
        web.path().join("index.html"),
        "<!doctype html><title>Trihelm</title>",
    )
    .unwrap();
    std::fs::write(web.path().join("app.js"), "console.log('panel')").unwrap();
    std::fs::write(web.path().join("app_bg.wasm"), b"\0asm\x01\0\0\0").unwrap();
    std::fs::write(web.path().join("favicon.svg"), "<svg></svg>").unwrap();
    std::fs::write(web.path().join(".hidden"), "hidden").unwrap();
    let parent_secret = web.path().parent().unwrap().join("trihelm-web-secret.txt");
    std::fs::write(&parent_secret, "SECRET").unwrap();
    let web_path = web.path().to_path_buf();
    let s = start_server_with(move |cfg| cfg.web_dir = Some(web_path)).await;

    let index = s.http.get(format!("{}/", s.base)).send().await.unwrap();
    assert_eq!(index.status(), 200);
    assert_eq!(
        index.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(index.headers().get("cache-control").unwrap(), "no-cache");
    assert_eq!(
        index.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(index.headers().get("x-frame-options").unwrap(), "DENY");
    let html = index.text().await.unwrap();
    assert!(html.contains("Trihelm"));

    let js = s
        .http
        .get(format!("{}/app.js?v=abc", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(js.status(), 200);
    assert_eq!(
        js.headers().get("content-type").unwrap(),
        "text/javascript; charset=utf-8"
    );
    assert!(
        js.headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("immutable")
    );

    let wasm = s
        .http
        .get(format!("{}/app_bg.wasm", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(wasm.status(), 200);
    assert_eq!(
        wasm.headers().get("content-type").unwrap(),
        "application/wasm"
    );
    assert_eq!(wasm.bytes().await.unwrap().as_ref(), b"\0asm\x01\0\0\0");

    // Precompressed sibling is served when the client accepts gzip.
    std::fs::write(web.path().join("app_bg.wasm.gz"), b"\x1f\x8bGZIP").unwrap();
    let wasm_gz = s
        .http
        .get(format!("{}/app_bg.wasm", s.base))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(wasm_gz.status(), 200);
    assert_eq!(wasm_gz.headers().get("content-encoding").unwrap(), "gzip");
    assert_eq!(
        wasm_gz.headers().get("content-type").unwrap(),
        "application/wasm"
    );
    assert_eq!(
        wasm_gz
            .headers()
            .get("vary")
            .unwrap()
            .to_str()
            .unwrap()
            .to_ascii_lowercase(),
        "accept-encoding"
    );
    assert_eq!(wasm_gz.bytes().await.unwrap().as_ref(), b"\x1f\x8bGZIP");
    let wasm_identity = s
        .http
        .get(format!("{}/app_bg.wasm", s.base))
        .header("accept-encoding", "identity")
        .send()
        .await
        .unwrap();
    assert_eq!(wasm_identity.headers().get("content-encoding"), None);
    assert_eq!(
        wasm_identity.bytes().await.unwrap().as_ref(),
        b"\0asm\x01\0\0\0"
    );
    let wasm_q0 = s
        .http
        .get(format!("{}/app_bg.wasm", s.base))
        .header("accept-encoding", "gzip;q=0")
        .send()
        .await
        .unwrap();
    assert_eq!(wasm_q0.headers().get("content-encoding"), None);
    assert_eq!(wasm_q0.bytes().await.unwrap().as_ref(), b"\0asm\x01\0\0\0");

    let head = s
        .http
        .head(format!("{}/app.js", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 200);
    assert_eq!(
        head.headers()
            .get("content-length")
            .unwrap()
            .to_str()
            .unwrap(),
        "20"
    );
    assert!(head.bytes().await.unwrap().is_empty());

    let svg = s
        .http
        .get(format!("{}/favicon.svg", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(svg.status(), 200);
    assert_eq!(svg.headers().get("content-type").unwrap(), "image/svg+xml");

    // Client-side route falls back to index.html with HTML MIME and no-cache.
    let spa = s
        .http
        .get(format!("{}/settings/profile", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(spa.status(), 200);
    assert_eq!(
        spa.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(spa.headers().get("cache-control").unwrap(), "no-cache");

    let missing = s
        .http
        .get(format!("{}/missing.js", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
    let missing_body: ApiError = missing.json().await.unwrap();
    assert_eq!(missing_body.code, "not_found");

    for path in ["/api", "/api/v1/unknown", "/api/v1/unknown/deep"] {
        let resp = s
            .http
            .get(format!("{}{}", s.base, path))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{path}");
        let body: ApiError = resp.json().await.unwrap();
        assert_eq!(body.code, "not_found", "{path}");
    }

    for bad in [
        "/%2e%2e/trihelm-web-secret.txt",
        "/..%2ftrihelm-web-secret.txt",
        "/.hidden",
        "/sub/%2e%2e/index.html",
    ] {
        let resp = s
            .http
            .get(format!("{}{}", s.base, bad))
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap();
        // Some HTTP clients normalize dot segments before sending; either way the agent
        // must never serve a file outside the bundle.
        assert!(
            matches!(status, 400 | 404) || (status == 200 && body.contains("Trihelm")),
            "{bad} returned {status}"
        );
        assert!(!body.contains("SECRET"), "{bad} leaked parent file");
    }

    let post = s.http.post(format!("{}/", s.base)).send().await.unwrap();
    assert_eq!(post.status(), 405);
    let _ = std::fs::remove_file(parent_secret);
}
