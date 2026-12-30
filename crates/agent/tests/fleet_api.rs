//! End-to-end tests for scoped API tokens, HTTP JSON-RPC, MCP and the fleet hub.

use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use trihelm_agent::config::{AppConfig, AuthConfig, FleetConfig, TlsConfig, UpdateSettings};
use trihelm_agent::crypto::TOTP_PERIOD_S;
use trihelm_agent::server::{AgentHandle, start_agent};
use trihelm_protocol::*;

struct TestNode {
    handle: AgentHandle,
    base: String,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn start_plain(name: &str, tweak: impl FnOnce(&mut AppConfig)) -> TestNode {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = AppConfig {
        name: name.into(),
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
        ..Default::default()
    };
    tweak(&mut cfg);
    {
        let (auth, _m, _p, _a) = trihelm_agent::server::open_auth_offline(&cfg)
            .await
            .unwrap();
        auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
    }
    let handle = start_agent(cfg).await.unwrap();
    let base = format!("http://{}", handle.addr);
    TestNode {
        handle,
        base,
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

async fn next_totp(s: &TestNode) -> String {
    let secret = s.handle.state.auth.totp_secret_for_local().await.unwrap();
    let step = now_ms() / 1000 / TOTP_PERIOD_S + 1;
    trihelm_agent::crypto::totp_code(&secret, step)
}

async fn step_up(s: &TestNode, access: &str) {
    let code = next_totp(s).await;
    let resp = s
        .http
        .post(format!("{}/api/v1/auth/step-up", s.base))
        .bearer_auth(access)
        .json(&json!({"method": "totp", "code": code}))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "step-up failed");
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

async fn create_token(
    s: &TestNode,
    access: &str,
    name: &str,
    scopes: &[&str],
    elevated: bool,
) -> ApiTokenCreated {
    let resp = s
        .http
        .post(format!("{}/api/v1/auth/tokens", s.base))
        .bearer_auth(access)
        .json(&json!({"name": name, "scopes": scopes, "elevated": elevated}))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "create token: {}",
        resp.status()
    );
    resp.json().await.unwrap()
}

async fn ws_connect_plain(
    url: &str,
    ticket: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("{RPC_SUBPROTOCOL}, {TICKET_SUBPROTOCOL_PREFIX}{ticket}")
            .parse()
            .unwrap(),
    );
    let (ws, _resp) = tokio_tungstenite::connect_async_tls_with_config(req, None, false, None)
        .await
        .unwrap();
    ws
}

#[tokio::test]
async fn api_tokens_http_rpc_mcp_scope_and_revocation() {
    let s = start_plain("token-node", |_| {}).await;
    let pair = login(&s).await;

    // Token creation is gated by fresh step-up, like pairing.
    let denied = s
        .http
        .post(format!("{}/api/v1/auth/tokens", s.base))
        .bearer_auth(&pair.access_token)
        .json(&json!({"name": "ci", "scopes": ["read"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
    step_up(&s, &pair.access_token).await;

    let read = create_token(&s, &pair.access_token, "agent-read", &["read"], false).await;
    assert!(read.token.starts_with(API_TOKEN_PREFIX));
    assert_eq!(read.info.scopes, vec!["read".to_string()]);

    let list: ApiTokenListResponse = s
        .http
        .get(format!("{}/api/v1/auth/tokens", s.base))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.tokens.len(), 1);
    // The secret is never listed again.
    assert!(!serde_json::to_string(&list).unwrap().contains(&read.token));

    // A token cannot manage tokens or devices (session-only endpoints).
    let forbidden_manage = s
        .http
        .get(format!("{}/api/v1/auth/tokens", s.base))
        .bearer_auth(&read.token)
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_manage.status(), 401);

    // HTTP JSON-RPC accepts the token and reports it as a non-owner service principal.
    let hello = rpc_http(&s, &read.token, "core.hello", json!({}))
        .await
        .unwrap();
    assert_eq!(hello["user"]["role"], "service");
    assert_eq!(hello["permissions"], json!(["read"]));
    assert_eq!(hello["elevated"], false);

    // Read scope can call read methods, but not mutating ones.
    let snap = rpc_http(&s, &read.token, "monitor.snapshot.get", json!({}))
        .await
        .unwrap();
    assert!(snap.get("cpu").is_some(), "snapshot response: {snap}");
    let denied = rpc_http(
        &s,
        &read.token,
        "docker.compose.action",
        json!({"project": "x", "action": "up"}),
    )
    .await
    .unwrap_err();
    assert_eq!(denied.code, ERR_FORBIDDEN);

    // Domain scope grants the method permission, but step-up still applies unless elevated.
    let docker = create_token(&s, &pair.access_token, "docker-ci", &["docker"], false).await;
    let step = rpc_http(
        &s,
        &docker.token,
        "docker.compose.action",
        json!({"project": "x", "action": "up"}),
    )
    .await
    .unwrap_err();
    assert_eq!(step.code, ERR_STEP_UP_REQUIRED);
    let elevated = create_token(&s, &pair.access_token, "docker-ops", &["docker"], true).await;
    let hello = rpc_http(&s, &elevated.token, "core.hello", json!({}))
        .await
        .unwrap();
    assert_eq!(hello["elevated"], true);
    let passed_step_up = rpc_http(
        &s,
        &elevated.token,
        "docker.compose.action",
        json!({"project": "x", "action": "up"}),
    )
    .await
    .expect("elevated token must pass the step-up gate");
    assert_eq!(passed_step_up["ok"], false);

    // Project-scoped tokens: `project:<name>` limits the caller to matching Docker
    // projects/stacks and blocks unrelated host methods even when `read` is granted.
    for bad_scope in ["project:", "project:bad name", "project:bad;rm"] {
        let resp = s
            .http
            .post(format!("{}/api/v1/auth/tokens", s.base))
            .bearer_auth(&pair.access_token)
            .json(&json!({"name": "bad-project", "scopes": ["read", bad_scope]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "scope {bad_scope:?} must be rejected");
    }
    let project_bot = create_token(
        &s,
        &pair.access_token,
        "project-bot",
        &["read", "docker", "project:blog"],
        true,
    )
    .await;
    assert!(
        project_bot
            .info
            .scopes
            .iter()
            .any(|scope| scope == "project:blog")
    );
    let phello = rpc_http(&s, &project_bot.token, "core.hello", json!({}))
        .await
        .unwrap();
    assert_eq!(phello["project_scopes"], json!(["blog"]));
    assert!(
        !phello["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().is_some_and(|p| p.starts_with("project:"))),
        "project selectors must not leak into permission scopes: {phello}"
    );
    let blocked = rpc_http(&s, &project_bot.token, "monitor.snapshot.get", json!({}))
        .await
        .unwrap_err();
    assert_eq!(blocked.code, ERR_FORBIDDEN);
    let wrong_project = rpc_http(
        &s,
        &project_bot.token,
        "docker.compose.action",
        json!({"project": "shop", "action": "up"}),
    )
    .await
    .unwrap_err();
    assert_eq!(wrong_project.code, ERR_FORBIDDEN);
    let allowed_project = rpc_http(
        &s,
        &project_bot.token,
        "docker.compose.action",
        json!({"project": "blog", "action": "up"}),
    )
    .await
    .expect("project blog must pass the scope check");
    assert_eq!(allowed_project["ok"], false);
    let p_containers = rpc_http(&s, &project_bot.token, "docker.containers.list", json!({}))
        .await
        .expect("project-scoped list must be allowed");
    assert!(p_containers["containers"].is_array());
    let p_tools: RpcResponse = s
        .http
        .post(format!("{}/api/v1/mcp", s.base))
        .bearer_auth(&project_bot.token)
        .json(&json!({"jsonrpc": "2.0", "id": 21, "method": "tools/list"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let p_tools_result = p_tools.result.unwrap();
    let p_names: Vec<&str> = p_tools_result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(
        p_names
            .iter()
            .any(|n| n.contains("docker__containers__list")),
        "{p_names:?}"
    );
    assert!(
        !p_names.iter().any(|n| n.contains("monitor__snapshot__get")),
        "project-scoped token must not see unrelated tools: {p_names:?}"
    );
    assert!(
        !p_names.iter().any(|n| n.contains("files__")),
        "project-scoped token must not see file tools: {p_names:?}"
    );

    // MCP initialize / tools/list / tools/call with the read token.
    let init: RpcResponse = s
        .http
        .post(format!("{}/api/v1/mcp", s.base))
        .bearer_auth(&read.token)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let init = init.result.unwrap();
    assert_eq!(init["protocolVersion"], "2025-03-26");
    assert_eq!(init["capabilities"]["tools"]["listChanged"], false);

    let tools: RpcResponse = s
        .http
        .post(format!("{}/api/v1/mcp", s.base))
        .bearer_auth(&read.token)
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tools = tools.result.unwrap();
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(
        names.contains(&"trihelm_monitor__snapshot__get"),
        "{names:?}"
    );
    assert!(!names.iter().any(|n| n.contains("docker__compose__action")));
    assert!(names.contains(&"trihelm_fleet__nodes__list"));
    assert!(
        !names
            .iter()
            .any(|n| n.contains("fleet__join_token__create"))
    );

    let call: RpcResponse = s
        .http
        .post(format!("{}/api/v1/mcp", s.base))
        .bearer_auth(&read.token)
        .json(&json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "trihelm_monitor__snapshot__get", "arguments": {}}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let call = call.result.unwrap();
    assert_eq!(call["isError"], false);
    assert!(call["structuredContent"]["cpu"].is_object());

    let denied_call: RpcResponse = s
        .http
        .post(format!("{}/api/v1/mcp", s.base))
        .bearer_auth(&read.token)
        .json(&json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "trihelm_docker__compose__action", "arguments": {}}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(denied_call.result.unwrap()["isError"], true);

    // Revocation invalidates the token immediately; audit attributes calls to the token.
    let revoke: Value = s
        .http
        .delete(format!("{}/api/v1/auth/tokens/{}", s.base, read.info.id))
        .bearer_auth(&pair.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(revoke["revoked"], true);
    let after = s
        .http
        .post(format!("{}/api/v1/rpc", s.base))
        .bearer_auth(&read.token)
        .json(&json!({"jsonrpc": "2.0", "id": 5, "method": "core.hello"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 401);

    let audit = rpc_http(&s, &pair.access_token, "audit.list", json!({"limit": 100}))
        .await
        .unwrap();
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["actor"] == "token:agent-read" && e["method"] == "monitor.snapshot.get"),
        "token calls must be audited: {events:?}"
    );
}

#[tokio::test]
async fn fleet_enroll_proxy_step_up_revoke_and_join_token_reuse() {
    let hub = start_plain("hub", |_| {}).await;
    let admin = login(&hub).await;
    step_up(&hub, &admin.access_token).await;

    // Join tokens require step-up: a fresh non-elevated paired device is rejected.
    let ps: PairStartResponse = hub
        .http
        .post(format!("{}/api/v1/auth/pair/start", hub.base))
        .bearer_auth(&admin.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fresh: TokenPair = hub
        .http
        .post(format!("{}/api/v1/auth/pair/complete", hub.base))
        .json(&json!({"code": ps.code, "device_name": "fresh"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fresh.user.username, "admin");
    let denied = rpc_http(
        &hub,
        &fresh.access_token,
        "fleet.join_token.create",
        json!({}),
    )
    .await
    .unwrap_err();
    assert_eq!(denied.code, ERR_STEP_UP_REQUIRED);

    let join = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.join_token.create",
        json!({"expires_in_s": 300}),
    )
    .await
    .unwrap();
    let join_token = join["token"].as_str().unwrap().to_string();
    assert!(join_token.starts_with(FLEET_JOIN_TOKEN_PREFIX));

    let hub_base = hub.base.clone();
    let node_join = join_token.clone();
    let node = start_plain("node-a", move |cfg| {
        cfg.fleet = FleetConfig {
            hub_url: hub_base,
            hub_pin: String::new(),
            join_token: node_join,
        };
    })
    .await;

    // Wait for the node to enroll and connect.
    let mut node_id = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        let list = rpc_http(&hub, &admin.access_token, "fleet.nodes.list", json!({}))
            .await
            .unwrap();
        let nodes = list["nodes"].as_array().unwrap();
        assert_eq!(nodes[0]["id"], "local");
        if let Some(n) = nodes
            .iter()
            .find(|n| n["name"] == "node-a" && n["online"] == true)
        {
            node_id = n["id"].as_str().map(str::to_string);
            assert_eq!(n["version"], trihelm_protocol::VERSION);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let node_id = node_id.expect("node-a did not come online at the hub");

    // Upstream RPC proxy works end to end.
    let remote_hello = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "core.hello", "params": {}}),
    )
    .await
    .unwrap();
    assert_eq!(remote_hello["user"]["username"], "fleet-hub");
    let remote_snap = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "monitor.snapshot.get", "params": {}}),
    )
    .await
    .unwrap();
    assert!(remote_snap.get("cpu").is_some());

    // Probes persist health history; the history RPC is readable per node and clamps hours.
    let history = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.history",
        json!({"node_id": node_id, "hours": 24}),
    )
    .await
    .unwrap();
    assert_eq!(history["node_id"], node_id);
    assert_eq!(history["hours"], 24);
    let points = history["points"].as_array().unwrap();
    assert!(
        !points.is_empty(),
        "probe + attach must leave history points"
    );
    assert!(
        points.iter().any(|p| p["cpu_pct"].is_number()),
        "snapshot probe must be recorded: {points:?}"
    );
    assert!(history["uptime_pct"].is_number());
    let clamped = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.history",
        json!({"node_id": node_id, "hours": 999}),
    )
    .await
    .unwrap();
    assert_eq!(clamped["hours"], 168);
    // A local monitor probe is recorded too and local history is available.
    let local_snap = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.rpc",
        json!({"node_id": "local", "method": "monitor.snapshot.get", "params": {}}),
    )
    .await
    .unwrap();
    assert!(local_snap.get("cpu").is_some());
    let local_history = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.history",
        json!({"node_id": "local", "hours": 1}),
    )
    .await
    .unwrap();
    let local_points = local_history["points"].as_array().unwrap();
    assert!(!local_points.is_empty());
    assert!(local_points.iter().any(|p| p["cpu_pct"].is_number()));
    let missing_history = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.history",
        json!({"node_id": "node_missing"}),
    )
    .await
    .unwrap_err();
    assert_eq!(missing_history.code, ERR_NOT_FOUND);

    // Step-up state is preserved across the hub boundary.
    let unelevated = rpc_http(
        &hub,
        &fresh.access_token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "docker.compose.action", "params": {"project": "x", "action": "up"}}),
    )
    .await
    .unwrap_err();
    assert_eq!(unelevated.code, ERR_STEP_UP_REQUIRED);
    let elevated = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "docker.compose.action", "params": {"project": "x", "action": "up"}}),
    )
    .await
    .expect("elevated hub caller must pass the node's step-up gate");
    assert_eq!(elevated["ok"], false);

    // A narrowly scoped API token with fleet control cannot escalate to full node owner
    // access through the proxy: hub caller scopes and step-up are checked before forwarding.
    let fleet_bot = create_token(&hub, &admin.access_token, "fleet-bot", &["fleet"], false).await;
    let bot_hello = rpc_http(
        &hub,
        &fleet_bot.token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "core.hello", "params": {}}),
    )
    .await
    .unwrap();
    assert_eq!(bot_hello["user"]["username"], "fleet-hub");
    let bot_denied = rpc_http(
        &hub,
        &fleet_bot.token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "docker.compose.action", "params": {"project": "x", "action": "up"}}),
    )
    .await
    .unwrap_err();
    assert_eq!(bot_denied.code, ERR_FORBIDDEN);
    let bot_term_denied = rpc_http(
        &hub,
        &fleet_bot.token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "terminal.sessions.create", "params": {}}),
    )
    .await
    .unwrap_err();
    assert_eq!(bot_term_denied.code, ERR_FORBIDDEN);

    // Project restriction propagates through the hub to the remote node: `core.hello`
    // shows the forwarded project scopes, unrelated methods are blocked, and the node
    // enforces the project match on compose actions even though it runs forwarded calls
    // with owner-equivalent transport permissions.
    let project_proxy = create_token(
        &hub,
        &admin.access_token,
        "project-proxy",
        &["docker", "fleet", "project:x"],
        true,
    )
    .await;
    let proxied_hello = rpc_http(
        &hub,
        &project_proxy.token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "core.hello", "params": {}}),
    )
    .await
    .unwrap();
    assert_eq!(proxied_hello["project_scopes"], json!(["x"]));
    let proxied_blocked = rpc_http(
        &hub,
        &project_proxy.token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "monitor.snapshot.get", "params": {}}),
    )
    .await
    .unwrap_err();
    assert_eq!(proxied_blocked.code, ERR_FORBIDDEN);
    let proxied_wrong_project = rpc_http(
        &hub,
        &project_proxy.token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "docker.compose.action", "params": {"project": "other", "action": "up"}}),
    )
    .await
    .unwrap_err();
    assert_eq!(proxied_wrong_project.code, ERR_FORBIDDEN);
    let proxied_right_project = rpc_http(
        &hub,
        &project_proxy.token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "docker.compose.action", "params": {"project": "x", "action": "up"}}),
    )
    .await
    .expect("matching project must pass the node-side scope check");
    assert_eq!(proxied_right_project["ok"], false);

    // Remote terminal: create on the node through the hub, proxy the WebSocket via the
    // hub route, exchange shell I/O and close the session through the hub.
    let term = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "terminal.sessions.create", "params": {"cols": 100, "rows": 30}}),
    )
    .await
    .unwrap();
    let session_id = term["session_id"].as_str().unwrap().to_string();
    let remote_list = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "terminal.sessions.list", "params": {}}),
    )
    .await
    .unwrap();
    assert!(
        remote_list["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == session_id),
        "remote terminal session must belong to the hub caller device: {remote_list}"
    );

    let ticket_key = format!("fleet:{node_id}:{session_id}");
    let term_ticket: WsTicketResponse = hub
        .http
        .post(format!("{}/api/v1/auth/ws-ticket", hub.base))
        .bearer_auth(&admin.access_token)
        .json(&json!({"purpose": "terminal", "session_id": ticket_key}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_url = format!(
        "ws://{}/api/v1/ws/fleet/terminal/{}/{}?cursor=0",
        hub.handle.addr, node_id, session_id
    );
    let mut ws = ws_connect_plain(&ws_url, &term_ticket.ticket).await;
    // Wait for the initial Meta frame before typing.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let msg = tokio::time::timeout(remaining, ws.next())
            .await
            .expect("meta timeout")
            .expect("ws closed")
            .unwrap();
        if let Message::Text(text) = msg
            && text.contains("\"meta\"")
        {
            break;
        }
    }
    ws.send(Message::Binary(Bytes::from_static(
        b"echo FLEET_REMOTE_TTY_MARKER\n",
    )))
    .await
    .unwrap();
    let mut output = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !String::from_utf8_lossy(&output).contains("FLEET_REMOTE_TTY_MARKER") {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "remote terminal produced no marker: {:?}",
            String::from_utf8_lossy(&output)
        );
        match tokio::time::timeout(remaining, ws.next())
            .await
            .expect("terminal output timeout")
            .expect("terminal ws closed")
            .unwrap()
        {
            Message::Binary(bytes) => output.extend_from_slice(&bytes),
            Message::Text(text) if text.contains("\"exit\"") => break,
            _ => {}
        }
    }
    assert!(
        String::from_utf8_lossy(&output).contains("FLEET_REMOTE_TTY_MARKER"),
        "remote terminal output: {:?}",
        String::from_utf8_lossy(&output)
    );
    let _ = ws.close(None).await;
    let closed = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "terminal.sessions.close", "params": {"session_id": session_id}}),
    )
    .await
    .unwrap();
    assert_eq!(closed["closed"], true);

    // Join token is single-use.
    let reuse = hub
        .http
        .post(format!("{}/api/v1/fleet/enroll", hub.base))
        .json(&json!({
            "join_token": join_token,
            "name": "evil",
            "version": "0.1.0",
            "protocol": PROTOCOL_VERSION
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse.status(), 400);

    // Revocation removes the node and rejects forwarded calls.
    let revoked = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.revoke",
        json!({"node_id": node_id}),
    )
    .await
    .unwrap();
    assert_eq!(revoked["revoked"], true);
    let list = rpc_http(&hub, &admin.access_token, "fleet.nodes.list", json!({}))
        .await
        .unwrap();
    assert!(
        !list["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["id"] == node_id)
    );
    let gone = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.rpc",
        json!({"node_id": node_id, "method": "core.hello"}),
    )
    .await
    .unwrap_err();
    assert_eq!(gone.code, ERR_NOT_FOUND);
    // Revocation removes the node's health history from the API and the database.
    let history_gone = rpc_http(
        &hub,
        &admin.access_token,
        "fleet.node.history",
        json!({"node_id": node_id}),
    )
    .await
    .unwrap_err();
    assert_eq!(history_gone.code, ERR_NOT_FOUND);

    node.handle.shutdown().await;
    hub.handle.shutdown().await;
}

#[tokio::test]
async fn opentunnel_status_guards_step_up_and_config_validation() {
    let s = start_plain("tunnel-node", |cfg| {
        cfg.opentunnel.api = Some("ftp://invalid.example".into());
    })
    .await;
    let pair = login(&s).await;

    let status = rpc_http(&s, &pair.access_token, "tunnel.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["enabled"], false);
    assert_eq!(status["phase"], "disabled");
    assert!(status["url"].is_null());

    // Enabling/disabling is protected by TOTP step-up.
    let denied = rpc_http(&s, &pair.access_token, "tunnel.enable", json!({}))
        .await
        .unwrap_err();
    assert_eq!(denied.code, ERR_STEP_UP_REQUIRED);

    step_up(&s, &pair.access_token).await;
    // A read-only token cannot even read tunnel status; a token with the tunnel scope can.
    let read = create_token(&s, &pair.access_token, "tunnel-read", &["read"], false).await;
    let forbidden = rpc_http(&s, &read.token, "tunnel.status", json!({}))
        .await
        .unwrap_err();
    assert_eq!(forbidden.code, ERR_FORBIDDEN);

    let tunnel_bot = create_token(&s, &pair.access_token, "tunnel-bot", &["tunnel"], true).await;
    let bot_status = rpc_http(&s, &tunnel_bot.token, "tunnel.status", json!({}))
        .await
        .unwrap();
    assert_eq!(bot_status["enabled"], false);

    // Invalid API URL is rejected before persisting enabled=true or creating a tunnel.
    let err = rpc_http(&s, &pair.access_token, "tunnel.enable", json!({}))
        .await
        .unwrap_err();
    assert_eq!(err.code, ERR_INVALID_STATE);
    assert!(err.message.contains("API URL"), "{}", err.message);
    let status = rpc_http(&s, &pair.access_token, "tunnel.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["enabled"], false);
    assert_eq!(status["phase"], "disabled");

    let disabled = rpc_http(&s, &pair.access_token, "tunnel.disable", json!({}))
        .await
        .unwrap();
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["phase"], "disabled");
}

#[tokio::test]
async fn host_users_rpc_permissions_and_helper_unavailable() {
    let s = start_plain("host-users-node", |_| {}).await;
    let pair = login(&s).await;

    let listed = rpc_http(&s, &pair.access_token, "host.users.list", json!({}))
        .await
        .unwrap();
    assert_eq!(listed["available"], false);
    assert!(
        listed["error"]
            .as_str()
            .unwrap_or_default()
            .contains("helper")
    );

    // Mutations require TOTP step-up before touching the helper.
    let denied = rpc_http(
        &s,
        &pair.access_token,
        "host.users.create",
        json!({"username": "alice"}),
    )
    .await
    .unwrap_err();
    assert_eq!(denied.code, ERR_STEP_UP_REQUIRED);
    step_up(&s, &pair.access_token).await;
    let no_helper = rpc_http(
        &s,
        &pair.access_token,
        "host.users.create",
        json!({"username": "alice"}),
    )
    .await
    .unwrap_err();
    assert_eq!(no_helper.code, ERR_INTERNAL);
    assert!(no_helper.message.contains("helper"));

    // A read-only token can list but cannot mutate host accounts.
    let read = create_token(&s, &pair.access_token, "host-read", &["read"], false).await;
    let listed = rpc_http(&s, &read.token, "host.users.list", json!({}))
        .await
        .unwrap();
    assert_eq!(listed["available"], false);
    let forbidden = rpc_http(
        &s,
        &read.token,
        "host.users.update",
        json!({"username": "alice", "locked": true}),
    )
    .await
    .unwrap_err();
    assert_eq!(forbidden.code, ERR_FORBIDDEN);
}

#[tokio::test]
async fn backup_rpc_create_verify_download_restore_and_permissions() {
    let s = start_plain("backup-node", |_| {}).await;
    let pair = login(&s).await;

    let listed = rpc_http(&s, &pair.access_token, "backup.list", json!({}))
        .await
        .unwrap();
    assert_eq!(listed["backups"].as_array().unwrap().len(), 0);
    assert!(listed["pending_restore"].is_null());

    // Secret-bearing backup operations require step-up; read tokens are rejected.
    let denied = rpc_http(&s, &pair.access_token, "backup.create", json!({}))
        .await
        .unwrap_err();
    assert_eq!(denied.code, ERR_STEP_UP_REQUIRED);
    step_up(&s, &pair.access_token).await;
    let read = create_token(&s, &pair.access_token, "backup-read", &["read"], false).await;
    let forbidden = rpc_http(&s, &read.token, "backup.list", json!({}))
        .await
        .unwrap_err();
    assert_eq!(forbidden.code, ERR_FORBIDDEN);

    let created = rpc_http(&s, &pair.access_token, "backup.create", json!({}))
        .await
        .unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    assert!(id.starts_with("bak_"));
    assert!(created["size_bytes"].as_u64().unwrap() > 0);
    assert!(created["sha256"].as_str().unwrap().len() == 64);
    let entries = created["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["path"] == "trihelm.db"));
    assert!(entries.iter().any(|e| e["path"] == "master.key"));

    let listed = rpc_http(&s, &pair.access_token, "backup.list", json!({}))
        .await
        .unwrap();
    assert_eq!(listed["backups"][0]["id"], id);

    let verified = rpc_http(&s, &pair.access_token, "backup.verify", json!({"id": id}))
        .await
        .unwrap();
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["sha256"], created["sha256"]);

    // Chunked download reconstructs the exact archive.
    let mut bytes = Vec::new();
    let mut offset = 0u64;
    loop {
        let chunk = rpc_http(
            &s,
            &pair.access_token,
            "backup.download",
            json!({"id": id, "offset": offset, "limit": 32768}),
        )
        .await
        .unwrap();
        let data = base64::engine::general_purpose::STANDARD
            .decode(chunk["content_base64"].as_str().unwrap())
            .unwrap();
        bytes.extend_from_slice(&data);
        offset += chunk["length"].as_u64().unwrap();
        if chunk["eof"].as_bool().unwrap() {
            break;
        }
    }
    assert_eq!(bytes.len() as u64, created["size_bytes"].as_u64().unwrap());
    assert!(bytes.starts_with(b"TRHELMBAK1\n"));

    // Download also requires step-up (the test token is elevated by default only if flag).
    let read_only_token =
        create_token(&s, &pair.access_token, "backup-bot", &["backup"], false).await;
    let bot_list = rpc_http(&s, &read_only_token.token, "backup.list", json!({}))
        .await
        .unwrap();
    assert_eq!(bot_list["backups"].as_array().unwrap().len(), 1);
    let bot_verify = rpc_http(
        &s,
        &read_only_token.token,
        "backup.verify",
        json!({"id": id}),
    )
    .await
    .unwrap();
    assert_eq!(bot_verify["ok"], true);
    let bot_download = rpc_http(
        &s,
        &read_only_token.token,
        "backup.download",
        json!({"id": id}),
    )
    .await
    .unwrap_err();
    assert_eq!(bot_download.code, ERR_STEP_UP_REQUIRED);

    let no_confirm = rpc_http(
        &s,
        &pair.access_token,
        "backup.restore",
        json!({"id": id, "confirm": false}),
    )
    .await
    .unwrap_err();
    assert_eq!(no_confirm.code, ERR_INVALID_PARAMS);
    let restored = rpc_http(
        &s,
        &pair.access_token,
        "backup.restore",
        json!({"id": id, "confirm": true}),
    )
    .await
    .unwrap();
    assert_eq!(restored["ok"], true);
    assert_eq!(restored["restart_required"], true);
    assert!(
        restored["safety_backup"]
            .as_str()
            .unwrap()
            .starts_with("bak_")
    );
    assert_eq!(restored["pending_restore"]["backup_id"], id);
    let listed = rpc_http(&s, &pair.access_token, "backup.list", json!({}))
        .await
        .unwrap();
    assert_eq!(listed["pending_restore"]["backup_id"], id);
    assert_eq!(listed["backups"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn policy_rpc_crud_evaluate_permissions_and_audit() {
    let s = start_plain("policy-node", |_| {}).await;
    let pair = login(&s).await;
    step_up(&s, &pair.access_token).await;

    let empty = rpc_http(&s, &pair.access_token, "policy.list", json!({}))
        .await
        .unwrap();
    assert_eq!(empty["policies"].as_array().unwrap().len(), 0);

    // Generic read tokens can inspect/evaluate policies but cannot mutate them.
    let read = create_token(&s, &pair.access_token, "policy-reader", &["read"], false).await;
    let listed = rpc_http(&s, &read.token, "policy.list", json!({}))
        .await
        .unwrap();
    assert_eq!(listed["policies"].as_array().unwrap().len(), 0);
    let evaluated = rpc_http(&s, &read.token, "policy.evaluate", json!({}))
        .await
        .unwrap();
    assert_eq!(evaluated["total"], 0);
    let forbidden = rpc_http(
        &s,
        &read.token,
        "policy.create",
        json!({"name": "x", "kind": "user_exists", "target": "root"}),
    )
    .await
    .unwrap_err();
    assert_eq!(forbidden.code, ERR_FORBIDDEN);

    let dir = tempfile::tempdir().unwrap();
    let present = dir.path().join("present.conf");
    let absent = dir.path().join("absent.conf");
    std::fs::write(&present, "ok").unwrap();
    let present_target = present.to_string_lossy().to_string();
    let absent_target = absent.to_string_lossy().to_string();

    let root = rpc_http(
        &s,
        &pair.access_token,
        "policy.create",
        json!({"name": "Root account", "kind": "user_exists", "target": "root"}),
    )
    .await
    .unwrap();
    let root_id = root["id"].as_str().unwrap().to_string();
    assert!(root_id.starts_with("pol_"));
    assert_eq!(root["enabled"], true);
    assert!(root["scope"].is_null());

    let missing = rpc_http(
        &s,
        &pair.access_token,
        "policy.create",
        json!({"name": "Missing account", "kind": "user_exists", "target": "definitely_missing_user"}),
    )
    .await
    .unwrap();
    let missing_id = missing["id"].as_str().unwrap().to_string();

    let present_policy = rpc_http(
        &s,
        &pair.access_token,
        "policy.create",
        json!({"name": "Present file", "kind": "file_exists", "target": present_target}),
    )
    .await
    .unwrap();
    assert_eq!(present_policy["kind"], "file_exists");
    let absent_policy = rpc_http(
        &s,
        &pair.access_token,
        "policy.create",
        json!({"name": "Absent file", "kind": "file_exists", "target": absent_target}),
    )
    .await
    .unwrap();
    assert_eq!(absent_policy["target"], absent_target);

    let disabled = rpc_http(
        &s,
        &pair.access_token,
        "policy.create",
        json!({"name": "Disabled root", "kind": "user_exists", "target": "root", "enabled": false}),
    )
    .await
    .unwrap();
    let disabled_id = disabled["id"].as_str().unwrap().to_string();
    assert_eq!(disabled["enabled"], false);

    let report = rpc_http(&s, &pair.access_token, "policy.evaluate", json!({}))
        .await
        .unwrap();
    assert_eq!(report["total"], 5);
    assert_eq!(report["ok"], 2);
    assert_eq!(report["drift"], 2);
    assert_eq!(report["errors"], 0);
    assert_eq!(report["skipped"], 1);
    assert!(report["checked_at_ms"].as_u64().unwrap() > 0);
    let checks = report["checks"].as_array().unwrap();
    let check_for = |id: &str| {
        checks
            .iter()
            .find(|c| c["policy_id"] == id)
            .unwrap_or_else(|| panic!("no check for {id}"))
    };
    assert_eq!(check_for(&root_id)["state"], "ok");
    assert_eq!(check_for(&missing_id)["state"], "drift");
    assert_eq!(check_for(&missing_id)["observed"], "не найден");
    assert_eq!(check_for(&disabled_id)["state"], "disabled");

    // Evaluate a single policy by id.
    let single = rpc_http(
        &s,
        &pair.access_token,
        "policy.evaluate",
        json!({"id": missing_id}),
    )
    .await
    .unwrap();
    assert_eq!(single["total"], 1);
    assert_eq!(single["drift"], 1);

    // Validation errors are invalid_params / not_found.
    let bad_kind = rpc_http(
        &s,
        &pair.access_token,
        "policy.create",
        json!({"name": "Bad", "kind": "nope", "target": "x"}),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_kind.code, ERR_INVALID_PARAMS);
    let duplicate = rpc_http(
        &s,
        &pair.access_token,
        "policy.create",
        json!({"name": "root ACCOUNT", "kind": "user_exists", "target": "root"}),
    )
    .await
    .unwrap_err();
    assert_eq!(duplicate.code, ERR_INVALID_PARAMS);
    let bad_scope = rpc_http(
        &s,
        &pair.access_token,
        "policy.create",
        json!({"name": "User scope on file", "kind": "file_exists", "target": present_target, "scope": "user"}),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_scope.code, ERR_INVALID_PARAMS);

    let updated = rpc_http(
        &s,
        &pair.access_token,
        "policy.update",
        json!({"id": disabled_id, "enabled": true, "name": "Enabled root"}),
    )
    .await
    .unwrap();
    assert_eq!(updated["enabled"], true);
    assert_eq!(updated["name"], "Enabled root");
    let not_found = rpc_http(
        &s,
        &pair.access_token,
        "policy.update",
        json!({"id": "pol_missing", "enabled": false}),
    )
    .await
    .unwrap_err();
    assert_eq!(not_found.code, ERR_NOT_FOUND);

    let deleted = rpc_http(
        &s,
        &pair.access_token,
        "policy.delete",
        json!({"id": missing_id}),
    )
    .await
    .unwrap();
    assert_eq!(deleted["deleted"], true);
    let deleted_again = rpc_http(
        &s,
        &pair.access_token,
        "policy.delete",
        json!({"id": missing_id}),
    )
    .await
    .unwrap();
    assert_eq!(deleted_again["deleted"], false);

    // A token with explicit policy.control can manage policies without TOTP step-up.
    let control = create_token(
        &s,
        &pair.access_token,
        "policy-bot",
        &["policy.control"],
        false,
    )
    .await;
    let bot_created = rpc_http(
        &s,
        &control.token,
        "policy.create",
        json!({"name": "Bot policy", "kind": "group_exists", "target": "root"}),
    )
    .await
    .unwrap();
    let bot_id = bot_created["id"].as_str().unwrap().to_string();
    let bot_deleted = rpc_http(&s, &control.token, "policy.delete", json!({"id": bot_id}))
        .await
        .unwrap();
    assert_eq!(bot_deleted["deleted"], true);

    let audit = rpc_http(&s, &pair.access_token, "audit.list", json!({"limit": 100}))
        .await
        .unwrap();
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["method"] == "policy.create" && e["result"] == "ok"),
        "policy mutations must be audited: {events:?}"
    );
    assert!(
        events.iter().any(|e| e["actor"] == "token:policy-bot"
            && e["method"] == "policy.delete"
            && e["result"] == "ok"),
        "token-attributed policy mutation audit missing: {events:?}"
    );
}

#[tokio::test]
async fn storage_rpc_requires_step_up_permissions_and_helper() {
    let s = start_plain("storage-node", |_| {}).await;
    let pair = login(&s).await;
    let raid = json!({
        "name": "data",
        "level": "raid1",
        "devices": ["/dev/sda1", "/dev/sdb1"]
    });

    let denied = rpc_http(&s, &pair.access_token, "storage.raid.create", raid.clone())
        .await
        .unwrap_err();
    assert_eq!(denied.code, ERR_STEP_UP_REQUIRED);

    step_up(&s, &pair.access_token).await;
    let read = create_token(&s, &pair.access_token, "storage-read", &["read"], false).await;
    let forbidden = rpc_http(&s, &read.token, "storage.raid.create", raid.clone())
        .await
        .unwrap_err();
    assert_eq!(forbidden.code, ERR_FORBIDDEN);

    // Invalid parameters are rejected before trying the helper.
    let invalid = rpc_http(
        &s,
        &pair.access_token,
        "storage.raid.create",
        json!({"name": "../md", "level": "raid1", "devices": ["/dev/sda1", "/dev/sdb1"]}),
    )
    .await
    .unwrap_err();
    assert_eq!(invalid.code, ERR_INVALID_PARAMS);
    let bad_phrase = rpc_http(
        &s,
        &pair.access_token,
        "storage.luks.format",
        json!({"device": "/dev/sdb1", "passphrase": "short"}),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_phrase.code, ERR_INVALID_PARAMS);
    assert!(!bad_phrase.message.contains("short"));

    // With no helper socket the valid call fails with a clear helper error.
    let missing = rpc_http(&s, &pair.access_token, "storage.raid.create", raid)
        .await
        .unwrap_err();
    assert_eq!(missing.code, ERR_INTERNAL);
    assert!(missing.message.contains("helper"), "{}", missing.message);
    let pass = "trihelm-e2e-passphrase";
    let luks = rpc_http(
        &s,
        &pair.access_token,
        "storage.luks.format",
        json!({"device": "/dev/sdb1", "passphrase": pass}),
    )
    .await
    .unwrap_err();
    assert_eq!(luks.code, ERR_INTERNAL);
    assert!(!luks.message.contains(pass));

    let audit = rpc_http(&s, &pair.access_token, "audit.list", json!({"limit": 50}))
        .await
        .unwrap();
    let events = audit["events"].as_array().unwrap();
    assert!(events.iter().any(|e| e["method"] == "storage.raid.create"));
    assert!(
        !serde_json::to_string(events).unwrap().contains(pass),
        "audit must never contain LUKS passphrases"
    );
}

#[tokio::test]
async fn policy_remediate_requires_step_up_and_reports_results() {
    let s = start_plain("policy-remediate-node", |_| {}).await;
    let pair = login(&s).await;
    step_up(&s, &pair.access_token).await;
    let read = create_token(&s, &pair.access_token, "policy-read2", &["read"], false).await;

    let missing_path = "/tmp/trihelm-policy-remediate-missing-file";
    let _ = std::fs::remove_file(missing_path);
    let created = rpc_http(
        &s,
        &pair.access_token,
        "policy.create",
        json!({"name": "Missing file", "kind": "file_exists", "target": missing_path}),
    )
    .await
    .unwrap();
    let id = created["id"].as_str().unwrap().to_string();

    // Read tokens cannot remediate; elevated owner succeeds.
    let forbidden = rpc_http(&s, &read.token, "policy.remediate", json!({"id": id}))
        .await
        .unwrap_err();
    assert_eq!(forbidden.code, ERR_FORBIDDEN);
    let response = rpc_http(
        &s,
        &pair.access_token,
        "policy.remediate",
        json!({"id": id}),
    )
    .await
    .unwrap();
    assert_eq!(response["total"], 1);
    assert_eq!(response["unsupported"], 1);
    assert_eq!(response["remediated"], 0);
    assert_eq!(response["results"][0]["state"], "unsupported");
    assert!(
        response["results"][0]["message"]
            .as_str()
            .unwrap()
            .contains("file_exists")
    );

    let not_found = rpc_http(
        &s,
        &pair.access_token,
        "policy.remediate",
        json!({"id": "pol_missing"}),
    )
    .await
    .unwrap_err();
    assert_eq!(not_found.code, ERR_NOT_FOUND);

    // Step-up is enforced for session callers without elevation.
    let s2 = start_plain("policy-remediate-unauth", |_| {}).await;
    let pair2 = login(&s2).await;
    let denied = rpc_http(&s2, &pair2.access_token, "policy.remediate", json!({}))
        .await
        .unwrap_err();
    assert_eq!(denied.code, ERR_STEP_UP_REQUIRED);

    let audit = rpc_http(&s, &pair.access_token, "audit.list", json!({"limit": 50}))
        .await
        .unwrap();
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["method"] == "policy.remediate" && e["result"] == "ok")
    );
}

#[tokio::test]
async fn plugin_rpc_list_call_permissions_step_up_and_audit() {
    use std::os::unix::fs::PermissionsExt;
    let s = start_plain("plugin-node", |_| {}).await;
    let pair = login(&s).await;
    step_up(&s, &pair.access_token).await;

    let plugins_dir = s.handle.state.config.data_dir.join("plugins");
    let demo = plugins_dir.join("demo");
    std::fs::create_dir_all(&demo).unwrap();
    let script = demo.join("run.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\nIFS= read -r line\nprintf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"echo\":\"ok\",\"plugin\":\"%s\"}}\\n' \"$TRIHELM_PLUGIN_ID\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        demo.join("plugin.json"),
        r#"{"id":"demo","name":"Demo plugin","version":"0.1.0","description":"Test","executable":"run.sh","timeout_ms":2000,"methods":[{"name":"hello","description":"Read-only greeting","read_only":true},{"name":"sync","description":"Mutating action","read_only":false}]}"#,
    )
    .unwrap();
    let broken = plugins_dir.join("broken");
    std::fs::create_dir_all(&broken).unwrap();
    std::fs::write(broken.join("plugin.json"), "{bad").unwrap();

    let listed = rpc_http(&s, &pair.access_token, "plugin.list", json!({}))
        .await
        .unwrap();
    assert_eq!(listed["plugins"].as_array().unwrap().len(), 1);
    assert_eq!(listed["plugins"][0]["id"], "demo");
    assert_eq!(listed["plugins"][0]["methods"].as_array().unwrap().len(), 2);
    assert_eq!(listed["warnings"].as_array().unwrap().len(), 1);

    // Read tokens can call read-only plugin methods.
    let read = create_token(&s, &pair.access_token, "plugin-read", &["read"], false).await;
    let read_list = rpc_http(&s, &read.token, "plugin.list", json!({}))
        .await
        .unwrap();
    assert_eq!(read_list["plugins"][0]["id"], "demo");
    let hello = rpc_http(
        &s,
        &read.token,
        "plugin.call",
        json!({"plugin": "demo", "method": "hello", "params": {"name": "x"}}),
    )
    .await
    .unwrap();
    assert_eq!(hello["plugin"], "demo");
    assert_eq!(hello["method"], "hello");
    assert_eq!(hello["result"]["echo"], "ok");
    assert_eq!(hello["result"]["plugin"], "demo");

    // Read tokens cannot call mutating methods.
    let forbidden = rpc_http(
        &s,
        &read.token,
        "plugin.call",
        json!({"plugin": "demo", "method": "sync"}),
    )
    .await
    .unwrap_err();
    assert_eq!(forbidden.code, ERR_FORBIDDEN);

    // A non-elevated owner session gets step-up required; elevated owner succeeds.
    let s2 = start_plain("plugin-node-unauth", |_| {}).await;
    let pair2 = login(&s2).await;
    let demo2 = s2.handle.state.config.data_dir.join("plugins/demo");
    std::fs::create_dir_all(&demo2).unwrap();
    let script2 = demo2.join("run.sh");
    std::fs::write(
        &script2,
        "#!/bin/sh\nIFS= read -r line\nprintf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"done\":true}}\\n'\n",
    )
    .unwrap();
    std::fs::set_permissions(&script2, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        demo2.join("plugin.json"),
        r#"{"id":"demo","name":"Demo","version":"1","executable":"run.sh","methods":[{"name":"sync","read_only":false}]}"#,
    )
    .unwrap();
    let denied = rpc_http(
        &s2,
        &pair2.access_token,
        "plugin.call",
        json!({"plugin": "demo", "method": "sync"}),
    )
    .await
    .unwrap_err();
    assert_eq!(denied.code, ERR_STEP_UP_REQUIRED);
    step_up(&s2, &pair2.access_token).await;
    let done = rpc_http(
        &s2,
        &pair2.access_token,
        "plugin.call",
        json!({"plugin": "demo", "method": "sync"}),
    )
    .await
    .unwrap();
    assert_eq!(done["result"]["done"], true);

    // Unknown plugin/method -> not found.
    let missing = rpc_http(
        &s,
        &pair.access_token,
        "plugin.call",
        json!({"plugin": "demo", "method": "nope"}),
    )
    .await
    .unwrap_err();
    assert_eq!(missing.code, ERR_NOT_FOUND);
    let missing_plugin = rpc_http(
        &s,
        &pair.access_token,
        "plugin.call",
        json!({"plugin": "ghost", "method": "hello"}),
    )
    .await
    .unwrap_err();
    assert_eq!(missing_plugin.code, ERR_NOT_FOUND);
    let invalid_id = rpc_http(
        &s,
        &pair.access_token,
        "plugin.call",
        json!({"plugin": "../demo", "method": "hello"}),
    )
    .await
    .unwrap_err();
    assert_eq!(invalid_id.code, ERR_INVALID_PARAMS);

    let audit = rpc_http(&s, &pair.access_token, "audit.list", json!({"limit": 50}))
        .await
        .unwrap();
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["method"] == "plugin.call" && e["result"] == "ok")
    );
}

#[tokio::test]
async fn proxy_rpc_status_route_enable_disable_and_permissions() {
    let s = start_plain("proxy-node", |cfg| {
        cfg.proxy.enabled = false;
        cfg.proxy.https_bind = "127.0.0.1:0".into();
        cfg.proxy.http_bind = "127.0.0.1:0".into();
        cfg.proxy.acme_email = "admin@example.com".into();
        cfg.proxy.acme_directory_url = "http://127.0.0.1:9/directory".into();
    })
    .await;
    let pair = login(&s).await;
    step_up(&s, &pair.access_token).await;
    let read = create_token(&s, &pair.access_token, "proxy-read", &["read"], false).await;

    let status = rpc_http(&s, &read.token, "proxy.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["running"], false);
    assert_eq!(status["enabled"], false);
    assert_eq!(status["acme_email_configured"], true);

    let forbidden = rpc_http(
        &s,
        &read.token,
        "proxy.route.set",
        json!({"domain": "app.test", "upstream": "http://127.0.0.1:8080", "tls_mode": "self_signed"}),
    )
    .await
    .unwrap_err();
    assert_eq!(forbidden.code, ERR_FORBIDDEN);
    let bad_domain = rpc_http(
        &s,
        &pair.access_token,
        "proxy.route.set",
        json!({"domain": "*.bad", "upstream": "http://127.0.0.1:8080"}),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_domain.code, ERR_INVALID_PARAMS);
    let bad_upstream = rpc_http(
        &s,
        &pair.access_token,
        "proxy.route.set",
        json!({"domain": "app.test", "upstream": "https://127.0.0.1:8080"}),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_upstream.code, ERR_INVALID_PARAMS);

    let route = rpc_http(
        &s,
        &pair.access_token,
        "proxy.route.set",
        json!({"domain": "App.Test", "upstream": "http://127.0.0.1:8080", "tls_mode": "self_signed"}),
    )
    .await
    .unwrap();
    assert_eq!(route["route"]["domain"], "app.test");
    assert_eq!(route["route"]["certificate"], true);

    let enabled = rpc_http(&s, &pair.access_token, "proxy.enable", json!({}))
        .await
        .unwrap();
    assert_eq!(enabled["running"], true);
    assert!(
        enabled["https_addr"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:")
    );
    let issue_state = rpc_http(
        &s,
        &pair.access_token,
        "proxy.cert.issue",
        json!({"domain": "app.test"}),
    )
    .await
    .unwrap_err();
    assert_eq!(issue_state.code, ERR_INVALID_STATE);
    assert!(issue_state.message.contains("self_signed"));

    let deleted = rpc_http(
        &s,
        &pair.access_token,
        "proxy.route.delete",
        json!({"domain": "app.test"}),
    )
    .await
    .unwrap();
    assert_eq!(deleted["deleted"], true);
    let disabled = rpc_http(&s, &pair.access_token, "proxy.disable", json!({}))
        .await
        .unwrap();
    assert_eq!(disabled["running"], false);

    // Without elevation the same mutation is rejected with step-up required.
    let s2 = start_plain("proxy-node-unauth", |_| {}).await;
    let pair2 = login(&s2).await;
    let denied = rpc_http(&s2, &pair2.access_token, "proxy.enable", json!({}))
        .await
        .unwrap_err();
    assert_eq!(denied.code, ERR_STEP_UP_REQUIRED);

    let audit = rpc_http(&s, &pair.access_token, "audit.list", json!({"limit": 50}))
        .await
        .unwrap();
    let events = audit["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["method"] == "proxy.route.set" && e["result"] == "ok")
    );
}

#[tokio::test]
async fn updates_rpc_status_permissions_and_step_up_gate() {
    let s = start_plain("updates-node", |cfg| {
        cfg.updates.dir = Some(cfg.data_dir.join("updates"));
    })
    .await;
    let pair = login(&s).await;
    step_up(&s, &pair.access_token).await;
    let read = create_token(&s, &pair.access_token, "updates-read", &["read"], false).await;

    let status = rpc_http(&s, &read.token, "updates.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["current_version"], trihelm_protocol::VERSION);
    assert_eq!(status["feed_enabled"], true);
    assert_eq!(status["server_update_available"], false);
    assert_eq!(status["busy"], false);

    let forbidden = rpc_http(&s, &read.token, "updates.apply", json!({}))
        .await
        .unwrap_err();
    assert_eq!(forbidden.code, ERR_FORBIDDEN);

    let s2 = start_plain("updates-node-unauth", |_| {}).await;
    let pair2 = login(&s2).await;
    let denied = rpc_http(&s2, &pair2.access_token, "updates.apply", json!({}))
        .await
        .unwrap_err();
    assert_eq!(denied.code, ERR_STEP_UP_REQUIRED);
}
