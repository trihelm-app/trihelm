//! End-to-end OIDC login (mock provider) + RBAC role enforcement/user administration.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use trihelm_agent::config::{
    AppConfig, AuthConfig, FleetConfig, OidcSettings, TlsConfig, UpdateSettings,
};
use trihelm_agent::crypto::TOTP_PERIOD_S;
use trihelm_agent::server::{AgentHandle, start_agent};
use trihelm_protocol::*;

#[derive(Clone)]
struct Pending {
    challenge: String,
    redirect_uri: String,
    nonce: String,
}

#[derive(Clone)]
struct Provider {
    base: String,
    role: Arc<Mutex<String>>,
    email: Arc<Mutex<String>>,
    pending: Arc<Mutex<HashMap<String, Pending>>>,
    tokens: Arc<Mutex<HashMap<String, String>>>,
    counter: Arc<AtomicU64>,
}

async fn discovery(State(p): State<Provider>) -> Json<Value> {
    Json(json!({
        "issuer": p.base,
        "authorization_endpoint": format!("{}/authorize", p.base),
        "token_endpoint": format!("{}/token", p.base),
        "userinfo_endpoint": format!("{}/userinfo", p.base),
        "jwks_uri": format!("{}/jwks", p.base),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"]
    }))
}

async fn authorize(
    State(p): State<Provider>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if q.get("response_type").map(String::as_str) != Some("code")
        || q.get("client_id").map(String::as_str) != Some("trihelm")
        || q.get("code_challenge_method").map(String::as_str) != Some("S256")
    {
        return (StatusCode::BAD_REQUEST, "bad authorize request").into_response();
    }
    let code = format!("code-{}", p.counter.fetch_add(1, Ordering::SeqCst));
    p.pending.lock().insert(
        code.clone(),
        Pending {
            challenge: q.get("code_challenge").cloned().unwrap_or_default(),
            redirect_uri: q.get("redirect_uri").cloned().unwrap_or_default(),
            nonce: q.get("nonce").cloned().unwrap_or_default(),
        },
    );
    let target = format!(
        "{}?code={}&state={}",
        q.get("redirect_uri").cloned().unwrap_or_default(),
        code,
        q.get("state").cloned().unwrap_or_default()
    );
    Redirect::to(&target).into_response()
}

async fn token(State(p): State<Provider>, Form(form): Form<HashMap<String, String>>) -> Response {
    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
        || form.get("client_id").map(String::as_str) != Some("trihelm")
        || form.get("client_secret").map(String::as_str) != Some("s3cret")
    {
        return (StatusCode::UNAUTHORIZED, "bad client").into_response();
    }
    let Some(code) = form.get("code") else {
        return (StatusCode::BAD_REQUEST, "no code").into_response();
    };
    let Some(pending) = p.pending.lock().remove(code) else {
        return (StatusCode::BAD_REQUEST, "unknown code").into_response();
    };
    if form.get("redirect_uri") != Some(&pending.redirect_uri) {
        return (StatusCode::BAD_REQUEST, "redirect mismatch").into_response();
    }
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    if challenge != pending.challenge {
        return (StatusCode::BAD_REQUEST, "pkce mismatch").into_response();
    }
    let access = format!("access-{}", p.counter.fetch_add(1, Ordering::SeqCst));
    p.tokens.lock().insert(access.clone(), code.to_string());
    let header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = serde_json::to_vec(&json!({
        "iss": p.base,
        "aud": "trihelm",
        "sub": "alice-sub",
        "nonce": pending.nonce,
        "exp": now_ms() / 1000 + 3600
    }))
    .unwrap();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
    Json(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": format!("{header}.{payload}.sig")
    }))
    .into_response()
}

async fn userinfo(State(p): State<Provider>, headers: HeaderMap) -> Response {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = token else {
        return (StatusCode::UNAUTHORIZED, "no bearer").into_response();
    };
    if !p.tokens.lock().contains_key(token) {
        return (StatusCode::UNAUTHORIZED, "unknown token").into_response();
    }
    Json(json!({
        "sub": "alice-sub",
        "preferred_username": "alice",
        "name": "Alice Example",
        "email": p.email.lock().clone(),
        "roles": [p.role.lock().clone()]
    }))
    .into_response()
}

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
    TestNode {
        base: format!("http://{}", handle.addr),
        handle,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        _dir: dir,
    }
}

fn extract_cookie(resp: &reqwest::Response, name: &str) -> String {
    let prefix = format!("{name}=");
    for value in resp.headers().get_all("set-cookie") {
        let raw = value.to_str().unwrap();
        if let Some(rest) = raw.strip_prefix(&prefix) {
            return rest.split(';').next().unwrap_or("").to_string();
        }
    }
    panic!("missing cookie {name} in {:?}", resp.headers());
}

async fn login_owner(s: &TestNode) -> TokenPair {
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
        .json(&json!({"mfa_ticket": pv.mfa_ticket, "method": "totp", "code": code, "device_name": "owner"}))
        .send()
        .await
        .unwrap()
        .json::<TokenPair>()
        .await
        .unwrap()
}

async fn rpc_bearer(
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

async fn rpc_web_cookie(
    s: &TestNode,
    access_cookie: &str,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let resp: RpcResponse = s
        .http
        .post(format!("{}/api/v1/rpc", s.base))
        .header("cookie", format!("trihelm_access={access_cookie}"))
        .header("x-trihelm-web", "1")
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

async fn oidc_login(s: &TestNode, redirect: &str) -> (String, String) {
    // 1. Browser opens /api/v1/auth/oidc/login on the agent.
    let login = s
        .http
        .get(format!(
            "{}/api/v1/auth/oidc/login?redirect={redirect}",
            s.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 302);
    assert!(
        login
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("code_challenge_method=S256")
    );
    let authorize_url = login
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    // 2. Provider redirects back with code+state.
    let auth_resp = s.http.get(&authorize_url).send().await.unwrap();
    assert_eq!(auth_resp.status(), 303);
    let callback = auth_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let callback_url = reqwest::Url::parse(&callback).unwrap();
    let code = callback_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let state = callback_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .to_string();
    // 3. Agent callback exchanges the code, sets cookies and redirects into the app.
    let cb = s
        .http
        .get(format!(
            "{}/api/v1/auth/oidc/callback?code={code}&state={state}",
            s.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        cb.status(),
        302,
        "{:?}",
        cb.text().await.unwrap_or_default()
    );
    assert_eq!(
        cb.headers().get("location").unwrap().to_str().unwrap(),
        redirect
    );
    let access = extract_cookie(&cb, "trihelm_access");
    let _refresh = extract_cookie(&cb, "trihelm_refresh");
    (access, callback)
}

#[tokio::test]
async fn oidc_login_rbac_roles_and_owner_user_management() {
    let role = Arc::new(Mutex::new("operator".to_string()));
    let email = Arc::new(Mutex::new("alice@example.test".to_string()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider_base = format!("http://{}", listener.local_addr().unwrap());
    let provider = Provider {
        base: provider_base.clone(),
        role: role.clone(),
        email: email.clone(),
        pending: Arc::new(Mutex::new(HashMap::new())),
        tokens: Arc::new(Mutex::new(HashMap::new())),
        counter: Arc::new(AtomicU64::new(1)),
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .with_state(provider);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let issuer = provider_base.clone();
    let node = start_plain("oidc-node", move |cfg| {
        cfg.oidc = OidcSettings {
            enabled: true,
            issuer,
            client_id: "trihelm".into(),
            client_secret: "s3cret".into(),
            redirect_uri: "http://127.0.0.1:9/api/v1/auth/oidc/callback".into(),
            role_claim: "roles".into(),
            default_role: "viewer".into(),
            allowed_email_domains: vec!["example.test".into()],
            allow_owner: false,
            ..Default::default()
        };
    })
    .await;

    let info: ServerInfo = node
        .http
        .get(format!("{}/api/v1/info", node.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(info.capabilities.oidc);

    // OIDC login as alice (operator claim) sets web cookies and lands on /monitor.
    let (alice_cookie, _) = oidc_login(&node, "/monitor").await;
    let session: WebSessionResponse = node
        .http
        .get(format!("{}/api/v1/auth/session", node.base))
        .header("cookie", format!("trihelm_access={alice_cookie}"))
        .header("x-trihelm-web", "1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(session.user.username, "alice");
    assert_eq!(session.user.role, "operator");

    // Operator permissions: read + operational control, but no wildcard and no user admin.
    let hello = rpc_web_cookie(&node, &alice_cookie, "core.hello", json!({}))
        .await
        .unwrap();
    assert_eq!(hello["role"], Value::Null); // hello has user object
    assert_eq!(hello["user"]["role"], "operator");
    assert!(
        !hello["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "*")
    );
    assert!(
        rpc_web_cookie(&node, &alice_cookie, "monitor.snapshot.get", json!({}))
            .await
            .is_ok()
    );
    let denied = rpc_web_cookie(&node, &alice_cookie, "users.list", json!({}))
        .await
        .unwrap_err();
    assert_eq!(denied.code, ERR_FORBIDDEN);
    // OIDC device starts elevated from the IdP login, so step-up-gated ops pass the gate.
    let compose = rpc_web_cookie(
        &node,
        &alice_cookie,
        "docker.compose.action",
        json!({"project": "x", "action": "up"}),
    )
    .await
    .expect("operator elevated by OIDC login passes step-up");
    assert_eq!(compose["ok"], false);

    // Second login for the same subject does not duplicate the account.
    let (alice_cookie2, _) = oidc_login(&node, "/").await;
    assert_ne!(alice_cookie, alice_cookie2);

    // Owner manages users via owner-only RPC with step-up.
    let owner = login_owner(&node).await;
    let users = rpc_bearer(&node, &owner.access_token, "users.list", json!({}))
        .await
        .unwrap();
    let list = users["users"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    let alice = list.iter().find(|u| u["username"] == "alice").unwrap();
    assert_eq!(alice["role"], "operator");
    assert_eq!(alice["auth_source"], "oidc");
    let alice_id = alice["id"].as_i64().unwrap();
    let owner_id = list.iter().find(|u| u["role"] == "owner").unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(owner_id, 1);

    // Role updates require owner step-up.
    let step_required = rpc_bearer(
        &node,
        &owner.access_token,
        "users.role.update",
        json!({"id": alice_id, "role": "viewer"}),
    )
    .await
    .unwrap_err();
    assert_eq!(step_required.code, ERR_STEP_UP_REQUIRED);
    let secret = node
        .handle
        .state
        .auth
        .totp_secret_for_local()
        .await
        .unwrap();
    let step = now_ms() / 1000 / TOTP_PERIOD_S + 1;
    let code = trihelm_agent::crypto::totp_code(&secret, step);
    node.http
        .post(format!("{}/api/v1/auth/step-up", node.base))
        .bearer_auth(&owner.access_token)
        .json(&json!({"method": "totp", "code": code}))
        .send()
        .await
        .unwrap();

    // Teams & per-node grants: an operator sees only local until granted a node team.
    let join = rpc_bearer(
        &node,
        &owner.access_token,
        "fleet.join_token.create",
        json!({}),
    )
    .await
    .unwrap();
    let join_token = join["token"].as_str().unwrap().to_string();
    let hub_base = node.base.clone();
    let remote = start_plain("remote-a", move |cfg| {
        cfg.fleet = FleetConfig {
            hub_url: hub_base,
            hub_pin: String::new(),
            join_token,
        };
    })
    .await;
    let mut remote_id = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        let list = rpc_bearer(&node, &owner.access_token, "fleet.nodes.list", json!({}))
            .await
            .unwrap();
        if let Some(n) = list["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["name"] == "remote-a" && n["online"] == true)
        {
            remote_id = n["id"].as_str().map(str::to_string);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let remote_id = remote_id.expect("remote-a online");
    let alice_list = rpc_web_cookie(&node, &alice_cookie, "fleet.nodes.list", json!({}))
        .await
        .unwrap();
    assert_eq!(alice_list["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(alice_list["nodes"][0]["id"], "local");
    let remote_denied = rpc_web_cookie(
        &node,
        &alice_cookie,
        "fleet.node.rpc",
        json!({"node_id": remote_id, "method": "core.hello", "params": {}}),
    )
    .await
    .unwrap_err();
    assert_eq!(remote_denied.code, ERR_FORBIDDEN);
    let teams_denied = rpc_web_cookie(&node, &alice_cookie, "teams.list", json!({}))
        .await
        .unwrap_err();
    assert_eq!(teams_denied.code, ERR_FORBIDDEN);

    let team = rpc_bearer(
        &node,
        &owner.access_token,
        "teams.create",
        json!({"name": "ops"}),
    )
    .await
    .unwrap();
    let team_id = team["team"]["id"].as_i64().unwrap();
    let members = rpc_bearer(
        &node,
        &owner.access_token,
        "teams.members.set",
        json!({"team_id": team_id, "user_ids": [alice_id]}),
    )
    .await
    .unwrap();
    assert_eq!(members["updated"], true);
    let nodes_set = rpc_bearer(
        &node,
        &owner.access_token,
        "teams.nodes.set",
        json!({"team_id": team_id, "node_ids": [remote_id]}),
    )
    .await
    .unwrap();
    assert_eq!(nodes_set["updated"], true);
    let alice_list = rpc_web_cookie(&node, &alice_cookie, "fleet.nodes.list", json!({}))
        .await
        .unwrap();
    assert_eq!(alice_list["nodes"].as_array().unwrap().len(), 2);
    let remote_ok = rpc_web_cookie(
        &node,
        &alice_cookie,
        "fleet.node.rpc",
        json!({"node_id": remote_id, "method": "core.hello", "params": {}}),
    )
    .await
    .unwrap();
    assert_eq!(remote_ok["user"]["username"], "fleet-hub");

    // Removing the grant hides and blocks the node again without restarting sessions.
    rpc_bearer(
        &node,
        &owner.access_token,
        "teams.nodes.set",
        json!({"team_id": team_id, "node_ids": []}),
    )
    .await
    .unwrap();
    let remote_denied = rpc_web_cookie(
        &node,
        &alice_cookie,
        "fleet.node.rpc",
        json!({"node_id": remote_id, "method": "core.hello", "params": {}}),
    )
    .await
    .unwrap_err();
    assert_eq!(remote_denied.code, ERR_FORBIDDEN);
    let alice_list = rpc_web_cookie(&node, &alice_cookie, "fleet.nodes.list", json!({}))
        .await
        .unwrap();
    assert_eq!(alice_list["nodes"].as_array().unwrap().len(), 1);
    rpc_bearer(
        &node,
        &owner.access_token,
        "teams.delete",
        json!({"id": team_id}),
    )
    .await
    .unwrap();

    let updated = rpc_bearer(
        &node,
        &owner.access_token,
        "users.role.update",
        json!({"id": alice_id, "role": "viewer"}),
    )
    .await
    .unwrap();
    assert_eq!(updated["updated"], true);

    // Existing alice session immediately loses operator permissions (role loaded per request).
    let hello = rpc_web_cookie(&node, &alice_cookie, "core.hello", json!({}))
        .await
        .unwrap();
    assert_eq!(hello["user"]["role"], "viewer");
    let denied = rpc_web_cookie(
        &node,
        &alice_cookie,
        "docker.compose.action",
        json!({"project": "x", "action": "up"}),
    )
    .await
    .unwrap_err();
    assert_eq!(denied.code, ERR_FORBIDDEN);

    // Owner/admin tokens cannot delete the owner or be used by non-owners.
    let delete_owner = rpc_bearer(&node, &owner.access_token, "users.delete", json!({"id": 1}))
        .await
        .unwrap_err();
    assert_eq!(delete_owner.code, ERR_FORBIDDEN);
    let deleted = rpc_bearer(
        &node,
        &owner.access_token,
        "users.delete",
        json!({"id": alice_id}),
    )
    .await
    .unwrap();
    assert_eq!(deleted["deleted"], true);
    assert!(
        deleted["revoked_devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d.as_str() == Some(session.device.id.as_str()))
    );
    let after_delete = node
        .http
        .post(format!("{}/api/v1/rpc", node.base))
        .bearer_auth(&alice_cookie)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "core.hello"}))
        .send()
        .await
        .unwrap();
    // Cookie with web header is required; use a web RPC call and expect 401.
    let after = node
        .http
        .post(format!("{}/api/v1/rpc", node.base))
        .header("cookie", format!("trihelm_access={alice_cookie}"))
        .header("x-trihelm-web", "1")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "core.hello"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 401);
    let _ = after_delete;

    // Email domain allow-list rejects other domains.
    *email.lock() = "alice@evil.test".into();
    let login = node
        .http
        .get(format!("{}/api/v1/auth/oidc/login?redirect=/", node.base))
        .send()
        .await
        .unwrap();
    let authorize_url = login
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let auth_resp = node.http.get(&authorize_url).send().await.unwrap();
    let callback = auth_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let callback_url = reqwest::Url::parse(&callback).unwrap();
    let code = callback_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let state = callback_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .to_string();
    let cb = node
        .http
        .get(format!(
            "{}/api/v1/auth/oidc/callback?code={code}&state={state}",
            node.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb.status(), 502);

    tokio::time::sleep(Duration::from_millis(20)).await;
    remote.handle.shutdown().await;
    node.handle.shutdown().await;
}
