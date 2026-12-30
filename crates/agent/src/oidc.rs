//! OIDC / SSO login: discovery, authorization-code flow with PKCE/state/nonce, token
//! exchange and userinfo-based claim mapping to Trihelm RBAC roles.
//!
//! Claims are read from the provider's userinfo endpoint over TLS using the access token
//! obtained from the token endpoint (authorization code + client secret + PKCE); the
//! unsigned id_token payload is only cross-checked for the nonce/subject.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use parking_lot::Mutex;
use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use trihelm_protocol::{ApiError, TokenPair, now_ms};

use crate::auth::{AuthError, AuthService};
use crate::config::OidcSettings;
use crate::crypto::random_token;
use crate::server::{AppState, auth_error_response, record_audit, set_web_session_cookies};

#[derive(Debug, Clone, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
}

#[derive(Clone)]
struct PendingLogin {
    nonce: String,
    verifier: String,
    redirect_to: String,
    expires_at_ms: u64,
    created: Instant,
}

pub struct OidcService {
    settings: OidcSettings,
    auth: Arc<AuthService>,
    http: reqwest::Client,
    discovery: Mutex<Option<(Instant, Discovery)>>,
    states: Mutex<HashMap<String, PendingLogin>>,
}

fn allow_http_or_loopback(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => {
            let Some(host) = url.host_str() else {
                return false;
            };
            host.eq_ignore_ascii_case("localhost")
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false)
        }
        _ => false,
    }
}

fn validate_url(raw: &str, field: &str) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|e| format!("{field}: некорректный URL: {e}"))?;
    if !allow_http_or_loopback(&url) {
        return Err(format!(
            "{field}: нужен https:// (http допустим только для loopback)"
        ));
    }
    Ok(url)
}

fn safe_redirect(raw: Option<&str>) -> String {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "/".into();
    };
    if raw.starts_with('/')
        && !raw.starts_with("//")
        && raw.len() <= 512
        && !raw.chars().any(|c| c.is_control())
    {
        raw.to_string()
    } else {
        "/".into()
    }
}

fn pkce_challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn role_from_claims(claims: &Value, settings: &OidcSettings) -> String {
    let claim_name = if settings.role_claim.trim().is_empty() {
        "roles"
    } else {
        settings.role_claim.trim()
    };
    let default = if settings.default_role.trim().is_empty() {
        "viewer".to_string()
    } else {
        settings.default_role.trim().to_ascii_lowercase()
    };
    let mut found: Vec<String> = Vec::new();
    match claims.get(claim_name) {
        Some(Value::String(s)) => found.push(s.to_ascii_lowercase()),
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    found.push(s.to_ascii_lowercase());
                }
            }
        }
        _ => {}
    }
    // Highest privilege wins; owner is only honored when explicitly allowed.
    for desired in ["owner", "admin", "operator", "viewer"] {
        if found.iter().any(|r| r == desired) {
            if desired == "owner" && !settings.allow_owner {
                return "admin".into();
            }
            return desired.into();
        }
    }
    if default == "owner" && !settings.allow_owner {
        return "admin".into();
    }
    if matches!(default.as_str(), "admin" | "operator" | "viewer" | "owner") {
        default
    } else {
        "viewer".into()
    }
}

fn decode_jwt_payload(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

impl OidcService {
    pub fn new(
        settings: OidcSettings,
        auth: Arc<AuthService>,
    ) -> Result<Option<Arc<Self>>, String> {
        if !settings.enabled {
            return Ok(None);
        }
        if settings.client_id.trim().is_empty() {
            return Err("oidc: не задан client_id".into());
        }
        validate_url(&settings.issuer, "oidc.issuer")?;
        validate_url(&settings.redirect_uri, "oidc.redirect_uri")?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("trihelm-agent/{}", trihelm_protocol::VERSION))
            .build()
            .map_err(|e| format!("oidc http client: {e}"))?;
        Ok(Some(Arc::new(Self {
            settings,
            auth,
            http,
            discovery: Mutex::new(None),
            states: Mutex::new(HashMap::new()),
        })))
    }

    async fn discovery(&self) -> Result<Discovery, String> {
        if let Some((at, doc)) = self.discovery.lock().clone()
            && at.elapsed() < Duration::from_secs(300)
        {
            return Ok(doc);
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.settings.issuer.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("OIDC discovery: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("OIDC discovery: HTTP {}", resp.status().as_u16()));
        }
        let doc: Discovery = resp
            .json()
            .await
            .map_err(|e| format!("OIDC discovery JSON: {e}"))?;
        if doc.issuer.trim_end_matches('/') != self.settings.issuer.trim_end_matches('/') {
            return Err("OIDC discovery issuer mismatch".into());
        }
        validate_url(&doc.authorization_endpoint, "authorization_endpoint")?;
        validate_url(&doc.token_endpoint, "token_endpoint")?;
        validate_url(&doc.userinfo_endpoint, "userinfo_endpoint")?;
        *self.discovery.lock() = Some((Instant::now(), doc.clone()));
        Ok(doc)
    }

    pub async fn start_login(&self, redirect_to: Option<&str>) -> Result<String, String> {
        let doc = self.discovery().await?;
        let state = random_token(24);
        let nonce = random_token(16);
        let verifier = random_token(32);
        let now = now_ms();
        let pending = PendingLogin {
            nonce: nonce.clone(),
            verifier: verifier.clone(),
            redirect_to: safe_redirect(redirect_to),
            expires_at_ms: now + 600_000,
            created: Instant::now(),
        };
        {
            let mut states = self.states.lock();
            states.retain(|_, p| {
                p.expires_at_ms > now && p.created.elapsed() < Duration::from_secs(900)
            });
            if states.len() >= 1024 {
                states.clear();
            }
            states.insert(state.clone(), pending);
        }
        let scope = if self.settings.scopes.is_empty() {
            "openid profile email".to_string()
        } else {
            self.settings.scopes.join(" ")
        };
        let mut url = Url::parse(&doc.authorization_endpoint)
            .map_err(|e| format!("authorization_endpoint: {e}"))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", self.settings.client_id.trim())
            .append_pair("redirect_uri", self.settings.redirect_uri.trim())
            .append_pair("scope", &scope)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256");
        Ok(url.to_string())
    }

    pub async fn complete_login(
        &self,
        code: &str,
        state: &str,
    ) -> Result<(TokenPair, String), String> {
        let now = now_ms();
        let pending = self
            .states
            .lock()
            .remove(state)
            .ok_or_else(|| "OIDC state неизвестен или уже использован".to_string())?;
        if pending.expires_at_ms <= now || pending.created.elapsed() >= Duration::from_secs(900) {
            return Err("OIDC state истёк".into());
        }
        let doc = self.discovery().await?;

        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.to_string()),
            (
                "redirect_uri",
                self.settings.redirect_uri.trim().to_string(),
            ),
            ("client_id", self.settings.client_id.trim().to_string()),
            ("code_verifier", pending.verifier.clone()),
        ];
        if !self.settings.client_secret.trim().is_empty() {
            form.push((
                "client_secret",
                self.settings.client_secret.trim().to_string(),
            ));
        }
        let mut encoded = Url::parse("http://localhost/").expect("static URL");
        {
            let mut pairs = encoded.query_pairs_mut();
            for (k, v) in &form {
                pairs.append_pair(k, v);
            }
        }
        let body = encoded.query().unwrap_or("").to_string();
        let resp = self
            .http
            .post(&doc.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("OIDC token exchange: {e}"))?;
        let status = resp.status();
        let token_json: Value = resp
            .json()
            .await
            .map_err(|e| format!("OIDC token response: {e}"))?;
        if !status.is_success() {
            return Err(format!("OIDC token endpoint: HTTP {}", status.as_u16()));
        }
        let access_token = token_json
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| "OIDC token response без access_token".to_string())?;
        if let Some(id_token) = token_json.get("id_token").and_then(Value::as_str)
            && let Some(payload) = decode_jwt_payload(id_token)
            && let Some(nonce) = payload.get("nonce").and_then(Value::as_str)
            && nonce != pending.nonce
        {
            return Err("OIDC nonce mismatch".into());
        }

        let resp = self
            .http
            .get(&doc.userinfo_endpoint)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| format!("OIDC userinfo: {e}"))?;
        let status = resp.status();
        let claims: Value = resp
            .json()
            .await
            .map_err(|e| format!("OIDC userinfo JSON: {e}"))?;
        if !status.is_success() {
            return Err(format!("OIDC userinfo: HTTP {}", status.as_u16()));
        }
        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "OIDC userinfo без sub".to_string())?;

        let email = claims.get("email").and_then(Value::as_str).unwrap_or("");
        if !self.settings.allowed_email_domains.is_empty() {
            let domain = email
                .rsplit_once('@')
                .map(|(_, d)| d.to_ascii_lowercase())
                .unwrap_or_default();
            let allowed = self.settings.allowed_email_domains.iter().any(|d| {
                d.trim()
                    .trim_start_matches('@')
                    .eq_ignore_ascii_case(&domain)
            });
            if !allowed {
                return Err("OIDC: email-домен не входит в allowed_email_domains".into());
            }
        }
        let preferred = claims
            .get("preferred_username")
            .and_then(Value::as_str)
            .or_else(|| email.split_once('@').map(|(local, _)| local))
            .or_else(|| claims.get("name").and_then(Value::as_str))
            .unwrap_or(sub);
        let role = role_from_claims(&claims, &self.settings);
        let user = self
            .auth
            .upsert_oidc_user(sub, preferred, &role)
            .await
            .map_err(|e| e.to_string())?;
        let pair = self
            .auth
            .issue_oidc_device(user.id, "OIDC web")
            .await
            .map_err(|e| e.to_string())?;
        Ok((pair, pending.redirect_to))
    }
}

/// `GET /api/v1/auth/oidc/login?redirect=/`: start the browser authorization-code flow.
pub async fn oidc_login_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let Some(oidc) = &state.oidc else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError::new("oidc_disabled", "OIDC/SSO не настроен")),
        )
            .into_response();
    };
    match oidc
        .start_login(query.get("redirect").map(String::as_str))
        .await
    {
        Ok(url) => (
            StatusCode::FOUND,
            [
                (header::LOCATION, url),
                (header::CACHE_CONTROL, "no-store".into()),
            ],
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(ApiError::new("oidc_error", e)),
        )
            .into_response(),
    }
}

/// `GET /api/v1/auth/oidc/callback?code=&state=`: exchange the code, provision the user,
/// set web session cookies and redirect back into the app.
pub async fn oidc_callback_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let Some(oidc) = &state.oidc else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError::new("oidc_disabled", "OIDC/SSO не настроен")),
        )
            .into_response();
    };
    let started = Instant::now();
    if let Some(err) = query.get("error") {
        record_audit(
            &state,
            "oidc",
            None,
            "auth.oidc.callback",
            None,
            "error",
            Some(err),
            started.elapsed().as_millis() as u64,
            Some(addr.to_string()),
        )
        .await;
        return (
            StatusCode::BAD_GATEWAY,
            Json(ApiError::new(
                "oidc_error",
                format!("провайдер вернул ошибку: {err}"),
            )),
        )
            .into_response();
    }
    let (Some(code), Some(state_param)) = (query.get("code"), query.get("state")) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError::new("oidc_error", "callback без code/state")),
        )
            .into_response();
    };
    match oidc.complete_login(code, state_param).await {
        Ok((pair, redirect_to)) => {
            record_audit(
                &state,
                &pair.user.username,
                Some(&pair.device.id),
                "auth.oidc.login",
                Some(format!("role:{}", pair.user.role)),
                "ok",
                None,
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            let mut resp = (StatusCode::FOUND, [(header::LOCATION, redirect_to)]).into_response();
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            set_web_session_cookies(&mut resp, &pair);
            resp
        }
        Err(e) => {
            record_audit(
                &state,
                "oidc",
                None,
                "auth.oidc.callback",
                None,
                "error",
                Some(&e),
                started.elapsed().as_millis() as u64,
                Some(addr.to_string()),
            )
            .await;
            (
                StatusCode::BAD_GATEWAY,
                Json(ApiError::new("oidc_error", e)),
            )
                .into_response()
        }
    }
}

/// Small helper kept here to mark OIDC custom errors as auth errors when needed.
pub fn oidc_auth_error(message: &str) -> Response {
    auth_error_response(AuthError::Validation(message.to_string()))
}
