//! Browser transport implementing the subset of `trihelm-client-core` used by the shared Rune
//! client: cookie session, fetch REST, WebSocket JSON-RPC and terminal streams.
//!
//! Tokens live only in HttpOnly cookies set by the agent; JavaScript never sees them.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde_json::{Value, json};
use tokio::sync::mpsc::{self, UnboundedReceiver, unbounded_channel};
use tokio::sync::{broadcast, oneshot, watch};
use trihelm_protocol::*;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{
    BinaryType, Headers, MessageEvent, RequestCredentials, RequestInit, RequestMode, Response,
    WebSocket,
};

pub mod rpc {
    pub use super::rpc_client::RpcClient;
    pub use crate::net_types::ConnectionState;
}
pub mod terminal {
    pub use super::TermEvent;
    pub use super::terminal_client::TerminalClient;
}

pub use rpc_client::RpcClient;
pub use terminal_client::TerminalClient;

#[derive(Debug)]
pub enum ClientError {
    Api { status: u16, error: ApiError },
    Transport(String),
    Protocol(String),
    Disconnected,
    Timeout,
    Rpc(RpcError),
    Update(String),
    Store(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::Api { status, error } => write!(f, "ошибка API ({status}): {error}"),
            ClientError::Transport(m) => write!(f, "сеть: {m}"),
            ClientError::Protocol(m) => write!(f, "протокол: {m}"),
            ClientError::Disconnected => write!(f, "соединение потеряно"),
            ClientError::Timeout => write!(f, "таймаут запроса"),
            ClientError::Rpc(e) => write!(f, "RPC: {e}"),
            ClientError::Update(m) => write!(f, "обновление: {m}"),
            ClientError::Store(m) => write!(f, "хранилище токенов: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl ClientError {
    pub fn status(&self) -> Option<u16> {
        match self {
            ClientError::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    pub fn is_step_up_required(&self) -> bool {
        match self {
            ClientError::Api { error, .. } => error.code == "step_up_required",
            ClientError::Rpc(e) => e.code == ERR_STEP_UP_REQUIRED,
            _ => false,
        }
    }

    pub fn is_unauthorized(&self) -> bool {
        matches!(self, ClientError::Api { status: 401, .. })
    }

    pub fn message(&self) -> String {
        match self {
            ClientError::Api { error, .. } => error.message.clone(),
            ClientError::Rpc(e) => e.message.clone(),
            other => other.to_string(),
        }
    }
}

pub mod store {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::OnceLock;

    use super::ClientError;

    #[derive(Debug, Clone, Default)]
    pub struct StoredTokens;

    /// Browser sessions live in HttpOnly cookies, so there are no client-side tokens to persist.
    pub trait TokenStore: Send + Sync {
        fn clear(&self, _profile: &str) -> Result<(), ClientError> {
            Ok(())
        }
    }

    #[derive(Default)]
    pub struct MemoryStore;

    impl TokenStore for MemoryStore {}

    pub fn default_store(_dir: &Path) -> Arc<dyn TokenStore> {
        static STORE: OnceLock<Arc<MemoryStore>> = OnceLock::new();
        STORE.get_or_init(|| Arc::new(MemoryStore)).clone()
    }
}

pub mod updater {
    use std::path::{Path, PathBuf};

    use super::ClientError;

    #[derive(Debug, Clone, Default)]
    pub struct UpdateManifest {
        pub version: String,
    }

    pub struct DownloadedUpdate {
        pub manifest: UpdateManifest,
    }

    pub async fn check_and_download(
        _api: &super::ApiClient,
        _public_key: &str,
        _current: &str,
    ) -> Result<Option<DownloadedUpdate>, ClientError> {
        Err(ClientError::Update(
            "обновления недоступны в веб-клиенте".into(),
        ))
    }

    pub fn stage_update(_update: &DownloadedUpdate, _dir: &Path) -> Result<PathBuf, ClientError> {
        Err(ClientError::Update(
            "обновления недоступны в веб-клиенте".into(),
        ))
    }

    pub fn spawn_apply_helper(_package: &Path, _exe: &Path) -> Result<(), ClientError> {
        Err(ClientError::Update(
            "обновления недоступны в веб-клиенте".into(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutOutcome {
    pub server_revoked: bool,
    pub local_cleared: bool,
    pub server_error: Option<String>,
    pub local_error: Option<String>,
}

fn js_error(e: JsValue) -> String {
    if let Some(s) = e.as_string() {
        return s;
    }
    if let Ok(message) = js_sys::Reflect::get(&e, &JsValue::from_str("message"))
        && let Some(s) = message.as_string()
    {
        return s;
    }
    format!("{e:?}")
}

/// Navigate the browser tab to a same-origin path (used for OIDC SSO login).
pub fn navigate_path(path: &str) {
    if let Some(window) = web_sys::window() {
        let _ = window.location().set_href(path);
    }
}

pub fn web_origin() -> String {
    web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .unwrap_or_default()
}

pub fn default_device_name() -> String {
    "Браузер".into()
}

pub fn normalize_base_url(input: &str) -> Result<String, String> {
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("укажите адрес сервера".into());
    }
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return Ok(trimmed.to_string());
    }
    Ok(format!("https://{trimmed}"))
}

pub async fn sleep_ms(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        if let Some(win) = web_sys::window() {
            let cb: &js_sys::Function = resolve.unchecked_ref();
            let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(cb, ms);
        }
    });
    let _ = JsFuture::from(promise).await;
}

const REFRESH_LOCK_KEY: &str = "app.auth.refresh.v1";
const REFRESH_LOCK_TTL_MS: f64 = 30_000.0;
const REFRESH_LOCK_NAME: &str = "app.auth.refresh.v1";

struct WebLockPermit {
    release: Rc<RefCell<Option<js_sys::Function>>>,
    _callback: Closure<dyn FnMut(JsValue) -> JsValue>,
}

impl Drop for WebLockPermit {
    fn drop(&mut self) {
        if let Some(resolve) = self.release.borrow_mut().take() {
            let _ = resolve.call0(&JsValue::UNDEFINED);
        }
    }
}

struct RefreshLockPermit {
    _web: Option<WebLockPermit>,
    local: Option<(web_sys::Storage, String)>,
}

impl Drop for RefreshLockPermit {
    fn drop(&mut self) {
        if let Some((storage, token)) = self.local.take()
            && storage
                .get_item(REFRESH_LOCK_KEY)
                .ok()
                .flatten()
                .is_some_and(|v| v.starts_with(&format!("{token}|")))
        {
            let _ = storage.remove_item(REFRESH_LOCK_KEY);
        }
    }
}

fn refresh_lock_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok()?
}

/// Acquires the browser-wide Web Lock (atomic across tabs, auto-released if a tab dies).
async fn acquire_web_lock() -> Option<WebLockPermit> {
    let window = web_sys::window()?;
    let navigator = window.navigator();
    let locks = js_sys::Reflect::get(navigator.as_ref(), &JsValue::from_str("locks")).ok()?;
    if !locks.is_object() {
        return None;
    }
    let request = js_sys::Reflect::get(&locks, &JsValue::from_str("request")).ok()?;
    let request: js_sys::Function = request.dyn_into().ok()?;
    let acquired_resolve: Rc<RefCell<Option<js_sys::Function>>> = Rc::new(RefCell::new(None));
    let acquired_promise = js_sys::Promise::new(&mut |resolve, _reject| {
        *acquired_resolve.borrow_mut() = Some(resolve);
    });
    let acquired_for_cb = acquired_resolve.clone();
    let release_slot: Rc<RefCell<Option<js_sys::Function>>> = Rc::new(RefCell::new(None));
    let release_for_cb = release_slot.clone();
    let callback = Closure::<dyn FnMut(JsValue) -> JsValue>::new(move |_lock: JsValue| {
        if let Some(resolve) = acquired_for_cb.borrow_mut().take() {
            let _ = resolve.call0(&JsValue::UNDEFINED);
        }
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            *release_for_cb.borrow_mut() = Some(resolve);
        });
        promise.into()
    });
    let request_promise = request
        .call2(
            &locks,
            &JsValue::from_str(REFRESH_LOCK_NAME),
            callback.as_ref().unchecked_ref(),
        )
        .ok()?;
    let request_promise: js_sys::Promise = request_promise.dyn_into().ok()?;
    let acquired_future = JsFuture::from(acquired_promise);
    let mut request_future = Box::pin(JsFuture::from(request_promise));
    let acquired = tokio::select! {
        res = acquired_future => res.ok(),
        _ = &mut request_future => None,
    };
    // Keep the request promise alive only until the callback has stored its release resolver;
    // the browser holds the lock until that resolver is invoked from `WebLockPermit::drop`.
    drop(request_future);
    acquired.map(|_| WebLockPermit {
        release: release_slot,
        _callback: callback,
    })
}

/// Fallback for browsers without Web Locks: a localStorage lease with a TTL longer than the
/// refresh request timeout. Never proceeds while an unexpired lease is held.
async fn acquire_local_lock(storage: web_sys::Storage) -> Option<(web_sys::Storage, String)> {
    let token = format!(
        "{:x}{:x}",
        js_sys::Date::now() as u64,
        (js_sys::Math::random() * 1e12) as u64
    );
    loop {
        let now = js_sys::Date::now();
        let existing = storage.get_item(REFRESH_LOCK_KEY).ok().flatten();
        let free = match existing.as_deref() {
            None => true,
            Some(raw) => raw
                .rsplit_once('|')
                .and_then(|(_, exp)| exp.parse::<f64>().ok())
                .is_none_or(|exp| exp <= now),
        };
        if free {
            let entry = format!("{token}|{}", now + REFRESH_LOCK_TTL_MS);
            if storage.set_item(REFRESH_LOCK_KEY, &entry).is_ok()
                && storage
                    .get_item(REFRESH_LOCK_KEY)
                    .ok()
                    .flatten()
                    .is_some_and(|v| v == entry)
            {
                return Some((storage, token));
            }
        }
        sleep_ms(30 + (js_sys::Math::random() * 40.0) as i32).await;
    }
}

async fn acquire_refresh_lock() -> RefreshLockPermit {
    if let Some(web) = acquire_web_lock().await {
        return RefreshLockPermit {
            _web: Some(web),
            local: None,
        };
    }
    let local = match refresh_lock_storage() {
        Some(storage) => acquire_local_lock(storage).await,
        None => None,
    };
    RefreshLockPermit { _web: None, local }
}

async fn fetch_json(
    method: &str,
    url: &str,
    body: Option<Value>,
) -> Result<(u16, Value), ClientError> {
    const REQUEST_TIMEOUT_MS: i32 = 20_000;
    let mut timeout = Box::pin(sleep_ms(REQUEST_TIMEOUT_MS));
    tokio::select! {
        result = fetch_json_inner(method, url, body) => result,
        _ = &mut timeout => Err(ClientError::Timeout),
    }
}

async fn fetch_json_inner(
    method: &str,
    url: &str,
    body: Option<Value>,
) -> Result<(u16, Value), ClientError> {
    let window = web_sys::window().ok_or_else(|| ClientError::Transport("нет окна".into()))?;
    let headers = Headers::new().map_err(|e| ClientError::Transport(js_error(e)))?;
    headers
        .set("Accept", "application/json")
        .map_err(|e| ClientError::Transport(js_error(e)))?;
    if url.contains("/api/v1/") {
        // Explicit same-origin marker required for cookie authentication; the agent rejects
        // cookie auth without it and sends no CORS headers, so cross-origin pages cannot add it.
        headers
            .set("X-Trihelm-Web", "1")
            .map_err(|e| ClientError::Transport(js_error(e)))?;
    }
    let mut init_body = None;
    if let Some(body) = body {
        headers
            .set("Content-Type", "application/json")
            .map_err(|e| ClientError::Transport(js_error(e)))?;
        init_body = Some(body.to_string());
    }
    let init = RequestInit::new();
    init.set_method(method);
    init.set_credentials(RequestCredentials::SameOrigin);
    init.set_mode(RequestMode::SameOrigin);
    init.set_headers_headers(&headers);
    if let Some(body) = init_body {
        init.set_body(&JsValue::from_str(&body));
    }
    let promise = window.fetch_with_str_and_init(url, &init);
    let resp_value = JsFuture::from(promise)
        .await
        .map_err(|e| ClientError::Transport(js_error(e)))?;
    let resp: Response = resp_value
        .dyn_into()
        .map_err(|_| ClientError::Protocol("неожиданный ответ fetch".into()))?;
    let status = resp.status();
    let text_promise = resp
        .text()
        .map_err(|e| ClientError::Transport(js_error(e)))?;
    let text = JsFuture::from(text_promise)
        .await
        .map_err(|e| ClientError::Transport(js_error(e)))?
        .as_string()
        .unwrap_or_default();
    if (200..300).contains(&status) {
        let value = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text)
                .map_err(|e| ClientError::Protocol(format!("некорректный ответ сервера: {e}")))?
        };
        return Ok((status, value));
    }
    let error = serde_json::from_str::<ApiError>(&text)
        .unwrap_or_else(|_| ApiError::new("http_error", format!("HTTP {status}")));
    Err(ClientError::Api { status, error })
}

#[derive(Clone)]
pub struct ApiClient {
    base: String,
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
    refresh_epoch: Arc<AtomicU64>,
}

impl ApiClient {
    pub fn new(base_url: &str, _pin_sha256_hex: &str) -> Result<Self, ClientError> {
        let origin = web_origin();
        let base = if origin.is_empty() {
            base_url.trim_end_matches('/').to_string()
        } else {
            origin
        };
        Ok(Self {
            base,
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            refresh_epoch: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn ws_url(&self, path: &str) -> String {
        let base = self.base.trim_end_matches('/');
        let ws = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            base.to_string()
        };
        format!("{ws}{path}")
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base.trim_end_matches('/'), path)
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        allow_refresh: bool,
    ) -> Result<Value, ClientError> {
        let epoch = self.refresh_epoch.load(Ordering::SeqCst);
        match fetch_json(method, &self.url(path), body.clone()).await {
            Ok((_, v)) => Ok(v),
            Err(e) if allow_refresh && e.is_unauthorized() => {
                match self.refresh_cookie(epoch).await {
                    Ok(()) => {}
                    Err(refresh_err) if refresh_err.is_unauthorized() => {
                        // Another concurrent request or tab may have rotated the cookie already;
                        // retry once with whatever cookies the browser has now.
                    }
                    Err(refresh_err) => return Err(refresh_err),
                }
                let (_, v) = fetch_json(method, &self.url(path), body).await?;
                Ok(v)
            }
            Err(e) => Err(e),
        }
    }

    async fn refresh_cookie(&self, seen_epoch: u64) -> Result<(), ClientError> {
        let _tab_guard = self.refresh_lock.lock().await;
        if self.refresh_epoch.load(Ordering::SeqCst) != seen_epoch {
            // Another request in this tab already attempted/rotated the cookie.
            return Ok(());
        }
        let _lock = acquire_refresh_lock().await;
        // Advance the epoch before the network call too: if the response is lost after the
        // server rotated the token, concurrent waiters must not replay the old cookie.
        self.refresh_epoch.fetch_add(1, Ordering::SeqCst);
        fetch_json(
            "POST",
            &self.url("/api/v1/auth/refresh"),
            Some(json!({"refresh_token": ""})),
        )
        .await
        .map(|_| ())
    }

    fn session_from_value(value: Value) -> Result<TokenPair, ClientError> {
        let info: WebSessionResponse = serde_json::from_value(value)
            .map_err(|e| ClientError::Protocol(format!("некорректный ответ сессии: {e}")))?;
        Ok(TokenPair {
            access_token: String::new(),
            refresh_token: String::new(),
            access_expires_in: info.access_expires_in,
            refresh_expires_in: info.refresh_expires_in,
            device: info.device,
            user: info.user,
        })
    }

    pub async fn info(&self) -> Result<ServerInfo, ClientError> {
        let v = self.request("GET", "/api/v1/info", None, false).await?;
        serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))
    }

    pub async fn session(&self) -> Result<TokenPair, ClientError> {
        let v = self
            .request("GET", "/api/v1/auth/session", None, true)
            .await?;
        Self::session_from_value(v)
    }

    pub async fn password_verify(
        &self,
        password: &str,
    ) -> Result<PasswordVerifyResponse, ClientError> {
        let v = self
            .request(
                "POST",
                "/api/v1/auth/password/verify",
                Some(json!({"username": null, "password": password})),
                false,
            )
            .await?;
        serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))
    }

    pub async fn mfa_verify(&self, req: &MfaVerifyRequest) -> Result<TokenPair, ClientError> {
        let body = serde_json::to_value(req).map_err(|e| ClientError::Protocol(e.to_string()))?;
        let v = self
            .request("POST", "/api/v1/auth/mfa/verify", Some(body), false)
            .await?;
        Self::session_from_value(v)
    }

    pub async fn refresh(&self, _refresh_token: &str) -> Result<TokenPair, ClientError> {
        let v = self
            .request(
                "POST",
                "/api/v1/auth/refresh",
                Some(json!({"refresh_token": ""})),
                false,
            )
            .await?;
        Self::session_from_value(v)
    }

    pub async fn pair_complete(
        &self,
        code: &str,
        device_name: &str,
    ) -> Result<TokenPair, ClientError> {
        let body = serde_json::to_value(PairCompleteRequest {
            code: code.to_string(),
            device_name: device_name.to_string(),
        })
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let v = self
            .request("POST", "/api/v1/auth/pair/complete", Some(body), false)
            .await?;
        Self::session_from_value(v)
    }

    pub async fn ws_ticket(
        &self,
        _access_token: &str,
        purpose: TicketPurpose,
        session_id: Option<&str>,
    ) -> Result<WsTicketResponse, ClientError> {
        let body = serde_json::to_value(WsTicketRequest {
            purpose,
            session_id: session_id.map(str::to_string),
        })
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let v = self
            .request("POST", "/api/v1/auth/ws-ticket", Some(body), true)
            .await?;
        serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))
    }

    pub async fn step_up(
        &self,
        _access_token: &str,
        method: MfaMethod,
        code: &str,
    ) -> Result<StepUpResponse, ClientError> {
        let body = serde_json::to_value(StepUpRequest {
            method,
            code: code.to_string(),
        })
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let v = self
            .request("POST", "/api/v1/auth/step-up", Some(body), true)
            .await?;
        serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))
    }

    pub async fn logout(&self, _access_token: &str) -> Result<(), ClientError> {
        let _ = self
            .request("POST", "/api/v1/auth/logout", None, true)
            .await?;
        Ok(())
    }

    pub async fn devices(&self, _access_token: &str) -> Result<Vec<DeviceInfo>, ClientError> {
        let v = self
            .request("GET", "/api/v1/auth/devices", None, true)
            .await?;
        let list: DeviceListResponse =
            serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))?;
        Ok(list.devices)
    }

    pub async fn revoke_device(
        &self,
        _access_token: &str,
        device_id: &str,
    ) -> Result<bool, ClientError> {
        let v = self
            .request(
                "DELETE",
                &format!("/api/v1/auth/devices/{device_id}"),
                None,
                true,
            )
            .await?;
        Ok(v["revoked"].as_bool().unwrap_or(false))
    }

    pub async fn create_api_token(
        &self,
        _access_token: &str,
        req: &ApiTokenCreateRequest,
    ) -> Result<ApiTokenCreated, ClientError> {
        let body = serde_json::to_value(req).map_err(|e| ClientError::Protocol(e.to_string()))?;
        let v = self
            .request("POST", "/api/v1/auth/tokens", Some(body), true)
            .await?;
        serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))
    }

    pub async fn list_api_tokens(&self) -> Result<ApiTokenListResponse, ClientError> {
        let v = self
            .request("GET", "/api/v1/auth/tokens", None, true)
            .await?;
        serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))
    }

    pub async fn revoke_api_token(&self, id: &str) -> Result<bool, ClientError> {
        let v = self
            .request("DELETE", &format!("/api/v1/auth/tokens/{id}"), None, true)
            .await?;
        Ok(v["revoked"].as_bool().unwrap_or(false))
    }

    pub async fn pair_start(&self, _access_token: &str) -> Result<PairStartResponse, ClientError> {
        let v = self
            .request("POST", "/api/v1/auth/pair/start", None, true)
            .await?;
        serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))
    }

    pub async fn change_password(
        &self,
        _access_token: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), ClientError> {
        let body = serde_json::to_value(ChangePasswordRequest {
            current_password: current_password.to_string(),
            new_password: new_password.to_string(),
        })
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let _ = self
            .request("POST", "/api/v1/auth/password/change", Some(body), true)
            .await?;
        Ok(())
    }

    pub async fn regenerate_recovery_codes(
        &self,
        _access_token: &str,
    ) -> Result<Vec<String>, ClientError> {
        let v = self
            .request("POST", "/api/v1/auth/recovery-codes/regenerate", None, true)
            .await?;
        let r: RecoveryCodesResponse =
            serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))?;
        Ok(r.codes)
    }

    pub async fn reenroll_totp(
        &self,
        _access_token: &str,
        method: MfaMethod,
        code: &str,
    ) -> Result<TotpReenrollResponse, ClientError> {
        let body = serde_json::to_value(StepUpRequest {
            method,
            code: code.to_string(),
        })
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let v = self
            .request("POST", "/api/v1/auth/totp/reenroll", Some(body), true)
            .await?;
        serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string()))
    }
}

struct WebTokens {
    device: DeviceInfo,
    user: UserInfo,
}

pub struct Session {
    pub api: Arc<ApiClient>,
    pub profile: String,
    pub store: Arc<dyn store::TokenStore>,
    tokens: parking_lot::Mutex<WebTokens>,
}

impl Session {
    pub fn new(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn store::TokenStore>,
        pair: TokenPair,
    ) -> Self {
        Self {
            api,
            profile: profile.to_string(),
            store,
            tokens: parking_lot::Mutex::new(WebTokens {
                device: pair.device,
                user: pair.user,
            }),
        }
    }

    pub fn user(&self) -> UserInfo {
        self.tokens.lock().user.clone()
    }

    pub fn device(&self) -> DeviceInfo {
        self.tokens.lock().device.clone()
    }

    pub async fn login_begin(api: &ApiClient, password: &str) -> Result<String, ClientError> {
        Ok(api.password_verify(password).await?.mfa_ticket)
    }

    pub async fn login_complete(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn store::TokenStore>,
        mfa_ticket: &str,
        method: MfaMethod,
        code: &str,
        device_name: &str,
    ) -> Result<Arc<Session>, ClientError> {
        let pair = api
            .mfa_verify(&MfaVerifyRequest {
                mfa_ticket: mfa_ticket.to_string(),
                method,
                code: code.to_string(),
                device_name: device_name.to_string(),
            })
            .await?;
        Ok(Arc::new(Session::new(api, profile, store, pair)))
    }

    pub async fn login(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn store::TokenStore>,
        password: &str,
        method: MfaMethod,
        code: &str,
        device_name: &str,
    ) -> Result<Arc<Session>, ClientError> {
        let ticket = Self::login_begin(&api, password).await?;
        Self::login_complete(api, profile, store, &ticket, method, code, device_name).await
    }

    pub async fn pair_with_code(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn store::TokenStore>,
        code: &str,
        device_name: &str,
    ) -> Result<Arc<Session>, ClientError> {
        let pair = api.pair_complete(code, device_name).await?;
        Ok(Arc::new(Session::new(api, profile, store, pair)))
    }

    pub async fn restore(
        base_url: &str,
        _pin: &str,
        profile: &str,
        store: Arc<dyn store::TokenStore>,
    ) -> Result<Option<Arc<Session>>, ClientError> {
        let api = Arc::new(ApiClient::new(base_url, "")?);
        match api.session().await {
            Ok(pair) => Ok(Some(Arc::new(Session::new(api, profile, store, pair)))),
            Err(e) if e.is_unauthorized() => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn ws_ticket(
        &self,
        purpose: TicketPurpose,
        session_id: Option<&str>,
    ) -> Result<WsTicketResponse, ClientError> {
        self.api.ws_ticket("", purpose, session_id).await
    }

    pub async fn info(&self) -> Result<ServerInfo, ClientError> {
        self.api.info().await
    }

    pub async fn create_api_token(
        &self,
        req: ApiTokenCreateRequest,
    ) -> Result<ApiTokenCreated, ClientError> {
        self.api.create_api_token("", &req).await
    }

    pub async fn list_api_tokens(&self) -> Result<Vec<ApiTokenInfo>, ClientError> {
        Ok(self.api.list_api_tokens().await?.tokens)
    }

    pub async fn revoke_api_token(&self, id: &str) -> Result<bool, ClientError> {
        self.api.revoke_api_token(id).await
    }

    pub async fn devices(&self) -> Result<Vec<DeviceInfo>, ClientError> {
        self.api.devices("").await
    }

    pub async fn revoke_device(&self, device_id: &str) -> Result<bool, ClientError> {
        self.api.revoke_device("", device_id).await
    }

    pub async fn step_up(
        &self,
        method: MfaMethod,
        code: &str,
    ) -> Result<StepUpResponse, ClientError> {
        self.api.step_up("", method, code).await
    }

    pub async fn pair_start(&self) -> Result<PairStartResponse, ClientError> {
        self.api.pair_start("").await
    }

    pub async fn change_password(
        &self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), ClientError> {
        self.api
            .change_password("", current_password, new_password)
            .await
    }

    pub async fn regenerate_recovery_codes(&self) -> Result<Vec<String>, ClientError> {
        self.api.regenerate_recovery_codes("").await
    }

    pub async fn reenroll_totp(
        &self,
        method: MfaMethod,
        code: &str,
    ) -> Result<TotpReenrollResponse, ClientError> {
        self.api.reenroll_totp("", method, code).await
    }

    pub async fn logout(&self) -> Result<LogoutOutcome, ClientError> {
        match self.api.logout("").await {
            Ok(()) => Ok(LogoutOutcome {
                server_revoked: true,
                local_cleared: true,
                server_error: None,
                local_error: None,
            }),
            Err(e) => Ok(LogoutOutcome {
                server_revoked: false,
                local_cleared: false,
                server_error: Some(e.message()),
                local_error: Some("HttpOnly cookies не очищены без подтверждения сервера".into()),
            }),
        }
    }
}

fn js_ws_connect(
    url: &str,
    protocols: &[String],
) -> Result<(WebSocket, UnboundedReceiver<WsEvent>), ClientError> {
    let array = js_sys::Array::new();
    for p in protocols {
        array.push(&JsValue::from_str(p));
    }
    let ws = WebSocket::new_with_str_sequence(url, &array.into())
        .map_err(|e| ClientError::Transport(format!("websocket: {}", js_error(e))))?;
    ws.set_binary_type(BinaryType::Arraybuffer);
    let (tx, rx) = unbounded_channel::<WsEvent>();
    let tx_open = tx.clone();
    let on_open = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
        let _ = tx_open.send(WsEvent::Open);
    });
    ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));
    on_open.forget();
    let tx_msg = tx.clone();
    let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
        let data = event.data();
        if let Some(text) = data.as_string() {
            let _ = tx_msg.send(WsEvent::Text(text));
        } else if data.is_instance_of::<js_sys::ArrayBuffer>() {
            let buf = js_sys::Uint8Array::new(&data).to_vec();
            let _ = tx_msg.send(WsEvent::Binary(buf));
        } else if let Ok(blob) = data.dyn_into::<web_sys::Blob>() {
            let _ = blob;
        }
    });
    ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    on_message.forget();
    let tx_close = tx.clone();
    let on_close = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
        let _ = tx_close.send(WsEvent::Closed);
    });
    ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));
    on_close.forget();
    let tx_err = tx;
    let on_error = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
        let _ = tx_err.send(WsEvent::Closed);
    });
    ws.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    on_error.forget();
    Ok((ws, rx))
}

async fn ws_open(
    url: &str,
    protocols: &[String],
) -> Result<(WebSocket, UnboundedReceiver<WsEvent>), ClientError> {
    let (ws, mut rx) = js_ws_connect(url, protocols)?;
    let mut timeout = Box::pin(sleep_ms(8_000));
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(WsEvent::Open) => return Ok((ws, rx)),
                Some(WsEvent::Closed) | None => {
                    return Err(ClientError::Transport("не удалось открыть WebSocket".into()));
                }
                Some(_) => {}
            },
            _ = &mut timeout => return Err(ClientError::Timeout),
        }
    }
}

enum WsEvent {
    Open,
    Text(String),
    Binary(Vec<u8>),
    Closed,
}

pub mod rpc_client {
    use super::*;
    use crate::net_types::ConnectionState;

    enum Cmd {
        Request {
            id: u64,
            method: String,
            params: Value,
            reply: oneshot::Sender<Result<Value, RpcError>>,
        },
        Cancel {
            id: u64,
        },
        Close,
    }

    pub struct RpcClient {
        cmd_tx: mpsc::Sender<Cmd>,
        notifications: broadcast::Sender<RpcNotification>,
        state: watch::Receiver<ConnectionState>,
        next_id: AtomicU64,
        topics: Arc<parking_lot::Mutex<HashSet<String>>>,
    }

    impl RpcClient {
        pub async fn connect(session: Arc<Session>) -> Result<Self, ClientError> {
            let (cmd_tx, cmd_rx) = mpsc::channel(128);
            let (notifications, _) = broadcast::channel(512);
            let (state_tx, state_rx) = watch::channel(ConnectionState::Connecting);
            let (ready_tx, ready_rx) = oneshot::channel();
            let topics: Arc<parking_lot::Mutex<HashSet<String>>> =
                Arc::new(parking_lot::Mutex::new(HashSet::new()));
            spawn_local(run_loop(
                session,
                cmd_rx,
                notifications.clone(),
                state_tx,
                Some(ready_tx),
                topics.clone(),
            ));
            match ready_rx.await {
                Ok(Ok(())) => Ok(Self {
                    cmd_tx,
                    notifications,
                    state: state_rx,
                    next_id: AtomicU64::new(1),
                    topics,
                }),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(ClientError::Disconnected),
            }
        }

        pub fn notifications(&self) -> broadcast::Receiver<RpcNotification> {
            self.notifications.subscribe()
        }

        pub fn state(&self) -> watch::Receiver<ConnectionState> {
            self.state.clone()
        }

        pub async fn request(&self, method: &str, params: Value) -> Result<Value, ClientError> {
            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let (reply_tx, reply_rx) = oneshot::channel();
            self.cmd_tx
                .send(Cmd::Request {
                    id,
                    method: method.to_string(),
                    params,
                    reply: reply_tx,
                })
                .await
                .map_err(|_| ClientError::Disconnected)?;
            let mut timeout = Box::pin(sleep_ms(20_000));
            tokio::select! {
                reply = reply_rx => match reply {
                    Ok(Ok(v)) => Ok(v),
                    Ok(Err(e)) => Err(ClientError::Rpc(e)),
                    Err(_) => Err(ClientError::Disconnected),
                },
                _ = &mut timeout => {
                    let _ = self.cmd_tx.send(Cmd::Cancel { id }).await;
                    Err(ClientError::Timeout)
                }
            }
        }

        pub async fn subscribe(&self, topics: &[&str]) -> Result<Value, ClientError> {
            {
                let mut set = self.topics.lock();
                for t in topics {
                    set.insert((*t).to_string());
                }
            }
            let res = self
                .request("core.subscribe", json!({ "topics": topics }))
                .await;
            if res.is_err() {
                let mut set = self.topics.lock();
                for t in topics {
                    set.remove(*t);
                }
            }
            res
        }

        pub async fn unsubscribe(&self, topics: &[&str]) -> Result<Value, ClientError> {
            let res = self
                .request("core.unsubscribe", json!({ "topics": topics }))
                .await;
            if res.is_ok() {
                let mut set = self.topics.lock();
                for t in topics {
                    set.remove(*t);
                }
            }
            res
        }

        pub async fn shutdown(&self) {
            let _ = self.cmd_tx.send(Cmd::Close).await;
        }
    }

    fn subscribe_frame(topics: &HashSet<String>) -> Value {
        json!({"jsonrpc": "2.0", "id": 0, "method": "core.subscribe", "params": {"topics": topics.iter().cloned().collect::<Vec<_>>()}})
    }

    async fn wait_backoff(ms: i32, cmd_rx: &mut mpsc::Receiver<Cmd>) -> bool {
        let mut delay = Box::pin(sleep_ms(ms));
        loop {
            tokio::select! {
                _ = &mut delay => return false,
                cmd = cmd_rx.recv() => match cmd {
                    Some(Cmd::Request { reply, .. }) => {
                        let _ = reply.send(Err(RpcError::new(
                            ERR_INVALID_STATE,
                            "соединение потеряно",
                        )));
                    }
                    Some(Cmd::Cancel { .. }) => {}
                    Some(Cmd::Close) | None => return true,
                }
            }
        }
    }

    fn backoff_ms(attempt: u32) -> i32 {
        400 * attempt.saturating_add(1).min(10) as i32
    }

    async fn run_loop(
        session: Arc<Session>,
        mut cmd_rx: mpsc::Receiver<Cmd>,
        notifications: broadcast::Sender<RpcNotification>,
        state_tx: watch::Sender<ConnectionState>,
        mut ready_tx: Option<oneshot::Sender<Result<(), ClientError>>>,
        topics: Arc<parking_lot::Mutex<HashSet<String>>>,
    ) {
        let mut attempt = 0u32;
        let mut closing = false;
        loop {
            if closing {
                state_tx.send_replace(ConnectionState::Closed);
                return;
            }
            let ticket = match session.ws_ticket(TicketPurpose::Rpc, None).await {
                Ok(t) => t.ticket,
                Err(e) => {
                    if e.is_unauthorized() {
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(Err(e));
                        } else {
                            let _ = notifications.send(RpcNotification::new(
                                "core.revoked",
                                json!({"reason": "unauthorized"}),
                            ));
                        }
                        state_tx.send_replace(ConnectionState::Closed);
                        return;
                    }
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(e));
                        state_tx.send_replace(ConnectionState::Closed);
                        return;
                    }
                    state_tx.send_replace(ConnectionState::Reconnecting { attempt });
                    if wait_backoff(backoff_ms(attempt), &mut cmd_rx).await {
                        closing = true;
                    }
                    attempt = attempt.saturating_add(1);
                    continue;
                }
            };
            let url = session.api.ws_url("/api/v1/ws");
            let protocols = vec![
                trihelm_protocol::RPC_SUBPROTOCOL.to_string(),
                format!("{}{}", trihelm_protocol::TICKET_SUBPROTOCOL_PREFIX, ticket),
            ];
            let (ws, mut incoming) = match ws_open(&url, &protocols).await {
                Ok(v) => v,
                Err(e) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(e));
                        state_tx.send_replace(ConnectionState::Closed);
                        return;
                    }
                    state_tx.send_replace(ConnectionState::Reconnecting { attempt });
                    if wait_backoff(backoff_ms(attempt), &mut cmd_rx).await {
                        closing = true;
                    }
                    attempt = attempt.saturating_add(1);
                    continue;
                }
            };
            attempt = 0;
            state_tx.send_replace(ConnectionState::Connected);
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Ok(()));
            }
            let active_topics = topics.lock().clone();
            if !active_topics.is_empty() {
                let _ = ws.send_with_str(&subscribe_frame(&active_topics).to_string());
            }
            let mut pending: HashMap<u64, oneshot::Sender<Result<Value, RpcError>>> =
                HashMap::new();
            let mut last_rx = js_sys::Date::now();
            let mut heartbeat = Box::pin(sleep_ms(15_000));
            loop {
                tokio::select! {
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(Cmd::Request { id, method, params, reply }) => {
                                pending.insert(id, reply);
                                let frame = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
                                if ws.send_with_str(&frame.to_string()).is_err() {
                                    if let Some(tx) = pending.remove(&id) {
                                        let _ = tx.send(Err(RpcError::new(ERR_INVALID_STATE, "соединение потеряно")));
                                    }
                                    break;
                                }
                            }
                            Some(Cmd::Cancel { id }) => { pending.remove(&id); }
                            Some(Cmd::Close) | None => {
                                let _ = ws.close();
                                closing = true;
                                break;
                            }
                        }
                    }
                    ev = incoming.recv() => {
                        match ev {
                            Some(WsEvent::Text(text)) => {
                                last_rx = js_sys::Date::now();
                                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                                    if let Some(id) = v.get("id").and_then(|x| x.as_u64()) {
                                        if let Some(tx) = pending.remove(&id) {
                                            if let Some(err) = v.get("error") {
                                                let e = RpcError {
                                                    code: err.get("code").and_then(|c| c.as_i64()).unwrap_or(-32603) as i32,
                                                    message: err.get("message").and_then(|m| m.as_str()).unwrap_or("RPC error").to_string(),
                                                    data: err.get("data").cloned(),
                                                };
                                                let _ = tx.send(Err(e));
                                            } else {
                                                let _ = tx.send(Ok(v.get("result").cloned().unwrap_or(Value::Null)));
                                            }
                                        }
                                    } else if let Ok(note) = serde_json::from_value::<RpcNotification>(v) {
                                        let _ = notifications.send(note);
                                    }
                                }
                            }
                            Some(WsEvent::Closed) | None => break,
                            Some(_) => {}
                        }
                    }
                    _ = &mut heartbeat => {
                        if js_sys::Date::now() - last_rx > 45_000.0 {
                            let _ = ws.close();
                            break;
                        }
                        // Browser WebSocket API cannot send protocol pings; core.hello is a
                        // cheap app-level heartbeat whose reply proves the stream is alive.
                        let ping = json!({"jsonrpc": "2.0", "id": 0, "method": "core.hello", "params": null});
                        if ws.send_with_str(&ping.to_string()).is_err() {
                            break;
                        }
                        heartbeat = Box::pin(sleep_ms(15_000));
                    }
                }
            }
            for (_, tx) in pending.drain() {
                let _ = tx.send(Err(RpcError::new(ERR_INVALID_STATE, "соединение потеряно")));
            }
            if closing {
                state_tx.send_replace(ConnectionState::Closed);
                return;
            }
            state_tx.send_replace(ConnectionState::Reconnecting { attempt });
            if wait_backoff(backoff_ms(attempt), &mut cmd_rx).await {
                closing = true;
            }
            attempt = attempt.saturating_add(1);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TermEvent {
    Output(Vec<u8>),
    Meta { seq: u64, replay: bool, stale: bool },
    Exit(i32),
    Reconnecting { attempt: u32 },
    Closed,
}

enum TermCmd {
    Input(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

pub mod terminal_client {
    use super::*;

    pub struct TerminalClient {
        cmd_tx: mpsc::Sender<TermCmd>,
        events: broadcast::Sender<TermEvent>,
        connected: Arc<AtomicBool>,
        initial: parking_lot::Mutex<Option<broadcast::Receiver<TermEvent>>>,
    }

    impl TerminalClient {
        pub async fn connect(
            session: Arc<Session>,
            session_id: String,
            cursor: Option<u64>,
        ) -> Result<Self, ClientError> {
            Self::connect_node(session, session_id, cursor, None).await
        }

        pub async fn connect_node(
            session: Arc<Session>,
            session_id: String,
            cursor: Option<u64>,
            node_id: Option<String>,
        ) -> Result<Self, ClientError> {
            let (ws, incoming) =
                ws_connect_terminal(&session, &session_id, cursor, node_id.as_deref()).await?;
            let (cmd_tx, cmd_rx) = mpsc::channel(128);
            let (events, _) = broadcast::channel(1024);
            let initial = events.subscribe();
            let connected = Arc::new(AtomicBool::new(true));
            spawn_local(run_terminal(
                session,
                session_id,
                node_id,
                ws,
                incoming,
                cursor,
                cmd_rx,
                events.clone(),
                connected.clone(),
            ));
            Ok(Self {
                cmd_tx,
                events,
                connected,
                initial: parking_lot::Mutex::new(Some(initial)),
            })
        }

        pub fn events(&self) -> broadcast::Receiver<TermEvent> {
            self.initial
                .lock()
                .take()
                .unwrap_or_else(|| self.events.subscribe())
        }

        pub fn is_connected(&self) -> bool {
            self.connected.load(Ordering::SeqCst)
        }

        pub fn send_input(&self, data: Vec<u8>) -> bool {
            if data.is_empty() || !self.is_connected() {
                return false;
            }
            let chunks: Vec<&[u8]> = data.chunks(16 * 1024).collect();
            if self.cmd_tx.capacity() < chunks.len() {
                return false;
            }
            for chunk in chunks {
                if self
                    .cmd_tx
                    .try_send(TermCmd::Input(chunk.to_vec()))
                    .is_err()
                {
                    return false;
                }
            }
            true
        }

        pub fn resize(&self, cols: u16, rows: u16) -> bool {
            if !self.is_connected() {
                return false;
            }
            self.cmd_tx.try_send(TermCmd::Resize { cols, rows }).is_ok()
        }

        pub async fn close(&self) {
            self.connected.store(false, Ordering::SeqCst);
            let _ = self.cmd_tx.send(TermCmd::Close).await;
        }
    }

    fn ticket_session_id(session_id: &str, node_id: Option<&str>) -> String {
        match node_id {
            Some(node) => format!("fleet:{node}:{session_id}"),
            None => session_id.to_string(),
        }
    }

    fn terminal_ws_path(session_id: &str, node_id: Option<&str>, cursor: Option<u64>) -> String {
        let base = match node_id {
            Some(node) => format!("/api/v1/ws/fleet/terminal/{node}/{session_id}"),
            None => format!("/api/v1/ws/terminal/{session_id}"),
        };
        match cursor {
            Some(c) => format!("{base}?cursor={c}"),
            None => base,
        }
    }

    async fn ws_connect_terminal_with(
        session: &Session,
        session_id: &str,
        node_id: Option<&str>,
        ticket: &str,
        cursor: Option<u64>,
    ) -> Result<(WebSocket, UnboundedReceiver<WsEvent>), ClientError> {
        let path = terminal_ws_path(session_id, node_id, cursor);
        let url = session.api.ws_url(&path);
        let protocols = vec![
            trihelm_protocol::RPC_SUBPROTOCOL.to_string(),
            format!("{}{}", trihelm_protocol::TICKET_SUBPROTOCOL_PREFIX, ticket),
        ];
        ws_open(&url, &protocols).await
    }

    async fn ws_connect_terminal(
        session: &Session,
        session_id: &str,
        cursor: Option<u64>,
        node_id: Option<&str>,
    ) -> Result<(WebSocket, UnboundedReceiver<WsEvent>), ClientError> {
        let ticket_key = ticket_session_id(session_id, node_id);
        let ticket = session
            .ws_ticket(TicketPurpose::Terminal, Some(&ticket_key))
            .await?;
        ws_connect_terminal_with(session, session_id, node_id, &ticket.ticket, cursor).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_terminal(
        session: Arc<Session>,
        session_id: String,
        node_id: Option<String>,
        mut ws: WebSocket,
        mut incoming: UnboundedReceiver<WsEvent>,
        mut cursor: Option<u64>,
        mut cmd_rx: mpsc::Receiver<TermCmd>,
        events: broadcast::Sender<TermEvent>,
        connected: Arc<AtomicBool>,
    ) {
        let mut attempt = 0u32;
        let mut closing = false;
        'outer: loop {
            let mut last_rx = js_sys::Date::now();
            let mut ping = Box::pin(sleep_ms(15_000));
            loop {
                tokio::select! {
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(TermCmd::Input(data)) => {
                                if ws.send_with_u8_array(&data).is_err() { break; }
                            }
                            Some(TermCmd::Resize { cols, rows }) => {
                                let frame = serde_json::to_string(&TerminalControl::Resize { cols, rows }).unwrap_or_default();
                                if ws.send_with_str(&frame).is_err() { break; }
                            }
                            Some(TermCmd::Close) | None => {
                                let _ = ws.close();
                                break 'outer;
                            }
                        }
                    }
                    ev = incoming.recv() => {
                        match ev {
                            Some(WsEvent::Binary(data)) => {
                                last_rx = js_sys::Date::now();
                                if let Some(c) = cursor.as_mut() { *c = c.saturating_add(data.len() as u64); }
                                let _ = events.send(TermEvent::Output(data));
                            }
                            Some(WsEvent::Text(text)) => {
                                last_rx = js_sys::Date::now();
                                if let Ok(ctrl) = serde_json::from_str::<TerminalControl>(&text) {
                                    match ctrl {
                                        TerminalControl::Meta { seq, replay, stale } => {
                                            cursor = Some(seq);
                                            let _ = events.send(TermEvent::Meta { seq, replay, stale });
                                        }
                                        TerminalControl::Exit { code } => {
                                            let _ = events.send(TermEvent::Exit(code));
                                            closing = true;
                                            break;
                                        }
                                        TerminalControl::Ping => {
                                            let _ = ws.send_with_str(&serde_json::to_string(&TerminalControl::Pong).unwrap_or_default());
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            Some(WsEvent::Closed) | None => break,
                            Some(WsEvent::Open) => {}
                        }
                    }
                    _ = &mut ping => {
                        if js_sys::Date::now() - last_rx > 45_000.0 {
                            let _ = ws.close();
                            break;
                        }
                        // Browser WebSocket API cannot send protocol pings; the server answers
                        // TerminalControl::Ping with Pong, proving the stream is still alive.
                        let frame = serde_json::to_string(&TerminalControl::Ping).unwrap_or_default();
                        if ws.send_with_str(&frame).is_err() { break; }
                        ping = Box::pin(sleep_ms(15_000));
                    }
                }
            }
            connected.store(false, Ordering::SeqCst);
            if closing {
                break;
            }
            // Connection lost: reconnect with the last cursor until the session expires or is closed.
            loop {
                let _ = events.send(TermEvent::Reconnecting { attempt });
                let delay_ms = 400u32.saturating_mul(attempt.saturating_add(1)).min(5_000) as i32;
                let mut delay = Box::pin(sleep_ms(delay_ms));
                loop {
                    tokio::select! {
                        _ = &mut delay => break,
                        cmd = cmd_rx.recv() => {
                            match cmd {
                                Some(TermCmd::Close) | None => {
                                    closing = true;
                                    break;
                                }
                                // Input and resize are dropped while the stream is disconnected.
                                Some(TermCmd::Input(_)) | Some(TermCmd::Resize { .. }) => {}
                            }
                        }
                    }
                }
                if closing {
                    break 'outer;
                }
                let ticket_key = ticket_session_id(&session_id, node_id.as_deref());
                let ticket = match session
                    .ws_ticket(TicketPurpose::Terminal, Some(&ticket_key))
                    .await
                {
                    Ok(t) => t,
                    Err(e) => {
                        if matches!(e.status(), Some(401 | 403 | 404 | 410))
                            || attempt.saturating_add(1) >= 10
                        {
                            break 'outer;
                        }
                        attempt = attempt.saturating_add(1);
                        continue;
                    }
                };
                match ws_connect_terminal_with(
                    &session,
                    &session_id,
                    node_id.as_deref(),
                    &ticket.ticket,
                    cursor,
                )
                .await
                {
                    Ok((new_ws, new_incoming)) => {
                        ws = new_ws;
                        incoming = new_incoming;
                        connected.store(true, Ordering::SeqCst);
                        attempt = 0;
                        continue 'outer;
                    }
                    Err(_) => {
                        attempt = attempt.saturating_add(1);
                        if attempt >= 10 {
                            break 'outer;
                        }
                    }
                }
            }
        }
        let _ = ws.close();
        connected.store(false, Ordering::SeqCst);
        let _ = events.send(TermEvent::Closed);
    }
}
