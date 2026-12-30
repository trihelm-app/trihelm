//! Authenticated client session: access/refresh tokens, auto-refresh, device info.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use trihelm_protocol::{
    ApiTokenCreateRequest, ApiTokenCreated, ApiTokenInfo, DeviceInfo, MfaMethod, MfaVerifyRequest,
    PairStartResponse, ServerInfo, StepUpResponse, TicketPurpose, TokenPair, TotpReenrollResponse,
    UserInfo, WsTicketResponse, now_ms,
};

use crate::api::ApiClient;
use crate::error::ClientError;
use crate::store::{StoredTokens, TokenStore};

struct Tokens {
    access_token: String,
    refresh_token: String,
    access_expires_at_ms: u64,
    device: DeviceInfo,
    user: UserInfo,
}

/// A logged-in client session bound to one server profile.
pub struct Session {
    pub api: Arc<ApiClient>,
    pub profile: String,
    pub store: Arc<dyn TokenStore>,
    tokens: Mutex<Tokens>,
    /// Serializes refresh-token rotation so concurrent callers never replay the same token.
    refresh_lock: tokio::sync::Mutex<()>,
}

impl Session {
    pub fn new(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn TokenStore>,
        pair: TokenPair,
    ) -> Self {
        let now = now_ms();
        Self {
            api,
            profile: profile.to_string(),
            store,
            refresh_lock: tokio::sync::Mutex::new(()),
            tokens: Mutex::new(Tokens {
                access_token: pair.access_token,
                refresh_token: pair.refresh_token,
                access_expires_at_ms: now + pair.access_expires_in * 1000,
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

    fn persist(&self, t: &Tokens) -> Result<(), ClientError> {
        self.store.save(&StoredTokens {
            base_url: self.api.base().to_string(),
            pin: self.api.pin().to_string(),
            profile: self.profile.clone(),
            refresh_token: t.refresh_token.clone(),
            device_id: t.device.id.clone(),
            device_name: t.device.name.clone(),
            username: t.user.username.clone(),
        })
    }

    fn apply_pair(&self, pair: TokenPair) -> Result<(), ClientError> {
        let now = now_ms();
        let mut guard = self.tokens.lock();
        *guard = Tokens {
            access_token: pair.access_token,
            refresh_token: pair.refresh_token,
            access_expires_at_ms: now + pair.access_expires_in * 1000,
            device: pair.device,
            user: pair.user,
        };
        self.persist(&guard)
    }

    /// Step 1 of login: verify the password and obtain a short-lived MFA ticket.
    /// No device session exists until [`Session::login_complete`] succeeds.
    pub async fn login_begin(api: &ApiClient, password: &str) -> Result<String, ClientError> {
        Ok(api.password_verify(password).await?.mfa_ticket)
    }

    /// Step 2 of login: exchange the MFA ticket and TOTP/recovery code for a device session.
    pub async fn login_complete(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn TokenStore>,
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
        let session = Arc::new(Session::new(api, profile, store, pair));
        {
            let guard = session.tokens.lock();
            session.persist(&guard)?;
        }
        Ok(session)
    }

    /// Login with password + TOTP/recovery code, creating a new trusted device.
    pub async fn login(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn TokenStore>,
        password: &str,
        method: MfaMethod,
        code: &str,
        device_name: &str,
    ) -> Result<Arc<Session>, ClientError> {
        let ticket = Self::login_begin(&api, password).await?;
        Self::login_complete(api, profile, store, &ticket, method, code, device_name).await
    }

    /// Pair a new device with a one-time code created on the server or by an authenticated client.
    pub async fn pair_with_code(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn TokenStore>,
        code: &str,
        device_name: &str,
    ) -> Result<Arc<Session>, ClientError> {
        let pair = api.pair_complete(code, device_name).await?;
        let session = Arc::new(Session::new(api, profile, store, pair));
        {
            let guard = session.tokens.lock();
            session.persist(&guard)?;
        }
        Ok(session)
    }

    /// Restore a saved session by refreshing its device token. Returns None if nothing is stored.
    pub async fn restore(
        base_url: &str,
        pin: &str,
        profile: &str,
        store: Arc<dyn TokenStore>,
    ) -> Result<Option<Arc<Session>>, ClientError> {
        let Some(stored) = store.load(profile)? else {
            return Ok(None);
        };
        if !stored_matches(&stored, base_url, pin) {
            return Ok(None);
        }
        let api = Arc::new(ApiClient::new(base_url, pin)?);
        Self::restore_with_stored(api, profile, store, stored).await
    }

    /// Restore a saved session using a caller-provided API client (e.g. a custom timeout).
    /// Returns None if nothing is stored for the profile or the stored server/pin does not match.
    pub async fn restore_with_api(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn TokenStore>,
    ) -> Result<Option<Arc<Session>>, ClientError> {
        let Some(stored) = store.load(profile)? else {
            return Ok(None);
        };
        if !stored_matches(&stored, api.base(), api.pin()) {
            return Ok(None);
        }
        Self::restore_with_stored(api, profile, store, stored).await
    }

    async fn restore_with_stored(
        api: Arc<ApiClient>,
        profile: &str,
        store: Arc<dyn TokenStore>,
        stored: StoredTokens,
    ) -> Result<Option<Arc<Session>>, ClientError> {
        match api.refresh(&stored.refresh_token).await {
            Ok(pair) => {
                let session = Arc::new(Session::new(api, profile, store, pair));
                {
                    let guard = session.tokens.lock();
                    session.persist(&guard)?;
                }
                Ok(Some(session))
            }
            Err(ClientError::Api { status: 401, .. }) => {
                let _ = store.clear(profile);
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Return a valid access token, refreshing it when it is close to expiry.
    pub async fn access_token(&self) -> Result<String, ClientError> {
        let (token, expires_at, seen_refresh) = {
            let t = self.tokens.lock();
            (
                t.access_token.clone(),
                t.access_expires_at_ms,
                t.refresh_token.clone(),
            )
        };
        if now_ms() + 30_000 < expires_at {
            return Ok(token);
        }
        self.refresh_if_stale(&seen_refresh).await?;
        Ok(self.tokens.lock().access_token.clone())
    }

    /// Rotate the refresh token unless another task has already rotated `seen_refresh`.
    async fn refresh_if_stale(&self, seen_refresh: &str) -> Result<(), ClientError> {
        let _guard = self.refresh_lock.lock().await;
        let current = self.tokens.lock().refresh_token.clone();
        if current != seen_refresh {
            // Another task refreshed while we waited for the lock.
            return Ok(());
        }
        match self.api.refresh(&current).await {
            Ok(pair) => {
                self.apply_pair(pair)?;
                Ok(())
            }
            Err(e) => {
                if e.is_unauthorized() && self.tokens.lock().refresh_token == current {
                    let _ = self.store.clear(&self.profile);
                }
                Err(e)
            }
        }
    }

    /// Force a refresh-token rotation now (single-flight).
    pub async fn refresh_now(&self) -> Result<(), ClientError> {
        let seen = self.tokens.lock().refresh_token.clone();
        self.refresh_if_stale(&seen).await
    }

    pub async fn ws_ticket(
        &self,
        purpose: TicketPurpose,
        session_id: Option<&str>,
    ) -> Result<WsTicketResponse, ClientError> {
        let token = self.access_token().await?;
        let seen = self.tokens.lock().refresh_token.clone();
        match self.api.ws_ticket(&token, purpose, session_id).await {
            Ok(t) => Ok(t),
            Err(e) if e.is_unauthorized() => {
                self.refresh_if_stale(&seen).await?;
                let token = self.tokens.lock().access_token.clone();
                self.api.ws_ticket(&token, purpose, session_id).await
            }
            Err(e) => Err(e),
        }
    }

    /// Run an authenticated REST call with automatic refresh + one retry on 401.
    async fn authed<T, F, Fut>(&self, call: F) -> Result<T, ClientError>
    where
        F: Fn(String) -> Fut,
        Fut: std::future::Future<Output = Result<T, ClientError>>,
    {
        let token = self.access_token().await?;
        let seen = self.tokens.lock().refresh_token.clone();
        match call(token).await {
            Ok(v) => Ok(v),
            Err(e) if e.is_unauthorized() => {
                self.refresh_if_stale(&seen).await?;
                let token = self.tokens.lock().access_token.clone();
                call(token).await
            }
            Err(e) => Err(e),
        }
    }

    pub async fn info(&self) -> Result<ServerInfo, ClientError> {
        self.api.info().await
    }

    pub async fn devices(&self) -> Result<Vec<DeviceInfo>, ClientError> {
        self.authed(|t| async move { self.api.devices(&t).await })
            .await
    }

    pub async fn revoke_device(&self, device_id: &str) -> Result<bool, ClientError> {
        let id = device_id.to_string();
        self.authed(|t| {
            let id = id.clone();
            async move { self.api.revoke_device(&t, &id).await }
        })
        .await
    }

    pub async fn step_up(
        &self,
        method: MfaMethod,
        code: &str,
    ) -> Result<StepUpResponse, ClientError> {
        let code = code.to_string();
        self.authed(|t| {
            let code = code.clone();
            async move { self.api.step_up(&t, method, &code).await }
        })
        .await
    }

    pub async fn pair_start(&self) -> Result<PairStartResponse, ClientError> {
        self.authed(|t| async move { self.api.pair_start(&t).await })
            .await
    }

    pub async fn create_api_token(
        &self,
        req: ApiTokenCreateRequest,
    ) -> Result<ApiTokenCreated, ClientError> {
        self.authed(|t| {
            let req = req.clone();
            async move { self.api.create_api_token(&t, &req).await }
        })
        .await
    }

    pub async fn list_api_tokens(&self) -> Result<Vec<ApiTokenInfo>, ClientError> {
        let list = self
            .authed(|t| async move { self.api.list_api_tokens(&t).await })
            .await?;
        Ok(list.tokens)
    }

    pub async fn revoke_api_token(&self, id: &str) -> Result<bool, ClientError> {
        let id = id.to_string();
        self.authed(|t| {
            let id = id.clone();
            async move { self.api.revoke_api_token(&t, &id).await }
        })
        .await
    }

    pub async fn change_password(
        &self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), ClientError> {
        let cur = current_password.to_string();
        let new = new_password.to_string();
        self.authed(|t| {
            let cur = cur.clone();
            let new = new.clone();
            async move { self.api.change_password(&t, &cur, &new).await }
        })
        .await
    }

    pub async fn regenerate_recovery_codes(&self) -> Result<Vec<String>, ClientError> {
        self.authed(|t| async move { self.api.regenerate_recovery_codes(&t).await })
            .await
    }

    pub async fn reenroll_totp(
        &self,
        method: MfaMethod,
        code: &str,
    ) -> Result<TotpReenrollResponse, ClientError> {
        let code = code.to_string();
        self.authed(|t| {
            let code = code.clone();
            async move { self.api.reenroll_totp(&t, method, &code).await }
        })
        .await
    }

    /// Logout: clear local tokens unconditionally, then try to revoke the device on the server.
    /// Reports whether the server actually revoked the device and whether local storage cleared.
    pub async fn logout(&self) -> Result<LogoutOutcome, ClientError> {
        let server_result = match self.access_token().await {
            Ok(token) => self.api.logout(&token).await,
            Err(e) => Err(e),
        };
        // Even offline or with an expired refresh token the local session must be gone.
        let local_clear = self.store.clear(&self.profile);
        let server_revoked = match &server_result {
            Ok(()) => true,
            // Already revoked/expired counts as revoked.
            Err(e) if e.is_unauthorized() => true,
            Err(_) => false,
        };
        Ok(LogoutOutcome {
            server_revoked,
            local_cleared: local_clear.is_ok(),
            server_error: if server_revoked {
                None
            } else {
                server_result.err().map(|e| e.message())
            },
            local_error: local_clear.err().map(|e| e.message()),
        })
    }
}

/// Structured logout result used by the client UI to avoid claiming revocation that did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutOutcome {
    pub server_revoked: bool,
    pub local_cleared: bool,
    pub server_error: Option<String>,
    pub local_error: Option<String>,
}

fn stored_matches(stored: &StoredTokens, base_url: &str, pin: &str) -> bool {
    stored
        .base_url
        .trim_end_matches('/')
        .eq_ignore_ascii_case(base_url.trim_end_matches('/'))
        && stored.pin.trim().eq_ignore_ascii_case(pin.trim())
}

/// Default device name for this machine.
pub fn default_device_name() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into())
    }
    #[cfg(not(windows))]
    {
        let host = std::fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if host.is_empty() {
            "Trihelm Client".into()
        } else {
            host
        }
    }
}

/// Normalize a user-entered server URL.
pub fn normalize_base_url(input: &str) -> Result<String, String> {
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("укажите адрес сервера".into());
    }
    let has_scheme = trimmed.contains("://");
    let with_scheme = if has_scheme {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let url = reqwest::Url::parse(&with_scheme).map_err(|e| format!("некорректный адрес: {e}"))?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return Err("поддерживаются только https:// и http://".into());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "в адресе нет хоста".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']');
    if url.scheme() == "http" && !is_loopback_host(host) {
        return Err(
            "по сети подключаемся только по https:// (http допустим только для localhost)".into(),
        );
    }
    // Url::port() returns None for an explicit scheme-default port (`https://h:443`).
    // Preserve an explicit port; only default to 9443 when the authority omitted it.
    let explicit_port = explicit_port_in_input(&with_scheme);
    let port = match url.port() {
        Some(p) => p,
        None if explicit_port => url.port_or_known_default().unwrap_or(9443),
        None => 9443,
    };
    let host_display = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    Ok(format!("{}://{}:{}", url.scheme(), host_display, port))
}

fn explicit_port_in_input(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default();
    if let Some(after_open) = authority.strip_prefix('[') {
        after_open
            .split_once(']')
            .is_some_and(|(_, tail)| tail.starts_with(':'))
    } else {
        authority.contains(':')
    }
}

/// True for localhost/loopback hosts where plain HTTP is allowed for local testing.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if h == "localhost" {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Default wait before a reconnect attempt with exponential backoff and jitter.
pub fn reconnect_delay(attempt: u32) -> Duration {
    let base_ms = 250u64.saturating_mul(1u64 << attempt.min(7)).min(30_000);
    let jitter = (now_ms() % 250) as u64;
    Duration::from_millis((base_ms + jitter).min(30_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls() {
        assert_eq!(
            normalize_base_url("192.0.2.10").unwrap(),
            "https://192.0.2.10:9443"
        );
        assert_eq!(
            normalize_base_url("https://192.0.2.10:9443/").unwrap(),
            "https://192.0.2.10:9443"
        );
        assert_eq!(
            normalize_base_url("HTTPS://192.0.2.10/").unwrap(),
            "https://192.0.2.10:9443"
        );
        assert_eq!(
            normalize_base_url("https://panel.example").unwrap(),
            "https://panel.example:9443"
        );
        assert_eq!(
            normalize_base_url("https://panel.example:443").unwrap(),
            "https://panel.example:443"
        );
        assert_eq!(
            normalize_base_url("http://127.0.0.1:9000").unwrap(),
            "http://127.0.0.1:9000"
        );
        assert_eq!(
            normalize_base_url("http://127.0.0.1:80").unwrap(),
            "http://127.0.0.1:80"
        );
        assert_eq!(
            normalize_base_url("http://[::1]:8080").unwrap(),
            "http://[::1]:8080"
        );
        assert!(normalize_base_url("  ").is_err());
        assert!(normalize_base_url("ftp://x").is_err());
        assert!(normalize_base_url("http://192.0.2.10:9443").is_err());
        assert!(normalize_base_url("http://example.com").is_err());
    }

    #[test]
    fn loopback_rejects_prefix_tricks() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.8.9.10"));
        assert!(is_loopback_host("[::1]"));
        for bad in [
            "127.attacker.example",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "localhost.",
            "128.0.0.1",
        ] {
            assert!(!is_loopback_host(bad), "{bad} must not be loopback");
            assert!(
                normalize_base_url(&format!("http://{bad}:8080")).is_err(),
                "plain http to {bad} must be rejected"
            );
        }
        assert!(!is_loopback_host("0177.0.0.1"));
        assert!(!is_loopback_host("2130706433"));
    }

    #[test]
    fn reconnect_backoff_is_bounded() {
        assert!(reconnect_delay(0) >= Duration::from_millis(250));
        assert!(reconnect_delay(10) <= Duration::from_millis(30_000));
        assert!(reconnect_delay(20) <= Duration::from_millis(30_000));
    }

    #[tokio::test]
    async fn restore_with_api_returns_none_without_stored_tokens() {
        let api =
            Arc::new(ApiClient::new("http://127.0.0.1:9", &"a".repeat(64)).expect("api client"));
        let store = Arc::new(crate::store::MemoryStore::default());
        let restored = Session::restore_with_api(api, "default", store)
            .await
            .unwrap();
        assert!(restored.is_none());
    }
}
