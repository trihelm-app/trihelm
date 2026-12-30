//! Command implementations grouped by domain.

pub mod audit;
pub mod auth;
pub mod automation;
pub mod backup;
pub mod docker;
pub mod files;
pub mod firewall;
pub mod host_users;
pub mod monitor;
pub mod net;
pub mod plugin;
pub mod policy;
pub mod proxy;
pub mod services;
pub mod ssh;
pub mod storage;
pub mod storage_ops;

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
#[cfg(not(windows))]
use trihelm_client_core::StoredTokens;
#[cfg(not(windows))]
use trihelm_client_core::store::FileStore;
#[cfg(windows)]
use trihelm_client_core::store::default_store;
use trihelm_client_core::{ApiClient, ClientError, RpcClient, Session, TokenStore};
use trihelm_protocol::{ERR_STEP_UP_REQUIRED, MfaMethod};

use crate::config::{Config, ProfileConfig};
use crate::error::CliError;
use crate::output::render_json;

/// Compose actions can run up to the server-side 180 s timeout; a smaller `--timeout`
/// must not abort them early.
pub const COMPOSE_TIMEOUT_FLOOR: Duration = Duration::from_secs(180);
/// systemd/helper operations (services, firewall, container stop/restart) can take up to
/// the helper's 60 s call timeout plus network overhead.
pub const HELPER_TIMEOUT_FLOOR: Duration = Duration::from_secs(65);

/// Per-profile token path on Unix-like systems.
pub fn profile_tokens_path(config_dir: &Path, profile: &str) -> PathBuf {
    config_dir.join(format!("tokens-{profile}.json"))
}

/// Unix-like file store that isolates tokens per profile while still reading the legacy
/// single-profile `tokens.json` once and migrating it to the per-profile file.
#[cfg(not(windows))]
struct CliFileStore {
    config_dir: PathBuf,
    legacy: FileStore,
}

#[cfg(not(windows))]
impl CliFileStore {
    fn primary(&self, profile: &str) -> FileStore {
        FileStore::new(profile_tokens_path(&self.config_dir, profile))
    }
}

#[cfg(not(windows))]
impl TokenStore for CliFileStore {
    fn save(&self, tokens: &StoredTokens) -> Result<(), ClientError> {
        self.primary(&tokens.profile).save(tokens)
    }

    fn load(&self, profile: &str) -> Result<Option<StoredTokens>, ClientError> {
        let primary = self.primary(profile);
        if let Some(tokens) = primary.load(profile)? {
            return Ok(Some(tokens));
        }
        let Some(tokens) = self.legacy.load(profile)? else {
            return Ok(None);
        };
        primary.save(&tokens)?;
        // Remove the legacy file so its stale refresh token cannot be replayed later.
        let _ = self.legacy.clear(profile);
        Ok(Some(tokens))
    }

    fn clear(&self, profile: &str) -> Result<(), ClientError> {
        let primary = self.primary(profile).clear(profile);
        let legacy = self.legacy.clear(profile);
        primary.and(legacy)
    }
}

/// Shared per-invocation settings resolved from global flags and environment.
pub struct CommandContext {
    pub config_dir: PathBuf,
    pub profile: String,
    pub json: bool,
    pub timeout: Duration,
    pub no_color: bool,
    pub yes: bool,
    pub step_up_stdin: bool,
    /// Optional endpoint/token overrides for non-interactive automation
    /// (`--url`, `--pin`, `--token` / `TRIHELM_TOKEN`). When unset, the profile is used.
    pub url_override: Option<String>,
    pub pin_override: Option<String>,
    pub token: Option<String>,
}

impl CommandContext {
    pub fn new(
        config_dir: PathBuf,
        profile: String,
        json: bool,
        timeout: Duration,
        no_color: bool,
        yes: bool,
        step_up_stdin: bool,
    ) -> Self {
        Self {
            config_dir,
            profile,
            json,
            timeout,
            no_color,
            yes,
            step_up_stdin,
            url_override: None,
            pin_override: None,
            token: None,
        }
    }

    pub fn with_auth_overrides(
        mut self,
        url: Option<String>,
        pin: Option<String>,
        token: Option<String>,
    ) -> Self {
        self.url_override = url;
        self.pin_override = pin;
        self.token = token;
        self
    }

    /// Resolve base URL and TLS pin from overrides or the saved profile.
    pub fn endpoint(&self) -> Result<(String, String), CliError> {
        let profile = Config::load(&self.config_dir)
            .ok()
            .and_then(|c| c.profile(&self.profile).cloned());
        let url = match (&self.url_override, &profile) {
            (Some(u), _) => trihelm_client_core::normalize_base_url(u).map_err(CliError::usage)?,
            (None, Some(p)) => p.base_url.clone(),
            (None, None) => {
                return Err(CliError::config(format!(
                    "не задан сервер: укажите --url/--pin или профиль «{}» (trihelmctl login)",
                    self.profile
                )));
            }
        };
        let pin = match (&self.pin_override, &profile) {
            (Some(p), _) => p.trim().to_ascii_lowercase(),
            (None, Some(p)) => p.pin.clone(),
            (None, None) => {
                return Err(CliError::config(
                    "не задан SHA-256 сертификата: укажите --pin (или сохраните профиль через login)",
                ));
            }
        };
        Ok((url, pin))
    }

    pub fn api_client(&self) -> Result<ApiClient, CliError> {
        self.api_client_with_timeout(self.timeout)
    }

    fn api_client_with_timeout(&self, timeout: Duration) -> Result<ApiClient, CliError> {
        let (url, pin) = self.endpoint()?;
        ApiClient::new_with_timeout(&url, &pin, timeout)
            .map_err(|e| CliError::from_client("создание HTTPS-клиента", e))
    }

    /// Effective bearer: `--token`/`TRIHELM_TOKEN` if set, otherwise the saved session's
    /// access token (restored and refreshed as needed).
    pub async fn http_bearer(&self) -> Result<String, CliError> {
        if let Some(token) = self
            .token
            .clone()
            .or_else(|| std::env::var("TRIHELM_TOKEN").ok())
            .filter(|t| !t.trim().is_empty())
        {
            return Ok(token.trim().to_string());
        }
        let session = self.restore_session().await?;
        self.client_call("получение access-токена", session.access_token())
            .await
    }

    /// One JSON-RPC call over stateless HTTP `/api/v1/rpc` (works with API tokens).
    pub async fn http_rpc_call(&self, method: &str, params: Value) -> Result<Value, CliError> {
        self.http_rpc_call_with_timeout(method, params, self.timeout)
            .await
    }

    async fn http_rpc_call_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CliError> {
        let api = self.api_client_with_timeout(timeout)?;
        let bearer = self.http_bearer().await?;
        self.client_call_with_timeout(timeout, method, api.rpc_bearer(&bearer, method, params))
            .await
    }

    /// Like [`Self::http_rpc_call`], but if the server asks for step-up and we are using a
    /// saved interactive session, prompt for TOTP once and retry.
    pub async fn http_rpc_mutating(&self, method: &str, params: Value) -> Result<Value, CliError> {
        self.http_rpc_mutating_with_timeout(method, params, self.timeout)
            .await
    }

    /// Mutating JSON-RPC call with a minimum timeout (for helper-driven operations).
    pub async fn http_rpc_mutating_with_timeout(
        &self,
        method: &str,
        params: Value,
        floor: Duration,
    ) -> Result<Value, CliError> {
        let timeout = self.mutation_timeout(floor);
        let first = self
            .http_rpc_call_with_timeout(method, params.clone(), timeout)
            .await;
        let needs_step_up = matches!(
            &first,
            Err(CliError { message, .. }) if message.contains("TOTP (step-up)")
        );
        if !needs_step_up || self.token.is_some() || std::env::var("TRIHELM_TOKEN").is_ok() {
            return first;
        }
        let session = self.restore_session().await?;
        let code = self.read_step_up_code(method)?;
        self.client_call_with_timeout(
            timeout,
            "подтверждение TOTP (step-up)",
            session.step_up(MfaMethod::Totp, &code),
        )
        .await?;
        self.http_rpc_call_with_timeout(method, params, timeout)
            .await
    }

    pub fn store(&self) -> Arc<dyn TokenStore> {
        #[cfg(windows)]
        {
            default_store(&self.config_dir)
        }
        #[cfg(not(windows))]
        {
            Arc::new(CliFileStore {
                config_dir: self.config_dir.clone(),
                legacy: FileStore::new(self.config_dir.join("tokens.json")),
            })
        }
    }

    pub fn profile_config(&self) -> Result<ProfileConfig, CliError> {
        let config = Config::load(&self.config_dir)?;
        config.profile(&self.profile).cloned().ok_or_else(|| {
            CliError::config(format!(
                "профиль «{}» не найден в конфигурации; выполните trihelmctl login",
                self.profile
            ))
        })
    }

    pub async fn client_call<T, F>(&self, context: &str, future: F) -> Result<T, CliError>
    where
        F: Future<Output = Result<T, ClientError>>,
    {
        self.client_call_with_timeout(self.timeout, context, future)
            .await
    }

    pub async fn client_call_with_timeout<T, F>(
        &self,
        timeout: Duration,
        context: &str,
        future: F,
    ) -> Result<T, CliError>
    where
        F: Future<Output = Result<T, ClientError>>,
    {
        match tokio::time::timeout(timeout, future).await {
            Err(_) => Err(CliError::api(format!(
                "Таймаут: {context} ({} с)",
                timeout.as_secs()
            ))),
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) => Err(CliError::from_client(context, err)),
        }
    }

    /// Effective timeout for a mutating operation: `--timeout` wins when larger than the
    /// operation's safety floor; smaller values still honor the floor.
    pub fn mutation_timeout(&self, floor: Duration) -> Duration {
        self.timeout.max(floor)
    }

    pub async fn restore_session(&self) -> Result<Arc<Session>, CliError> {
        let profile = self.profile_config()?;
        let store = self.store();
        let api = Arc::new(
            ApiClient::new_with_timeout(&profile.base_url, &profile.pin, self.timeout)
                .map_err(|e| CliError::from_client("создание HTTPS-клиента", e))?,
        );
        let restored = self
            .client_call(
                "восстановление сессии",
                Session::restore_with_api(api, &self.profile, store),
            )
            .await?;
        restored.ok_or_else(|| {
            CliError::api(format!(
                "сессия не найдена для профиля «{}»; выполните trihelmctl login",
                self.profile
            ))
        })
    }

    pub async fn connect_rpc(&self, session: Arc<Session>) -> Result<RpcClient, CliError> {
        match tokio::time::timeout(self.timeout, RpcClient::connect(session)).await {
            Err(_) => Err(CliError::api(format!(
                "Таймаут подключения WebSocket ({} с)",
                self.timeout.as_secs()
            ))),
            Ok(Ok(rpc)) => Ok(rpc),
            Ok(Err(err)) => Err(CliError::from_client("подключение WebSocket", err)),
        }
    }

    /// Restore the session, connect to the control WebSocket, execute one RPC and close.
    pub async fn call_rpc(&self, method: &str, params: Value) -> Result<Value, CliError> {
        let session = self.restore_session().await?;
        let rpc = self.connect_rpc(session).await?;
        let result = rpc_call(&rpc, method, params, self.timeout).await;
        rpc.shutdown().await;
        result
    }

    /// Like [`CommandContext::call_rpc`] for mutating methods. On RPC code 1003
    /// (`ERR_STEP_UP_REQUIRED`) it obtains one TOTP code, performs `auth/step-up` once,
    /// retries the RPC once, and returns a clear error if step-up still does not help.
    pub async fn call_rpc_mutating(
        &self,
        method: &str,
        params: Value,
        timeout_floor: Duration,
    ) -> Result<Value, CliError> {
        let timeout = self.mutation_timeout(timeout_floor);
        let session = self.restore_session().await?;
        let rpc = self.connect_rpc(session.clone()).await?;
        let result = self
            .exchange_mutating(&rpc, &session, method, params, timeout)
            .await;
        rpc.shutdown().await;
        result
    }

    async fn exchange_mutating(
        &self,
        rpc: &RpcClient,
        session: &Arc<Session>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CliError> {
        let first = rpc_attempt(rpc, method, params.clone(), timeout).await;
        let requires_step_up = matches!(
            &first,
            Err(RpcAttemptError::Client(err)) if err.is_step_up_required()
        );
        if !requires_step_up {
            return first.map_err(|err| rpc_attempt_error(method, timeout, err));
        }

        let code = self.read_step_up_code(method)?;
        let step_up = {
            let step = self
                .client_call(
                    "подтверждение TOTP (step-up)",
                    session.step_up(MfaMethod::Totp, &code),
                )
                .await;
            drop(code);
            step
        };
        step_up?;

        let second = rpc_attempt(rpc, method, params, timeout).await;
        match second {
            Err(RpcAttemptError::Client(err)) if err.is_step_up_required() => {
                Err(CliError::api(format!(
                    "Требуется подтверждение TOTP (step-up) для {method} (код RPC {ERR_STEP_UP_REQUIRED}) сохраняется после ввода кода; повторите команду с новым кодом"
                )))
            }
            other => other.map_err(|err| rpc_attempt_error(method, timeout, err)),
        }
    }

    pub(crate) fn read_step_up_code(&self, method: &str) -> Result<String, CliError> {
        if self.step_up_stdin {
            let stdin = std::io::stdin();
            return read_step_up_code_line(&mut stdin.lock(), "stdin (--step-up-stdin)");
        }
        if std::io::stdin().is_terminal() {
            eprint!("Введите код TOTP для подтверждения {method}: ");
            let _ = std::io::stderr().flush();
            let stdin = std::io::stdin();
            return read_step_up_code_line(&mut stdin.lock(), "терминале");
        }
        Err(CliError::api(format!(
            "Требуется подтверждение TOTP (step-up) для {method} (код RPC {ERR_STEP_UP_REQUIRED}): stdin не является терминалом; передайте код TOTP через --step-up-stdin или выполните команду в терминале"
        )))
    }

    /// Require explicit consent for a destructive operation: `--yes` skips the prompt,
    /// otherwise ask on a TTY or fail with a usage error in non-interactive mode.
    pub fn ensure_confirmed(&self, prompt: &str) -> Result<(), CliError> {
        if self.yes {
            return Ok(());
        }
        if !std::io::stdin().is_terminal() {
            return Err(CliError::usage(format!(
                "операция «{prompt}» требует подтверждения; в неинтерактивном режиме добавьте --yes"
            )));
        }
        eprint!("{prompt} [y/N]: ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        let n = std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::io("чтение подтверждения", e))?;
        if n == 0 || !parse_confirmation(&line) {
            return Err(CliError::api(format!("операция отменена: {prompt}")));
        }
        Ok(())
    }

    pub fn emit_json(&self, value: &Value) -> Result<(), CliError> {
        println!("{}", render_json(value));
        Ok(())
    }
}

enum RpcAttemptError {
    Timeout,
    Client(ClientError),
}

async fn rpc_attempt(
    rpc: &RpcClient,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, RpcAttemptError> {
    match tokio::time::timeout(timeout, rpc.request(method, params)).await {
        Err(_) => Err(RpcAttemptError::Timeout),
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(RpcAttemptError::Client(err)),
    }
}

fn rpc_attempt_error(method: &str, timeout: Duration, err: RpcAttemptError) -> CliError {
    match err {
        RpcAttemptError::Timeout => CliError::api(format!(
            "Таймаут запроса {method} ({} с)",
            timeout.as_secs()
        )),
        RpcAttemptError::Client(err) => CliError::from_client(method, err),
    }
}

pub async fn rpc_call(
    rpc: &RpcClient,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, CliError> {
    rpc_attempt(rpc, method, params, timeout)
        .await
        .map_err(|err| rpc_attempt_error(method, timeout, err))
}

/// Parse one stdin/terminal line containing a 6-digit TOTP code. Never echoes the input.
pub fn parse_step_up_code(line: &str) -> Result<String, CliError> {
    let code = line.trim();
    if code.is_empty() {
        return Err(CliError::usage("код TOTP не должен быть пустым"));
    }
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CliError::usage("код TOTP должен состоять из 6 цифр"));
    }
    Ok(code.to_string())
}

pub fn read_step_up_code_line<R: BufRead>(
    reader: &mut R,
    source: &str,
) -> Result<String, CliError> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| CliError::io("чтение кода TOTP", e))?;
    if n == 0 {
        return Err(CliError::usage(format!("ожидается код TOTP в {source}")));
    }
    parse_step_up_code(&line)
}

/// Accept only explicit yes answers: y/yes/д/да (case-insensitive); everything else is no.
pub fn parse_confirmation(input: &str) -> bool {
    matches!(
        input.trim().to_lowercase().as_str(),
        "y" | "yes" | "д" | "да"
    )
}

pub fn emit_text(text: &str) {
    if text.is_empty() {
        return;
    }
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
}
