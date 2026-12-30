//! Authentication service: admin init, password+TOTP/recovery, devices, pairing,
//! refresh rotation, WebSocket tickets, step-up, lockout and rate limiting.

use base64::Engine as _;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;
use trihelm_protocol::{
    API_TOKEN_PREFIX, ApiTokenCreateRequest, ApiTokenCreated, ApiTokenInfo, DeviceInfo, MfaMethod,
    MfaVerifyRequest, PairStartResponse, PasswordVerifyResponse, RecoveryCodesResponse,
    StepUpResponse, TeamCreateRequest, TeamInfo, TeamMembersRequest, TeamNodesRequest,
    TicketPurpose, TokenPair, UserAccountInfo, UserInfo, WsTicketResponse,
};

use crate::config::AuthConfig;
use crate::crypto::{
    MasterKey, TOTP_PERIOD_S, base32_encode, hash_password, normalize_code, otpauth_uri,
    random_bytes, random_token, totp_code, verify_password, verify_totp,
};
use crate::rate_limit::{AuthEndpoint, AuthLimiters};

const USERNAME: &str = "admin";
const RECOVERY_CODE_COUNT: usize = 10;

/// Authentication failures mapped to HTTP statuses and API error codes.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("неверный логин или пароль")]
    InvalidCredentials,
    #[error("слишком много попыток; повторите позже")]
    RateLimited { retry_after_s: u64 },
    #[error("недействительный или просроченный код")]
    InvalidTicket,
    #[error("код уже использован или просрочен")]
    CodeExpired,
    #[error("этот код TOTP уже использован")]
    TotpReplay,
    #[error("требуется повторное подтверждение TOTP")]
    StepUpRequired,
    #[error("панель ещё не инициализирована")]
    NotInitialized,
    #[error("панель уже инициализирована")]
    AlreadyInitialized,
    #[error("не найдено: {0}")]
    NotFound(String),
    #[error("запрещено: {0}")]
    Forbidden(String),
    #[error("некорректные данные: {0}")]
    Validation(String),
    #[error("внутренняя ошибка: {0}")]
    Internal(String),
}

impl AuthError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::RateLimited { .. } => "rate_limited",
            Self::InvalidTicket | Self::CodeExpired | Self::TotpReplay => "invalid_code",
            Self::StepUpRequired => "step_up_required",
            Self::NotInitialized => "not_initialized",
            Self::AlreadyInitialized => "already_initialized",
            Self::NotFound(_) => "not_found",
            Self::Forbidden(_) => "forbidden",
            Self::Validation(_) => "validation_error",
            Self::Internal(_) => "internal_error",
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidCredentials
            | Self::InvalidTicket
            | Self::CodeExpired
            | Self::TotpReplay => 401,
            Self::StepUpRequired | Self::Forbidden(_) => 403,
            Self::RateLimited { .. } => 429,
            Self::NotInitialized => 503,
            Self::AlreadyInitialized => 409,
            Self::NotFound(_) => 404,
            Self::Validation(_) => 400,
            Self::Internal(_) => 500,
        }
    }

    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::RateLimited { retry_after_s } => Some(*retry_after_s),
            _ => None,
        }
    }

    pub fn public_message(&self) -> String {
        match self {
            Self::Internal(_) => "Внутренняя ошибка сервера".into(),
            other => other.to_string(),
        }
    }
}

impl From<sqlx::Error> for AuthError {
    fn from(e: sqlx::Error) -> Self {
        Self::Internal(format!("database: {e}"))
    }
}

/// Permissions granted by an RBAC role. `owner`/`admin` get `*` at the RPC layer, but
/// owner-only endpoints still check the `owner` role explicitly.
pub fn role_permissions(role: &str) -> Vec<&'static str> {
    match role {
        "owner" | "admin" => vec!["*"],
        "operator" => vec![
            "read",
            "monitor.control",
            "services.control",
            "docker.control",
            "terminal.open",
            "fs.control",
            "firewall.control",
            "packages.control",
            "fleet",
        ],
        _ => vec!["read"],
    }
}

/// Authenticated caller context resolved from an access token.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user_id: i64,
    pub user: UserInfo,
    pub auth_source: String,
    pub device_id: String,
    pub device_name: String,
    pub auth_time: u64,
    pub elevated_until: u64,
    pub session_hmac: String,
}

impl AuthContext {
    pub fn elevated(&self, now_ms: u64) -> bool {
        self.elevated_until > now_ms
    }
}

/// Result of `init_admin`; secrets are shown exactly once.
#[derive(Debug, Clone)]
pub struct InitResult {
    pub username: String,
    pub totp_secret_base32: String,
    pub otpauth_uri: String,
    pub recovery_codes: Vec<String>,
}

/// Result of consuming a WebSocket ticket.
#[derive(Debug, Clone)]
pub struct WsTicket {
    pub device_id: String,
    pub session_id: Option<String>,
    pub purpose: TicketPurpose,
    pub user: UserInfo,
    pub auth_time: u64,
    pub elevated_until: u64,
}

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub struct AuthService {
    pool: SqlitePool,
    master: Arc<MasterKey>,
    config: AuthConfig,
    argon_sem: Arc<Semaphore>,
    limiters: AuthLimiters,
    clock: Clock,
    dummy_hash: Mutex<Option<String>>,
}

/// Project selector in a token scope: `*` or a compose project name (`[A-Za-z0-9][A-Za-z0-9_.-]{0,62}`).
fn valid_project_scope(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if pattern.is_empty() || pattern.len() > 63 {
        return false;
    }
    let mut chars = pattern.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

impl AuthService {
    pub fn new(pool: SqlitePool, master: Arc<MasterKey>, config: AuthConfig) -> Self {
        Self::with_clock(pool, master, config, Arc::new(trihelm_protocol::now_ms))
    }

    pub fn with_clock(
        pool: SqlitePool,
        master: Arc<MasterKey>,
        config: AuthConfig,
        clock: Clock,
    ) -> Self {
        let limiters = AuthLimiters::new(config.auth_burst, config.auth_rate_per_min);
        Self {
            pool,
            master,
            config,
            argon_sem: Arc::new(Semaphore::new(3)),
            limiters,
            clock,
            dummy_hash: Mutex::new(None),
        }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    fn now_s(&self) -> u64 {
        self.now() / 1000
    }

    fn check_limiter(&self, endpoint: AuthEndpoint, ip: Option<IpAddr>) -> Result<(), AuthError> {
        if self.limiters.try_acquire(endpoint, ip) {
            Ok(())
        } else {
            Err(AuthError::RateLimited { retry_after_s: 1 })
        }
    }

    /// Create the single owner account. Fails if already initialized.
    pub async fn init_admin(&self, password: &str) -> Result<InitResult, AuthError> {
        self.validate_password(password)?;
        let existing: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?;
        if existing.0 > 0 {
            return Err(AuthError::AlreadyInitialized);
        }
        let (m, t, p) = (
            self.config.argon2_m_cost_kib,
            self.config.argon2_t_cost,
            self.config.argon2_p_cost,
        );
        let pw = password.to_string();
        let password_hash = tokio::task::spawn_blocking(move || hash_password(&pw, m, t, p))
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?
            .map_err(AuthError::Internal)?;
        let totp_secret = random_bytes(20);
        let totp_secret_enc = self.master.seal(&totp_secret);
        let (codes, hashes) = self.generate_recovery_codes();
        let now = self.now();

        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO users (id, username, role, password_hash, totp_secret_enc, totp_last_step, created_at) \
             VALUES (1, ?, 'owner', ?, ?, 0, ?)",
        )
        .bind(USERNAME)
        .bind(&password_hash)
        .bind(&totp_secret_enc)
        .bind(now as i64)
        .execute(&mut *tx)
        .await?;
        for h in &hashes {
            sqlx::query("INSERT INTO recovery_codes (code_hmac) VALUES (?)")
                .bind(h)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;

        Ok(InitResult {
            username: USERNAME.into(),
            totp_secret_base32: base32_encode(&totp_secret),
            otpauth_uri: otpauth_uri(&totp_secret, USERNAME, "Trihelm"),
            recovery_codes: codes,
        })
    }

    pub async fn is_initialized(&self) -> Result<bool, AuthError> {
        let n: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?;
        Ok(n.0 > 0)
    }

    fn validate_password(&self, password: &str) -> Result<(), AuthError> {
        if password.chars().count() < self.config.min_password_len {
            return Err(AuthError::Validation(format!(
                "пароль должен быть не короче {} символов",
                self.config.min_password_len
            )));
        }
        Ok(())
    }

    fn generate_recovery_codes(&self) -> (Vec<String>, Vec<String>) {
        let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        for _ in 0..RECOVERY_CODE_COUNT {
            let raw = base32_encode(&random_bytes(10)); // 16 chars
            let formatted = format!(
                "{}-{}-{}-{}",
                &raw[0..4],
                &raw[4..8],
                &raw[8..12],
                &raw[12..16]
            );
            let h = self
                .master
                .hash_secret("recovery", &normalize_code(&formatted));
            codes.push(formatted);
            hashes.push(h);
        }
        (codes, hashes)
    }

    async fn get_user_row(&self) -> Result<Option<UserRow>, AuthError> {
        self.get_user_row_by_id(1).await
    }

    async fn get_user_row_by_id(&self, id: i64) -> Result<Option<UserRow>, AuthError> {
        let row = sqlx::query_as::<_, UserRow>(
            "SELECT id, username, role, password_hash, totp_secret_enc, totp_last_step, auth_source FROM users WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    async fn get_local_user_by_name(&self, username: &str) -> Result<Option<UserRow>, AuthError> {
        let row = sqlx::query_as::<_, UserRow>(
            "SELECT id, username, role, password_hash, totp_secret_enc, totp_last_step, auth_source \
             FROM users WHERE username = ? AND auth_source = 'local'",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    fn ensure_owner_local(&self, ctx: &AuthContext) -> Result<(), AuthError> {
        if ctx.user_id == 1 && ctx.auth_source == "local" {
            Ok(())
        } else {
            Err(AuthError::Forbidden(
                "действие доступно только локальному владельцу".into(),
            ))
        }
    }

    async fn dummy_verify(&self, password: &str) -> bool {
        let hash = {
            let mut guard = self.dummy_hash.lock();
            if guard.is_none() {
                let m = self.config.argon2_m_cost_kib.min(4096);
                *guard = hash_password("panel-dummy-password", m, 1, 1).ok();
            }
            guard.clone().unwrap_or_default()
        };
        let pw = password.to_string();
        tokio::task::spawn_blocking(move || verify_password(&pw, &hash))
            .await
            .unwrap_or(false)
    }

    async fn check_lockout(&self, username: &str) -> Result<(), AuthError> {
        let row = sqlx::query_as::<_, (i64, i64)>(
            "SELECT failures, locked_until FROM account_lockout WHERE username = ?",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        if let Some((_, locked_until)) = row {
            let now = self.now() as i64;
            if locked_until > now {
                let retry = ((locked_until - now) as u64).div_ceil(1000).max(1);
                return Err(AuthError::RateLimited {
                    retry_after_s: retry,
                });
            }
        }
        Ok(())
    }

    async fn record_failure(&self, username: &str) -> Result<(), AuthError> {
        let now = self.now();
        // Atomic increment: concurrent failures never lose an update.
        let (failures,): (i64,) = sqlx::query_as(
            "INSERT INTO account_lockout (username, failures, locked_until, last_failure_at) VALUES (?, 1, 0, ?) \
             ON CONFLICT(username) DO UPDATE SET failures = account_lockout.failures + 1, last_failure_at = excluded.last_failure_at \
             RETURNING failures",
        )
        .bind(username)
        .bind(now as i64)
        .fetch_one(&self.pool)
        .await?;
        let delay_ms = lockout_delay_ms(failures, self.config.max_failures_before_lock);
        if delay_ms > 0 {
            let locked_until = (now + delay_ms) as i64;
            sqlx::query(
                "UPDATE account_lockout SET locked_until = MAX(locked_until, ?) WHERE username = ?",
            )
            .bind(locked_until)
            .bind(username)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    async fn reset_failures(&self, username: &str) -> Result<(), AuthError> {
        sqlx::query("DELETE FROM account_lockout WHERE username = ?")
            .bind(username)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Step 1 of login: verify password and issue a short-lived MFA ticket.
    pub async fn verify_password(
        &self,
        username: Option<&str>,
        password: &str,
    ) -> Result<PasswordVerifyResponse, AuthError> {
        self.verify_password_from(None, username, password).await
    }

    pub async fn verify_password_from(
        &self,
        client_ip: Option<IpAddr>,
        username: Option<&str>,
        password: &str,
    ) -> Result<PasswordVerifyResponse, AuthError> {
        self.check_limiter(AuthEndpoint::PasswordVerify, client_ip)?;
        let username = username.unwrap_or(USERNAME);
        let Some(user) = self.get_local_user_by_name(username).await? else {
            let _ = self.dummy_verify(password).await;
            return Err(AuthError::InvalidCredentials);
        };
        if user.password_hash.is_empty() {
            let _ = self.dummy_verify(password).await;
            return Err(AuthError::InvalidCredentials);
        }
        self.check_lockout(username).await?;

        let permit = self
            .argon_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        // Re-check after waiting for the hashing slot: a concurrent burst may have locked the account.
        self.check_lockout(username).await?;
        let pw = password.to_string();
        let stored = user.password_hash.clone();
        let ok = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_password(&pw, &stored)
        })
        .await
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        if !ok {
            self.record_failure(username).await?;
            return Err(AuthError::InvalidCredentials);
        }
        self.reset_failures(username).await?;

        let ticket = random_token(32);
        let now = self.now();
        let expires_at = now + self.config.mfa_ticket_ttl_s * 1000;
        sqlx::query(
            "INSERT INTO mfa_tickets (ticket_hmac, created_at, expires_at) VALUES (?, ?, ?)",
        )
        .bind(self.master.hash_secret("mfa_ticket", &ticket))
        .bind(now as i64)
        .bind(expires_at as i64)
        .execute(&self.pool)
        .await?;
        Ok(PasswordVerifyResponse {
            mfa_ticket: ticket,
            methods: vec!["totp".into(), "recovery".into()],
            expires_in: self.config.mfa_ticket_ttl_s,
        })
    }

    /// Step 2 of login: verify TOTP or recovery code and issue device + token pair.
    pub async fn verify_mfa(&self, req: &MfaVerifyRequest) -> Result<TokenPair, AuthError> {
        self.verify_mfa_from(None, req).await
    }

    pub async fn verify_mfa_from(
        &self,
        client_ip: Option<IpAddr>,
        req: &MfaVerifyRequest,
    ) -> Result<TokenPair, AuthError> {
        self.check_limiter(AuthEndpoint::MfaVerify, client_ip)?;
        let now = self.now();
        let ticket_hmac = self.master.hash_secret("mfa_ticket", &req.mfa_ticket);
        let row = sqlx::query_as::<_, TicketRow>(
            "SELECT ticket_hmac, expires_at, attempts, used_at FROM mfa_tickets WHERE ticket_hmac = ?",
        )
        .bind(&ticket_hmac)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::InvalidTicket)?;
        if row.used_at.is_some() || row.expires_at <= now as i64 {
            return Err(AuthError::InvalidTicket);
        }
        if row.attempts >= self.config.max_verify_attempts as i64 {
            return Err(AuthError::RateLimited { retry_after_s: 30 });
        }
        let user = self
            .get_user_row()
            .await?
            .ok_or(AuthError::NotInitialized)?;

        let verified = match self
            .verify_second_factor(&user, req.method, &req.code, now)
            .await
        {
            Ok(()) => true,
            Err(AuthError::TotpReplay) => {
                self.bump_mfa_attempts(&ticket_hmac).await?;
                return Err(AuthError::TotpReplay);
            }
            Err(_) => false,
        };
        if !verified {
            self.bump_mfa_attempts(&ticket_hmac).await?;
            return Err(AuthError::InvalidTicket);
        }

        // Consume the ticket atomically.
        let consumed = sqlx::query(
            "UPDATE mfa_tickets SET used_at = ? WHERE ticket_hmac = ? AND used_at IS NULL",
        )
        .bind(now as i64)
        .bind(&ticket_hmac)
        .execute(&self.pool)
        .await?;
        if consumed.rows_affected() != 1 {
            return Err(AuthError::InvalidTicket);
        }
        let device_name = sanitize_device_name(&req.device_name);
        self.issue_new_device(&device_name, now).await
    }

    async fn bump_mfa_attempts(&self, ticket_hmac: &str) -> Result<(), AuthError> {
        sqlx::query("UPDATE mfa_tickets SET attempts = attempts + 1 WHERE ticket_hmac = ?")
            .bind(ticket_hmac)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Verify TOTP or a recovery code and update anti-replay state.
    async fn verify_second_factor(
        &self,
        user: &UserRow,
        method: MfaMethod,
        code: &str,
        now: u64,
    ) -> Result<(), AuthError> {
        match method {
            MfaMethod::Totp => {
                if user.auth_source != "local" || user.totp_secret_enc.is_empty() {
                    return Err(AuthError::InvalidTicket);
                }
                let secret = self
                    .master
                    .open(&user.totp_secret_enc)
                    .map_err(AuthError::Internal)?;
                let Some(step) = verify_totp(&secret, code, now / 1000) else {
                    return Err(AuthError::InvalidTicket);
                };
                if step as i64 <= user.totp_last_step {
                    return Err(AuthError::TotpReplay);
                }
                let res = sqlx::query(
                    "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
                )
                .bind(step as i64)
                .bind(user.id)
                .bind(step as i64)
                .execute(&self.pool)
                .await?;
                if res.rows_affected() != 1 {
                    return Err(AuthError::TotpReplay);
                }
                Ok(())
            }
            MfaMethod::Recovery => {
                if user.auth_source != "local" || user.id != 1 {
                    return Err(AuthError::InvalidTicket);
                }
                let normalized = normalize_code(code);
                if normalized.is_empty() {
                    return Err(AuthError::InvalidTicket);
                }
                let h = self.master.hash_secret("recovery", &normalized);
                let res = sqlx::query(
                    "UPDATE recovery_codes SET used_at = ? WHERE code_hmac = ? AND used_at IS NULL",
                )
                .bind(now as i64)
                .bind(&h)
                .execute(&self.pool)
                .await?;
                if res.rows_affected() != 1 {
                    return Err(AuthError::InvalidTicket);
                }
                Ok(())
            }
        }
    }

    async fn issue_new_device(&self, device_name: &str, now: u64) -> Result<TokenPair, AuthError> {
        self.issue_new_device_for(1, device_name, now, 0).await
    }

    async fn issue_new_device_for(
        &self,
        user_id: i64,
        device_name: &str,
        now: u64,
        elevated_until: u64,
    ) -> Result<TokenPair, AuthError> {
        // Pairing must never create an owner device before `init` created the owner.
        if !self.is_initialized().await? {
            return Err(AuthError::NotInitialized);
        }
        let user = self
            .get_user_row_by_id(user_id)
            .await?
            .ok_or(AuthError::InvalidTicket)?;
        let device_id = uuid::Uuid::new_v4().to_string();
        let refresh_token = random_token(32);
        let refresh_hmac = self.master.hash_secret("refresh", &refresh_token);
        let refresh_expires_at = now + self.config.refresh_ttl_s * 1000;

        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO devices (id, name, refresh_hmac, prev_refresh_hmac, created_at, last_seen_at, refresh_expires_at, auth_time, elevated_until, user_id) \
             VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&device_id)
        .bind(device_name)
        .bind(&refresh_hmac)
        .bind(now as i64)
        .bind(now as i64)
        .bind(refresh_expires_at as i64)
        .bind(now as i64)
        .bind(elevated_until as i64)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
        let access_token = random_token(32);
        let access_hmac = self.master.hash_secret("access", &access_token);
        let access_expires_at = now + self.config.access_ttl_s * 1000;
        sqlx::query("INSERT INTO sessions (token_hmac, device_id, created_at, expires_at) VALUES (?, ?, ?, ?)")
            .bind(&access_hmac)
            .bind(&device_id)
            .bind(now as i64)
            .bind(access_expires_at as i64)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok(TokenPair {
            access_token,
            refresh_token,
            access_expires_in: self.config.access_ttl_s,
            refresh_expires_in: self.config.refresh_ttl_s,
            device: DeviceInfo {
                id: device_id,
                name: device_name.to_string(),
                created_at: now,
                last_seen_at: now,
                current: true,
            },
            user: UserInfo {
                username: user.username,
                role: user.role,
            },
        })
    }

    /// Rotate refresh token; reuse of a previous token revokes the whole device.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenPair, AuthError> {
        self.refresh_from(None, refresh_token).await
    }

    pub async fn refresh_from(
        &self,
        client_ip: Option<IpAddr>,
        refresh_token: &str,
    ) -> Result<TokenPair, AuthError> {
        self.check_limiter(AuthEndpoint::Refresh, client_ip)?;
        let now = self.now();
        let h = self.master.hash_secret("refresh", refresh_token);

        // First: current token match.
        let device = sqlx::query_as::<_, DeviceRow>(
            "SELECT d.id, d.name, d.refresh_hmac, d.prev_refresh_hmac, d.created_at, d.last_seen_at, d.refresh_expires_at, d.auth_time, d.elevated_until, d.revoked_at, u.id AS user_id, u.username, u.role \
             FROM devices d JOIN users u ON u.id = d.user_id WHERE d.refresh_hmac = ?",
        )
        .bind(&h)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(dev) = device {
            if dev.revoked_at.is_some() || dev.refresh_expires_at <= now as i64 {
                return Err(AuthError::InvalidCredentials);
            }
            let new_refresh = random_token(32);
            let new_hmac = self.master.hash_secret("refresh", &new_refresh);
            let expires_at = now + self.config.refresh_ttl_s * 1000;
            let access_token = random_token(32);
            let access_hmac = self.master.hash_secret("access", &access_token);
            let access_expires_at = now + self.config.access_ttl_s * 1000;

            let mut tx = self.pool.begin().await?;
            sqlx::query("INSERT OR IGNORE INTO refresh_history (token_hmac, device_id, used_at) VALUES (?, ?, ?)")
                .bind(&h)
                .bind(&dev.id)
                .bind(now as i64)
                .execute(&mut *tx)
                .await?;
            let upd = sqlx::query(
                "UPDATE devices SET prev_refresh_hmac = refresh_hmac, refresh_hmac = ?, last_seen_at = ?, refresh_expires_at = ? \
                 WHERE id = ? AND revoked_at IS NULL AND refresh_hmac = ?",
            )
            .bind(&new_hmac)
            .bind(now as i64)
            .bind(expires_at as i64)
            .bind(&dev.id)
            .bind(&h)
            .execute(&mut *tx)
            .await?;
            if upd.rows_affected() != 1 {
                // Another concurrent refresh already rotated this token: treat the
                // lost update as token reuse and revoke the family in this transaction.
                Self::revoke_device_tx(&mut tx, &dev.id, now).await?;
                tx.commit().await?;
                return Err(AuthError::InvalidCredentials);
            }
            sqlx::query("INSERT INTO sessions (token_hmac, device_id, created_at, expires_at) VALUES (?, ?, ?, ?)")
                .bind(&access_hmac)
                .bind(&dev.id)
                .bind(now as i64)
                .bind(access_expires_at as i64)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;

            return Ok(TokenPair {
                access_token,
                refresh_token: new_refresh,
                access_expires_in: self.config.access_ttl_s,
                refresh_expires_in: self.config.refresh_ttl_s,
                device: DeviceInfo {
                    id: dev.id,
                    name: dev.name,
                    created_at: dev.created_at.max(0) as u64,
                    last_seen_at: now,
                    current: true,
                },
                user: UserInfo {
                    username: dev.username,
                    role: dev.role,
                },
            });
        }

        // Second: reuse of the previous token revokes the device family.
        let reused =
            sqlx::query_as::<_, (String,)>("SELECT id FROM devices WHERE prev_refresh_hmac = ?")
                .bind(&h)
                .fetch_optional(&self.pool)
                .await?;
        if let Some((device_id,)) = reused {
            self.revoke_device_internal(&device_id, now).await?;
            return Err(AuthError::InvalidCredentials);
        }
        // Any older consumed token of the device family also counts as reuse.
        let history = sqlx::query_as::<_, (String,)>(
            "SELECT device_id FROM refresh_history WHERE token_hmac = ?",
        )
        .bind(&h)
        .fetch_optional(&self.pool)
        .await?;
        if let Some((device_id,)) = history {
            self.revoke_device_internal(&device_id, now).await?;
            return Err(AuthError::InvalidCredentials);
        }
        Err(AuthError::InvalidCredentials)
    }

    /// Resolve an access token to an authenticated context.
    pub async fn authenticate(&self, access_token: &str) -> Result<AuthContext, AuthError> {
        let now = self.now();
        let h = self.master.hash_secret("access", access_token);
        let row = sqlx::query_as::<_, SessionRow>(
            "SELECT s.token_hmac, s.device_id, s.expires_at, s.revoked_at, d.name AS device_name, d.auth_time, d.elevated_until, d.revoked_at AS device_revoked_at, u.id AS user_id, u.username, u.role, u.auth_source \
             FROM sessions s JOIN devices d ON d.id = s.device_id JOIN users u ON u.id = d.user_id WHERE s.token_hmac = ?",
        )
        .bind(&h)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::InvalidTicket)?;
        if row.revoked_at.is_some()
            || row.device_revoked_at.is_some()
            || row.expires_at <= now as i64
        {
            return Err(AuthError::InvalidTicket);
        }
        Ok(AuthContext {
            user_id: row.user_id,
            user: UserInfo {
                username: row.username,
                role: row.role,
            },
            auth_source: row.auth_source,
            device_id: row.device_id,
            device_name: row.device_name,
            auth_time: row.auth_time.max(0) as u64,
            elevated_until: row.elevated_until.max(0) as u64,
            session_hmac: row.token_hmac,
        })
    }

    /// Logout: revoke the whole device (refresh + all sessions). Returns the device id.
    pub async fn logout(&self, access_token: &str) -> Result<String, AuthError> {
        let ctx = self.authenticate(access_token).await?;
        self.revoke_device_internal(&ctx.device_id, self.now())
            .await?;
        Ok(ctx.device_id)
    }

    /// Create a one-time pairing code for a user (TTL 5 min, single use).
    pub async fn pair_start_for_user(
        &self,
        user_id: i64,
        _actor: &str,
    ) -> Result<PairStartResponse, AuthError> {
        let raw = base32_encode(&random_bytes(10));
        let code = format!(
            "{}-{}-{}-{}",
            &raw[0..4],
            &raw[4..8],
            &raw[8..12],
            &raw[12..16]
        );
        let now = self.now();
        let expires_at = now + self.config.pairing_ttl_s * 1000;
        sqlx::query(
            "INSERT INTO pairing_codes (code_hmac, created_at, expires_at, user_id) VALUES (?, ?, ?, ?)",
        )
        .bind(self.master.hash_secret("pair", &normalize_code(&code)))
        .bind(now as i64)
        .bind(expires_at as i64)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(PairStartResponse {
            code,
            expires_in: self.config.pairing_ttl_s,
        })
    }

    /// Owner convenience wrapper used by local CLI helpers and tests.
    pub async fn pair_start(&self, actor: &str) -> Result<PairStartResponse, AuthError> {
        self.pair_start_for_user(1, actor).await
    }

    /// Exchange a pairing code for a new trusted device.
    pub async fn pair_complete(
        &self,
        code: &str,
        device_name: &str,
    ) -> Result<TokenPair, AuthError> {
        self.pair_complete_from(None, code, device_name).await
    }

    pub async fn pair_complete_from(
        &self,
        client_ip: Option<IpAddr>,
        code: &str,
        device_name: &str,
    ) -> Result<TokenPair, AuthError> {
        if !self.is_initialized().await? {
            return Err(AuthError::NotInitialized);
        }
        self.check_limiter(AuthEndpoint::PairComplete, client_ip)?;
        let now = self.now();
        let h = self.master.hash_secret("pair", &normalize_code(code));
        // Wrong guesses do not identify a code row, so brute-force protection lives
        // in the per-IP/global pair limiter; a matching row is checked for TTL/use.
        let row = sqlx::query_as::<_, (i64, Option<i64>, i64)>(
            "SELECT expires_at, used_at, user_id FROM pairing_codes WHERE code_hmac = ?",
        )
        .bind(&h)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::InvalidTicket)?;
        if row.1.is_some() || row.0 <= now as i64 {
            return Err(AuthError::CodeExpired);
        }
        // Check whether the code is correct is implicit (hash match); mark used atomically.
        let consumed = sqlx::query(
            "UPDATE pairing_codes SET used_at = ? WHERE code_hmac = ? AND used_at IS NULL AND expires_at > ?",
        )
        .bind(now as i64)
        .bind(&h)
        .bind(now as i64)
        .execute(&self.pool)
        .await?;
        if consumed.rows_affected() != 1 {
            return Err(AuthError::CodeExpired);
        }
        self.issue_new_device_for(row.2, &sanitize_device_name(device_name), now, 0)
            .await
    }

    /// Issue a one-time WebSocket ticket bound to a purpose and optional session id.
    pub async fn issue_ws_ticket(
        &self,
        ctx: &AuthContext,
        purpose: TicketPurpose,
        session_id: Option<&str>,
    ) -> Result<WsTicketResponse, AuthError> {
        if purpose == TicketPurpose::Terminal && session_id.is_none() {
            return Err(AuthError::Validation(
                "для терминала нужен session_id".into(),
            ));
        }
        let ticket = random_token(32);
        let now = self.now();
        let expires_at = now + self.config.ws_ticket_ttl_s * 1000;
        sqlx::query("INSERT INTO ws_tickets (ticket_hmac, purpose, session_id, device_id, expires_at) VALUES (?, ?, ?, ?, ?)")
            .bind(self.master.hash_secret("ws_ticket", &ticket))
            .bind(purpose.as_str())
            .bind(session_id)
            .bind(&ctx.device_id)
            .bind(expires_at as i64)
            .execute(&self.pool)
            .await?;
        Ok(WsTicketResponse {
            ticket,
            expires_in: self.config.ws_ticket_ttl_s,
        })
    }

    /// Consume a WebSocket ticket (single use, TTL, purpose and session checks).
    pub async fn consume_ws_ticket(
        &self,
        ticket: &str,
        purpose: TicketPurpose,
        session_id: Option<&str>,
    ) -> Result<WsTicket, AuthError> {
        let now = self.now();
        let h = self.master.hash_secret("ws_ticket", ticket);
        let row = sqlx::query_as::<_, WsTicketRow>(
            "SELECT purpose, session_id, device_id, expires_at, used_at FROM ws_tickets WHERE ticket_hmac = ?",
        )
        .bind(&h)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::InvalidTicket)?;
        if row.used_at.is_some() || row.expires_at <= now as i64 || row.purpose != purpose.as_str()
        {
            return Err(AuthError::InvalidTicket);
        }
        if purpose == TicketPurpose::Terminal && row.session_id.as_deref() != session_id {
            return Err(AuthError::InvalidTicket);
        }
        let consumed = sqlx::query(
            "UPDATE ws_tickets SET used_at = ? WHERE ticket_hmac = ? AND used_at IS NULL",
        )
        .bind(now as i64)
        .bind(&h)
        .execute(&self.pool)
        .await?;
        if consumed.rows_affected() != 1 {
            return Err(AuthError::InvalidTicket);
        }
        let dev = sqlx::query_as::<_, (i64, i64, Option<i64>, String, String)>(
            "SELECT d.auth_time, d.elevated_until, d.revoked_at, u.username, u.role \
             FROM devices d JOIN users u ON u.id = d.user_id WHERE d.id = ?",
        )
        .bind(&row.device_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::InvalidTicket)?;
        if dev.2.is_some() {
            return Err(AuthError::InvalidTicket);
        }
        Ok(WsTicket {
            device_id: row.device_id,
            session_id: row.session_id,
            purpose,
            user: UserInfo {
                username: dev.3,
                role: dev.4,
            },
            auth_time: dev.0.max(0) as u64,
            elevated_until: dev.1.max(0) as u64,
        })
    }

    /// Re-verify TOTP or a recovery code and extend elevation for the device.
    pub async fn step_up(
        &self,
        ctx: &AuthContext,
        method: MfaMethod,
        code: &str,
    ) -> Result<StepUpResponse, AuthError> {
        self.step_up_from(None, ctx, method, code).await
    }

    pub async fn step_up_from(
        &self,
        client_ip: Option<IpAddr>,
        ctx: &AuthContext,
        method: MfaMethod,
        code: &str,
    ) -> Result<StepUpResponse, AuthError> {
        if ctx.auth_source != "local" {
            return Err(AuthError::Forbidden(
                "для OIDC-пользователей step-up выполняется входом через провайдера".into(),
            ));
        }
        self.check_limiter(AuthEndpoint::StepUp, client_ip)?;
        self.check_lockout(USERNAME).await?;
        let now = self.now();
        let user = self
            .get_user_row()
            .await?
            .ok_or(AuthError::NotInitialized)?;
        if let Err(e) = self.verify_second_factor(&user, method, code, now).await {
            self.record_failure(USERNAME).await?;
            return Err(e);
        }
        self.reset_failures(USERNAME).await?;
        let elevated_until = now + self.config.step_up_ttl_s * 1000;
        sqlx::query("UPDATE devices SET elevated_until = ? WHERE id = ?")
            .bind(elevated_until as i64)
            .bind(&ctx.device_id)
            .execute(&self.pool)
            .await?;
        Ok(StepUpResponse { elevated_until })
    }

    /// Whether the device is still active (used by long-lived WebSocket loops).
    pub async fn device_active(&self, device_id: &str) -> bool {
        let row =
            sqlx::query_as::<_, (Option<i64>,)>("SELECT revoked_at FROM devices WHERE id = ?")
                .bind(device_id)
                .fetch_optional(&self.pool)
                .await;
        matches!(row, Ok(Some((None,))))
    }

    /// Current elevation deadline for a device (0 if none/revoked).
    pub async fn device_elevation(&self, device_id: &str) -> u64 {
        let row = sqlx::query_as::<_, (i64, Option<i64>)>(
            "SELECT elevated_until, revoked_at FROM devices WHERE id = ?",
        )
        .bind(device_id)
        .fetch_optional(&self.pool)
        .await;
        match row {
            Ok(Some((until, None))) => until.max(0) as u64,
            _ => 0,
        }
    }

    pub async fn list_devices(
        &self,
        current_device_id: &str,
    ) -> Result<Vec<DeviceInfo>, AuthError> {
        let rows = sqlx::query_as::<_, (String, String, i64, i64)>(
            "SELECT id, name, created_at, last_seen_at FROM devices WHERE revoked_at IS NULL ORDER BY last_seen_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, name, created_at, last_seen_at)| DeviceInfo {
                current: id == current_device_id,
                id,
                name,
                created_at: created_at.max(0) as u64,
                last_seen_at: last_seen_at.max(0) as u64,
            })
            .collect())
    }

    /// Revoke a device (and all its sessions). Returns true if a device was revoked.
    pub async fn revoke_device(&self, device_id: &str) -> Result<bool, AuthError> {
        let exists = sqlx::query_as::<_, (String,)>(
            "SELECT id FROM devices WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(device_id)
        .fetch_optional(&self.pool)
        .await?;
        if exists.is_none() {
            return Ok(false);
        }
        self.revoke_device_internal(device_id, self.now()).await?;
        Ok(true)
    }

    async fn revoke_device_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        device_id: &str,
        now: u64,
    ) -> Result<(), AuthError> {
        sqlx::query("UPDATE devices SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?")
            .bind(now as i64)
            .bind(device_id)
            .execute(&mut **tx)
            .await?;
        sqlx::query("UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE device_id = ?")
            .bind(now as i64)
            .bind(device_id)
            .execute(&mut **tx)
            .await?;
        // Outstanding pairing codes and pre-auth MFA tickets must not outlive the
        // device that issued them.
        sqlx::query("UPDATE pairing_codes SET used_at = ? WHERE used_at IS NULL")
            .bind(now as i64)
            .execute(&mut **tx)
            .await?;
        sqlx::query("UPDATE mfa_tickets SET used_at = ? WHERE used_at IS NULL")
            .bind(now as i64)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    async fn revoke_device_internal(&self, device_id: &str, now: u64) -> Result<(), AuthError> {
        let mut tx = self.pool.begin().await?;
        Self::revoke_device_tx(&mut tx, device_id, now).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Change password (verifies the current password) and revoke all other devices.
    pub async fn change_password(
        &self,
        ctx: &AuthContext,
        current_password: &str,
        new_password: &str,
    ) -> Result<Vec<String>, AuthError> {
        self.change_password_from(None, ctx, current_password, new_password)
            .await
    }

    pub async fn change_password_from(
        &self,
        client_ip: Option<IpAddr>,
        ctx: &AuthContext,
        current_password: &str,
        new_password: &str,
    ) -> Result<Vec<String>, AuthError> {
        self.ensure_owner_local(ctx)?;
        self.check_limiter(AuthEndpoint::PasswordChange, client_ip)?;
        self.validate_password(new_password)?;
        let user = self
            .get_user_row()
            .await?
            .ok_or(AuthError::NotInitialized)?;
        self.check_lockout(USERNAME).await?;
        let permit = self
            .argon_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        self.check_lockout(USERNAME).await?;
        let pw = current_password.to_string();
        let stored = user.password_hash.clone();
        let ok = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_password(&pw, &stored)
        })
        .await
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        if !ok {
            self.record_failure(USERNAME).await?;
            return Err(AuthError::InvalidCredentials);
        }
        self.reset_failures(USERNAME).await?;

        let (m, t, p) = (
            self.config.argon2_m_cost_kib,
            self.config.argon2_t_cost,
            self.config.argon2_p_cost,
        );
        let new_pw = new_password.to_string();
        let new_hash = tokio::task::spawn_blocking(move || hash_password(&new_pw, m, t, p))
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?
            .map_err(AuthError::Internal)?;
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET password_hash = ? WHERE id = 1")
            .bind(&new_hash)
            .execute(&mut *tx)
            .await?;
        let others: Vec<(String,)> =
            sqlx::query_as("SELECT id FROM devices WHERE revoked_at IS NULL AND id != ?")
                .bind(&ctx.device_id)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query("UPDATE pairing_codes SET used_at = ? WHERE used_at IS NULL")
            .bind(now as i64)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE mfa_tickets SET used_at = ? WHERE used_at IS NULL")
            .bind(now as i64)
            .execute(&mut *tx)
            .await?;
        let mut revoked = Vec::with_capacity(others.len());
        for (id,) in others {
            sqlx::query("UPDATE devices SET revoked_at = ? WHERE id = ?")
                .bind(now as i64)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE sessions SET revoked_at = ? WHERE device_id = ?")
                .bind(now as i64)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            revoked.push(id);
        }
        tx.commit().await?;
        Ok(revoked)
    }

    /// Regenerate recovery codes; requires fresh step-up.
    pub async fn regenerate_recovery_codes(
        &self,
        ctx: &AuthContext,
    ) -> Result<RecoveryCodesResponse, AuthError> {
        self.ensure_owner_local(ctx)?;
        let now = self.now();
        if !ctx.elevated(now) {
            return Err(AuthError::StepUpRequired);
        }
        let (codes, hashes) = self.generate_recovery_codes();
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM recovery_codes")
            .execute(&mut *tx)
            .await?;
        for h in &hashes {
            sqlx::query("INSERT INTO recovery_codes (code_hmac) VALUES (?)")
                .bind(h)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(RecoveryCodesResponse { codes })
    }

    /// Re-enroll TOTP: verifies current second factor (fresh step-up), then rotates the secret.
    pub async fn reenroll_totp(
        &self,
        ctx: &AuthContext,
        method: MfaMethod,
        code: &str,
    ) -> Result<InitResult, AuthError> {
        self.reenroll_totp_from(None, ctx, method, code).await
    }

    pub async fn reenroll_totp_from(
        &self,
        client_ip: Option<IpAddr>,
        ctx: &AuthContext,
        method: MfaMethod,
        code: &str,
    ) -> Result<InitResult, AuthError> {
        self.ensure_owner_local(ctx)?;
        self.check_limiter(AuthEndpoint::TotpReenroll, client_ip)?;
        self.check_lockout(USERNAME).await?;
        let now = self.now();
        let user = self
            .get_user_row()
            .await?
            .ok_or(AuthError::NotInitialized)?;
        if let Err(e) = self.verify_second_factor(&user, method, code, now).await {
            self.record_failure(USERNAME).await?;
            return Err(e);
        }
        self.reset_failures(USERNAME).await?;
        let secret = random_bytes(20);
        let enc = self.master.seal(&secret);
        sqlx::query("UPDATE users SET totp_secret_enc = ?, totp_last_step = 0 WHERE id = 1")
            .bind(&enc)
            .execute(&self.pool)
            .await?;
        sqlx::query("UPDATE devices SET elevated_until = ? WHERE id = ?")
            .bind((now + self.config.step_up_ttl_s * 1000) as i64)
            .bind(&ctx.device_id)
            .execute(&self.pool)
            .await?;
        Ok(InitResult {
            username: USERNAME.into(),
            totp_secret_base32: base32_encode(&secret),
            otpauth_uri: otpauth_uri(&secret, USERNAME, "Trihelm"),
            recovery_codes: vec![],
        })
    }

    /// Generate a TOTP code for a user (used by local CLI/tests; never exposed remotely).
    pub async fn totp_secret_for_local(&self) -> Result<Vec<u8>, AuthError> {
        let user = self
            .get_user_row()
            .await?
            .ok_or(AuthError::NotInitialized)?;
        self.master
            .open(&user.totp_secret_enc)
            .map_err(AuthError::Internal)
    }

    /// Local CLI helper: current TOTP code.
    pub async fn local_totp_code(&self) -> Result<String, AuthError> {
        let secret = self.totp_secret_for_local().await?;
        Ok(totp_code(&secret, self.now_s() / TOTP_PERIOD_S))
    }

    /// Local CLI helper: reset the password offline (shell access on the server required).
    /// Revokes all devices and sessions.
    pub async fn reset_password_local(&self, new_password: &str) -> Result<(), AuthError> {
        self.validate_password(new_password)?;
        if !self.is_initialized().await? {
            return Err(AuthError::NotInitialized);
        }
        let (m, t, p) = (
            self.config.argon2_m_cost_kib,
            self.config.argon2_t_cost,
            self.config.argon2_p_cost,
        );
        let pw = new_password.to_string();
        let hash = tokio::task::spawn_blocking(move || hash_password(&pw, m, t, p))
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?
            .map_err(AuthError::Internal)?;
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET password_hash = ? WHERE id = 1")
            .bind(&hash)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE devices SET revoked_at = COALESCE(revoked_at, ?)")
            .bind(now as i64)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?)")
            .bind(now as i64)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE pairing_codes SET used_at = COALESCE(used_at, ?) WHERE used_at IS NULL",
        )
        .bind(now as i64)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE mfa_tickets SET used_at = COALESCE(used_at, ?) WHERE used_at IS NULL")
            .bind(now as i64)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM account_lockout")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Local CLI helper: clear account lockout.
    pub async fn unblock(&self) -> Result<(), AuthError> {
        sqlx::query("DELETE FROM account_lockout")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Local CLI helper: generate a pairing code without an authenticated session.
    pub async fn pair_start_local(&self) -> Result<PairStartResponse, AuthError> {
        if !self.is_initialized().await? {
            return Err(AuthError::NotInitialized);
        }
        self.pair_start("local-cli").await
    }

    /// Create a scoped personal access token. The secret is returned once; only its
    /// HMAC and a short display prefix are stored.
    pub async fn create_api_token(
        &self,
        req: &ApiTokenCreateRequest,
    ) -> Result<ApiTokenCreated, AuthError> {
        let name = req.name.trim();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(|c| c.is_control()) {
            return Err(AuthError::Validation(
                "имя токена должно быть от 1 до 64 символов без управляющих".into(),
            ));
        }
        let mut scopes: Vec<String> = Vec::new();
        for raw in &req.scopes {
            let scope = raw.trim();
            if scope.is_empty() {
                continue;
            }
            let valid = if let Some(pattern) = scope.strip_prefix("project:") {
                valid_project_scope(pattern)
            } else {
                scope.len() <= 64
                    && scope.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'*')
                    })
            };
            if !valid {
                return Err(AuthError::Validation(format!(
                    "некорректная область действия токена: {scope}"
                )));
            }
            if scope != "elevated" && !scopes.iter().any(|s| s == scope) {
                scopes.push(scope.to_string());
            }
        }
        if scopes.is_empty() {
            scopes.push("read".into());
        }
        let expires_at = match req.expires_in_days {
            None => None,
            Some(0) => {
                return Err(AuthError::Validation(
                    "срок действия токена должен быть больше нуля".into(),
                ));
            }
            Some(days) if days > 3650 => {
                return Err(AuthError::Validation(
                    "срок действия токена не может превышать 3650 дней".into(),
                ));
            }
            Some(days) => Some(self.now().saturating_add(u64::from(days) * 86_400_000)),
        };
        let existing: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL")
                .fetch_one(&self.pool)
                .await?;
        if existing.0 >= 100 {
            return Err(AuthError::Validation(
                "достигнут лимит активных токенов (100)".into(),
            ));
        }
        let now = self.now();
        let id = format!("tok_{}", random_token(9));
        let token = format!("{API_TOKEN_PREFIX}{}", random_token(32));
        let hmac = self.master.hash_secret("api_token", &token);
        let prefix: String = token.chars().take(API_TOKEN_PREFIX.len() + 8).collect();
        let scopes_json = serde_json::to_string(&scopes)
            .map_err(|e| AuthError::Internal(format!("scopes: {e}")))?;
        sqlx::query(
            "INSERT INTO api_tokens (id, name, token_hmac, prefix, scopes, elevated, created_at, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(name)
        .bind(&hmac)
        .bind(&prefix)
        .bind(&scopes_json)
        .bind(if req.elevated { 1i64 } else { 0i64 })
        .bind(now as i64)
        .bind(expires_at.map(|v| v as i64))
        .execute(&self.pool)
        .await?;
        Ok(ApiTokenCreated {
            token,
            info: ApiTokenInfo {
                id,
                name: name.to_string(),
                prefix,
                scopes,
                elevated: req.elevated,
                created_at: now,
                expires_at,
                last_used_at: None,
                revoked_at: None,
            },
        })
    }

    /// List active (non-revoked) API tokens, newest first.
    pub async fn list_api_tokens(&self) -> Result<Vec<ApiTokenInfo>, AuthError> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                i64,
                i64,
                Option<i64>,
                Option<i64>,
            ),
        >(
            "SELECT id, name, prefix, scopes, elevated, created_at, expires_at, last_used_at \
             FROM api_tokens WHERE revoked_at IS NULL ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let now = self.now();
        let mut out = Vec::with_capacity(rows.len());
        for (id, name, prefix, scopes_json, elevated, created_at, expires_at, last_used_at) in rows
        {
            if expires_at.is_some_and(|e| e as u64 <= now) {
                continue;
            }
            let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
            out.push(ApiTokenInfo {
                id,
                name,
                prefix,
                scopes,
                elevated: elevated != 0,
                created_at: created_at.max(0) as u64,
                expires_at: expires_at.map(|v| v.max(0) as u64),
                last_used_at: last_used_at.map(|v| v.max(0) as u64),
                revoked_at: None,
            });
        }
        Ok(out)
    }

    /// Revoke an API token. Returns true if an active token was revoked.
    pub async fn revoke_api_token(&self, id: &str) -> Result<bool, AuthError> {
        let now = self.now();
        let res = sqlx::query(
            "UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, ?) \
             WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(now as i64)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Authenticate a personal access token. Unlike session tokens these are not bound to
    /// a device and never carry TOTP elevation unless the owner marked them elevated.
    pub async fn authenticate_api_token(&self, token: &str) -> Result<ApiTokenInfo, AuthError> {
        if !token.starts_with(API_TOKEN_PREFIX) {
            return Err(AuthError::InvalidTicket);
        }
        let now = self.now();
        let hmac = self.master.hash_secret("api_token", token);
        let row = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                i64,
                i64,
                Option<i64>,
                Option<i64>,
                Option<i64>,
            ),
        >(
            "SELECT id, name, prefix, scopes, elevated, created_at, expires_at, revoked_at, last_used_at \
             FROM api_tokens WHERE token_hmac = ?",
        )
        .bind(&hmac)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::InvalidTicket)?;
        let (
            id,
            name,
            prefix,
            scopes_json,
            elevated,
            created_at,
            expires_at,
            revoked_at,
            last_used_at,
        ) = row;
        if revoked_at.is_some() || expires_at.is_some_and(|e| e as u64 <= now) {
            return Err(AuthError::InvalidTicket);
        }
        // Hot polling paths (agents, MCP loops) must not turn every RPC into a DB write.
        if last_used_at.is_none_or(|t| now.saturating_sub(t.max(0) as u64) >= 60_000) {
            sqlx::query("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")
                .bind(now as i64)
                .bind(&id)
                .execute(&self.pool)
                .await?;
        }
        let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
        Ok(ApiTokenInfo {
            id,
            name,
            prefix,
            scopes,
            elevated: elevated != 0,
            created_at: created_at.max(0) as u64,
            expires_at: expires_at.map(|v| v.max(0) as u64),
            last_used_at: Some(last_used_at.map(|v| v.max(0) as u64).unwrap_or(now)),
            revoked_at: None,
        })
    }

    // --- Multi-user RBAC (OIDC-provisioned accounts) ---

    fn validate_role(role: &str, allow_owner: bool) -> Result<(), AuthError> {
        let ok = match role {
            "owner" => allow_owner,
            "admin" | "operator" | "viewer" => true,
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(AuthError::Validation(format!(
                "недопустимая роль: {role} (допустимы admin, operator, viewer)"
            )))
        }
    }

    fn sanitize_username(raw: &str) -> String {
        let mut out: String = raw
            .trim()
            .to_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(32)
            .collect();
        while out.starts_with('-') || out.starts_with('.') {
            out.remove(0);
        }
        if out.len() < 3 {
            out = format!("user-{}", random_token(3));
        }
        out
    }

    /// Create or update an OIDC-provisioned user. The role follows the IdP claim on every
    /// login; the local owner (`id = 1`) can never be overwritten.
    pub async fn upsert_oidc_user(
        &self,
        sub: &str,
        preferred_username: &str,
        role: &str,
    ) -> Result<UserAccountInfo, AuthError> {
        if sub.trim().is_empty() {
            return Err(AuthError::Validation("OIDC sub пуст".into()));
        }
        let role = if role == "owner" { "admin" } else { role };
        Self::validate_role(role, false)?;
        let now = self.now();
        let existing = sqlx::query_as::<_, (i64, String, String, String, i64)>(
            "SELECT id, username, role, auth_source, created_at FROM users WHERE oidc_sub = ? AND auth_source = 'oidc'",
        )
        .bind(sub)
        .fetch_optional(&self.pool)
        .await?;
        if let Some((id, username, _old_role, auth_source, created_at)) = existing {
            sqlx::query("UPDATE users SET role = ? WHERE id = ?")
                .bind(role)
                .bind(id)
                .execute(&self.pool)
                .await?;
            return Ok(UserAccountInfo {
                id,
                username,
                role: role.to_string(),
                auth_source,
                created_at: created_at.max(0) as u64,
            });
        }
        let base = Self::sanitize_username(preferred_username);
        let mut username = base.clone();
        for suffix in 1..1000u32 {
            let taken = sqlx::query_as::<_, (i64,)>("SELECT id FROM users WHERE username = ?")
                .bind(&username)
                .fetch_optional(&self.pool)
                .await?;
            if taken.is_none() {
                break;
            }
            let tail: String = sub
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(4)
                .collect();
            username = if suffix == 1 {
                format!("{base}-{tail}")
            } else {
                format!("{base}-{tail}{suffix}")
            };
        }
        let res = sqlx::query(
            "INSERT INTO users (username, role, password_hash, totp_secret_enc, totp_last_step, created_at, auth_source, oidc_sub) \
             VALUES (?, ?, '', X'', 0, ?, 'oidc', ?)",
        )
        .bind(&username)
        .bind(role)
        .bind(now as i64)
        .bind(sub)
        .execute(&self.pool)
        .await?;
        let id = res.last_insert_rowid();
        Ok(UserAccountInfo {
            id,
            username,
            role: role.to_string(),
            auth_source: "oidc".into(),
            created_at: now,
        })
    }

    /// Issue a device + token pair for an OIDC-authenticated user. The IdP login is treated
    /// as fresh strong authentication, so the device starts elevated for step-up TTL.
    pub async fn issue_oidc_device(
        &self,
        user_id: i64,
        device_name: &str,
    ) -> Result<TokenPair, AuthError> {
        let now = self.now();
        let elevated_until = now + self.config.step_up_ttl_s * 1000;
        self.issue_new_device_for(
            user_id,
            &sanitize_device_name(device_name),
            now,
            elevated_until,
        )
        .await
    }

    pub async fn list_users(&self) -> Result<Vec<UserAccountInfo>, AuthError> {
        let rows = sqlx::query_as::<_, (i64, String, String, String, i64)>(
            "SELECT id, username, role, auth_source, created_at FROM users ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, username, role, auth_source, created_at)| UserAccountInfo {
                    id,
                    username,
                    role,
                    auth_source,
                    created_at: created_at.max(0) as u64,
                },
            )
            .collect())
    }

    /// Change an OIDC user's role. The local owner account (id = 1) is immutable here.
    pub async fn update_user_role(&self, id: i64, role: &str) -> Result<bool, AuthError> {
        Self::validate_role(role, false)?;
        let res = sqlx::query(
            "UPDATE users SET role = ? WHERE id = ? AND id != 1 AND auth_source = 'oidc'",
        )
        .bind(role)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Delete an OIDC user and revoke all their devices. Returns revoked device ids.
    pub async fn delete_user(&self, id: i64) -> Result<Vec<String>, AuthError> {
        if id == 1 {
            return Err(AuthError::Forbidden(
                "локального владельца нельзя удалить".into(),
            ));
        }
        let row = sqlx::query_as::<_, (String,)>("SELECT auth_source FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some((src,)) if src == "oidc" => {}
            Some(_) => {
                return Err(AuthError::Forbidden(
                    "можно удалять только OIDC-пользователей".into(),
                ));
            }
            None => return Ok(Vec::new()),
        }
        let now = self.now();
        let devices = sqlx::query_as::<_, (String,)>(
            "SELECT id FROM devices WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        let mut tx = self.pool.begin().await?;
        for (dev,) in &devices {
            Self::revoke_device_tx(&mut tx, dev, now).await?;
        }
        sqlx::query("DELETE FROM users WHERE id = ? AND id != 1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(devices.into_iter().map(|(d,)| d).collect())
    }

    /// Devices visible to a caller: owner sees all; other users see only their own.
    pub async fn list_devices_for(&self, ctx: &AuthContext) -> Result<Vec<DeviceInfo>, AuthError> {
        if ctx.user.role == "owner" {
            return self.list_devices(&ctx.device_id).await;
        }
        let rows = sqlx::query_as::<_, (String, String, i64, i64)>(
            "SELECT id, name, created_at, last_seen_at FROM devices WHERE revoked_at IS NULL AND user_id = ? ORDER BY last_seen_at DESC",
        )
        .bind(ctx.user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, name, created_at, last_seen_at)| DeviceInfo {
                current: id == ctx.device_id,
                id,
                name,
                created_at: created_at.max(0) as u64,
                last_seen_at: last_seen_at.max(0) as u64,
            })
            .collect())
    }

    /// Revoke a device only if it belongs to the caller (owner may revoke any device).
    pub async fn revoke_device_for(
        &self,
        ctx: &AuthContext,
        device_id: &str,
    ) -> Result<bool, AuthError> {
        if ctx.user.role != "owner" {
            let owner = sqlx::query_as::<_, (i64,)>("SELECT user_id FROM devices WHERE id = ?")
                .bind(device_id)
                .fetch_optional(&self.pool)
                .await?;
            match owner {
                Some((uid,)) if uid == ctx.user_id => {}
                _ => {
                    return Err(AuthError::Forbidden(
                        "устройство принадлежит другому пользователю".into(),
                    ));
                }
            }
        }
        self.revoke_device(device_id).await
    }

    // --- Teams and per-node grants ---

    async fn team_by_id(&self, id: i64) -> Result<Option<TeamInfo>, AuthError> {
        let Some((name, created_at)) =
            sqlx::query_as::<_, (String, i64)>("SELECT name, created_at FROM teams WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
        else {
            return Ok(None);
        };
        let members: Vec<i64> = sqlx::query_as::<_, (i64,)>(
            "SELECT user_id FROM team_members WHERE team_id = ? ORDER BY user_id",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|(u,)| u)
        .collect();
        let nodes: Vec<String> = sqlx::query_as::<_, (String,)>(
            "SELECT node_id FROM team_nodes WHERE team_id = ? ORDER BY node_id",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|(n,)| n)
        .collect();
        Ok(Some(TeamInfo {
            id,
            name,
            created_at: created_at.max(0) as u64,
            members,
            nodes,
        }))
    }

    pub async fn list_teams(&self) -> Result<Vec<TeamInfo>, AuthError> {
        let ids: Vec<(i64,)> =
            sqlx::query_as("SELECT id FROM teams ORDER BY name COLLATE NOCASE ASC")
                .fetch_all(&self.pool)
                .await?;
        let mut out = Vec::with_capacity(ids.len());
        for (id,) in ids {
            if let Some(team) = self.team_by_id(id).await? {
                out.push(team);
            }
        }
        Ok(out)
    }

    pub async fn create_team(&self, req: &TeamCreateRequest) -> Result<TeamInfo, AuthError> {
        let name = Self::normalize_team_name(&req.name)?;
        let now = self.now();
        let exists: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM teams WHERE name = ? COLLATE NOCASE")
                .bind(&name)
                .fetch_optional(&self.pool)
                .await?;
        if exists.is_some() {
            return Err(AuthError::Validation(format!(
                "команда «{name}» уже существует"
            )));
        }
        let res = sqlx::query("INSERT INTO teams (name, created_at) VALUES (?, ?)")
            .bind(&name)
            .bind(now as i64)
            .execute(&self.pool)
            .await?;
        Ok(TeamInfo {
            id: res.last_insert_rowid(),
            name,
            created_at: now,
            members: Vec::new(),
            nodes: Vec::new(),
        })
    }

    fn normalize_team_name(raw: &str) -> Result<String, AuthError> {
        let name: String = raw
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        if name.is_empty() || name.chars().count() > 64 {
            return Err(AuthError::Validation(
                "название команды должно быть от 1 до 64 символов".into(),
            ));
        }
        Ok(name)
    }

    pub async fn delete_team(&self, id: i64) -> Result<bool, AuthError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM team_members WHERE team_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM team_nodes WHERE team_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let res = sqlx::query("DELETE FROM teams WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn set_team_members(&self, req: &TeamMembersRequest) -> Result<bool, AuthError> {
        let exists: Option<(i64,)> = sqlx::query_as("SELECT id FROM teams WHERE id = ?")
            .bind(req.team_id)
            .fetch_optional(&self.pool)
            .await?;
        if exists.is_none() {
            return Ok(false);
        }
        let mut user_ids = req.user_ids.clone();
        user_ids.sort_unstable();
        user_ids.dedup();
        for uid in &user_ids {
            let exists: Option<(i64,)> = sqlx::query_as("SELECT id FROM users WHERE id = ?")
                .bind(uid)
                .fetch_optional(&self.pool)
                .await?;
            if exists.is_none() {
                return Err(AuthError::Validation(format!(
                    "пользователь {uid} не найден"
                )));
            }
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM team_members WHERE team_id = ?")
            .bind(req.team_id)
            .execute(&mut *tx)
            .await?;
        for uid in &user_ids {
            sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES (?, ?)")
                .bind(req.team_id)
                .bind(uid)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn set_team_nodes(&self, req: &TeamNodesRequest) -> Result<bool, AuthError> {
        let exists: Option<(i64,)> = sqlx::query_as("SELECT id FROM teams WHERE id = ?")
            .bind(req.team_id)
            .fetch_optional(&self.pool)
            .await?;
        if exists.is_none() {
            return Ok(false);
        }
        let mut nodes = req.node_ids.clone();
        nodes.sort();
        nodes.dedup();
        for node in &nodes {
            if node == "local" || !node.trim().is_empty() {
                continue;
            }
            return Err(AuthError::Validation(
                "некорректный идентификатор узла".into(),
            ));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM team_nodes WHERE team_id = ?")
            .bind(req.team_id)
            .execute(&mut *tx)
            .await?;
        for node in &nodes {
            sqlx::query("INSERT INTO team_nodes (team_id, node_id) VALUES (?, ?)")
                .bind(req.team_id)
                .bind(node)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Remote node ids a non-admin user may access through the fleet proxy.
    pub async fn granted_nodes_for_user(&self, user_id: i64) -> Result<Vec<String>, AuthError> {
        let rows = sqlx::query_as::<_, (String,)>(
            "SELECT DISTINCT tn.node_id FROM team_nodes tn \
             JOIN team_members tm ON tm.team_id = tn.team_id \
             WHERE tm.user_id = ? AND tn.node_id != 'local' ORDER BY tn.node_id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|(n,)| n).collect())
    }

    /// Whether a non-admin user may address `node_id` (local is always allowed).
    pub async fn user_can_access_node(
        &self,
        user_id: i64,
        node_id: &str,
    ) -> Result<bool, AuthError> {
        if node_id == "local" {
            return Ok(true);
        }
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT 1 FROM team_nodes tn JOIN team_members tm ON tm.team_id = tn.team_id \
             WHERE tm.user_id = ? AND tn.node_id = ? LIMIT 1",
        )
        .bind(user_id)
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    /// Resolve the user owning a device (used to enforce team node grants on RPC calls).
    pub async fn device_user_id(&self, device_id: &str) -> Result<Option<i64>, AuthError> {
        let row: Option<(i64,)> = sqlx::query_as("SELECT user_id FROM devices WHERE id = ?")
            .bind(device_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|(u,)| u))
    }

    /// Owner-only wallet check for user administration helpers.
    pub fn require_owner(ctx: &AuthContext) -> Result<(), AuthError> {
        if ctx.user.role == "owner" && ctx.auth_source == "local" {
            Ok(())
        } else {
            Err(AuthError::Forbidden(
                "управление пользователями доступно только владельцу".into(),
            ))
        }
    }

    /// Audit helper: hash a secret-free fingerprint for logs (never logs the secret itself).
    pub fn fingerprint(&self, domain: &str, value: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(domain.as_bytes());
        hasher.update(value.as_bytes());
        let digest = hasher.finalize();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..9])
    }
}

/// Lockout schedule: 5th failure → 30 s, then 1/5/15/60 min.
pub fn lockout_delay_ms(failures: i64, threshold: u32) -> u64 {
    let t = threshold as i64;
    if failures < t {
        return 0;
    }
    let steps = failures - t;
    let secs = match steps {
        0 => 30,
        1 => 60,
        2 => 300,
        3 => 900,
        _ => 3600,
    };
    secs * 1000
}

fn sanitize_device_name(name: &str) -> String {
    let trimmed: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if trimmed.is_empty() {
        "Устройство".into()
    } else {
        trimmed
    }
}

#[derive(Debug, sqlx::FromRow)]
struct UserRow {
    id: i64,
    username: String,
    role: String,
    password_hash: String,
    totp_secret_enc: Vec<u8>,
    totp_last_step: i64,
    auth_source: String,
}

#[derive(Debug, sqlx::FromRow)]
struct TicketRow {
    #[allow(dead_code)]
    ticket_hmac: String,
    expires_at: i64,
    attempts: i64,
    used_at: Option<i64>,
}

#[derive(Debug, sqlx::FromRow)]
struct DeviceRow {
    id: String,
    name: String,
    #[allow(dead_code)]
    refresh_hmac: String,
    #[allow(dead_code)]
    prev_refresh_hmac: Option<String>,
    created_at: i64,
    #[allow(dead_code)]
    last_seen_at: i64,
    refresh_expires_at: i64,
    #[allow(dead_code)]
    auth_time: i64,
    #[allow(dead_code)]
    elevated_until: i64,
    revoked_at: Option<i64>,
    #[allow(dead_code)]
    user_id: i64,
    username: String,
    role: String,
}

#[derive(Debug, sqlx::FromRow)]
struct SessionRow {
    token_hmac: String,
    device_id: String,
    expires_at: i64,
    revoked_at: Option<i64>,
    device_name: String,
    auth_time: i64,
    elevated_until: i64,
    device_revoked_at: Option<i64>,
    user_id: i64,
    username: String,
    role: String,
    auth_source: String,
}

#[derive(Debug, sqlx::FromRow)]
struct WsTicketRow {
    purpose: String,
    session_id: Option<String>,
    device_id: String,
    expires_at: i64,
    used_at: Option<i64>,
}

/// Helper to format an error without leaking whether the username exists.
pub fn generic_invalid_credentials() -> &'static str {
    "Неверный логин или пароль"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::open_db;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Fixture {
        auth: AuthService,
        clock: Arc<AtomicU64>,
        _dir: tempfile::TempDir,
    }

    async fn fixture() -> Fixture {
        fixture_with_auth(AuthConfig::for_tests()).await
    }

    async fn fixture_with_auth(auth_cfg: AuthConfig) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let pool = open_db(&dir.path().join("trihelm.db")).await.unwrap();
        let master = Arc::new(MasterKey::generate());
        let clock = Arc::new(AtomicU64::new(1_800_000_000_000));
        let c = clock.clone();
        let auth = AuthService::with_clock(
            pool,
            master.clone(),
            auth_cfg,
            Arc::new(move || c.load(Ordering::SeqCst)),
        );
        Fixture {
            auth,
            clock,
            _dir: dir,
        }
    }

    async fn init_and_login(f: &Fixture) -> (InitResult, TokenPair, String) {
        let init = f.auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        let pv = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        let code = f.auth.local_totp_code().await.unwrap();
        let pair = f
            .auth
            .verify_mfa(&MfaVerifyRequest {
                mfa_ticket: pv.mfa_ticket,
                method: MfaMethod::Totp,
                code: code.clone(),
                device_name: "Тестовый ПК".into(),
            })
            .await
            .unwrap();
        (init, pair, code)
    }

    #[tokio::test]
    async fn init_once_then_password_totp_tokens() {
        let f = fixture().await;
        let init = f.auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        assert_eq!(init.recovery_codes.len(), 10);
        assert!(
            init.otpauth_uri
                .starts_with("otpauth://totp/Trihelm:admin?secret=")
        );
        assert!(matches!(
            f.auth.init_admin("trihelm-e2e-passphrase").await,
            Err(AuthError::AlreadyInitialized)
        ));

        let pv = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        assert_eq!(pv.methods, vec!["totp", "recovery"]);
        let code = f.auth.local_totp_code().await.unwrap();
        let pair = f
            .auth
            .verify_mfa(&MfaVerifyRequest {
                mfa_ticket: pv.mfa_ticket.clone(),
                method: MfaMethod::Totp,
                code: code.clone(),
                device_name: "  Мой ПК  ".into(),
            })
            .await
            .unwrap();
        assert_eq!(pair.device.name, "Мой ПК");
        assert_eq!(pair.user.username, "admin");
        assert!(pair.access_expires_in == 900);
        // MFA ticket is single-use.
        assert!(
            f.auth
                .verify_mfa(&MfaVerifyRequest {
                    mfa_ticket: pv.mfa_ticket,
                    method: MfaMethod::Totp,
                    code: code.clone(),
                    device_name: "x".into()
                })
                .await
                .is_err()
        );
        let ctx = f.auth.authenticate(&pair.access_token).await.unwrap();
        assert_eq!(ctx.device_id, pair.device.id);
    }

    #[tokio::test]
    async fn wrong_password_is_generic_and_locks_out_after_threshold() {
        let f = fixture().await;
        f.auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        for _ in 0..5 {
            let err = f.auth.verify_password(None, "wrong").await.unwrap_err();
            assert!(matches!(err, AuthError::InvalidCredentials));
        }
        let err = f.auth.verify_password(None, "wrong").await.unwrap_err();
        match err {
            AuthError::RateLimited { retry_after_s } => assert!(retry_after_s >= 29),
            other => panic!("expected rate limited, got {other:?}"),
        }
        // Even the correct password is refused while locked.
        let err = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::RateLimited { .. }));
        // Unknown username gives the same generic error.
        let err = f
            .auth
            .verify_password(Some("nobody"), "trihelm-e2e-passphrase")
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidCredentials));
        // Unblock works.
        f.auth.unblock().await.unwrap();
        assert!(
            f.auth
                .verify_password(None, "trihelm-e2e-passphrase")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn totp_replay_is_rejected() {
        let f = fixture().await;
        let (_, _, code) = init_and_login(&f).await;
        let pv = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        let err = f
            .auth
            .verify_mfa(&MfaVerifyRequest {
                mfa_ticket: pv.mfa_ticket,
                method: MfaMethod::Totp,
                code,
                device_name: "x".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::TotpReplay));
        // Next time step works.
        f.clock.fetch_add(30_000, Ordering::SeqCst);
        let pv = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        let code2 = f.auth.local_totp_code().await.unwrap();
        assert!(
            f.auth
                .verify_mfa(&MfaVerifyRequest {
                    mfa_ticket: pv.mfa_ticket,
                    method: MfaMethod::Totp,
                    code: code2,
                    device_name: "x".into()
                })
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn recovery_code_is_single_use() {
        let f = fixture().await;
        let init = f.auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        let code = init.recovery_codes[0].clone();
        let pv = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        let pair = f
            .auth
            .verify_mfa(&MfaVerifyRequest {
                mfa_ticket: pv.mfa_ticket,
                method: MfaMethod::Recovery,
                code: code.to_lowercase(),
                device_name: "x".into(),
            })
            .await
            .unwrap();
        assert!(!pair.access_token.is_empty());
        let pv = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        let err = f
            .auth
            .verify_mfa(&MfaVerifyRequest {
                mfa_ticket: pv.mfa_ticket,
                method: MfaMethod::Recovery,
                code,
                device_name: "x".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidTicket));
    }

    #[tokio::test]
    async fn refresh_rotates_and_reuse_revokes_device() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let rotated = f.auth.refresh(&pair.refresh_token).await.unwrap();
        assert_ne!(rotated.refresh_token, pair.refresh_token);
        // New access token works.
        f.auth.authenticate(&rotated.access_token).await.unwrap();
        // Old refresh token is reuse → device revoked.
        assert!(matches!(
            f.auth.refresh(&pair.refresh_token).await,
            Err(AuthError::InvalidCredentials)
        ));
        // Even the current rotated token and access token are now dead.
        assert!(f.auth.refresh(&rotated.refresh_token).await.is_err());
        assert!(f.auth.authenticate(&rotated.access_token).await.is_err());
        assert!(!f.auth.device_active(&pair.device.id).await);
    }

    #[tokio::test]
    async fn refresh_expires_after_ttl() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        f.clock.fetch_add(61 * 24 * 3600 * 1000, Ordering::SeqCst);
        assert!(f.auth.refresh(&pair.refresh_token).await.is_err());
    }

    #[tokio::test]
    async fn pairing_code_is_single_use_and_scoped() {
        let f = fixture().await;
        f.auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        let code = f.auth.pair_start("admin").await.unwrap();
        let pair = f
            .auth
            .pair_complete(&code.code.to_lowercase(), "Новый ПК")
            .await
            .unwrap();
        assert_eq!(pair.device.name, "Новый ПК");
        assert!(matches!(
            f.auth.pair_complete(&code.code, "x").await,
            Err(AuthError::CodeExpired)
        ));
        // Expired code.
        let code = f.auth.pair_start("admin").await.unwrap();
        f.clock.fetch_add(301_000, Ordering::SeqCst);
        assert!(f.auth.pair_complete(&code.code, "x").await.is_err());
        // Wrong code is rejected; a valid pairing code is still usable afterwards.
        let code = f.auth.pair_start("admin").await.unwrap();
        assert!(matches!(
            f.auth.pair_complete("AAAA-BBBB-CCCC-DDDD", "x").await,
            Err(AuthError::InvalidTicket)
        ));
        assert!(f.auth.pair_complete(&code.code, "x").await.is_ok());
    }

    #[tokio::test]
    async fn pairing_requires_initialized_owner() {
        let f = fixture().await;
        assert!(matches!(
            f.auth.pair_start_local().await,
            Err(AuthError::NotInitialized)
        ));
        assert!(matches!(
            f.auth.pair_complete("AAAA-BBBB-CCCC-DDDD", "x").await,
            Err(AuthError::NotInitialized)
        ));
        assert!(matches!(
            f.auth.issue_new_device("x", 0).await,
            Err(AuthError::NotInitialized)
        ));
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM devices")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
        assert_eq!(count.0, 0);
        f.auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        assert!(f.auth.pair_start_local().await.is_ok());
    }

    #[tokio::test]
    async fn ws_ticket_is_single_use_and_purpose_bound() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let ctx = f.auth.authenticate(&pair.access_token).await.unwrap();
        let t = f
            .auth
            .issue_ws_ticket(&ctx, TicketPurpose::Rpc, None)
            .await
            .unwrap();
        let consumed = f
            .auth
            .consume_ws_ticket(&t.ticket, TicketPurpose::Rpc, None)
            .await
            .unwrap();
        assert_eq!(consumed.device_id, pair.device.id);
        assert!(
            f.auth
                .consume_ws_ticket(&t.ticket, TicketPurpose::Rpc, None)
                .await
                .is_err()
        );

        let t2 = f
            .auth
            .issue_ws_ticket(&ctx, TicketPurpose::Terminal, Some("sess-1"))
            .await
            .unwrap();
        assert!(
            f.auth
                .consume_ws_ticket(&t2.ticket, TicketPurpose::Terminal, Some("sess-2"))
                .await
                .is_err()
        );
        let t3 = f
            .auth
            .issue_ws_ticket(&ctx, TicketPurpose::Terminal, Some("sess-1"))
            .await
            .unwrap();
        assert!(
            f.auth
                .consume_ws_ticket(&t3.ticket, TicketPurpose::Terminal, Some("sess-1"))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn step_up_elevates_for_window_and_replay_protected() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let ctx = f.auth.authenticate(&pair.access_token).await.unwrap();
        assert!(!ctx.elevated(f.clock.load(Ordering::SeqCst)));
        // Same TOTP step as login is rejected.
        let code = f.auth.local_totp_code().await.unwrap();
        assert!(matches!(
            f.auth.step_up(&ctx, MfaMethod::Totp, &code).await,
            Err(AuthError::TotpReplay)
        ));
        f.clock.fetch_add(30_000, Ordering::SeqCst);
        let code = f.auth.local_totp_code().await.unwrap();
        let res = f.auth.step_up(&ctx, MfaMethod::Totp, &code).await.unwrap();
        let ctx2 = f.auth.authenticate(&pair.access_token).await.unwrap();
        assert!(ctx2.elevated(f.clock.load(Ordering::SeqCst)));
        assert_eq!(res.elevated_until, ctx2.elevated_until);
        // Expires after window.
        f.clock.fetch_add(301_000, Ordering::SeqCst);
        let ctx3 = f.auth.authenticate(&pair.access_token).await.unwrap();
        assert!(!ctx3.elevated(f.clock.load(Ordering::SeqCst)));
    }

    #[tokio::test]
    async fn change_password_revokes_other_devices() {
        let f = fixture().await;
        let (_, pair_a, _) = init_and_login(&f).await;
        let code = f.auth.pair_start("admin").await.unwrap();
        let pair_b = f.auth.pair_complete(&code.code, "Второй").await.unwrap();
        let ctx_a = f.auth.authenticate(&pair_a.access_token).await.unwrap();
        let revoked = f
            .auth
            .change_password(&ctx_a, "trihelm-e2e-passphrase", "new very long password")
            .await
            .unwrap();
        assert_eq!(revoked, vec![pair_b.device.id.clone()]);
        assert!(f.auth.authenticate(&pair_a.access_token).await.is_ok());
        assert!(f.auth.authenticate(&pair_b.access_token).await.is_err());
        assert!(!f.auth.device_active(&pair_b.device.id).await);
        assert!(
            f.auth
                .verify_password(None, "trihelm-e2e-passphrase")
                .await
                .is_err()
        );
        assert!(
            f.auth
                .verify_password(None, "new very long password")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn pairing_codes_are_invalidated_by_logout_and_password_change() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let code = f.auth.pair_start("admin").await.unwrap();
        f.auth.logout(&pair.access_token).await.unwrap();
        assert!(matches!(
            f.auth.pair_complete(&code.code, "Новый ПК").await,
            Err(AuthError::CodeExpired)
        ));
        let f2 = fixture().await;
        let (_, pair_a, _) = init_and_login(&f2).await;
        let ctx_a = f2.auth.authenticate(&pair_a.access_token).await.unwrap();
        let code2 = f2.auth.pair_start("admin").await.unwrap();
        f2.auth
            .change_password(&ctx_a, "trihelm-e2e-passphrase", "new very long password")
            .await
            .unwrap();
        assert!(matches!(
            f2.auth.pair_complete(&code2.code, "Новый ПК").await,
            Err(AuthError::CodeExpired)
        ));
    }

    #[tokio::test]
    async fn logout_revokes_device_and_sessions() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let dev = f.auth.logout(&pair.access_token).await.unwrap();
        assert_eq!(dev, pair.device.id);
        assert!(f.auth.authenticate(&pair.access_token).await.is_err());
        assert!(f.auth.refresh(&pair.refresh_token).await.is_err());
    }

    #[tokio::test]
    async fn recovery_regeneration_requires_step_up() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let ctx = f.auth.authenticate(&pair.access_token).await.unwrap();
        assert!(matches!(
            f.auth.regenerate_recovery_codes(&ctx).await,
            Err(AuthError::StepUpRequired)
        ));
        f.clock.fetch_add(30_000, Ordering::SeqCst);
        let code = f.auth.local_totp_code().await.unwrap();
        f.auth.step_up(&ctx, MfaMethod::Totp, &code).await.unwrap();
        let ctx = f.auth.authenticate(&pair.access_token).await.unwrap();
        let codes = f.auth.regenerate_recovery_codes(&ctx).await.unwrap();
        assert_eq!(codes.codes.len(), 10);
    }

    #[tokio::test]
    async fn reset_password_invalidates_mfa_tickets_and_pairing_codes() {
        let f = fixture().await;
        f.auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        let pv = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        let pairing = f.auth.pair_start_local().await.unwrap();
        f.auth
            .reset_password_local("new very long password")
            .await
            .unwrap();
        let code = f.auth.local_totp_code().await.unwrap();
        let err = f
            .auth
            .verify_mfa(&MfaVerifyRequest {
                mfa_ticket: pv.mfa_ticket,
                method: MfaMethod::Totp,
                code,
                device_name: "x".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidTicket));
        assert!(matches!(
            f.auth.pair_complete(&pairing.code, "x").await,
            Err(AuthError::CodeExpired)
        ));
    }

    #[tokio::test]
    async fn change_password_invalidates_mfa_tickets_and_pairing_codes() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let ctx = f.auth.authenticate(&pair.access_token).await.unwrap();
        let pv = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        let pairing = f.auth.pair_start("admin").await.unwrap();
        f.auth
            .change_password(&ctx, "trihelm-e2e-passphrase", "new very long password")
            .await
            .unwrap();
        let code = f.auth.local_totp_code().await.unwrap();
        let err = f
            .auth
            .verify_mfa(&MfaVerifyRequest {
                mfa_ticket: pv.mfa_ticket,
                method: MfaMethod::Totp,
                code,
                device_name: "x".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidTicket));
        assert!(matches!(
            f.auth.pair_complete(&pairing.code, "x").await,
            Err(AuthError::CodeExpired)
        ));
    }

    #[tokio::test]
    async fn device_revoke_invalidates_mfa_tickets_and_pairing_codes() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let pv = f
            .auth
            .verify_password(None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        let pairing = f.auth.pair_start("admin").await.unwrap();
        assert!(f.auth.revoke_device(&pair.device.id).await.unwrap());
        let code = f.auth.local_totp_code().await.unwrap();
        let err = f
            .auth
            .verify_mfa(&MfaVerifyRequest {
                mfa_ticket: pv.mfa_ticket,
                method: MfaMethod::Totp,
                code,
                device_name: "x".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidTicket));
        assert!(matches!(
            f.auth.pair_complete(&pairing.code, "x").await,
            Err(AuthError::CodeExpired)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_refresh_same_token_revokes_device() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let token = pair.refresh_token.clone();
        let (a, b) = tokio::join!(f.auth.refresh(&token), f.auth.refresh(&token));
        let successes = [a.is_ok(), b.is_ok()].into_iter().filter(|x| *x).count();
        assert!(successes <= 1, "only one concurrent refresh may succeed");
        assert!(
            !f.auth.device_active(&pair.device.id).await,
            "device family must be revoked on concurrent token reuse"
        );
        assert!(f.auth.authenticate(&pair.access_token).await.is_err());
    }

    #[tokio::test]
    async fn step_up_wrong_codes_are_accounted_and_lock_account() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let ctx = f.auth.authenticate(&pair.access_token).await.unwrap();
        let current = f.auth.local_totp_code().await.unwrap();
        let wrong = if current == "000000" {
            "111111"
        } else {
            "000000"
        };
        for _ in 0..5 {
            let err = f
                .auth
                .step_up(&ctx, MfaMethod::Totp, wrong)
                .await
                .unwrap_err();
            assert!(matches!(err, AuthError::InvalidTicket), "{err:?}");
        }
        // Locked immediately after the 5th failure, before the lockout expires.
        let err = f
            .auth
            .step_up(&ctx, MfaMethod::Totp, wrong)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::RateLimited { .. }), "{err:?}");
        let row = sqlx::query_as::<_, (i64, i64)>(
            "SELECT failures, locked_until FROM account_lockout WHERE username = 'admin'",
        )
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
        assert!(row.0 >= 5);
        assert!(row.1 > f.clock.load(Ordering::SeqCst) as i64);
        // After the lockout window the account auto-unblocks and a fresh code works.
        f.clock.fetch_add(30_000, Ordering::SeqCst);
        let code = f.auth.local_totp_code().await.unwrap();
        f.auth.step_up(&ctx, MfaMethod::Totp, &code).await.unwrap();
    }

    #[tokio::test]
    async fn auth_rate_limits_isolate_endpoints_and_ips() {
        let f = fixture_with_auth(AuthConfig {
            auth_burst: 2,
            auth_rate_per_min: 1,
            ..AuthConfig::for_tests()
        })
        .await;
        f.auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        let ip_a: IpAddr = "10.0.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.0.0.2".parse().unwrap();
        let bogus = |ticket: &str| MfaVerifyRequest {
            mfa_ticket: ticket.into(),
            method: MfaMethod::Totp,
            code: "000000".into(),
            device_name: "x".into(),
        };
        for _ in 0..2 {
            let err = f
                .auth
                .verify_mfa_from(Some(ip_a), &bogus("bogus"))
                .await
                .unwrap_err();
            assert!(matches!(err, AuthError::InvalidTicket));
        }
        assert!(matches!(
            f.auth.verify_mfa_from(Some(ip_a), &bogus("bogus")).await,
            Err(AuthError::RateLimited { .. })
        ));
        // Another IP in the same endpoint class, and other endpoint classes, are fine.
        let pv = f
            .auth
            .verify_password_from(Some(ip_b), None, "trihelm-e2e-passphrase")
            .await
            .unwrap();
        let code = f.auth.local_totp_code().await.unwrap();
        let pair = f
            .auth
            .verify_mfa_from(
                Some(ip_b),
                &MfaVerifyRequest {
                    mfa_ticket: pv.mfa_ticket,
                    method: MfaMethod::Totp,
                    code,
                    device_name: "x".into(),
                },
            )
            .await
            .unwrap();
        let rotated = f
            .auth
            .refresh_from(Some(ip_b), &pair.refresh_token)
            .await
            .unwrap();
        assert_ne!(rotated.refresh_token, pair.refresh_token);

        // Exhaust password/verify for IP A; IP B must still be able to log in.
        for _ in 0..2 {
            assert!(matches!(
                f.auth
                    .verify_password_from(Some(ip_a), None, "wrong-password")
                    .await,
                Err(AuthError::InvalidCredentials)
            ));
        }
        assert!(matches!(
            f.auth
                .verify_password_from(Some(ip_a), None, "wrong-password")
                .await,
            Err(AuthError::RateLimited { .. })
        ));
        let pv_b = f
            .auth
            .verify_password_from(Some(ip_b), None, "trihelm-e2e-passphrase")
            .await;
        assert!(pv_b.is_ok(), "other IP must not be starved: {pv_b:?}");
    }

    #[tokio::test]
    async fn refresh_reuse_after_multiple_rotations_revokes_device() {
        let f = fixture().await;
        let (_, pair, _) = init_and_login(&f).await;
        let r1 = pair.refresh_token.clone();
        let p1 = f.auth.refresh(&r1).await.unwrap();
        let p2 = f.auth.refresh(&p1.refresh_token).await.unwrap();
        let p3 = f.auth.refresh(&p2.refresh_token).await.unwrap();
        assert!(f.auth.device_active(&pair.device.id).await);
        // Replaying a token consumed two rotations ago must still revoke the device family.
        assert!(f.auth.refresh(&r1).await.is_err());
        assert!(!f.auth.device_active(&pair.device.id).await);
        assert!(f.auth.refresh(&p3.refresh_token).await.is_err());
    }

    #[tokio::test]
    async fn concurrent_wrong_passwords_are_all_counted_and_lock() {
        let f = fixture().await;
        f.auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        let (a, b, c, d, e, g) = tokio::join!(
            f.auth.verify_password(None, "wrong password!!"),
            f.auth.verify_password(None, "wrong password!!"),
            f.auth.verify_password(None, "wrong password!!"),
            f.auth.verify_password(None, "wrong password!!"),
            f.auth.verify_password(None, "wrong password!!"),
            f.auth.verify_password(None, "wrong password!!"),
        );
        for r in [a, b, c, d, e, g] {
            assert!(r.is_err());
        }
        let row = sqlx::query_as::<_, (i64, i64)>(
            "SELECT failures, locked_until FROM account_lockout WHERE username = 'admin'",
        )
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
        assert!(row.0 >= 6, "all failures must be counted, got {}", row.0);
        assert!(row.1 > f.clock.load(Ordering::SeqCst) as i64);
        // Even the correct password is rejected while locked.
        assert!(matches!(
            f.auth.verify_password(None, "trihelm-e2e-passphrase").await,
            Err(AuthError::RateLimited { .. })
        ));
    }

    #[test]
    fn lockout_schedule_matches_design() {
        assert_eq!(lockout_delay_ms(4, 5), 0);
        assert_eq!(lockout_delay_ms(5, 5), 30_000);
        assert_eq!(lockout_delay_ms(6, 5), 60_000);
        assert_eq!(lockout_delay_ms(7, 5), 300_000);
        assert_eq!(lockout_delay_ms(8, 5), 900_000);
        assert_eq!(lockout_delay_ms(9, 5), 3_600_000);
        assert_eq!(lockout_delay_ms(20, 5), 3_600_000);
    }
}
