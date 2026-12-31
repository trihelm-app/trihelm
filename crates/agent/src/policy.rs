//! Declarative policy checks (drift detection) stored in SQLite and evaluated with
//! read-only host observations. No policy mutates the host.

use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use sqlx::SqlitePool;
use trihelm_helper::{HelperClient, HelperRequest};
use trihelm_protocol::{
    POLICY_KINDS, Policy, PolicyCheck, PolicyCreateRequest, PolicyDeleteResponse,
    PolicyListResponse, PolicyRemediateResponse, PolicyRemediation, PolicyReport,
    PolicyUpdateRequest, now_ms, valid_os_name, valid_policy_kind, valid_systemd_unit,
};

use crate::crypto::random_token;

const MAX_POLICIES: i64 = 200;
const MAX_NAME_CHARS: usize = 128;
const MAX_TARGET_LEN: usize = 4096;
const OBSERVED_LIMIT: usize = 240;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum PolicyError {
    Invalid(String),
    NotFound(String),
    Internal(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Invalid(m) | PolicyError::NotFound(m) | PolicyError::Internal(m) => {
                f.write_str(m)
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// Binaries and files used by read-only policy checks (overridable in tests).
#[derive(Debug, Clone)]
pub struct PolicyEnv {
    pub systemctl_bin: String,
    pub dpkg_query_bin: String,
    pub docker_bin: String,
    pub passwd_path: PathBuf,
    pub group_path: PathBuf,
    pub command_timeout: Duration,
}

impl Default for PolicyEnv {
    fn default() -> Self {
        Self {
            systemctl_bin: "systemctl".into(),
            dpkg_query_bin: "dpkg-query".into(),
            docker_bin: "docker".into(),
            passwd_path: PathBuf::from("/etc/passwd"),
            group_path: PathBuf::from("/etc/group"),
            command_timeout: DEFAULT_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, Deserialize, sqlx::FromRow)]
struct PolicyRow {
    id: String,
    name: String,
    kind: String,
    target: String,
    scope: Option<String>,
    enabled: i64,
    created_at_ms: i64,
    updated_at_ms: i64,
}

impl From<PolicyRow> for Policy {
    fn from(row: PolicyRow) -> Self {
        Policy {
            id: row.id,
            name: row.name,
            kind: row.kind,
            target: row.target,
            scope: row.scope,
            enabled: row.enabled != 0,
            created_at_ms: row.created_at_ms as u64,
            updated_at_ms: row.updated_at_ms as u64,
        }
    }
}

fn validate_name(name: &str) -> Result<String, PolicyError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_NAME_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(PolicyError::Invalid(format!(
            "название политики должно быть непустым, до {MAX_NAME_CHARS} символов, без управляющих символов"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_kind(kind: &str) -> Result<String, PolicyError> {
    let trimmed = kind.trim();
    if !valid_policy_kind(trimmed) {
        return Err(PolicyError::Invalid(format!(
            "неизвестный тип политики: {trimmed} (доступны: {})",
            POLICY_KINDS.join(", ")
        )));
    }
    Ok(trimmed.to_string())
}

fn valid_docker_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 128
        && target
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn validate_target(kind: &str, target: &str) -> Result<String, PolicyError> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(PolicyError::Invalid(
            "цель политики должна быть непустой и без управляющих символов".into(),
        ));
    }
    if trimmed.len() > MAX_TARGET_LEN {
        return Err(PolicyError::Invalid("цель политики слишком длинная".into()));
    }
    match kind {
        "service_active" | "service_enabled" => {
            if !valid_systemd_unit(trimmed) || trimmed.len() > 255 {
                return Err(PolicyError::Invalid(
                    "некорректное имя systemd-юнита".into(),
                ));
            }
        }
        "package_installed" => {
            let bytes = trimmed.as_bytes();
            let first_ok = bytes
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
            let rest_ok = bytes.iter().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
            });
            if trimmed.len() > 128 || !first_ok || !rest_ok {
                return Err(PolicyError::Invalid("некорректное имя пакета".into()));
            }
        }
        "user_exists" | "group_exists" => {
            if !valid_os_name(trimmed) {
                return Err(PolicyError::Invalid(
                    "некорректное имя пользователя или группы".into(),
                ));
            }
        }
        "docker_container_running" => {
            if !valid_docker_target(trimmed) {
                return Err(PolicyError::Invalid(
                    "некорректное имя или id контейнера".into(),
                ));
            }
        }
        "file_exists" => {
            if !trimmed.starts_with('/') {
                return Err(PolicyError::Invalid(
                    "путь для file_exists должен быть абсолютным".into(),
                ));
            }
            if Path::new(trimmed)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(PolicyError::Invalid(
                    "путь не должен содержать переходы ..".into(),
                ));
            }
        }
        _ => {}
    }
    Ok(trimmed.to_string())
}

fn normalize_scope(kind: &str, scope: Option<&str>) -> Result<Option<String>, PolicyError> {
    let scope = scope.map(str::trim).filter(|s| !s.is_empty());
    if matches!(kind, "service_active" | "service_enabled") {
        let s = scope.unwrap_or("system");
        if !matches!(s, "system" | "user") {
            return Err(PolicyError::Invalid(
                "scope должен быть system или user".into(),
            ));
        }
        Ok(Some(s.to_string()))
    } else if scope.is_some() {
        Err(PolicyError::Invalid(
            "scope допустим только для типов service_active и service_enabled".into(),
        ))
    } else {
        Ok(None)
    }
}

fn map_db(e: sqlx::Error) -> PolicyError {
    PolicyError::Internal(format!("база политик: {e}"))
}

async fn find_row(pool: &SqlitePool, id: &str) -> Result<PolicyRow, PolicyError> {
    sqlx::query_as::<_, PolicyRow>(
        "SELECT id, name, kind, target, scope, enabled, created_at_ms, updated_at_ms \
         FROM policies WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(map_db)?
    .ok_or_else(|| PolicyError::NotFound(format!("политика не найдена: {id}")))
}

pub async fn list_policies(pool: &SqlitePool) -> Result<PolicyListResponse, PolicyError> {
    let rows = sqlx::query_as::<_, PolicyRow>(
        "SELECT id, name, kind, target, scope, enabled, created_at_ms, updated_at_ms \
         FROM policies ORDER BY created_at_ms ASC, id ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(map_db)?;
    Ok(PolicyListResponse {
        policies: rows.into_iter().map(Policy::from).collect(),
    })
}

pub async fn create_policy(
    pool: &SqlitePool,
    req: &PolicyCreateRequest,
) -> Result<Policy, PolicyError> {
    let name = validate_name(&req.name)?;
    let kind = validate_kind(&req.kind)?;
    let target = validate_target(&kind, &req.target)?;
    let scope = normalize_scope(&kind, req.scope.as_deref())?;
    let enabled = req.enabled.unwrap_or(true);
    let dup: Option<(String,)> =
        sqlx::query_as("SELECT id FROM policies WHERE lower(name) = lower(?) LIMIT 1")
            .bind(&name)
            .fetch_optional(pool)
            .await
            .map_err(map_db)?;
    if dup.is_some() {
        return Err(PolicyError::Invalid(format!(
            "политика с названием «{name}» уже существует"
        )));
    }
    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM policies")
        .fetch_one(pool)
        .await
        .map_err(map_db)?;
    if count >= MAX_POLICIES {
        return Err(PolicyError::Invalid(format!(
            "достигнут лимит политик: {MAX_POLICIES}"
        )));
    }
    let now = now_ms();
    let id = format!("pol_{now}_{}", random_token(6));
    sqlx::query(
        "INSERT INTO policies (id, name, kind, target, scope, enabled, created_at_ms, updated_at_ms) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&kind)
    .bind(&target)
    .bind(&scope)
    .bind(i64::from(enabled))
    .bind(now as i64)
    .bind(now as i64)
    .execute(pool)
    .await
    .map_err(map_db)?;
    Ok(Policy {
        id,
        name,
        kind,
        target,
        scope,
        enabled,
        created_at_ms: now,
        updated_at_ms: now,
    })
}

pub async fn update_policy(
    pool: &SqlitePool,
    req: &PolicyUpdateRequest,
) -> Result<Policy, PolicyError> {
    let id = req.id.trim();
    if id.is_empty() {
        return Err(PolicyError::Invalid("id политики обязателен".into()));
    }
    let row = find_row(pool, id).await?;
    let name = match &req.name {
        Some(name) => validate_name(name)?,
        None => row.name.clone(),
    };
    if name.to_lowercase() != row.name.to_lowercase() {
        let dup: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM policies WHERE lower(name) = lower(?) AND id <> ? LIMIT 1",
        )
        .bind(&name)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(map_db)?;
        if dup.is_some() {
            return Err(PolicyError::Invalid(format!(
                "политика с названием «{name}» уже существует"
            )));
        }
    }
    let kind = match &req.kind {
        Some(kind) => validate_kind(kind)?,
        None => row.kind.clone(),
    };
    let target = match &req.target {
        Some(target) => validate_target(&kind, target)?,
        None => validate_target(&kind, &row.target)?,
    };
    let scope_input = match &req.scope {
        Some(scope) => Some(scope.clone()),
        None if kind == row.kind => row.scope.clone(),
        None => None,
    };
    let scope = normalize_scope(&kind, scope_input.as_deref())?;
    let enabled = req.enabled.unwrap_or(row.enabled != 0);
    let now = now_ms();
    sqlx::query(
        "UPDATE policies SET name = ?, kind = ?, target = ?, scope = ?, enabled = ?, updated_at_ms = ? \
         WHERE id = ?",
    )
    .bind(&name)
    .bind(&kind)
    .bind(&target)
    .bind(&scope)
    .bind(i64::from(enabled))
    .bind(now as i64)
    .bind(id)
    .execute(pool)
    .await
    .map_err(map_db)?;
    Ok(Policy {
        id: row.id,
        name,
        kind,
        target,
        scope,
        enabled,
        created_at_ms: row.created_at_ms as u64,
        updated_at_ms: now,
    })
}

pub async fn delete_policy(
    pool: &SqlitePool,
    id: &str,
) -> Result<PolicyDeleteResponse, PolicyError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(PolicyError::Invalid("id политики обязателен".into()));
    }
    let result = sqlx::query("DELETE FROM policies WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await
        .map_err(map_db)?;
    Ok(PolicyDeleteResponse {
        deleted: result.rows_affected() > 0,
    })
}

fn truncate_observed(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out: String = trimmed.chars().take(OBSERVED_LIMIT).collect();
    if trimmed.chars().count() > OBSERVED_LIMIT {
        out.push('…');
    }
    Some(out)
}

struct CmdOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

impl CmdOutput {
    fn detail(&self) -> String {
        if !self.stdout.is_empty() {
            self.stdout.clone()
        } else if !self.stderr.is_empty() {
            self.stderr.clone()
        } else {
            format!("код выхода {}", if self.success { 0 } else { 1 })
        }
    }
}

async fn run_command(bin: &str, args: &[String], timeout: Duration) -> Result<CmdOutput, String> {
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args).kill_on_drop(true);
    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| format!("{bin} не ответил за {} секунд", timeout.as_secs()))?
        .map_err(|e| format!("{bin} недоступен: {e}"))?;
    Ok(CmdOutput {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

async fn check_policy(env: &PolicyEnv, policy: &Policy) -> PolicyCheck {
    let (state, message, observed) = match policy.kind.as_str() {
        "service_active" | "service_enabled" => check_service(env, policy).await,
        "package_installed" => check_package(env, policy).await,
        "user_exists" => check_account(&env.passwd_path, &policy.target, false),
        "group_exists" => check_account(&env.group_path, &policy.target, true),
        "docker_container_running" => check_docker(env, policy).await,
        "file_exists" => check_file(&policy.target),
        other => (
            "error".into(),
            format!("неизвестный тип политики: {other}"),
            None,
        ),
    };
    PolicyCheck {
        policy_id: policy.id.clone(),
        name: policy.name.clone(),
        kind: policy.kind.clone(),
        target: policy.target.clone(),
        state,
        message,
        observed,
    }
}

async fn check_service(env: &PolicyEnv, policy: &Policy) -> (String, String, Option<String>) {
    let active = policy.kind == "service_active";
    let mut args = Vec::new();
    if policy.scope.as_deref() == Some("user") {
        args.push("--user".to_string());
    }
    args.push(if active { "is-active" } else { "is-enabled" }.into());
    args.push(policy.target.clone());
    let out = match run_command(&env.systemctl_bin, &args, env.command_timeout).await {
        Ok(o) => o,
        Err(e) => {
            return (
                "error".into(),
                format!("Не удалось проверить службу: {e}"),
                None,
            );
        }
    };
    let observed = truncate_observed(&out.detail());
    let ok = if active {
        out.success && out.stdout == "active"
    } else {
        out.success && out.stdout == "enabled"
    };
    if ok {
        (
            "ok".into(),
            if active {
                "Служба активна".into()
            } else {
                "Служба включена в автозапуск".into()
            },
            observed,
        )
    } else {
        (
            "drift".into(),
            if active {
                "Служба не активна".into()
            } else {
                "Служба не включена в автозапуск".into()
            },
            observed,
        )
    }
}

async fn check_package(env: &PolicyEnv, policy: &Policy) -> (String, String, Option<String>) {
    let args = vec![
        "-W".to_string(),
        "-f=${Status}".to_string(),
        policy.target.clone(),
    ];
    let out = match run_command(&env.dpkg_query_bin, &args, env.command_timeout).await {
        Ok(o) => o,
        Err(e) => {
            return (
                "error".into(),
                format!("Не удалось проверить пакет: {e}"),
                None,
            );
        }
    };
    let observed = truncate_observed(&out.detail());
    if out.success && out.stdout == "install ok installed" {
        ("ok".into(), "Пакет установлен".into(), observed)
    } else {
        ("drift".into(), "Пакет не установлен".into(), observed)
    }
}

fn check_account(path: &Path, target: &str, is_group: bool) -> (String, String, Option<String>) {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            return (
                "error".into(),
                format!(
                    "Не удалось прочитать {}: {e}",
                    if is_group {
                        "группы"
                    } else {
                        "пользователей"
                    }
                ),
                None,
            );
        }
    };
    let exists = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .any(|line| line.split(':').next() == Some(target));
    let label = if is_group {
        "Группа"
    } else {
        "Пользователь"
    };
    if exists {
        (
            "ok".into(),
            format!("{label} существует"),
            Some("найден".into()),
        )
    } else {
        (
            "drift".into(),
            format!("{label} отсутствует"),
            Some("не найден".into()),
        )
    }
}

async fn check_docker(env: &PolicyEnv, policy: &Policy) -> (String, String, Option<String>) {
    let args = vec![
        "inspect".to_string(),
        "--format".to_string(),
        "{{.State.Running}}".to_string(),
        policy.target.clone(),
    ];
    let out = match run_command(&env.docker_bin, &args, env.command_timeout).await {
        Ok(o) => o,
        Err(e) => {
            return (
                "error".into(),
                format!("Не удалось проверить контейнер: {e}"),
                None,
            );
        }
    };
    if out.success {
        let running = out.stdout == "true";
        let observed = truncate_observed(&out.stdout);
        if running {
            ("ok".into(), "Контейнер запущен".into(), observed)
        } else {
            ("drift".into(), "Контейнер не запущен".into(), observed)
        }
    } else {
        let detail = out.detail();
        if detail.contains("No such") {
            (
                "drift".into(),
                "Контейнер не найден".into(),
                truncate_observed(&detail),
            )
        } else {
            (
                "error".into(),
                "Не удалось проверить контейнер".into(),
                truncate_observed(&detail),
            )
        }
    }
}

fn check_file(target: &str) -> (String, String, Option<String>) {
    match std::fs::symlink_metadata(target) {
        Ok(_) => ("ok".into(), "Файл существует".into(), None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ("drift".into(), "Файл отсутствует".into(), None)
        }
        Err(e) => (
            "error".into(),
            format!("Не удалось проверить файл: {e}"),
            None,
        ),
    }
}

/// Evaluate all policies (or one by id) and return a drift report. Disabled policies are
/// counted as skipped. Read-only: never changes the host.
pub async fn evaluate_policies(
    pool: &SqlitePool,
    env: &PolicyEnv,
    only_id: Option<&str>,
) -> Result<PolicyReport, PolicyError> {
    let policies: Vec<Policy> = match only_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => vec![Policy::from(find_row(pool, id).await?)],
        None => list_policies(pool).await?.policies,
    };
    let mut report = PolicyReport {
        checked_at_ms: now_ms(),
        total: policies.len(),
        ok: 0,
        drift: 0,
        errors: 0,
        skipped: 0,
        checks: Vec::with_capacity(policies.len()),
    };
    for policy in &policies {
        let check = if policy.enabled {
            check_policy(env, policy).await
        } else {
            PolicyCheck {
                policy_id: policy.id.clone(),
                name: policy.name.clone(),
                kind: policy.kind.clone(),
                target: policy.target.clone(),
                state: "disabled".into(),
                message: "Политика отключена".into(),
                observed: None,
            }
        };
        match check.state.as_str() {
            "ok" => report.ok += 1,
            "drift" => report.drift += 1,
            "error" => report.errors += 1,
            _ => report.skipped += 1,
        }
        report.checks.push(check);
    }
    Ok(report)
}

/// Host-mutating actions used to repair drifted policies. Implemented by
/// [`HelperRemediator`] in production and by a fake in tests.
#[async_trait::async_trait]
pub trait PolicyRemediator: Send + Sync {
    async fn start_unit(&self, unit: &str) -> Result<(), String>;
    async fn enable_unit(&self, unit: &str) -> Result<(), String>;
    async fn install_package(&self, package: &str) -> Result<(), String>;
    async fn create_user(&self, username: &str) -> Result<(), String>;
    async fn create_group(&self, name: &str) -> Result<(), String>;
    async fn start_container(&self, target: &str) -> Result<(), String>;
}

/// Production remediator: service/package/account actions go through the typed root
/// helper; starting a Docker container uses the fixed `docker start <id>` argv.
#[derive(Clone)]
pub struct HelperRemediator {
    pub helper: Option<HelperClient>,
    pub docker_bin: String,
    pub command_timeout: Duration,
}

impl HelperRemediator {
    pub fn new(helper: Option<HelperClient>) -> Self {
        Self {
            helper,
            docker_bin: "docker".into(),
            command_timeout: Duration::from_secs(45),
        }
    }

    async fn call_helper(&self, request: HelperRequest) -> Result<(), String> {
        let helper = self
            .helper
            .as_ref()
            .ok_or_else(|| "trihelm-helper недоступен: клиент helper не настроен".to_string())?;
        helper
            .call(request)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[async_trait::async_trait]
impl PolicyRemediator for HelperRemediator {
    async fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.call_helper(HelperRequest::SystemdAction {
            scope: "system".into(),
            unit: unit.to_string(),
            action: "start".into(),
        })
        .await
    }

    async fn enable_unit(&self, unit: &str) -> Result<(), String> {
        self.call_helper(HelperRequest::SystemdAction {
            scope: "system".into(),
            unit: unit.to_string(),
            action: "enable".into(),
        })
        .await
    }

    async fn install_package(&self, package: &str) -> Result<(), String> {
        self.call_helper(HelperRequest::PackagesInstall {
            packages: vec![package.to_string()],
        })
        .await
    }

    async fn create_user(&self, username: &str) -> Result<(), String> {
        self.call_helper(HelperRequest::UsersCreate {
            username: username.to_string(),
            shell: None,
            groups: Vec::new(),
        })
        .await
    }

    async fn create_group(&self, name: &str) -> Result<(), String> {
        self.call_helper(HelperRequest::GroupsCreate {
            name: name.to_string(),
        })
        .await
    }

    async fn start_container(&self, target: &str) -> Result<(), String> {
        use std::process::Stdio;
        let mut cmd = tokio::process::Command::new(&self.docker_bin);
        cmd.args(["start", target])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let output = tokio::time::timeout(self.command_timeout, cmd.output())
            .await
            .map_err(|_| {
                format!(
                    "docker не ответил за {} секунд",
                    self.command_timeout.as_secs()
                )
            })?
            .map_err(|e| format!("docker недоступен: {e}"))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(if detail.is_empty() {
            "docker start завершился с ошибкой".into()
        } else {
            format!("docker start: {detail}")
        })
    }
}

enum RemediationFailure {
    Unsupported(String),
    Failed(String),
}

async fn remediate_one(
    remediator: &dyn PolicyRemediator,
    policy: &Policy,
) -> (String, Result<(), RemediationFailure>) {
    match policy.kind.as_str() {
        "service_active" => {
            if policy.scope.as_deref() == Some("user") {
                return (
                    "—".into(),
                    Err(RemediationFailure::Unsupported(
                        "Автоисправление пользовательских служб не поддерживается".into(),
                    )),
                );
            }
            let action = format!("systemctl start {}", policy.target);
            (
                action,
                remediator
                    .start_unit(&policy.target)
                    .await
                    .map_err(RemediationFailure::Failed),
            )
        }
        "service_enabled" => {
            if policy.scope.as_deref() == Some("user") {
                return (
                    "—".into(),
                    Err(RemediationFailure::Unsupported(
                        "Автоисправление пользовательских служб не поддерживается".into(),
                    )),
                );
            }
            let action = format!("systemctl enable {}", policy.target);
            (
                action,
                remediator
                    .enable_unit(&policy.target)
                    .await
                    .map_err(RemediationFailure::Failed),
            )
        }
        "package_installed" => {
            let action = format!("apt-get install {}", policy.target);
            (
                action,
                remediator
                    .install_package(&policy.target)
                    .await
                    .map_err(RemediationFailure::Failed),
            )
        }
        "user_exists" => {
            let action = format!("useradd -m {}", policy.target);
            (
                action,
                remediator
                    .create_user(&policy.target)
                    .await
                    .map_err(RemediationFailure::Failed),
            )
        }
        "group_exists" => {
            let action = format!("groupadd {}", policy.target);
            (
                action,
                remediator
                    .create_group(&policy.target)
                    .await
                    .map_err(RemediationFailure::Failed),
            )
        }
        "docker_container_running" => {
            let action = format!("docker start {}", policy.target);
            (
                action,
                remediator
                    .start_container(&policy.target)
                    .await
                    .map_err(RemediationFailure::Failed),
            )
        }
        "file_exists" => (
            "—".into(),
            Err(RemediationFailure::Unsupported(
                "Автоисправление для file_exists не поддерживается: создайте файл вручную".into(),
            )),
        ),
        other => (
            "—".into(),
            Err(RemediationFailure::Unsupported(format!(
                "Автоисправление для типа {other} не поддерживается"
            ))),
        ),
    }
}

/// Apply safe remediation actions to drifted policies and re-check each affected policy.
/// Requires the caller to have verified TOTP step-up and `policy.control`.
pub async fn remediate_policies(
    pool: &SqlitePool,
    env: &PolicyEnv,
    remediator: &dyn PolicyRemediator,
    only_id: Option<&str>,
) -> Result<PolicyRemediateResponse, PolicyError> {
    let policies: Vec<Policy> = match only_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => vec![Policy::from(find_row(pool, id).await?)],
        None => list_policies(pool).await?.policies,
    };
    let mut response = PolicyRemediateResponse {
        remediated_at_ms: now_ms(),
        total: policies.len(),
        remediated: 0,
        skipped: 0,
        unsupported: 0,
        errors: 0,
        results: Vec::with_capacity(policies.len()),
    };
    for policy in &policies {
        let check = if policy.enabled {
            check_policy(env, policy).await
        } else {
            PolicyCheck {
                policy_id: policy.id.clone(),
                name: policy.name.clone(),
                kind: policy.kind.clone(),
                target: policy.target.clone(),
                state: "disabled".into(),
                message: "Политика отключена".into(),
                observed: None,
            }
        };
        let mut result = PolicyRemediation {
            policy_id: policy.id.clone(),
            name: policy.name.clone(),
            kind: policy.kind.clone(),
            target: policy.target.clone(),
            action: "—".into(),
            state: "skipped".into(),
            message: String::new(),
            observed: check.observed.clone(),
        };
        match check.state.as_str() {
            "ok" => {
                result.state = "skipped".into();
                result.message = "Соответствует, исправление не требуется".into();
                response.skipped += 1;
            }
            "disabled" => {
                result.state = "skipped".into();
                result.message = "Политика отключена".into();
                response.skipped += 1;
            }
            "error" => {
                result.state = "error".into();
                result.message = format!("Проверка завершилась ошибкой: {}", check.message);
                response.errors += 1;
            }
            _ => {
                let (action, outcome) = remediate_one(remediator, policy).await;
                result.action = action;
                match outcome {
                    Ok(()) => {
                        let after = check_policy(env, policy).await;
                        result.observed = after.observed;
                        if after.state == "ok" {
                            result.state = "remediated".into();
                            result.message = "Дрейф устранён".into();
                            response.remediated += 1;
                        } else {
                            result.state = "error".into();
                            result.message = format!(
                                "Действие выполнено, но состояние не соответствует: {}",
                                after.message
                            );
                            response.errors += 1;
                        }
                    }
                    Err(RemediationFailure::Unsupported(message)) => {
                        result.state = "unsupported".into();
                        result.message = message;
                        response.unsupported += 1;
                    }
                    Err(RemediationFailure::Failed(message)) => {
                        result.state = "error".into();
                        result.message = message;
                        response.errors += 1;
                    }
                }
            }
        }
        response.results.push(result);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn test_env(root: &Path) -> PolicyEnv {
        let passwd = root.join("passwd");
        let group = root.join("group");
        std::fs::write(
            &passwd,
            "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
        )
        .unwrap();
        std::fs::write(&group, "root:x:0:\ndocker:x:999:alice\n").unwrap();
        let systemctl = write_executable(
            root,
            "systemctl",
            "#!/bin/sh\ncase \"$*\" in\n  *\"is-active\"*good.service*) echo active; exit 0;;\n  *\"is-active\"*bad.service*) echo inactive; exit 3;;\n  *\"is-enabled\"*good.service*) echo enabled; exit 0;;\n  *\"is-enabled\"*bad.service*) echo disabled; exit 1;;\n  *) echo unknown; exit 4;;\nesac\n",
        );
        let dpkg = write_executable(
            root,
            "dpkg-query",
            "#!/bin/sh\ncase \"$*\" in\n  *installed-pkg*) echo 'install ok installed'; exit 0;;\n  *) echo 'dpkg-query: no packages found'; exit 1;;\nesac\n",
        );
        let docker = write_executable(
            root,
            "docker",
            "#!/bin/sh\ncase \"$*\" in\n  *web*) echo true; exit 0;;\n  *stopped*) echo false; exit 0;;\n  *missing*) echo 'Error response from daemon: No such object' >&2; exit 1;;\n  *) echo 'daemon unreachable' >&2; exit 1;;\nesac\n",
        );
        PolicyEnv {
            systemctl_bin: systemctl.to_string_lossy().to_string(),
            dpkg_query_bin: dpkg.to_string_lossy().to_string(),
            docker_bin: docker.to_string_lossy().to_string(),
            passwd_path: passwd,
            group_path: group,
            command_timeout: Duration::from_secs(5),
        }
    }

    async fn insert(
        pool: &SqlitePool,
        name: &str,
        kind: &str,
        target: &str,
        scope: Option<&str>,
    ) -> Policy {
        create_policy(
            pool,
            &PolicyCreateRequest {
                name: name.into(),
                kind: kind.into(),
                target: target.into(),
                scope: scope.map(str::to_string),
                enabled: None,
            },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn crud_validates_names_kinds_targets_and_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::storage::open_db(&dir.path().join("trihelm.db"))
            .await
            .unwrap();
        let p = insert(&pool, "Root", "user_exists", "root", None).await;
        assert!(p.id.starts_with("pol_"));
        assert_eq!(p.scope, None);
        assert!(p.enabled);
        assert_eq!(list_policies(&pool).await.unwrap().policies.len(), 1);

        // Duplicate name (case-insensitive) and invalid fields are rejected.
        let dup = create_policy(
            &pool,
            &PolicyCreateRequest {
                name: " root ".into(),
                kind: "user_exists".into(),
                target: "alice".into(),
                scope: None,
                enabled: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(dup, PolicyError::Invalid(_)));
        for (name, kind, target, scope) in [
            ("x", "bogus", "root", None),
            ("x", "service_active", "bad unit!", None),
            ("x", "service_active", "nginx.service", Some("global")),
            ("x", "package_installed", "Bad/Name", None),
            ("x", "user_exists", "Root", None),
            ("x", "docker_container_running", "../escape", None),
            ("x", "file_exists", "/etc/../etc/passwd", None),
            ("x", "file_exists", "relative/path", None),
            ("x", "user_exists", "root", Some("user")),
        ] {
            let err = create_policy(
                &pool,
                &PolicyCreateRequest {
                    name: name.into(),
                    kind: kind.into(),
                    target: target.into(),
                    scope: scope.map(str::to_string),
                    enabled: None,
                },
            )
            .await
            .unwrap_err();
            assert!(matches!(err, PolicyError::Invalid(_)), "{kind} {target}");
        }

        // Default scope for services is system; explicit user scope is kept.
        let svc = insert(&pool, "Nginx", "service_enabled", "nginx.service", None).await;
        assert_eq!(svc.scope.as_deref(), Some("system"));
        let user_svc = insert(
            &pool,
            "User svc",
            "service_active",
            "app.service",
            Some("user"),
        )
        .await;
        assert_eq!(user_svc.scope.as_deref(), Some("user"));

        let updated = update_policy(
            &pool,
            &PolicyUpdateRequest {
                id: p.id.clone(),
                name: Some("Root account".into()),
                kind: None,
                target: None,
                scope: None,
                enabled: Some(false),
            },
        )
        .await
        .unwrap();
        assert_eq!(updated.name, "Root account");
        assert!(!updated.enabled);
        assert_eq!(updated.created_at_ms, p.created_at_ms);

        // Kind change resets service scope and validates the new target.
        let changed = update_policy(
            &pool,
            &PolicyUpdateRequest {
                id: svc.id.clone(),
                name: None,
                kind: Some("package_installed".into()),
                target: Some("nginx".into()),
                scope: None,
                enabled: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(changed.kind, "package_installed");
        assert_eq!(changed.scope, None);
        let bottom = update_policy(
            &pool,
            &PolicyUpdateRequest {
                id: changed.id.clone(),
                name: None,
                kind: Some("service_active".into()),
                target: Some("nginx.service".into()),
                scope: None,
                enabled: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(bottom.scope.as_deref(), Some("system"));
        assert!(matches!(
            update_policy(
                &pool,
                &PolicyUpdateRequest {
                    id: "pol_missing".into(),
                    name: None,
                    kind: None,
                    target: None,
                    scope: None,
                    enabled: None,
                }
            )
            .await
            .unwrap_err(),
            PolicyError::NotFound(_)
        ));

        assert!(delete_policy(&pool, &p.id).await.unwrap().deleted);
        assert!(!delete_policy(&pool, &p.id).await.unwrap().deleted);
        pool.close().await;
    }

    #[tokio::test]
    async fn evaluation_reports_ok_drift_errors_and_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::storage::open_db(&dir.path().join("trihelm.db"))
            .await
            .unwrap();
        let env = test_env(dir.path());
        let existing = dir.path().join("exists.conf");
        std::fs::write(&existing, "x").unwrap();
        let missing = dir.path().join("missing.conf");

        insert(
            &pool,
            "svc active ok",
            "service_active",
            "good.service",
            None,
        )
        .await;
        insert(
            &pool,
            "svc active drift",
            "service_active",
            "bad.service",
            None,
        )
        .await;
        insert(
            &pool,
            "svc enabled ok",
            "service_enabled",
            "good.service",
            None,
        )
        .await;
        insert(
            &pool,
            "svc enabled drift",
            "service_enabled",
            "bad.service",
            Some("user"),
        )
        .await;
        insert(&pool, "pkg ok", "package_installed", "installed-pkg", None).await;
        insert(&pool, "pkg drift", "package_installed", "absent-pkg", None).await;
        insert(&pool, "user ok", "user_exists", "alice", None).await;
        insert(&pool, "user drift", "user_exists", "bob", None).await;
        insert(&pool, "group ok", "group_exists", "docker", None).await;
        insert(&pool, "group drift", "group_exists", "missing", None).await;
        insert(&pool, "docker ok", "docker_container_running", "web", None).await;
        insert(
            &pool,
            "docker stopped",
            "docker_container_running",
            "stopped",
            None,
        )
        .await;
        insert(
            &pool,
            "docker missing",
            "docker_container_running",
            "missing",
            None,
        )
        .await;
        let missing_str = missing.to_string_lossy().to_string();
        insert(
            &pool,
            "file ok",
            "file_exists",
            &existing.to_string_lossy(),
            None,
        )
        .await;
        insert(&pool, "file drift", "file_exists", &missing_str, None).await;
        let disabled = insert(&pool, "disabled", "user_exists", "ghost", None).await;
        update_policy(
            &pool,
            &PolicyUpdateRequest {
                id: disabled.id.clone(),
                name: None,
                kind: None,
                target: None,
                scope: None,
                enabled: Some(false),
            },
        )
        .await
        .unwrap();

        let report = evaluate_policies(&pool, &env, None).await.unwrap();
        assert_eq!(report.total, 16);
        assert_eq!(report.ok, 7);
        assert_eq!(report.drift, 8);
        assert_eq!(report.errors, 0);
        assert_eq!(report.skipped, 1);
        let by_name = |name: &str| {
            report
                .checks
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("missing {name}"))
        };
        assert_eq!(by_name("svc active drift").state, "drift");
        assert_eq!(
            by_name("svc active drift").observed.as_deref(),
            Some("inactive")
        );
        assert_eq!(by_name("svc enabled drift").state, "drift");
        assert_eq!(by_name("pkg drift").state, "drift");
        assert_eq!(by_name("docker missing").state, "drift");
        assert_eq!(by_name("file drift").state, "drift");
        assert_eq!(by_name("disabled").state, "disabled");
        assert_eq!(by_name("svc active ok").state, "ok");

        // Single-policy evaluation and not found handling.
        let one = insert(&pool, "single", "user_exists", "alice", None).await;
        let single = evaluate_policies(&pool, &env, Some(&one.id)).await.unwrap();
        assert_eq!(single.total, 1);
        assert_eq!(single.ok, 1);
        assert!(matches!(
            evaluate_policies(&pool, &env, Some("pol_nope"))
                .await
                .unwrap_err(),
            PolicyError::NotFound(_)
        ));

        // Missing binary is an evaluation error, not drift.
        let bad_env = PolicyEnv {
            systemctl_bin: dir
                .path()
                .join("does-not-exist")
                .to_string_lossy()
                .to_string(),
            ..env.clone()
        };
        let report = evaluate_policies(&pool, &bad_env, Some(&one.id))
            .await
            .unwrap();
        assert_eq!(report.ok, 1, "user_exists does not use systemctl");
        let svc_report = evaluate_policies(
            &pool,
            &bad_env,
            Some(
                &list_policies(&pool)
                    .await
                    .unwrap()
                    .policies
                    .iter()
                    .find(|p| p.kind == "service_active")
                    .unwrap()
                    .id,
            ),
        )
        .await
        .unwrap();
        assert_eq!(svc_report.errors, 1);
        pool.close().await;
    }

    struct FakeRemediator {
        root: PathBuf,
        fail: bool,
        calls: std::sync::Mutex<Vec<String>>,
    }

    impl FakeRemediator {
        fn new(root: &Path) -> Self {
            Self {
                root: root.to_path_buf(),
                fail: false,
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn record(&self, call: &str) -> Result<(), String> {
            self.calls.lock().unwrap().push(call.to_string());
            if self.fail {
                return Err(format!("{call} failed"));
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl PolicyRemediator for FakeRemediator {
        async fn start_unit(&self, unit: &str) -> Result<(), String> {
            self.record(&format!("start_unit:{unit}"))?;
            std::fs::write(self.root.join("state-active"), "1").unwrap();
            Ok(())
        }
        async fn enable_unit(&self, unit: &str) -> Result<(), String> {
            self.record(&format!("enable_unit:{unit}"))?;
            std::fs::write(self.root.join("state-enabled"), "1").unwrap();
            Ok(())
        }
        async fn install_package(&self, package: &str) -> Result<(), String> {
            self.record(&format!("install_package:{package}"))?;
            std::fs::write(self.root.join("state-pkg"), "1").unwrap();
            Ok(())
        }
        async fn create_user(&self, username: &str) -> Result<(), String> {
            self.record(&format!("create_user:{username}"))?;
            let path = self.root.join("passwd");
            let mut text = std::fs::read_to_string(&path).unwrap();
            text.push_str(&format!(
                "{username}:x:1503:1503::/home/{username}:/bin/sh\n"
            ));
            std::fs::write(&path, text).unwrap();
            Ok(())
        }
        async fn create_group(&self, name: &str) -> Result<(), String> {
            self.record(&format!("create_group:{name}"))?;
            let path = self.root.join("group");
            let mut text = std::fs::read_to_string(&path).unwrap();
            text.push_str(&format!("{name}:x:1503:\n"));
            std::fs::write(&path, text).unwrap();
            Ok(())
        }
        async fn start_container(&self, target: &str) -> Result<(), String> {
            self.record(&format!("start_container:{target}"))?;
            std::fs::write(self.root.join("state-docker"), "1").unwrap();
            Ok(())
        }
    }

    fn dynamic_env(root: &Path) -> PolicyEnv {
        let passwd = root.join("passwd");
        let group = root.join("group");
        std::fs::write(&passwd, "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        std::fs::write(&group, "root:x:0:\n").unwrap();
        let systemctl = write_executable(
            root,
            "systemctl",
            "#!/bin/sh\ncase \"$*\" in\n  *\"is-active\"*svc.service*) if [ -f \"$(dirname \"$0\")/state-active\" ]; then echo active; exit 0; else echo inactive; exit 3; fi;;\n  *\"is-enabled\"*svc.service*) if [ -f \"$(dirname \"$0\")/state-enabled\" ]; then echo enabled; exit 0; else echo disabled; exit 1; fi;;\n  *) echo unknown; exit 4;;\nesac\n",
        );
        let dpkg = write_executable(
            root,
            "dpkg-query",
            "#!/bin/sh\nif [ -f \"$(dirname \"$0\")/state-pkg\" ]; then echo 'install ok installed'; exit 0; else echo 'not installed'; exit 1; fi\n",
        );
        let docker = write_executable(
            root,
            "docker",
            "#!/bin/sh\nif [ -f \"$(dirname \"$0\")/state-docker\" ]; then echo true; exit 0; else echo false; exit 0; fi\n",
        );
        PolicyEnv {
            systemctl_bin: systemctl.to_string_lossy().to_string(),
            dpkg_query_bin: dpkg.to_string_lossy().to_string(),
            docker_bin: docker.to_string_lossy().to_string(),
            passwd_path: passwd,
            group_path: group,
            command_timeout: Duration::from_secs(5),
        }
    }

    #[tokio::test]
    async fn remediation_fixes_drift_rechecks_and_skips_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::storage::open_db(&dir.path().join("trihelm.db"))
            .await
            .unwrap();
        let env = dynamic_env(dir.path());
        let remediator = FakeRemediator::new(dir.path());
        insert(
            &pool,
            "service active",
            "service_active",
            "svc.service",
            None,
        )
        .await;
        insert(
            &pool,
            "service enabled",
            "service_enabled",
            "svc.service",
            None,
        )
        .await;
        insert(&pool, "package", "package_installed", "nginx", None).await;
        insert(&pool, "user", "user_exists", "deploy", None).await;
        insert(&pool, "group", "group_exists", "ops", None).await;
        insert(&pool, "container", "docker_container_running", "web", None).await;
        insert(
            &pool,
            "missing file",
            "file_exists",
            "/tmp/does-not-exist-trh",
            None,
        )
        .await;
        let ok_file = dir.path().join("present.conf");
        std::fs::write(&ok_file, "x").unwrap();
        insert(
            &pool,
            "present file",
            "file_exists",
            &ok_file.to_string_lossy(),
            None,
        )
        .await;

        let response = remediate_policies(&pool, &env, &remediator, None)
            .await
            .unwrap();
        assert_eq!(response.total, 8);
        assert_eq!(response.remediated, 6);
        assert_eq!(response.skipped, 1);
        assert_eq!(response.unsupported, 1);
        assert_eq!(response.errors, 0);
        let result = |name: &str| {
            response
                .results
                .iter()
                .find(|r| r.name == name)
                .unwrap_or_else(|| panic!("missing {name}"))
        };
        assert_eq!(result("service active").state, "remediated");
        assert_eq!(
            result("service active").action,
            "systemctl start svc.service"
        );
        assert_eq!(result("package").state, "remediated");
        assert_eq!(result("user").state, "remediated");
        assert_eq!(result("missing file").state, "unsupported");
        assert_eq!(result("present file").state, "skipped");
        let calls = remediator.calls.lock().unwrap().clone();
        assert!(calls.contains(&"start_unit:svc.service".to_string()));
        assert!(calls.contains(&"enable_unit:svc.service".to_string()));
        assert!(calls.contains(&"install_package:nginx".to_string()));
        assert!(calls.contains(&"create_user:deploy".to_string()));
        assert!(calls.contains(&"create_group:ops".to_string()));
        assert!(calls.contains(&"start_container:web".to_string()));

        // Everything fixable now evaluates clean.
        let report = evaluate_policies(&pool, &env, None).await.unwrap();
        assert_eq!(report.drift, 1, "unsupported file_exists stays in drift");
        assert_eq!(report.errors, 0);
        assert_eq!(report.ok, 7);

        // Single-policy remediation includes the skipped present policy.
        let one = remediate_policies(&pool, &env, &remediator, Some("pol_missing")).await;
        assert!(matches!(one.unwrap_err(), PolicyError::NotFound(_)));

        // Failures are reported as errors and keep the drift visible.
        let fail_dir = tempfile::tempdir().unwrap();
        let fail_pool = crate::storage::open_db(&fail_dir.path().join("trihelm.db"))
            .await
            .unwrap();
        // Reuse the scripts/config files in the first dir's env but point state at fail_dir
        // is not needed: failed remediator does not change the state file in dir.
        insert(&fail_pool, "user fail", "user_exists", "ghost", None).await;
        let mut failing = FakeRemediator::new(dir.path());
        failing.fail = true;
        let failed = remediate_policies(&fail_pool, &env, &failing, None)
            .await
            .unwrap();
        assert_eq!(failed.errors, 1);
        assert_eq!(failed.remediated, 0);
        assert!(failed.results[0].message.contains("failed"));
        fail_pool.close().await;
        pool.close().await;
    }
}
