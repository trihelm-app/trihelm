//! Docker module: containers list, details, stats, start/stop/restart, logs and compose control.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use trihelm_core::{CallContext, ConfirmKind, Handler, MethodSpec, Module, ModuleRegistry};
use trihelm_protocol::{
    ComposeActionRequest, ComposeActionResponse, ComposeListResponse, ComposeProject,
    ContainerActionRequest, ContainerDetail, ContainerGetRequest, ContainerLogsRequest,
    ContainerLogsResponse, ContainerMount, ContainerPort, ContainerStats, ContainerStatsRequest,
    ContainerSummary, ContainersResponse, ERR_FORBIDDEN, ModuleManifest, OpsActionResponse,
    PermissionSpec, RpcError, StackDeployRequest, StackDeployResponse, StackInfo,
    StackListResponse, StackTemplate, StackTemplateListResponse, UiContribution,
};

#[derive(Clone)]
pub struct DockerModule {
    stacks_dir: PathBuf,
    docker_bin: String,
    git_bin: String,
}

impl Default for DockerModule {
    fn default() -> Self {
        Self::new()
    }
}

impl DockerModule {
    pub fn new() -> Self {
        Self {
            stacks_dir: PathBuf::new(),
            docker_bin: "docker".into(),
            git_bin: "git".into(),
        }
    }

    /// Directory where managed stacks (templates, inline compose, Git) are stored.
    pub fn with_stacks_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.stacks_dir = dir.into();
        self
    }

    /// Override binaries (tests / podman-style setups).
    pub fn with_binaries(mut self, docker: impl Into<String>, git: impl Into<String>) -> Self {
        self.docker_bin = docker.into();
        self.git_bin = git.into();
        self
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

async fn run_docker_bin<S: AsRef<OsStr>>(
    bin: &str,
    args: &[S],
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args).kill_on_drop(true);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| format!("Docker не ответил за {} секунд", timeout.as_secs()))?
        .map_err(|e| format!("docker недоступен: {e}"))
}

/// Built-in app catalog: small self-hosted compose stacks that can be deployed in one
/// click (images are official/upstream project images from Docker Hub).
pub fn builtin_templates() -> Vec<StackTemplate> {
    vec![
        StackTemplate {
            id: "nginx".into(),
            title: "Nginx".into(),
            description: "Веб-сервер и обратный прокси на порту 8080.".into(),
            category: "web".into(),
            default_project: "nginx".into(),
            compose_yaml: "services:\n  nginx:\n    image: nginx:alpine\n    restart: unless-stopped\n    ports:\n      - \"8080:80\"\n".into(),
        },
        StackTemplate {
            id: "uptime-kuma".into(),
            title: "Uptime Kuma".into(),
            description: "Мониторинг доступности сервисов с веб-интерфейсом на порту 3001.".into(),
            category: "monitoring".into(),
            default_project: "uptime-kuma".into(),
            compose_yaml: "services:\n  uptime-kuma:\n    image: louislam/uptime-kuma:1\n    restart: unless-stopped\n    ports:\n      - \"3001:3001\"\n    volumes:\n      - uptime-kuma:/app/data\nvolumes:\n  uptime-kuma:\n".into(),
        },
        StackTemplate {
            id: "vaultwarden".into(),
            title: "Vaultwarden".into(),
            description: "Лёгкий сервер паролей, совместимый с Bitwarden, на порту 8222.".into(),
            category: "security".into(),
            default_project: "vaultwarden".into(),
            compose_yaml: "services:\n  vaultwarden:\n    image: vaultwarden/server:latest\n    restart: unless-stopped\n    ports:\n      - \"8222:80\"\n    volumes:\n      - vaultwarden:/data\nvolumes:\n  vaultwarden:\n".into(),
        },
        StackTemplate {
            id: "redis".into(),
            title: "Redis".into(),
            description: "In-memory хранилище Redis 7 на порту 6379 (том data).".into(),
            category: "database".into(),
            default_project: "redis".into(),
            compose_yaml: "services:\n  redis:\n    image: redis:7-alpine\n    restart: unless-stopped\n    ports:\n      - \"6379:6379\"\n    volumes:\n      - redis-data:/data\nvolumes:\n  redis-data:\n".into(),
        },
    ]
}

async fn templates_list(_ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    Ok(json!(StackTemplateListResponse {
        templates: builtin_templates()
    }))
}

fn valid_relative_compose_path(raw: &str) -> Option<String> {
    let path = raw.trim();
    if path.is_empty() || path.len() > 200 || path.starts_with('/') || path.contains('\\') {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        parts.push(part);
    }
    Some(parts.join("/"))
}

fn valid_git_url(raw: &str) -> bool {
    let url = raw.trim();
    if url.is_empty()
        || url.len() > 500
        || url.starts_with('-')
        || url.contains(char::is_whitespace)
    {
        return false;
    }
    if url.starts_with('/') {
        return true;
    }
    if let Some(rest) = url.strip_prefix("https://") {
        return !rest.trim_matches('/').is_empty();
    }
    if let Some(rest) = url.strip_prefix("ssh://") {
        return !rest.trim_matches('/').is_empty();
    }
    if let Some(rest) = url.strip_prefix("git@") {
        return rest.contains(':');
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let host = rest.split('/').next().unwrap_or("");
        let h = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
        return h == "localhost" || h == "127.0.0.1" || h == "[::1]";
    }
    false
}

fn valid_git_ref(raw: &str) -> bool {
    let r = raw.trim();
    !r.is_empty()
        && r.len() <= 128
        && !r.starts_with('-')
        && r.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        && !r.contains("..")
}

fn validate_stack_env(env: &std::collections::BTreeMap<String, String>) -> Result<(), RpcError> {
    if env.len() > 100 {
        return Err(RpcError::invalid_params(
            "env не может содержать больше 100 переменных",
        ));
    }
    for (key, value) in env {
        let mut chars = key.chars();
        let Some(first) = chars.next() else {
            return Err(RpcError::invalid_params("пустое имя переменной env"));
        };
        if key.len() > 64
            || !(first.is_ascii_alphabetic() || first == '_')
            || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(RpcError::invalid_params(format!(
                "некорректное имя переменной env: {key}"
            )));
        }
        if value.len() > 4096 || value.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
            return Err(RpcError::invalid_params(format!(
                "некорректное значение переменной env: {key}"
            )));
        }
    }
    Ok(())
}

fn render_stack_env(env: &std::collections::BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (key, value) in env {
        out.push_str(key);
        out.push('=');
        out.push_str(value);
        out.push('\n');
    }
    out
}

fn write_private_env(path: &Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text.as_bytes()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst)
        .map_err(|e| format!("Не удалось создать {}: {e}", dst.display()))?;
    let entries = std::fs::read_dir(src)
        .map_err(|e| format!("Не удалось прочитать {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let from = entry.path();
        let meta = entry.metadata().map_err(|e| e.to_string())?;
        let to = dst.join(&name);
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Симлинк в репозитории не поддерживается: {}",
                name.to_string_lossy()
            ));
        }
        if meta.is_dir() {
            copy_tree(&from, &to)?;
        } else if meta.is_file() {
            std::fs::copy(&from, &to)
                .map_err(|e| format!("Не удалось скопировать {}: {e}", from.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 != 0 {
                    let _ = std::fs::set_permissions(&to, meta.permissions());
                }
            }
        }
    }
    Ok(())
}

impl DockerModule {
    fn stacks_root(&self) -> Option<&Path> {
        if self.stacks_dir.as_os_str().is_empty() {
            None
        } else {
            Some(self.stacks_dir.as_path())
        }
    }

    async fn stack_list(&self, ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
        let Some(root) = self.stacks_root() else {
            return Ok(json!(StackListResponse {
                stacks: Vec::new(),
                error: Some("Каталог управляемых стеков не настроен".into()),
            }));
        };
        let mut stacks = Vec::new();
        let mut error = None;
        match std::fs::read_dir(root) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let meta_path = path.join(".trihelm-stack.json");
                    if let Ok(text) = std::fs::read_to_string(&meta_path)
                        && let Ok(mut info) = serde_json::from_str::<StackInfo>(&text)
                    {
                        if !ctx.allows_project(&info.project) {
                            continue;
                        }
                        info.directory = path.display().to_string();
                        info.compose_file = path.join(&info.compose_file).display().to_string();
                        stacks.push(info);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => error = Some(format!("Не удалось прочитать каталог стеков: {e}")),
        }
        stacks.sort_by(|a, b| a.project.cmp(&b.project));
        Ok(json!(StackListResponse { stacks, error }))
    }

    async fn stack_deploy(&self, ctx: CallContext, params: Value) -> Result<Value, RpcError> {
        let req: StackDeployRequest =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        if !valid_project(&req.project) {
            return Err(RpcError::invalid_params("Некорректное имя compose-проекта"));
        }
        if !ctx.allows_project(&req.project) {
            return Err(project_forbidden());
        }
        let Some(root) = self.stacks_root() else {
            return Err(RpcError::invalid_params(
                "Каталог управляемых стеков не настроен",
            ));
        };
        let source = req.source.trim().to_ascii_lowercase();
        if !matches!(source.as_str(), "template" | "compose" | "git") {
            return Err(RpcError::invalid_params(
                "Источник стека должен быть template, compose или git",
            ));
        }
        std::fs::create_dir_all(root)
            .map_err(|e| RpcError::internal(format!("Не удалось создать каталог стеков: {e}")))?;
        let target = root.join(&req.project);
        let mut compose_rel = "compose.yaml".to_string();
        let mut template_id = None;
        let mut git_url = None;
        let mut git_ref = None;
        validate_stack_env(&req.env)?;
        let env_text = render_stack_env(&req.env);
        let env_keys: Vec<String> = req.env.keys().cloned().collect();

        if source == "git" {
            let url = req.git_url.as_deref().map(str::trim).unwrap_or("");
            if !valid_git_url(url) {
                return Err(RpcError::invalid_params(
                    "Некорректный git URL (нужен https://, ssh://, git@, loopback http или абсолютный путь)",
                ));
            }
            let reference = req
                .git_ref
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(r) = reference
                && !valid_git_ref(r)
            {
                return Err(RpcError::invalid_params("Некорректное имя ветки/тега git"));
            }
            let custom_path = match req
                .compose_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(p) => Some(
                    valid_relative_compose_path(p)
                        .ok_or_else(|| RpcError::invalid_params("Некорректный compose_path"))?,
                ),
                None => None,
            };
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let tmp = root.join(format!(".tmp-{}-{nonce}", std::process::id()));
            let mut args: Vec<String> = vec!["clone".into(), "--depth".into(), "1".into()];
            if let Some(r) = reference {
                args.push("--branch".into());
                args.push(r.to_string());
            }
            args.push("--".into());
            args.push(url.to_string());
            args.push(tmp.display().to_string());
            let out =
                match run_docker_bin(&self.git_bin, &args, None, Duration::from_secs(120)).await {
                    Ok(out) => out,
                    Err(e) => {
                        return Ok(json!(StackDeployResponse {
                            ok: false,
                            message: format!("Не удалось запустить git: {e}"),
                            output: String::new(),
                            project: req.project,
                            source,
                            compose_file: String::new(),
                        }));
                    }
                };
            if !out.status.success() {
                let _ = std::fs::remove_dir_all(&tmp);
                let output = truncate_tail(&combined_output(&out.stdout, &out.stderr), 16 * 1024);
                return Ok(json!(StackDeployResponse {
                    ok: false,
                    message: "Не удалось склонировать репозиторий".into(),
                    output,
                    project: req.project,
                    source,
                    compose_file: String::new(),
                }));
            }
            let found = if let Some(p) = custom_path {
                if tmp.join(&p).is_file() {
                    Some(p)
                } else {
                    None
                }
            } else {
                [
                    "compose.yaml",
                    "compose.yml",
                    "docker-compose.yml",
                    "docker-compose.yaml",
                ]
                .into_iter()
                .find(|name| tmp.join(name).is_file())
                .map(str::to_string)
            };
            let Some(found_rel) = found else {
                let _ = std::fs::remove_dir_all(&tmp);
                return Ok(json!(StackDeployResponse {
                    ok: false,
                    message: "В репозитории не найден compose-файл".into(),
                    output: String::new(),
                    project: req.project,
                    source,
                    compose_file: String::new(),
                }));
            };
            let previous_env = std::fs::read_to_string(target.join(".env")).ok();
            if target.exists() {
                std::fs::remove_dir_all(&target).map_err(|e| {
                    RpcError::internal(format!("Не удалось обновить каталог стека: {e}"))
                })?;
            }
            if let Err(e) = copy_tree(&tmp, &target) {
                let _ = std::fs::remove_dir_all(&tmp);
                return Ok(json!(StackDeployResponse {
                    ok: false,
                    message: e,
                    output: String::new(),
                    project: req.project,
                    source,
                    compose_file: String::new(),
                }));
            }
            let _ = std::fs::remove_dir_all(&tmp);
            if env_text.is_empty() {
                if let Some(prev) = previous_env {
                    let _ = write_private_env(&target.join(".env"), &prev);
                }
            } else {
                let _ = write_private_env(&target.join(".env"), &env_text);
            }
            compose_rel = found_rel;
            git_url = Some(url.to_string());
            git_ref = reference.map(str::to_string);
        } else {
            let compose_yaml;
            if source == "template" {
                let Some(id) = req.template_id.as_deref() else {
                    return Err(RpcError::invalid_params("Не указан template_id"));
                };
                let Some(tpl) = builtin_templates().into_iter().find(|t| t.id == id) else {
                    return Err(RpcError::invalid_params(format!("Шаблон не найден: {id}")));
                };
                compose_yaml = tpl.compose_yaml;
                template_id = Some(id.to_string());
            } else {
                let yaml = req.compose_yaml.unwrap_or_default();
                if yaml.trim().is_empty() || yaml.len() > 64 * 1024 {
                    return Err(RpcError::invalid_params(
                        "compose_yaml должен быть непустым и не больше 64 КБ",
                    ));
                }
                if !yaml
                    .lines()
                    .any(|l| l.trim_start().starts_with("services:"))
                {
                    return Err(RpcError::invalid_params(
                        "compose_yaml должен содержать раздел services:",
                    ));
                }
                compose_yaml = yaml;
            }
            std::fs::create_dir_all(&target).map_err(|e| {
                RpcError::internal(format!("Не удалось создать каталог стека: {e}"))
            })?;
            std::fs::write(target.join("compose.yaml"), compose_yaml.as_bytes()).map_err(|e| {
                RpcError::internal(format!("Не удалось записать compose.yaml: {e}"))
            })?;
            if env_text.is_empty() {
                let _ = std::fs::remove_file(target.join(".env"));
            } else {
                write_private_env(&target.join(".env"), &env_text)
                    .map_err(|e| RpcError::internal(format!("Не удалось записать .env: {e}")))?;
            }
        }

        let compose_abs = target.join(&compose_rel);
        let info = StackInfo {
            project: req.project.clone(),
            source: source.clone(),
            directory: target.display().to_string(),
            compose_file: compose_rel.clone(),
            template_id,
            git_url,
            git_ref,
            env_keys,
        };
        if let Ok(meta) = serde_json::to_string_pretty(&info) {
            let _ = std::fs::write(target.join(".trihelm-stack.json"), meta);
        }
        let args = vec![
            "compose".to_string(),
            "-p".to_string(),
            req.project.clone(),
            "-f".to_string(),
            compose_abs.display().to_string(),
            "up".to_string(),
            "-d".to_string(),
            "--remove-orphans".to_string(),
        ];
        match run_docker_bin(
            &self.docker_bin,
            &args,
            Some(&target),
            Duration::from_secs(180),
        )
        .await
        {
            Ok(out) => {
                let output = truncate_tail(&combined_output(&out.stdout, &out.stderr), 16 * 1024);
                if out.status.success() {
                    Ok(json!(StackDeployResponse {
                        ok: true,
                        message: format!("Стек «{}» развёрнут", req.project),
                        output,
                        project: req.project,
                        source,
                        compose_file: compose_abs.display().to_string(),
                    }))
                } else {
                    Ok(json!(StackDeployResponse {
                        ok: false,
                        message: format!("Не удалось развернуть стек «{}»", req.project),
                        output,
                        project: req.project,
                        source,
                        compose_file: compose_abs.display().to_string(),
                    }))
                }
            }
            Err(e) => Ok(json!(StackDeployResponse {
                ok: false,
                message: friendly_error(&e),
                output: String::new(),
                project: req.project,
                source,
                compose_file: compose_abs.display().to_string(),
            })),
        }
    }
}

async fn docker_with_bin<S: AsRef<OsStr>>(bin: &str, args: &[S]) -> Result<String, String> {
    // `docker stop/restart -t 5` may wait up to 5s for SIGTERM before SIGKILL,
    // so keep enough headroom for the daemon round-trip as well.
    let out = run_docker_bin(bin, args, None, Duration::from_secs(20)).await?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() {
            format!("docker завершился с кодом {:?}", out.status.code())
        } else {
            err
        })
    }
}

/// Parse `docker ps` tab-separated rows.
///
/// Columns are ID, Names, Image, State, Status, Ports and optional compose Labels.
/// The last column is split with `splitn(7, '\t')` so tabs inside label values cannot
/// shift earlier columns.
pub fn parse_ps(text: &str) -> Vec<ContainerSummary> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| {
            let f: Vec<&str> = line.splitn(7, '\t').collect();
            if f.len() < 5 {
                return None;
            }
            let labels = f.get(6).map(|s| parse_labels(s)).unwrap_or_default();
            let label = |key: &str| {
                labels
                    .get(key)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            };
            Some(ContainerSummary {
                id: f[0].trim().to_string(),
                name: f[1].trim().to_string(),
                image: f[2].trim().to_string(),
                state: f[3].trim().to_string(),
                status: f[4].trim().to_string(),
                ports: f.get(5).map(|s| s.trim().to_string()).unwrap_or_default(),
                project: label("com.docker.compose.project"),
                service: label("com.docker.compose.service"),
            })
        })
        .collect()
}

// ---- inspect ----

#[derive(Deserialize, Default)]
struct RawInspect {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "Created", default)]
    created: Option<String>,
    #[serde(rename = "Path", default)]
    path: Option<String>,
    #[serde(rename = "Args", default)]
    args: Option<Vec<String>>,
    #[serde(rename = "State", default)]
    state: Option<RawInspectState>,
    #[serde(rename = "Image", default)]
    image_id: Option<String>,
    #[serde(rename = "Name", default)]
    name: Option<String>,
    #[serde(rename = "HostConfig", default)]
    host_config: Option<RawHostConfig>,
    #[serde(rename = "Config", default)]
    config: Option<RawConfig>,
    #[serde(rename = "NetworkSettings", default)]
    network_settings: Option<RawNetworkSettings>,
    #[serde(rename = "Mounts", default)]
    mounts: Option<Vec<RawMount>>,
}

#[derive(Deserialize, Default)]
struct RawInspectState {
    #[serde(rename = "Status", default)]
    status: Option<String>,
    #[serde(rename = "ExitCode", default)]
    exit_code: Option<i64>,
    #[serde(rename = "StartedAt", default)]
    started_at: Option<String>,
    #[serde(rename = "FinishedAt", default)]
    finished_at: Option<String>,
    #[serde(rename = "Health", default)]
    health: Option<RawHealth>,
}

#[derive(Deserialize, Default)]
struct RawHealth {
    #[serde(rename = "Status", default)]
    status: Option<String>,
}

#[derive(Deserialize, Default)]
struct RawHostConfig {
    #[serde(rename = "RestartPolicy", default)]
    restart_policy: Option<RawRestartPolicy>,
}

#[derive(Deserialize, Default)]
struct RawRestartPolicy {
    #[serde(rename = "Name", default)]
    name: Option<String>,
}

/// Only safe display fields are declared here; `Config.Env` is intentionally
/// absent so it can never reach the API surface.
#[derive(Deserialize, Default)]
struct RawConfig {
    #[serde(rename = "Image", default)]
    image: Option<String>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "Labels", default)]
    labels: Option<HashMap<String, String>>,
}

#[derive(Deserialize, Default)]
struct RawNetworkSettings {
    #[serde(rename = "Ports", default)]
    ports: Option<HashMap<String, Option<Vec<RawPortBinding>>>>,
    #[serde(rename = "Networks", default)]
    networks: Option<HashMap<String, Value>>,
}

#[derive(Deserialize, Default)]
struct RawPortBinding {
    #[serde(rename = "HostIp", default)]
    host_ip: Option<String>,
    #[serde(rename = "HostPort", default)]
    host_port: Option<String>,
}

#[derive(Deserialize, Default)]
struct RawMount {
    #[serde(rename = "Type", default)]
    kind: Option<String>,
    #[serde(rename = "Name", default)]
    name: Option<String>,
    #[serde(rename = "Source", default)]
    source: Option<String>,
    #[serde(rename = "Destination", default)]
    destination: Option<String>,
    #[serde(rename = "RW", default)]
    rw: Option<bool>,
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn clean_time(value: Option<String>) -> Option<String> {
    non_empty(value).filter(|s| s != "0001-01-01T00:00:00Z")
}

fn parse_ports(settings: Option<&RawNetworkSettings>) -> Vec<ContainerPort> {
    let mut ports = Vec::new();
    let Some(settings) = settings else {
        return ports;
    };
    let Some(raw_ports) = settings.ports.as_ref() else {
        return ports;
    };
    for (key, bindings) in raw_ports {
        let (port_part, protocol) = match key.split_once('/') {
            Some((port, proto)) if !proto.is_empty() => (port, proto.to_string()),
            Some((port, _)) => (port, "tcp".to_string()),
            None => (key.as_str(), "tcp".to_string()),
        };
        let Ok(container_port) = port_part.parse::<u16>() else {
            continue;
        };
        match bindings {
            Some(list) if !list.is_empty() => {
                for binding in list {
                    ports.push(ContainerPort {
                        host_ip: non_empty(binding.host_ip.clone()),
                        host_port: binding
                            .host_port
                            .as_deref()
                            .and_then(|p| p.trim().parse::<u16>().ok()),
                        container_port,
                        protocol: protocol.clone(),
                    });
                }
            }
            _ => ports.push(ContainerPort {
                host_ip: None,
                host_port: None,
                container_port,
                protocol,
            }),
        }
    }
    ports.sort_by(|a, b| {
        (
            a.container_port,
            a.protocol.as_str(),
            a.host_port,
            a.host_ip.as_deref(),
        )
            .cmp(&(
                b.container_port,
                b.protocol.as_str(),
                b.host_port,
                b.host_ip.as_deref(),
            ))
    });
    ports
}

fn parse_mounts(raw: Vec<RawMount>) -> Vec<ContainerMount> {
    raw.into_iter()
        .map(|m| ContainerMount {
            kind: m.kind.unwrap_or_default(),
            source: m.source.unwrap_or_default(),
            destination: m.destination.unwrap_or_default(),
            rw: m.rw.unwrap_or(false),
            name: non_empty(m.name),
        })
        .collect()
}

fn inspect_command(
    config: Option<&RawConfig>,
    path: Option<&str>,
    args: Option<&[String]>,
) -> String {
    let mut parts = Vec::new();
    if let Some(path) = path.map(str::trim).filter(|p| !p.is_empty()) {
        parts.push(path.to_string());
    }
    if let Some(args) = args {
        parts.extend(args.iter().cloned());
    }
    if parts.is_empty()
        && let Some(cmd) = config.and_then(|c| c.cmd.as_ref())
    {
        parts.extend(cmd.iter().cloned());
    }
    parts.join(" ")
}

/// Parse the JSON array returned by `docker inspect <id>` into safe detail fields.
pub fn parse_inspect(text: &str) -> Result<ContainerDetail, String> {
    let mut items: Vec<RawInspect> = serde_json::from_str(text)
        .map_err(|e| format!("Не удалось разобрать ответ docker inspect: {e}"))?;
    let item = items
        .drain(..)
        .next()
        .ok_or_else(|| "Docker не вернул данные о контейнере".to_string())?;
    let state = item.state.as_ref();
    let config = item.config.as_ref();
    let labels = config.and_then(|c| c.labels.as_ref());
    let label = |key: &str| {
        labels
            .and_then(|l| l.get(key))
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let status = state
        .and_then(|s| s.status.as_ref())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let image = config
        .and_then(|c| c.image.as_ref())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let command = inspect_command(config, item.path.as_deref(), item.args.as_deref());
    let health = state
        .and_then(|s| s.health.as_ref())
        .and_then(|h| non_empty(h.status.clone()));
    let restart_policy = item
        .host_config
        .as_ref()
        .and_then(|h| h.restart_policy.as_ref())
        .and_then(|r| non_empty(r.name.clone()));
    let project = label("com.docker.compose.project");
    let service = label("com.docker.compose.service");
    let ports = parse_ports(item.network_settings.as_ref());
    let mut networks: Vec<String> = item
        .network_settings
        .as_ref()
        .and_then(|s| s.networks.as_ref())
        .map(|n| n.keys().cloned().collect())
        .unwrap_or_default();
    networks.sort();
    networks.dedup();
    let mounts = parse_mounts(item.mounts.unwrap_or_default());
    Ok(ContainerDetail {
        id: item.id,
        name: item
            .name
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_string(),
        image,
        image_id: item.image_id.unwrap_or_default(),
        command,
        state: status.clone(),
        status,
        created_at: clean_time(item.created),
        started_at: clean_time(state.and_then(|s| s.started_at.clone())),
        finished_at: clean_time(state.and_then(|s| s.finished_at.clone())),
        exit_code: state.and_then(|s| s.exit_code),
        health,
        restart_policy,
        project,
        service,
        ports,
        mounts,
        networks,
    })
}

// ---- stats ----

fn value_text(value: &Value, key: &str) -> Option<String> {
    match value.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_percent(raw: &str) -> Option<f32> {
    raw.trim()
        .strip_suffix('%')
        .unwrap_or(raw.trim())
        .trim()
        .parse::<f32>()
        .ok()
        .filter(|v| v.is_finite())
}

fn parse_bytes(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let split = raw
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_digit() || *c == '.'))
        .map(|(i, _)| i)
        .unwrap_or(raw.len());
    let (num, unit) = raw.split_at(split);
    if num.is_empty() {
        return None;
    }
    let value = num.parse::<f64>().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let mult = match unit.trim() {
        "" | "B" => 1.0,
        "kB" | "KB" => 1_000.0,
        "KiB" | "KIB" => 1_024.0,
        "MB" => 1_000_000.0,
        "MiB" | "MIB" => 1_048_576.0,
        "GB" => 1_000_000_000.0,
        "GiB" | "GIB" => 1_073_741_824.0,
        "TB" => 1_000_000_000_000.0,
        "TiB" | "TIB" => 1_099_511_627_776.0,
        "PB" => 1_000_000_000_000_000.0,
        "PiB" | "PIB" => 1_125_899_906_842_624.0,
        _ => return None,
    };
    let bytes = (value * mult).round();
    if !bytes.is_finite() || bytes < 0.0 || bytes > u64::MAX as f64 {
        return None;
    }
    Some(bytes as u64)
}

fn parse_byte_pair(raw: &str) -> Option<(u64, u64)> {
    let (a, b) = raw.split_once('/')?;
    Some((parse_bytes(a)?, parse_bytes(b)?))
}

/// Parse one line of `docker stats --no-stream --format '{{json .}}'`.
pub fn parse_stats(text: &str) -> Result<ContainerStats, String> {
    let value = text
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('{'))
        .find_map(|line| serde_json::from_str::<Value>(line).ok())
        .ok_or_else(|| "Не удалось разобрать статистику Docker".to_string())?;
    let field = |key: &str| {
        value_text(&value, key).ok_or_else(|| format!("В статистике Docker нет поля {key}"))
    };
    let cpu_pct = parse_percent(&field("CPUPerc")?)
        .ok_or_else(|| "Некорректный CPUPerc в статистике Docker".to_string())?;
    let mem_pct = parse_percent(&field("MemPerc")?)
        .ok_or_else(|| "Некорректный MemPerc в статистике Docker".to_string())?;
    let (mem_used_bytes, mem_limit_bytes) = parse_byte_pair(&field("MemUsage")?)
        .ok_or_else(|| "Некорректный MemUsage в статистике Docker".to_string())?;
    let (net_rx_bytes, net_tx_bytes) = parse_byte_pair(&field("NetIO")?)
        .ok_or_else(|| "Некорректный NetIO в статистике Docker".to_string())?;
    let (blk_read_bytes, blk_write_bytes) = parse_byte_pair(&field("BlockIO")?)
        .ok_or_else(|| "Некорректный BlockIO в статистике Docker".to_string())?;
    let pids = field("PIDs")?
        .trim()
        .parse::<u64>()
        .map_err(|_| "Некорректный PIDs в статистике Docker".to_string())?;
    Ok(ContainerStats {
        cpu_pct,
        mem_used_bytes,
        mem_limit_bytes,
        mem_pct,
        net_rx_bytes,
        net_tx_bytes,
        blk_read_bytes,
        blk_write_bytes,
        pids,
    })
}

// ---- compose ----

#[derive(Deserialize, Default)]
struct RawComposeLs {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "ConfigFiles", default)]
    config_files: Option<String>,
}

#[derive(Deserialize, Default)]
struct RawPsRow {
    #[serde(rename = "State", default)]
    state: Option<String>,
    #[serde(rename = "Labels", default)]
    labels: Option<String>,
}

fn split_files(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse `docker compose ls --all --format json`.
pub fn parse_compose_ls(text: &str) -> Result<Vec<ComposeProject>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let entries: Vec<RawComposeLs> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed)
            .map_err(|_| "Не удалось разобрать список compose-проектов".to_string())?
    } else {
        trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(serde_json::from_str::<RawComposeLs>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "Не удалось разобрать список compose-проектов".to_string())?
    };
    Ok(entries
        .into_iter()
        .filter(|e| !e.name.trim().is_empty())
        .map(|entry| ComposeProject {
            name: entry.name.trim().to_string(),
            status: entry.status.trim().to_string(),
            working_dir: None,
            config_files: entry
                .config_files
                .as_deref()
                .map(split_files)
                .unwrap_or_default(),
            running: 0,
            total: 0,
        })
        .collect())
}

fn is_label_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/')
}

fn plausible_label_start(s: &str) -> bool {
    let Some(eq) = s.find('=') else {
        return false;
    };
    let key = &s[..eq];
    !key.is_empty() && key.chars().all(is_label_char)
}

/// Parse Docker's comma-separated `key=value` labels, tolerating commas inside
/// values such as compose `config_files` lists.
fn parse_labels(input: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut rest = input.trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else {
            break;
        };
        let key = &rest[..eq];
        if key.is_empty() || !key.chars().all(is_label_char) {
            match rest.find(',') {
                Some(i) => rest = &rest[i + 1..],
                None => break,
            }
            continue;
        }
        let after = &rest[eq + 1..];
        let mut end = after.len();
        let mut search = 0;
        while let Some(rel) = after[search..].find(',') {
            let comma = search + rel;
            if plausible_label_start(&after[comma + 1..]) {
                end = comma;
                break;
            }
            search = comma + 1;
        }
        out.insert(key.to_string(), after[..end].to_string());
        if end == after.len() {
            break;
        }
        rest = &after[end + 1..];
    }
    out
}

/// Fill compose projects with working dir, config files and container counts
/// from `docker ps -a --format '{{json .}}'` label rows.
pub fn apply_ps_labels(projects: &mut [ComposeProject], ps_json_lines: &str) -> Result<(), String> {
    for line in ps_json_lines
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let row: RawPsRow = serde_json::from_str(line)
            .map_err(|_| "Не удалось разобрать список контейнеров Docker".to_string())?;
        let labels = parse_labels(row.labels.as_deref().unwrap_or(""));
        let Some(project_name) = labels
            .get("com.docker.compose.project")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(project) = projects
            .iter_mut()
            .find(|p| p.name.as_str() == project_name)
        else {
            continue;
        };
        project.total = project.total.saturating_add(1);
        if row
            .state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("running"))
        {
            project.running = project.running.saturating_add(1);
        }
        if project.working_dir.is_none()
            && let Some(dir) = labels
                .get("com.docker.compose.project.working_dir")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        {
            project.working_dir = Some(dir.to_string());
        }
        if project.config_files.is_empty()
            && let Some(files) = labels.get("com.docker.compose.project.config_files")
        {
            project.config_files = split_files(files);
        }
    }
    Ok(())
}

fn valid_project(project: &str) -> bool {
    if project.is_empty() || project.len() > 63 {
        return false;
    }
    let mut chars = project.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn valid_compose_action(action: &str) -> bool {
    matches!(
        action,
        "up" | "down" | "restart" | "stop" | "start" | "pull" | "build"
    )
}

fn compose_action_args(project: &str, action: &str, config_files: &[String]) -> Vec<String> {
    if !valid_project(project) || !valid_compose_action(action) {
        return Vec::new();
    }
    let mut args = vec!["compose".to_string(), "-p".to_string(), project.to_string()];
    for file in config_files {
        let file = file.trim();
        if file.is_empty() {
            continue;
        }
        args.push("-f".to_string());
        args.push(file.to_string());
    }
    match action {
        "up" => args.extend(["up", "-d", "--remove-orphans"].map(String::from)),
        "down" => args.extend(["down", "--remove-orphans"].map(String::from)),
        other => args.push(other.to_string()),
    }
    args
}

fn compose_working_dir(project: &ComposeProject) -> Option<PathBuf> {
    if let Some(dir) = project
        .working_dir
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        return Some(PathBuf::from(dir));
    }
    let first = project.config_files.first()?.trim();
    if first.is_empty() {
        return None;
    }
    Path::new(first)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

fn logs_args(req: &ContainerLogsRequest) -> Vec<String> {
    let tail = req.tail.unwrap_or(200).clamp(1, 2000).to_string();
    let mut args = vec!["logs".to_string(), "--tail".to_string(), tail];
    if let Some(since) = req.since {
        args.push("--since".to_string());
        args.push(since.to_string());
    }
    if req.timestamps == Some(true) {
        args.push("--timestamps".to_string());
    }
    args.push(req.id.clone());
    args
}

fn combined_output(stdout: &[u8], stderr: &[u8]) -> String {
    let stdout = String::from_utf8_lossy(stdout);
    let stderr = String::from_utf8_lossy(stderr);
    let stdout = stdout.trim_end();
    let stderr = stderr.trim_end();
    match (stdout.is_empty(), stderr.is_empty()) {
        (false, false) => format!("{stdout}\n{stderr}"),
        (false, true) => stdout.to_string(),
        (true, false) => stderr.to_string(),
        (true, true) => String::new(),
    }
}

fn project_forbidden() -> RpcError {
    RpcError::new(ERR_FORBIDDEN, "Ресурс вне области проектов токена")
}

/// Resolve a container's compose project from its labels and enforce the caller's
/// project restriction before any read or mutating Docker operation.
async fn ensure_container_project(bin: &str, ctx: &CallContext, id: &str) -> Result<(), RpcError> {
    if !ctx.is_project_scoped() {
        return Ok(());
    }
    let out = docker_with_bin(bin, &["inspect", "--format", "{{json .Config.Labels}}", id])
        .await
        .map_err(|_| project_forbidden())?;
    let labels: HashMap<String, String> = serde_json::from_str(out.trim()).unwrap_or_default();
    let project = labels
        .get("com.docker.compose.project")
        .map(String::as_str)
        .unwrap_or("");
    if ctx.allows_project(project) {
        Ok(())
    } else {
        Err(project_forbidden())
    }
}

async fn list(bin: &str, ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    let format =
        "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t{{.Labels}}";
    match docker_with_bin(bin, &["ps", "-a", "--no-trunc", "--format", format]).await {
        Ok(out) => {
            let mut containers = parse_ps(&out);
            if ctx.is_project_scoped() {
                containers.retain(|c| {
                    c.project
                        .as_deref()
                        .is_some_and(|project| ctx.allows_project(project))
                });
            }
            Ok(json!(ContainersResponse {
                containers,
                available: true,
                error: None,
            }))
        }
        Err(e) => Ok(json!(ContainersResponse {
            containers: Vec::new(),
            available: false,
            error: Some(friendly_error(&e)),
        })),
    }
}

fn action_args<'a>(action: &str, id: &'a str) -> Vec<&'a str> {
    match action {
        "start" => vec!["start", id],
        "stop" => vec!["stop", "-t", "5", id],
        "restart" => vec!["restart", "-t", "5", id],
        _ => Vec::new(),
    }
}

async fn action(bin: &str, ctx: CallContext, params: Value) -> Result<Value, RpcError> {
    let req: ContainerActionRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_id(&req.id) {
        return Err(RpcError::invalid_params(
            "Некорректный идентификатор контейнера",
        ));
    }
    if !matches!(req.action.as_str(), "start" | "stop" | "restart") {
        return Err(RpcError::invalid_params(
            "Действие должно быть start, stop или restart",
        ));
    }
    ensure_container_project(bin, &ctx, &req.id).await?;
    let args = action_args(&req.action, &req.id);
    match docker_with_bin(bin, &args).await {
        Ok(_) => Ok(json!(OpsActionResponse {
            ok: true,
            message: format!("Контейнер: {}", action_done(&req.action)),
        })),
        Err(e) => Err(RpcError::new(trihelm_protocol::ERR_INTERNAL, e)),
    }
}

fn action_done(action: &str) -> &'static str {
    match action {
        "start" => "запущен",
        "stop" => "остановлен",
        _ => "перезапущен",
    }
}

async fn logs(bin: &str, ctx: CallContext, params: Value) -> Result<Value, RpcError> {
    let req: ContainerLogsRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_id(&req.id) {
        return Err(RpcError::invalid_params(
            "Некорректный идентификатор контейнера",
        ));
    }
    ensure_container_project(bin, &ctx, &req.id).await?;
    let args = logs_args(&req);
    match docker_with_bin(bin, &args).await {
        Ok(out) => {
            let logs = truncate_tail(&out, 60_000);
            Ok(json!(ContainerLogsResponse { logs }))
        }
        Err(e) => Err(RpcError::new(trihelm_protocol::ERR_INTERNAL, e)),
    }
}

async fn get(bin: &str, ctx: CallContext, params: Value) -> Result<Value, RpcError> {
    let req: ContainerGetRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_id(&req.id) {
        return Err(RpcError::invalid_params(
            "Некорректный идентификатор контейнера",
        ));
    }
    ensure_container_project(bin, &ctx, &req.id).await?;
    let out = docker_with_bin(bin, &["inspect", &req.id])
        .await
        .map_err(|e| RpcError::new(trihelm_protocol::ERR_INTERNAL, friendly_error(&e)))?;
    let detail =
        parse_inspect(&out).map_err(|e| RpcError::new(trihelm_protocol::ERR_INTERNAL, e))?;
    Ok(json!(detail))
}

async fn stats(bin: &str, ctx: CallContext, params: Value) -> Result<Value, RpcError> {
    let req: ContainerStatsRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_id(&req.id) {
        return Err(RpcError::invalid_params(
            "Некорректный идентификатор контейнера",
        ));
    }
    ensure_container_project(bin, &ctx, &req.id).await?;
    let out = docker_with_bin(
        bin,
        &["stats", "--no-stream", "--format", "{{json .}}", &req.id],
    )
    .await
    .map_err(|e| RpcError::new(trihelm_protocol::ERR_INTERNAL, friendly_error(&e)))?;
    let parsed = parse_stats(&out).map_err(|e| RpcError::new(trihelm_protocol::ERR_INTERNAL, e))?;
    Ok(json!(parsed))
}

async fn compose_list(bin: &str, ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    let mut projects =
        match docker_with_bin(bin, &["compose", "ls", "--all", "--format", "json"]).await {
            Ok(out) => match parse_compose_ls(&out) {
                Ok(projects) => projects,
                Err(error) => {
                    return Ok(json!(ComposeListResponse {
                        projects: Vec::new(),
                        error: Some(error),
                    }));
                }
            },
            Err(e) => {
                return Ok(json!(ComposeListResponse {
                    projects: Vec::new(),
                    error: Some(friendly_error(&e)),
                }));
            }
        };
    let error = match docker_with_bin(bin, &["ps", "-a", "--format", "{{json .}}"]).await {
        Ok(out) => apply_ps_labels(&mut projects, &out).err(),
        Err(e) => Some(friendly_error(&e)),
    };
    if ctx.is_project_scoped() {
        projects.retain(|project| ctx.allows_project(&project.name));
    }
    Ok(json!(ComposeListResponse { projects, error }))
}

async fn compose_action(bin: &str, ctx: CallContext, params: Value) -> Result<Value, RpcError> {
    let req: ComposeActionRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_project(&req.project) {
        return Err(RpcError::invalid_params("Некорректное имя compose-проекта"));
    }
    if !valid_compose_action(&req.action) {
        return Err(RpcError::invalid_params(
            "Действие должно быть up, down, restart, stop, start, pull или build",
        ));
    }
    if !ctx.allows_project(&req.project) {
        return Err(project_forbidden());
    }
    let out = match docker_with_bin(bin, &["compose", "ls", "--all", "--format", "json"]).await {
        Ok(out) => out,
        Err(e) => {
            return Ok(json!(ComposeActionResponse {
                ok: false,
                message: friendly_error(&e),
                output: String::new(),
            }));
        }
    };
    let mut projects = match parse_compose_ls(&out) {
        Ok(projects) => projects,
        Err(message) => {
            return Ok(json!(ComposeActionResponse {
                ok: false,
                message,
                output: String::new(),
            }));
        }
    };
    if let Ok(ps_out) = docker_with_bin(bin, &["ps", "-a", "--format", "{{json .}}"]).await {
        let _ = apply_ps_labels(&mut projects, &ps_out);
    }
    let Some(project) = projects.into_iter().find(|p| p.name == req.project) else {
        return Ok(json!(ComposeActionResponse {
            ok: false,
            message: format!("Compose-проект «{}» не найден", req.project),
            output: String::new(),
        }));
    };
    let cwd = compose_working_dir(&project);
    if let Some(dir) = cwd.as_deref().filter(|d| !d.is_dir()) {
        return Ok(json!(ComposeActionResponse {
            ok: false,
            message: format!("Каталог compose-проекта недоступен: {}", dir.display()),
            output: String::new(),
        }));
    }
    let args = compose_action_args(&req.project, &req.action, &project.config_files);
    match run_docker_bin(bin, &args, cwd.as_deref(), Duration::from_secs(180)).await {
        Ok(out) => {
            let output = truncate_tail(&combined_output(&out.stdout, &out.stderr), 16 * 1024);
            if out.status.success() {
                Ok(json!(ComposeActionResponse {
                    ok: true,
                    message: format!(
                        "Compose-проект «{}»: действие «{}» выполнено",
                        req.project, req.action
                    ),
                    output,
                }))
            } else {
                Ok(json!(ComposeActionResponse {
                    ok: false,
                    message: format!(
                        "Не удалось выполнить действие «{}» над проектом «{}»",
                        req.action, req.project
                    ),
                    output,
                }))
            }
        }
        Err(e) => Ok(json!(ComposeActionResponse {
            ok: false,
            message: friendly_error(&e),
            output: String::new(),
        })),
    }
}

fn friendly_error(err: &str) -> String {
    if err.contains("Cannot connect to the Docker daemon") || err.contains("connection refused") {
        "Docker не запущен или недоступен. Проверьте службу docker и доступ пользователя admin к /var/run/docker.sock.".into()
    } else if err.contains("docker недоступен") {
        "Docker не установлен на сервере.".into()
    } else {
        err.to_string()
    }
}

fn truncate_tail(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &s[start..])
}

#[async_trait]
impl Module for DockerModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "docker".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![
                PermissionSpec {
                    id: "docker.read".into(),
                    description: "Просмотр контейнеров и логов".into(),
                },
                PermissionSpec {
                    id: "docker.control".into(),
                    description: "Запуск, остановка и перезапуск контейнеров".into(),
                },
            ],
            ui: Some(UiContribution {
                screen: "docker".into(),
                title: "Докер".into(),
                icon: "box".into(),
                order: 40,
            }),
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        macro_rules! docker_handler {
            ($module:expr, $func:path) => {{
                let module = $module.clone();
                Handler::new(move |ctx, params| {
                    let module = module.clone();
                    async move { $func(&module.docker_bin, ctx, params).await }
                })
            }};
        }
        reg.register(MethodSpec {
            name: "docker.containers.list",
            permission: "docker.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: docker_handler!(self, list),
        });
        reg.register(MethodSpec {
            name: "docker.container.action",
            permission: "docker.control",
            mutating: true,
            confirm: ConfirmKind::None,
            audit: true,
            handler: docker_handler!(self, action),
        });
        reg.register(MethodSpec {
            name: "docker.container.logs",
            permission: "docker.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: docker_handler!(self, logs),
        });
        reg.register(MethodSpec {
            name: "docker.container.get",
            permission: "docker.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: docker_handler!(self, get),
        });
        reg.register(MethodSpec {
            name: "docker.container.stats",
            permission: "docker.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: docker_handler!(self, stats),
        });
        reg.register(MethodSpec {
            name: "docker.compose.list",
            permission: "docker.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: docker_handler!(self, compose_list),
        });
        reg.register(MethodSpec {
            name: "docker.compose.action",
            permission: "docker.control",
            mutating: true,
            confirm: ConfirmKind::StepUp,
            audit: true,
            handler: docker_handler!(self, compose_action),
        });
        reg.register(MethodSpec {
            name: "docker.templates.list",
            permission: "docker.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(templates_list),
        });
        let stacks = self.clone();
        reg.register(MethodSpec {
            name: "docker.stacks.list",
            permission: "docker.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let m = stacks.clone();
                async move { m.stack_list(ctx, params).await }
            }),
        });
        let deploy = self.clone();
        reg.register(MethodSpec {
            name: "docker.stack.deploy",
            permission: "docker.control",
            mutating: true,
            confirm: ConfirmKind::StepUp,
            audit: true,
            handler: Handler::new(move |ctx, params| {
                let m = deploy.clone();
                async move { m.stack_deploy(ctx, params).await }
            }),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn expect(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_docker_ps_rows() {
        let text = concat!(
            "abc123\tweb\tnginx:latest\trunning\tUp 2 hours\t0.0.0.0:80->80/tcp\n",
            "def456\ttrihelm-demo-web-1\tghcr.io/example/demo-web:1.4.2\trunning\tUp 3 hours\t127.0.0.1:4096->4096/tcp\tcom.docker.compose.project=panel,com.docker.compose.service=demo-web,com.docker.compose.project.config_files=/home/admin/apps/demo/docker-compose.yml\n",
            "789abc\tstandalone\talpine:3\texited\tExited (0) 1 hour ago\t\tcom.example.label=value\n",
            "000fff\tweird\talpine:3\trunning\tUp 1 minute\t\t\n",
            "\n"
        );
        let rows = parse_ps(text);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].name, "web");
        assert_eq!(rows[0].state, "running");
        assert_eq!(rows[0].ports, "0.0.0.0:80->80/tcp");
        assert_eq!(rows[0].project, None);
        assert_eq!(rows[0].service, None);
        assert_eq!(rows[1].project.as_deref(), Some("panel"));
        assert_eq!(rows[1].service.as_deref(), Some("demo-web"));
        assert_eq!(rows[2].project, None);
        assert_eq!(rows[2].service, None);
        assert_eq!(rows[2].ports, "");
        assert_eq!(rows[3].project, None);
        assert_eq!(rows[3].service, None);
        assert!(valid_id("abc123"));
        assert!(!valid_id("bad id;rm"));
        assert!(!valid_id("--privileged"));
        assert_eq!(truncate_tail("abcdef", 3), "…def");
        assert_eq!(action_args("start", "web"), vec!["start", "web"]);
        assert_eq!(action_args("stop", "web"), vec!["stop", "-t", "5", "web"]);
        assert_eq!(
            action_args("restart", "web"),
            vec!["restart", "-t", "5", "web"]
        );
    }

    const INSPECT_JSON: &str = r#"[
      {
        "Id": "abc123",
        "Created": "2026-12-24T10:00:00.000000000Z",
        "Path": "/docker-entrypoint.sh",
        "Args": ["nginx", "-g", "daemon off;"],
        "State": {
          "Status": "running",
          "Running": true,
          "ExitCode": 0,
          "StartedAt": "2026-12-24T10:00:01.000000000Z",
          "FinishedAt": "0001-01-01T00:00:00Z",
          "Health": {"Status": "healthy", "FailingStreak": 0, "Log": []}
        },
        "Image": "sha256:img123",
        "Name": "/web",
        "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}},
        "Config": {
          "Image": "nginx:1.27",
          "Cmd": ["nginx", "-g", "daemon off;"],
          "Env": ["MYSQL_ROOT_PASSWORD=super-secret", "PATH=/usr/bin"],
          "Labels": {
            "com.docker.compose.project": "web",
            "com.docker.compose.service": "nginx",
            "other": "value"
          }
        },
        "NetworkSettings": {
          "Ports": {
            "443/tcp": [{"HostIp": "::", "HostPort": "8443"}],
            "80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}],
            "9000/tcp": null
          },
          "Networks": {"bridge": {}, "web_default": {}}
        },
        "Mounts": [
          {"Type": "bind", "Source": "/srv/web/html", "Destination": "/usr/share/nginx/html", "RW": false},
          {"Type": "volume", "Name": "web_data", "Source": "/var/lib/docker/volumes/web_data/_data", "Destination": "/data", "RW": true}
        ]
      }
    ]"#;

    #[test]
    fn parses_inspect_without_env() {
        let detail = parse_inspect(INSPECT_JSON).unwrap();
        assert_eq!(detail.id, "abc123");
        assert_eq!(detail.name, "web");
        assert_eq!(detail.image, "nginx:1.27");
        assert_eq!(detail.image_id, "sha256:img123");
        assert_eq!(detail.command, "/docker-entrypoint.sh nginx -g daemon off;");
        assert_eq!(detail.state, "running");
        assert_eq!(detail.status, "running");
        assert_eq!(
            detail.created_at.as_deref(),
            Some("2026-12-24T10:00:00.000000000Z")
        );
        assert_eq!(
            detail.started_at.as_deref(),
            Some("2026-12-24T10:00:01.000000000Z")
        );
        assert_eq!(detail.finished_at, None);
        assert_eq!(detail.exit_code, Some(0));
        assert_eq!(detail.health.as_deref(), Some("healthy"));
        assert_eq!(detail.restart_policy.as_deref(), Some("unless-stopped"));
        assert_eq!(detail.project.as_deref(), Some("web"));
        assert_eq!(detail.service.as_deref(), Some("nginx"));
        assert_eq!(detail.networks, vec!["bridge", "web_default"]);
        assert_eq!(
            detail.ports,
            vec![
                ContainerPort {
                    host_ip: Some("0.0.0.0".into()),
                    host_port: Some(8080),
                    container_port: 80,
                    protocol: "tcp".into(),
                },
                ContainerPort {
                    host_ip: Some("::".into()),
                    host_port: Some(8443),
                    container_port: 443,
                    protocol: "tcp".into(),
                },
                ContainerPort {
                    host_ip: None,
                    host_port: None,
                    container_port: 9000,
                    protocol: "tcp".into(),
                },
            ]
        );
        assert_eq!(
            detail.mounts,
            vec![
                ContainerMount {
                    kind: "bind".into(),
                    source: "/srv/web/html".into(),
                    destination: "/usr/share/nginx/html".into(),
                    rw: false,
                    name: None,
                },
                ContainerMount {
                    kind: "volume".into(),
                    source: "/var/lib/docker/volumes/web_data/_data".into(),
                    destination: "/data".into(),
                    rw: true,
                    name: Some("web_data".into()),
                },
            ]
        );
        let serialized = serde_json::to_string(&detail).unwrap();
        assert!(!serialized.contains("super-secret"));
        assert!(!serialized.contains("MYSQL_ROOT_PASSWORD"));
        assert!(!serialized.contains("Env"));
        assert!(parse_inspect("[]").is_err());
        assert!(parse_inspect("not json").is_err());
    }

    #[test]
    fn parses_inspect_minimal_defaults() {
        let detail = parse_inspect(r#"[{"Id":"x","Name":"/plain"}]"#).unwrap();
        assert_eq!(detail.name, "plain");
        assert_eq!(detail.health, None);
        assert_eq!(detail.exit_code, None);
        assert!(detail.ports.is_empty());
        assert!(detail.mounts.is_empty());
        assert!(detail.networks.is_empty());
        let nulls = parse_inspect(
            r#"[{"Id":"y","Config":{"Labels":null},"NetworkSettings":{"Ports":null,"Networks":null},"Mounts":null,"State":{"Health":null}}]"#,
        )
        .unwrap();
        assert_eq!(nulls.project, None);
        assert!(nulls.ports.is_empty());
        assert!(nulls.mounts.is_empty());
        assert!(nulls.networks.is_empty());
        assert_eq!(nulls.health, None);
    }

    #[test]
    fn parses_docker_stats_units() {
        let raw = r#"{"BlockIO":"12.3MB / 4.56GB","CPUPerc":"1.25%","MemUsage":"512MiB / 2GiB","MemPerc":"25.00%","NetIO":"1.5kB / 2.5MiB","PIDs":"42"}"#;
        let stats = parse_stats(raw).unwrap();
        assert!((stats.cpu_pct - 1.25).abs() < 1e-4);
        assert_eq!(stats.mem_used_bytes, 512 * 1024 * 1024);
        assert_eq!(stats.mem_limit_bytes, 2 * 1024 * 1024 * 1024);
        assert!((stats.mem_pct - 25.0).abs() < 1e-4);
        assert_eq!(stats.net_rx_bytes, 1_500);
        assert_eq!(stats.net_tx_bytes, 2_621_440);
        assert_eq!(stats.blk_read_bytes, 12_300_000);
        assert_eq!(stats.blk_write_bytes, 4_560_000_000);
        assert_eq!(stats.pids, 42);

        let gib = r#"{"BlockIO":"0B / 0B","CPUPerc":"0.00%","MemUsage":"1.5GiB / 2GiB","MemPerc":"75.00%","NetIO":"0B / 0B","PIDs":"1"}"#;
        let stats = parse_stats(gib).unwrap();
        assert_eq!(stats.mem_used_bytes, 1_610_612_736);
        assert_eq!(stats.mem_limit_bytes, 2_147_483_648);
        assert_eq!(stats.blk_read_bytes, 0);

        assert!(parse_stats("not json").is_err());
        assert!(parse_stats(r#"{"CPUPerc":"1%"}"#).is_err());
        assert!(
            parse_stats(r#"{"BlockIO":"1XB / 0B","CPUPerc":"0%","MemUsage":"0B / 0B","MemPerc":"0%","NetIO":"0B / 0B","PIDs":"1"}"#).is_err()
        );
    }

    #[test]
    fn parses_compose_list_and_ps_labels() {
        let ls = r#"[
          {"Name":"web","Status":"running(1)","ConfigFiles":"/srv/web/compose.yaml,/srv/web/override.yaml"},
          {"Name":"empty","Status":"exited(0)","ConfigFiles":"/srv/empty/compose.yaml"},
          {"Name":"lab","Status":"exited(0)","ConfigFiles":""}
        ]"#;
        let mut projects = parse_compose_ls(ls).unwrap();
        assert_eq!(projects.len(), 3);
        assert_eq!(projects[0].name, "web");
        assert_eq!(projects[0].status, "running(1)");
        assert_eq!(
            projects[0].config_files,
            vec!["/srv/web/compose.yaml", "/srv/web/override.yaml"]
        );
        assert_eq!(projects[0].working_dir, None);
        assert_eq!((projects[0].running, projects[0].total), (0, 0));

        let ps = concat!(
            r#"{"ID":"a","State":"running","Labels":"com.docker.compose.project=web,com.docker.compose.service=nginx,com.docker.compose.project.working_dir=/srv/web,com.docker.compose.project.config_files=/srv/web/compose.yaml,/srv/web/override.yaml"}"#,
            "\n",
            r#"{"ID":"b","State":"exited","Labels":"com.docker.compose.project=web,com.docker.compose.service=db,com.docker.compose.project.working_dir=/srv/web"}"#,
            "\n",
            r#"{"ID":"c","State":"running","Labels":"com.docker.compose.project=lab,com.docker.compose.project.working_dir=/srv/lab,com.docker.compose.project.config_files=/srv/lab/compose.yaml,/srv/lab/extra.yaml"}"#,
            "\n",
            r#"{"ID":"d","State":"running","Labels":""}"#,
            "\n"
        );
        apply_ps_labels(&mut projects, ps).unwrap();
        assert_eq!(projects[0].working_dir.as_deref(), Some("/srv/web"));
        assert_eq!(
            projects[0].config_files,
            vec!["/srv/web/compose.yaml", "/srv/web/override.yaml"]
        );
        assert_eq!((projects[0].running, projects[0].total), (1, 2));
        assert_eq!((projects[1].running, projects[1].total), (0, 0));
        assert_eq!(projects[2].working_dir.as_deref(), Some("/srv/lab"));
        assert_eq!(
            projects[2].config_files,
            vec!["/srv/lab/compose.yaml", "/srv/lab/extra.yaml"]
        );
        assert_eq!((projects[2].running, projects[2].total), (1, 1));

        assert!(parse_compose_ls("").unwrap().is_empty());
        assert!(parse_compose_ls("null").unwrap().is_empty());
        assert!(parse_compose_ls("[]").unwrap().is_empty());
        assert!(parse_compose_ls("not json").is_err());
    }

    #[test]
    fn builds_and_validates_compose_actions() {
        assert!(valid_project("web"));
        assert!(valid_project("my.app_1-x"));
        assert!(valid_project("9lives"));
        assert!(valid_project(&"a".repeat(63)));
        assert!(!valid_project(""));
        assert!(!valid_project(&"a".repeat(64)));
        assert!(!valid_project("-bad"));
        assert!(!valid_project(".bad"));
        assert!(!valid_project("bad name"));
        assert!(!valid_project("bad;rm"));
        assert!(!valid_project("bad/slash"));

        for action in ["up", "down", "restart", "stop", "start", "pull", "build"] {
            assert!(valid_compose_action(action));
        }
        assert!(!valid_compose_action("rm"));
        assert!(!valid_compose_action("up;rm"));

        let files = vec![
            "/srv/web/compose.yaml".to_string(),
            "/srv/web/override.yaml".to_string(),
        ];
        assert_eq!(
            compose_action_args("web", "up", &files),
            expect(&[
                "compose",
                "-p",
                "web",
                "-f",
                "/srv/web/compose.yaml",
                "-f",
                "/srv/web/override.yaml",
                "up",
                "-d",
                "--remove-orphans",
            ])
        );
        assert_eq!(
            compose_action_args("web", "down", &[]),
            expect(&["compose", "-p", "web", "down", "--remove-orphans"])
        );
        for action in ["restart", "stop", "start", "pull", "build"] {
            assert_eq!(
                compose_action_args("web", action, &[]),
                expect(&["compose", "-p", "web", action])
            );
        }
        assert!(compose_action_args("web", "rm", &[]).is_empty());

        let mut project = ComposeProject {
            name: "web".into(),
            status: "running(1)".into(),
            working_dir: Some("/srv/web".into()),
            config_files: vec!["/srv/web/compose.yaml".into()],
            running: 0,
            total: 0,
        };
        assert_eq!(
            compose_working_dir(&project),
            Some(PathBuf::from("/srv/web"))
        );
        project.working_dir = None;
        assert_eq!(
            compose_working_dir(&project),
            Some(PathBuf::from("/srv/web"))
        );
        project.config_files.clear();
        assert_eq!(compose_working_dir(&project), None);
    }

    #[test]
    fn builds_log_args_with_filters() {
        let base = ContainerLogsRequest {
            id: "web".into(),
            tail: None,
            since: None,
            timestamps: None,
        };
        assert_eq!(logs_args(&base), expect(&["logs", "--tail", "200", "web"]));

        let clamp_low = ContainerLogsRequest {
            tail: Some(0),
            ..base.clone()
        };
        assert_eq!(
            logs_args(&clamp_low),
            expect(&["logs", "--tail", "1", "web"])
        );

        let clamp_high = ContainerLogsRequest {
            tail: Some(99_999),
            ..base.clone()
        };
        assert_eq!(
            logs_args(&clamp_high),
            expect(&["logs", "--tail", "2000", "web"])
        );

        let full = ContainerLogsRequest {
            id: "web".into(),
            tail: Some(500),
            since: Some(1_700_000_000),
            timestamps: Some(true),
        };
        assert_eq!(
            logs_args(&full),
            expect(&[
                "logs",
                "--tail",
                "500",
                "--since",
                "1700000000",
                "--timestamps",
                "web",
            ])
        );

        let no_ts = ContainerLogsRequest {
            timestamps: Some(false),
            ..base
        };
        assert_eq!(logs_args(&no_ts), expect(&["logs", "--tail", "200", "web"]));

        let parsed: ContainerLogsRequest = serde_json::from_value(json!({"id": "web"})).unwrap();
        assert_eq!((parsed.since, parsed.timestamps), (None, None));
        let parsed: ContainerLogsRequest = serde_json::from_value(
            json!({"id": "web", "tail": 50, "since": 123, "timestamps": true}),
        )
        .unwrap();
        assert_eq!(parsed.since, Some(123));
        assert_eq!(parsed.timestamps, Some(true));
    }

    #[test]
    fn registers_extended_docker_methods() {
        let mut reg = ModuleRegistry::new();
        DockerModule::new().register(&mut reg).unwrap();
        for name in [
            "docker.containers.list",
            "docker.container.action",
            "docker.container.logs",
            "docker.container.get",
            "docker.container.stats",
            "docker.compose.list",
            "docker.compose.action",
        ] {
            assert!(reg.contains(name), "missing method {name}");
        }
        let get = reg.meta("docker.container.get").unwrap();
        assert_eq!(get.permission, "docker.read");
        assert!(!get.mutating);
        assert!(!get.audit);
        let stats = reg.meta("docker.container.stats").unwrap();
        assert_eq!(stats.permission, "docker.read");
        assert!(!stats.mutating);
        let compose_list = reg.meta("docker.compose.list").unwrap();
        assert_eq!(compose_list.permission, "docker.read");
        assert!(!compose_list.mutating);
        let compose_action = reg.meta("docker.compose.action").unwrap();
        assert_eq!(compose_action.permission, "docker.control");
        assert!(compose_action.mutating);
        assert_eq!(compose_action.confirm, ConfirmKind::StepUp);
        assert!(compose_action.audit);
    }

    #[tokio::test]
    async fn handlers_reject_bad_ids_and_compose_params() {
        let ctx = || trihelm_core::owner_ctx(false);
        for id in ["", "bad id;rm", "--privileged", "bad/slash"] {
            let err = get("docker", ctx(), json!({"id": id})).await.unwrap_err();
            assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
            let err = stats("docker", ctx(), json!({"id": id})).await.unwrap_err();
            assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
            let logs_err = logs(
                "docker",
                ctx(),
                json!({"id": id, "tail": 10, "since": 1, "timestamps": true}),
            )
            .await
            .unwrap_err();
            assert_eq!(logs_err.code, trihelm_protocol::ERR_INVALID_PARAMS);
        }
        let err = compose_action(
            "docker",
            ctx(),
            json!({"project": "bad;rm", "action": "up"}),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
        let err = compose_action("docker", ctx(), json!({"project": "web", "action": "rm"}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
    }

    #[cfg(unix)]
    fn write_exec(path: &std::path::Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stack_catalog_template_inline_and_git_deploy_with_fake_binaries() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("docker.log");
        let docker_bin = dir.path().join("fake-docker");
        write_exec(
            &docker_bin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\necho 'fake docker ok'\nexit 0\n",
                log.display()
            ),
        );
        let git_bin = dir.path().join("fake-git");
        write_exec(
            &git_bin,
            "#!/bin/sh\nurl=''\ndest=''\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then url=\"$2\"; dest=\"$3\"; break; fi\n  shift\ndone\nmkdir -p \"$dest\"\ncp -R \"$url\"/. \"$dest\"/\n",
        );
        let stacks = dir.path().join("stacks");
        let module = DockerModule::new().with_stacks_dir(&stacks).with_binaries(
            docker_bin.to_string_lossy().to_string(),
            git_bin.to_string_lossy().to_string(),
        );
        let mut reg = ModuleRegistry::new();
        module.register(&mut reg).unwrap();
        let ctx = || trihelm_core::owner_ctx(true);

        let templates = reg
            .call("docker.templates.list", ctx(), json!({}))
            .await
            .unwrap();
        let ids: Vec<&str> = templates["templates"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["id"].as_str())
            .collect();
        assert!(ids.contains(&"nginx"));
        assert!(ids.contains(&"uptime-kuma"));

        // Template deploy writes managed compose + metadata and runs compose up.
        let deployed = reg
            .call(
                "docker.stack.deploy",
                ctx(),
                json!({
                    "project": "demo",
                    "source": "template",
                    "template_id": "nginx",
                    "env": {"APP_KEY": "s3cret", "TZ": "UTC"}
                }),
            )
            .await
            .unwrap();
        assert_eq!(deployed["ok"], true, "{deployed}");
        let compose = std::fs::read_to_string(stacks.join("demo/compose.yaml")).unwrap();
        assert!(compose.contains("nginx:alpine"));
        let env = std::fs::read_to_string(stacks.join("demo/.env")).unwrap();
        assert!(env.contains("APP_KEY=s3cret"));
        assert!(env.contains("TZ=UTC"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(stacks.join("demo/.env"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let log_text = std::fs::read_to_string(&log).unwrap();
        assert!(log_text.contains("compose -p demo -f "));
        assert!(log_text.contains("up -d --remove-orphans"));
        assert!(log_text.contains("fake docker ok") || !log_text.is_empty());

        // Inline compose deploy.
        let inline = reg
            .call(
                "docker.stack.deploy",
                ctx(),
                json!({
                    "project": "inline-app",
                    "source": "compose",
                    "compose_yaml": "services:\n  app:\n    image: alpine:3\n"
                }),
            )
            .await
            .unwrap();
        assert_eq!(inline["ok"], true, "{inline}");
        assert!(stacks.join("inline-app/compose.yaml").is_file());

        // Git deploy: fake git copies a fixture repo with a custom compose path.
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(repo.join("deploy")).unwrap();
        std::fs::write(
            repo.join("deploy/compose.yaml"),
            "services:\n  api:\n    image: nginx:alpine\n",
        )
        .unwrap();
        std::fs::write(repo.join("README.txt"), "fixture").unwrap();
        let git_stack = reg
            .call(
                "docker.stack.deploy",
                ctx(),
                json!({
                    "project": "git-stack",
                    "source": "git",
                    "git_url": repo.display().to_string(),
                    "git_ref": "main",
                    "compose_path": "deploy/compose.yaml"
                }),
            )
            .await
            .unwrap();
        assert_eq!(git_stack["ok"], true, "{git_stack}");
        assert!(stacks.join("git-stack/deploy/compose.yaml").is_file());
        assert!(stacks.join("git-stack/README.txt").is_file());
        assert!(
            git_stack["compose_file"]
                .as_str()
                .unwrap()
                .ends_with("deploy/compose.yaml")
        );

        let list = reg
            .call("docker.stacks.list", ctx(), json!({}))
            .await
            .unwrap();
        let projects: Vec<&str> = list["stacks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["project"].as_str())
            .collect();
        assert!(projects.contains(&"demo"));
        assert!(projects.contains(&"inline-app"));
        assert!(projects.contains(&"git-stack"));
        let git_info = list["stacks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["project"] == "git-stack")
            .unwrap();
        assert_eq!(git_info["source"], "git");
        assert_eq!(git_info["git_ref"], "main");
        let demo_info = list["stacks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["project"] == "demo")
            .unwrap();
        assert!(
            demo_info["env_keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k == "APP_KEY")
        );
        assert!(!serde_json::to_string(demo_info).unwrap().contains("s3cret"));

        // Validation errors.
        for (params, code) in [
            (
                json!({"project": "../evil", "source": "compose", "compose_yaml": "services:\n  a:\n    image: alpine"}),
                trihelm_protocol::ERR_INVALID_PARAMS,
            ),
            (
                json!({"project": "x", "source": "git", "git_url": "http://evil.example/repo.git"}),
                trihelm_protocol::ERR_INVALID_PARAMS,
            ),
            (
                json!({"project": "x", "source": "git", "git_url": "/tmp/repo", "compose_path": "../escape"}),
                trihelm_protocol::ERR_INVALID_PARAMS,
            ),
            (
                json!({"project": "x", "source": "compose", "compose_yaml": "not a compose"}),
                trihelm_protocol::ERR_INVALID_PARAMS,
            ),
            (
                json!({"project": "x", "source": "template", "template_id": "nginx", "env": {"BAD-KEY": "1"}}),
                trihelm_protocol::ERR_INVALID_PARAMS,
            ),
            (
                json!({"project": "x", "source": "template", "template_id": "nginx", "env": {"OK": "line1\nline2"}}),
                trihelm_protocol::ERR_INVALID_PARAMS,
            ),
            (
                json!({"project": "x", "source": "unknown"}),
                trihelm_protocol::ERR_INVALID_PARAMS,
            ),
        ] {
            let err = reg
                .call("docker.stack.deploy", ctx(), params)
                .await
                .unwrap_err();
            assert_eq!(err.code, code);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn project_scoped_context_filters_and_blocks_containers_compose_and_stacks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("docker.log");
        let docker_bin = dir.path().join("fake-docker");
        let script = r#"#!/bin/sh
printf '%s\n' "$*" >> '__LOG__'
case "$*" in
  "ps -a --no-trunc --format "*) printf 'c1\tblog-web\tnginx:1\tUp\tUp\t\tcom.docker.compose.project=blog,com.docker.compose.service=web\nc2\tshop-web\tnginx:1\tUp\tUp\t\tcom.docker.compose.project=shop,com.docker.compose.service=web\nc3\tstandalone\tredis:7\tUp\tUp\t\t\n' ;;
  "ps -a --format "*) printf '%s\n' '{"ID":"c1","State":"running","Labels":"com.docker.compose.project=blog"}' '{"ID":"c2","State":"running","Labels":"com.docker.compose.project=shop"}' ;;
  "compose ls --all --format json") printf '%s\n' '[{"Name":"blog","Status":"running(1)","ConfigFiles":""},{"Name":"shop","Status":"running(1)","ConfigFiles":""}]' ;;
  "inspect --format {{json .Config.Labels}} c1") printf '%s\n' '{"com.docker.compose.project":"blog"}' ;;
  "inspect --format {{json .Config.Labels}} c2") printf '%s\n' '{"com.docker.compose.project":"shop"}' ;;
  "inspect --format {{json .Config.Labels}} c3") printf '%s\n' '{}' ;;
  "logs --tail 200 c1") echo 'blog logs' ;;
  "restart -t 5 c1") echo 'c1' ;;
  "compose -p blog "*) echo 'compose blog ok' ;;
  "compose -p shop "*) echo 'compose shop ok' ;;
  *) echo "unexpected docker args: $*" >&2; exit 1 ;;
esac
"#
        .replace("__LOG__", &log.display().to_string());
        std::fs::write(&docker_bin, script).unwrap();
        std::fs::set_permissions(&docker_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let stacks = dir.path().join("stacks");
        for project in ["blog", "shop"] {
            let stack = stacks.join(project);
            std::fs::create_dir_all(&stack).unwrap();
            std::fs::write(
                stack.join(".trihelm-stack.json"),
                serde_json::to_string(&json!({
                    "project": project,
                    "source": "template",
                    "directory": stack.display().to_string(),
                    "compose_file": "compose.yaml",
                    "template_id": "nginx"
                }))
                .unwrap(),
            )
            .unwrap();
        }
        let module = DockerModule::new()
            .with_stacks_dir(&stacks)
            .with_binaries(docker_bin.to_string_lossy().to_string(), "git");
        let mut reg = ModuleRegistry::new();
        module.register(&mut reg).unwrap();

        let scoped = |projects: &[&str]| {
            let mut ctx = trihelm_core::owner_ctx(true);
            ctx.project_scopes = projects.iter().map(|s| (*s).to_string()).collect();
            ctx
        };
        let all = || trihelm_core::owner_ctx(true);

        // Unrestricted callers keep full visibility.
        let listed = reg
            .call("docker.containers.list", all(), json!({}))
            .await
            .unwrap();
        assert_eq!(listed["containers"].as_array().unwrap().len(), 3);

        let listed = reg
            .call("docker.containers.list", scoped(&["blog"]), json!({}))
            .await
            .unwrap();
        let names: Vec<&str> = listed["containers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["name"].as_str())
            .collect();
        assert_eq!(names, vec!["blog-web"]);

        let listed = reg
            .call(
                "docker.containers.list",
                scoped(&["blog", "shop"]),
                json!({}),
            )
            .await
            .unwrap();
        assert_eq!(listed["containers"].as_array().unwrap().len(), 2);
        let listed = reg
            .call("docker.containers.list", scoped(&["*"]), json!({}))
            .await
            .unwrap();
        assert_eq!(
            listed["containers"].as_array().unwrap().len(),
            2,
            "standalone containers without a compose project stay hidden"
        );

        // Allowed project container: logs/action work. Cross-project and standalone denied.
        let logs_ok = reg
            .call(
                "docker.container.logs",
                scoped(&["blog"]),
                json!({"id": "c1"}),
            )
            .await
            .unwrap();
        assert!(logs_ok["logs"].as_str().unwrap().contains("blog logs"));
        for id in ["c2", "c3"] {
            let err = reg
                .call(
                    "docker.container.logs",
                    scoped(&["blog"]),
                    json!({"id": id}),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, ERR_FORBIDDEN, "{id}");
        }
        let err = reg
            .call(
                "docker.container.action",
                scoped(&["blog"]),
                json!({"id": "c2", "action": "restart"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_FORBIDDEN);
        let acted = reg
            .call(
                "docker.container.action",
                scoped(&["blog"]),
                json!({"id": "c1", "action": "restart"}),
            )
            .await
            .unwrap();
        assert_eq!(acted["ok"], true);
        let docker_log = std::fs::read_to_string(&log).unwrap();
        assert!(docker_log.contains("restart -t 5 c1"));
        assert!(!docker_log.contains("restart -t 5 c2"));

        // Compose projects are filtered on list and blocked on action.
        let compose = reg
            .call("docker.compose.list", scoped(&["blog"]), json!({}))
            .await
            .unwrap();
        let projects: Vec<&str> = compose["projects"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["name"].as_str())
            .collect();
        assert_eq!(projects, vec!["blog"]);
        let compose_all = reg
            .call("docker.compose.list", all(), json!({}))
            .await
            .unwrap();
        assert_eq!(compose_all["projects"].as_array().unwrap().len(), 2);
        let err = reg
            .call(
                "docker.compose.action",
                scoped(&["blog"]),
                json!({"project": "shop", "action": "up"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_FORBIDDEN);
        let done = reg
            .call(
                "docker.compose.action",
                scoped(&["blog"]),
                json!({"project": "blog", "action": "up"}),
            )
            .await
            .unwrap();
        assert_eq!(done["ok"], true, "{done}");

        // Stacks list and deploy obey the same project restriction.
        let stacks_blog = reg
            .call("docker.stacks.list", scoped(&["blog"]), json!({}))
            .await
            .unwrap();
        let projects: Vec<&str> = stacks_blog["stacks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["project"].as_str())
            .collect();
        assert_eq!(projects, vec!["blog"]);
        let stacks_all = reg
            .call("docker.stacks.list", all(), json!({}))
            .await
            .unwrap();
        assert_eq!(stacks_all["stacks"].as_array().unwrap().len(), 2);
        let err = reg
            .call(
                "docker.stack.deploy",
                scoped(&["blog"]),
                json!({"project": "shop", "source": "template", "template_id": "nginx"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_FORBIDDEN);
        let deployed = reg
            .call(
                "docker.stack.deploy",
                scoped(&["blog"]),
                json!({"project": "blog", "source": "template", "template_id": "nginx"}),
            )
            .await
            .unwrap();
        assert_eq!(deployed["ok"], true, "{deployed}");
    }
}
