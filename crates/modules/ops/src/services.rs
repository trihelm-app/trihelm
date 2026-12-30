//! Services module: systemd user/system units, details, journal logs and actions.

use async_trait::async_trait;
use serde_json::{Value, json};
use trihelm_core::{CallContext, ConfirmKind, Handler, MethodSpec, Module, ModuleRegistry};
use trihelm_helper::{HelperClient, HelperRequest, valid_system_action, valid_systemd_unit};
use trihelm_protocol::{
    JournalQueryRequest, JournalQueryResponse, ModuleManifest, OpsActionResponse, PackageUpdate,
    PackagesListResponse, PackagesUpgradeResponse, PermissionSpec, RpcError, ServiceActionRequest,
    ServiceDetail, ServiceInfo, ServiceLogsRequest, ServiceLogsResponse, ServicesListRequest,
    ServicesResponse, ServicesShowRequest, UiContribution,
};

#[derive(Clone)]
pub struct ServicesModule {
    helper: Option<HelperClient>,
    journalctl_bin: String,
    apt_bin: String,
}

impl Default for ServicesModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ServicesModule {
    pub fn new() -> Self {
        Self {
            helper: None,
            journalctl_bin: "journalctl".into(),
            apt_bin: "apt".into(),
        }
    }

    pub fn with_helper(helper: HelperClient) -> Self {
        Self {
            helper: Some(helper),
            journalctl_bin: "journalctl".into(),
            apt_bin: "apt".into(),
        }
    }

    /// Override the journalctl binary (tests / alternative journal readers).
    pub fn with_journalctl_bin(mut self, bin: impl Into<String>) -> Self {
        self.journalctl_bin = bin.into();
        self
    }

    /// Override the `apt` binary used for the read-only upgradable package list.
    pub fn with_apt_bin(mut self, bin: impl Into<String>) -> Self {
        self.apt_bin = bin.into();
        self
    }
}

fn valid_scope(scope: &str) -> bool {
    matches!(scope, "user" | "system")
}

fn valid_unit(name: &str) -> bool {
    valid_systemd_unit(name)
}

fn valid_action(action: &str) -> bool {
    valid_system_action(action)
}

/// `journalctl --since` allowlist: bounded length and no control characters.
pub fn valid_since(since: &str) -> bool {
    since.len() <= 64 && !since.chars().any(|c| c.is_control())
}

/// `journalctl --priority` allowlist.
pub fn valid_priority(priority: &str) -> bool {
    matches!(
        priority,
        "emerg" | "alert" | "crit" | "err" | "warning" | "notice" | "info" | "debug"
    )
}

fn logs_args(req: &ServiceLogsRequest) -> Result<Vec<String>, RpcError> {
    if let Some(since) = &req.since
        && !valid_since(since)
    {
        return Err(RpcError::invalid_params(
            "since должен быть не длиннее 64 байт и без управляющих символов",
        ));
    }
    if let Some(priority) = &req.priority
        && !valid_priority(priority)
    {
        return Err(RpcError::invalid_params(
            "priority должен быть одним из: emerg, alert, crit, err, warning, notice, info, debug",
        ));
    }
    let lines = req.lines.unwrap_or(120).clamp(1, 2000).to_string();
    let mut args = Vec::new();
    if req.scope == "user" {
        args.push("--user".to_string());
    }
    args.extend([
        "-u".to_string(),
        req.name.clone(),
        "-n".to_string(),
        lines,
        "--no-pager".to_string(),
        "-o".to_string(),
        "cat".to_string(),
    ]);
    if let Some(since) = &req.since {
        args.push("--since".into());
        args.push(since.clone());
    }
    if let Some(priority) = &req.priority {
        args.push("-p".into());
        args.push(priority.clone());
    }
    Ok(args)
}

/// Add the user session bus variables for `systemctl --user` / `journalctl --user`.
/// A system service has no login session environment, so without these even a
/// lingering user manager is unreachable from the agent.
fn apply_user_bus_env(cmd: &mut tokio::process::Command) {
    let uid = nix::unistd::Uid::effective().as_raw();
    let runtime = format!("/run/user/{uid}");
    if std::path::Path::new(&runtime).is_dir() {
        cmd.env("XDG_RUNTIME_DIR", &runtime);
        let bus = format!("{runtime}/bus");
        if std::path::Path::new(&bus).exists() {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={bus}"));
        }
    }
}

async fn run_args<S: AsRef<std::ffi::OsStr>>(bin: &str, args: &[S]) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args).kill_on_drop(true);
    if args
        .iter()
        .any(|a| a.as_ref() == std::ffi::OsStr::new("--user"))
    {
        apply_user_bus_env(&mut cmd);
    }
    let out = tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output())
        .await
        .map_err(|_| format!("{bin} не ответил за 10 секунд"))?
        .map_err(|e| format!("{bin} недоступен: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() {
            format!("{bin} завершился с кодом {:?}", out.status.code())
        } else {
            err
        })
    }
}

async fn run(bin: &str, args: &[&str]) -> Result<String, String> {
    run_args(bin, args).await
}

/// Validate and build `journalctl` arguments for the global log browser.
pub fn journal_query_args(req: &JournalQueryRequest) -> Result<Vec<String>, RpcError> {
    let scope = req.scope.as_deref().unwrap_or("system");
    if !valid_scope(scope) {
        return Err(RpcError::invalid_params(
            "scope должен быть system или user",
        ));
    }
    if let Some(since) = req
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !valid_since(since)
    {
        return Err(RpcError::invalid_params(
            "since должен быть не длиннее 64 байт и без управляющих символов",
        ));
    }
    let priority = req
        .priority
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(priority) = priority
        && !valid_priority(priority)
    {
        return Err(RpcError::invalid_params(
            "priority должен быть одним из: emerg, alert, crit, err, warning, notice, info, debug",
        ));
    }
    let unit = req.unit.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(unit) = unit
        && !valid_unit(unit)
    {
        return Err(RpcError::invalid_params("Некорректное имя службы"));
    }
    if let Some(raw) = req.grep.as_deref().filter(|s| !s.trim().is_empty())
        && (raw.len() > 128 || raw.chars().any(|c| c.is_control()))
    {
        return Err(RpcError::invalid_params(
            "grep должен быть не длиннее 128 байт и без управляющих символов",
        ));
    }
    let grep = req.grep.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let lines = req.lines.unwrap_or(200).clamp(1, 2000).to_string();
    let mut args = Vec::new();
    if scope == "user" {
        args.push("--user".to_string());
    }
    args.extend([
        "-n".to_string(),
        lines,
        "--no-pager".to_string(),
        "-o".to_string(),
        "short-iso".to_string(),
    ]);
    if let Some(since) = req
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--since".into());
        args.push(since.to_string());
    }
    if let Some(priority) = priority {
        args.push("-p".into());
        args.push(priority.to_string());
    }
    if let Some(unit) = unit {
        args.push("-u".into());
        args.push(unit.to_string());
    }
    if let Some(pattern) = grep {
        args.push(format!("--grep={pattern}"));
    }
    Ok(args)
}

/// Parse `apt list --upgradable` output. Lines look like:
/// `nginx/jammy-updates 1.18.0-6ubuntu14.6 amd64 [upgradable from: 1.18.0-6ubuntu14.3]`.
pub fn parse_apt_upgradable(text: &str) -> Vec<PackageUpdate> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty()
            || line.starts_with("Listing")
            || line.starts_with("WARNING")
            || !line.contains('/')
        {
            continue;
        }
        let Some((name_suite, rest)) = line.split_once(' ') else {
            continue;
        };
        let Some((name, _suite)) = name_suite.split_once('/') else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(new_version) = parts.next() else {
            continue;
        };
        let arch = parts
            .next()
            .filter(|a| !a.starts_with('['))
            .map(str::to_string);
        let old_version = line
            .split_once("[upgradable from:")
            .and_then(|(_, tail)| tail.trim().trim_end_matches(']').split_whitespace().next())
            .map(str::to_string);
        out.push(PackageUpdate {
            name: name.to_string(),
            new_version: new_version.to_string(),
            old_version,
            arch,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

async fn packages_list_impl(
    bin: &str,
    _ctx: CallContext,
    _params: Value,
) -> Result<Value, RpcError> {
    match run_args(bin, &["list", "--upgradable"]).await {
        Ok(out) => Ok(json!(PackagesListResponse {
            packages: parse_apt_upgradable(&out),
            available: true,
            error: None,
        })),
        Err(e) => Ok(json!(PackagesListResponse {
            packages: Vec::new(),
            available: false,
            error: Some(e),
        })),
    }
}

async fn packages_upgrade_impl(
    ctx: CallContext,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    if !ctx.is_elevated() {
        return Err(RpcError::step_up_required());
    }
    let helper = helper.ok_or_else(|| {
        RpcError::new(
            trihelm_protocol::ERR_INTERNAL,
            "trihelm-helper недоступен: клиент helper не настроен",
        )
    })?;
    let result = helper
        .call(HelperRequest::PackagesUpgrade)
        .await
        .map_err(|e| RpcError::new(trihelm_protocol::ERR_INTERNAL, e.to_string()))?;
    let output = format!(
        "{}{}",
        result
            .get("stdout")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        result
            .get("stderr")
            .and_then(Value::as_str)
            .unwrap_or_default()
    );
    Ok(json!(PackagesUpgradeResponse {
        ok: true,
        message: "Пакеты обновлены".into(),
        output: truncate_tail(&output, 16 * 1024),
    }))
}

async fn journal_query_impl(
    bin: &str,
    _ctx: CallContext,
    params: Value,
) -> Result<Value, RpcError> {
    let req: JournalQueryRequest =
        serde_json::from_value(if params.is_null() { json!({}) } else { params })
            .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let scope = req.scope.clone().unwrap_or_else(|| "system".into());
    let args = journal_query_args(&req)?;
    let (logs, error) = match run_args(bin, &args).await {
        Ok(out) => (truncate_tail(&out, 80_000), None),
        Err(e) => (String::new(), Some(format!("Журнал недоступен: {e}"))),
    };
    Ok(json!(JournalQueryResponse { scope, logs, error }))
}

/// Parse `systemctl list-units --no-legend --plain` output.
pub fn parse_units(text: &str, scope: &str) -> Vec<ServiceInfo> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim().trim_start_matches('●').trim();
            if line.is_empty() {
                return None;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 || !f[0].contains('.') {
                return None;
            }
            Some(ServiceInfo {
                name: f[0].to_string(),
                scope: scope.to_string(),
                load: f[1].to_string(),
                active: f[2].to_string(),
                sub: f[3].to_string(),
                description: f[4..].join(" "),
            })
        })
        .collect()
}

const SHOW_PROPERTIES: &str = "LoadState,ActiveState,SubState,Description,FragmentPath,UnitFileState,MainPID,ExecMainStartTimestamp,MemoryCurrent,TasksCurrent,Result";

/// Parse `systemctl show --property=...` key=value output.
pub fn parse_show(text: &str, name: &str, scope: &str) -> ServiceDetail {
    let mut detail = ServiceDetail {
        name: name.to_string(),
        scope: scope.to_string(),
        ..Default::default()
    };
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim_end_matches('\r');
        let non_empty = || (!value.is_empty()).then(|| value.to_string());
        match key {
            "LoadState" => detail.load = value.to_string(),
            "ActiveState" => detail.active = value.to_string(),
            "SubState" => detail.sub = value.to_string(),
            "Description" => detail.description = value.to_string(),
            "FragmentPath" => detail.fragment_path = non_empty(),
            "UnitFileState" => detail.unit_file_state = non_empty(),
            "MainPID" => {
                detail.main_pid = value.trim().parse::<u32>().ok().filter(|pid| *pid > 0);
            }
            "ExecMainStartTimestamp" | "ExecMain" => detail.exec_main = non_empty(),
            "MemoryCurrent" => {
                detail.memory_current = value.trim().parse::<u64>().ok().filter(|n| *n != u64::MAX);
            }
            "TasksCurrent" => {
                detail.tasks_current = value.trim().parse::<u64>().ok().filter(|n| *n != u64::MAX);
            }
            "Result" => detail.result = non_empty(),
            _ => {}
        }
    }
    detail
}

async fn show(_ctx: CallContext, params: Value) -> Result<Value, RpcError> {
    let req: ServicesShowRequest =
        serde_json::from_value(if params.is_null() { json!({}) } else { params })
            .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_scope(&req.scope) || !valid_unit(&req.name) {
        return Err(RpcError::invalid_params("Некорректная служба или область"));
    }
    let property_arg = format!("--property={SHOW_PROPERTIES}");
    let mut args: Vec<&str> = Vec::new();
    if req.scope == "user" {
        args.push("--user");
    }
    args.extend([
        "show",
        "--no-pager",
        property_arg.as_str(),
        req.name.as_str(),
    ]);
    let out = run("systemctl", &args)
        .await
        .map_err(|e| RpcError::new(trihelm_protocol::ERR_INTERNAL, format!("systemctl: {e}")))?;
    Ok(json!(parse_show(&out, &req.name, &req.scope)))
}

async fn list(_ctx: CallContext, params: Value) -> Result<Value, RpcError> {
    let req: ServicesListRequest =
        serde_json::from_value(if params.is_null() { json!({}) } else { params })
            .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let scope = req.scope.unwrap_or_else(|| "user".into());
    if !valid_scope(&scope) {
        return Err(RpcError::invalid_params(
            "scope должен быть user или system",
        ));
    }
    let mut args = vec![
        "list-units",
        "--type=service",
        "--all",
        "--no-legend",
        "--no-pager",
        "--plain",
    ];
    if scope == "user" {
        args.insert(0, "--user");
    }
    let (services, error) = match run("systemctl", &args).await {
        Ok(out) => (parse_units(&out, &scope), None),
        Err(e) => (Vec::new(), Some(e)),
    };
    Ok(json!(ServicesResponse {
        scope,
        services,
        error
    }))
}

async fn logs(_ctx: CallContext, params: Value) -> Result<Value, RpcError> {
    let req: ServiceLogsRequest =
        serde_json::from_value(if params.is_null() { json!({}) } else { params })
            .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_scope(&req.scope) || !valid_unit(&req.name) {
        return Err(RpcError::invalid_params("Некорректная служба или область"));
    }
    let args = logs_args(&req)?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let logs = match run("journalctl", &arg_refs).await {
        Ok(out) => truncate_tail(&out, 60_000),
        Err(e) => format!("Журнал недоступен: {e}"),
    };
    Ok(json!(ServiceLogsResponse {
        name: req.name,
        logs,
    }))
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

async fn action(
    ctx: CallContext,
    params: Value,
    helper: Option<HelperClient>,
) -> Result<Value, RpcError> {
    let req: ServiceActionRequest =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if !valid_scope(&req.scope) || !valid_unit(&req.name) || !valid_action(&req.action) {
        return Err(RpcError::invalid_params("Некорректные параметры действия"));
    }
    if req.scope == "system" {
        if !ctx.is_elevated() {
            return Err(RpcError::step_up_required());
        }
        let helper = helper.ok_or_else(|| {
            RpcError::new(
                trihelm_protocol::ERR_INTERNAL,
                "trihelm-helper недоступен: клиент helper не настроен",
            )
        })?;
        helper
            .call(HelperRequest::SystemdAction {
                scope: "system".into(),
                unit: req.name.clone(),
                action: req.action.clone(),
            })
            .await
            .map_err(|e| RpcError::new(trihelm_protocol::ERR_INTERNAL, e.to_string()))?;
    } else {
        run("systemctl", &["--user", &req.action, &req.name])
            .await
            .map_err(|e| RpcError::new(trihelm_protocol::ERR_INTERNAL, e))?;
    }
    Ok(json!(OpsActionResponse {
        ok: true,
        message: format!("Служба {}: {}", req.name, action_done(&req.action)),
    }))
}

fn action_done(action: &str) -> &'static str {
    match action {
        "start" => "запущена",
        "stop" => "остановлена",
        "restart" => "перезапущена",
        "reload" => "конфигурация перезагружена",
        "enable" => "включена",
        "disable" => "отключена",
        "reset-failed" => "ошибки сброшены",
        _ => "действие выполнено",
    }
}

#[async_trait]
impl Module for ServicesModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "services".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![
                PermissionSpec {
                    id: "services.read".into(),
                    description: "Просмотр служб systemd и журналов".into(),
                },
                PermissionSpec {
                    id: "services.control".into(),
                    description:
                        "Управление службами user и system (system через trihelm-helper с step-up)"
                            .into(),
                },
                PermissionSpec {
                    id: "packages.read".into(),
                    description: "Просмотр доступных обновлений пакетов".into(),
                },
                PermissionSpec {
                    id: "packages.control".into(),
                    description: "Обновление пакетов через trihelm-helper с step-up".into(),
                },
            ],
            ui: Some(UiContribution {
                screen: "services".into(),
                title: "Службы".into(),
                icon: "server".into(),
                order: 70,
            }),
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        reg.register(MethodSpec {
            name: "services.list",
            permission: "services.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(list),
        });
        reg.register(MethodSpec {
            name: "services.logs",
            permission: "services.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(logs),
        });
        reg.register(MethodSpec {
            name: "services.show",
            permission: "services.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(show),
        });
        let helper = self.helper.clone();
        reg.register(MethodSpec {
            name: "services.action",
            permission: "services.control",
            mutating: true,
            confirm: ConfirmKind::None,
            audit: true,
            handler: Handler::new(move |ctx, params| {
                let helper = helper.clone();
                async move { action(ctx, params, helper).await }
            }),
        });
        let journalctl = self.journalctl_bin.clone();
        reg.register(MethodSpec {
            name: "logs.journal.query",
            permission: "services.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let bin = journalctl.clone();
                async move { journal_query_impl(&bin, ctx, params).await }
            }),
        });
        let apt = self.apt_bin.clone();
        reg.register(MethodSpec {
            name: "packages.list",
            permission: "packages.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let bin = apt.clone();
                async move { packages_list_impl(&bin, ctx, params).await }
            }),
        });
        let upgrade_helper = self.helper.clone();
        reg.register(MethodSpec {
            name: "packages.upgrade",
            permission: "packages.control",
            mutating: true,
            confirm: ConfirmKind::StepUp,
            audit: true,
            handler: Handler::new(move |ctx, _params| {
                let helper = upgrade_helper.clone();
                async move { packages_upgrade_impl(ctx, helper).await }
            }),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trihelm_core::{ConfirmKind, ModuleRegistry, owner_ctx};

    fn write_executable(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        path
    }

    const SYSTEMCTL_SCRIPT: &str = r#"#!/bin/sh
set -eu
dir="$(dirname "$0")"
printf '%s\n' "$@" >> "$dir/systemctl.log"
printf 'restarted\n'
"#;

    async fn wait_for_socket(path: &std::path::Path) {
        for _ in 0..100 {
            if tokio::net::UnixStream::connect(path).await.is_ok() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("socket did not become ready: {}", path.display());
    }

    #[test]
    fn parses_units_and_validates_names() {
        let text = "demo-web.service loaded active running Demo web server\n● bad line\nssh.service loaded failed failed OpenSSH\n";
        let rows = parse_units(text, "user");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "demo-web.service");
        assert_eq!(rows[0].description, "Demo web server");
        assert_eq!(rows[1].active, "failed");
        assert!(valid_unit("demo-web.service"));
        assert!(valid_unit("docker@1.service"));
        assert!(!valid_unit("bad name"));
        assert!(!valid_unit("-rf.service"));
        assert!(!valid_unit("a;b.service"));
        for action in [
            "start",
            "stop",
            "restart",
            "reload",
            "enable",
            "disable",
            "reset-failed",
        ] {
            assert!(valid_action(action), "expected valid action: {action}");
        }
        for action in ["mask", "kill", "daemon-reload", "restart --now", ""] {
            assert!(!valid_action(action), "expected invalid action: {action}");
        }
    }

    #[test]
    fn parses_show_details() {
        let text = "\
LoadState=loaded
ActiveState=active
SubState=running
Description=The nginx HTTP server
FragmentPath=/lib/systemd/system/nginx.service
UnitFileState=enabled
MainPID=4242
ExecMainStartTimestamp=Thu 2026-12-24 10:00:00 UTC
MemoryCurrent=10485760
TasksCurrent=4
Result=success
UnknownProperty=ignored
";
        let detail = parse_show(text, "nginx.service", "system");
        assert_eq!(
            detail,
            ServiceDetail {
                name: "nginx.service".into(),
                scope: "system".into(),
                load: "loaded".into(),
                active: "active".into(),
                sub: "running".into(),
                description: "The nginx HTTP server".into(),
                fragment_path: Some("/lib/systemd/system/nginx.service".into()),
                unit_file_state: Some("enabled".into()),
                main_pid: Some(4242),
                exec_main: Some("Thu 2026-12-24 10:00:00 UTC".into()),
                memory_current: Some(10_485_760),
                tasks_current: Some(4),
                result: Some("success".into()),
            }
        );
    }

    #[test]
    fn show_handles_missing_empty_and_sentinel_values() {
        let text = "\
LoadState=not-found
ActiveState=inactive
SubState=dead
Description=
FragmentPath=
UnitFileState=
MainPID=0
ExecMainStartTimestamp=
MemoryCurrent=
TasksCurrent=[not set]
Result=
";
        let detail = parse_show(text, "missing.service", "user");
        assert_eq!(detail.name, "missing.service");
        assert_eq!(detail.scope, "user");
        assert_eq!(detail.load, "not-found");
        assert_eq!(detail.active, "inactive");
        assert_eq!(detail.sub, "dead");
        assert!(detail.description.is_empty());
        assert_eq!(detail.fragment_path, None);
        assert_eq!(detail.unit_file_state, None);
        assert_eq!(detail.main_pid, None);
        assert_eq!(detail.exec_main, None);
        assert_eq!(detail.memory_current, None);
        assert_eq!(detail.tasks_current, None);
        assert_eq!(detail.result, None);

        let sentinel = "MainPID=not-a-number\nMemoryCurrent=18446744073709551615\nTasksCurrent=18446744073709551615\nResult=success\n";
        let detail = parse_show(sentinel, "x.service", "system");
        assert_eq!(detail.main_pid, None);
        assert_eq!(detail.memory_current, None);
        assert_eq!(detail.tasks_current, None);
        assert_eq!(detail.result.as_deref(), Some("success"));
    }

    #[test]
    fn validates_logs_params_and_builds_args() {
        for priority in [
            "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
        ] {
            assert!(
                valid_priority(priority),
                "expected valid priority: {priority}"
            );
        }
        for priority in ["", "error", "DEBUG", "warn", "info;rm", "0"] {
            assert!(
                !valid_priority(priority),
                "expected invalid priority: {priority}"
            );
        }
        assert!(valid_since("2026-12-24 10:00:00"));
        assert!(valid_since("-30 min"));
        assert!(valid_since(&"a".repeat(64)));
        assert!(!valid_since(&"a".repeat(65)));
        assert!(!valid_since("today\nother"));
        assert!(!valid_since("today\tother"));
        assert!(!valid_since("today\0"));

        let req = ServiceLogsRequest {
            name: "nginx.service".into(),
            scope: "system".into(),
            lines: Some(5000),
            since: Some("1 hour ago".into()),
            priority: Some("err".into()),
        };
        let args = logs_args(&req).unwrap();
        assert_eq!(
            args,
            vec![
                "-u",
                "nginx.service",
                "-n",
                "2000",
                "--no-pager",
                "-o",
                "cat",
                "--since",
                "1 hour ago",
                "-p",
                "err",
            ]
        );

        let req = ServiceLogsRequest {
            name: "demo-web.service".into(),
            scope: "user".into(),
            lines: Some(0),
            since: None,
            priority: None,
        };
        let args = logs_args(&req).unwrap();
        assert_eq!(
            args,
            vec![
                "--user",
                "-u",
                "demo-web.service",
                "-n",
                "1",
                "--no-pager",
                "-o",
                "cat",
            ]
        );

        let invalid = ServiceLogsRequest {
            since: Some("bad\nsince".into()),
            ..req.clone()
        };
        assert_eq!(
            logs_args(&invalid).unwrap_err().code,
            trihelm_protocol::ERR_INVALID_PARAMS
        );
        let invalid = ServiceLogsRequest {
            priority: Some("error".into()),
            ..req
        };
        assert_eq!(
            logs_args(&invalid).unwrap_err().code,
            trihelm_protocol::ERR_INVALID_PARAMS
        );
    }

    #[test]
    fn parses_show_defaults_when_empty() {
        let detail = parse_show("", "empty.service", "user");
        assert_eq!(detail.name, "empty.service");
        assert_eq!(detail.scope, "user");
        assert!(detail.load.is_empty());
        assert!(detail.active.is_empty());
        assert!(detail.sub.is_empty());
        assert!(detail.description.is_empty());
        assert_eq!(detail.fragment_path, None);
        assert_eq!(detail.unit_file_state, None);
        assert_eq!(detail.main_pid, None);
        assert_eq!(detail.exec_main, None);
        assert_eq!(detail.memory_current, None);
        assert_eq!(detail.tasks_current, None);
        assert_eq!(detail.result, None);
    }

    #[tokio::test]
    async fn action_validation_and_step_up_required() {
        let invalid_action = action(
            owner_ctx(true),
            json!({"name": "nginx.service", "scope": "system", "action": "mask"}),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(invalid_action.code, trihelm_protocol::ERR_INVALID_PARAMS);

        let invalid_scope = action(
            owner_ctx(true),
            json!({"name": "nginx.service", "scope": "global", "action": "restart"}),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(invalid_scope.code, trihelm_protocol::ERR_INVALID_PARAMS);

        let invalid_user_action = action(
            owner_ctx(false),
            json!({"name": "nginx.service", "scope": "user", "action": "kill"}),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            invalid_user_action.code,
            trihelm_protocol::ERR_INVALID_PARAMS
        );

        let step_up = action(
            owner_ctx(false),
            json!({"name": "nginx.service", "scope": "system", "action": "restart"}),
            Some(HelperClient::new("/nonexistent/helper.sock")),
        )
        .await
        .unwrap_err();
        assert_eq!(step_up.code, trihelm_protocol::ERR_STEP_UP_REQUIRED);
    }

    #[tokio::test]
    async fn system_action_uses_helper_after_step_up() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let socket = root.join("helper.sock");
        let config = trihelm_helper::HelperServerConfig {
            socket_path: socket.clone(),
            allow_uid: nix::unistd::Uid::effective().as_raw(),
            systemctl_path: write_executable(&root, "systemctl", SYSTEMCTL_SCRIPT),
            nft_path: root.join("nft"),
            apt_get_path: write_executable(
                &root,
                "apt-get",
                "#!/bin/sh\nprintf 'apt upgrade ok\\n'\n",
            ),
            useradd_path: root.join("useradd"),
            usermod_path: root.join("usermod"),
            userdel_path: root.join("userdel"),
            groupadd_path: root.join("groupadd"),
            groupdel_path: root.join("groupdel"),
            mdadm_path: root.join("mdadm"),
            cryptsetup_path: root.join("cryptsetup"),
            block_device_root: None,
            mounts_path: root.join("mounts"),
            mdstat_path: root.join("mdstat"),
            etc_dir: root.join("etc"),
            socket_group: None,
            install_root: root.join("opt"),
            helper_bin: root.join("helper-bin"),
            systemd_run_path: root.join("systemd-run"),
            update_public_key: trihelm_protocol::update::UPDATE_PUBLIC_KEY.to_string(),
            update_watcher_delay_ms: 10,
        };
        let server = tokio::spawn(trihelm_helper::serve(config));
        wait_for_socket(&socket).await;
        let module = ServicesModule::with_helper(HelperClient::new(&socket));

        let denied = action(
            owner_ctx(false),
            json!({"name": "nginx.service", "scope": "system", "action": "reload"}),
            module.helper.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(denied.code, trihelm_protocol::ERR_STEP_UP_REQUIRED);
        assert!(!root.join("systemctl.log").exists());

        let ok = action(
            owner_ctx(true),
            json!({"name": "nginx.service", "scope": "system", "action": "reload"}),
            module.helper.clone(),
        )
        .await
        .unwrap();
        let response: OpsActionResponse = serde_json::from_value(ok).unwrap();
        assert!(response.ok);
        assert!(response.message.contains("nginx.service"));
        let log = std::fs::read_to_string(root.join("systemctl.log")).unwrap();
        assert_eq!(
            log.lines().collect::<Vec<_>>(),
            vec!["--no-ask-password", "--no-pager", "reload", "nginx.service",]
        );
        server.abort();
    }

    #[tokio::test]
    async fn system_action_reports_helper_unavailable() {
        let dir = tempfile::TempDir::new().unwrap();
        let missing = HelperClient::new(dir.path().join("missing.sock"));
        let err = action(
            owner_ctx(true),
            json!({"name": "nginx.service", "scope": "system", "action": "start"}),
            Some(missing),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert!(
            err.message.starts_with("trihelm-helper недоступен:"),
            "{}",
            err.message
        );

        let err = action(
            owner_ctx(true),
            json!({"name": "nginx.service", "scope": "system", "action": "start"}),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert!(
            err.message.contains("trihelm-helper недоступен"),
            "{}",
            err.message
        );
    }

    #[test]
    fn action_done_covers_all_actions() {
        for action_name in [
            "start",
            "stop",
            "restart",
            "reload",
            "enable",
            "disable",
            "reset-failed",
        ] {
            assert!(!action_done(action_name).is_empty());
        }
    }

    #[test]
    fn manifest_and_registry_metadata_match_contract() {
        let module = ServicesModule::new();
        let manifest = module.manifest();
        let control = manifest
            .permissions
            .iter()
            .find(|p| p.id == "services.control")
            .unwrap();
        assert!(control.description.contains("trihelm-helper"));
        assert!(control.description.contains("system"));

        let mut reg = ModuleRegistry::new();
        module.register(&mut reg).unwrap();
        assert!(reg.contains("services.show"));
        let show = reg.meta("services.show").unwrap();
        assert_eq!(show.permission, "services.read");
        assert!(!show.mutating);
        assert_eq!(show.confirm, ConfirmKind::None);
        assert!(!show.audit);

        let act = reg.meta("services.action").unwrap();
        assert_eq!(act.permission, "services.control");
        assert!(act.mutating);
        assert_eq!(act.confirm, ConfirmKind::None);
        assert!(act.audit);
        let journal = reg.meta("logs.journal.query").unwrap();
        assert_eq!(journal.permission, "services.read");
        assert!(!journal.mutating);
        let pkg_list = reg.meta("packages.list").unwrap();
        assert_eq!(pkg_list.permission, "packages.read");
        let pkg_up = reg.meta("packages.upgrade").unwrap();
        assert_eq!(pkg_up.permission, "packages.control");
        assert!(pkg_up.mutating);
        assert_eq!(pkg_up.confirm, ConfirmKind::StepUp);
    }

    #[test]
    fn parses_apt_upgradable_output() {
        let text = "Listing...\n\
nginx/jammy-updates 1.18.0-6ubuntu14.6 amd64 [upgradable from: 1.18.0-6ubuntu14.3]\n\
openssl/jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.10]\n\
WARNING: apt does not have a stable CLI interface.\n";
        let pkgs = parse_apt_upgradable(text);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "nginx");
        assert_eq!(pkgs[0].new_version, "1.18.0-6ubuntu14.6");
        assert_eq!(pkgs[0].old_version.as_deref(), Some("1.18.0-6ubuntu14.3"));
        assert_eq!(pkgs[0].arch.as_deref(), Some("amd64"));
        assert_eq!(pkgs[1].name, "openssl");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn packages_list_and_upgrade_guards() {
        let dir = tempfile::tempdir().unwrap();
        let apt = write_executable(
            dir.path(),
            "fake-apt",
            "#!/bin/sh\nprintf 'Listing...\\nnginx/jammy 1.25.0-1 amd64 [upgradable from: 1.24.0-1]\\n'\n",
        );
        let module = ServicesModule::new().with_apt_bin(apt.to_string_lossy().to_string());
        let mut reg = ModuleRegistry::new();
        module.register(&mut reg).unwrap();
        let out = reg
            .call("packages.list", owner_ctx(false), json!({}))
            .await
            .unwrap();
        let resp: PackagesListResponse = serde_json::from_value(out).unwrap();
        assert!(resp.available);
        assert_eq!(resp.packages.len(), 1);
        assert_eq!(resp.packages[0].name, "nginx");
        assert_eq!(resp.packages[0].new_version, "1.25.0-1");

        let err = reg
            .call("packages.upgrade", owner_ctx(false), json!({}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_STEP_UP_REQUIRED);
        let err = reg
            .call("packages.upgrade", owner_ctx(true), json!({}))
            .await
            .unwrap_err();
        assert!(err.message.contains("trihelm-helper"));

        let missing = ServicesModule::new()
            .with_apt_bin(dir.path().join("no-such-apt").to_string_lossy().to_string());
        let mut reg2 = ModuleRegistry::new();
        missing.register(&mut reg2).unwrap();
        let out = reg2
            .call("packages.list", owner_ctx(false), json!({}))
            .await
            .unwrap();
        let resp: PackagesListResponse = serde_json::from_value(out).unwrap();
        assert!(!resp.available);
        assert!(resp.error.is_some());
    }

    #[test]
    fn journal_query_args_validate_and_bound_params() {
        let args = journal_query_args(&JournalQueryRequest {
            scope: None,
            lines: Some(9999),
            since: Some("1 hour ago".into()),
            priority: Some("err".into()),
            unit: Some("nginx.service".into()),
            grep: Some("error".into()),
        })
        .unwrap();
        assert_eq!(args[0], "-n");
        assert_eq!(args[1], "2000");
        assert!(args.windows(2).any(|w| w == ["--since", "1 hour ago"]));
        assert!(args.windows(2).any(|w| w == ["-p", "err"]));
        assert!(args.windows(2).any(|w| w == ["-u", "nginx.service"]));
        assert!(args.iter().any(|a| a == "--grep=error"));

        let user_args = journal_query_args(&JournalQueryRequest {
            scope: Some("user".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(user_args[0], "--user");
        assert!(user_args.windows(2).any(|w| w == ["-n", "200"]));

        for bad in [
            JournalQueryRequest {
                scope: Some("kernel".into()),
                ..Default::default()
            },
            JournalQueryRequest {
                priority: Some("bad".into()),
                ..Default::default()
            },
            JournalQueryRequest {
                unit: Some("bad name;rm".into()),
                ..Default::default()
            },
            JournalQueryRequest {
                since: Some("x\nrm".into()),
                ..Default::default()
            },
            JournalQueryRequest {
                grep: Some("x\n".into()),
                ..Default::default()
            },
        ] {
            assert_eq!(
                journal_query_args(&bad).unwrap_err().code,
                trihelm_protocol::ERR_INVALID_PARAMS
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn journal_query_runs_journalctl_with_filters_and_returns_logs() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("journalctl.log");
        let bin = write_executable(
            dir.path(),
            "fake-journalctl",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nprintf '2026-12-20T16:42:00+0300 server nginx[1]: error line\\n'\n",
                log.display()
            ),
        );
        let module = ServicesModule::new().with_journalctl_bin(bin.to_string_lossy().to_string());
        let mut reg = ModuleRegistry::new();
        module.register(&mut reg).unwrap();
        let out = reg
            .call(
                "logs.journal.query",
                owner_ctx(false),
                json!({
                    "scope": "system",
                    "lines": 50,
                    "since": "1 hour ago",
                    "priority": "err",
                    "unit": "nginx.service",
                    "grep": "error"
                }),
            )
            .await
            .unwrap();
        let resp: JournalQueryResponse = serde_json::from_value(out).unwrap();
        assert_eq!(resp.scope, "system");
        assert!(resp.error.is_none());
        assert!(resp.logs.contains("error line"));
        let logged = std::fs::read_to_string(&log).unwrap();
        for want in [
            "-n\n50",
            "--no-pager",
            "-o\nshort-iso",
            "--since\n1 hour ago",
            "-p\nerr",
            "-u\nnginx.service",
            "--grep=error",
        ] {
            assert!(logged.contains(want), "missing {want:?} in {logged}");
        }
        assert!(!logged.contains("--user"));

        let user_out = reg
            .call(
                "logs.journal.query",
                owner_ctx(false),
                json!({"scope": "user"}),
            )
            .await
            .unwrap();
        let user_resp: JournalQueryResponse = serde_json::from_value(user_out).unwrap();
        assert_eq!(user_resp.scope, "user");
        assert!(std::fs::read_to_string(&log).unwrap().contains("--user"));

        let err = reg
            .call(
                "logs.journal.query",
                owner_ctx(false),
                json!({"priority": "nope"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
    }
}
