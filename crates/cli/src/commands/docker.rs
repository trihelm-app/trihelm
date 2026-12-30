//! `docker` commands: containers and compose.

use serde_json::{Value, json};

use crate::cli::{ComposeCmd, DockerCmd, DockerLogsArgs};
use crate::commands::{COMPOSE_TIMEOUT_FLOOR, CommandContext, HELPER_TIMEOUT_FLOOR, emit_text};
use crate::error::CliError;
use crate::output::{as_arr, as_opt_str, as_str, as_u64, human_bytes, or_dash, render_table};

pub fn logs_params(args: &DockerLogsArgs) -> Value {
    let mut params = json!({"id": args.id, "tail": args.tail});
    if let Some(since) = args.since {
        params["since"] = json!(since);
    }
    if args.timestamps {
        params["timestamps"] = json!(true);
    }
    params
}

pub fn action_params(id: &str, action: &str) -> Value {
    json!({"id": id, "action": action})
}

pub fn compose_action_params(project: &str, action: &str) -> Value {
    json!({"project": project, "action": action})
}

pub async fn run(ctx: &CommandContext, cmd: &DockerCmd) -> Result<i32, CliError> {
    match cmd {
        DockerCmd::Ps => ps(ctx).await,
        DockerCmd::Get { id } => get(ctx, id).await,
        DockerCmd::Stats { id } => stats(ctx, id).await,
        DockerCmd::Logs(args) => logs(ctx, args).await,
        DockerCmd::Start { id } => action(ctx, id, "start").await,
        DockerCmd::Stop { id } => action(ctx, id, "stop").await,
        DockerCmd::Restart { id } => action(ctx, id, "restart").await,
        DockerCmd::Compose { command } => compose(ctx, command).await,
    }
}

async fn ps(ctx: &CommandContext) -> Result<i32, CliError> {
    let result = ctx.call_rpc("docker.containers.list", Value::Null).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let available = result
            .get("available")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !available {
            let message = as_opt_str(&result, "error")
                .unwrap_or_else(|| "Docker недоступен на сервере.".into());
            emit_text(&message);
        } else {
            let containers = as_arr(&result, "containers");
            if containers.is_empty() {
                emit_text("Контейнеров нет.");
            } else {
                let rows: Vec<Vec<String>> = containers
                    .iter()
                    .map(|c| {
                        vec![
                            as_str(c, "id"),
                            as_str(c, "name"),
                            as_str(c, "image"),
                            as_str(c, "state"),
                            as_str(c, "status"),
                            as_str(c, "ports"),
                        ]
                    })
                    .collect();
                emit_text(&render_table(
                    &["ID", "ИМЯ", "ОБРАЗ", "СОСТОЯНИЕ", "СТАТУС", "ПОРТЫ"],
                    &rows,
                ));
            }
            if let Some(err) = as_opt_str(&result, "error") {
                eprintln!("предупреждение: {err}");
            }
        }
    }
    Ok(0)
}

async fn get(ctx: &CommandContext, id: &str) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc("docker.container.get", json!({"id": id}))
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&render_detail(&result));
    }
    Ok(0)
}

fn render_detail(detail: &Value) -> String {
    let mut lines = vec![
        format!("Имя: {}", or_dash(&as_str(detail, "name"))),
        format!("ID: {}", or_dash(&as_str(detail, "id"))),
        format!("Образ: {}", or_dash(&as_str(detail, "image"))),
        format!(
            "Состояние: {} ({})",
            or_dash(&as_str(detail, "state")),
            or_dash(&as_str(detail, "status"))
        ),
    ];
    for (label, key) in [
        ("Команда", "command"),
        ("Создан", "created_at"),
        ("Запущен", "started_at"),
        ("Остановлен", "finished_at"),
        ("Политика перезапуска", "restart_policy"),
        ("Проект", "project"),
        ("Сервис", "service"),
    ] {
        if let Some(v) = as_opt_str(detail, key) {
            lines.push(format!("{label}: {v}"));
        }
    }
    if let Some(code) = detail.get("exit_code").and_then(Value::as_i64) {
        lines.push(format!("Код выхода: {code}"));
    }
    if let Some(health) = as_opt_str(detail, "health") {
        lines.push(format!("Health: {health}"));
    }
    let ports = as_arr(detail, "ports");
    if !ports.is_empty() {
        let rows: Vec<Vec<String>> = ports
            .iter()
            .map(|p| {
                vec![
                    as_str(p, "host_ip"),
                    as_u64(p, "host_port")
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "—".into()),
                    as_u64(p, "container_port")
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "—".into()),
                    as_str(p, "protocol"),
                ]
            })
            .collect();
        lines.push("Порты:".into());
        lines.push(render_table(
            &["HOST IP", "HOST PORT", "CONTAINER PORT", "ПРОТОКОЛ"],
            &rows,
        ));
    }
    let mounts = as_arr(detail, "mounts");
    if !mounts.is_empty() {
        let rows: Vec<Vec<String>> = mounts
            .iter()
            .map(|m| {
                vec![
                    as_str(m, "kind"),
                    as_opt_str(m, "source").unwrap_or_else(|| "—".into()),
                    as_str(m, "destination"),
                    if m.get("rw").and_then(Value::as_bool).unwrap_or(false) {
                        "rw".into()
                    } else {
                        "ro".into()
                    },
                ]
            })
            .collect();
        lines.push("Монтирования:".into());
        lines.push(render_table(
            &["ТИП", "ИСТОЧНИК", "НАЗНАЧЕНИЕ", "РЕЖИМ"],
            &rows,
        ));
    }
    let networks = detail
        .get("networks")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|s| !s.is_empty());
    if let Some(networks) = networks {
        lines.push(format!("Сети: {networks}"));
    }
    lines.join("\n")
}

async fn stats(ctx: &CommandContext, id: &str) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc("docker.container.stats", json!({"id": id}))
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let lines = [
            format!(
                "CPU: {:.1}%",
                result.get("cpu_pct").and_then(Value::as_f64).unwrap_or(0.0)
            ),
            format!(
                "Память: {} / {} ({:.1}%)",
                human_bytes(as_u64(&result, "mem_used_bytes").unwrap_or(0)),
                human_bytes(as_u64(&result, "mem_limit_bytes").unwrap_or(0)),
                result.get("mem_pct").and_then(Value::as_f64).unwrap_or(0.0)
            ),
            format!(
                "Сеть: rx {}, tx {}",
                human_bytes(as_u64(&result, "net_rx_bytes").unwrap_or(0)),
                human_bytes(as_u64(&result, "net_tx_bytes").unwrap_or(0))
            ),
            format!(
                "Блочные устройства: чтение {}, запись {}",
                human_bytes(as_u64(&result, "blk_read_bytes").unwrap_or(0)),
                human_bytes(as_u64(&result, "blk_write_bytes").unwrap_or(0))
            ),
            format!("PIDs: {}", as_u64(&result, "pids").unwrap_or(0)),
        ];
        emit_text(&lines.join("\n"));
    }
    Ok(0)
}

async fn logs(ctx: &CommandContext, args: &DockerLogsArgs) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc("docker.container.logs", logs_params(args))
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&as_str(&result, "logs"));
    }
    Ok(0)
}

async fn action(ctx: &CommandContext, id: &str, action: &str) -> Result<i32, CliError> {
    let result = if matches!(action, "stop" | "restart") {
        ctx.ensure_confirmed(&format!(
            "Подтвердить действие «{action}» для контейнера {id}"
        ))?;
        ctx.call_rpc_mutating(
            "docker.container.action",
            action_params(id, action),
            HELPER_TIMEOUT_FLOOR,
        )
        .await?
    } else {
        ctx.call_rpc("docker.container.action", action_params(id, action))
            .await?
    };
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&as_opt_str(&result, "message").unwrap_or_else(|| "Готово".into()));
    }
    Ok(0)
}

async fn compose(ctx: &CommandContext, cmd: &ComposeCmd) -> Result<i32, CliError> {
    match cmd {
        ComposeCmd::List => compose_list(ctx).await,
        ComposeCmd::Up { project } => compose_action(ctx, project, "up").await,
        ComposeCmd::Down { project } => compose_action(ctx, project, "down").await,
        ComposeCmd::Restart { project } => compose_action(ctx, project, "restart").await,
        ComposeCmd::Pull { project } => compose_action(ctx, project, "pull").await,
    }
}

async fn compose_list(ctx: &CommandContext) -> Result<i32, CliError> {
    let result = ctx.call_rpc("docker.compose.list", Value::Null).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let projects = as_arr(&result, "projects");
        if let Some(err) = as_opt_str(&result, "error") {
            emit_text(&format!("Docker Compose недоступен: {err}"));
        }
        if projects.is_empty() {
            if as_opt_str(&result, "error").is_none() {
                emit_text("Compose-проектов нет.");
            }
        } else {
            let rows: Vec<Vec<String>> = projects
                .iter()
                .map(|p| {
                    let files = p
                        .get("config_files")
                        .and_then(Value::as_array)
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    vec![
                        as_str(p, "name"),
                        as_str(p, "status"),
                        as_opt_str(p, "working_dir").unwrap_or_else(|| "—".into()),
                        files,
                        format!(
                            "{}/{}",
                            as_u64(p, "running").unwrap_or(0),
                            as_u64(p, "total").unwrap_or(0)
                        ),
                    ]
                })
                .collect();
            emit_text(&render_table(
                &["ПРОЕКТ", "СТАТУС", "КАТАЛОГ", "ФАЙЛЫ", "ЗАПУЩЕНО"],
                &rows,
            ));
        }
    }
    Ok(0)
}

async fn compose_action(
    ctx: &CommandContext,
    project: &str,
    action: &str,
) -> Result<i32, CliError> {
    if matches!(action, "down" | "restart") {
        ctx.ensure_confirmed(&format!(
            "Подтвердить действие «{action}» для compose-проекта {project}"
        ))?;
    }
    let result = ctx
        .call_rpc_mutating(
            "docker.compose.action",
            compose_action_params(project, action),
            COMPOSE_TIMEOUT_FLOOR,
        )
        .await?;
    let ok = result.get("ok").and_then(Value::as_bool).unwrap_or(true);
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let message = as_opt_str(&result, "message").unwrap_or_else(|| "Готово".into());
        let mut out = message;
        if let Some(output) = as_opt_str(&result, "output") {
            out.push('\n');
            out.push_str(&output);
        }
        emit_text(&out);
    }
    Ok(if ok { 0 } else { 1 })
}
