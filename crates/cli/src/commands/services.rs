//! `services` commands: list/show/logs and lifecycle actions.

use serde_json::{Value, json};

use crate::cli::{ScopeArg, ServiceActionArgs, ServiceLogsArgs, ServiceShowArgs, ServicesCmd};
use crate::commands::{CommandContext, HELPER_TIMEOUT_FLOOR, emit_text};
use crate::error::CliError;
use crate::output::{as_arr, as_opt_str, as_str, as_u64, human_bytes, or_dash, render_table};

pub fn list_params(scope: &str) -> Value {
    json!({"scope": scope})
}

pub fn show_params(name: &str, scope: &str) -> Value {
    json!({"name": name, "scope": scope})
}

pub fn logs_params(args: &ServiceLogsArgs) -> Value {
    let mut params = json!({
        "name": args.name,
        "scope": args.scope.scope.as_str(),
        "lines": args.lines,
    });
    if let Some(since) = &args.since {
        params["since"] = json!(since);
    }
    if let Some(priority) = &args.priority {
        params["priority"] = json!(priority);
    }
    params
}

pub fn action_params(name: &str, scope: &str, action: &str) -> Value {
    json!({"name": name, "scope": scope, "action": action})
}

pub async fn run(ctx: &CommandContext, cmd: &ServicesCmd) -> Result<i32, CliError> {
    match cmd {
        ServicesCmd::List(scope) => list(ctx, scope).await,
        ServicesCmd::Show(args) => show(ctx, args).await,
        ServicesCmd::Logs(args) => logs(ctx, args).await,
        ServicesCmd::Start(args) => action(ctx, args, "start").await,
        ServicesCmd::Stop(args) => action(ctx, args, "stop").await,
        ServicesCmd::Restart(args) => action(ctx, args, "restart").await,
        ServicesCmd::Enable(args) => action(ctx, args, "enable").await,
        ServicesCmd::Disable(args) => action(ctx, args, "disable").await,
        ServicesCmd::ResetFailed(args) => action(ctx, args, "reset-failed").await,
    }
}

async fn list(ctx: &CommandContext, scope: &ScopeArg) -> Result<i32, CliError> {
    let scope = scope.scope.as_str();
    let result = ctx.call_rpc("services.list", list_params(scope)).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let services = as_arr(&result, "services");
        let error = as_opt_str(&result, "error");
        if services.is_empty() {
            if let Some(err) = error {
                emit_text(&format!("Службы недоступны: {err}"));
            } else {
                emit_text(&format!(
                    "Служб нет (область: {}).",
                    or_dash(&as_str(&result, "scope"))
                ));
            }
        } else {
            let rows: Vec<Vec<String>> = services
                .iter()
                .map(|s| {
                    vec![
                        as_str(s, "name"),
                        as_str(s, "load"),
                        as_str(s, "active"),
                        as_str(s, "sub"),
                        as_str(s, "description"),
                    ]
                })
                .collect();
            emit_text(&render_table(
                &["СЛУЖБА", "ЗАГРУЗКА", "АКТИВНО", "ПОДСОСТОЯНИЕ", "ОПИСАНИЕ"],
                &rows,
            ));
            if let Some(err) = error {
                eprintln!("предупреждение: {err}");
            }
        }
    }
    Ok(0)
}

async fn show(ctx: &CommandContext, args: &ServiceShowArgs) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc(
            "services.show",
            show_params(&args.name, args.scope.scope.as_str()),
        )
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
        format!("Область: {}", or_dash(&as_str(detail, "scope"))),
        format!(
            "Состояние: {} / {} / {}",
            or_dash(&as_str(detail, "load")),
            or_dash(&as_str(detail, "active")),
            or_dash(&as_str(detail, "sub"))
        ),
        format!("Описание: {}", or_dash(&as_str(detail, "description"))),
    ];
    if let Some(v) = as_opt_str(detail, "fragment_path") {
        lines.push(format!("Файл: {v}"));
    }
    if let Some(v) = as_opt_str(detail, "unit_file_state") {
        lines.push(format!("Состояние файла: {v}"));
    }
    if let Some(pid) = as_u64(detail, "main_pid") {
        lines.push(format!("PID: {pid}"));
    }
    if let Some(v) = as_opt_str(detail, "exec_main") {
        lines.push(format!("ExecMain: {v}"));
    }
    if let Some(mem) = as_u64(detail, "memory_current") {
        lines.push(format!("Память: {}", human_bytes(mem)));
    }
    if let Some(tasks) = as_u64(detail, "tasks_current") {
        lines.push(format!("Задач: {tasks}"));
    }
    if let Some(v) = as_opt_str(detail, "result") {
        lines.push(format!("Результат: {v}"));
    }
    lines.join("\n")
}

async fn logs(ctx: &CommandContext, args: &ServiceLogsArgs) -> Result<i32, CliError> {
    let result = ctx.call_rpc("services.logs", logs_params(args)).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&as_str(&result, "logs"));
    }
    Ok(0)
}

async fn action(
    ctx: &CommandContext,
    args: &ServiceActionArgs,
    action: &str,
) -> Result<i32, CliError> {
    if matches!(action, "stop" | "restart" | "disable" | "reset-failed") {
        ctx.ensure_confirmed(&format!(
            "Подтвердить действие «{action}» для службы {} (область {})",
            args.name,
            args.scope.scope.as_str()
        ))?;
    }
    let result = ctx
        .call_rpc_mutating(
            "services.action",
            action_params(&args.name, args.scope.scope.as_str(), action),
            HELPER_TIMEOUT_FLOOR,
        )
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let message = as_opt_str(&result, "message").unwrap_or_else(|| "Готово".into());
        emit_text(&message);
    }
    Ok(0)
}
