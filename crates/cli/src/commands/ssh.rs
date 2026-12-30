//! `ssh` commands: saved SSH profiles on the Trihelm server.

use serde_json::{Value, json};

use crate::cli::{SshAddArgs, SshCmd};
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::{as_arr, as_opt_str, as_str, as_u64, format_ts_ms, render_table};

pub fn create_params(args: &SshAddArgs) -> Value {
    let mut params = json!({
        "name": args.name,
        "host": args.host,
        "port": args.port,
        "user": args.user,
    });
    if let Some(key_path) = &args.key_path {
        params["key_path"] = json!(key_path);
    }
    params
}

pub fn delete_params(id: &str) -> Value {
    json!({"id": id})
}

pub fn render_profiles(result: &Value) -> String {
    let profiles = as_arr(result, "profiles");
    if profiles.is_empty() {
        return "Сохранённых SSH-профилей нет.".into();
    }
    let rows: Vec<Vec<String>> = profiles
        .iter()
        .map(|p| {
            let created = as_u64(p, "created_at_ms")
                .map(format_ts_ms)
                .unwrap_or_else(|| "—".into());
            vec![
                as_str(p, "id"),
                as_str(p, "name"),
                as_str(p, "host"),
                as_u64(p, "port")
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".into()),
                as_str(p, "user"),
                as_opt_str(p, "key_path").unwrap_or_else(|| "—".into()),
                created,
            ]
        })
        .collect();
    render_table(
        &[
            "ID",
            "ИМЯ",
            "ХОСТ",
            "ПОРТ",
            "ПОЛЬЗОВАТЕЛЬ",
            "КЛЮЧ",
            "СОЗДАН",
        ],
        &rows,
    )
}

pub fn render_created(profile: &Value) -> String {
    let key_path = as_opt_str(profile, "key_path").unwrap_or_else(|| "—".into());
    let created = as_u64(profile, "created_at_ms")
        .map(format_ts_ms)
        .unwrap_or_else(|| "—".into());
    [
        "Профиль SSH добавлен.".to_string(),
        format!("ID: {}", as_str(profile, "id")),
        format!("Имя: {}", as_str(profile, "name")),
        format!("Хост: {}", as_str(profile, "host")),
        format!(
            "Порт: {}",
            as_u64(profile, "port")
                .map(|n| n.to_string())
                .unwrap_or_else(|| "—".into())
        ),
        format!("Пользователь: {}", as_str(profile, "user")),
        format!("Ключ: {key_path}"),
        format!("Создан: {created}"),
    ]
    .join("\n")
}

pub async fn run(ctx: &CommandContext, cmd: &SshCmd) -> Result<i32, CliError> {
    match cmd {
        SshCmd::List => list(ctx).await,
        SshCmd::Add(args) => add(ctx, args).await,
        SshCmd::Rm { id } => remove(ctx, id).await,
    }
}

async fn list(ctx: &CommandContext) -> Result<i32, CliError> {
    let result = ctx.call_rpc("terminal.profiles.list", Value::Null).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&render_profiles(&result));
    }
    Ok(0)
}

async fn add(ctx: &CommandContext, args: &SshAddArgs) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc("terminal.profiles.create", create_params(args))
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&render_created(&result));
    }
    Ok(0)
}

async fn remove(ctx: &CommandContext, id: &str) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc("terminal.profiles.delete", delete_params(id))
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else if result
        .get("deleted")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        emit_text(&format!("Профиль SSH удалён: {id}"));
    } else {
        emit_text(&format!("Профиль SSH не удалён: {id}"));
    }
    let ok = result
        .get("deleted")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    Ok(if ok { 0 } else { 1 })
}
