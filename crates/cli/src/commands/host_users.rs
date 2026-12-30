//! Host OS users/groups commands (typed helper-backed RPC).

use serde_json::{Value, json};
use trihelm_protocol::{HostUserDeleteRequest, HostUserUpdateRequest, HostUsersListResponse};

use crate::cli::{HostLockArg, HostUsersCmd};
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::as_opt_str;

fn split_groups(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub async fn run(ctx: &CommandContext, cmd: &HostUsersCmd) -> Result<i32, CliError> {
    match cmd {
        HostUsersCmd::List => {
            let result = ctx.http_rpc_call("host.users.list", json!({})).await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let response: HostUsersListResponse = serde_json::from_value(result)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                if !response.available {
                    emit_text(&format!(
                        "Список пользователей недоступен: {}",
                        response.error.unwrap_or_else(|| "helper недоступен".into())
                    ));
                    return Ok(1);
                }
                let mut lines = vec![format!(
                    "{:<20} {:<7} {:<7} {:<8} {:<16} {}",
                    "ПОЛЬЗОВАТЕЛЬ", "UID", "GID", "БЛОКИР.", "ОБОЛОЧКА", "ГРУППЫ"
                )];
                for user in &response.users {
                    let mut flags = String::new();
                    if user.system {
                        flags.push_str("sys ");
                    }
                    if user.protected {
                        flags.push_str("prot ");
                    }
                    lines.push(format!(
                        "{:<20} {:<7} {:<7} {:<8} {:<16} {}{}",
                        user.username,
                        user.uid,
                        user.gid,
                        if user.locked { "да" } else { "нет" },
                        user.shell,
                        user.groups.join(","),
                        if flags.is_empty() {
                            String::new()
                        } else {
                            format!(" [{flags}]")
                        }
                    ));
                }
                lines.push(String::new());
                lines.push(format!(
                    "{:<20} {:<7} {:<8} {}",
                    "ГРУППА", "GID", "СИСТЕМА", "УЧАСТНИКИ"
                ));
                for group in &response.groups {
                    lines.push(format!(
                        "{:<20} {:<7} {:<8} {}",
                        group.name,
                        group.gid,
                        if group.system { "да" } else { "нет" },
                        group.members.join(",")
                    ));
                }
                emit_text(&lines.join("\n"));
            }
            Ok(0)
        }
        HostUsersCmd::Create {
            username,
            shell,
            groups,
        } => {
            let params = json!({
                "username": username,
                "shell": shell,
                "groups": groups.as_deref().map(split_groups).unwrap_or_default(),
            });
            let result = ctx.http_rpc_mutating("host.users.create", params).await?;
            emit_action(ctx, &result, "Пользователь создан")?;
            Ok(0)
        }
        HostUsersCmd::Update {
            username,
            shell,
            lock,
            groups,
        } => {
            let request = HostUserUpdateRequest {
                username: username.clone(),
                shell: shell.clone(),
                locked: lock.map(|l| l == HostLockArg::Lock),
                groups: groups.as_deref().map(split_groups),
            };
            let params = serde_json::to_value(&request)
                .map_err(|e| CliError::api(format!("сериализация: {e}")))?;
            let result = ctx.http_rpc_mutating("host.users.update", params).await?;
            emit_action(ctx, &result, "Пользователь обновлён")?;
            Ok(0)
        }
        HostUsersCmd::Delete {
            username,
            remove_home,
        } => {
            ctx.ensure_confirmed(&format!(
                "Удалить пользователя {username}{}",
                if *remove_home {
                    " вместе с /home/"
                } else {
                    ""
                }
            ))?;
            let request = HostUserDeleteRequest {
                username: username.clone(),
                remove_home: *remove_home,
            };
            let params = serde_json::to_value(&request)
                .map_err(|e| CliError::api(format!("сериализация: {e}")))?;
            let result = ctx.http_rpc_mutating("host.users.delete", params).await?;
            emit_action(ctx, &result, "Пользователь удалён")?;
            Ok(0)
        }
        HostUsersCmd::GroupCreate { name } => {
            let result = ctx
                .http_rpc_mutating("host.groups.create", json!({"name": name}))
                .await?;
            emit_action(ctx, &result, "Группа создана")?;
            Ok(0)
        }
        HostUsersCmd::GroupDelete { name } => {
            ctx.ensure_confirmed(&format!("Удалить группу {name}"))?;
            let result = ctx
                .http_rpc_mutating("host.groups.delete", json!({"name": name}))
                .await?;
            emit_action(ctx, &result, "Группа удалена")?;
            Ok(0)
        }
    }
}

fn emit_action(ctx: &CommandContext, result: &Value, fallback: &str) -> Result<(), CliError> {
    if ctx.json {
        ctx.emit_json(result)?;
    } else {
        let message = as_opt_str(result, "message").unwrap_or_else(|| fallback.to_string());
        emit_text(&message);
    }
    Ok(())
}
