//! Storage mutations: mdadm RAID and LUKS commands through the typed helper.

use std::io::BufRead;

use serde_json::{Value, json};
use trihelm_protocol::StorageActionResponse;

use crate::cli::StorageCmd;
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;

fn read_passphrase() -> Result<String, CliError> {
    let stdin = std::io::stdin();
    let mut line = String::new();
    stdin
        .lock()
        .read_line(&mut line)
        .map_err(|e| CliError::io("чтение парольной фразы из stdin", e))?;
    let pass = line.trim_end_matches(['\r', '\n']).to_string();
    if pass.is_empty() {
        return Err(CliError::usage("парольная фраза LUKS в stdin пуста"));
    }
    Ok(pass)
}

fn require_passphrase_stdin(flag: bool) -> Result<String, CliError> {
    if !flag {
        return Err(CliError::usage(
            "укажите --passphrase-stdin: парольная фраза читается только из stdin",
        ));
    }
    read_passphrase()
}

async fn emit_action(ctx: &CommandContext, result: Value) -> Result<(), CliError> {
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let resp: StorageActionResponse = serde_json::from_value(result)
            .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
        emit_text(&resp.message);
    }
    Ok(())
}

pub async fn run(ctx: &CommandContext, cmd: &StorageCmd) -> Result<i32, CliError> {
    match cmd {
        StorageCmd::RaidCreate {
            name,
            level,
            devices,
        } => {
            ctx.ensure_confirmed(&format!(
                "Создать RAID {level} /dev/md/{name} на устройствах: {}? Данные на устройствах будут перезаписаны",
                devices.join(", ")
            ))?;
            let result = ctx
                .http_rpc_mutating(
                    "storage.raid.create",
                    json!({"name": name, "level": level, "devices": devices}),
                )
                .await?;
            emit_action(ctx, result).await?;
        }
        StorageCmd::RaidStop { name } => {
            ctx.ensure_confirmed(&format!("Остановить RAID-массив /dev/md/{name}?"))?;
            let result = ctx
                .http_rpc_mutating("storage.raid.stop", json!({"name": name}))
                .await?;
            emit_action(ctx, result).await?;
        }
        StorageCmd::LuksFormat {
            device,
            passphrase_stdin,
        } => {
            let passphrase = require_passphrase_stdin(*passphrase_stdin)?;
            ctx.ensure_confirmed(&format!(
                "Отформатировать {device} в LUKS2? Все данные на устройстве будут перезаписаны"
            ))?;
            let result = ctx
                .http_rpc_mutating(
                    "storage.luks.format",
                    json!({"device": device, "passphrase": passphrase}),
                )
                .await?;
            emit_action(ctx, result).await?;
        }
        StorageCmd::LuksOpen {
            device,
            mapper,
            passphrase_stdin,
        } => {
            let passphrase = require_passphrase_stdin(*passphrase_stdin)?;
            let result = ctx
                .http_rpc_mutating(
                    "storage.luks.open",
                    json!({"device": device, "mapper": mapper, "passphrase": passphrase}),
                )
                .await?;
            emit_action(ctx, result).await?;
        }
        StorageCmd::LuksClose { mapper } => {
            ctx.ensure_confirmed(&format!("Закрыть LUKS-том /dev/mapper/{mapper}?"))?;
            let result = ctx
                .http_rpc_mutating("storage.luks.close", json!({"mapper": mapper}))
                .await?;
            emit_action(ctx, result).await?;
        }
    }
    Ok(0)
}
