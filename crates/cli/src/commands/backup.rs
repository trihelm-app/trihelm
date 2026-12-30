//! State backup/restore CLI commands.

use base64::Engine as _;
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use trihelm_protocol::{
    BackupDownloadResponse, BackupListResponse, BackupRestoreResponse, BackupVerifyResponse,
};

use crate::cli::BackupCmd;
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::{as_str, as_u64, human_bytes};

pub async fn run(ctx: &CommandContext, cmd: &BackupCmd) -> Result<i32, CliError> {
    match cmd {
        BackupCmd::List => {
            let result = ctx.http_rpc_call("backup.list", json!({})).await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let list: BackupListResponse = serde_json::from_value(result)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                let mut lines = vec![format!(
                    "{:<28} {:<20} {:<10} {}",
                    "ID", "СОЗДАН", "РАЗМЕР", "ФАЙЛОВ"
                )];
                for b in &list.backups {
                    lines.push(format!(
                        "{:<28} {:<20} {:<10} {}",
                        b.id,
                        crate::output::format_ts_ms(b.created_at_ms),
                        human_bytes(b.size_bytes),
                        b.entries.len()
                    ));
                }
                if list.backups.is_empty() {
                    lines.push("Резервных копий нет.".into());
                }
                if let Some(p) = &list.pending_restore {
                    lines.push(String::new());
                    lines.push(format!(
                        "Ожидает применения после рестарта агента: {} (от {}; файлов: {})",
                        p.backup_id,
                        crate::output::format_ts_ms(p.staged_at_ms),
                        p.entries.len()
                    ));
                }
                emit_text(&lines.join("\n"));
            }
            Ok(0)
        }
        BackupCmd::Create => {
            let result = ctx.http_rpc_mutating("backup.create", json!({})).await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                emit_text(&format!(
                    "Создана резервная копия {} ({}; sha256 {})",
                    as_str(&result, "id"),
                    human_bytes(as_u64(&result, "size_bytes").unwrap_or(0)),
                    as_str(&result, "sha256")
                ));
            }
            Ok(0)
        }
        BackupCmd::Verify { id } => {
            let result = ctx
                .http_rpc_call("backup.verify", json!({"id": id}))
                .await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let verify: BackupVerifyResponse = serde_json::from_value(result)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                if verify.ok {
                    emit_text(&format!(
                        "Архив {} корректен: {} файлов, {} байт, sha256 {}",
                        verify.id,
                        verify.entries.len(),
                        verify.size_bytes,
                        verify.sha256
                    ));
                } else {
                    emit_text(&format!(
                        "Архив {} повреждён: {}",
                        verify.id,
                        verify.error.unwrap_or_else(|| "неизвестная ошибка".into())
                    ));
                    return Ok(1);
                }
            }
            Ok(0)
        }
        BackupCmd::Download {
            id,
            output,
            overwrite,
        } => {
            let target = output
                .clone()
                .unwrap_or_else(|| PathBuf::from(format!("{id}.trhbak")));
            if target.exists() && !overwrite {
                return Err(CliError::usage(format!(
                    "локальный файл {} уже существует; добавьте --overwrite",
                    target.display()
                )));
            }
            let tmp = local_part_path(&target);
            let mut file = std::fs::File::create(&tmp)
                .map_err(|e| CliError::io("создание локального файла", e))?;
            let mut offset = 0u64;
            let mut total = 0u64;
            let download_result: Result<Value, CliError> = async {
                loop {
                    let result = ctx
                        .http_rpc_mutating(
                            "backup.download",
                            json!({"id": id, "offset": offset, "limit": 32768}),
                        )
                        .await?;
                    let chunk: BackupDownloadResponse = serde_json::from_value(result)
                        .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(chunk.content_base64.as_bytes())
                        .map_err(|e| CliError::api(format!("некорректный base64: {e}")))?;
                    if bytes.len() as u64 != chunk.length {
                        return Err(CliError::api("сервер вернул неверную длину чанка"));
                    }
                    file.write_all(&bytes)
                        .map_err(|e| CliError::io("запись архива", e))?;
                    total += bytes.len() as u64;
                    offset += bytes.len() as u64;
                    if chunk.eof {
                        break Ok(json!({
                            "id": id,
                            "output": target.to_string_lossy().to_string(),
                            "bytes": total,
                        }));
                    }
                    if bytes.is_empty() {
                        return Err(CliError::api("сервер вернул пустой чанк до конца архива"));
                    }
                }
            }
            .await;
            let result = match download_result {
                Ok(v) => v,
                Err(e) => {
                    drop(file);
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
            };
            file.flush().map_err(|e| CliError::io("сброс архива", e))?;
            drop(file);
            std::fs::rename(&tmp, &target).map_err(|e| CliError::io("сохранение архива", e))?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                emit_text(&format!(
                    "Скачано: {} ({})",
                    target.display(),
                    human_bytes(as_u64(&result, "bytes").unwrap_or(total))
                ));
            }
            Ok(0)
        }
        BackupCmd::Restore { id } => {
            ctx.ensure_confirmed(&format!(
                "Подготовить восстановление состояния из {id}? Понадобится перезапуск trihelm-agent; текущее состояние будет сохранено как pre-restore"
            ))?;
            let result = ctx
                .http_rpc_mutating("backup.restore", json!({"id": id, "confirm": true}))
                .await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let resp: BackupRestoreResponse = serde_json::from_value(result)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&resp.message);
                if let Some(safety) = &resp.safety_backup {
                    emit_text(&format!("Страховочная копия: {safety}"));
                }
            }
            Ok(0)
        }
    }
}

fn local_part_path(target: &Path) -> PathBuf {
    target.with_file_name(format!(
        ".{}.trihelm-part-{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup"),
        std::process::id()
    ))
}
