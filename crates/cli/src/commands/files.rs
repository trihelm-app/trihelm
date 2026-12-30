//! `files` commands: browsing, search, mutations and trash.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use serde_json::{Value, json};

use crate::cli::{ConflictArg, FileTransferArgs, FilesCmd, TrashCmd};
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::{as_arr, as_opt_str, as_str, as_u64, format_ts_ms, human_bytes, render_table};

pub fn ls_params(path: &str, hidden: bool) -> Value {
    json!({"path": path, "hidden": hidden})
}

pub fn read_params(path: &str) -> Value {
    json!({"path": path})
}

pub fn search_params(root: &str, query: &str, limit: u32) -> Value {
    json!({"root": root, "query": query, "limit": limit})
}

pub fn mkdir_params(path: &str, name: &str) -> Value {
    json!({"path": path, "name": name})
}

pub fn rename_params(path: &str, new_name: &str) -> Value {
    json!({"path": path, "new_name": new_name})
}

pub fn transfer_params(paths: &[String], dest_dir: &str, on_conflict: &str) -> Value {
    json!({"paths": paths, "dest_dir": dest_dir, "on_conflict": on_conflict})
}

pub fn rm_params(path: &str) -> Value {
    json!({"path": path})
}

pub fn restore_params(id: &str) -> Value {
    json!({"id": id})
}

pub fn trash_delete_params(id: &str) -> Value {
    json!({"id": id})
}

pub async fn run(ctx: &CommandContext, cmd: &FilesCmd) -> Result<i32, CliError> {
    match cmd {
        FilesCmd::Ls { path, hidden } => ls(ctx, path, *hidden).await,
        FilesCmd::Read { path } => read(ctx, path).await,
        FilesCmd::Download {
            path,
            output,
            overwrite,
        } => download(ctx, path, output.as_deref(), *overwrite).await,
        FilesCmd::Upload {
            local,
            path,
            overwrite,
        } => upload(ctx, local, path, *overwrite).await,
        FilesCmd::Search { root, query, limit } => {
            search(ctx, root, query, limit.unwrap_or(100)).await
        }
        FilesCmd::Mkdir { path, name } => mkdir(ctx, path, name).await,
        FilesCmd::Rename { path, new_name } => rename(ctx, path, new_name).await,
        FilesCmd::Move(args) => transfer(ctx, args, "fs.move").await,
        FilesCmd::Copy(args) => transfer(ctx, args, "fs.copy").await,
        FilesCmd::Rm { path } => rm(ctx, path).await,
        FilesCmd::Trash { command } => trash(ctx, command).await,
    }
}

async fn ls(ctx: &CommandContext, path: &str, hidden: bool) -> Result<i32, CliError> {
    let result = ctx.call_rpc("fs.list", ls_params(path, hidden)).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let entries = as_arr(&result, "entries");
        let mut lines = Vec::new();
        let shown_path = as_opt_str(&result, "path").unwrap_or_else(|| path.to_string());
        lines.push(format!("Каталог: {shown_path}"));
        if entries.is_empty() {
            lines.push("Пусто.".into());
        } else {
            let rows: Vec<Vec<String>> = entries
                .iter()
                .map(|e| {
                    let kind = as_str(e, "kind");
                    vec![
                        kind.clone(),
                        if kind == "dir" {
                            "—".into()
                        } else {
                            human_bytes(as_u64(e, "size").unwrap_or(0))
                        },
                        format_ts_ms(as_u64(e, "mtime_ms").unwrap_or(0)),
                        as_str(e, "name"),
                    ]
                })
                .collect();
            lines.push(render_table(&["ТИП", "РАЗМЕР", "ИЗМЕНЁН", "ИМЯ"], &rows));
        }
        emit_text(&lines.join("\n"));
    }
    Ok(0)
}

async fn read(ctx: &CommandContext, path: &str) -> Result<i32, CliError> {
    let result = ctx.call_rpc("fs.read", read_params(path)).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else if result
        .get("binary")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        emit_text("Двоичный файл: содержимое не отображается.");
    } else {
        let content = as_str(&result, "content");
        emit_text(&content);
        if result
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            eprintln!("предупреждение: показана только часть файла");
        }
    }
    Ok(0)
}

const TRANSFER_CHUNK: usize = 32 * 1024;
const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;

fn download_params(path: &str, offset: u64) -> Value {
    json!({"path": path, "offset": offset, "limit": TRANSFER_CHUNK})
}

fn upload_begin_params(path: &str, overwrite: bool) -> Value {
    json!({"path": path, "overwrite": overwrite})
}

fn upload_chunk_params(upload_id: &str, offset: u64, content_base64: &str) -> Value {
    json!({"upload_id": upload_id, "offset": offset, "content_base64": content_base64})
}

fn upload_finish_params(upload_id: &str) -> Value {
    json!({"upload_id": upload_id})
}

async fn download(
    ctx: &CommandContext,
    path: &str,
    output: Option<&Path>,
    overwrite: bool,
) -> Result<i32, CliError> {
    let to_stdout = output == Some(Path::new("-"));
    if to_stdout && ctx.json {
        return Err(CliError::usage(
            "--json несовместим с --output - (сырые байты в stdout)",
        ));
    }
    let local = if to_stdout {
        None
    } else {
        let target = match output {
            Some(p) => p.to_path_buf(),
            None => {
                let name = Path::new(path).file_name().ok_or_else(|| {
                    CliError::usage("не удалось определить имя файла; укажите --output")
                })?;
                PathBuf::from(name)
            }
        };
        if target.exists() && !overwrite {
            return Err(CliError::usage(format!(
                "локальный файл {} уже существует; добавьте --overwrite",
                target.display()
            )));
        }
        Some(target)
    };
    let mut part_path = None;
    let mut file = if let Some(target) = &local {
        let tmp = target.with_file_name(format!(
            ".{}.trihelm-part-{}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("download"),
            std::process::id()
        ));
        let f = std::fs::File::create(&tmp)
            .map_err(|e| CliError::io("создание локального файла", e))?;
        part_path = Some(tmp);
        Some(f)
    } else {
        None
    };
    let mut offset = 0u64;
    let mut total = 0u64;
    let result: Result<(), CliError> = async {
        loop {
            let resp = ctx
                .call_rpc("fs.download", download_params(path, offset))
                .await?;
            let b64 = as_str(&resp, "content_base64");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| CliError::api(format!("некорректный base64 от сервера: {e}")))?;
            let length = as_u64(&resp, "length").unwrap_or(bytes.len() as u64);
            if length != bytes.len() as u64 {
                return Err(CliError::api("сервер вернул неверную длину фрагмента"));
            }
            if to_stdout {
                std::io::stdout()
                    .write_all(&bytes)
                    .map_err(|e| CliError::io("запись в stdout", e))?;
            } else if let Some(f) = file.as_mut() {
                f.write_all(&bytes)
                    .map_err(|e| CliError::io("запись локального файла", e))?;
            }
            total += length;
            offset += length;
            if resp.get("eof").and_then(Value::as_bool).unwrap_or(true) {
                break;
            }
            if length == 0 {
                return Err(CliError::api(
                    "сервер вернул пустой фрагмент до конца файла",
                ));
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        drop(file);
        if let Some(tmp) = &part_path {
            let _ = std::fs::remove_file(tmp);
        }
        return Err(e);
    }
    if let Some(mut f) = file {
        f.flush()
            .map_err(|e| CliError::io("сброс локального файла", e))?;
        drop(f);
    }
    if let (Some(tmp), Some(target)) = (&part_path, &local) {
        std::fs::rename(tmp, target).map_err(|e| CliError::io("сохранение файла", e))?;
    }
    if ctx.json {
        ctx.emit_json(&json!({
            "path": path,
            "output": local.as_ref().map(|p| p.to_string_lossy().to_string()),
            "bytes": total,
        }))?;
    } else if let Some(target) = &local {
        emit_text(&format!(
            "Скачано: {} ({})",
            target.display(),
            human_bytes(total)
        ));
    }
    Ok(0)
}

async fn upload(
    ctx: &CommandContext,
    local: &Path,
    path: &str,
    overwrite: bool,
) -> Result<i32, CliError> {
    let meta = std::fs::metadata(local).map_err(|e| CliError::io("чтение локального файла", e))?;
    if !meta.is_file() {
        return Err(CliError::usage("загружать можно только обычный файл"));
    }
    if meta.len() > MAX_UPLOAD_BYTES {
        return Err(CliError::usage("файл больше 512 МиБ"));
    }
    if overwrite {
        ctx.ensure_confirmed(&format!("Перезаписать файл на сервере: {path}"))?;
    }
    let mut file =
        std::fs::File::open(local).map_err(|e| CliError::io("открытие локального файла", e))?;
    let begun = ctx
        .call_rpc_mutating(
            "fs.upload.begin",
            upload_begin_params(path, overwrite),
            Duration::ZERO,
        )
        .await?;
    let upload_id = as_str(&begun, "upload_id");
    if upload_id.is_empty() {
        return Err(CliError::api("сервер не вернул upload_id"));
    }
    let mut offset = 0u64;
    let mut buf = vec![0u8; TRANSFER_CHUNK];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| CliError::io("чтение локального файла", e))?;
        if n == 0 {
            break;
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
        let resp = ctx
            .call_rpc_mutating(
                "fs.upload.chunk",
                upload_chunk_params(&upload_id, offset, &b64),
                Duration::ZERO,
            )
            .await?;
        let written =
            as_u64(&resp, "written").ok_or_else(|| CliError::api("сервер не вернул written"))?;
        offset += n as u64;
        if written != offset {
            return Err(CliError::api(format!(
                "сервер подтвердил {written} байт вместо {offset}"
            )));
        }
    }
    let finished = ctx
        .call_rpc_mutating(
            "fs.upload.finish",
            upload_finish_params(&upload_id),
            Duration::ZERO,
        )
        .await?;
    if ctx.json {
        ctx.emit_json(&finished)?;
    } else {
        let entry = finished.get("entry").cloned().unwrap_or(Value::Null);
        let target = as_opt_str(&entry, "path").unwrap_or_else(|| path.to_string());
        emit_text(&format!(
            "Загружено: {target} ({})",
            human_bytes(as_u64(&entry, "size").unwrap_or(offset))
        ));
    }
    Ok(0)
}

async fn search(
    ctx: &CommandContext,
    root: &str,
    query: &str,
    limit: u32,
) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc("fs.search", search_params(root, query, limit))
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let entries = as_arr(&result, "entries");
        if entries.is_empty() {
            emit_text("Ничего не найдено.");
        } else {
            let rows: Vec<Vec<String>> = entries
                .iter()
                .map(|e| {
                    vec![
                        as_str(e, "kind"),
                        human_bytes(as_u64(e, "size").unwrap_or(0)),
                        as_str(e, "name"),
                        as_str(e, "path"),
                    ]
                })
                .collect();
            emit_text(&render_table(&["ТИП", "РАЗМЕР", "ИМЯ", "ПУТЬ"], &rows));
        }
        if result
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            eprintln!("предупреждение: результаты поиска ограничены");
        }
    }
    Ok(0)
}

async fn mkdir(ctx: &CommandContext, path: &str, name: &str) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc_mutating("fs.mkdir", mkdir_params(path, name), Duration::ZERO)
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let target = result
            .get("entry")
            .and_then(|e| e.get("path"))
            .and_then(Value::as_str)
            .unwrap_or(name);
        emit_text(&format!("Создан: {target}"));
    }
    Ok(0)
}

async fn rename(ctx: &CommandContext, path: &str, new_name: &str) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc_mutating("fs.rename", rename_params(path, new_name), Duration::ZERO)
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let target = result
            .get("entry")
            .and_then(|e| e.get("path"))
            .and_then(Value::as_str)
            .unwrap_or(new_name);
        emit_text(&format!("Переименован: {target}"));
    }
    Ok(0)
}

async fn transfer(
    ctx: &CommandContext,
    args: &FileTransferArgs,
    method: &str,
) -> Result<i32, CliError> {
    if args.on_conflict == ConflictArg::Overwrite {
        ctx.ensure_confirmed(&format!(
            "Перезаписать существующие файлы в {} ({} элементов, {} overwrite)",
            args.dest,
            args.paths.len(),
            if method == "fs.move" { "move" } else { "copy" }
        ))?;
    }
    let params = transfer_params(&args.paths, &args.dest, args.on_conflict.rpc_value());
    let result = ctx
        .call_rpc_mutating(method, params, Duration::ZERO)
        .await?;
    let ok = result.get("ok").and_then(Value::as_bool).unwrap_or(true);
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let results = as_arr(&result, "results");
        if results.is_empty() {
            emit_text(if ok {
                "Готово."
            } else {
                "Операция не выполнена."
            });
        }
        for item in results {
            let source = as_str(item, "source");
            match as_opt_str(item, "error") {
                Some(err) => eprintln!("ошибка: {source}: {err}"),
                None => {
                    let target = as_opt_str(item, "target").unwrap_or_else(|| "—".into());
                    emit_text(&format!("{source} -> {target}"));
                }
            }
        }
    }
    Ok(if ok { 0 } else { 1 })
}

async fn rm(ctx: &CommandContext, path: &str) -> Result<i32, CliError> {
    ctx.ensure_confirmed(&format!("Переместить в корзину {path}"))?;
    let result = ctx
        .call_rpc_mutating("fs.delete", rm_params(path), Duration::ZERO)
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else if let Some(target) = as_opt_str(&result, "trashed_to") {
        emit_text(&format!("Перемещено в корзину: {target}"));
    } else if let Some(id) = as_opt_str(&result, "trash_id") {
        emit_text(&format!("Перемещено в корзину (id: {id})"));
    } else {
        emit_text("Готово.");
    }
    Ok(0)
}

async fn trash(ctx: &CommandContext, cmd: &TrashCmd) -> Result<i32, CliError> {
    match cmd {
        TrashCmd::List => trash_list(ctx).await,
        TrashCmd::Restore { id } => trash_restore(ctx, id).await,
        TrashCmd::Delete { id } => trash_delete(ctx, id).await,
        TrashCmd::Empty => trash_empty(ctx).await,
    }
}

async fn trash_list(ctx: &CommandContext) -> Result<i32, CliError> {
    let result = ctx.call_rpc("fs.trash.list", Value::Null).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let entries = as_arr(&result, "entries");
        if entries.is_empty() {
            emit_text("Корзина пуста.");
        } else {
            let rows: Vec<Vec<String>> = entries
                .iter()
                .map(|e| {
                    vec![
                        as_str(e, "id"),
                        as_str(e, "name"),
                        as_str(e, "original_path"),
                        as_str(e, "kind"),
                        human_bytes(as_u64(e, "size").unwrap_or(0)),
                        format_ts_ms(as_u64(e, "deleted_at_ms").unwrap_or(0)),
                    ]
                })
                .collect();
            emit_text(&render_table(
                &["ID", "ИМЯ", "ОТКУДА", "ТИП", "РАЗМЕР", "УДАЛЁН"],
                &rows,
            ));
        }
    }
    Ok(0)
}

async fn trash_restore(ctx: &CommandContext, id: &str) -> Result<i32, CliError> {
    let result = ctx.call_rpc("fs.trash.restore", restore_params(id)).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let target = result
            .get("entry")
            .and_then(|e| e.get("path"))
            .and_then(Value::as_str)
            .or_else(|| result.get("path").and_then(Value::as_str))
            .or_else(|| result.get("message").and_then(Value::as_str));
        match target {
            Some(path) => emit_text(&format!("Восстановлено: {path}")),
            None => emit_text("Восстановлено."),
        }
    }
    Ok(0)
}

async fn trash_delete(ctx: &CommandContext, id: &str) -> Result<i32, CliError> {
    ctx.ensure_confirmed(&format!("Удалить навсегда элемент корзины {id}"))?;
    let result = ctx
        .call_rpc_mutating("fs.trash.delete", trash_delete_params(id), Duration::ZERO)
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text("Удалено из корзины.");
    }
    Ok(0)
}

async fn trash_empty(ctx: &CommandContext) -> Result<i32, CliError> {
    ctx.ensure_confirmed("Полностью очистить корзину")?;
    let result = ctx
        .call_rpc_mutating("fs.trash.empty", Value::Null, Duration::ZERO)
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else if let Some(removed) = as_u64(&result, "removed") {
        emit_text(&format!("Корзина очищена (удалено: {removed})."));
    } else {
        emit_text("Корзина очищена.");
    }
    Ok(0)
}
