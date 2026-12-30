//! `disks` command: storage devices, partitions and mounts.

use serde_json::Value;

use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::{as_arr, as_opt_str, as_str, as_u64, human_bytes, render_table};

pub async fn disks(ctx: &CommandContext) -> Result<i32, CliError> {
    let result = ctx.call_rpc("storage.disks.list", Value::Null).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&render_disks(&result));
        for warning in as_arr(&result, "warnings") {
            if let Some(text) = warning.as_str() {
                eprintln!("предупреждение: {text}");
            }
        }
    }
    Ok(0)
}

pub fn render_disks(result: &Value) -> String {
    let mut lines = Vec::new();
    let devices = as_arr(result, "devices");
    lines.push("Диски:".into());
    if devices.is_empty() {
        lines.push("Устройства не найдены.".into());
    } else {
        let rows: Vec<Vec<String>> = devices
            .iter()
            .map(|d| {
                vec![
                    as_str(d, "name"),
                    as_str(d, "path"),
                    human_bytes(as_u64(d, "size_bytes").unwrap_or(0)),
                    as_opt_str(d, "model").unwrap_or_else(|| "—".into()),
                    if d.get("rotational")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        "да".into()
                    } else {
                        "нет".into()
                    },
                    if d.get("removable").and_then(Value::as_bool).unwrap_or(false) {
                        "да".into()
                    } else {
                        "нет".into()
                    },
                ]
            })
            .collect();
        lines.push(render_table(
            &[
                "УСТРОЙСТВО",
                "ПУТЬ",
                "РАЗМЕР",
                "МОДЕЛЬ",
                "ВРАЩЕНИЕ",
                "СЪЁМНЫЙ",
            ],
            &rows,
        ));
    }

    let mut partition_rows = Vec::new();
    for device in devices {
        for p in as_arr(device, "partitions") {
            partition_rows.push(vec![
                as_str(p, "name"),
                as_str(p, "path"),
                human_bytes(as_u64(p, "size_bytes").unwrap_or(0)),
                as_opt_str(p, "fs_type").unwrap_or_else(|| "—".into()),
                as_opt_str(p, "uuid").unwrap_or_else(|| "—".into()),
                as_opt_str(p, "mount_point").unwrap_or_else(|| "—".into()),
            ]);
        }
    }
    if !partition_rows.is_empty() {
        lines.push("Разделы:".into());
        lines.push(render_table(
            &[
                "РАЗДЕЛ",
                "ПУТЬ",
                "РАЗМЕР",
                "ФС",
                "UUID",
                "ТОЧКА МОНТИРОВАНИЯ",
            ],
            &partition_rows,
        ));
    }

    let raids = as_arr(result, "raids");
    if !raids.is_empty() {
        lines.push("RAID:".into());
        let rows: Vec<Vec<String>> = raids
            .iter()
            .map(|r| {
                vec![
                    as_str(r, "name"),
                    as_str(r, "level"),
                    as_str(r, "state"),
                    format!(
                        "{}/{}",
                        as_u64(r, "active_disks").unwrap_or(0),
                        as_u64(r, "raid_disks").unwrap_or(0)
                    ),
                    as_u64(r, "failed_disks").unwrap_or(0).to_string(),
                    human_bytes(as_u64(r, "size_bytes").unwrap_or(0)),
                ]
            })
            .collect();
        lines.push(render_table(
            &["МАССИВ", "УРОВЕНЬ", "СОСТОЯНИЕ", "ДИСКИ", "СБОИ", "РАЗМЕР"],
            &rows,
        ));
    }

    let luks = as_arr(result, "luks");
    if !luks.is_empty() {
        lines.push("LUKS:".into());
        let rows: Vec<Vec<String>> = luks
            .iter()
            .map(|l| {
                vec![
                    as_str(l, "name"),
                    as_str(l, "path"),
                    as_opt_str(l, "backing_device").unwrap_or_else(|| "—".into()),
                    human_bytes(as_u64(l, "size_bytes").unwrap_or(0)),
                    if l.get("active").and_then(Value::as_bool).unwrap_or(false) {
                        "да".into()
                    } else {
                        "нет".into()
                    },
                ]
            })
            .collect();
        lines.push(render_table(
            &["ТОМ", "ПУТЬ", "НОСИТЕЛЬ", "РАЗМЕР", "АКТИВЕН"],
            &rows,
        ));
    }

    let mounts = as_arr(result, "mounts");
    lines.push("Монтирования:".into());
    if mounts.is_empty() {
        lines.push("Монтирования не найдены.".into());
    } else {
        let rows: Vec<Vec<String>> = mounts
            .iter()
            .map(|m| {
                vec![
                    as_str(m, "source"),
                    as_str(m, "target"),
                    as_str(m, "fs_type"),
                    human_bytes(as_u64(m, "total_bytes").unwrap_or(0)),
                    human_bytes(as_u64(m, "used_bytes").unwrap_or(0)),
                    human_bytes(as_u64(m, "avail_bytes").unwrap_or(0)),
                    format!(
                        "{:.1}%",
                        m.get("used_pct").and_then(Value::as_f64).unwrap_or(0.0)
                    ),
                    format!(
                        "{}/{}",
                        as_u64(m, "inodes_used").unwrap_or(0),
                        as_u64(m, "inodes_total").unwrap_or(0)
                    ),
                ]
            })
            .collect();
        lines.push(render_table(
            &[
                "ИСТОЧНИК",
                "ТОЧКА",
                "ФС",
                "РАЗМЕР",
                "ИСПОЛЬЗОВАНО",
                "СВОБОДНО",
                "%",
                "ИНДОУЗЛЫ",
            ],
            &rows,
        ));
    }
    lines.join("\n")
}
