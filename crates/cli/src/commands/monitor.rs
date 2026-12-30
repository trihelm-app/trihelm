//! Status, monitor and processes commands.

use std::io::Write as _;
use std::time::Duration;

use serde_json::{Value, json};

use crate::cli::{MonitorArgs, ProcessesArgs, SortArg};
use crate::commands::{CommandContext, emit_text, rpc_call};
use crate::error::CliError;
use crate::output::{as_arr, as_f64, as_str, as_u64, human_bytes, human_duration_s, render_table};

pub fn processes_params(sort: SortArg, filter: Option<&str>, limit: u32) -> Value {
    json!({
        "sort": sort.as_str(),
        "limit": limit,
        "filter": filter.unwrap_or(""),
    })
}

pub fn render_status(snapshot: &Value) -> String {
    let hostname = as_str(snapshot, "hostname");
    let uptime = as_u64(snapshot, "uptime_s").unwrap_or(0);
    let cpu = snapshot.get("cpu").cloned().unwrap_or(Value::Null);
    let cpu_pct = as_f64(&cpu, "total_pct").unwrap_or(0.0);
    let load = cpu
        .get("load")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_f64)
                .map(|v| format!("{v:.2}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "—".into());

    let mem = snapshot.get("mem").cloned().unwrap_or(Value::Null);
    let mem_total = as_u64(&mem, "total").unwrap_or(0);
    let mem_used = as_u64(&mem, "used").unwrap_or(0);
    let mem_pct = if mem_total > 0 {
        mem_used as f64 / mem_total as f64 * 100.0
    } else {
        0.0
    };
    let swap = snapshot.get("swap").cloned().unwrap_or_else(|| {
        json!({
            "total": mem.get("swap_total").cloned().unwrap_or(json!(0)),
            "used": mem.get("swap_used").cloned().unwrap_or(json!(0)),
        })
    });
    let swap_total = as_u64(&swap, "total").unwrap_or(0);
    let swap_used = as_u64(&swap, "used").unwrap_or(0);
    let swap_pct = if swap_total > 0 {
        swap_used as f64 / swap_total as f64 * 100.0
    } else {
        0.0
    };
    let sockets = snapshot.get("sockets").cloned().unwrap_or(Value::Null);
    let tcp_inuse = as_u64(&sockets, "tcp_inuse").unwrap_or(0);
    let listening = as_u64(&sockets, "listening_ports").unwrap_or(0);

    [
        format!(
            "Хост: {}",
            if hostname.is_empty() {
                "—"
            } else {
                &hostname
            }
        ),
        format!("Аптайм: {}", human_duration_s(uptime)),
        format!("CPU: {cpu_pct:.1}%"),
        format!("Нагрузка: {load}"),
        format!(
            "Память: {} / {} ({mem_pct:.1}%)",
            human_bytes(mem_used),
            human_bytes(mem_total)
        ),
        format!(
            "Swap: {} / {} ({swap_pct:.1}%)",
            human_bytes(swap_used),
            human_bytes(swap_total)
        ),
        format!("Сокеты: TCP {tcp_inuse}, слушающие {listening}"),
    ]
    .join("\n")
}

pub fn render_monitor(snapshot: &Value) -> String {
    let mut lines = vec![render_status(snapshot)];

    let disks = as_arr(snapshot, "disks");
    if !disks.is_empty() {
        let rows: Vec<Vec<String>> = disks
            .iter()
            .map(|d| {
                vec![
                    as_str(d, "dev"),
                    format!("{}/s", human_bytes(as_u64(d, "read_bps").unwrap_or(0))),
                    format!("{}/s", human_bytes(as_u64(d, "write_bps").unwrap_or(0))),
                    format!("{:.1}%", as_f64(d, "util_pct").unwrap_or(0.0)),
                ]
            })
            .collect();
        lines.push("Диски:".into());
        lines.push(render_table(
            &["УСТРОЙСТВО", "ЧТЕНИЕ", "ЗАПИСЬ", "ЗАГРУЗКА"],
            &rows,
        ));
    }

    let nets = as_arr(snapshot, "nets");
    if !nets.is_empty() {
        let rows: Vec<Vec<String>> = nets
            .iter()
            .map(|n| {
                vec![
                    as_str(n, "name"),
                    as_str(n, "operstate"),
                    format!("{}/s", human_bytes(as_u64(n, "rx_bps").unwrap_or(0))),
                    format!("{}/s", human_bytes(as_u64(n, "tx_bps").unwrap_or(0))),
                ]
            })
            .collect();
        lines.push("Сеть:".into());
        lines.push(render_table(
            &["ИНТЕРФЕЙС", "СОСТОЯНИЕ", "ПРИЁМ", "ПЕРЕДАЧА"],
            &rows,
        ));
    }

    let mounts = as_arr(snapshot, "mounts");
    if !mounts.is_empty() {
        let rows: Vec<Vec<String>> = mounts
            .iter()
            .map(|m| {
                vec![
                    as_str(m, "mount"),
                    as_str(m, "dev"),
                    as_str(m, "fs"),
                    format!(
                        "{} / {}",
                        human_bytes(as_u64(m, "used").unwrap_or(0)),
                        human_bytes(as_u64(m, "total").unwrap_or(0))
                    ),
                ]
            })
            .collect();
        lines.push("Монтирования:".into());
        lines.push(render_table(
            &["ТОЧКА", "УСТРОЙСТВО", "ФС", "ЗАНЯТО"],
            &rows,
        ));
    }

    lines.join("\n")
}

pub async fn status(ctx: &CommandContext) -> Result<i32, CliError> {
    let snapshot = ctx.call_rpc("monitor.snapshot.get", Value::Null).await?;
    if ctx.json {
        ctx.emit_json(&snapshot)?;
    } else {
        emit_text(&render_status(&snapshot));
    }
    Ok(0)
}

pub async fn monitor(ctx: &CommandContext, args: &MonitorArgs) -> Result<i32, CliError> {
    if !args.watch {
        let snapshot = ctx.call_rpc("monitor.snapshot.get", Value::Null).await?;
        if ctx.json {
            ctx.emit_json(&snapshot)?;
        } else {
            emit_text(&render_monitor(&snapshot));
        }
        return Ok(0);
    }

    let session = ctx.restore_session().await?;
    let rpc = ctx.connect_rpc(session).await?;
    let mut ticker = tokio::time::interval(Duration::from_secs(args.interval));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut interrupt = Box::pin(tokio::signal::ctrl_c());
    loop {
        tokio::select! {
            _ = &mut interrupt => break,
            _ = ticker.tick() => {
                match rpc_call(&rpc, "monitor.snapshot.get", Value::Null, ctx.timeout).await {
                    Ok(snapshot) => {
                        if ctx.json {
                            let line = serde_json::to_string(&snapshot)
                                .map_err(|e| CliError::api(format!("не удалось сериализовать ответ: {e}")))?;
                            println!("{line}");
                        } else {
                            println!("{}", render_monitor(&snapshot));
                        }
                        let _ = std::io::stdout().flush();
                    }
                    Err(err) => {
                        rpc.shutdown().await;
                        return Err(err);
                    }
                }
            }
        }
    }
    rpc.shutdown().await;
    Ok(0)
}

pub async fn processes(ctx: &CommandContext, args: &ProcessesArgs) -> Result<i32, CliError> {
    let params = processes_params(args.sort, args.filter.as_deref(), args.limit);
    let result = ctx.call_rpc("monitor.processes.list", params).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let procs = as_arr(&result, "procs");
        if procs.is_empty() {
            emit_text("Процессов нет.");
        } else {
            let rows: Vec<Vec<String>> = procs
                .iter()
                .map(|p| {
                    let cmd = as_str(p, "cmd");
                    let name = as_str(p, "name");
                    vec![
                        as_u64(p, "pid")
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "—".into()),
                        as_str(p, "user"),
                        format!("{:.1}", as_f64(p, "cpu_pct").unwrap_or(0.0)),
                        human_bytes(as_u64(p, "rss_bytes").unwrap_or(0)),
                        as_str(p, "state"),
                        if cmd.is_empty() { name } else { cmd },
                    ]
                })
                .collect();
            emit_text(&render_table(
                &[
                    "PID",
                    "ПОЛЬЗОВАТЕЛЬ",
                    "CPU%",
                    "ПАМЯТЬ",
                    "СОСТОЯНИЕ",
                    "КОМАНДА",
                ],
                &rows,
            ));
        }
    }
    Ok(0)
}
