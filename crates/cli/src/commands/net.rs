//! `net` commands: interfaces, routes, ports, connections and topology.

use serde_json::Value;

use crate::cli::NetCmd;
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::{
    as_arr, as_opt_str, as_str, as_u64, human_bytes, join_str_array, render_table,
};

pub async fn run(ctx: &CommandContext, cmd: &NetCmd) -> Result<i32, CliError> {
    match cmd {
        NetCmd::Interfaces => {
            let result = ctx.call_rpc("net.interfaces.list", Value::Null).await?;
            emit_result(ctx, &result, render_interfaces)?;
        }
        NetCmd::Routes => {
            let result = ctx.call_rpc("net.routes.list", Value::Null).await?;
            emit_result(ctx, &result, render_routes)?;
        }
        NetCmd::Ports => {
            let result = ctx.call_rpc("net.ports.list", Value::Null).await?;
            emit_result(ctx, &result, render_ports)?;
        }
        NetCmd::Inventory => {
            let result = ctx.call_rpc("net.ports.inventory", Value::Null).await?;
            if !ctx.json {
                print_warnings(&result);
            }
            emit_result(ctx, &result, render_inventory)?;
        }
        NetCmd::Connections => {
            let result = ctx.call_rpc("net.connections.list", Value::Null).await?;
            emit_result(ctx, &result, render_connections)?;
        }
        NetCmd::Topology => {
            let result = ctx.call_rpc("net.topology.get", Value::Null).await?;
            if !ctx.json {
                print_warnings(&result);
            }
            emit_result(ctx, &result, render_topology)?;
        }
    }
    Ok(0)
}

fn emit_result(
    ctx: &CommandContext,
    result: &Value,
    render: fn(&Value) -> String,
) -> Result<(), CliError> {
    if ctx.json {
        ctx.emit_json(result)?;
    } else {
        emit_text(&render(result));
    }
    Ok(())
}

fn print_warnings(result: &Value) {
    for warning in as_arr(result, "warnings") {
        if let Some(text) = warning.as_str() {
            eprintln!("предупреждение: {text}");
        }
    }
}

pub fn render_interfaces(result: &Value) -> String {
    let interfaces = as_arr(result, "interfaces");
    if interfaces.is_empty() {
        return "Интерфейсы не найдены.".into();
    }
    let rows: Vec<Vec<String>> = interfaces
        .iter()
        .map(|i| {
            vec![
                as_str(i, "name"),
                as_str(i, "state"),
                join_str_array(i, "addrs", ", "),
                as_str(i, "mac"),
                as_u64(i, "mtu")
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".into()),
                human_bytes(as_u64(i, "rx_bytes").unwrap_or(0)),
                human_bytes(as_u64(i, "tx_bytes").unwrap_or(0)),
                as_u64(i, "speed_mbps")
                    .map(|n| format!("{n} Мбит/с"))
                    .unwrap_or_else(|| "—".into()),
            ]
        })
        .collect();
    render_table(
        &[
            "ИНТЕРФЕЙС",
            "СОСТОЯНИЕ",
            "АДРЕСА",
            "MAC",
            "MTU",
            "RX",
            "TX",
            "СКОРОСТЬ",
        ],
        &rows,
    )
}

pub fn render_routes(result: &Value) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Шлюз по умолчанию: {}",
        as_opt_str(result, "default_gateway").unwrap_or_else(|| "—".into())
    ));
    let dns = result.get("dns").cloned().unwrap_or(Value::Null);
    let servers = join_str_array(&dns, "servers", ", ");
    lines.push(format!(
        "DNS: {}",
        if servers.is_empty() {
            "—".to_string()
        } else {
            servers
        }
    ));
    let search = join_str_array(&dns, "search", ", ");
    if !search.is_empty() {
        lines.push(format!("Поиск DNS: {search}"));
    }
    let routes = as_arr(result, "routes");
    if routes.is_empty() {
        lines.push("Маршруты не найдены.".into());
    } else {
        let rows: Vec<Vec<String>> = routes
            .iter()
            .map(|r| {
                vec![
                    as_str(r, "destination"),
                    as_opt_str(r, "gateway").unwrap_or_else(|| "—".into()),
                    as_str(r, "interface"),
                    as_u64(r, "metric")
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "—".into()),
                ]
            })
            .collect();
        lines.push(render_table(
            &["НАЗНАЧЕНИЕ", "ШЛЮЗ", "ИНТЕРФЕЙС", "МЕТРИКА"],
            &rows,
        ));
    }
    lines.join("\n")
}

pub fn render_ports(result: &Value) -> String {
    let ports = as_arr(result, "ports");
    if ports.is_empty() {
        return "Слушающие порты не найдены.".into();
    }
    let rows: Vec<Vec<String>> = ports
        .iter()
        .map(|p| {
            vec![
                as_str(p, "proto"),
                as_str(p, "addr"),
                as_u64(p, "port")
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".into()),
                as_str(p, "state"),
                as_opt_str(p, "process").unwrap_or_else(|| "—".into()),
                as_u64(p, "pid")
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".into()),
            ]
        })
        .collect();
    render_table(
        &["ПРОТОКОЛ", "АДРЕС", "ПОРТ", "СОСТОЯНИЕ", "ПРОЦЕСС", "PID"],
        &rows,
    )
}

pub fn render_inventory(result: &Value) -> String {
    let ports = as_arr(result, "ports");
    if ports.is_empty() {
        return "Порты не найдены.".into();
    }
    let rows: Vec<Vec<String>> = ports
        .iter()
        .map(|p| {
            let owner = match as_opt_str(p, "owner_name") {
                Some(name) => format!("{}: {name}", as_str(p, "owner_kind")),
                None => as_str(p, "owner_kind"),
            };
            vec![
                as_str(p, "proto"),
                as_str(p, "bind_addr"),
                as_u64(p, "port")
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".into()),
                as_str(p, "scope"),
                owner,
                as_opt_str(p, "process").unwrap_or_else(|| "—".into()),
                as_u64(p, "pid")
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".into()),
                as_opt_str(p, "container_name").unwrap_or_else(|| "—".into()),
                as_opt_str(p, "project").unwrap_or_else(|| "—".into()),
            ]
        })
        .collect();
    render_table(
        &[
            "ПРОТОКОЛ",
            "АДРЕС",
            "ПОРТ",
            "ОБЛАСТЬ",
            "ВЛАДЕЛЕЦ",
            "ПРОЦЕСС",
            "PID",
            "КОНТЕЙНЕР",
            "ПРОЕКТ",
        ],
        &rows,
    )
}

pub fn render_connections(result: &Value) -> String {
    let conns = as_arr(result, "connections");
    if conns.is_empty() {
        return "Активных соединений нет.".into();
    }
    let rows: Vec<Vec<String>> = conns
        .iter()
        .map(|c| {
            vec![
                as_str(c, "proto"),
                format!(
                    "{}:{}",
                    as_str(c, "local_addr"),
                    as_u64(c, "local_port").unwrap_or(0)
                ),
                format!(
                    "{}:{}",
                    as_str(c, "remote_addr"),
                    as_u64(c, "remote_port").unwrap_or(0)
                ),
                as_str(c, "state"),
                as_opt_str(c, "process").unwrap_or_else(|| "—".into()),
                as_u64(c, "pid")
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".into()),
            ]
        })
        .collect();
    render_table(
        &[
            "ПРОТОКОЛ",
            "ЛОКАЛЬНЫЙ",
            "УДАЛЁННЫЙ",
            "СОСТОЯНИЕ",
            "ПРОЦЕСС",
            "PID",
        ],
        &rows,
    )
}

pub fn render_topology(result: &Value) -> String {
    let mut lines = Vec::new();
    let nodes = as_arr(result, "nodes");
    lines.push(format!("Узлы ({})", nodes.len()));
    if nodes.is_empty() {
        lines.push("Узлов нет.".into());
    } else {
        let rows: Vec<Vec<String>> = nodes
            .iter()
            .map(|n| {
                vec![
                    as_str(n, "id"),
                    as_str(n, "kind"),
                    as_str(n, "label"),
                    as_str(n, "status"),
                    as_opt_str(n, "subtitle").unwrap_or_else(|| "—".into()),
                ]
            })
            .collect();
        lines.push(render_table(
            &["ID", "ТИП", "МЕТКА", "СТАТУС", "ПОДЗАГОЛОВОК"],
            &rows,
        ));
    }
    let edges = as_arr(result, "edges");
    lines.push(format!("Связи ({})", edges.len()));
    if edges.is_empty() {
        lines.push("Связей нет.".into());
    } else {
        let rows: Vec<Vec<String>> = edges
            .iter()
            .map(|e| {
                vec![
                    as_str(e, "from"),
                    as_str(e, "to"),
                    as_str(e, "kind"),
                    as_opt_str(e, "label").unwrap_or_else(|| "—".into()),
                ]
            })
            .collect();
        lines.push(render_table(&["ОТ", "К", "ТИП", "МЕТКА"], &rows));
    }
    lines.join("\n")
}
