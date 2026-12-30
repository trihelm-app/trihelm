//! `firewall` commands: status, preview, apply, confirm and cancel.

use std::collections::HashSet;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use serde_json::{Value, json};
use trihelm_protocol::{FirewallAction, FirewallRule};

use crate::cli::{FirewallApplyArgs, FirewallCmd, FirewallPreviewArgs};
use crate::commands::{CommandContext, HELPER_TIMEOUT_FLOOR, emit_text};
use crate::error::CliError;
use crate::output::{
    as_arr, as_opt_str, as_str, as_u64, format_ts_ms, join_str_array, render_table,
};

const MAX_RULES_FILE_BYTES: usize = 1024 * 1024;

pub fn preview_params(rules: &[FirewallRule]) -> Value {
    json!({"rules": rules})
}

pub fn apply_params(rules: &[FirewallRule]) -> Value {
    json!({"rules": rules})
}

pub fn confirm_params(tx_id: &str) -> Value {
    json!({"tx_id": tx_id})
}

pub fn cancel_params(tx_id: &str) -> Value {
    json!({"tx_id": tx_id})
}

fn invalid_rules(message: impl Into<String>) -> CliError {
    CliError::usage(format!("некорректные правила firewall: {}", message.into()))
}

fn valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn valid_cidr(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err("источник должен быть непустой строкой не длиннее 64 байт".into());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("некорректный источник: {raw}"));
    }
    let (ip_part, prefix_part) = match raw.split_once('/') {
        Some((ip, prefix)) => {
            if prefix.contains('/') {
                return Err(format!("некорректный CIDR: {raw}"));
            }
            (ip, Some(prefix))
        }
        None => (raw, None),
    };
    let ip = ip_part
        .parse::<IpAddr>()
        .map_err(|_| format!("некорректный IP-адрес: {raw}"))?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    if let Some(prefix) = prefix_part {
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("некорректная длина префикса: {raw}"));
        }
        let parsed = prefix
            .parse::<u8>()
            .map_err(|_| format!("некорректная длина префикса: {raw}"))?;
        if parsed > max_prefix {
            return Err(format!("префикс /{parsed} вне диапазона для адреса {raw}"));
        }
    }
    Ok(())
}

/// Parse firewall rules from JSON: either a bare array or `{"rules": [...]}`.
/// Validates the same structural rules as the server and returns friendly
/// usage errors so bad input exits with code 2 instead of an RPC error.
pub fn parse_rules_json(input: &str) -> Result<Vec<FirewallRule>, CliError> {
    let root: Value =
        serde_json::from_str(input).map_err(|e| invalid_rules(format!("ошибка JSON: {e}")))?;
    let items = match &root {
        Value::Array(items) => items.as_slice(),
        Value::Object(map) => match map.get("rules") {
            Some(Value::Array(items)) => items.as_slice(),
            Some(_) => return Err(invalid_rules("поле \"rules\" должно быть массивом")),
            None => {
                return Err(invalid_rules(
                    "ожидается массив правил или объект с полем \"rules\"",
                ));
            }
        },
        _ => {
            return Err(invalid_rules(
                "ожидается массив правил или объект с полем \"rules\"",
            ));
        }
    };

    let mut rules = Vec::with_capacity(items.len());
    let mut seen_ids = HashSet::new();
    let mut seen_ports = HashSet::new();
    for (index, item) in items.iter().enumerate() {
        let number = index + 1;
        let obj = item
            .as_object()
            .ok_or_else(|| invalid_rules(format!("правило {number}: ожидается JSON-объект")))?;
        let id = obj.get("id").and_then(Value::as_str).ok_or_else(|| {
            invalid_rules(format!("правило {number}: поле \"id\" должно быть строкой"))
        })?;
        if !valid_rule_id(id) {
            return Err(invalid_rules(format!(
                "правило {number}: некорректный id {id:?}, допустимы [A-Za-z0-9._:-] длиной до 64"
            )));
        }
        if !seen_ids.insert(id.to_string()) {
            return Err(invalid_rules(format!("повторяющийся id правила: {id}")));
        }
        let action = match obj.get("action").and_then(Value::as_str) {
            Some("block") => FirewallAction::Block,
            Some("restrict") => FirewallAction::Restrict,
            Some(other) => {
                return Err(invalid_rules(format!(
                    "правило {id}: action должен быть \"block\" или \"restrict\", получено {other:?}"
                )));
            }
            None => {
                return Err(invalid_rules(format!(
                    "правило {id}: поле \"action\" должно быть строкой \"block\" или \"restrict\""
                )));
            }
        };
        let proto = match obj.get("proto").and_then(Value::as_str) {
            Some(proto @ ("tcp" | "udp")) => proto.to_string(),
            Some(other) => {
                return Err(invalid_rules(format!(
                    "правило {id}: протокол должен быть tcp или udp, получено {other:?}"
                )));
            }
            None => {
                return Err(invalid_rules(format!(
                    "правило {id}: поле \"proto\" должно быть строкой \"tcp\" или \"udp\""
                )));
            }
        };
        let port_value = obj.get("port").and_then(Value::as_u64).ok_or_else(|| {
            invalid_rules(format!(
                "правило {id}: поле \"port\" должно быть целым числом 1..=65535"
            ))
        })?;
        if !(1..=65535).contains(&port_value) {
            return Err(invalid_rules(format!(
                "правило {id}: порт должен быть в диапазоне 1..=65535"
            )));
        }
        let port = port_value as u16;
        let sources = match obj.get("sources") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .enumerate()
                .map(|(i, source)| {
                    source.as_str().map(str::to_string).ok_or_else(|| {
                        invalid_rules(format!("правило {id}: sources[{i}] должен быть строкой"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => {
                return Err(invalid_rules(format!(
                    "правило {id}: поле \"sources\" должно быть массивом строк"
                )));
            }
        };
        match action {
            FirewallAction::Block => {
                if !sources.is_empty() {
                    return Err(invalid_rules(format!(
                        "правило {id}: block не принимает sources"
                    )));
                }
            }
            FirewallAction::Restrict => {
                if sources.is_empty() {
                    return Err(invalid_rules(format!(
                        "правило {id}: restrict требует непустой список sources"
                    )));
                }
                for source in &sources {
                    valid_cidr(source).map_err(|e| invalid_rules(format!("правило {id}: {e}")))?;
                }
            }
        }
        if !seen_ports.insert((proto.clone(), port)) {
            return Err(invalid_rules(format!(
                "повторяющееся правило для {proto} порта {port}"
            )));
        }
        rules.push(FirewallRule {
            id: id.to_string(),
            action,
            proto,
            port,
            sources,
        });
    }
    Ok(rules)
}

/// Read and parse rules from a bounded reader (file or stdin).
pub fn read_rules_reader<R: Read>(reader: R, label: &str) -> Result<Vec<FirewallRule>, CliError> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_RULES_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| CliError::usage(format!("{label}: не удалось прочитать правила: {e}")))?;
    if bytes.len() > MAX_RULES_FILE_BYTES {
        return Err(CliError::usage(format!(
            "{label}: файл правил слишком большой (максимум {} КиБ)",
            MAX_RULES_FILE_BYTES / 1024
        )));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| CliError::usage(format!("{label}: файл правил должен быть в UTF-8")))?;
    parse_rules_json(&text).map_err(|err| CliError::usage(format!("{label}: {}", err.message)))
}

/// Read rules from a JSON file path or `-` for stdin.
pub fn read_rules_arg(source: &str) -> Result<Vec<FirewallRule>, CliError> {
    if source == "-" {
        let stdin = std::io::stdin();
        return read_rules_reader(stdin.lock(), "stdin");
    }
    let path = Path::new(source);
    let file = std::fs::File::open(path)
        .map_err(|e| CliError::usage(format!("файл правил {source}: {e}")))?;
    read_rules_reader(file, &format!("файл правил {source}"))
}

pub fn render_status(result: &Value) -> String {
    let enabled = result
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let revision = as_u64(result, "revision").unwrap_or(0);
    let mut lines = vec![
        format!(
            "Firewall: {}",
            if enabled {
                "включён"
            } else {
                "выключен"
            }
        ),
        format!("Ревизия: {revision}"),
    ];
    match result.get("pending").filter(|value| value.is_object()) {
        Some(pending) => {
            let expires = as_u64(pending, "expires_at_ms")
                .map(format_ts_ms)
                .unwrap_or_else(|| "—".into());
            lines.push(format!(
                "Ожидает подтверждения: {} до {expires}",
                as_str(pending, "tx_id")
            ));
        }
        None => lines.push("Ожидает подтверждения: нет".into()),
    }
    lines.push(format!(
        "Последняя ошибка: {}",
        as_opt_str(result, "last_error").unwrap_or_else(|| "—".into())
    ));
    let rules = as_arr(result, "rules");
    lines.push(format!("Правила ({}):", rules.len()));
    if rules.is_empty() {
        lines.push("Правил нет.".into());
    } else {
        let rows: Vec<Vec<String>> = rules
            .iter()
            .map(|rule| {
                let sources = join_str_array(rule, "sources", ", ");
                vec![
                    as_str(rule, "id"),
                    as_str(rule, "action"),
                    as_str(rule, "proto"),
                    as_u64(rule, "port")
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "—".into()),
                    if sources.is_empty() {
                        "—".into()
                    } else {
                        sources
                    },
                ]
            })
            .collect();
        lines.push(render_table(
            &["ID", "ДЕЙСТВИЕ", "ПРОТОКОЛ", "ПОРТ", "ИСТОЧНИКИ"],
            &rows,
        ));
    }
    lines.join("\n")
}

pub fn render_preview(result: &Value) -> String {
    let protected_ok = result
        .get("protected_ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut lines = vec![format!(
        "Защищённые потоки: {}",
        if protected_ok {
            "OK"
        } else {
            "НАРУШЕНЫ"
        }
    )];
    let warnings = as_arr(result, "warnings");
    if warnings.is_empty() {
        lines.push("Предупреждения: нет".into());
    } else {
        lines.push("Предупреждения:".into());
        for warning in warnings.iter().filter_map(Value::as_str) {
            lines.push(format!("- {warning}"));
        }
    }
    lines.push("Набор правил:".into());
    let ruleset = as_str(result, "ruleset");
    if ruleset.is_empty() {
        lines.push("—".into());
    } else {
        lines.push(ruleset.trim_end().to_string());
    }
    lines.join("\n")
}

pub fn render_apply(result: &Value) -> String {
    let tx_id = as_str(result, "tx_id");
    let expires = as_u64(result, "expires_at_ms")
        .map(format_ts_ms)
        .unwrap_or_else(|| "—".into());
    [
        "Транзакция firewall создана (ожидает подтверждения).".to_string(),
        format!("tx_id: {tx_id}"),
        format!("Истекает: {expires}"),
        format!("Подтвердить: trihelmctl firewall confirm {tx_id}"),
        format!("Отменить: trihelmctl firewall cancel {tx_id}"),
    ]
    .join("\n")
}

pub fn render_confirm(result: &Value) -> String {
    format!(
        "Транзакция подтверждена. Ревизия: {}",
        as_u64(result, "revision").unwrap_or(0)
    )
}

pub fn render_cancel(result: &Value) -> String {
    format!(
        "Транзакция отменена, правила откатаны. Ревизия: {}",
        as_u64(result, "revision").unwrap_or(0)
    )
}

pub async fn run(ctx: &CommandContext, cmd: &FirewallCmd) -> Result<i32, CliError> {
    match cmd {
        FirewallCmd::Status => status(ctx).await,
        FirewallCmd::Preview(args) => preview(ctx, args).await,
        FirewallCmd::Apply(args) => apply(ctx, args).await,
        FirewallCmd::Confirm { tx_id } => confirm(ctx, tx_id).await,
        FirewallCmd::Cancel { tx_id } => cancel(ctx, tx_id).await,
    }
}

async fn status(ctx: &CommandContext) -> Result<i32, CliError> {
    let result = ctx.call_rpc("firewall.status", Value::Null).await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&render_status(&result));
    }
    Ok(0)
}

async fn preview(ctx: &CommandContext, args: &FirewallPreviewArgs) -> Result<i32, CliError> {
    let result = if let Some(source) = &args.rules {
        let rules = read_rules_arg(source)?;
        ctx.call_rpc("firewall.preview", preview_params(&rules))
            .await?
    } else {
        let status = ctx.call_rpc("firewall.status", Value::Null).await?;
        let rules = status
            .get("rules")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        ctx.call_rpc("firewall.preview", json!({"rules": rules}))
            .await?
    };
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&render_preview(&result));
    }
    Ok(0)
}

async fn apply(ctx: &CommandContext, args: &FirewallApplyArgs) -> Result<i32, CliError> {
    let rules = read_rules_arg(&args.rules)?;
    let result = ctx
        .call_rpc_mutating("firewall.apply", apply_params(&rules), HELPER_TIMEOUT_FLOOR)
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&render_apply(&result));
    }
    Ok(0)
}

async fn confirm(ctx: &CommandContext, tx_id: &str) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc_mutating(
            "firewall.confirm",
            confirm_params(tx_id),
            HELPER_TIMEOUT_FLOOR,
        )
        .await?;
    emit_transaction_result(ctx, &result, render_confirm)
}

async fn cancel(ctx: &CommandContext, tx_id: &str) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc_mutating(
            "firewall.cancel",
            cancel_params(tx_id),
            HELPER_TIMEOUT_FLOOR,
        )
        .await?;
    emit_transaction_result(ctx, &result, render_cancel)
}

fn emit_transaction_result(
    ctx: &CommandContext,
    result: &Value,
    render: fn(&Value) -> String,
) -> Result<i32, CliError> {
    let ok = result.get("ok").and_then(Value::as_bool).unwrap_or(true);
    if ctx.json {
        ctx.emit_json(result)?;
    } else if ok {
        emit_text(&render(result));
    } else {
        emit_text("Операция firewall не выполнена.");
    }
    Ok(if ok { 0 } else { 1 })
}
