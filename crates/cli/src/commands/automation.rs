//! Automation-friendly commands: raw HTTP RPC, API tokens, fleet hub operations.

use std::io::Read as _;

use serde_json::{Value, json};
use trihelm_client_core::ClientError;
use trihelm_protocol::{ApiTokenCreateRequest, MfaMethod};

use crate::cli::{FleetCmd, RpcArgs, TokenCmd, TunnelCmd};
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::format_ts_ms;

fn parse_params(raw: Option<&str>) -> Result<Value, CliError> {
    let Some(raw) = raw else {
        return Ok(json!({}));
    };
    let text = if raw == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| CliError::io("чтение параметров из stdin", e))?;
        buf
    } else {
        raw.to_string()
    };
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(&text)
        .map_err(|e| CliError::usage(format!("некорректный JSON параметров: {e}")))
}

fn needs_step_up(err: &ClientError) -> bool {
    match err {
        ClientError::Api { error, .. } => error.code == "step_up_required",
        ClientError::Rpc(rpc) => rpc.code == trihelm_protocol::ERR_STEP_UP_REQUIRED,
        _ => false,
    }
}

pub async fn rpc(ctx: &CommandContext, args: &RpcArgs) -> Result<i32, CliError> {
    let params = parse_params(args.params.as_deref())?;
    let result = match &args.node {
        Some(node_id) => {
            let wrapped = json!({
                "node_id": node_id,
                "method": args.method,
                "params": params,
            });
            ctx.http_rpc_call("fleet.node.rpc", wrapped).await?
        }
        None => ctx.http_rpc_call(&args.method, params).await?,
    };
    ctx.emit_json(&result)?;
    Ok(0)
}

pub async fn token(ctx: &CommandContext, cmd: &TokenCmd) -> Result<i32, CliError> {
    match cmd {
        TokenCmd::Create {
            name,
            scopes,
            elevated,
            expires_days,
        } => {
            let session = ctx.restore_session().await?;
            let req = ApiTokenCreateRequest {
                name: name.clone(),
                scopes: scopes
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                elevated: *elevated,
                expires_in_days: *expires_days,
            };
            let created = match session.create_api_token(req.clone()).await {
                Ok(v) => v,
                Err(e) if needs_step_up(&e) => {
                    let code = ctx.read_step_up_code("создание API-токена")?;
                    ctx.client_call(
                        "подтверждение TOTP (step-up)",
                        session.step_up(MfaMethod::Totp, &code),
                    )
                    .await?;
                    ctx.client_call("создание API-токена", session.create_api_token(req))
                        .await?
                }
                Err(e) => return Err(CliError::from_client("создание API-токена", e)),
            };
            if ctx.json {
                let v = serde_json::to_value(&created)
                    .map_err(|e| CliError::api(format!("сериализация: {e}")))?;
                ctx.emit_json(&v)?;
            } else {
                emit_text(&format!(
                    "API-токен создан.\nID: {}\nИмя: {}\nScopes: {}\nElevated: {}\nТокен (показывается один раз): {}",
                    created.info.id,
                    created.info.name,
                    created.info.scopes.join(", "),
                    if created.info.elevated {
                        "да"
                    } else {
                        "нет"
                    },
                    created.token
                ));
            }
            Ok(0)
        }
        TokenCmd::List => {
            let session = ctx.restore_session().await?;
            let tokens = ctx
                .client_call("список API-токенов", session.list_api_tokens())
                .await?;
            if ctx.json {
                ctx.emit_json(&json!({"tokens": tokens}))?;
            } else if tokens.is_empty() {
                emit_text("Активных API-токенов нет.");
            } else {
                let mut lines = vec![format!(
                    "{:<22} {:<24} {:<32} {:<8} PREFIX",
                    "ID", "ИМЯ", "SCOPES", "ELEVATED"
                )];
                for t in tokens {
                    lines.push(format!(
                        "{:<22} {:<24} {:<32} {:<8} {}",
                        t.id,
                        t.name,
                        t.scopes.join(","),
                        if t.elevated { "да" } else { "нет" },
                        t.prefix
                    ));
                }
                emit_text(&lines.join("\n"));
            }
            Ok(0)
        }
        TokenCmd::Revoke { id } => {
            let session = ctx.restore_session().await?;
            let revoked = ctx
                .client_call("отзыв API-токена", session.revoke_api_token(id))
                .await?;
            if ctx.json {
                ctx.emit_json(&json!({"revoked": revoked}))?;
            } else {
                emit_text(if revoked {
                    "API-токен отозван."
                } else {
                    "Активный API-токен с таким ID не найден."
                });
            }
            Ok(0)
        }
    }
}

pub async fn fleet(ctx: &CommandContext, cmd: &FleetCmd) -> Result<i32, CliError> {
    match cmd {
        FleetCmd::Nodes => {
            let result = ctx.http_rpc_call("fleet.nodes.list", json!({})).await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let nodes = result
                    .get("nodes")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if nodes.is_empty() {
                    emit_text("Серверов нет.");
                } else {
                    let mut lines = vec![format!(
                        "{:<24} {:<20} {:<9} {:<10} {}",
                        "ID", "ИМЯ", "СТАТУС", "ВЕРСИЯ", "МОДУЛИ"
                    )];
                    for n in nodes {
                        let modules: Vec<&str> = n
                            .get("modules")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(|m| m.get("id").and_then(Value::as_str))
                                    .collect()
                            })
                            .unwrap_or_default();
                        lines.push(format!(
                            "{:<24} {:<20} {:<9} {:<10} {}",
                            n.get("id").and_then(Value::as_str).unwrap_or(""),
                            n.get("name").and_then(Value::as_str).unwrap_or(""),
                            if n.get("online").and_then(Value::as_bool).unwrap_or(false) {
                                "online"
                            } else {
                                "offline"
                            },
                            n.get("version").and_then(Value::as_str).unwrap_or("—"),
                            modules.join(",")
                        ));
                    }
                    emit_text(&lines.join("\n"));
                }
            }
            Ok(0)
        }
        FleetCmd::JoinToken { expires_in_s } => {
            let params = match expires_in_s {
                Some(s) => json!({"expires_in_s": s}),
                None => json!({}),
            };
            let result = ctx
                .http_rpc_mutating("fleet.join_token.create", params)
                .await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                emit_text(&format!(
                    "Одноразовый join-токен (показывается один раз):\n{}\n\nНа новом сервере добавьте в trihelm.toml:\n[fleet]\nhub_url = \"{}\"\nhub_pin = \"<SHA-256 сертификата хаба>\"\njoin_token = \"{}\"\nи перезапустите trihelm-agent.",
                    result.get("token").and_then(Value::as_str).unwrap_or(""),
                    ctx.endpoint().map(|(u, _)| u).unwrap_or_default(),
                    result.get("token").and_then(Value::as_str).unwrap_or("")
                ));
            }
            Ok(0)
        }
        FleetCmd::Exec {
            node_id,
            method,
            params,
        } => {
            let params = parse_params(params.as_deref())?;
            let result = ctx
                .http_rpc_mutating(
                    "fleet.node.rpc",
                    json!({"node_id": node_id, "method": method, "params": params}),
                )
                .await?;
            ctx.emit_json(&result)?;
            Ok(0)
        }
        FleetCmd::Revoke { node_id } => {
            let result = ctx
                .http_rpc_call("fleet.node.revoke", json!({"node_id": node_id}))
                .await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                emit_text(
                    if result.get("revoked").and_then(Value::as_bool) == Some(true) {
                        "Узел отозван."
                    } else {
                        "Активный узел с таким ID не найден."
                    },
                );
            }
            Ok(0)
        }
        FleetCmd::History { node_id, hours } => {
            let result = ctx
                .http_rpc_call(
                    "fleet.node.history",
                    json!({"node_id": node_id, "hours": hours}),
                )
                .await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let points = result
                    .get("points")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let uptime = result
                    .get("uptime_pct")
                    .and_then(Value::as_f64)
                    .map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "—".into());
                let mut lines = vec![format!(
                    "Узел {}: замеров {}, доступность {}, окно {} ч",
                    result
                        .get("node_id")
                        .and_then(Value::as_str)
                        .unwrap_or(node_id),
                    points.len(),
                    uptime,
                    result
                        .get("hours")
                        .and_then(Value::as_u64)
                        .unwrap_or(u64::from(*hours))
                )];
                lines.push(format!(
                    "{:<22} {:<8} {:<8} {:<12} {}",
                    "ВРЕМЯ", "ОНЛАЙН", "CPU %", "ПАМЯТЬ %", "UPTIME S"
                ));
                for point in points {
                    let ts = point.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
                    let online = point
                        .get("online")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let cpu = point
                        .get("cpu_pct")
                        .and_then(Value::as_f64)
                        .map(|v| format!("{v:.1}"))
                        .unwrap_or_else(|| "—".into());
                    let mem = match (
                        point.get("mem_used").and_then(Value::as_u64),
                        point.get("mem_total").and_then(Value::as_u64),
                    ) {
                        (Some(used), Some(total)) if total > 0 => {
                            format!("{:.1}", used as f64 / total as f64 * 100.0)
                        }
                        _ => "—".into(),
                    };
                    let uptime_s = point
                        .get("uptime_s")
                        .and_then(Value::as_u64)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "—".into());
                    lines.push(format!(
                        "{:<22} {:<8} {:<8} {:<12} {}",
                        format_ts_ms(ts),
                        if online { "online" } else { "offline" },
                        cpu,
                        mem,
                        uptime_s
                    ));
                }
                emit_text(&lines.join("\n"));
            }
            Ok(0)
        }
    }
}

fn tunnel_summary(result: &Value) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "OpenTunnel: {} (enabled={})",
        result.get("phase").and_then(Value::as_str).unwrap_or("?"),
        if result
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "да"
        } else {
            "нет"
        }
    ));
    if let Some(url) = result.get("url").and_then(Value::as_str) {
        lines.push(format!("URL: {url}"));
    }
    if let Some(target) = result.get("target").and_then(Value::as_str) {
        lines.push(format!("Цель: {target}"));
    }
    if let Some(err) = result.get("last_error").and_then(Value::as_str) {
        lines.push(format!("Ошибка: {err}"));
    }
    lines.join("\n")
}

pub async fn tunnel(ctx: &CommandContext, cmd: &TunnelCmd) -> Result<i32, CliError> {
    let result = match cmd {
        TunnelCmd::Status => ctx.http_rpc_call("tunnel.status", json!({})).await?,
        TunnelCmd::Enable => ctx.http_rpc_mutating("tunnel.enable", json!({})).await?,
        TunnelCmd::Disable => ctx.http_rpc_mutating("tunnel.disable", json!({})).await?,
    };
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        emit_text(&tunnel_summary(&result));
    }
    Ok(0)
}
