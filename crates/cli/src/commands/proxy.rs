//! Built-in reverse proxy and ACME certificate commands.

use std::time::Duration;

use serde_json::{Value, json};
use trihelm_protocol::{ProxyIssueResponse, ProxyRouteResponse, ProxyStatusResponse};

use crate::cli::ProxyCmd;
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::render_table;

const ISSUE_TIMEOUT_FLOOR: Duration = Duration::from_secs(120);

pub fn render_status(st: &ProxyStatusResponse) -> String {
    let mut lines = vec![format!(
        "Reverse proxy: {} (желаемое состояние: {}), https={}{}, http={}{}",
        if st.running {
            "запущен"
        } else {
            "остановлен"
        },
        if st.enabled { "вкл" } else { "выкл" },
        st.https_bind,
        st.https_addr
            .as_ref()
            .map(|a| format!(" (факт. {a})"))
            .unwrap_or_default(),
        st.http_bind,
        st.http_addr
            .as_ref()
            .map(|a| format!(" (факт. {a})"))
            .unwrap_or_default()
    )];
    if st.acme_email_configured {
        lines.push(format!("ACME: {} (email задан)", st.acme_directory_url));
    } else {
        lines.push(format!(
            "ACME: {} (email НЕ задан: proxy.acme_email)",
            st.acme_directory_url
        ));
    }
    if let Some(err) = &st.last_error {
        lines.push(format!("Ошибка: {err}"));
    }
    if st.routes.is_empty() {
        lines.push("Маршрутов нет.".into());
    } else {
        let rows: Vec<Vec<String>> = st
            .routes
            .iter()
            .map(|r| {
                vec![
                    r.domain.clone(),
                    r.upstream.clone(),
                    r.tls_mode.clone(),
                    if r.certificate {
                        "да".into()
                    } else {
                        "нет".into()
                    },
                ]
            })
            .collect();
        lines.push(render_table(
            &["ДОМЕН", "UPSTREAM", "TLS", "СЕРТИФИКАТ"],
            &rows,
        ));
    }
    lines.join("\n")
}

async fn status(ctx: &CommandContext) -> Result<ProxyStatusResponse, CliError> {
    let value = ctx.http_rpc_call("proxy.status", json!({})).await?;
    serde_json::from_value(value).map_err(|e| CliError::api(format!("некорректный ответ: {e}")))
}

pub async fn run(ctx: &CommandContext, cmd: &ProxyCmd) -> Result<i32, CliError> {
    match cmd {
        ProxyCmd::Status => {
            let value = ctx.http_rpc_call("proxy.status", json!({})).await?;
            if ctx.json {
                ctx.emit_json(&value)?;
            } else {
                let st = serde_json::from_value(value)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&render_status(&st));
            }
            Ok(0)
        }
        ProxyCmd::Enable => {
            let value = ctx.http_rpc_mutating("proxy.enable", json!({})).await?;
            if ctx.json {
                ctx.emit_json(&value)?;
            } else {
                let st = serde_json::from_value(value)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&render_status(&st));
            }
            Ok(0)
        }
        ProxyCmd::Disable => {
            let value = ctx.http_rpc_mutating("proxy.disable", json!({})).await?;
            if ctx.json {
                ctx.emit_json(&value)?;
            } else {
                let st = serde_json::from_value(value)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&render_status(&st));
            }
            Ok(0)
        }
        ProxyCmd::RouteSet {
            domain,
            upstream,
            tls,
        } => {
            let value = ctx
                .http_rpc_mutating(
                    "proxy.route.set",
                    json!({"domain": domain, "upstream": upstream, "tls_mode": tls}),
                )
                .await?;
            if ctx.json {
                ctx.emit_json(&value)?;
            } else {
                let resp: ProxyRouteResponse = serde_json::from_value(value)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&resp.message);
            }
            Ok(0)
        }
        ProxyCmd::RouteDelete { domain } => {
            ctx.ensure_confirmed(&format!(
                "Удалить reverse proxy маршрут и сертификат для {domain}?"
            ))?;
            let value = ctx
                .http_rpc_mutating("proxy.route.delete", json!({"domain": domain}))
                .await?;
            if ctx.json {
                ctx.emit_json(&value)?;
            } else {
                let deleted = value
                    .get("deleted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let message = if deleted {
                    format!("Маршрут {domain} удалён")
                } else {
                    format!("Маршрут {domain} не найден")
                };
                emit_text(&message);
            }
            Ok(0)
        }
        ProxyCmd::Issue { domain } => {
            let value = ctx
                .http_rpc_mutating_with_timeout(
                    "proxy.cert.issue",
                    json!({"domain": domain}),
                    ISSUE_TIMEOUT_FLOOR,
                )
                .await?;
            if ctx.json {
                ctx.emit_json(&value)?;
            } else {
                let resp: ProxyIssueResponse = serde_json::from_value(value)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&resp.message);
            }
            let _ = status(ctx).await;
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trihelm_protocol::ProxyRoute;

    #[test]
    fn renders_proxy_status() {
        let st = ProxyStatusResponse {
            running: true,
            enabled: true,
            https_bind: "0.0.0.0:443".into(),
            http_bind: "0.0.0.0:80".into(),
            https_addr: Some("0.0.0.0:443".into()),
            http_addr: None,
            acme_email_configured: true,
            acme_directory_url: "https://acme-v02.api.letsencrypt.org/directory".into(),
            last_error: None,
            routes: vec![ProxyRoute {
                domain: "app.example.com".into(),
                upstream: "http://127.0.0.1:8080".into(),
                tls_mode: "acme".into(),
                certificate: true,
                updated_at_ms: 1,
            }],
        };
        let text = render_status(&st);
        assert!(text.contains("запущен"));
        assert!(text.contains("app.example.com"));
        assert!(text.contains("http://127.0.0.1:8080"));
        let empty = ProxyStatusResponse {
            routes: Vec::new(),
            last_error: Some("bind failed".into()),
            acme_email_configured: false,
            ..st
        };
        let text = render_status(&empty);
        assert!(text.contains("Маршрутов нет"));
        assert!(text.contains("bind failed"));
        assert!(text.contains("email НЕ задан"));
    }
}
