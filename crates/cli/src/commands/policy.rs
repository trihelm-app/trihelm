//! `policy` command: declarative drift policies CRUD and evaluation.

use std::time::Duration;

use serde_json::{Map, Value, json};
use trihelm_protocol::{
    Policy, PolicyDeleteResponse, PolicyListResponse, PolicyRemediateResponse, PolicyReport,
};

use crate::cli::PolicyCmd;
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::render_table;

fn enabled_label(p: &Policy) -> &'static str {
    if p.enabled { "да" } else { "нет" }
}

pub fn render_policies(list: &PolicyListResponse) -> String {
    if list.policies.is_empty() {
        return "Политик нет.".into();
    }
    let rows: Vec<Vec<String>> = list
        .policies
        .iter()
        .map(|p| {
            vec![
                p.id.clone(),
                p.name.clone(),
                p.kind.clone(),
                p.target.clone(),
                p.scope.clone().unwrap_or_else(|| "—".into()),
                enabled_label(p).into(),
            ]
        })
        .collect();
    render_table(&["ID", "НАЗВАНИЕ", "ТИП", "ЦЕЛЬ", "ОБЛАСТЬ", "ВКЛ"], &rows)
}

fn state_label(state: &str) -> &str {
    match state {
        "ok" => "ok",
        "drift" => "дрейф",
        "error" => "ошибка",
        "disabled" => "выкл",
        other => other,
    }
}

pub fn render_report(report: &PolicyReport) -> String {
    let mut lines = vec![format!(
        "Проверено: {} · ok: {} · дрейф: {} · ошибок: {} · пропущено: {}",
        report.total, report.ok, report.drift, report.errors, report.skipped
    )];
    if report.checks.is_empty() {
        lines.push("Политик нет.".into());
        return lines.join("\n");
    }
    let rows: Vec<Vec<String>> = report
        .checks
        .iter()
        .map(|c| {
            let mut message = c.message.clone();
            if let Some(observed) = &c.observed {
                message.push_str(&format!(" ({observed})"));
            }
            vec![
                state_label(&c.state).to_string(),
                c.name.clone(),
                c.kind.clone(),
                c.target.clone(),
                message,
            ]
        })
        .collect();
    lines.push(render_table(
        &["СОСТОЯНИЕ", "НАЗВАНИЕ", "ТИП", "ЦЕЛЬ", "СООБЩЕНИЕ"],
        &rows,
    ));
    lines.join("\n")
}

pub fn report_exit_code(report: &PolicyReport) -> i32 {
    if report.drift > 0 || report.errors > 0 {
        1
    } else {
        0
    }
}

const REMEDIATE_TIMEOUT_FLOOR: Duration = Duration::from_secs(310);

fn remediation_state_label(state: &str) -> &str {
    match state {
        "remediated" => "исправлено",
        "skipped" => "пропущено",
        "unsupported" => "не поддерживается",
        "error" => "ошибка",
        other => other,
    }
}

pub fn render_remediation(response: &PolicyRemediateResponse) -> String {
    let mut lines = vec![format!(
        "Исправлено: {} · пропущено: {} · не поддерживается: {} · ошибок: {} (всего: {})",
        response.remediated,
        response.skipped,
        response.unsupported,
        response.errors,
        response.total
    )];
    if response.results.is_empty() {
        lines.push("Политик нет.".into());
        return lines.join("\n");
    }
    let rows: Vec<Vec<String>> = response
        .results
        .iter()
        .map(|r| {
            vec![
                remediation_state_label(&r.state).to_string(),
                r.name.clone(),
                r.action.clone(),
                r.message.clone(),
            ]
        })
        .collect();
    lines.push(render_table(
        &["СОСТОЯНИЕ", "НАЗВАНИЕ", "ДЕЙСТВИЕ", "СООБЩЕНИЕ"],
        &rows,
    ));
    lines.join("\n")
}

pub fn remediation_exit_code(response: &PolicyRemediateResponse) -> i32 {
    if response.errors > 0 || response.unsupported > 0 {
        1
    } else {
        0
    }
}

pub async fn run(ctx: &CommandContext, cmd: &PolicyCmd) -> Result<i32, CliError> {
    match cmd {
        PolicyCmd::List => {
            let result = ctx.http_rpc_call("policy.list", json!({})).await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let list: PolicyListResponse = serde_json::from_value(result)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&render_policies(&list));
            }
            Ok(0)
        }
        PolicyCmd::Create {
            name,
            kind,
            target,
            scope,
            disabled,
        } => {
            let mut params = json!({
                "name": name,
                "kind": kind,
                "target": target,
                "enabled": !disabled,
            });
            if let Some(scope) = scope {
                params["scope"] = json!(scope);
            }
            let result = ctx.http_rpc_mutating("policy.create", params).await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let policy: Policy = serde_json::from_value(result)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&format!(
                    "Создана политика {}: {} ({} → {})",
                    policy.id, policy.name, policy.kind, policy.target
                ));
            }
            Ok(0)
        }
        PolicyCmd::Update {
            id,
            name,
            kind,
            target,
            scope,
            enable,
            disable,
        } => {
            let mut params = Map::new();
            params.insert("id".into(), json!(id));
            if let Some(name) = name {
                params.insert("name".into(), json!(name));
            }
            if let Some(kind) = kind {
                params.insert("kind".into(), json!(kind));
            }
            if let Some(target) = target {
                params.insert("target".into(), json!(target));
            }
            if let Some(scope) = scope {
                params.insert("scope".into(), json!(scope));
            }
            if *enable {
                params.insert("enabled".into(), json!(true));
            } else if *disable {
                params.insert("enabled".into(), json!(false));
            }
            if params.len() == 1 {
                return Err(CliError::usage(
                    "укажите хотя бы одно изменение: --name/--kind/--target/--scope/--enable/--disable",
                ));
            }
            let result = ctx
                .http_rpc_mutating("policy.update", Value::Object(params))
                .await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let policy: Policy = serde_json::from_value(result)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&format!(
                    "Политика {} обновлена: {} (вкл: {})",
                    policy.id,
                    policy.name,
                    enabled_label(&policy)
                ));
            }
            Ok(0)
        }
        PolicyCmd::Delete { id } => {
            let result = ctx
                .http_rpc_mutating("policy.delete", json!({"id": id}))
                .await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let resp: PolicyDeleteResponse = serde_json::from_value(result)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                if resp.deleted {
                    emit_text(&format!("Политика {id} удалена"));
                } else {
                    emit_text(&format!("Политика {id} не найдена"));
                }
            }
            Ok(0)
        }
        PolicyCmd::Evaluate { id } => {
            let params = match id {
                Some(id) => json!({"id": id}),
                None => json!({}),
            };
            let result = ctx.http_rpc_call("policy.evaluate", params).await?;
            let report: PolicyReport = serde_json::from_value(result.clone())
                .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                emit_text(&render_report(&report));
            }
            Ok(report_exit_code(&report))
        }
        PolicyCmd::Remediate { id } => {
            ctx.ensure_confirmed(&format!(
                "Устранить дрейф политик{}? Будут выполнены systemctl start/enable, apt-get install, useradd/groupadd или docker start; понадобится подтверждение TOTP",
                id.as_ref().map(|v| format!(" ({v})")).unwrap_or_default()
            ))?;
            let params = match id {
                Some(id) => json!({"id": id}),
                None => json!({}),
            };
            let result = ctx
                .http_rpc_mutating_with_timeout("policy.remediate", params, REMEDIATE_TIMEOUT_FLOOR)
                .await?;
            let response: PolicyRemediateResponse = serde_json::from_value(result.clone())
                .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                emit_text(&render_remediation(&response));
            }
            Ok(remediation_exit_code(&response))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::{as_arr, as_str, as_u64};
    use trihelm_protocol::PolicyCheck;

    fn sample_policy() -> Policy {
        Policy {
            id: "pol_1".into(),
            name: "Nginx".into(),
            kind: "service_active".into(),
            target: "nginx.service".into(),
            scope: Some("system".into()),
            enabled: true,
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    #[test]
    fn renders_policy_table_and_report_with_exit_code() {
        let list = PolicyListResponse {
            policies: vec![sample_policy()],
        };
        let text = render_policies(&list);
        assert!(text.contains("pol_1"));
        assert!(text.contains("service_active"));
        assert!(text.contains("nginx.service"));
        assert!(render_policies(&PolicyListResponse::default()).contains("Политик нет"));

        let report = PolicyReport {
            checked_at_ms: 1,
            total: 2,
            ok: 1,
            drift: 1,
            errors: 0,
            skipped: 0,
            checks: vec![
                PolicyCheck {
                    policy_id: "pol_1".into(),
                    name: "Nginx".into(),
                    kind: "service_active".into(),
                    target: "nginx.service".into(),
                    state: "ok".into(),
                    message: "Служба активна".into(),
                    observed: Some("active".into()),
                },
                PolicyCheck {
                    policy_id: "pol_2".into(),
                    name: "Docker".into(),
                    kind: "docker_container_running".into(),
                    target: "web".into(),
                    state: "drift".into(),
                    message: "Контейнер не запущен".into(),
                    observed: Some("false".into()),
                },
            ],
        };
        let text = render_report(&report);
        assert!(text.contains("дрейф: 1"));
        assert!(text.contains("дрейф"));
        assert!(text.contains("Контейнер не запущен (false)"));
        assert_eq!(report_exit_code(&report), 1);
        let ok = PolicyReport {
            drift: 0,
            errors: 0,
            ..report
        };
        assert_eq!(report_exit_code(&ok), 0);
    }

    #[test]
    fn renders_remediation_table_and_exit_code() {
        use trihelm_protocol::PolicyRemediation;
        let response = PolicyRemediateResponse {
            remediated_at_ms: 1,
            total: 2,
            remediated: 1,
            skipped: 0,
            unsupported: 1,
            errors: 0,
            results: vec![
                PolicyRemediation {
                    policy_id: "pol_1".into(),
                    name: "Nginx".into(),
                    kind: "service_active".into(),
                    target: "nginx.service".into(),
                    action: "systemctl start nginx.service".into(),
                    state: "remediated".into(),
                    message: "Дрейф устранён".into(),
                    observed: Some("active".into()),
                },
                PolicyRemediation {
                    policy_id: "pol_2".into(),
                    name: "File".into(),
                    kind: "file_exists".into(),
                    target: "/x".into(),
                    action: "—".into(),
                    state: "unsupported".into(),
                    message: "вручную".into(),
                    observed: None,
                },
            ],
        };
        let text = render_remediation(&response);
        assert!(text.contains("исправлено"));
        assert!(text.contains("не поддерживается"));
        assert!(text.contains("systemctl start nginx.service"));
        assert_eq!(remediation_exit_code(&response), 1);
        let ok = PolicyRemediateResponse {
            unsupported: 0,
            ..response
        };
        assert_eq!(remediation_exit_code(&ok), 0);
    }

    #[test]
    fn parses_api_values() {
        assert_eq!(as_str(&json!({"a": "x"}), "a"), "x");
        assert_eq!(as_u64(&json!({"a": 2}), "a"), Some(2));
        assert_eq!(as_arr(&json!({"a": []}), "a").len(), 0);
    }
}
