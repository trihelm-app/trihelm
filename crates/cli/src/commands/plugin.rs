//! External executable plugin commands.

use std::io::Read as _;

use serde_json::{Value, json};
use trihelm_protocol::PluginListResponse;

use crate::cli::PluginCmd;
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::render_table;

pub fn render_plugins(list: &PluginListResponse) -> String {
    let mut lines = Vec::new();
    if list.plugins.is_empty() {
        lines.push("Плагины не установлены.".into());
    } else {
        let rows: Vec<Vec<String>> = list
            .plugins
            .iter()
            .map(|p| {
                let methods: Vec<String> = p
                    .methods
                    .iter()
                    .map(|m| {
                        format!(
                            "{}({})",
                            m.name,
                            if m.read_only { "read" } else { "mutating" }
                        )
                    })
                    .collect();
                vec![
                    p.id.clone(),
                    p.name.clone(),
                    p.version.clone(),
                    methods.join(", "),
                    p.description.clone(),
                ]
            })
            .collect();
        lines.push(render_table(
            &["ID", "НАЗВАНИЕ", "ВЕРСИЯ", "МЕТОДЫ", "ОПИСАНИЕ"],
            &rows,
        ));
    }
    for warning in &list.warnings {
        lines.push(format!("предупреждение: {warning}"));
    }
    lines.join("\n")
}

fn read_params(raw: &str) -> Result<Value, CliError> {
    let text = if raw.trim() == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| CliError::io("чтение JSON из stdin", e))?;
        buf
    } else {
        raw.to_string()
    };
    let trimmed = text.trim();
    let source = if trimmed.is_empty() { "{}" } else { trimmed };
    serde_json::from_str(source)
        .map_err(|e| CliError::usage(format!("некорректный JSON параметров: {e}")))
}

pub async fn run(ctx: &CommandContext, cmd: &PluginCmd) -> Result<i32, CliError> {
    match cmd {
        PluginCmd::List => {
            let result = ctx.http_rpc_call("plugin.list", json!({})).await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let list: PluginListResponse = serde_json::from_value(result)
                    .map_err(|e| CliError::api(format!("некорректный ответ: {e}")))?;
                emit_text(&render_plugins(&list));
            }
            Ok(0)
        }
        PluginCmd::Call {
            plugin,
            method,
            params,
        } => {
            let params = read_params(params)?;
            let result = ctx
                .http_rpc_mutating(
                    "plugin.call",
                    json!({"plugin": plugin, "method": method, "params": params}),
                )
                .await?;
            if ctx.json {
                ctx.emit_json(&result)?;
            } else {
                let value = result.get("result").cloned().unwrap_or(Value::Null);
                let text = serde_json::to_string_pretty(&value)
                    .map_err(|e| CliError::api(format!("сериализация ответа: {e}")))?;
                emit_text(&text);
            }
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trihelm_protocol::{PluginInfo, PluginMethod};

    #[test]
    fn renders_plugin_list_and_parses_params() {
        let list = PluginListResponse {
            plugins: vec![PluginInfo {
                id: "demo".into(),
                name: "Demo".into(),
                version: "1.0.0".into(),
                description: "Test".into(),
                methods: vec![
                    PluginMethod {
                        name: "hello".into(),
                        description: "x".into(),
                        read_only: true,
                    },
                    PluginMethod {
                        name: "sync".into(),
                        description: "y".into(),
                        read_only: false,
                    },
                ],
            }],
            warnings: vec!["broken: bad json".into()],
        };
        let text = render_plugins(&list);
        assert!(text.contains("demo"));
        assert!(text.contains("hello(read)"));
        assert!(text.contains("sync(mutating)"));
        assert!(text.contains("предупреждение: broken"));
        assert!(render_plugins(&PluginListResponse::default()).contains("не установлены"));
        assert_eq!(read_params("{\"a\":1}").unwrap(), json!({"a": 1}));
        assert_eq!(read_params("").unwrap(), json!({}));
        assert!(read_params("{bad").is_err());
    }
}
