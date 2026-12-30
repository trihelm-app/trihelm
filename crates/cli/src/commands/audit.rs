//! `audit` command: security audit log entries.

use serde_json::json;

use crate::cli::AuditArgs;
use crate::commands::{CommandContext, emit_text};
use crate::error::CliError;
use crate::output::{as_arr, as_opt_str, as_str, as_u64, format_ts_ms, render_table};

pub async fn audit(ctx: &CommandContext, args: &AuditArgs) -> Result<i32, CliError> {
    let result = ctx
        .call_rpc("audit.list", json!({"limit": args.limit}))
        .await?;
    if ctx.json {
        ctx.emit_json(&result)?;
    } else {
        let events = as_arr(&result, "events");
        if events.is_empty() {
            emit_text("Событий аудита нет.");
        } else {
            let rows: Vec<Vec<String>> = events
                .iter()
                .map(|e| {
                    vec![
                        format_ts_ms(as_u64(e, "ts_ms").unwrap_or(0)),
                        as_str(e, "actor"),
                        as_str(e, "method"),
                        as_str(e, "result"),
                        format!("{} мс", as_u64(e, "duration_ms").unwrap_or(0)),
                        as_opt_str(e, "error").unwrap_or_else(|| "—".into()),
                    ]
                })
                .collect();
            emit_text(&render_table(
                &[
                    "ВРЕМЯ",
                    "АКТОР",
                    "МЕТОД",
                    "РЕЗУЛЬТАТ",
                    "ДЛИТЕЛЬНОСТЬ",
                    "ОШИБКА",
                ],
                &rows,
            ));
        }
    }
    Ok(0)
}
