//! Login, logout, info and doctor commands.

use std::io::BufRead;

use serde_json::{Value, json};
use trihelm_client_core::{ApiClient, RpcClient, Session, default_device_name};

use crate::cli::LoginArgs;
use crate::commands::CommandContext;
use crate::config::{Config, ProfileConfig, ensure_config_dir};
use crate::error::CliError;
use crate::output::{as_arr, as_u64};

/// Parse the two secret lines read from stdin: password, then TOTP/recovery code.
pub fn read_login_stdin_from<R: BufRead>(reader: &mut R) -> Result<(String, String), CliError> {
    let mut password_line = String::new();
    let n = reader
        .read_line(&mut password_line)
        .map_err(|e| CliError::io("чтение stdin", e))?;
    if n == 0 {
        return Err(CliError::usage(
            "ожидается пароль в первой строке stdin (используйте --password-stdin)",
        ));
    }
    let password = password_line
        .trim_end_matches(&['\n', '\r'][..])
        .to_string();
    if password.is_empty() {
        return Err(CliError::usage("пароль в stdin не должен быть пустым"));
    }
    let mut code_line = String::new();
    let n = reader
        .read_line(&mut code_line)
        .map_err(|e| CliError::io("чтение stdin", e))?;
    if n == 0 {
        return Err(CliError::usage(
            "ожидается код TOTP/восстановления во второй строке stdin",
        ));
    }
    let code = code_line.trim().to_string();
    if code.is_empty() {
        return Err(CliError::usage("код в stdin не должен быть пустым"));
    }
    Ok((password, code))
}

pub async fn login(ctx: &CommandContext, args: &LoginArgs) -> Result<i32, CliError> {
    if !args.password_stdin {
        return Err(CliError::usage(
            "login требует --password-stdin: пароль и код читаются только из stdin",
        ));
    }
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let (password, code) = read_login_stdin_from(&mut lock)?;
    drop(lock);

    let device_name = args.device_name.clone().unwrap_or_else(default_device_name);
    if device_name.trim().is_empty() {
        return Err(CliError::usage("имя устройства не должно быть пустым"));
    }

    let mut config = Config::load(&ctx.config_dir)?;
    ensure_config_dir(&ctx.config_dir)?;
    let api = ApiClient::new_with_timeout(&args.url, &args.pin, ctx.timeout)
        .map_err(|e| CliError::from_client("создание HTTPS-клиента", e))?;
    let store = ctx.store();
    let session = ctx
        .client_call(
            "вход",
            Session::login(
                std::sync::Arc::new(api),
                &ctx.profile,
                store,
                &password,
                args.method.to_method(),
                &code,
                &device_name,
            ),
        )
        .await?;
    drop(password);
    drop(code);

    config.set_profile(
        &ctx.profile,
        ProfileConfig {
            base_url: args.url.clone(),
            pin: args.pin.clone(),
            device_name: device_name.clone(),
        },
    );
    config.save(&ctx.config_dir)?;

    if ctx.json {
        ctx.emit_json(&json!({
            "ok": true,
            "profile": ctx.profile,
            "base_url": args.url,
            "username": session.user().username,
            "device_id": session.device().id,
            "device_name": session.device().name,
        }))?;
    } else {
        crate::commands::emit_text(&format!(
            "Вход выполнен.\nПрофиль: {}\nСервер: {}\nПользователь: {}\nУстройство: {}",
            ctx.profile,
            args.url,
            session.user().username,
            session.device().name
        ));
    }
    Ok(0)
}

pub async fn logout(ctx: &CommandContext) -> Result<i32, CliError> {
    let store = ctx.store();
    let stored = store
        .load(&ctx.profile)
        .map_err(|e| CliError::from_client("чтение токенов", e))?;
    let Some(stored) = stored else {
        if ctx.json {
            ctx.emit_json(&json!({
                "ok": true,
                "profile": ctx.profile,
                "already_logged_out": true,
                "server_revoked": false,
                "local_cleared": true,
            }))?;
        } else {
            crate::commands::emit_text(&format!(
                "Сессия уже завершена (профиль «{}»).",
                ctx.profile
            ));
        }
        return Ok(0);
    };

    let restore = match ApiClient::new_with_timeout(&stored.base_url, &stored.pin, ctx.timeout) {
        Ok(api) => {
            ctx.client_call(
                "отзыв сессии",
                Session::restore_with_api(std::sync::Arc::new(api), &ctx.profile, store.clone()),
            )
            .await
        }
        Err(err) => Err(CliError::from_client("отзыв сессии", err)),
    };
    match restore {
        Ok(Some(session)) => {
            let outcome = ctx.client_call("выход", session.logout()).await?;
            if !outcome.local_cleared {
                let reason = outcome
                    .local_error
                    .unwrap_or_else(|| "неизвестная ошибка".into());
                return Err(CliError::api(format!(
                    "не удалось очистить локальные токены: {reason}"
                )));
            }
            if let Some(server_error) = outcome.server_error {
                return Err(CliError::api(format!(
                    "не удалось отозвать сессию на сервере: {server_error}; локальные токены очищены"
                )));
            }
            if ctx.json {
                ctx.emit_json(&json!({
                    "ok": true,
                    "profile": ctx.profile,
                    "server_revoked": outcome.server_revoked,
                    "local_cleared": outcome.local_cleared,
                }))?;
            } else {
                crate::commands::emit_text(&format!(
                    "Выход выполнен (профиль «{}»). Устройство отозвано на сервере.",
                    ctx.profile
                ));
            }
            Ok(0)
        }
        Ok(None) => {
            if ctx.json {
                ctx.emit_json(&json!({
                    "ok": true,
                    "profile": ctx.profile,
                    "already_logged_out": true,
                    "server_revoked": true,
                    "local_cleared": true,
                }))?;
            } else {
                crate::commands::emit_text("Сессия уже завершена на сервере.");
            }
            Ok(0)
        }
        Err(err) => {
            let clear = store.clear(&ctx.profile);
            let suffix = match clear {
                Ok(()) => "локальные токены очищены".to_string(),
                Err(e) => format!(
                    "не удалось очистить локальные токены: {}",
                    CliError::from_client("очистка токенов", e).message
                ),
            };
            Err(CliError::api(format!("{}; {suffix}", err.message)))
        }
    }
}

pub async fn info(ctx: &CommandContext) -> Result<i32, CliError> {
    let profile = ctx.profile_config()?;
    let api = ApiClient::new_with_timeout(&profile.base_url, &profile.pin, ctx.timeout)
        .map_err(|e| CliError::from_client("создание HTTPS-клиента", e))?;
    let info = ctx.client_call("GET /api/v1/info", api.info()).await?;
    if ctx.json {
        let value = serde_json::to_value(&info)
            .map_err(|e| CliError::api(format!("не удалось сериализовать ответ: {e}")))?;
        ctx.emit_json(&value)?;
    } else {
        let mut lines = Vec::new();
        lines.push(format!("Сервер: {} {}", info.name, info.version));
        lines.push(format!(
            "Протокол: {}-{}",
            info.protocol_min, info.protocol_max
        ));
        lines.push("Модули:".into());
        for m in &info.modules {
            match &m.ui {
                Some(ui) => lines.push(format!("  {} {} — {}", m.id, m.version, ui.title)),
                None => lines.push(format!("  {} {}", m.id, m.version)),
            }
        }
        lines.push("Возможности:".into());
        let caps = &info.capabilities;
        let flags = [
            ("monitor", caps.monitor),
            ("terminal", caps.terminal),
            ("pairing", caps.pairing),
            ("updates", caps.updates),
            ("docker", caps.docker),
            ("network", caps.network),
            ("files", caps.files),
            ("services", caps.services),
            ("resources", caps.resources),
        ];
        for (name, enabled) in flags {
            lines.push(format!("  {name}: {}", if enabled { "да" } else { "нет" }));
        }
        crate::commands::emit_text(&lines.join("\n"));
    }
    Ok(0)
}

struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

pub async fn doctor(ctx: &CommandContext) -> Result<i32, CliError> {
    let config = match Config::load(&ctx.config_dir) {
        Ok(config) => config,
        Err(err) => {
            return finish_doctor(
                ctx,
                &[Check {
                    name: "Профиль",
                    ok: false,
                    detail: err.message,
                }],
            );
        }
    };
    let Some(profile) = config.profile(&ctx.profile).cloned() else {
        return finish_doctor(
            ctx,
            &[Check {
                name: "Профиль",
                ok: false,
                detail: format!(
                    "профиль «{}» не найден; выполните trihelmctl login",
                    ctx.profile
                ),
            }],
        );
    };

    let mut checks = vec![Check {
        name: "Профиль",
        ok: true,
        detail: format!("{} (профиль {})", profile.base_url, ctx.profile),
    }];

    let (api, api_error) =
        match ApiClient::new_with_timeout(&profile.base_url, &profile.pin, ctx.timeout) {
            Ok(api) => (Some(api), None),
            Err(err) => {
                let detail = CliError::from_client("GET /api/v1/info", err).message;
                checks.push(Check {
                    name: "TLS/API",
                    ok: false,
                    detail: detail.clone(),
                });
                (None, Some(detail))
            }
        };
    if let Some(api) = &api {
        match ctx.client_call("GET /api/v1/info", api.info()).await {
            Ok(info) => checks.push(Check {
                name: "TLS/API",
                ok: true,
                detail: format!(
                    "{} {} (протокол {}-{})",
                    info.name, info.version, info.protocol_min, info.protocol_max
                ),
            }),
            Err(err) => checks.push(Check {
                name: "TLS/API",
                ok: false,
                detail: err.message,
            }),
        }
    }

    let store = ctx.store();
    let session = match api {
        Some(api) => {
            let restored = tokio::time::timeout(
                ctx.timeout,
                Session::restore_with_api(std::sync::Arc::new(api), &ctx.profile, store),
            )
            .await;
            match restored {
                Err(_) => {
                    checks.push(Check {
                        name: "Сессия",
                        ok: false,
                        detail: format!(
                            "таймаут восстановления сессии ({} с)",
                            ctx.timeout.as_secs()
                        ),
                    });
                    None
                }
                Ok(Err(err)) => {
                    checks.push(Check {
                        name: "Сессия",
                        ok: false,
                        detail: CliError::from_client("восстановление сессии", err).message,
                    });
                    None
                }
                Ok(Ok(None)) => {
                    checks.push(Check {
                        name: "Сессия",
                        ok: false,
                        detail: "сессия не найдена; выполните trihelmctl login".into(),
                    });
                    None
                }
                Ok(Ok(Some(session))) => {
                    checks.push(Check {
                        name: "Сессия",
                        ok: true,
                        detail: format!(
                            "пользователь {}, устройство {}",
                            session.user().username,
                            session.device().name
                        ),
                    });
                    Some(session)
                }
            }
        }
        None => {
            checks.push(Check {
                name: "Сессия",
                ok: false,
                detail: api_error.unwrap_or_else(|| "не удалось создать HTTPS-клиент".into()),
            });
            None
        }
    };

    if let Some(session) = session {
        match tokio::time::timeout(ctx.timeout, RpcClient::connect(session)).await {
            Err(_) => checks.push(Check {
                name: "WebSocket",
                ok: false,
                detail: "таймаут подключения WebSocket".into(),
            }),
            Ok(Err(err)) => checks.push(Check {
                name: "WebSocket",
                ok: false,
                detail: CliError::from_client("подключение WebSocket", err).message,
            }),
            Ok(Ok(rpc)) => {
                let hello: Result<Result<Value, _>, _> =
                    tokio::time::timeout(ctx.timeout, rpc.request("core.hello", Value::Null)).await;
                match hello {
                    Err(_) => checks.push(Check {
                        name: "WebSocket",
                        ok: false,
                        detail: "таймаут core.hello".into(),
                    }),
                    Ok(Err(err)) => checks.push(Check {
                        name: "WebSocket",
                        ok: false,
                        detail: CliError::from_client("core.hello", err).message,
                    }),
                    Ok(Ok(value)) => checks.push(Check {
                        name: "WebSocket",
                        ok: true,
                        detail: format!(
                            "соединение установлено, протокол {}, модулей {}",
                            as_u64(&value, "protocol")
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "?".into()),
                            as_arr(&value, "modules").len()
                        ),
                    }),
                }
                rpc.shutdown().await;
            }
        }
    } else {
        checks.push(Check {
            name: "WebSocket",
            ok: false,
            detail: "нет активной сессии".into(),
        });
    }

    finish_doctor(ctx, &checks)
}

fn finish_doctor(ctx: &CommandContext, checks: &[Check]) -> Result<i32, CliError> {
    let all_ok = checks.iter().all(|c| c.ok);
    if ctx.json {
        let items: Vec<Value> = checks
            .iter()
            .map(|c| json!({"name": c.name, "ok": c.ok, "detail": c.detail}))
            .collect();
        ctx.emit_json(&json!({
            "ok": all_ok,
            "profile": ctx.profile,
            "checks": items,
        }))?;
    } else {
        for check in checks {
            println!(
                "[{}] {}: {}",
                if check.ok { "OK" } else { "ОШИБКА" },
                check.name,
                check.detail
            );
        }
    }
    Ok(if all_ok { 0 } else { 1 })
}
