//! Security screen: flat ruled sections for password, TOTP, devices, pairing and audit.

use rune::{Cx, El, ScrollSpec, col, el, row, text};

use crate::app::{AppState, ConfirmDialog, submit_password_change};
use crate::net::{NetCmd, PendingAction};
use crate::theme::{self, Palette};
use crate::ui::{
    self, BtnKind, NavIcon, button, button_small, button_small_with_icon, format_datetime_ms,
    glyph, h1, h2, input, muted, panel, small,
};

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let mut content = col().w_full().min_w(0.0).gap(16.0);
    content = content.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(12.0)
            .child(h1("Безопасность", p))
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Обновить данные", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("security-refresh")
                    .on_press(|s: &mut AppState| {
                        s.devices_error = None;
                        s.audit_error = None;
                        s.send(NetCmd::RefreshDevices);
                        s.send(NetCmd::RefreshAudit);
                    }),
            ),
    );

    // Password
    let mut pw = panel(p).grow(1.0).min_w(0.0).gap(10.0).padding(18.0);
    pw = pw
        .child(h2("Смена пароля", p))
        .child(muted("После смены пароля все остальные устройства будут отозваны; текущее устройство останется в системе.", p).wrap())
        .child(small("Текущий пароль", p))
        .child(
            input(&s.sec_current_pw, p, false)
                .key("sec-current")
                .label("Текущий пароль")
                .secure()
                .placeholder("Текущий пароль", p.muted)
                .on_edit(|s: &mut AppState| &mut s.sec_current_pw)
                .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| submit_password_change(s)),
        )
        .child(small("Новый пароль (не короче 12 символов)", p))
        .child(
            input(&s.sec_new_pw, p, false)
                .key("sec-new")
                .label("Новый пароль")
                .secure()
                .placeholder("Новый пароль", p.muted)
                .on_edit(|s: &mut AppState| &mut s.sec_new_pw)
                .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| submit_password_change(s)),
        );
    if let Some(err) = &s.sec_error {
        pw = pw.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .child(el().w(2.0).h(22.0).fill(p.danger))
                .child(
                    text(err.clone())
                        .font(theme::font(12.5, 400.0))
                        .color(p.danger)
                        .wrap()
                        .grow(1.0),
                ),
        );
    }
    pw = pw.child(
        row().w_full().justify_end().py(4.0).child(
            button(
                if s.sec_pw_busy {
                    "Смена пароля…"
                } else {
                    "Изменить пароль"
                },
                p,
                BtnKind::Secondary,
            )
            .key("sec-change-pw")
            .on_press(|s: &mut AppState| {
                submit_password_change(s);
            }),
        ),
    );

    // TOTP
    let mut totp = panel(p).grow(1.0).min_w(0.0).gap(10.0).padding(18.0);
    totp = totp
        .child(h2("Двухфакторная аутентификация", p))
        .child(muted("TOTP: 30 секунд, 6 цифр. Для перепривязки введите текущий код, новый секрет покажется один раз.", p).wrap())
        .child(
            row()
                .w_full()
                .items_center()
                .child(small(
                    if s.sec_totp_recovery {
                        "Текущий резервный код"
                    } else {
                        "Текущий код из приложения"
                    },
                    p,
                ))
                .child(el().grow(1.0))
                .child(
                    button_small_with_icon(
                        if s.sec_totp_recovery {
                            "Код из приложения"
                        } else {
                            "Резервный код"
                        },
                        NavIcon::Key,
                        p,
                        BtnKind::Secondary,
                    )
                    .label(if s.sec_totp_recovery {
                        "Использовать код из приложения"
                    } else {
                        "Использовать резервный код"
                    })
                    .on_press(|s: &mut AppState| {
                        s.sec_totp_recovery = !s.sec_totp_recovery;
                        s.sec_totp = rune::TextEdit::new("");
                    }),
                ),
        )
        .child(
            input(&s.sec_totp, p, true)
                .key("sec-totp")
                .label("Текущий код подтверждения")
                .placeholder(
                    if s.sec_totp_recovery {
                        "XXXX-XXXX-XXXX-XXXX"
                    } else {
                        "000000"
                    },
                    p.muted,
                )
                .on_edit(|s: &mut AppState| &mut s.sec_totp),
        );
    if let Some((uri, secret)) = &s.totp_reenroll {
        totp = totp
            .child(
                row()
                    .w_full()
                    .items_start()
                    .gap(12.0)
                    .py(6.0)
                    .child(el().w(2.0).h(70.0).fill(p.warn))
                    .child(
                        col()
                            .grow(1.0)
                            .gap(4.0)
                            .child(
                                text(
                                    "Новый секрет TOTP. Добавьте его в приложение сейчас"
                                        .to_string(),
                                )
                                .font(theme::font(12.5, 550.0))
                                .color(p.warn),
                            )
                            .child(ui::mono(secret.clone(), 12.0, p.text))
                            .child(
                                text(uri.clone())
                                    .font(theme::mono(11.0, 400.0))
                                    .color(p.muted)
                                    .wrap(),
                            ),
                    ),
            )
            .child(row().w_full().justify_end().child(
                button("Секрет сохранён", p, BtnKind::Secondary).on_press(|s: &mut AppState| {
                    s.totp_reenroll = None;
                }),
            ));
    }
    totp = totp.child(row().w_full().justify_end().py(4.0).child(
        button("Перепривязать TOTP", p, BtnKind::Secondary).on_press(|s: &mut AppState| {
            let code = s.sec_totp.text.trim().to_string();
            if code.is_empty() {
                s.toast(
                    crate::net::ToastKind::Error,
                    "Введите текущий код подтверждения",
                );
            } else {
                let method = if s.sec_totp_recovery {
                    trihelm_protocol::MfaMethod::Recovery
                } else {
                    trihelm_protocol::MfaMethod::Totp
                };
                s.send(NetCmd::ReenrollTotp { code, method });
            }
        }),
    ));
    content = content.child(if compact {
        col().w_full().items_start().gap(16.0).child(pw).child(totp)
    } else {
        row().w_full().gap(16.0).items_start().child(pw).child(totp)
    });

    // Devices
    let mut devices = if compact {
        panel(p).w_full().min_w(0.0).gap(0.0).padding(16.0)
    } else {
        panel(p).grow(1.4).min_w(0.0).gap(0.0).padding(18.0)
    };
    devices = devices.child(
        row()
            .w_full()
            .items_center()
            .gap(8.0)
            .py(4.0)
            .child(h2("Доверенные устройства", p))
            .child(
                text(format!("{}", s.devices.len()))
                    .font(theme::mono(11.5, 400.0))
                    .color(p.muted),
            ),
    );
    if let Some(err) = &s.devices_error {
        devices = devices.child(
            row()
                .key("devices-error")
                .w_full()
                .items_start()
                .gap(10.0)
                .py(8.0)
                .child(el().w(2.0).h(32.0).fill(p.danger))
                .child(
                    col()
                        .grow(1.0)
                        .gap(6.0)
                        .child(
                            text(format!("Не удалось загрузить устройства: {err}"))
                                .font(theme::font(12.5, 400.0))
                                .color(p.danger)
                                .wrap(),
                        )
                        .child(
                            button_small("Повторить", p, BtnKind::Secondary)
                                .key("devices-retry")
                                .on_press(|s: &mut AppState| {
                                    s.devices_error = None;
                                    s.send(NetCmd::RefreshDevices);
                                }),
                        ),
                ),
        );
    }
    if !s.devices_loaded && s.devices_error.is_none() {
        devices = devices.child(muted("Загружаем устройства…", p).py(8.0));
    } else if s.devices.is_empty() && s.devices_error.is_none() {
        devices = devices.child(muted("Доверенных устройств нет.", p).py(8.0));
    }
    for d in &s.devices {
        let id = d.id.clone();
        let mut r = row()
            .w_full()
            .min_w(0.0)
            .items_center()
            .flex_wrap()
            .gap(10.0)
            .py(10.0)
            .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
            .child(
                col()
                    .grow(1.0)
                    .min_w(if compact { 180.0 } else { 0.0 })
                    .gap(2.0)
                    .child(
                        text(d.name.clone())
                            .font(theme::font(13.0, 500.0))
                            .color(p.text),
                    )
                    .child(
                        small(
                            format!(
                                "Последняя активность: {}",
                                format_datetime_ms(d.last_seen_at as i64)
                            ),
                            p,
                        )
                        .wrap(),
                    ),
            );
        if d.current {
            r = r.child(
                text("это устройство".to_string())
                    .font(theme::mono(11.0, 400.0))
                    .color(p.muted),
            );
        } else {
            let name = d.name.clone();
            r = r.child(
                button_small_with_icon("Отозвать", NavIcon::Power, p, BtnKind::DangerOutline)
                    .key(format!("revoke-{}", d.id))
                    .on_press(move |s: &mut AppState| {
                        s.confirm = Some(ConfirmDialog {
                            title: format!("Отозвать устройство «{name}»?"),
                            message: "Сессии и терминалы этого устройства закроются. Вернуться в панель можно будет только после нового входа или сопряжения.".into(),
                            confirm_label: "Отозвать".into(),
                            action: PendingAction::RevokeDevice {
                                id: id.clone(),
                                name: name.clone(),
                            },
                            danger: true,
                        });
                    }),
            );
        }
        devices = devices.child(r);
    }

    // Pairing + recovery
    let mut access = if compact {
        panel(p).w_full().min_w(0.0).gap(10.0).padding(16.0)
    } else {
        panel(p).grow(1.0).min_w(0.0).gap(10.0).padding(18.0)
    };
    access = access
        .child(h2("Сопряжение нового устройства", p))
        .child(muted("Создайте одноразовый код (действует 5 минут) и введите его на новом устройстве. Для создания кода может потребоваться подтверждение TOTP.", p).wrap());
    if let Some((code, expires)) = &s.pair_code {
        let left = (*expires as f64 - (s.now - s.pair_code_at)).max(0.0) as u64;
        access = access.child(
            row()
                .w_full()
                .items_start()
                .gap(12.0)
                .py(6.0)
                .child(
                    el().w(2.0)
                        .h(42.0)
                        .fill(if left > 0 { p.accent } else { p.muted }),
                )
                .child(
                    col()
                        .gap(3.0)
                        .child(
                            text(if left > 0 {
                                code.clone()
                            } else {
                                "Код истёк".to_string()
                            })
                            .font(theme::mono(18.0, 500.0))
                            .color(if left > 0 {
                                p.accent
                            } else {
                                p.muted
                            }),
                        )
                        .child(small(
                            if left > 0 {
                                format!("Действует ещё {left} с, используется один раз")
                            } else {
                                "Создайте новый код".to_string()
                            },
                            p,
                        )),
                ),
        );
    }
    access = access.child(
        row().w_full().justify_end().child(
            button("Создать код сопряжения", p, BtnKind::Primary)
                .key("pair-start")
                .on_press(|s: &mut AppState| {
                    s.send(NetCmd::PairStart);
                }),
        ),
    );
    access = access
        .child(ui::row_divider(p))
        .child(h2("Резервные коды", p));
    if let Some(codes) = &s.recovery_codes {
        access = access.child(
            row()
                .w_full()
                .items_start()
                .gap(12.0)
                .py(6.0)
                .child(el().w(2.0).h(86.0).fill(p.warn))
                .child(
                    col()
                        .grow(1.0)
                        .gap(4.0)
                        .child(
                            text("Сохраните коды: они показываются один раз".to_string())
                                .font(theme::font(12.5, 500.0))
                                .color(p.warn),
                        )
                        .child(
                            text(codes.join("\n"))
                                .font(theme::mono(11.5, 500.0))
                                .color(p.text)
                                .wrap(),
                        ),
                ),
        );
        access = access.child(button("Я сохранил коды", p, BtnKind::Secondary).on_press(
            |s: &mut AppState| {
                s.recovery_codes = None;
            },
        ));
    } else {
        access = access.child(muted("Резервные коды используются вместо TOTP, если телефон недоступен. Каждый код одноразовый.", p).wrap());
        access = access.child(
            row().w_full().justify_end().child(
                button("Перегенерировать резервные коды", p, BtnKind::Secondary)
                    .key("recovery-regen")
                    .on_press(|s: &mut AppState| {
                        s.send(NetCmd::RegenerateRecovery);
                    }),
            ),
        );
    }
    content = content.child(if compact {
        col()
            .w_full()
            .items_start()
            .gap(16.0)
            .child(devices)
            .child(access)
    } else {
        row()
            .w_full()
            .items_start()
            .gap(16.0)
            .child(devices)
            .child(access)
    });

    // Audit log
    let mut audit = panel(p).key("audit-log").w_full().gap(0.0).padding(18.0);
    audit = audit.child(
        row()
            .w_full()
            .items_center()
            .gap(8.0)
            .py(4.0)
            .child(h2("Журнал аудита", p))
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("audit-refresh")
                    .on_press(|s: &mut AppState| {
                        s.audit_error = None;
                        s.send(NetCmd::RefreshAudit);
                    }),
            ),
    );
    if let Some(err) = &s.audit_error {
        audit = audit.child(
            row()
                .key("audit-error")
                .w_full()
                .items_start()
                .gap(10.0)
                .py(8.0)
                .child(el().w(2.0).h(32.0).fill(p.danger))
                .child(
                    col()
                        .grow(1.0)
                        .gap(6.0)
                        .child(
                            text(format!("Не удалось загрузить журнал аудита: {err}"))
                                .font(theme::font(12.5, 400.0))
                                .color(p.danger)
                                .wrap(),
                        )
                        .child(
                            button_small("Повторить", p, BtnKind::Secondary)
                                .key("audit-retry")
                                .on_press(|s: &mut AppState| {
                                    s.audit_error = None;
                                    s.send(NetCmd::RefreshAudit);
                                }),
                        ),
                ),
        );
    }
    if !s.audit_loaded && s.audit_error.is_none() {
        audit = audit.child(muted("Загружаем журнал…", p).py(8.0));
    } else if s.audit.is_empty() && s.audit_error.is_none() {
        audit = audit.child(muted("Событий пока нет.", p).py(8.0));
    }
    for ev in s.audit.iter().take(40) {
        let method = ev.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let actor = ev.get("actor").and_then(|v| v.as_str()).unwrap_or("admin");
        let result = ev.get("result").and_then(|v| v.as_str()).unwrap_or("ok");
        let ts = ev.get("ts_ms").and_then(|v| v.as_i64()).unwrap_or(0);
        let ok = result == "ok";
        let title = ui::audit_title(method);
        let mut label = col().grow(1.0).gap(1.0).child(
            text(title.clone())
                .font(theme::font(12.5, 400.0))
                .color(p.text)
                .truncate(),
        );
        if title != method {
            label = label.child(
                text(method.to_string())
                    .font(theme::mono(10.5, 400.0))
                    .color(p.muted)
                    .truncate(),
            );
        }
        if compact {
            let mut details = row().w_full().items_center().gap(8.0);
            details = details
                .child(
                    text(actor.to_string())
                        .font(theme::font(11.5, 400.0))
                        .color(p.muted),
                )
                .child(
                    text(format_datetime_ms(ts))
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted),
                );
            if !ok {
                details = details.child(
                    text("ошибка".to_string())
                        .font(theme::font(11.5, 500.0))
                        .color(p.danger),
                );
            }
            audit = audit.child(
                row()
                    .w_full()
                    .items_start()
                    .gap(8.0)
                    .py(8.0)
                    .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                    .child(if ok {
                        el()
                    } else {
                        glyph(NavIcon::Warning, p.danger, 14.0)
                    })
                    .child(
                        col()
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(3.0)
                            .child(label)
                            .child(details),
                    ),
            );
        } else {
            audit = audit.child(
                row()
                    .w_full()
                    .items_center()
                    .gap(10.0)
                    .py(8.0)
                    .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                    .child(if ok {
                        el()
                    } else {
                        glyph(NavIcon::Warning, p.danger, 14.0)
                    })
                    .child(label)
                    .child(
                        text(actor.to_string())
                            .font(theme::font(11.5, 400.0))
                            .color(p.muted)
                            .w(64.0),
                    )
                    .child(
                        text(format_datetime_ms(ts))
                            .font(theme::mono(11.0, 400.0))
                            .color(p.muted),
                    )
                    .child(
                        text(if ok { "" } else { "ошибка" }.to_string())
                            .font(theme::font(11.5, 500.0))
                            .color(p.danger)
                            .w(58.0),
                    ),
            );
        }
    }
    content = content.child(audit);
    col()
        .key("security-scroll")
        .w_full()
        .h_full()
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::Runtime;

    fn app_view(s: &AppState, cx: &mut Cx<AppState>) -> El {
        view(s, cx, &theme::base_light())
    }

    #[test]
    fn device_and_audit_errors_render_with_retry() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.devices_loaded = true;
        s.devices_error = Some("agent недоступен".into());
        s.audit_loaded = true;
        s.audit_error = Some("audit недоступен".into());
        let mut rt = Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("devices-error").is_some());
        assert!(rt.find("devices-retry").is_some());
        assert!(rt.find("audit-error").is_some());
        assert!(rt.find("audit-retry").is_some());
        let (x, y) = rt.find("devices-retry").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::RefreshDevices));
        assert!(rt.state.devices_error.is_none());
        let (x, y) = rt.find("audit-retry").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::RefreshAudit));
        assert!(rt.state.audit_error.is_none());
    }
}
