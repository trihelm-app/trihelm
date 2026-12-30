//! Settings screen: server/session details, updates and about. Global shell controls
//! (connection health, theme, commands, logout) live in the sidebar.

use rune::{Cx, El, ScrollSpec, col, el, row, text};

use crate::app::{AppState, ConfirmDialog};
use crate::net::{NetCmd, PendingAction};
use crate::theme::{self, Palette};
use crate::ui::{
    self, BtnKind, NavIcon, button, button_small, button_small_with_icon, format_bytes,
    format_datetime_ms, h1, h2, input, muted, panel, segment, segmented, small,
};

fn tunnel_panel(s: &AppState, p: &Palette) -> Option<El> {
    let can_tunnel = s
        .user
        .as_ref()
        .is_some_and(|u| matches!(u.role.as_str(), "owner" | "admin"));
    if !can_tunnel {
        return None;
    }
    let mut card = panel(p).grow(1.0).min_w(0.0).gap(8.0).padding(18.0);
    card = card
        .child(h2("Удалённый доступ (OpenTunnel)", p))
        .child(
            muted(
                "Встроенный клиент anomalyco/opentunnel: агент сам открывает исходящий туннель к loopback-слушателю Trihelm, без входящих портов и проброса NAT. Публичный URL — не аутентификация: вход по паролю/TOTP остаётся обязательным.",
                p,
            )
            .wrap(),
        );
    if let Some(err) = &s.tunnel_error {
        card = card.child(
            text(format!("Ошибка: {err}"))
                .font(theme::font(11.5, 400.0))
                .color(p.danger)
                .wrap(),
        );
    }
    if !s.tunnel_loaded && !s.tunnel_busy {
        card = card.child(muted("Загружаем состояние…", p));
    }
    if let Some(st) = &s.tunnel_status {
        let (phase_text, phase_color) = match st.phase.as_str() {
            "connected" => ("подключён", p.ok),
            "connecting" => ("подключение…", p.text),
            "reconnecting" => ("переподключение…", p.text),
            "error" => ("ошибка", p.danger),
            _ => ("выключен", p.muted),
        };
        card = card.child(
            row()
                .w_full()
                .items_center()
                .gap(8.0)
                .child(small("Состояние", p))
                .child(
                    text(phase_text.to_string())
                        .font(theme::font(12.5, 550.0))
                        .color(phase_color),
                ),
        );
        if let Some(url) = &st.url {
            card = card.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .gap(4.0)
                    .padding(12.0)
                    .fill(p.surface_alt)
                    .border(1.0, p.border_strong)
                    .radius(12.0)
                    .continuous_corners()
                    .child(small("Публичный URL", p))
                    .child(
                        text(url.clone())
                            .font(theme::mono(11.5, 400.0))
                            .color(p.text)
                            .wrap_anywhere(),
                    )
                    .child(
                        small(
                            "Откройте в браузере: TLS терминируется локально, сертификат публичный.",
                            p,
                        )
                        .wrap(),
                    ),
            );
        }
        if let Some(target) = &st.target {
            card = card.child(small(format!("Loopback-цель: {target}"), p));
        }
        if let Some(at) = st.connected_at {
            card = card.child(small(
                format!(
                    "Подключён: {}",
                    format_datetime_ms(at.min(i64::MAX as u64) as i64)
                ),
                p,
            ));
        }
        if let Some(err) = &st.last_error {
            card = card.child(
                text(format!("Ошибка туннеля: {err}"))
                    .font(theme::font(11.5, 400.0))
                    .color(p.danger)
                    .wrap(),
            );
        }
    }
    let active = s
        .tunnel_status
        .as_ref()
        .is_some_and(|st| st.enabled || st.phase != "disabled");
    let is_error = s
        .tunnel_status
        .as_ref()
        .is_some_and(|st| st.phase == "error");
    let toggle = if active {
        button_small(
            if s.tunnel_busy {
                "Отключение…"
            } else {
                "Отключить доступ"
            },
            p,
            BtnKind::DangerOutline,
        )
        .key("tunnel-disable")
        .disabled(s.tunnel_busy)
        .on_press(|s: &mut AppState| {
            if !s.tunnel_busy && s.confirm.is_none() && s.step_up.is_none() {
                s.request_tunnel_disable();
            }
        })
    } else {
        button_small(
            if s.tunnel_busy {
                "Включение…"
            } else {
                "Включить доступ"
            },
            p,
            BtnKind::Primary,
        )
        .key("tunnel-enable")
        .disabled(s.tunnel_busy)
        .on_press(|s: &mut AppState| {
            if !s.tunnel_busy && s.confirm.is_none() && s.step_up.is_none() {
                s.request_tunnel_enable();
            }
        })
    };
    let mut actions = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(8.0)
        .py(4.0)
        .child(toggle);
    if is_error {
        actions = actions.child(
            button_small("Повторить", p, BtnKind::Secondary)
                .key("tunnel-retry")
                .disabled(s.tunnel_busy)
                .on_press(|s: &mut AppState| {
                    if !s.tunnel_busy && s.confirm.is_none() && s.step_up.is_none() {
                        s.request_tunnel_enable();
                    }
                }),
        );
    }
    actions = actions.child(
        button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
            .key("tunnel-refresh")
            .on_press(|s: &mut AppState| s.refresh_tunnel()),
    );
    Some(card.child(actions))
}

fn backups_panel(s: &AppState, p: &Palette) -> Option<El> {
    let can = s
        .user
        .as_ref()
        .is_some_and(|u| matches!(u.role.as_str(), "owner" | "admin"));
    if !can {
        return None;
    }
    let mut card = panel(p).grow(1.0).min_w(0.0).gap(8.0).padding(18.0);
    card = card
        .child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(8.0)
                .child(h2("Резервные копии", p))
                .child(el().grow(1.0))
                .child(
                    button_small(
                        if s.backups_busy {
                            "Выполняется…"
                        } else {
                            "Создать копию"
                        },
                        p,
                        BtnKind::Primary,
                    )
                    .key("backup-create")
                    .disabled(s.backups_busy)
                    .on_press(|s: &mut AppState| {
                        if !s.backups_busy && s.confirm.is_none() && s.step_up.is_none() {
                            s.request_backup_create();
                        }
                    }),
                )
                .child(
                    button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                        .key("backups-refresh")
                        .on_press(|s: &mut AppState| {
                            if !s.backups_loading && !s.backups_busy {
                                s.request_backups();
                            }
                        }),
                ),
        )
        .child(
            muted(
                "Архив содержит снимок БД, master.key и TLS-ключи — храните его как секрет. Создание, скачивание и восстановление требуют подтверждения TOTP; восстановление применяется после перезапуска агента, текущее состояние сохраняется в pre-restore.",
                p,
            )
            .wrap(),
        );
    if s.backups_loading && !s.backups_loaded {
        card = card.child(muted("Загружаем резервные копии…", p));
    } else if let Some(err) = &s.backups_error {
        card = card.child(muted(format!("Ошибка списка копий: {err}"), p).wrap());
    } else if let Some(list) = &s.backups {
        if let Some(pending) = &list.pending_restore {
            card = card.child(
                text(format!(
                    "Ожидает применения после рестарта агента: {} (файлов: {})",
                    pending.backup_id,
                    pending.entries.len()
                ))
                .font(theme::font(11.5, 500.0))
                .color(p.danger)
                .wrap(),
            );
        }
        if list.backups.is_empty() {
            card = card.child(muted("Резервных копий пока нет.", p));
        }
        for b in &list.backups {
            let id = b.id.clone();
            let verify_id = b.id.clone();
            card = card.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .gap(2.0)
                    .py(4.0)
                    .child(
                        row()
                            .w_full()
                            .items_center()
                            .flex_wrap()
                            .gap(6.0)
                            .child(
                                text(b.id.clone())
                                    .font(theme::mono(11.0, 500.0))
                                    .color(p.text)
                                    .wrap_anywhere()
                                    .grow(1.0),
                            )
                            .child(
                                button_small("Проверить", p, BtnKind::Secondary)
                                    .key(format!("backup-verify-{}", b.id))
                                    .disabled(s.backups_busy)
                                    .on_press(move |s: &mut AppState| {
                                        if !s.backups_busy {
                                            s.request_backup_verify(&verify_id);
                                        }
                                    }),
                            )
                            .child(
                                button_small("Восстановить", p, BtnKind::DangerOutline)
                                    .key(format!("backup-restore-{}", b.id))
                                    .disabled(s.backups_busy)
                                    .on_press(move |s: &mut AppState| {
                                        if !s.backups_busy
                                            && s.confirm.is_none()
                                            && s.step_up.is_none()
                                        {
                                            s.request_backup_restore(&id);
                                        }
                                    }),
                            ),
                    )
                    .child(
                        small(
                            format!(
                                "{} · {} · файлов: {}",
                                format_datetime_ms(b.created_at_ms.min(i64::MAX as u64) as i64),
                                format_bytes(b.size_bytes),
                                b.entries.len()
                            ),
                            p,
                        )
                        .wrap(),
                    ),
            );
        }
    }
    if let Some(notice) = &s.backup_notice {
        card = card.child(
            text(notice.clone())
                .font(theme::font(11.5, 400.0))
                .color(p.muted)
                .wrap(),
        );
    }
    Some(card)
}

#[cfg(not(target_arch = "wasm32"))]
fn profiles_panel(s: &AppState, p: &Palette) -> Option<El> {
    s.user.as_ref()?;
    let mut card = panel(p).grow(1.0).min_w(0.0).gap(8.0).padding(18.0);
    card = card.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(8.0)
            .child(h2("Профили серверов", p))
            .child(el().grow(1.0))
            .child(
                button_small(
                    if s.profile_add_open {
                        "Скрыть форму"
                    } else {
                        "Добавить сервер"
                    },
                    p,
                    BtnKind::Secondary,
                )
                .key("profile-add-toggle")
                .disabled(s.busy)
                .on_press(|s: &mut AppState| {
                    if !s.busy {
                        s.toggle_profile_add();
                    }
                }),
            ),
    );
    card = card.child(
        muted(
            "Профили хранятся на этом устройстве. Переключение закрывает текущее подключение локально и не отзывает устройство на сервере; сохранённый вход для каждого профиля остаётся. Если сессии ещё нет, откроется экран входа.",
            p,
        )
        .wrap(),
    );
    if let Some(err) = &s.profile_error {
        card = card.child(
            text(err.clone())
                .font(theme::font(11.5, 400.0))
                .color(p.danger)
                .wrap(),
        );
    }
    if s.server_profiles.is_empty() {
        card = card.child(muted(
            "Профилей пока нет — текущий сервер сохранится после входа.",
            p,
        ));
    }
    for prof in &s.server_profiles {
        let active = prof.id == s.active_profile_id;
        let switch_id = prof.id.clone();
        let delete_id = prof.id.clone();
        let mut title_row = row().items_center().gap(6.0).child(
            text(prof.name.clone())
                .font(theme::font(12.5, 550.0))
                .color(p.text),
        );
        if active {
            title_row = title_row.child(small("текущий", p));
        }
        let mut line = row()
            .w_full()
            .min_w(0.0)
            .items_center()
            .flex_wrap()
            .gap(8.0)
            .py(5.0)
            .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(1.0)
                    .child(title_row)
                    .child(small(prof.base_url.clone(), p).wrap_anywhere()),
            );
        if !active {
            line = line
                .child(
                    button_small("Переключиться", p, BtnKind::Primary)
                        .key(format!("profile-switch-{}", prof.id))
                        .disabled(s.busy)
                        .on_press(move |s: &mut AppState| {
                            if !s.busy {
                                s.switch_profile(&switch_id);
                            }
                        }),
                )
                .child(
                    button_small("Удалить", p, BtnKind::DangerOutline)
                        .key(format!("profile-delete-{}", prof.id))
                        .disabled(s.busy)
                        .on_press(move |s: &mut AppState| {
                            if !s.busy && s.confirm.is_none() && s.step_up.is_none() {
                                s.request_delete_server_profile(&delete_id);
                            }
                        }),
                );
        }
        card = card.child(line);
    }
    if s.profile_add_open {
        card = card
            .child(el().h(2.0))
            .child(
                input(&s.profile_new_name, p, false)
                    .key("profile-new-name")
                    .label("Название")
                    .placeholder("Дом, работа, VPS", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.profile_new_name)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.profile_new_error = None;
                    }),
            )
            .child(
                input(&s.profile_new_url, p, true)
                    .key("profile-new-url")
                    .label("Адрес сервера")
                    .placeholder("192.0.2.10:9443", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.profile_new_url)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.profile_new_error = None;
                    }),
            )
            .child(
                input(&s.profile_new_pin, p, true)
                    .key("profile-new-pin")
                    .label("Отпечаток SHA-256")
                    .placeholder("64 шестнадцатеричных символа", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.profile_new_pin)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.profile_new_error = None;
                    })
                    .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.add_profile_and_switch();
                    }),
            );
        if let Some(err) = &s.profile_new_error {
            card = card.child(
                text(err.clone())
                    .font(theme::font(11.5, 400.0))
                    .color(p.danger)
                    .wrap(),
            );
        }
        card = card.child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(8.0)
                .py(4.0)
                .child(
                    button_small(
                        if s.busy {
                            "Подключение…"
                        } else {
                            "Сохранить и подключиться"
                        },
                        p,
                        BtnKind::Primary,
                    )
                    .key("profile-save")
                    .disabled(s.busy)
                    .on_press(|s: &mut AppState| {
                        if !s.busy {
                            s.add_profile_and_switch();
                        }
                    }),
                )
                .child(
                    button_small("Отмена", p, BtnKind::Secondary)
                        .key("profile-cancel")
                        .disabled(s.busy)
                        .on_press(|s: &mut AppState| s.cancel_profile_add()),
                ),
        );
    }
    Some(card)
}

#[cfg(target_arch = "wasm32")]
fn profiles_panel(_s: &AppState, _p: &Palette) -> Option<El> {
    None
}

fn plugins_panel(s: &AppState, p: &Palette) -> El {
    let mut card = panel(p).grow(1.0).min_w(0.0).gap(8.0).padding(18.0);
    card = card
        .child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(8.0)
                .child(h2("Плагины", p))
                .child(el().grow(1.0))
                .child(
                    button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                        .key("plugins-refresh")
                        .on_press(|s: &mut AppState| {
                            if !s.plugins_loading && !s.plugin_busy {
                                s.request_plugins();
                            }
                        }),
                ),
        )
        .child(
            muted(
                "Внешние исполняемые плагины из data_dir/plugins: JSON-RPC по stdio, запуск от пользователя агента без root и с минимальным окружением. Read-only методы доступны на чтение; мутирующие требуют plugins.control и подтверждения TOTP.",
                p,
            )
            .wrap(),
        );
    if s.plugins_loading && !s.plugins_loaded {
        card = card.child(muted("Загружаем плагины…", p));
    } else if let Some(err) = &s.plugins_error {
        card = card.child(muted(format!("Не удалось получить список: {err}"), p).wrap());
    } else if let Some(list) = &s.plugins {
        for warning in &list.warnings {
            card = card.child(
                text(format!("Предупреждение: {warning}"))
                    .font(theme::font(11.5, 400.0))
                    .color(p.warn)
                    .wrap(),
            );
        }
        if list.plugins.is_empty() {
            card = card.child(
                muted(
                    "Плагины не установлены. Добавьте каталог с plugin.json и исполняемым файлом в data_dir/plugins (см. docs/PLUGINS.md).",
                    p,
                )
                .wrap(),
            );
        }
        for plugin in &list.plugins {
            let mut block = col()
                .w_full()
                .min_w(0.0)
                .gap(3.0)
                .py(5.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .items_center()
                        .flex_wrap()
                        .gap(6.0)
                        .child(
                            text(plugin.name.clone())
                                .font(theme::font(12.5, 550.0))
                                .color(p.text),
                        )
                        .child(
                            text(format!("{} · {}", plugin.id, plugin.version))
                                .font(theme::mono(10.5, 400.0))
                                .color(p.muted),
                        ),
                );
            if !plugin.description.is_empty() {
                block = block.child(small(plugin.description.clone(), p).wrap());
            }
            let mut methods = row().w_full().items_center().flex_wrap().gap(6.0);
            for method in &plugin.methods {
                let plugin_id = plugin.id.clone();
                let method_name = method.name.clone();
                let selected = s
                    .plugin_selected
                    .as_ref()
                    .is_some_and(|(pid, mname)| pid == &plugin_id && mname == &method_name);
                let method_label = format!(
                    "{} · {}",
                    method.name,
                    if method.read_only {
                        "read-only"
                    } else {
                        "mutating"
                    }
                );
                methods = methods.child(
                    button_small(
                        &method_label,
                        p,
                        if selected {
                            BtnKind::Primary
                        } else {
                            BtnKind::Secondary
                        },
                    )
                    .key(format!("plugin-method-{}-{}", plugin.id, method.name))
                    .on_press(move |s: &mut AppState| {
                        s.select_plugin_method(&plugin_id, &method_name);
                    }),
                );
            }
            block = block.child(methods);
            card = card.child(block);
        }
    }
    if let Some((plugin, method)) = &s.plugin_selected {
        let mut call = col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .padding(12.0)
            .fill(p.surface_alt)
            .border(1.0, p.border_strong)
            .radius(12.0)
            .continuous_corners()
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(8.0)
                    .child(
                        text(format!("Вызов {plugin}.{method}"))
                            .font(theme::mono(11.5, 500.0))
                            .color(p.text),
                    )
                    .child(el().grow(1.0))
                    .child(
                        button_small("Скрыть", p, BtnKind::Secondary)
                            .key("plugin-cancel")
                            .disabled(s.plugin_busy)
                            .on_press(|s: &mut AppState| s.cancel_plugin_call()),
                    ),
            )
            .child(
                input(&s.plugin_params, p, true)
                    .key("plugin-params")
                    .label("JSON-параметры")
                    .placeholder("{}", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.plugin_params)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.plugin_call_error = None;
                    })
                    .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| s.call_plugin_method()),
            );
        if let Some(err) = &s.plugin_call_error {
            call = call.child(
                text(err.clone())
                    .font(theme::font(11.5, 400.0))
                    .color(p.danger)
                    .wrap(),
            );
        }
        call = call.child(
            row().w_full().items_center().gap(8.0).py(2.0).child(
                button_small(
                    if s.plugin_busy {
                        "Выполнение…"
                    } else {
                        "Выполнить"
                    },
                    p,
                    BtnKind::Primary,
                )
                .key("plugin-invoke")
                .disabled(s.plugin_busy)
                .on_press(|s: &mut AppState| s.call_plugin_method()),
            ),
        );
        card = card.child(call);
    }
    if let Some(result) = &s.plugin_result {
        card = card.child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .padding(12.0)
                .fill(p.surface_alt)
                .border(1.0, p.border)
                .radius(12.0)
                .continuous_corners()
                .child(small("Ответ плагина", p))
                .child(
                    text(result.clone())
                        .font(theme::mono(10.5, 400.0))
                        .color(p.text)
                        .wrap_anywhere(),
                ),
        );
    }
    card
}

fn proxy_panel(s: &AppState, p: &Palette) -> El {
    let can_edit = s
        .user
        .as_ref()
        .is_some_and(|u| matches!(u.role.as_str(), "owner" | "admin"));
    let mut card = panel(p).grow(1.0).min_w(0.0).gap(8.0).padding(18.0);
    let running = s.proxy_status.as_ref().is_some_and(|st| st.running);
    card = card.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(8.0)
            .child(h2("Reverse proxy и ACME", p))
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("proxy-refresh")
                    .on_press(|s: &mut AppState| {
                        if !s.proxy_loading && !s.proxy_busy {
                            s.request_proxy_status();
                        }
                    }),
            ),
    )
    .child(
        muted(
            "Встроенный TLS reverse proxy: маршруты domain → http://upstream с SNI-сертификатами. ACME HTTP-01 выпускает сертификаты Let's Encrypt; для портов 80/443 нужны права привязки или перенаправление. Веб-сокеты через upstream пока не проксируются.",
            p,
        )
        .wrap(),
    );
    if let Some(notice) = &s.proxy_notice {
        card = card.child(small(notice.clone(), p).wrap());
    }
    if let Some(err) = &s.proxy_error {
        card = card.child(
            text(err.clone())
                .font(theme::font(11.5, 400.0))
                .color(p.danger)
                .wrap(),
        );
    }
    if s.proxy_loading && !s.proxy_loaded {
        card = card.child(muted("Загружаем состояние…", p));
    } else if let Some(st) = &s.proxy_status {
        let mut line = format!(
            "{} · https {} · http {}",
            if st.running {
                "запущен"
            } else {
                "остановлен"
            },
            st.https_addr.as_deref().unwrap_or(&st.https_bind),
            st.http_addr.as_deref().unwrap_or(&st.http_bind)
        );
        if !st.acme_email_configured {
            line.push_str(" · ACME email не задан ([proxy] acme_email)");
        }
        if let Some(err) = &st.last_error {
            line.push_str(&format!(" · ошибка: {err}"));
        }
        card = card.child(small(line, p).wrap());
        if can_edit {
            let (label, key) = if st.running {
                ("Выключить", "proxy-toggle")
            } else {
                ("Включить", "proxy-toggle")
            };
            card = card.child(
                row().w_full().items_center().gap(8.0).child(
                    button_small(label, p, BtnKind::Secondary)
                        .key(key)
                        .disabled(s.proxy_busy)
                        .on_press(move |s: &mut AppState| {
                            if s.confirm.is_none() && s.step_up.is_none() {
                                if running {
                                    s.request_proxy_disable();
                                } else {
                                    s.request_proxy_enable();
                                }
                            }
                        }),
                ),
            );
        }
        if st.routes.is_empty() {
            card = card.child(muted("Маршрутов нет.", p));
        }
        for route in &st.routes {
            let domain_issue = route.domain.clone();
            let domain_delete = route.domain.clone();
            let mut row_el = row()
                .w_full()
                .min_w(0.0)
                .items_center()
                .flex_wrap()
                .gap(8.0)
                .py(4.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                .child(
                    col().grow(1.0).min_w(0.0).gap(1.0).child(
                        text(route.domain.clone())
                            .font(theme::mono(11.5, 500.0))
                            .color(p.text)
                            .wrap_anywhere(),
                    ),
                )
                .child(small(route.upstream.clone(), p).wrap())
                .child(small(
                    format!(
                        "{} · {}",
                        route.tls_mode,
                        if route.certificate {
                            "сертификат есть"
                        } else {
                            "сертификата нет"
                        }
                    ),
                    p,
                ));
            if can_edit {
                if route.tls_mode == "acme" {
                    row_el = row_el.child(
                        button_small(
                            if route.certificate {
                                "Перевыпустить"
                            } else {
                                "Сертификат"
                            },
                            p,
                            BtnKind::Primary,
                        )
                        .key(format!("proxy-issue-{}", route.domain))
                        .disabled(s.proxy_busy)
                        .on_press(move |s: &mut AppState| {
                            if s.confirm.is_none() && s.step_up.is_none() {
                                s.request_proxy_issue(&domain_issue);
                            }
                        }),
                    );
                }
                row_el = row_el.child(
                    button_small("Удалить", p, BtnKind::DangerOutline)
                        .key(format!("proxy-delete-{}", route.domain))
                        .disabled(s.proxy_busy)
                        .on_press(move |s: &mut AppState| {
                            if s.confirm.is_none() && s.step_up.is_none() {
                                s.request_proxy_route_delete(&domain_delete);
                            }
                        }),
                );
            }
            card = card.child(row_el);
        }
    }
    if can_edit {
        card = card
            .child(el().h(2.0))
            .child(
                input(&s.proxy_domain, p, true)
                    .key("proxy-domain")
                    .label("Домен")
                    .placeholder("app.example.com", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.proxy_domain)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.proxy_form_error = None;
                    }),
            )
            .child(
                input(&s.proxy_upstream, p, true)
                    .key("proxy-upstream")
                    .label("Upstream")
                    .placeholder("http://127.0.0.1:8080", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.proxy_upstream)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.proxy_form_error = None;
                    })
                    .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| s.submit_proxy_route()),
            )
            .child(
                segmented(p)
                    .self_start()
                    .child(
                        segment("proxy-tls", "ACME", s.proxy_tls_mode == "acme", p)
                            .key("proxy-tls-acme")
                            .on_press(|s: &mut AppState| s.proxy_tls_mode = "acme".into()),
                    )
                    .child(
                        segment(
                            "proxy-tls",
                            "Self-signed",
                            s.proxy_tls_mode == "self_signed",
                            p,
                        )
                        .key("proxy-tls-self")
                        .on_press(|s: &mut AppState| s.proxy_tls_mode = "self_signed".into()),
                    ),
            );
        if let Some(err) = &s.proxy_form_error {
            card = card.child(
                text(err.clone())
                    .font(theme::font(11.5, 400.0))
                    .color(p.danger)
                    .wrap(),
            );
        }
        card = card.child(
            row().w_full().items_center().gap(8.0).py(2.0).child(
                button_small(
                    if s.proxy_busy {
                        "Выполняется…"
                    } else {
                        "Добавить маршрут"
                    },
                    p,
                    BtnKind::Secondary,
                )
                .key("proxy-route-set")
                .disabled(s.proxy_busy)
                .on_press(|s: &mut AppState| {
                    if !s.proxy_busy && s.confirm.is_none() && s.step_up.is_none() {
                        s.submit_proxy_route();
                    }
                }),
            ),
        );
    }
    card
}

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let content = col()
        .w_full()
        .min_w(0.0)
        .gap(14.0)
        .child(h1("Настройки", p));

    let base = if s.base_url.text.trim().is_empty() {
        "—".to_string()
    } else {
        s.base_url.text.clone()
    };
    let user = s
        .user
        .as_ref()
        .map(|u| {
            format!(
                "{} · {}",
                u.username,
                if u.role == "owner" {
                    "владелец"
                } else {
                    u.role.as_str()
                }
            )
        })
        .unwrap_or_else(|| "—".into());
    let device = s
        .device
        .as_ref()
        .map(|d| format!("{} ({})", d.name, d.id.chars().take(8).collect::<String>()))
        .unwrap_or_else(|| "—".into());
    #[cfg(not(target_arch = "wasm32"))]
    let pin_chars: Vec<char> = s.pin.text.chars().collect();
    #[cfg(not(target_arch = "wasm32"))]
    let pin_short = if pin_chars.is_empty() {
        "—".to_string()
    } else if pin_chars.len() > 24 {
        let head: String = pin_chars.iter().take(16).collect();
        let tail: String = pin_chars.iter().skip(pin_chars.len() - 8).collect();
        format!("{head}…{tail}")
    } else {
        s.pin.text.clone()
    };
    let mut conn = panel(p).grow(1.0).min_w(0.0).gap(2.0).padding(18.0);
    conn = conn
        .child(h2("Сервер и сессия", p))
        .child(muted("Параметры текущего подключения, устройства и агента.", p).wrap())
        .child(el().h(4.0))
        .child(ui::kv("Сервер", &base, p));
    #[cfg(not(target_arch = "wasm32"))]
    {
        conn = conn.child(ui::kv("Профиль", &s.active_profile_name(), p));
        conn = conn.child(ui::kv("Отпечаток сертификата", &pin_short, p));
    }
    #[cfg(target_arch = "wasm32")]
    {
        conn = conn.child(ui::kv("Сертификат", "HTTPS (проверяет браузер)", p));
    }
    conn = conn
        .child(ui::kv("Пользователь", &user, p))
        .child(ui::kv("Устройство", &device, p))
        .child(ui::kv(
            "Версия агента",
            s.info.as_ref().map(|i| i.version.as_str()).unwrap_or("—"),
            p,
        ))
        .child(ui::kv(
            "Протокол",
            &format!(
                "v{} (HTTPS + WebSocket)",
                s.info.as_ref().map(|i| i.protocol_max).unwrap_or(1)
            ),
            p,
        ));

    let mut keys = panel(p).grow(1.0).min_w(0.0).gap(2.0).padding(18.0);
    keys = keys
        .child(h2("Горячие клавиши", p))
        .child(el().h(4.0))
        .child(ui::kv("Палитра команд", "Ctrl+K", p))
        .child(ui::kv("Разделы", "Ctrl+1…Ctrl+0", p))
        .child(ui::kv("Закрыть верхний слой", "Esc", p));

    // Right column: updates and about
    let mut upd = panel(p).grow(1.0).min_w(0.0).gap(10.0).padding(18.0);
    upd = upd
        .child(h2("Обновления", p))
        .child(muted(
            "Клиент, сервер и веб-интерфейс обновляются из подписанных GitHub Releases: подпись Ed25519 и SHA-256 проверяются до установки.",
            p,
        ).wrap());
    if let Some(st) = &s.server_update {
        let mut line = format!(
            "Сервер {} · источник GitHub {}",
            st.current_version, st.repo
        );
        if let Some(latest) = &st.latest_version {
            line.push_str(&format!(" · последний релиз {latest}"));
        }
        upd = upd.child(small(line, p).wrap());
        if let Some(err) = &st.last_error {
            upd = upd.child(
                text(err.clone())
                    .font(theme::font(11.5, 400.0))
                    .color(p.danger)
                    .wrap(),
            );
        }
    }
    if let Some(status) = &s.update_status {
        let is_error = status.contains("Не удалось") || status.contains("Ошибка");
        let color = if is_error { p.danger } else { p.border_strong };
        upd = upd.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .py(4.0)
                .child(el().w(2.0).h(20.0).fill(color))
                .child(
                    text(status.clone())
                        .font(theme::font(12.5, 400.0))
                        .color(if is_error { p.danger } else { p.text })
                        .wrap()
                        .grow(1.0),
                ),
        );
    }
    let server_available = s
        .server_update
        .as_ref()
        .filter(|st| st.server_update_available)
        .and_then(|st| st.latest_version.clone())
        .filter(|v| !v.is_empty());
    let client_ready = s.update_ready.clone();
    if client_ready.is_some() || server_available.is_some() {
        let (label, title, message, confirm_label, hint, action) = match (&client_ready, &server_available) {
            (Some((client_ver, client_path)), Some(server_ver)) => (
                "Обновить всё и перезапустить",
                format!("Обновить сервер и клиент до версии {server_ver}?"),
                "Клиент закроется, заменит trihelm.exe и запустится заново; сервер через trihelm-helper установит подписанный релиз, перезапустится и при сбое откатится. Понадобится подтверждение TOTP.".to_string(),
                "Обновить всё".to_string(),
                "Клиент перезапустится; сервер обновится и перезапустится",
                PendingAction::ApplyReleaseUpdate {
                    client: Some((client_ver.clone(), client_path.clone())),
                    server: Some(server_ver.clone()),
                },
            ),
            (None, Some(server_ver)) => (
                "Обновить сервер",
                format!("Обновить сервер до версии {server_ver}?"),
                "Сервер скачает подписанный релиз с GitHub Releases, проверит подпись и SHA-256, установит файлы через trihelm-helper, перезапустится и при сбое откатится. Понадобится подтверждение TOTP.".to_string(),
                "Обновить сервер".to_string(),
                "Сервер перезапустится; страница подключится заново",
                PendingAction::ApplyReleaseUpdate {
                    client: None,
                    server: Some(server_ver.clone()),
                },
            ),
            (Some((client_ver, client_path)), None) => (
                "Установить и перезапустить",
                format!("Установить обновление {client_ver}?"),
                "Приложение закроется, заменит исполняемый файл новой версией и запустится заново. Если новая версия не запустится, предыдущая будет восстановлена.".to_string(),
                "Установить".to_string(),
                "Приложение закроется, заменит себя и запустится заново",
                PendingAction::ApplyUpdate {
                    path: client_path.clone(),
                    version: client_ver.clone(),
                },
            ),
            (None, None) => unreachable!(),
        };
        upd = upd.child(
            row()
                .w_full()
                .items_center()
                .gap(10.0)
                .py(4.0)
                .flex_wrap()
                .child(
                    button(
                        if s.update_applying {
                            "Установка…"
                        } else {
                            label
                        },
                        p,
                        BtnKind::Primary,
                    )
                    .key("apply-update")
                    .disabled(s.update_applying)
                    .on_press(move |s: &mut AppState| {
                        if s.update_applying || s.confirm.is_some() || s.step_up.is_some() {
                            return;
                        }
                        s.confirm = Some(ConfirmDialog {
                            title: title.clone(),
                            message: message.clone(),
                            confirm_label: confirm_label.clone(),
                            action: action.clone(),
                            danger: false,
                        });
                    }),
                )
                .child(small(hint, p).wrap()),
        );
    }
    upd = upd.child(
        row()
            .items_center()
            .gap(10.0)
            .py(4.0)
            .flex_wrap()
            .child(
                button_small_with_icon(
                    if s.update_checking {
                        "Проверка…"
                    } else if s.update_applying {
                        "Установка…"
                    } else {
                        "Проверить обновления"
                    },
                    NavIcon::Refresh,
                    p,
                    BtnKind::Secondary,
                )
                .key("check-update")
                .disabled(s.update_checking || s.update_applying)
                .on_press(|s: &mut AppState| {
                    if s.update_checking || s.update_applying {
                        return;
                    }
                    s.send(NetCmd::CheckUpdate);
                }),
            )
            .child(
                small("Проверка также выполняется автоматически при запуске", p)
                    .wrap()
                    .min_w(0.0)
                    .grow(1.0),
            ),
    );

    let mut notify = panel(p).grow(1.0).min_w(0.0).gap(8.0).padding(18.0);
    notify = notify
        .child(h2("Уведомления", p))
        .child(
            muted(
                "При срабатывании и снятии алертов агент отправляет подписанные JSON-webhook-и из [[notify.webhooks]] и/или письма через SMTP из [notify.email]. Адреса с секретами и пароли не показываются.",
                p,
            )
            .wrap(),
        );
    if !s.notify_loaded {
        notify = notify.child(muted("Загружаем состояние доставки…", p));
    } else if let Some(err) = &s.notify_error {
        notify = notify.child(muted(err.clone(), p).wrap());
    } else if let Some(status) = &s.notify_status {
        if !status.configured {
            notify = notify.child(
                muted(
                    "Уведомления не настроены. Добавьте блок [[notify.webhooks]] или [notify.email] в trihelm.toml и перезапустите агент.",
                    p,
                )
                .wrap(),
            );
        } else {
            for hook in &status.webhooks {
                let (state_text, state_color) = match hook.last_ok {
                    Some(true) => ("доставлено", p.ok),
                    Some(false) => ("ошибка", p.danger),
                    None => ("нет доставок", p.muted),
                };
                notify = notify.child(
                    col()
                        .w_full()
                        .gap(2.0)
                        .py(4.0)
                        .child(
                            row()
                                .w_full()
                                .items_center()
                                .gap(8.0)
                                .flex_wrap()
                                .child(
                                    text(hook.host.clone())
                                        .font(theme::mono(12.0, 500.0))
                                        .color(p.text),
                                )
                                .child(small(
                                    if hook.signed {
                                        "HMAC-подпись"
                                    } else {
                                        "без подписи"
                                    },
                                    p,
                                ))
                                .child(el().grow(1.0))
                                .child(
                                    text(state_text)
                                        .font(theme::font(11.5, 500.0))
                                        .color(state_color),
                                ),
                        )
                        .child(
                            small(
                                format!(
                                    "доставлено {} · ошибок {}{}",
                                    hook.delivered,
                                    hook.failed,
                                    hook.last_attempt_ms
                                        .map(|t| format!(
                                            " · последняя попытка {}",
                                            ui::format_datetime_ms(t as i64)
                                        ))
                                        .unwrap_or_default()
                                ),
                                p,
                            )
                            .wrap(),
                        ),
                );
                if let Some(err) = &hook.last_error {
                    notify = notify.child(
                        muted(format!("Последняя ошибка: {err}"), p)
                            .wrap()
                            .color(p.danger),
                    );
                }
            }
        }
        if let Some(email) = &status.email {
            let (state_text, state_color) = match email.last_ok {
                Some(true) => ("доставлено", p.ok),
                Some(false) => ("ошибка", p.danger),
                None => ("нет доставок", p.muted),
            };
            notify = notify.child(
                col()
                    .w_full()
                    .gap(2.0)
                    .py(4.0)
                    .child(
                        row()
                            .w_full()
                            .items_center()
                            .gap(8.0)
                            .flex_wrap()
                            .child(
                                text(format!("{}:{}", email.host, email.port))
                                    .font(theme::mono(12.0, 500.0))
                                    .color(p.text),
                            )
                            .child(small(
                                format!(
                                    "SMTP {} · получателей {}",
                                    email.security, email.recipients
                                ),
                                p,
                            ))
                            .child(el().grow(1.0))
                            .child(
                                text(state_text)
                                    .font(theme::font(11.5, 500.0))
                                    .color(state_color),
                            ),
                    )
                    .child(
                        small(
                            format!(
                                "email · доставлено {} · ошибок {}{}",
                                email.delivered,
                                email.failed,
                                email
                                    .last_attempt_ms
                                    .map(|t| format!(
                                        " · последняя попытка {}",
                                        ui::format_datetime_ms(t as i64)
                                    ))
                                    .unwrap_or_default()
                            ),
                            p,
                        )
                        .wrap(),
                    ),
            );
            if let Some(err) = &email.last_error {
                notify = notify.child(
                    muted(format!("Последняя ошибка email: {err}"), p)
                        .wrap()
                        .color(p.danger),
                );
            }
        }
        if let Some(results) = &s.notify_test_results {
            for r in &results.results {
                let text_result = if r.ok {
                    format!("{} — HTTP {}", r.host, r.status.unwrap_or(200))
                } else {
                    format!(
                        "{} — не доставлено: {}",
                        r.host,
                        r.error.as_deref().unwrap_or("ошибка")
                    )
                };
                notify = notify.child(
                    text(text_result)
                        .font(theme::font(12.0, 400.0))
                        .color(if r.ok { p.ok } else { p.danger })
                        .wrap(),
                );
            }
            if let Some(email) = &results.email {
                let text_result = if email.ok {
                    format!("email — доставлено ({} получателей)", email.recipients)
                } else {
                    format!(
                        "email — не доставлено: {}",
                        email.error.as_deref().unwrap_or("ошибка")
                    )
                };
                notify = notify.child(
                    text(text_result)
                        .font(theme::font(12.0, 400.0))
                        .color(if email.ok { p.ok } else { p.danger })
                        .wrap(),
                );
            }
        }
    } else {
        notify = notify.child(muted("Состояние доставки недоступно.", p));
    }
    let has_hooks = s.notify_status.as_ref().is_some_and(|st| st.configured);
    notify = notify.child(
        row()
            .w_full()
            .items_center()
            .gap(8.0)
            .flex_wrap()
            .py(4.0)
            .child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("notify-refresh")
                    .on_press(|s: &mut AppState| s.refresh_notify()),
            )
            .child(
                button_small(
                    if s.notify_testing {
                        "Отправка…"
                    } else {
                        "Проверить доставку"
                    },
                    p,
                    BtnKind::Secondary,
                )
                .key("notify-test")
                .on_press(move |s: &mut AppState| {
                    if has_hooks && !s.notify_testing {
                        s.test_notify();
                    }
                }),
            ),
    );

    let is_owner = s.user.as_ref().is_some_and(|u| u.role == "owner");
    let mut users_panel: Option<El> = None;
    if is_owner {
        let mut up = panel(p).grow(1.0).min_w(0.0).gap(8.0).padding(18.0);
        up = up
            .child(h2("Пользователи", p))
            .child(
                muted(
                    "Локальный владелец и OIDC-пользователи. Роль из OIDC-провайдера применяется при каждом входе; смена роли здесь действует сразу.",
                    p,
                )
                .wrap(),
            );
        if !s.users_loaded {
            up = up.child(muted("Загружаем пользователей…", p));
        } else if let Some(err) = &s.users_error {
            up = up.child(muted(err.clone(), p).wrap());
        } else {
            for u in &s.users {
                let mut row_el = row()
                    .w_full()
                    .items_center()
                    .flex_wrap()
                    .gap(6.0)
                    .py(5.0)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(1.0)
                            .child(
                                text(u.username.clone())
                                    .font(theme::font(12.5, 550.0))
                                    .color(p.text),
                            )
                            .child(small(
                                format!(
                                    "роль: {} · {}",
                                    u.role,
                                    if u.auth_source == "local" {
                                        "локально"
                                    } else {
                                        "OIDC"
                                    }
                                ),
                                p,
                            )),
                    );
                if u.id != 1 {
                    for role in ["admin", "operator", "viewer"] {
                        let id = u.id;
                        let current = u.role == role;
                        row_el = row_el.child(
                            button_small(
                                role,
                                p,
                                if current {
                                    BtnKind::Primary
                                } else {
                                    BtnKind::Secondary
                                },
                            )
                            .key(format!("user-role-{id}-{role}"))
                            .on_press(move |s: &mut AppState| {
                                if s.confirm.is_none() && s.step_up.is_none() {
                                    s.set_user_role(id, role);
                                }
                            }),
                        );
                    }
                    let id = u.id;
                    let username = u.username.clone();
                    row_el = row_el.child(
                        button_small("Удалить", p, BtnKind::DangerOutline)
                            .key(format!("user-delete-{id}"))
                            .on_press(move |s: &mut AppState| {
                                if s.confirm.is_none() && s.step_up.is_none() {
                                    s.request_delete_user(id, &username);
                                }
                            }),
                    );
                }
                up = up.child(row_el);
            }
        }
        up = up.child(
            row()
                .w_full()
                .items_center()
                .gap(8.0)
                .flex_wrap()
                .py(4.0)
                .child(
                    button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                        .key("users-refresh")
                        .on_press(|s: &mut AppState| s.refresh_users()),
                ),
        );
        users_panel = Some(up);
    }

    let mut teams_panel: Option<El> = None;
    if is_owner {
        let mut tp = panel(p).grow(1.0).min_w(0.0).gap(8.0).padding(18.0);
        tp = tp
            .child(h2("Команды и доступ к узлам", p))
            .child(
                muted(
                    "Операторы и наблюдатели видят локальный хаб всегда; удалённые узлы открываются через команды. Роль admin и владелец видят все узлы.",
                    p,
                )
                .wrap(),
            )
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(8.0)
                    .flex_wrap()
                    .child(
                        input(&s.team_new_name, p, false)
                            .key("team-new-name")
                            .label("Название команды")
                            .placeholder("Название команды", p.muted)
                            .on_edit(|s: &mut AppState| &mut s.team_new_name)
                            .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| s.create_team()),
                    )
                    .child(
                        button_small("Создать команду", p, BtnKind::Secondary)
                            .key("team-create")
                            .on_press(|s: &mut AppState| s.create_team()),
                    ),
            );
        if !s.teams_loaded {
            tp = tp.child(muted("Загружаем команды…", p));
        } else if let Some(err) = &s.teams_error {
            tp = tp.child(muted(err.clone(), p).wrap());
        } else if s.teams.is_empty() {
            tp = tp.child(muted("Команд пока нет.", p));
        } else {
            for team in &s.teams {
                let tid = team.id;
                let mut block = col().w_full().gap(4.0).py(6.0).child(
                    row()
                        .w_full()
                        .items_center()
                        .gap(8.0)
                        .child(
                            text(team.name.clone())
                                .font(theme::font(12.5, 600.0))
                                .color(p.text)
                                .grow(1.0),
                        )
                        .child(
                            button_small("Удалить", p, BtnKind::DangerOutline)
                                .key(format!("team-delete-{tid}"))
                                .on_press(move |s: &mut AppState| {
                                    s.send(NetCmd::TeamDelete { id: tid });
                                }),
                        ),
                );
                let mut members = row()
                    .w_full()
                    .items_center()
                    .flex_wrap()
                    .gap(6.0)
                    .child(small("Участники:", p));
                let candidates: Vec<_> = s.users.iter().filter(|u| u.id != 1).cloned().collect();
                if candidates.is_empty() {
                    members = members.child(small("нет OIDC-пользователей", p));
                }
                for u in candidates {
                    let uid = u.id;
                    let active = team.members.contains(&uid);
                    members = members.child(
                        button_small(
                            &u.username,
                            p,
                            if active {
                                BtnKind::Primary
                            } else {
                                BtnKind::Secondary
                            },
                        )
                        .key(format!("team-{tid}-member-{uid}"))
                        .on_press(move |s: &mut AppState| s.toggle_team_member(tid, uid)),
                    );
                }
                block = block.child(members);
                let mut nodes = row()
                    .w_full()
                    .items_center()
                    .flex_wrap()
                    .gap(6.0)
                    .child(small("Узлы:", p));
                let remote_nodes: Vec<_> = s
                    .fleet_nodes
                    .iter()
                    .filter(|n| n.id != "local")
                    .cloned()
                    .collect();
                if remote_nodes.is_empty() {
                    nodes = nodes.child(small("удалённых узлов нет", p));
                }
                for n in remote_nodes {
                    let nid = n.id.clone();
                    let active = team.nodes.iter().any(|x| x == &nid);
                    nodes = nodes.child(
                        button_small(
                            &n.name,
                            p,
                            if active {
                                BtnKind::Primary
                            } else {
                                BtnKind::Secondary
                            },
                        )
                        .key(format!("team-{tid}-node-{}", n.id))
                        .on_press(move |s: &mut AppState| s.toggle_team_node(tid, &nid)),
                    );
                }
                block = block.child(nodes);
                tp = tp.child(block);
            }
        }
        tp = tp.child(
            row()
                .w_full()
                .items_center()
                .gap(8.0)
                .flex_wrap()
                .py(4.0)
                .child(
                    button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                        .key("teams-refresh")
                        .on_press(|s: &mut AppState| s.refresh_teams()),
                ),
        );
        teams_panel = Some(tp);
    }

    let mut tokens_panel: Option<El> = None;
    if is_owner {
        let mut tp = panel(p).grow(1.0).min_w(0.0).gap(8.0).padding(18.0);
        tp = tp
            .child(h2("API-токены", p))
            .child(
                muted(
                    "Scoped-токены для скриптов, CLI и MCP. Права задаются областями (read, docker, fleet, *), а project:<имя> ограничивает токен одним compose-проектом/стеком (например, docker,fleet,project:blog). Секрет показывается один раз; создание требует TOTP step-up.",
                    p,
                )
                .wrap(),
            );
        if let Some(created) = &s.token_created {
            tp = tp.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .gap(4.0)
                    .padding(12.0)
                    .fill(p.surface_alt)
                    .border(1.0, p.border_strong)
                    .radius(12.0)
                    .continuous_corners()
                    .child(
                        text("Секрет токена (показывается один раз)".to_string())
                            .font(theme::font(11.5, 500.0))
                            .color(p.danger),
                    )
                    .child(
                        text(created.token.clone())
                            .font(theme::mono(11.5, 400.0))
                            .color(p.text)
                            .wrap_anywhere(),
                    )
                    .child(
                        text(format!(
                            "{} · {}",
                            created.info.name,
                            created.info.scopes.join(", ")
                        ))
                        .font(theme::font(11.0, 400.0))
                        .color(p.muted)
                        .wrap(),
                    )
                    .child(
                        row().w_full().justify_end().child(
                            button_small("Скрыть", p, BtnKind::Secondary)
                                .key("token-created-dismiss")
                                .on_press(|s: &mut AppState| s.dismiss_created_token()),
                        ),
                    ),
            );
        }
        if !s.api_tokens_loaded {
            tp = tp.child(muted("Загружаем API-токены…", p));
        } else if let Some(err) = &s.api_tokens_error {
            tp = tp.child(muted(err.clone(), p).wrap());
        } else if s.api_tokens.is_empty() {
            tp = tp.child(muted("Активных API-токенов нет.", p));
        } else {
            for t in &s.api_tokens {
                let id = t.id.clone();
                let mut details = format!("{} · {}", t.prefix, t.scopes.join(", "));
                if t.elevated {
                    details.push_str(" · elevated");
                }
                if let Some(used) = t.last_used_at {
                    details.push_str(&format!(
                        " · использован {}",
                        format_datetime_ms(used.min(i64::MAX as u64) as i64)
                    ));
                }
                tp = tp.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .items_center()
                        .flex_wrap()
                        .gap(8.0)
                        .py(4.0)
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(1.0)
                                .child(
                                    text(t.name.clone())
                                        .font(theme::font(12.5, 550.0))
                                        .color(p.text),
                                )
                                .child(
                                    text(details)
                                        .font(theme::mono(10.5, 400.0))
                                        .color(p.muted)
                                        .wrap_anywhere(),
                                ),
                        )
                        .child(
                            button_small("Отозвать", p, BtnKind::DangerOutline)
                                .key(format!("token-revoke-{id}"))
                                .on_press(move |s: &mut AppState| s.revoke_api_token(&id)),
                        ),
                );
            }
        }
        tp = tp
            .child(el().h(4.0))
            .child(small("Новый токен", p))
            .child(
                input(&s.token_name, p, false)
                    .key("token-name")
                    .label("Имя API-токена")
                    .placeholder("deploy-blog", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.token_name)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.token_form_error = None;
                    }),
            )
            .child(
                input(&s.token_scopes, p, true)
                    .key("token-scopes")
                    .label("Области прав через запятую")
                    .placeholder("read,docker,fleet или *", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.token_scopes)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.token_form_error = None;
                    }),
            )
            .child(
                input(&s.token_projects, p, true)
                    .key("token-projects")
                    .label("Проекты через запятую (project:<имя>)")
                    .placeholder("blog, shop или * — пусто = без ограничения", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.token_projects)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.token_form_error = None;
                    })
                    .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| s.submit_api_token()),
            )
            .child(
                row().w_full().items_center().flex_wrap().gap(8.0).child(
                    segmented(p)
                        .child(
                            segment("token-elevated", "Обычный", !s.token_elevated, p)
                                .key("token-elevated-off")
                                .on_press(|s: &mut AppState| s.token_elevated = false),
                        )
                        .child(
                            segment(
                                "token-elevated",
                                "Elevated (step-up методы)",
                                s.token_elevated,
                                p,
                            )
                            .key("token-elevated-on")
                            .on_press(|s: &mut AppState| s.token_elevated = true),
                        ),
                ),
            );
        if let Some(err) = &s.token_form_error {
            tp = tp.child(
                text(err.clone())
                    .font(theme::font(11.5, 400.0))
                    .color(p.danger)
                    .wrap(),
            );
        }
        tp = tp.child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(8.0)
                .py(4.0)
                .child(
                    button_small(
                        if s.token_busy {
                            "Создание…"
                        } else {
                            "Создать токен"
                        },
                        p,
                        BtnKind::Primary,
                    )
                    .key("token-create")
                    .disabled(s.token_busy)
                    .on_press(|s: &mut AppState| {
                        if !s.token_busy && s.confirm.is_none() && s.step_up.is_none() {
                            s.submit_api_token();
                        }
                    }),
                )
                .child(
                    button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                        .key("token-refresh")
                        .on_press(|s: &mut AppState| s.refresh_api_tokens()),
                ),
        );
        tokens_panel = Some(tp);
    }

    let client_kind = if cfg!(target_arch = "wasm32") {
        format!("Trihelm {} · Rune Web · Rust", trihelm_protocol::VERSION)
    } else {
        format!("Trihelm {} · Rune · Rust", trihelm_protocol::VERSION)
    };
    let mut about = panel(p).grow(1.0).min_w(0.0).gap(2.0).padding(18.0);
    about = about
        .child(h2("О программе", p))
        .child(el().h(4.0))
        .child(muted("Trihelm: панель управления домашним сервером. Клиент на Rune (Rust, GPU), агент на Debian 13. Вход с паролем и TOTP, живой мониторинг, терминал с sudo, журнал аудита.", p).wrap())
        .child(el().h(4.0))
        .child(ui::kv("Клиент", &client_kind, p));

    col()
        .w_full()
        .h_full()
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content.child(if compact {
            col()
                .w_full()
                .items_start()
                .gap(16.0)
                .child({
                    let mut left = col().w_full().min_w(0.0).gap(16.0).child(conn);
                    if let Some(pp) = profiles_panel(s, p) {
                        left = left.child(pp);
                    }
                    if let Some(tp) = tunnel_panel(s, p) {
                        left = left.child(tp);
                    }
                    left.child(keys)
                })
                .child({
                    let mut right = col().w_full().min_w(0.0).gap(16.0).child(notify);
                    right = right.child(plugins_panel(s, p));
                    right = right.child(proxy_panel(s, p));
                    if let Some(bp) = backups_panel(s, p) {
                        right = right.child(bp);
                    }
                    if let Some(tok) = tokens_panel {
                        right = right.child(tok);
                    }
                    if let Some(up) = users_panel {
                        right = right.child(up);
                    }
                    if let Some(tp) = teams_panel {
                        right = right.child(tp);
                    }
                    right.child(upd).child(about)
                })
        } else {
            row()
                .w_full()
                .items_start()
                .gap(16.0)
                .child({
                    let mut left = col().grow(1.0).min_w(0.0).gap(16.0).child(conn);
                    if let Some(pp) = profiles_panel(s, p) {
                        left = left.child(pp);
                    }
                    if let Some(tp) = tunnel_panel(s, p) {
                        left = left.child(tp);
                    }
                    left = left.child(plugins_panel(s, p));
                    left.child(keys)
                })
                .child({
                    let mut right = col().grow(1.0).min_w(0.0).gap(16.0).child(notify);
                    right = right.child(plugins_panel(s, p));
                    right = right.child(proxy_panel(s, p));
                    if let Some(bp) = backups_panel(s, p) {
                        right = right.child(bp);
                    }
                    if let Some(tok) = tokens_panel {
                        right = right.child(tok);
                    }
                    if let Some(up) = users_panel {
                        right = right.child(up);
                    }
                    if let Some(tp) = teams_panel {
                        right = right.child(tp);
                    }
                    right.child(upd).child(about)
                })
        }))
}
