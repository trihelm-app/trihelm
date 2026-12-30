//! Declarative drift/policy checks screen: CRUD policies and evaluate read-only host state.

use rune::{Cx, El, ScrollSpec, col, el, row, text};

use crate::app::AppState;
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, button_small, button_small_with_icon, format_datetime_ms, h1, h2, input,
    muted, panel, segment, segmented, small,
};

const KINDS: &[(&str, &str)] = &[
    ("service_active", "Служба активна"),
    ("service_enabled", "Служба в автозапуске"),
    ("package_installed", "Пакет установлен"),
    ("user_exists", "Пользователь"),
    ("group_exists", "Группа"),
    ("docker_container_running", "Контейнер запущен"),
    ("file_exists", "Файл существует"),
];

fn kind_label(kind: &str) -> &'static str {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, label)| *label)
        .unwrap_or("Проверка")
}

fn target_placeholder(kind: &str) -> &'static str {
    match kind {
        "service_active" | "service_enabled" => "nginx.service",
        "package_installed" => "nginx",
        "user_exists" => "deploy",
        "group_exists" => "docker",
        "docker_container_running" => "relay",
        "file_exists" => "/etc/nginx/nginx.conf",
        _ => "Цель проверки",
    }
}

fn state_color(state: &str, p: &Palette) -> rune::Color {
    match state {
        "ok" => p.ok,
        "drift" | "error" => p.danger,
        _ => p.muted,
    }
}

fn state_text(state: &str) -> String {
    match state {
        "ok" => "ok",
        "drift" => "дрейф",
        "error" => "ошибка",
        "disabled" => "выключена",
        other => other,
    }
    .to_string()
}

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let can_edit = s
        .user
        .as_ref()
        .is_some_and(|u| matches!(u.role.as_str(), "owner" | "admin"));
    let mut content = col().w_full().min_w(0.0).gap(14.0);

    let mut head = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(10.0)
        .child(h1("Политики", p));
    if s.policies_loaded && s.policies_error.is_none() {
        head = head.child(small(
            if s.policies.is_empty() {
                "политик нет".to_string()
            } else {
                format!("политик: {}", s.policies.len())
            },
            p,
        ));
    }
    head = head.child(el().grow(1.0));
    if can_edit {
        head = head.child(
            button_small(
                if s.policy_form_open {
                    "Скрыть форму"
                } else {
                    "Добавить политику"
                },
                p,
                BtnKind::Secondary,
            )
            .key("policy-add-toggle")
            .disabled(s.policy_busy || s.policies_evaluating)
            .on_press(|s: &mut AppState| {
                if !s.policy_busy && !s.policies_evaluating {
                    s.toggle_policy_form();
                }
            }),
        );
    }
    if can_edit {
        head = head.child(
            button_small(
                if s.policies_remediating {
                    "Устранение…"
                } else {
                    "Устранить дрейф"
                },
                p,
                BtnKind::Secondary,
            )
            .key("policy-remediate-all")
            .disabled(
                s.policies_remediating
                    || s.policy_busy
                    || s.policies_evaluating
                    || s.policies.is_empty(),
            )
            .on_press(|s: &mut AppState| {
                if !s.policies.is_empty() && s.confirm.is_none() && s.step_up.is_none() {
                    s.request_policy_remediate(None);
                }
            }),
        );
    }
    head = head
        .child(
            button_small_with_icon(
                if s.policies_evaluating {
                    "Проверка…"
                } else {
                    "Проверить"
                },
                NavIcon::Check,
                p,
                BtnKind::Primary,
            )
            .key("policy-evaluate-all")
            .disabled(
                s.policies_evaluating
                    || s.policy_busy
                    || s.policies_remediating
                    || s.policies.is_empty(),
            )
            .on_press(|s: &mut AppState| {
                if !s.policies.is_empty() {
                    s.request_policy_evaluate(None);
                }
            }),
        )
        .child(
            button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                .key("policies-refresh")
                .on_press(|s: &mut AppState| {
                    if !s.policies_loading && !s.policy_busy && !s.policies_evaluating {
                        s.request_policies();
                    }
                }),
        );
    content = content.child(head);

    content = content.child(
        muted(
            "Декларативные проверки состояния без изменения хоста: службы systemd, пакеты, пользователи и группы, контейнеры Docker и файлы. Дрейф означает расхождение с ожидаемым состоянием; проверка только читает данные.",
            p,
        )
        .wrap(),
    );

    if let Some(notice) = &s.policy_notice {
        content = content.child(
            text(notice.clone())
                .font(theme::font(11.5, 400.0))
                .color(p.muted)
                .wrap(),
        );
    }

    if let Some(report) = &s.policy_report {
        let mut rp = panel(p).w_full().min_w(0.0).gap(8.0).padding(16.0);
        rp = rp.child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(10.0)
                .child(h2("Последняя проверка", p))
                .child(el().grow(1.0))
                .child(small(
                    format_datetime_ms(report.checked_at_ms.min(i64::MAX as u64) as i64),
                    p,
                )),
        );
        let mut counts = row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(14.0)
            .child(small(format!("всего: {}", report.total), p));
        for (label, value, color) in [
            ("ok", report.ok, p.ok),
            (
                "дрейф",
                report.drift,
                if report.drift > 0 { p.danger } else { p.muted },
            ),
            (
                "ошибок",
                report.errors,
                if report.errors > 0 { p.danger } else { p.muted },
            ),
            ("пропущено", report.skipped, p.muted),
        ] {
            counts = counts.child(
                text(format!("{label}: {value}"))
                    .font(theme::font(12.0, 500.0))
                    .color(color),
            );
        }
        rp = rp.child(counts);
        content = content.child(rp);
    }

    if let Some(rem) = &s.policy_remediation {
        let mut rp = panel(p).w_full().min_w(0.0).gap(8.0).padding(16.0);
        rp = rp
            .child(
                row()
                    .w_full()
                    .items_center()
                    .flex_wrap()
                    .gap(10.0)
                    .child(h2("Результат устранения дрейфа", p))
                    .child(el().grow(1.0))
                    .child(small(
                        format_datetime_ms(rem.remediated_at_ms.min(i64::MAX as u64) as i64),
                        p,
                    )),
            )
            .child(small(
                format!(
                    "исправлено: {} · пропущено: {} · не поддерживается: {} · ошибок: {}",
                    rem.remediated, rem.skipped, rem.unsupported, rem.errors
                ),
                p,
            ));
        for result in &rem.results {
            let color = match result.state.as_str() {
                "remediated" => p.ok,
                "error" => p.danger,
                "unsupported" => p.warn,
                _ => p.muted,
            };
            let label = match result.state.as_str() {
                "remediated" => "исправлено",
                "skipped" => "пропущено",
                "unsupported" => "не поддерживается",
                "error" => "ошибка",
                other => other,
            };
            let mut detail = result.message.clone();
            if result.action != "—" {
                detail = format!("{} · {}", result.action, detail);
            }
            rp = rp.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .items_start()
                    .flex_wrap()
                    .gap(8.0)
                    .py(4.0)
                    .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                    .child(
                        text(label.to_string())
                            .font(theme::font(11.5, 550.0))
                            .color(color),
                    )
                    .child(
                        text(result.name.clone())
                            .font(theme::font(12.0, 500.0))
                            .color(p.text),
                    )
                    .child(small(detail, p).wrap().min_w(0.0).grow(1.0)),
            );
        }
        content = content.child(rp);
    }

    if s.policy_form_open && can_edit {
        let service_kind = matches!(
            s.policy_new_kind.as_str(),
            "service_active" | "service_enabled"
        );
        let mut form = panel(p).w_full().min_w(0.0).gap(8.0).padding(18.0);
        form = form
            .child(h2("Новая политика", p))
            .child(
                input(&s.policy_new_name, p, false)
                    .key("policy-new-name")
                    .label("Название")
                    .placeholder("Nginx запущен", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.policy_new_name)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.policy_new_error = None;
                    }),
            )
            .child(small("Тип проверки", p));
        let mut kinds = row().w_full().items_center().flex_wrap().gap(6.0);
        for (kind, label) in KINDS {
            let kind = *kind;
            kinds = kinds.child(
                button_small(
                    label,
                    p,
                    if s.policy_new_kind == kind {
                        BtnKind::Primary
                    } else {
                        BtnKind::Secondary
                    },
                )
                .key(format!("policy-kind-{kind}"))
                .on_press(move |s: &mut AppState| s.select_policy_kind(kind)),
            );
        }
        form = form.child(kinds);
        if service_kind {
            form = form.child(
                row()
                    .w_full()
                    .items_center()
                    .flex_wrap()
                    .gap(8.0)
                    .child(small("Область службы", p))
                    .child(
                        segmented(p)
                            .child(
                                segment(
                                    "policy-scope",
                                    "Системная",
                                    s.policy_new_scope == "system",
                                    p,
                                )
                                .key("policy-scope-system")
                                .on_press(|s: &mut AppState| {
                                    s.policy_new_scope = "system".into();
                                    s.policy_new_error = None;
                                }),
                            )
                            .child(
                                segment(
                                    "policy-scope",
                                    "Пользовательская",
                                    s.policy_new_scope == "user",
                                    p,
                                )
                                .key("policy-scope-user")
                                .on_press(|s: &mut AppState| {
                                    s.policy_new_scope = "user".into();
                                    s.policy_new_error = None;
                                }),
                            ),
                    ),
            );
        }
        form = form.child(
            input(&s.policy_new_target, p, true)
                .key("policy-new-target")
                .label("Цель")
                .placeholder(target_placeholder(&s.policy_new_kind), p.muted)
                .on_edit(|s: &mut AppState| &mut s.policy_new_target)
                .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                    s.policy_new_error = None;
                })
                .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| s.submit_policy()),
        );
        if let Some(err) = &s.policy_new_error {
            form = form.child(
                text(err.clone())
                    .font(theme::font(11.5, 400.0))
                    .color(p.danger)
                    .wrap(),
            );
        }
        form = form.child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(8.0)
                .py(4.0)
                .child(
                    button_small(
                        if s.policy_busy {
                            "Создание…"
                        } else {
                            "Создать политику"
                        },
                        p,
                        BtnKind::Primary,
                    )
                    .key("policy-create-submit")
                    .disabled(s.policy_busy || s.policies_evaluating)
                    .on_press(|s: &mut AppState| s.submit_policy()),
                )
                .child(
                    button_small("Отмена", p, BtnKind::Secondary)
                        .key("policy-cancel")
                        .disabled(s.policy_busy)
                        .on_press(|s: &mut AppState| {
                            if !s.policy_busy {
                                s.toggle_policy_form();
                            }
                        }),
                ),
        );
        content = content.child(form);
    }

    let mut list = panel(p).w_full().min_w(0.0).gap(4.0).padding(18.0);
    list = list.child(h2("Проверки состояния", p)).child(el().h(4.0));
    if !s.policies_loaded && s.policies_loading {
        list = list.child(muted("Загружаем политики…", p));
    } else if let Some(err) = &s.policies_error {
        list = list
            .child(muted(format!("Не удалось получить список: {err}"), p).wrap())
            .child(
                button_small("Повторить", p, BtnKind::Secondary)
                    .key("policies-retry")
                    .on_press(|s: &mut AppState| s.request_policies()),
            );
    } else if s.policies.is_empty() {
        list = list.child(
            muted(
                if can_edit {
                    "Политик пока нет. Добавьте проверку — например, «Nginx запущен» или «Контейнер relay запущен»."
                } else {
                    "Политик пока нет. Добавлять политики могут владелец и администратор."
                },
                p,
            )
            .wrap(),
        );
    } else {
        for policy in &s.policies {
            let id_eval = policy.id.clone();
            let id_toggle = policy.id.clone();
            let id_del = policy.id.clone();
            let id_remediate = policy.id.clone();
            let name_del = policy.name.clone();
            let check = s
                .policy_report
                .as_ref()
                .and_then(|r| r.checks.iter().rev().find(|c| c.policy_id == policy.id));
            let drifted = check.is_some_and(|c| c.state == "drift");
            let mut title_row = row()
                .w_full()
                .min_w(0.0)
                .items_center()
                .flex_wrap()
                .gap(8.0)
                .child(
                    text(policy.name.clone())
                        .font(theme::font(12.5, 550.0))
                        .color(p.text),
                )
                .child(small(kind_label(&policy.kind), p))
                .child(
                    text(policy.target.clone())
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted)
                        .wrap_anywhere(),
                );
            if policy.scope.as_deref() == Some("user") {
                title_row = title_row.child(small("область: user", p));
            }
            let mut status_row = row()
                .w_full()
                .min_w(0.0)
                .items_center()
                .flex_wrap()
                .gap(6.0);
            if !policy.enabled {
                status_row = status_row.child(
                    text("выключена".to_string())
                        .font(theme::font(11.5, 500.0))
                        .color(p.muted),
                );
            } else if let Some(check) = check {
                status_row = status_row.child(
                    text(state_text(&check.state))
                        .font(theme::font(11.5, 550.0))
                        .color(state_color(&check.state, p)),
                );
                if check.state != "ok" {
                    status_row = status_row.child(small(check.message.clone(), p).wrap());
                }
                if let Some(observed) = &check.observed {
                    status_row = status_row.child(
                        text(format!("· {observed}"))
                            .font(theme::mono(10.5, 400.0))
                            .color(p.muted)
                            .wrap(),
                    );
                }
            } else {
                status_row = status_row.child(small("не проверялась", p));
            }
            let info = col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(title_row)
                .child(status_row);
            let mut actions = row().items_center().flex_wrap().gap(6.0).child(
                button_small(
                    if s.policies_evaluating {
                        "…"
                    } else {
                        "Проверить"
                    },
                    p,
                    BtnKind::Secondary,
                )
                .key(format!("policy-evaluate-{}", policy.id))
                .disabled(s.policies_evaluating || s.policy_busy || s.policies_remediating)
                .on_press(move |s: &mut AppState| {
                    s.request_policy_evaluate(Some(id_eval.clone()));
                }),
            );
            if can_edit {
                let enabled = policy.enabled;
                if drifted {
                    actions = actions.child(
                        button_small("Исправить", p, BtnKind::Primary)
                            .key(format!("policy-remediate-{}", policy.id))
                            .disabled(
                                s.policies_remediating || s.policy_busy || s.policies_evaluating,
                            )
                            .on_press(move |s: &mut AppState| {
                                if s.confirm.is_none() && s.step_up.is_none() {
                                    s.request_policy_remediate(Some(id_remediate.clone()));
                                }
                            }),
                    );
                }
                actions = actions
                    .child(
                        button_small(
                            if enabled {
                                "Выключить"
                            } else {
                                "Включить"
                            },
                            p,
                            BtnKind::Secondary,
                        )
                        .key(format!("policy-toggle-{}", policy.id))
                        .disabled(s.policy_busy || s.policies_evaluating || s.policies_remediating)
                        .on_press(move |s: &mut AppState| {
                            s.toggle_policy_enabled(&id_toggle, !enabled);
                        }),
                    )
                    .child(
                        button_small("Удалить", p, BtnKind::DangerOutline)
                            .key(format!("policy-delete-{}", policy.id))
                            .disabled(
                                s.policy_busy || s.policies_evaluating || s.policies_remediating,
                            )
                            .on_press(move |s: &mut AppState| {
                                if s.confirm.is_none() && s.step_up.is_none() {
                                    s.request_policy_delete(&id_del, &name_del);
                                }
                            }),
                    );
            }
            let line = if compact {
                col()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .py(6.0)
                    .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                    .child(info)
                    .child(actions)
            } else {
                row()
                    .w_full()
                    .min_w(0.0)
                    .items_center()
                    .flex_wrap()
                    .gap(8.0)
                    .py(6.0)
                    .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                    .child(info)
                    .child(actions)
            };
            list = list.child(line);
        }
    }
    content = content.child(list);

    col()
        .w_full()
        .h_full()
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}
