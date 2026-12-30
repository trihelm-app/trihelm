//! Services screen: systemd units, properties, actions and journal.

use rune::{Color, Cx, El, ScrollSpec, col, el, row, text};
use trihelm_protocol::{ServiceDetail, ServiceInfo};

use crate::app::{AppState, ConfirmDialog};
use crate::motion;
use crate::net::{NetCmd, PendingAction};
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, button_small, button_small_with_icon, format_bytes, glyph, h1, join_dot,
    mono, muted, panel, segment, segmented, small,
};

const LOG_LINES: [u32; 4] = [50, 120, 300, 1000];

#[derive(Clone)]
struct LogPrefs {
    lines: u32,
    priority: Option<String>,
    since: Option<String>,
}

fn log_prefs(s: &AppState) -> LogPrefs {
    LogPrefs {
        lines: s.service_logs_lines,
        priority: s.service_logs_priority.clone(),
        since: s.service_logs_since.clone(),
    }
}

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let selected = if s.service_detail_loading {
        s.service_selected.clone()
    } else if let Some(detail) = &s.service_detail {
        Some((detail.name.clone(), detail.scope.clone()))
    } else if s.service_detail_error.is_some() {
        s.service_selected.clone()
    } else {
        None
    };
    let log_target = if s.service_logs_loading {
        s.service_logs_target.clone().or_else(|| {
            s.services_logs
                .as_ref()
                .map(|(name, _)| resolve_log_target(s, name))
        })
    } else if let Some((name, _)) = &s.services_logs {
        Some(resolve_log_target(s, name))
    } else {
        s.service_logs_target.clone()
    };
    let logs_visible = log_target.is_some()
        && (s.services_logs.is_some() || s.service_logs_loading || s.service_logs_error.is_some());

    let scope = s.services_scope.clone();
    let query = s.services_filter.text.trim().to_lowercase();
    let visible: Vec<&ServiceInfo> = s
        .services
        .iter()
        .filter(|svc| {
            query.is_empty()
                || svc.name.to_lowercase().contains(&query)
                || svc.description.to_lowercase().contains(&query)
        })
        .collect();

    let mut content = col().w_full().gap(0.0);
    let refresh_scope = scope.clone();
    let refresh_selected = selected.clone();
    let refresh_logs = if logs_visible {
        log_target.clone()
    } else {
        None
    };
    let refresh_prefs = log_prefs(s);
    content = content.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(14.0)
            .child(h1("Службы", p))
            .child(
                segmented(p)
                    .child(
                        segment("services-scope", "Пользовательские", scope == "user", p)
                            .key("scope-user")
                            .on_press(|s: &mut AppState| switch_scope(s, "user")),
                    )
                    .child(
                        segment("services-scope", "Системные", scope == "system", p)
                            .key("scope-system")
                            .on_press(|s: &mut AppState| switch_scope(s, "system")),
                    ),
            )
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("services-refresh")
                    .on_press(move |s: &mut AppState| {
                        if s.confirm.is_some() || s.step_up.is_some() {
                            return;
                        }
                        s.send(NetCmd::ServicesList {
                            scope: refresh_scope.clone(),
                        });
                        if let Some((name, scope)) = refresh_selected.clone()
                            && !s.service_detail_loading
                        {
                            s.request_service_show(name, scope);
                        }
                        if let Some((name, scope)) = refresh_logs.clone()
                            && !s.service_logs_loading
                        {
                            s.request_service_logs(
                                name,
                                scope,
                                refresh_prefs.lines,
                                refresh_prefs.since.clone(),
                                refresh_prefs.priority.clone(),
                            );
                        }
                    }),
            ),
    );

    let mut filter_box = row()
        .min_w(0.0)
        .h(36.0)
        .items_center()
        .gap(8.0)
        .px(12.0)
        .fill(p.surface)
        .border(1.0, p.border_strong)
        .radius(10.0)
        .continuous_corners()
        .focus_within_ring(2.0, -2.0, p.accent)
        .child(glyph(NavIcon::Search, p.muted, 15.0))
        .child(
            rune::text_input(&s.services_filter, theme::font(12.5, 400.0))
                .single_line()
                .key("services-filter")
                .label("Фильтр служб")
                .grow(1.0)
                .min_w(0.0)
                .h(30.0)
                .px(0.0)
                .py(3.0)
                .fill(rune::Color::TRANSPARENT)
                .border(0.0, rune::Color::TRANSPARENT)
                .color(p.text)
                .placeholder("Фильтр по имени или описанию", p.muted)
                .focus_ring(0.0, 0.0, rune::Color::TRANSPARENT)
                .on_edit(|s: &mut AppState| &mut s.services_filter),
        );
    if compact {
        filter_box = filter_box.w_full();
    } else {
        filter_box = filter_box.w(340.0);
    }
    let mut filter_row = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(10.0)
        .py(6.0)
        .child(filter_box);
    if !query.is_empty() {
        filter_row = filter_row.child(button_small("Сбросить", p, BtnKind::Secondary).on_press(
            |s: &mut AppState| {
                s.services_filter = rune::TextEdit::new("");
            },
        ));
    }
    filter_row = filter_row.child(el().grow(1.0));
    if s.services_loaded && !s.services.is_empty() {
        filter_row = filter_row.child(
            text(format!("{} из {}", visible.len(), s.services.len()))
                .font(theme::mono(11.5, 400.0))
                .color(p.muted),
        );
    }
    content = content.child(filter_row);

    if scope == "system" {
        content = content.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .padding(12.0)
                .fill(p.surface)
                .border(1.0, p.border)
                .radius(12.0)
                .child(el().w(2.0).h(18.0).fill(p.border_strong))
                .child(
                    muted(
                        "Системные службы управляются через trihelm-helper: для каждого действия потребуется подтверждение TOTP. Если helper недоступен, проверьте trihelm-helper.socket.",
                        p,
                    )
                    .wrap()
                    .grow(1.0),
                ),
        );
    }
    content = content.child(el().h(8.0));

    if let Some(err) = &s.services_error {
        content = content.child(
            row()
                .w_full()
                .items_start()
                .gap(12.0)
                .py(10.0)
                .child(el().w(2.0).h(40.0).fill(p.danger))
                .child(
                    col()
                        .grow(1.0)
                        .gap(8.0)
                        .child(
                            text(format!("Не удалось загрузить службы: {err}"))
                                .font(theme::font(12.5, 400.0))
                                .color(p.danger)
                                .wrap(),
                        )
                        .child(button_small("Повторить", p, BtnKind::Secondary).on_press(
                            |s: &mut AppState| {
                                let scope = s.services_scope.clone();
                                s.send(NetCmd::ServicesList { scope });
                            },
                        )),
                ),
        );
    }
    if !s.services_loaded {
        content = content.child(muted("Загружаем службы…", p).wrap().py(8.0));
    } else if s.services.is_empty() && s.services_error.is_none() {
        content = content.child(
            muted(
                "Службы не найдены. Проверьте, что systemd запущен и доступен пользователю admin.",
                p,
            )
            .wrap()
            .py(8.0),
        );
    } else if visible.is_empty() {
        content = content.child(muted("По фильтру ничего не найдено.", p).wrap().py(8.0));
    }

    if s.services_loaded && !s.services.is_empty() {
        let mut list = if compact {
            col().w_full().min_w(0.0)
        } else {
            col().grow(1.0).min_w(0.0)
        }
        .gap(0.0)
        .padding(10.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .radius(18.0)
        .continuous_corners();
        for svc in visible {
            let is_selected = selected
                .as_ref()
                .is_some_and(|(name, scope)| name == &svc.name && scope == &svc.scope);
            let mut r = row()
                .w_full()
                .items_center()
                .gap(8.0)
                .px(10.0)
                .py(9.0)
                .radius(10.0)
                .continuous_corners();
            if is_selected {
                r = r.fill(p.surface_alt);
            }
            let select_name = svc.name.clone();
            let select_scope = svc.scope.clone();
            let logs_name = svc.name.clone();
            let logs_scope = svc.scope.clone();
            let state_color = state_color(&svc.active, &svc.sub, p);
            let info = row()
                .grow(1.0)
                .min_w(0.0)
                .items_center()
                .gap(12.0)
                .key(format!("svc-select-{}-{}", svc.scope, svc.name))
                .focusable(true)
                .role("button")
                .focus_ring(1.5, -1.5, p.accent)
                .hover(p.surface_alt)
                .on_press(move |s: &mut AppState| {
                    if s.confirm.is_some() || s.step_up.is_some() || s.service_detail_loading {
                        return;
                    }
                    s.service_selected = Some((select_name.clone(), select_scope.clone()));
                    s.request_service_show(select_name.clone(), select_scope.clone());
                })
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(svc.name.clone())
                                .font(theme::mono(12.5, 500.0))
                                .color(p.text)
                                .truncate(),
                        )
                        .child(
                            row()
                                .items_center()
                                .gap(7.0)
                                .child(
                                    text(unit_state(svc))
                                        .font(theme::font(11.5, 500.0))
                                        .color(state_color),
                                )
                                .child(small("·", p))
                                .child(small(svc.description.clone(), p).truncate()),
                        ),
                );
            r = r.child(info).child(
                button_small_with_icon("Журнал", NavIcon::Logs, p, BtnKind::Secondary)
                    .key(format!("svc-logs-open-{}-{}", svc.scope, svc.name))
                    .on_press(move |s: &mut AppState| {
                        if s.confirm.is_some()
                            || s.step_up.is_some()
                            || s.service_detail_loading
                            || s.service_logs_loading
                        {
                            return;
                        }
                        s.service_selected = Some((logs_name.clone(), logs_scope.clone()));
                        s.request_service_show(logs_name.clone(), logs_scope.clone());
                        open_logs(s, logs_name.clone(), logs_scope.clone());
                    }),
            );
            list = list.child(r);
        }
        let split = if compact {
            col()
                .w_full()
                .items_start()
                .gap(14.0)
                .child(list)
                .child(detail_panel(s, &selected, p, compact))
        } else {
            row()
                .w_full()
                .items_start()
                .gap(26.0)
                .child(list)
                .child(detail_panel(s, &selected, p, compact))
        };
        content = content.child(split);
    }

    if logs_visible {
        content = content.child(el().h(12.0));
        content = content.child(logs_section(s, &log_target, p));
    }

    col()
        .w_full()
        .h_full()
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}

fn switch_scope(s: &mut AppState, scope: &'static str) {
    if s.services_scope == scope {
        return;
    }
    s.services_scope = scope.into();
    s.services.clear();
    s.services_loaded = false;
    s.services_error = None;
    s.services_logs = None;
    s.service_logs_loading = false;
    s.service_logs_error = None;
    s.service_logs_target = None;
    s.service_detail = None;
    s.service_detail_loading = false;
    s.service_detail_error = None;
    s.service_selected = None;
    s.service_busy = false;
    s.send(NetCmd::ServicesList {
        scope: scope.into(),
    });
}

fn resolve_log_target(s: &AppState, name: &str) -> (String, String) {
    let scope = s
        .services
        .iter()
        .find(|svc| svc.name == name)
        .map(|svc| svc.scope.clone())
        .or_else(|| {
            s.service_detail
                .as_ref()
                .filter(|d| d.name == name)
                .map(|d| d.scope.clone())
        })
        .or_else(|| {
            s.service_logs_target
                .as_ref()
                .filter(|(n, _)| n == name)
                .map(|(_, sc)| sc.clone())
        })
        .unwrap_or_else(|| s.services_scope.clone());
    (name.to_string(), scope)
}

fn open_logs(s: &mut AppState, name: String, scope: String) {
    if s.confirm.is_some() || s.step_up.is_some() || s.service_logs_loading {
        return;
    }
    let prefs = log_prefs(s);
    let same = s.service_logs_target.as_ref() == Some(&(name.clone(), scope.clone()))
        && s.services_logs.as_ref().is_some_and(|(n, _)| *n == name);
    if !same {
        s.services_logs = None;
    }
    s.request_service_logs(name, scope, prefs.lines, prefs.since, prefs.priority);
    // Bring the freshly opened journal into view instead of leaving it below the fold.
    s.scroll_to = Some("svc-logs-panel".into());
}

#[derive(Clone, Copy)]
enum LogChange {
    Lines(u32),
    Priority(Option<&'static str>),
    Since(Option<&'static str>),
}

fn update_logs(s: &mut AppState, target: &Option<(String, String)>, change: LogChange) {
    let Some((name, scope)) = target.clone() else {
        return;
    };
    if s.confirm.is_some() || s.step_up.is_some() || s.service_logs_loading {
        return;
    }
    match change {
        LogChange::Lines(lines) => s.service_logs_lines = lines,
        LogChange::Priority(priority) => s.service_logs_priority = priority.map(str::to_string),
        LogChange::Since(since) => s.service_logs_since = since.map(str::to_string),
    }
    let prefs = log_prefs(s);
    s.request_service_logs(name, scope, prefs.lines, prefs.since, prefs.priority);
}

fn refresh_logs(s: &mut AppState, target: &Option<(String, String)>) {
    let Some((name, scope)) = target.clone() else {
        return;
    };
    if s.confirm.is_some() || s.step_up.is_some() || s.service_logs_loading {
        return;
    }
    let prefs = log_prefs(s);
    s.request_service_logs(name, scope, prefs.lines, prefs.since, prefs.priority);
}

fn detail_panel(
    s: &AppState,
    selected: &Option<(String, String)>,
    p: &Palette,
    compact: bool,
) -> El {
    let mut panel = if compact {
        panel(p).w_full().min_w(0.0).gap(0.0).padding(16.0)
    } else {
        panel(p).w(430.0).min_w(0.0).gap(0.0).padding(20.0)
    };
    let detail = s.service_detail.as_ref().filter(|d| {
        !s.service_detail_loading
            && selected
                .as_ref()
                .is_some_and(|(name, scope)| d.name == *name && d.scope == *scope)
    });
    if s.service_detail_loading {
        let name = selected
            .as_ref()
            .map(|(name, _)| name.clone())
            .unwrap_or_else(|| "Свойства".into());
        panel = panel.child(detail_title(&name, "", None, p));
        panel = panel.child(muted("Загружаем свойства…", p).py(10.0));
        return panel;
    }
    if let Some(err) = &s.service_detail_error {
        let name = selected
            .as_ref()
            .map(|(name, _)| name.clone())
            .unwrap_or_else(|| "Свойства".into());
        panel = panel.child(detail_title(&name, "", None, p));
        let retry = selected.clone();
        panel = panel.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .py(10.0)
                .child(el().w(2.0).h(32.0).fill(p.danger))
                .child(
                    col()
                        .grow(1.0)
                        .gap(6.0)
                        .child(
                            text(format!("Не удалось получить свойства: {err}"))
                                .font(theme::font(12.5, 400.0))
                                .color(p.danger)
                                .wrap(),
                        )
                        .child(button_small("Повторить", p, BtnKind::Secondary).on_press(
                            move |s: &mut AppState| {
                                if let Some((name, scope)) = retry.clone()
                                    && !s.service_detail_loading
                                {
                                    s.request_service_show(name, scope);
                                }
                            },
                        )),
                ),
        );
        return panel;
    }
    let Some(detail) = detail else {
        panel = panel.child(
            muted(
                "Выберите службу в списке, чтобы открыть свойства и действия.",
                p,
            )
            .wrap()
            .py(4.0),
        );
        return panel;
    };
    let state_label = active_label(&detail.active, &detail.sub);
    let state_color = state_color(&detail.active, &detail.sub, p);
    let subtitle = join_dot(&[scope_label(&detail.scope), detail.description.clone()]);
    panel = panel.child(detail_title(
        &detail.name,
        &subtitle,
        Some((state_label.as_str(), state_color)),
        p,
    ));
    panel = panel.child(el().h(6.0));
    panel = panel.child(detail_properties(detail, p));
    panel = panel.child(el().h(10.0));
    panel = panel.child(detail_actions(detail, s.service_busy, p));
    panel
}

fn detail_title(name: &str, subtitle: &str, state: Option<(&str, Color)>, p: &Palette) -> El {
    let mut head = row().w_full().items_center().gap(8.0);
    head = head.child(
        text(name.to_string())
            .font(theme::font(15.0, 600.0))
            .color(p.text)
            .grow(1.0)
            .min_w(0.0)
            .truncate(),
    );
    if let Some((label, color)) = state {
        if color == p.danger || color == p.warn {
            head = head.child(glyph(NavIcon::Warning, color, 14.0));
        }
        head = head.child(
            text(label.to_string())
                .font(theme::font(11.5, 500.0))
                .color(if color == p.muted { p.muted } else { color }),
        );
    }
    let mut title = col()
        .w_full()
        .gap(2.0)
        .pb(8.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(head);
    if !subtitle.is_empty() {
        title = title.child(small(subtitle.to_string(), p).wrap());
    }
    title
}

fn detail_properties(detail: &ServiceDetail, p: &Palette) -> El {
    let mut props = col().w_full().gap(0.0);
    let load_el = if detail.load == "loaded" {
        text(load_label(&detail.load))
            .font(theme::font(12.0, 400.0))
            .color(p.text)
    } else {
        muted(load_label(&detail.load), p)
    };
    props = props.child(prop_row("Загрузка юнита", load_el, p));
    let unit_file = match detail.unit_file_state.as_deref() {
        Some(state) => text(unit_file_label(state))
            .font(theme::font(12.0, 400.0))
            .color(p.text),
        None => muted("не задано", p),
    };
    props = props.child(prop_row("Автозагрузка", unit_file, p));
    let path = match &detail.fragment_path {
        Some(path) => text(path.clone())
            .font(theme::mono(11.0, 400.0))
            .color(p.text)
            .wrap_anywhere(),
        None => muted("не задано", p),
    };
    props = props.child(long_prop_row("Файл юнита", path, p));
    let exec = match &detail.exec_main {
        Some(exec) => text(exec.clone())
            .font(theme::mono(11.0, 400.0))
            .color(p.text)
            .wrap(),
        None => muted("не задано", p),
    };
    props = props.child(prop_row("ExecStart", exec, p));
    props = props.child(
        row()
            .w_full()
            .items_start()
            .gap(12.0)
            .py(6.0)
            .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
            .child(stat_cell(
                "MainPID",
                detail.main_pid.map(|x| x.to_string()),
                p,
            ))
            .child(stat_cell(
                "Память",
                detail.memory_current.map(format_bytes),
                p,
            ))
            .child(stat_cell(
                "Задачи",
                detail
                    .tasks_current
                    .map(|x| plural_u64(x, "задача", "задачи", "задач")),
                p,
            )),
    );
    if let Some(result) = &detail.result {
        let color = if result == "success" { p.ok } else { p.danger };
        props = props.child(prop_row(
            "Результат",
            text(result.clone())
                .font(theme::mono(11.5, 500.0))
                .color(color),
            p,
        ));
    }
    props
}

fn prop_row(label: &str, value: El, p: &Palette) -> El {
    row()
        .w_full()
        .items_start()
        .gap(10.0)
        .py(4.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(label.to_string())
                .font(theme::font(11.5, 400.0))
                .color(p.muted)
                .w(92.0),
        )
        .child(col().grow(1.0).min_w(0.0).child(value))
}

fn long_prop_row(label: &str, value: El, p: &Palette) -> El {
    col()
        .w_full()
        .gap(2.0)
        .py(4.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(label.to_string())
                .font(theme::font(11.5, 400.0))
                .color(p.muted),
        )
        .child(value)
}

fn stat_cell(label: &str, value: Option<String>, p: &Palette) -> El {
    let known = value.is_some();
    col()
        .grow(1.0)
        .min_w(0.0)
        .gap(1.0)
        .child(
            text(label.to_string())
                .font(theme::font(11.0, 400.0))
                .color(p.muted),
        )
        .child(mono(
            value.unwrap_or_else(|| "нет".into()),
            11.5,
            if known { p.text } else { p.muted },
        ))
}

fn detail_actions(detail: &ServiceDetail, busy: bool, p: &Palette) -> El {
    let mut block = col()
        .w_full()
        .gap(10.0)
        .pt(12.0)
        .border_sides([1.0, 0.0, 0.0, 0.0], p.border);
    let mut heading = row().w_full().items_center().gap(8.0).child(
        text("Действия".to_string())
            .font(theme::font(12.5, 600.0))
            .color(p.text),
    );
    if busy {
        heading = heading.child(small("Выполняется действие…", p));
    }
    block = block.child(heading);
    let mut actions = row().w_full().items_center().gap(8.0).flex_wrap();
    if detail.load != "loaded" {
        return block.child(muted("Служба не загружена: действия недоступны.", p));
    }
    let name = detail.name.clone();
    let scope = detail.scope.clone();
    let active = detail.active == "active";
    if active {
        actions = actions.child(confirm_action_button(
            "Остановить",
            p.danger,
            &name,
            &scope,
            "stop",
            busy,
            p,
        ));
    } else {
        actions = actions.child(direct_action_button(
            "Запустить",
            p.ok,
            &name,
            &scope,
            "start",
            busy,
            p,
        ));
    }
    actions = actions.child(confirm_action_button(
        "Перезапустить",
        p.text,
        &name,
        &scope,
        "restart",
        busy,
        p,
    ));
    if active {
        actions = actions.child(direct_action_button(
            "Перечитать конфиг",
            p.text,
            &name,
            &scope,
            "reload",
            busy,
            p,
        ));
    }
    let enabled = matches!(
        detail.unit_file_state.as_deref(),
        Some("enabled" | "enabled-runtime")
    );
    if enabled {
        actions = actions.child(confirm_action_button(
            "Отключить",
            p.text,
            &name,
            &scope,
            "disable",
            busy,
            p,
        ));
    } else {
        actions = actions.child(direct_action_button(
            "Включить",
            p.text,
            &name,
            &scope,
            "enable",
            busy,
            p,
        ));
    }
    let failed = detail.active == "failed"
        || detail
            .result
            .as_deref()
            .is_some_and(|result| result != "success");
    if failed {
        actions = actions.child(confirm_action_button(
            "Сбросить ошибки",
            p.muted,
            &name,
            &scope,
            "reset-failed",
            busy,
            p,
        ));
    }
    // The journal has a dedicated button in every service row; actions stay focused on
    // state changes instead of repeating it here.
    block.child(actions)
}

fn direct_action_button(
    label: &str,
    color: Color,
    name: &str,
    scope: &str,
    action: &'static str,
    busy: bool,
    p: &Palette,
) -> El {
    let name = name.to_string();
    let scope = scope.to_string();
    let (icon, kind) = action_style(action, color, p);
    button_small_with_icon(label, icon, p, kind)
        .key(format!("svc-action-{scope}-{name}-{action}"))
        .disabled(busy)
        .on_press(move |s: &mut AppState| {
            if s.confirm.is_some() || s.step_up.is_some() || s.service_busy {
                return;
            }
            s.service_busy = true;
            s.send(NetCmd::ServiceAction {
                name: name.clone(),
                scope: scope.clone(),
                action: action.into(),
            });
        })
}

fn action_style(action: &str, _color: Color, _p: &Palette) -> (NavIcon, BtnKind) {
    match action {
        "start" => (NavIcon::Play, BtnKind::Primary),
        "stop" => (NavIcon::Stop, BtnKind::DangerOutline),
        "enable" => (NavIcon::Power, BtnKind::Secondary),
        "disable" => (NavIcon::Power, BtnKind::Secondary),
        "restart" | "reload" | "reset-failed" => (NavIcon::Refresh, BtnKind::Secondary),
        _ => (NavIcon::Refresh, BtnKind::Secondary),
    }
}

fn confirm_action_button(
    label: &str,
    color: Color,
    name: &str,
    scope: &str,
    action: &'static str,
    busy: bool,
    p: &Palette,
) -> El {
    let name = name.to_string();
    let scope = scope.to_string();
    let (icon, kind) = action_style(action, color, p);
    button_small_with_icon(label, icon, p, kind)
        .key(format!("svc-action-{scope}-{name}-{action}"))
        .disabled(busy)
        .on_press(move |s: &mut AppState| {
            confirm_service_action(s, name.clone(), scope.clone(), action);
        })
}

fn confirm_service_action(s: &mut AppState, name: String, scope: String, action: &str) {
    if s.confirm.is_some() || s.step_up.is_some() || s.service_busy {
        return;
    }
    let Some(info) = action_confirm(action, &name, &scope) else {
        return;
    };
    s.confirm = Some(ConfirmDialog {
        title: info.title,
        message: info.message,
        confirm_label: info.label,
        action: PendingAction::ServiceAction {
            name,
            scope,
            action: action.into(),
        },
        danger: info.danger,
    });
}

struct ActionConfirm {
    title: String,
    message: String,
    label: String,
    danger: bool,
}

fn action_confirm(action: &str, name: &str, scope: &str) -> Option<ActionConfirm> {
    let note = if scope == "system" {
        " Для системной службы потребуется подтверждение TOTP."
    } else {
        ""
    };
    let (title, message, label, danger) = match action {
        "stop" => (
            format!("Остановить службу «{name}»?"),
            format!(
                "Служба будет остановлена, её процессы завершатся. Запустить её можно будет снова.{note}"
            ),
            "Остановить",
            true,
        ),
        "restart" => (
            format!("Перезапустить службу «{name}»?"),
            format!(
                "Служба будет остановлена и запущена заново, кратковременный простой неизбежен.{note}"
            ),
            "Перезапустить",
            false,
        ),
        "disable" => (
            format!("Отключить службу «{name}»?"),
            format!(
                "Служба будет исключена из автозагрузки. Уже запущенный процесс продолжит работу до остановки или перезагрузки.{note}"
            ),
            "Отключить",
            true,
        ),
        "reset-failed" => (
            format!("Сбросить ошибки службы «{name}»?"),
            format!(
                "Состояние failed будет снято, и службу можно будет снова запустить. Автозапуск не изменится.{note}"
            ),
            "Сбросить",
            false,
        ),
        _ => return None,
    };
    Some(ActionConfirm {
        title,
        message,
        label: label.into(),
        danger,
    })
}

fn logs_section(s: &AppState, target: &Option<(String, String)>, p: &Palette) -> El {
    let log_name = target
        .as_ref()
        .map(|(name, _)| name.clone())
        .unwrap_or_default();
    let mut panel = panel(p)
        .w_full()
        .gap(10.0)
        .padding(20.0)
        .key("svc-logs-panel")
        .transition(motion::swap())
        .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT);
    let retry_target = target.clone();
    let mut head = row().w_full().items_center().flex_wrap().gap(10.0).child(
        text(format!("Журнал · {log_name}"))
            .font(theme::font(13.0, 500.0))
            .color(p.text),
    );
    if s.service_logs_loading {
        head = head.child(muted(
            if s.services_logs.is_some() {
                "Обновляем журнал…"
            } else {
                "Загружаем журнал…"
            },
            p,
        ));
    }
    head = head
        .child(el().grow(1.0))
        .child(
            button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                .key("svc-logs-refresh")
                .on_press(move |s: &mut AppState| {
                    refresh_logs(s, &retry_target);
                }),
        )
        .child(
            button_small("Закрыть", p, BtnKind::Secondary)
                .key("svc-logs-close")
                .on_press(|s: &mut AppState| {
                    s.services_logs = None;
                    s.service_logs_loading = false;
                    s.service_logs_error = None;
                    s.service_logs_target = None;
                }),
        );
    panel = panel.child(head);

    if let Some(err) = &s.service_logs_error {
        let retry_target = target.clone();
        panel = panel.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .py(4.0)
                .child(el().w(2.0).h(32.0).fill(p.danger))
                .child(
                    col()
                        .grow(1.0)
                        .gap(4.0)
                        .child(
                            text(format!("Не удалось загрузить журнал: {err}"))
                                .font(theme::font(12.5, 400.0))
                                .color(p.danger)
                                .wrap(),
                        )
                        .child(button_small("Повторить", p, BtnKind::Secondary).on_press(
                            move |s: &mut AppState| {
                                refresh_logs(s, &retry_target);
                            },
                        )),
                ),
        );
    }

    let mut controls = row().w_full().items_center().gap(14.0).flex_wrap();
    let mut lines_group = segmented(p);
    for lines in LOG_LINES {
        let lines_target = target.clone();
        lines_group = lines_group.child(
            segment(
                "svc-log-lines",
                &format!("{lines}"),
                s.service_logs_lines == lines,
                p,
            )
            .key(format!("log-lines-{lines}"))
            .on_press(move |s: &mut AppState| {
                update_logs(s, &lines_target, LogChange::Lines(lines));
            }),
        );
    }
    controls = controls.child(
        row()
            .items_center()
            .gap(8.0)
            .child(control_label("Строк", p))
            .child(lines_group),
    );
    let mut prio_group = segmented(p);
    for (priority, label, key) in [
        (None, "Все", "all"),
        (Some("warning"), "Предупреждения", "warning"),
        (Some("err"), "Ошибки", "err"),
    ] {
        let priority_target = target.clone();
        prio_group = prio_group.child(
            segment(
                "svc-log-priority",
                label,
                s.service_logs_priority.as_deref() == priority,
                p,
            )
            .key(format!("log-priority-{key}"))
            .on_press(move |s: &mut AppState| {
                update_logs(s, &priority_target, LogChange::Priority(priority));
            }),
        );
    }
    controls = controls.child(
        row()
            .items_center()
            .gap(8.0)
            .child(control_label("Приоритет", p))
            .child(prio_group),
    );
    let mut since_group = segmented(p);
    for (since, label, key) in [
        (None, "Всё время", "all"),
        (Some("15 minutes ago"), "15 мин", "15m"),
        (Some("1 hour ago"), "1 ч", "1h"),
        (Some("24 hours ago"), "24 ч", "24h"),
    ] {
        let since_target = target.clone();
        since_group = since_group.child(
            segment(
                "svc-log-since",
                label,
                s.service_logs_since.as_deref() == since,
                p,
            )
            .key(format!("log-since-{key}"))
            .on_press(move |s: &mut AppState| {
                update_logs(s, &since_target, LogChange::Since(since));
            }),
        );
    }
    controls = controls.child(
        row()
            .items_center()
            .gap(8.0)
            .child(control_label("Период", p))
            .child(since_group),
    );
    panel = panel.child(controls);

    let body = match &s.services_logs {
        Some((_, logs)) if !logs.is_empty() => logs.clone(),
        Some(_) => "Журнал пуст.".to_string(),
        None if s.service_logs_loading => "Загружаем журнал…".to_string(),
        None => "Журнал пуст.".to_string(),
    };
    panel = panel.child(
        col()
            .w_full()
            .h(160.0)
            .key("svc-logs-box")
            .scroll(ScrollSpec::stick_bottom())
            .fill(p.terminal_bg)
            .radius(14.0)
            .continuous_corners()
            .px(16.0)
            .py(12.0)
            .child(
                text(body)
                    .font(theme::mono(11.5, 400.0))
                    .color(p.terminal_fg)
                    .wrap(),
            ),
    );
    panel
}

fn control_label(label: &str, p: &Palette) -> El {
    text(label.to_string())
        .font(theme::font(11.5, 400.0))
        .color(p.muted)
        .pr(2.0)
}

fn state_color(active: &str, sub: &str, p: &Palette) -> Color {
    if active == "failed" || sub == "failed" || active == "error" {
        p.danger
    } else if active == "activating" || active == "deactivating" || active == "reloading" {
        p.warn
    } else if active == "active" {
        p.text
    } else {
        p.muted
    }
}

fn scope_label(scope: &str) -> String {
    if scope == "system" {
        "системная".into()
    } else {
        "пользовательская".into()
    }
}

fn load_label(load: &str) -> String {
    match load {
        "loaded" => "загружена".into(),
        "not-found" => "не найдена".into(),
        "masked" => "замаскирована".into(),
        "error" => "ошибка загрузки".into(),
        "bad-setting" => "ошибка конфигурации".into(),
        other => other.to_string(),
    }
}

fn unit_file_label(state: &str) -> String {
    match state {
        "enabled" => "включена".into(),
        "enabled-runtime" => "включена до перезагрузки".into(),
        "disabled" => "отключена".into(),
        "static" => "статическая".into(),
        "masked" => "замаскирована".into(),
        "masked-runtime" => "замаскирована до перезагрузки".into(),
        "indirect" => "косвенная".into(),
        "generated" => "сгенерирована".into(),
        "transient" => "временная".into(),
        "linked" => "ссылка".into(),
        "linked-runtime" => "ссылка до перезагрузки".into(),
        "alias" => "псевдоним".into(),
        "bad" => "повреждена".into(),
        other => other.to_string(),
    }
}

fn plural_u64(n: u64, one: &str, few: &str, many: &str) -> String {
    let tail = n % 100;
    let word = if (11..=14).contains(&tail) {
        many
    } else {
        match n % 10 {
            1 => one,
            2..=4 => few,
            _ => many,
        }
    };
    format!("{n} {word}")
}

fn unit_state(svc: &ServiceInfo) -> String {
    match svc.load.as_str() {
        "loaded" => active_label(&svc.active, &svc.sub),
        "not-found" => "не найдена".into(),
        "masked" => "замаскирована".into(),
        "error" => "ошибка загрузки".into(),
        "bad-setting" => "ошибка конфигурации".into(),
        other => format!("{} · {}", other, active_label(&svc.active, &svc.sub)),
    }
}

fn active_label(active: &str, sub: &str) -> String {
    match active {
        "active" => "работает".into(),
        "inactive" if sub == "dead" => "остановлена".into(),
        "inactive" => "неактивна".into(),
        "failed" => "ошибка".into(),
        "activating" => "запускается".into(),
        "deactivating" => "останавливается".into(),
        "reloading" => "перечитывает конфиг".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_map_systemd_states() {
        assert_eq!(load_label("loaded"), "загружена");
        assert_eq!(load_label("masked"), "замаскирована");
        assert_eq!(load_label("custom"), "custom");
        assert_eq!(unit_file_label("enabled"), "включена");
        assert_eq!(unit_file_label("disabled"), "отключена");
        assert_eq!(unit_file_label("static"), "статическая");
        assert_eq!(unit_file_label("unknown"), "unknown");
        assert_eq!(active_label("active", "running"), "работает");
        assert_eq!(active_label("failed", "failed"), "ошибка");
        assert_eq!(active_label("inactive", "dead"), "остановлена");
    }

    #[test]
    fn confirm_texts_name_object_and_effect() {
        let stop = action_confirm("stop", "nginx.service", "user").expect("stop confirm");
        assert_eq!(stop.title, "Остановить службу «nginx.service»?");
        assert!(stop.message.contains("остановлена"));
        assert!(!stop.message.contains("TOTP"));
        assert_eq!(stop.label, "Остановить");
        assert!(stop.danger);

        let restart =
            action_confirm("restart", "nginx.service", "system").expect("restart confirm");
        assert!(restart.message.contains("заново"));
        assert!(restart.message.contains("TOTP"));
        assert!(!restart.danger);

        let disable = action_confirm("disable", "nginx.service", "user").expect("disable confirm");
        assert!(disable.message.contains("автозагрузки"));
        assert!(disable.danger);

        let reset = action_confirm("reset-failed", "nginx.service", "system")
            .expect("reset-failed confirm");
        assert!(reset.message.contains("failed"));
        assert!(reset.message.contains("TOTP"));
        assert!(!reset.danger);
        assert_eq!(reset.label, "Сбросить");

        assert!(action_confirm("start", "nginx.service", "user").is_none());
        assert!(action_confirm("reload", "nginx.service", "user").is_none());
        assert!(action_confirm("enable", "nginx.service", "user").is_none());
    }

    #[test]
    fn plural_tasks() {
        assert_eq!(plural_u64(1, "задача", "задачи", "задач"), "1 задача");
        assert_eq!(plural_u64(32, "задача", "задачи", "задач"), "32 задачи");
        assert_eq!(plural_u64(11, "задача", "задачи", "задач"), "11 задач");
    }

    fn app_view(s: &AppState, cx: &mut Cx<AppState>) -> El {
        view(s, cx, &theme::base_light())
    }

    fn click(rt: &mut rune::Runtime<AppState>, key: &str) {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("missing {key}"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
    }

    #[test]
    fn screen_actions_update_selection_and_log_state() {
        let mut s = AppState::new();
        s.services_loaded = true;
        s.services = vec![ServiceInfo {
            name: "nginx.service".into(),
            scope: "user".into(),
            load: "loaded".into(),
            active: "active".into(),
            sub: "running".into(),
            description: "Web".into(),
        }];
        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        click(&mut rt, "svc-select-user-nginx.service");
        assert_eq!(
            rt.state.service_selected,
            Some(("nginx.service".into(), "user".into()))
        );
        assert!(rt.state.service_detail_loading);

        rt.state.service_detail_loading = false;
        rt.frame(0.0);
        click(&mut rt, "svc-logs-open-user-nginx.service");
        assert_eq!(
            rt.state.service_logs_target,
            Some(("nginx.service".into(), "user".into()))
        );
        assert!(rt.state.service_logs_loading);

        rt.state.apply_event(crate::net::NetEvent::ServiceLogs {
            name: "nginx.service".into(),
            scope: "user".into(),
            logs: "line".into(),
        });
        rt.frame(0.0);
        click(&mut rt, "log-lines-300");
        assert_eq!(rt.state.service_logs_lines, 300);
        assert!(rt.state.service_logs_loading);
    }

    #[test]
    fn log_preferences_and_selection_live_in_app_state() {
        let mut s = AppState::new();
        let target = Some(("nginx.service".to_string(), "user".to_string()));
        s.service_selected = target.clone();
        s.services_logs = Some(("nginx.service".into(), "line".into()));
        update_logs(&mut s, &target, LogChange::Lines(300));
        assert_eq!(s.service_logs_lines, 300);
        assert!(s.service_logs_loading);
        s.service_logs_loading = false;
        update_logs(&mut s, &target, LogChange::Priority(Some("err")));
        assert_eq!(s.service_logs_priority.as_deref(), Some("err"));
        assert!(s.service_logs_loading);
        s.service_logs_loading = false;
        update_logs(&mut s, &target, LogChange::Since(Some("1 hour ago")));
        assert_eq!(s.service_logs_since.as_deref(), Some("1 hour ago"));
        assert!(s.service_logs_loading);

        s.service_logs_target = target;
        switch_scope(&mut s, "system");
        assert_eq!(s.services_scope, "system");
        assert!(s.service_selected.is_none());
        assert!(s.service_logs_target.is_none());
        assert_eq!(s.service_logs_lines, 300);
        assert_eq!(s.service_logs_priority.as_deref(), Some("err"));
        assert_eq!(s.service_logs_since.as_deref(), Some("1 hour ago"));
    }
    #[test]
    fn switch_scope_clears_old_list_and_ignores_late_log_events() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.services_scope = "user".into();
        s.services_loaded = true;
        s.services = vec![ServiceInfo {
            name: "demo-web.service".into(),
            scope: "user".into(),
            load: "loaded".into(),
            active: "active".into(),
            sub: "running".into(),
            description: "Demo web".into(),
        }];
        s.services_error = Some("old error".into());
        s.service_selected = Some(("demo-web.service".into(), "user".into()));
        s.service_detail = Some(crate::mock::demo_service_detail());
        s.services_logs = Some(("demo-web.service".into(), "old".into()));
        s.service_logs_target = Some(("demo-web.service".into(), "user".into()));
        s.service_logs_loading = true;
        s.service_busy = true;

        switch_scope(&mut s, "system");
        assert_eq!(s.services_scope, "system");
        assert!(s.services.is_empty());
        assert!(!s.services_loaded);
        assert!(s.services_error.is_none());
        assert!(s.service_selected.is_none());
        assert!(s.service_detail.is_none());
        assert!(s.services_logs.is_none());
        assert!(s.service_logs_target.is_none());
        assert!(!s.service_logs_loading);
        assert!(!s.service_busy);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::ServicesList { scope } if scope == "system"
        ));

        s.apply_event(crate::net::NetEvent::ServiceLogs {
            name: "demo-web.service".into(),
            scope: "user".into(),
            logs: "late".into(),
        });
        assert!(s.services_logs.is_none());
        assert!(s.service_logs_error.is_none());
        assert!(!s.service_logs_loading);

        s.apply_event(crate::net::NetEvent::ServiceLogsFailed {
            name: "demo-web.service".into(),
            scope: "user".into(),
            message: "late error".into(),
        });
        assert!(s.service_logs_error.is_none());

        // Error from the previous scope does not mark the new scope loaded.
        s.apply_event(crate::net::NetEvent::OpsError {
            target: "services:user".into(),
            message: "old scope error".into(),
        });
        assert!(!s.services_loaded);
        assert!(s.services_error.is_none());

        s.apply_event(crate::net::NetEvent::OpsError {
            target: "services:system".into(),
            message: "system error".into(),
        });
        assert!(s.services_loaded);
        assert_eq!(s.services_error.as_deref(), Some("system error"));
        assert!(s.services.is_empty());
    }

    #[test]
    fn closing_logs_while_in_flight_ignores_late_response() {
        let mut s = AppState::new();
        s.services_scope = "user".into();
        s.services_loaded = true;
        s.services = vec![ServiceInfo {
            name: "nginx.service".into(),
            scope: "user".into(),
            load: "loaded".into(),
            active: "active".into(),
            sub: "running".into(),
            description: "Web".into(),
        }];
        s.service_selected = Some(("nginx.service".into(), "user".into()));
        open_logs(&mut s, "nginx.service".into(), "user".into());
        assert_eq!(
            s.service_logs_target,
            Some(("nginx.service".into(), "user".into()))
        );
        assert!(s.service_logs_loading);

        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        click(&mut rt, "svc-logs-close");
        assert!(rt.state.service_logs_target.is_none());
        assert!(!rt.state.service_logs_loading);
        assert!(rt.state.services_logs.is_none());

        rt.state.apply_event(crate::net::NetEvent::ServiceLogs {
            name: "nginx.service".into(),
            scope: "user".into(),
            logs: "late".into(),
        });
        assert!(rt.state.services_logs.is_none());
        assert!(rt.state.service_logs_error.is_none());
        rt.state
            .apply_event(crate::net::NetEvent::ServiceLogsFailed {
                name: "nginx.service".into(),
                scope: "user".into(),
                message: "late error".into(),
            });
        assert!(rt.state.service_logs_error.is_none());
        assert!(!rt.state.service_logs_loading);
    }

    #[test]
    fn service_actions_set_busy_and_block_duplicates() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.services_scope = "user".into();
        s.services_loaded = true;
        s.services = vec![ServiceInfo {
            name: "nginx.service".into(),
            scope: "user".into(),
            load: "loaded".into(),
            active: "active".into(),
            sub: "running".into(),
            description: "Web".into(),
        }];
        s.service_selected = Some(("nginx.service".into(), "user".into()));
        let mut detail = crate::mock::demo_service_detail();
        detail.name = "nginx.service".into();
        s.service_detail = Some(detail);
        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        click(&mut rt, "svc-action-user-nginx.service-reload");
        assert!(rt.state.service_busy);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::ServiceAction { action, .. } if action == "reload"
        ));
        click(&mut rt, "svc-action-user-nginx.service-reload");
        assert!(rx.try_recv().is_err());
        rt.state
            .apply_event(crate::net::NetEvent::ServiceActionFinished {
                name: "nginx.service".into(),
                scope: "user".into(),
            });
        assert!(!rt.state.service_busy);
    }
}
