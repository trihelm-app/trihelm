//! Servers screen: the fleet control plane — local hub, enrolled nodes, enrollment
//! token issuance, remote health probe and node revocation.

use rune::{Cx, El, ScrollSpec, col, el, row, text};
use trihelm_protocol::FleetNodeInfo;

use crate::app::AppState;
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, area_chart, button_small, button_small_with_icon, format_bytes,
    format_datetime_ms, format_uptime, h1, h2, join_dot, kv, muted, panel, row_divider, small,
};

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let mut content = col().w_full().gap(16.0);

    content = content.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(12.0)
            .child(h1("Серверы", p))
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .on_press(|s: &mut AppState| s.refresh_fleet()),
            )
            .child(
                button_small_with_icon(
                    if s.fleet_join_busy {
                        "Создаём токен…"
                    } else {
                        "Подключить сервер"
                    },
                    NavIcon::Plus,
                    p,
                    BtnKind::Primary,
                )
                .on_press(|s: &mut AppState| {
                    if s.confirm.is_none() && s.step_up.is_none() {
                        s.create_fleet_join_token();
                    }
                }),
            ),
    );

    if let Some((token, expires_at)) = &s.fleet_join_token {
        content = content.child(join_panel(
            token,
            *expires_at,
            s.base_url.text.clone(),
            p,
            compact,
        ));
    } else if let Some(err) = &s.fleet_join_error {
        content = content.child(
            panel(p)
                .w_full()
                .gap(8.0)
                .child(h2("Не удалось создать join-токен", p))
                .child(muted(err.clone(), p).wrap())
                .child(
                    button_small("Повторить", p, BtnKind::Secondary)
                        .on_press(|s: &mut AppState| s.create_fleet_join_token()),
                ),
        );
    }

    let mut fleet = panel(p)
        .w_full()
        .gap(0.0)
        .padding(if compact { 14.0 } else { 18.0 });
    fleet = fleet.child(
        row().w_full().items_start().gap(12.0).child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(h2("Хаб и подключённые узлы", p))
                .child(
                    small(
                        "Узлы подключаются к хабу сами, без входящих портов и проброса NAT.",
                        p,
                    )
                    .wrap(),
                ),
        ),
    );
    fleet = fleet.child(el().h(10.0));

    if !s.fleet_loaded {
        fleet = fleet.child(muted("Загружаем список серверов…", p).py(12.0));
    } else if let Some(err) = &s.fleet_error {
        fleet = fleet
            .child(muted(format!("Не удалось получить список серверов: {err}"), p).py(10.0))
            .child(
                button_small("Повторить", p, BtnKind::Secondary)
                    .on_press(|s: &mut AppState| s.refresh_fleet()),
            );
    } else if s.fleet_nodes.is_empty() {
        fleet = fleet.child(muted("Серверы не найдены. Обновите список.", p).py(10.0));
    } else {
        fleet = fleet.child(header_row(p, compact));
        let count = s.fleet_nodes.len();
        for (idx, node) in s.fleet_nodes.iter().enumerate() {
            let selected = s.fleet_selected.as_deref() == Some(node.id.as_str());
            let active = match s.active_node.as_deref() {
                Some(id) => id == node.id,
                None => node.id == "local",
            };
            let mut r = node_row(node, selected, active, compact, p);
            if idx + 1 < count {
                r = r.border_sides([0.0, 0.0, 1.0, 0.0], p.border);
            }
            fleet = fleet.child(r);
        }
    }
    content = content.child(fleet);

    if let Some(selected) = s
        .fleet_selected
        .as_ref()
        .and_then(|id| s.fleet_nodes.iter().find(|n| &n.id == id))
    {
        content = content.child(detail_panel(s, selected, p, compact));
    }

    col()
        .w_full()
        .h_full()
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}

fn join_panel(token: &str, expires_at: u64, hub_url: String, p: &Palette, compact: bool) -> El {
    let hub = if hub_url.trim().is_empty() {
        "<URL этого хаба>".to_string()
    } else {
        hub_url
    };
    let toml = format!(
        "[fleet]\nhub_url = \"{hub}\"\nhub_pin = \"<SHA-256 сертификата хаба>\"\njoin_token = \"{token}\""
    );
    let mut body = panel(p)
        .w_full()
        .gap(10.0)
        .child(h2("Подключение нового сервера", p))
        .child(
            muted(
                "Токен одноразовый и показывается только сейчас. Добавьте блок в trihelm.toml на новом сервере и перезапустите trihelm-agent.",
                p,
            )
            .wrap(),
        )
        .child(
            small(
                format!("Действует до {}", format_datetime_ms(expires_at as i64)),
                p,
            ),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .padding(12.0)
                .fill(p.surface_alt)
                .radius(12.0)
                .continuous_corners()
                .child(small("trihelm.toml", p))
                .child(
                    text(toml)
                        .font(theme::mono(11.5, 400.0))
                        .color(p.text)
                        .wrap(),
                ),
        );
    let action = button_small("Скрыть токен", p, BtnKind::Secondary)
        .on_press(|s: &mut AppState| s.dismiss_fleet_join_token());
    body = if compact {
        body.child(action)
    } else {
        body.child(row().w_full().justify_end().child(action))
    };
    body
}

fn header_row(p: &Palette, compact: bool) -> El {
    if compact {
        return el().h(0.0);
    }
    row()
        .w_full()
        .items_center()
        .gap(12.0)
        .py(6.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(el().w(10.0))
        .child(small("СЕРВЕР", p).grow(1.0))
        .child(small("ВЕРСИЯ", p).w(90.0))
        .child(small("ПОСЛЕДНЯЯ АКТИВНОСТЬ", p).w(190.0))
        .child(el().w(190.0))
}

fn status_dot(online: bool, p: &Palette) -> El {
    row().w(10.0).h(10.0).items_center().justify_center().child(
        el().w(8.0)
            .h(8.0)
            .radius(4.0)
            .fill(if online { p.ok } else { p.muted }),
    )
}

fn node_row(node: &FleetNodeInfo, selected: bool, active: bool, compact: bool, p: &Palette) -> El {
    let select_id = node.id.clone();
    let probe_id = node.id.clone();
    let revoke_id = node.id.clone();
    let is_remote = node.id != "local";
    let mut r = row()
        .w_full()
        .items_center()
        .gap(12.0)
        .py(10.0)
        .radius(10.0)
        .continuous_corners();
    if selected {
        r = r.fill(p.surface_alt);
    }

    let mut main = row()
        .grow(1.0)
        .min_w(0.0)
        .items_center()
        .gap(10.0)
        .key(format!("fleet-node-{}", node.id))
        .focusable(true)
        .role("button")
        .focus_ring(1.5, -1.5, p.accent)
        .hover(p.surface_alt)
        .on_press(move |s: &mut AppState| {
            if s.confirm.is_none() && s.step_up.is_none() {
                s.select_fleet_node(select_id.clone());
            }
        })
        .child(status_dot(node.online, p))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .items_center()
                        .gap(8.0)
                        .child(
                            text(node.name.clone())
                                .font(theme::font(13.5, 600.0))
                                .color(p.text)
                                .truncate(),
                        )
                        .child(
                            text(if node.online {
                                "в сети"
                            } else {
                                "не в сети"
                            })
                            .font(theme::font(11.5, 500.0))
                            .color(if node.online {
                                p.ok
                            } else {
                                p.muted
                            }),
                        ),
                )
                .child(
                    small(
                        format!(
                            "{} · {}{}",
                            node.id,
                            if node.modules.is_empty() {
                                "модули не заявлены".to_string()
                            } else {
                                format!("модулей: {}", node.modules.len())
                            },
                            if active {
                                " · управление открыто"
                            } else {
                                ""
                            }
                        ),
                        p,
                    )
                    .truncate(),
                ),
        );

    if !compact {
        main = main
            .child(
                text(node.version.clone().unwrap_or_else(|| "—".into()))
                    .font(theme::mono(11.5, 400.0))
                    .color(p.text)
                    .w(90.0),
            )
            .child(
                text(if node.online {
                    "сейчас".into()
                } else {
                    format_datetime_ms(node.last_seen_at as i64)
                })
                .font(theme::mono(11.0, 400.0))
                .color(p.muted)
                .w(190.0),
            );
    }

    if compact {
        let mut stack = col().w_full().gap(6.0).py(10.0).child(main);
        if is_remote {
            stack = stack.child(
                row()
                    .w_full()
                    .justify_end()
                    .gap(6.0)
                    .child(button_small("Проверить", p, BtnKind::Secondary).on_press(
                        move |s: &mut AppState| {
                            if s.confirm.is_none() && s.step_up.is_none() {
                                s.select_fleet_node(probe_id.clone());
                            }
                        },
                    ))
                    .child(
                        button_small("Отозвать", p, BtnKind::DangerOutline).on_press(
                            move |s: &mut AppState| {
                                if s.confirm.is_none() && s.step_up.is_none() {
                                    s.revoke_fleet_node(revoke_id.clone());
                                }
                            },
                        ),
                    ),
            );
        }
        return stack;
    }

    r = r.child(main);
    if is_remote {
        r = r.child(
            row()
                .items_center()
                .gap(6.0)
                .child(button_small("Проверить", p, BtnKind::Secondary).on_press(
                    move |s: &mut AppState| {
                        if s.confirm.is_none() && s.step_up.is_none() {
                            s.select_fleet_node(probe_id.clone());
                        }
                    },
                ))
                .child(
                    button_small("Отозвать", p, BtnKind::DangerOutline).on_press(
                        move |s: &mut AppState| {
                            if s.confirm.is_none() && s.step_up.is_none() {
                                s.revoke_fleet_node(revoke_id.clone());
                            }
                        },
                    ),
                ),
        );
    } else {
        r = r.child(small("этот сервер", p));
    }
    r
}

fn detail_panel(s: &AppState, node: &FleetNodeInfo, p: &Palette, compact: bool) -> El {
    let is_active = match s.active_node.as_deref() {
        Some(id) => id == node.id,
        None => node.id == "local",
    };
    let node_id = node.id.clone();
    let is_local = node.id == "local";
    let mut body = panel(p)
        .w_full()
        .gap(0.0)
        .padding(if compact { 14.0 } else { 18.0 });
    body = body
        .child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(10.0)
                .child(status_dot(node.online, p))
                .child(h2(&node.name, p))
                .child(el().grow(1.0))
                .child(small(
                    if node.online {
                        "в сети"
                    } else {
                        "не в сети"
                    },
                    p,
                ))
                .child(if is_active && is_local {
                    small("активный сервер", p)
                } else if is_active {
                    button_small("Вернуться на локальный", p, BtnKind::Secondary)
                        .on_press(|s: &mut AppState| s.switch_active_node(None))
                } else if is_local {
                    button_small("Управлять сервером", p, BtnKind::Primary)
                        .on_press(|s: &mut AppState| s.switch_active_node(None))
                } else {
                    button_small("Управлять сервером", p, BtnKind::Primary).on_press(
                        move |s: &mut AppState| s.switch_active_node(Some(node_id.clone())),
                    )
                }),
        )
        .child(el().h(8.0))
        .child(kv("ID", &node.id, p))
        .child(row_divider(p))
        .child(kv("Версия", node.version.as_deref().unwrap_or("—"), p))
        .child(row_divider(p))
        .child(kv(
            "Протокол",
            &node
                .protocol
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".into()),
            p,
        ))
        .child(row_divider(p))
        .child(kv(
            "Последняя активность",
            &format_datetime_ms(node.last_seen_at as i64),
            p,
        ))
        .child(row_divider(p))
        .child(kv(
            "Модули",
            &if node.modules.is_empty() {
                "—".to_string()
            } else {
                node.modules
                    .iter()
                    .map(|m| m.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            p,
        ));

    if node.id == "local" {
        body = body
            .child(row_divider(p))
            .child(kv("Роль", "локальный хаб", p))
            .child(row_divider(p))
            .child(history_section(s, node, p));
        return body;
    }

    body = body.child(el().h(6.0));
    if s.fleet_probe_busy {
        body = body.child(muted("Проверяем узел через хаб…", p).py(6.0));
    } else if let Some(err) = &s.fleet_probe_error {
        body = body.child(muted(format!("Проверка не удалась: {err}"), p).py(6.0));
    } else if let Some(probe) = &s.fleet_probe
        && probe.node_id == node.id
    {
        let mem_pct = if probe.mem_total > 0 {
            probe.mem_used as f32 / probe.mem_total as f32 * 100.0
        } else {
            0.0
        };
        let summary = join_dot(&[
            format!("хост {}", probe.hostname),
            format!("CPU {:.0}%", probe.cpu_pct).replace('.', ","),
            format!(
                "память {} / {} ({:.0}%)",
                format_bytes(probe.mem_used),
                format_bytes(probe.mem_total),
                mem_pct
            )
            .replace('.', ","),
            format!("аптайм {}", format_uptime(probe.uptime_s)),
        ]);
        body = body.child(row_divider(p)).child(
            col()
                .w_full()
                .gap(4.0)
                .py(8.0)
                .child(small("Состояние", p))
                .child(
                    text(summary)
                        .font(theme::mono(12.0, 400.0))
                        .color(p.text)
                        .wrap(),
                ),
        );
    }
    body.child(row_divider(p))
        .child(history_section(s, node, p))
}

fn downsample_series(values: &[f32], max: usize) -> Vec<f32> {
    if values.len() <= max || max == 0 {
        return values.to_vec();
    }
    let chunk = values.len().div_ceil(max);
    values
        .chunks(chunk)
        .map(|part| part.iter().sum::<f32>() / part.len() as f32)
        .collect()
}

fn history_section(s: &AppState, node: &FleetNodeInfo, p: &Palette) -> El {
    let mut section = col()
        .w_full()
        .gap(4.0)
        .py(8.0)
        .child(small("История здоровья", p));
    if s.fleet_history_busy {
        return section.child(muted("Загружаем историю…", p));
    }
    if let Some(err) = &s.fleet_history_error {
        return section.child(muted(format!("История недоступна: {err}"), p).wrap());
    }
    let Some(history) = s.fleet_history.as_ref().filter(|h| h.node_id == node.id) else {
        return section;
    };
    if history.points.is_empty() {
        return section.child(
            muted(
                "Замеров пока нет: фоновый сбор идёт раз в минуту, а также после каждого опроса узла.",
                p,
            )
            .wrap(),
        );
    }
    let cpu: Vec<f32> = history
        .points
        .iter()
        .filter_map(|point| point.cpu_pct)
        .collect();
    let mem: Vec<f32> = history
        .points
        .iter()
        .filter_map(|point| match (point.mem_used, point.mem_total) {
            (Some(used), Some(total)) if total > 0 => {
                Some((used as f32 / total as f32 * 100.0).clamp(0.0, 100.0))
            }
            _ => None,
        })
        .collect();
    let uptime = history
        .uptime_pct
        .map(|v| format!("{v:.1}%").replace('.', ","))
        .unwrap_or_else(|| "—".into());
    let mut facts = vec![
        format!("замеров: {}", history.points.len()),
        format!("доступность: {uptime}"),
    ];
    if let Some(v) = cpu.last() {
        facts.push(format!("CPU {v:.0}%").replace('.', ","));
    }
    if let Some(v) = mem.last() {
        facts.push(format!("память {v:.0}%").replace('.', ","));
    }
    section = section.child(
        text(join_dot(&facts))
            .font(theme::mono(11.5, 400.0))
            .color(p.muted)
            .wrap(),
    );
    if !cpu.is_empty() {
        let series = downsample_series(&cpu, 120);
        section = section.child(
            col()
                .w_full()
                .gap(2.0)
                .pt(4.0)
                .child(small("CPU, %", p))
                .child(el().w_full().h(58.0).child(area_chart(
                    &series,
                    640.0,
                    52.0,
                    p.text,
                    Some(100.0),
                    0.06,
                ))),
        );
    }
    if !mem.is_empty() {
        let series = downsample_series(&mem, 120);
        section = section.child(col().w_full().gap(2.0).child(small("Память, %", p)).child(
            el().w_full().h(58.0).child(area_chart(
                &series,
                640.0,
                52.0,
                p.accent,
                Some(100.0),
                0.06,
            )),
        ));
    }
    section
}
