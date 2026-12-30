//! Monitor screen: dark instrument telemetry with one main chart, slim core bars and a quiet process table.

use rune::{Color, Cx, El, GridTrack, ScrollSpec, col, el, row, text};
use trihelm_protocol::{MonitorSnapshot, ProcessInfo};

use crate::app::{AppState, ConfirmDialog};
use crate::net::{NetCmd, PendingAction};
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, area_chart, button, button_small, button_with_icon, format_bytes,
    format_rate, glyph, h1, h2, join_dot, muted, plural, progress, responsive_table, rule_row_w,
    segment, segmented, small,
};

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let snap: MonitorSnapshot = s.snapshot.clone().unwrap_or_default();
    let mut root = col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .px(pad_x)
        .py(pad_y)
        .gap(0.0);

    let temp = snap
        .cpu
        .temp_c
        .or(snap.temps.package_c)
        .map(|t| format!("{t:.0} °C"));
    // Header: title, range tabs, live state, pause
    let title = h1("Монитор", p);
    let mut ranges = segmented(p);
    for r in ["15m", "1h", "24h", "7d", "30d", "90d"] {
        let range = r.to_string();
        let label = match r {
            "15m" => "15 мин",
            "1h" => "1 ч",
            "24h" => "24 ч",
            "7d" => "7 д",
            "30d" => "30 д",
            _ => "90 д",
        };
        ranges = ranges.child(
            segment("history-range", label, s.history_range == r, p)
                .key(format!("range-{r}"))
                .on_press(move |s: &mut AppState| {
                    s.history_range = range.clone();
                    s.remote_history_error = None;
                    s.send(NetCmd::History {
                        range: range.clone(),
                    });
                }),
        );
    }
    let pause = button_with_icon(
        if s.proc_paused {
            "Продолжить"
        } else {
            "Пауза"
        },
        if s.proc_paused {
            NavIcon::Play
        } else {
            NavIcon::Pause
        },
        p,
        BtnKind::Secondary,
    )
    .key("monitor-pause")
    .on_press(|s: &mut AppState| {
        s.proc_paused = !s.proc_paused;
        if !s.proc_paused {
            s.send(NetCmd::RefreshProcesses {
                sort: s.proc_sort.clone(),
                limit: 200,
                filter: s.proc_filter.text.clone(),
            });
        }
    });
    let header = if compact {
        col()
            .w_full()
            .gap(10.0)
            .child(
                row()
                    .w_full()
                    .items_center()
                    .child(title)
                    .child(el().grow(1.0))
                    .child(pause),
            )
            .child(ranges)
    } else {
        row()
            .w_full()
            .items_center()
            .gap(14.0)
            .child(title)
            .child(ranges)
            .child(el().grow(1.0))
            .child(pause)
    };
    root = root.child(header);
    // Live state and headline figures sit on their own line so the header fits 1080 px
    // without clipping the pause control, and the range tabs keep a stable row.
    let mut live = row().w_full().items_center().flex_wrap().gap(12.0).pt(8.0);
    if s.proc_paused {
        live = live.child(
            row()
                .items_center()
                .gap(6.0)
                .child(glyph(NavIcon::Warning, p.warn, 14.0))
                .child(
                    text("Пауза".to_string())
                        .font(theme::mono(11.5, 500.0))
                        .color(p.warn),
                ),
        );
    } else {
        live = live.child(
            text("обновление 1 с".to_string())
                .font(theme::mono(11.5, 500.0))
                .color(p.muted),
        );
    }
    live = live.child(
        text(join_dot(&[
            format!("CPU {:.0}%", snap.cpu.total_pct),
            format!("RAM {:.0}%", pct(snap.mem.used, snap.mem.total)),
            temp.unwrap_or_default(),
        ]))
        .font(theme::mono(11.5, 400.0))
        .color(p.muted),
    );
    root = root.child(live).child(el().h(8.0));

    // Chart series
    let cpu_series: Vec<f32> = if s.history_range == "15m" {
        s.history.iter().map(|x| x.cpu.total_pct).collect()
    } else {
        s.remote_history
            .as_ref()
            .filter(|h| h.range == s.history_range)
            .and_then(|h| h.series.iter().find(|x| x.name == "cpu.total"))
            .map(|x| x.points.iter().map(|pt| pt[1] as f32).collect())
            .unwrap_or_default()
    };

    // Left: CPU chart and 24 slim core bars
    let mut cpu_block = if compact {
        col().w_full().min_w(0.0).gap(0.0).py(14.0)
    } else {
        col()
            .grow(1.0)
            .min_w(0.0)
            .gap(0.0)
            .py(14.0)
            .border_sides([1.0, 0.0, 0.0, 0.0], p.border)
    };
    cpu_block = cpu_block.child(
        row()
            .w_full()
            .items_center()
            .gap(8.0)
            .child(h2("Процессор", p))
            .child(el().grow(1.0))
            .child(
                text(format!(
                    "{} · {} МГц",
                    plural(snap.cpu.cores_pct.len(), "поток", "потока", "потоков"),
                    snap.cpu.freq_mhz
                ))
                .font(theme::mono(11.5, 400.0))
                .color(p.muted),
            ),
    );
    let history_error = if s.history_range == "15m" {
        None
    } else {
        s.remote_history_error.as_deref()
    };
    if let Some(err) = history_error {
        let range = s.history_range.clone();
        cpu_block = cpu_block.child(
            row()
                .key("history-error")
                .w_full()
                .items_center()
                .gap(10.0)
                .py(6.0)
                .child(el().w(2.0).h(24.0).fill(p.danger))
                .child(
                    text(format!("Не удалось загрузить историю: {err}"))
                        .font(theme::font(12.5, 400.0))
                        .color(p.danger)
                        .grow(1.0)
                        .wrap(),
                )
                .child(
                    button_small("Повторить", p, BtnKind::Secondary)
                        .key("history-retry")
                        .on_press(move |s: &mut AppState| {
                            s.remote_history_error = None;
                            s.send(NetCmd::History {
                                range: range.clone(),
                            });
                        }),
                ),
        );
    }
    if cpu_series.len() < 2 {
        cpu_block = cpu_block.child(el().w_full().h(112.0).py(8.0).center().child(muted(
            if s.history_range == "15m" {
                "Накапливаем историю…"
            } else if history_error.is_some() {
                "История недоступна."
            } else {
                "Загружаем историю…"
            },
            p,
        )));
    } else {
        cpu_block = cpu_block.child(el().w_full().h(112.0).py(8.0).child(area_chart(
            &cpu_series,
            640.0,
            96.0,
            p.text,
            Some(100.0),
            0.06,
        )));
    }
    let cores = &snap.cpu.cores_pct;
    if cores.is_empty() {
        cpu_block = cpu_block.child(muted("Нет данных по ядрам", p));
    } else {
        let limit = if compact { 8 } else { 24 };
        if cores.len() > limit {
            cpu_block = cpu_block.child(small(
                format!("Показаны первые {limit} из {}", cores.len()),
                p,
            ));
        }
        let shown = cores.len().min(if compact { 8 } else { 24 });
        let tracks: Vec<GridTrack> = (0..shown).map(|_| GridTrack::new(0.0, 1.0)).collect();
        let mut core_row = col().w_full().py(6.0).grid_columns(&tracks);
        for (idx, val) in cores.iter().enumerate().take(shown) {
            let hot = *val >= 60.0;
            let color = if hot { p.warn } else { p.text };
            let bar_h = (val.clamp(0.0, 100.0) / 100.0 * 34.0).max(1.0);
            core_row = core_row.child(
                col()
                    .grid_place(idx, 1, 0, 1)
                    .w_full()
                    .items_center()
                    .gap(2.0)
                    .child(
                        text(format!("{:.0}", val))
                            .font(theme::mono(11.0, if hot { 600.0 } else { 400.0 }))
                            .color(if hot { p.warn } else { p.muted }),
                    )
                    .child(
                        col()
                            .w(5.0)
                            .h(34.0)
                            .fill(p.border)
                            .justify_end()
                            .child(el().w_full().h(bar_h).fill(color)),
                    )
                    .child(
                        text(format!("{idx}"))
                            .font(theme::mono(11.0, 400.0))
                            .color(p.muted),
                    ),
            );
        }
        cpu_block = cpu_block.child(core_row);
    }

    // Right: memory, disks, network
    let used_frac = if snap.mem.total > 0 {
        snap.mem.used as f32 / snap.mem.total as f32
    } else {
        0.0
    };
    let mut mem_block = if compact {
        col().w_full().min_w(0.0).gap(0.0).py(14.0)
    } else {
        col()
            .w(300.0)
            .gap(0.0)
            .py(14.0)
            .border_sides([1.0, 0.0, 0.0, 0.0], p.border)
    };
    mem_block = mem_block.child(
        row()
            .w_full()
            .items_center()
            .gap(8.0)
            .child(h2("Память", p))
            .child(el().grow(1.0))
            .child(
                text(format!(
                    "{} / {}",
                    format_bytes(snap.mem.used),
                    format_bytes(snap.mem.total)
                ))
                .font(theme::mono(11.5, 400.0))
                .color(p.muted),
            ),
    );
    mem_block = mem_block
        .child(rule_row_w(
            "Занято",
            used_frac,
            &format!("{:.0}%", used_frac * 100.0),
            p.text,
            p,
            72.0,
            110.0,
        ))
        .child(rule_row_w(
            "Кэш",
            if snap.mem.total > 0 {
                snap.mem.cached as f32 / snap.mem.total as f32
            } else {
                0.0
            },
            &format_bytes(snap.mem.cached),
            p.muted,
            p,
            72.0,
            110.0,
        ))
        .child(rule_row_w(
            "Swap",
            if snap.mem.swap_total > 0 {
                snap.mem.swap_used as f32 / snap.mem.swap_total as f32
            } else {
                0.0
            },
            &format_bytes(snap.mem.swap_used),
            p.muted,
            p,
            72.0,
            110.0,
        ));
    if let Some(psi) = &snap.psi {
        mem_block = mem_block.child(rule_row_w(
            "PSI",
            (psi.cpu_some10 / 100.0).clamp(0.0, 1.0),
            &format!(
                "{:.1} / {:.1} / {:.1}",
                psi.cpu_some10, psi.mem_some10, psi.io_some10
            )
            .replace('.', ","),
            p.muted,
            p,
            72.0,
            110.0,
        ));
    }

    let mut disk_block = if compact {
        col().w_full().min_w(0.0).gap(0.0).py(14.0)
    } else {
        col()
            .w(300.0)
            .gap(0.0)
            .py(14.0)
            .border_sides([1.0, 0.0, 0.0, 0.0], p.border)
    };
    let rx_now: u64 = snap.nets.iter().map(|n| n.rx_bps).sum();
    let tx_now: u64 = snap.nets.iter().map(|n| n.tx_bps).sum();
    disk_block = disk_block.child(
        row()
            .w_full()
            .items_center()
            .gap(8.0)
            .child(h2("Диск и сеть", p))
            .child(el().grow(1.0))
            .child(
                text(
                    snap.nets
                        .first()
                        .map(|n| n.name.clone())
                        .unwrap_or_else(|| "—".into()),
                )
                .font(theme::mono(11.5, 400.0))
                .color(p.muted),
            ),
    );
    for m in snap.mounts.iter().filter(|m| m.fs != "overlay").take(2) {
        let color = if m.used_pct > 85.0 { p.warn } else { p.text };
        disk_block = disk_block.child(rule_row_w(
            &m.mount,
            m.used_pct / 100.0,
            &format!("{} свободно", format_bytes(m.avail)),
            color,
            p,
            72.0,
            140.0,
        ));
    }
    let net_frac = snap
        .nets
        .first()
        .and_then(|n| n.speed_mbps)
        .filter(|s| *s > 0)
        .map(|s| ((rx_now + tx_now) as f32 * 8.0 / (s as f32 * 1_000_000.0)).clamp(0.0, 1.0))
        .unwrap_or(0.0);
    disk_block = disk_block.child(rule_row_w(
        "Сеть",
        net_frac,
        &format!("↓ {} ↑ {}", format_rate(rx_now), format_rate(tx_now)),
        p.text,
        p,
        72.0,
        140.0,
    ));

    let side = if compact {
        col()
            .w_full()
            .min_w(0.0)
            .gap(0.0)
            .child(mem_block)
            .child(disk_block)
    } else {
        col().w(300.0).gap(0.0).child(mem_block).child(disk_block)
    };
    let body = if compact {
        col()
            .w_full()
            .items_start()
            .gap(8.0)
            .child(cpu_block)
            .child(side)
    } else {
        row()
            .w_full()
            .items_start()
            .gap(24.0)
            .child(cpu_block)
            .child(side)
    };
    root = root.child(body);

    // Processes
    root = root.child(el().h(14.0));
    let mut procs_head = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(10.0)
        .child(h2("Процессы", p))
        .child(
            text(format!(
                "{} · сортировка: {}",
                s.procs_total,
                match s.proc_sort.as_str() {
                    "mem" => "память",
                    "pid" => "PID",
                    _ => "CPU",
                }
            ))
            .font(theme::mono(11.5, 400.0))
            .color(p.muted),
        );
    let mut sort_group = segmented(p);
    for (key, label) in [("cpu", "CPU"), ("mem", "Память"), ("pid", "PID")] {
        let k = key.to_string();
        sort_group = sort_group.child(
            segment("proc-sort", label, s.proc_sort == key, p)
                .key(format!("sort-{key}"))
                .on_press(move |s: &mut AppState| {
                    s.proc_sort = k.clone();
                    s.send(NetCmd::RefreshProcesses {
                        sort: s.proc_sort.clone(),
                        limit: 200,
                        filter: s.proc_filter.text.clone(),
                    });
                }),
        );
    }
    procs_head = procs_head.child(sort_group);
    procs_head = procs_head.child(el().grow(1.0));
    procs_head = procs_head.child(
        row()
            .items_center()
            .gap(4.0)
            .h(34.0)
            .pl(12.0)
            .pr(3.0)
            .fill(p.surface_alt)
            .border(1.0, p.border_strong)
            .radius(10.0)
            .continuous_corners()
            .child(
                rune::text_input(&s.proc_filter, theme::font(12.0, 400.0))
                    .single_line()
                    .key("proc-filter")
                    .label("Фильтр процессов")
                    .w(170.0)
                    .h(28.0)
                    .px(0.0)
                    .py(3.0)
                    .fill(Color::TRANSPARENT)
                    .border(0.0, Color::TRANSPARENT)
                    .placeholder("Фильтр: имя, PID…", p.muted)
                    .color(p.text)
                    .on_edit(|s: &mut AppState| &mut s.proc_filter)
                    .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.send(NetCmd::RefreshProcesses {
                            sort: s.proc_sort.clone(),
                            limit: 200,
                            filter: s.proc_filter.text.clone(),
                        });
                    }),
            )
            .child(
                button_small("Найти", p, BtnKind::Primary).on_press(|s: &mut AppState| {
                    s.send(NetCmd::RefreshProcesses {
                        sort: s.proc_sort.clone(),
                        limit: 200,
                        filter: s.proc_filter.text.clone(),
                    });
                }),
            ),
    );
    if !s.proc_filter.text.trim().is_empty() {
        procs_head = procs_head.child(button_small("Сбросить", p, BtnKind::Secondary).on_press(
            |s: &mut AppState| {
                s.proc_filter = rune::TextEdit::new("");
                s.send(NetCmd::RefreshProcesses {
                    sort: s.proc_sort.clone(),
                    limit: 200,
                    filter: String::new(),
                });
            },
        ));
    }
    root = root.child(procs_head);
    root = root.child(el().h(8.0));
    let mut table = col().w_full().min_w(0.0);
    table = table.child(
        row()
            .w_full()
            .min_w(720.0)
            .items_center()
            .gap(8.0)
            .py(6.0)
            .border_sides([0.0, 0.0, 1.0, 0.0], p.border_strong)
            .child(col_w("PID", 64.0, p))
            .child(col_grow("Процесс", p))
            .child(col_w_right("CPU %", 70.0, p))
            .child(col_w_right("Память", 92.0, p))
            .child(col_w_right("Потоки", 56.0, p))
            .child(col_w("Пользователь", 96.0, p))
            .child(col_w("Состояние", 104.0, p)),
    );
    let mut rows = col().w_full().min_w(0.0);
    if s.processes.is_empty() {
        rows = rows.child(
            col()
                .w_full()
                .py(18.0)
                .items_center()
                .child(muted("Нет данных о процессах", p)),
        );
    }
    for proc_info in &s.processes {
        rows = rows.child(process_row(proc_info, s, p));
    }
    table = table.child(rows);
    root = root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec::default())
            .child(responsive_table(table, compact, 720.0)),
    );

    // Selected process strip
    if let Some((pid, start)) = s.selected_proc
        && let Some(proc_info) = s
            .processes
            .iter()
            .find(|x| x.pid == pid && x.start_time == start)
    {
        let pid_c = proc_info.pid;
        let start_c = proc_info.start_time;
        root = root.child(
            row()
                .w_full()
                .min_h(54.0)
                .items_center()
                .flex_wrap()
                .gap(12.0)
                .py(8.0)
                .fill(p.surface)
                .border_sides([1.0, 0.0, 0.0, 0.0], p.border_strong)
                .child(
                    text(format!("{} · PID {}", proc_info.name, proc_info.pid))
                        .font(theme::font(12.5, 500.0))
                        .color(p.text),
                )
                .child(
                    text(proc_info.cmd.clone())
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate(),
                )
                .child(
                    button("Завершить", p, BtnKind::Secondary).on_press(
                        move |s: &mut AppState| {
                            s.confirm = Some(ConfirmDialog {
                                title: format!("Завершить процесс {pid_c}?"),
                                message: "Процесс получит сигнал SIGTERM и сможет корректно завершиться. Потребуется подтверждение TOTP.".into(),
                                confirm_label: "Завершить".into(),
                                action: PendingAction::Signal {
                                    pid: pid_c,
                                    start_time: start_c,
                                    signal: "SIGTERM".into(),
                                },
                                danger: true,
                            });
                        },
                    ),
                )
                .child(
                    button("Убить", p, BtnKind::Danger).on_press(move |s: &mut AppState| {
                        s.confirm = Some(ConfirmDialog {
                            title: format!("Убить процесс {pid_c}?"),
                            message: "Процесс получит SIGKILL без возможности сохранить данные. Потребуется подтверждение TOTP.".into(),
                            confirm_label: "Убить".into(),
                            action: PendingAction::Signal {
                                pid: pid_c,
                                start_time: start_c,
                                signal: "SIGKILL".into(),
                            },
                            danger: true,
                        });
                    }),
                ),
        );
    }
    root
}

fn pct(used: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        used as f32 / total as f32 * 100.0
    }
}

fn col_w_right(title: &str, w: f32, p: &Palette) -> El {
    row().w(w).justify_end().child(
        text(title.to_string())
            .font(theme::font(11.5, 400.0))
            .color(p.muted),
    )
}

fn col_w(title: &str, w: f32, p: &Palette) -> El {
    row().w(w).child(
        text(title.to_string())
            .font(theme::font(11.5, 400.0))
            .color(p.muted),
    )
}

fn col_grow(title: &str, p: &Palette) -> El {
    row().grow(1.0).min_w(0.0).child(
        text(title.to_string())
            .font(theme::font(11.5, 400.0))
            .color(p.muted),
    )
}

fn process_row(proc_info: &ProcessInfo, s: &AppState, p: &Palette) -> El {
    let pid = proc_info.pid;
    let start = proc_info.start_time;
    let selected = s.selected_proc == Some((pid, start));
    let cpu_hot = proc_info.cpu_pct >= 50.0;
    let mut r = row()
        .w_full()
        .key(format!("proc-{pid}-{start}"))
        .items_center()
        .gap(8.0)
        .py(7.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .hover(p.surface_alt)
        .focusable(true)
        .role("button")
        .on_press(move |s: &mut AppState| {
            s.selected_proc = if s.selected_proc == Some((pid, start)) {
                None
            } else {
                Some((pid, start))
            };
        });
    if selected {
        r = r.fill(p.surface);
    }
    r.child(
        row().w(64.0).child(
            text(format!("{}", proc_info.pid))
                .font(theme::mono(11.0, 400.0))
                .color(if selected { p.text } else { p.muted }),
        ),
    )
    .child(
        col()
            .grow(1.0)
            .min_w(0.0)
            .gap(1.0)
            .child(
                text(proc_info.name.clone())
                    .font(theme::font(12.5, 500.0))
                    .color(p.text),
            )
            .child(
                text(proc_info.cmd.clone())
                    .font(theme::mono(11.0, 400.0))
                    .color(p.muted)
                    .truncate(),
            ),
    )
    .child(
        row().w(70.0).justify_end().child(
            text(format!("{:.1}", proc_info.cpu_pct).replace('.', ","))
                .font(theme::mono(11.5, if cpu_hot { 600.0 } else { 500.0 }))
                .color(if cpu_hot { p.warn } else { p.text }),
        ),
    )
    .child(
        row().w(92.0).justify_end().child(
            text(format_bytes(proc_info.rss_bytes))
                .font(theme::mono(11.0, 400.0))
                .color(p.muted),
        ),
    )
    .child(
        row().w(56.0).justify_end().child(
            text(format!("{}", proc_info.threads))
                .font(theme::mono(11.0, 400.0))
                .color(p.muted),
        ),
    )
    .child(
        row().w(96.0).child(
            text(proc_info.user.clone())
                .font(theme::font(11.5, 400.0))
                .color(p.muted),
        ),
    )
    .child(
        row().w(104.0).child(
            text(state_label(&proc_info.state))
                .font(theme::font(11.5, 400.0))
                .color(if proc_info.state == "R" {
                    p.text
                } else {
                    p.muted
                }),
        ),
    )
}

fn state_label(st: &str) -> &'static str {
    match st {
        "R" => "R · работает",
        "S" => "S · сон",
        "D" => "D · диск",
        "Z" => "Z · зомби",
        "T" => "T · стоп",
        "I" => "I · idle",
        _ => "—",
    }
}

/// Keep unused imports intentional for future chart extensions.
#[allow(dead_code)]
fn _unused(p: &Palette) -> El {
    progress(p, 0.0, p.text, 2.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::Runtime;

    fn app_view(s: &AppState, cx: &mut Cx<AppState>) -> El {
        view(s, cx, &theme::base_light())
    }

    #[test]
    fn history_error_renders_with_retry_button() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.history_range = "1h".into();
        s.remote_history_error = Some("history недоступна".into());
        let mut rt = Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("history-error").is_some());
        assert!(rt.find("history-retry").is_some());
        let (x, y) = rt.find("history-retry").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert!(rt.state.remote_history_error.is_none());
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::History { range } if range == "1h"
        ));
    }
}
