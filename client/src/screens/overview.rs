//! Overview screen: instrument-style summary with one main chart, ruled telemetry and a quiet journal.

use rune::{Cx, El, ScrollSpec, col, el, row, text};
use trihelm_protocol::MonitorSnapshot;

use crate::app::{AppState, Screen};
use crate::net::NetCmd;
use crate::theme::{self, Palette};
use crate::ui::{
    self, BtnKind, NavIcon, area_chart, button_small_with_icon, format_bytes, format_datetime_ms,
    format_rate, format_uptime, h1, h2, join_dot, muted, panel, plural, rule_row_w, small,
};

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let narrow = cx.window_size().0 < 1200.0;
    let snap: MonitorSnapshot = s.snapshot.clone().unwrap_or_default();
    let cpu_vals: Vec<f32> = s.history.iter().map(|x| x.cpu.total_pct).collect();
    let mem_pct = if snap.mem.total > 0 {
        snap.mem.used as f32 / snap.mem.total as f32
    } else {
        0.0
    };
    let root_mount = snap
        .mounts
        .iter()
        .find(|m| m.mount == "/")
        .or_else(|| snap.mounts.first());
    let disk_pct = root_mount.map(|m| m.used_pct / 100.0).unwrap_or(0.0);
    let rx_now: u64 = snap.nets.iter().map(|n| n.rx_bps).sum();
    let tx_now: u64 = snap.nets.iter().map(|n| n.tx_bps).sum();
    let swap_pct = if snap.mem.swap_total > 0 {
        snap.mem.swap_used as f32 / snap.mem.swap_total as f32
    } else {
        0.0
    };
    let net_frac = snap
        .nets
        .first()
        .and_then(|n| n.speed_mbps)
        .filter(|s| *s > 0)
        .map(|s| ((rx_now + tx_now) as f32 * 8.0 / (s as f32 * 1_000_000.0)).clamp(0.0, 1.0))
        .unwrap_or(0.0);
    let host = if snap.hostname.is_empty() {
        "server".to_string()
    } else {
        snap.hostname.clone()
    };
    let addr = s
        .base_url
        .text
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();

    // Header
    let header = row()
        .w_full()
        .items_end()
        .flex_wrap()
        .gap(12.0)
        .child(
            col()
                .gap(2.0)
                .child(h1("Обзор", p))
                .child(small(join_dot(&["Debian 13".into(), addr]), p)),
        )
        .child(el().grow(1.0))
        .child(
            button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary).on_press(
                |s: &mut AppState| {
                    s.send(NetCmd::RefreshSnapshot);
                    s.send(NetCmd::RefreshProcesses {
                        sort: s.proc_sort.clone(),
                        limit: 200,
                        filter: String::new(),
                    });
                    s.send(NetCmd::RefreshAlerts);
                    s.send(NetCmd::RefreshAudit);
                },
            ),
        );

    if s.snapshot.is_none() {
        return col()
            .w_full()
            .h_full()
            .px(28.0)
            .py(28.0)
            .scroll(ScrollSpec::default())
            .child(
                col().w_full().gap(0.0).child(header).child(
                    row()
                        .items_center()
                        .gap(10.0)
                        .py(24.0)
                        .child(muted("Загружаем телеметрию сервера…", p)),
                ),
            );
    }

    // Left column: CPU hero, chart, ruled rows, facts
    let temp = snap
        .cpu
        .temp_c
        .or(snap.temps.package_c)
        .map(|t| format!("{t:.0} °C"));
    let load = format!(
        "нагрузка {:.1} / {:.1} / {:.1}",
        snap.cpu.load[0], snap.cpu.load[1], snap.cpu.load[2]
    )
    .replace('.', ",");
    let mut left = col().grow(1.0).min_w(0.0).gap(0.0);
    let hero = crate::seamless::surface(
        col()
            .w_full()
            .gap(0.0)
            .padding(if compact { 20.0 } else { 30.0 }),
        crate::seamless::SeamlessSpec::hero(),
        p.hero_from,
        p.hero_from,
        0.0,
    )
    .child({
        let cpu_main = col()
            .gap(4.0)
            .child(
                text("Процессор сейчас".to_string())
                    .font(theme::font(12.0, 600.0))
                    .color(p.hero_ink.alpha(0.7)),
            )
            .child(
                row()
                    .items_end()
                    .gap(4.0)
                    .child(
                        text(format!("{:.0}", snap.cpu.total_pct))
                            .font(theme::font(70.0, 600.0))
                            .color(p.hero_ink),
                    )
                    .child(
                        text("%".to_string())
                            .font(theme::font(24.0, 600.0))
                            .color(p.hero_ink.alpha(0.75)),
                    ),
            );
        let mut hero_meta = col().gap(4.0);
        hero_meta = if compact {
            hero_meta.items_start()
        } else {
            hero_meta.items_end()
        };
        hero_meta = hero_meta
            .child(
                text(join_dot(&[
                    plural(snap.cpu.cores_pct.len(), "поток", "потока", "потоков"),
                    format!("{} МГц", snap.cpu.freq_mhz),
                ]))
                .font(theme::mono(11.5, 500.0))
                .color(p.hero_ink.alpha(0.85))
                .wrap(),
            )
            .child(
                text(join_dot(&[load, temp.clone().unwrap_or_default()]))
                    .font(theme::mono(11.5, 500.0))
                    .color(p.hero_ink.alpha(0.85))
                    .wrap(),
            );
        row()
            .w_full()
            .items_end()
            .flex_wrap()
            .gap(12.0)
            .child(cpu_main)
            .child(el().grow(1.0))
            .child(hero_meta)
    })
    .child(el().w_full().h(132.0).pt(12.0).child(area_chart(
        &cpu_vals,
        640.0,
        116.0,
        p.hero_ink,
        Some(100.0),
        0.10,
    )));
    left = left.child(hero);
    left = left.child(el().h(14.0));
    left = left.child(
        col()
            .w_full()
            .child(rule_row_w(
                "Память",
                mem_pct,
                &format!(
                    "{} / {}",
                    format_bytes(snap.mem.used),
                    format_bytes(snap.mem.total)
                ),
                p.text,
                p,
                if compact { 56.0 } else { 96.0 },
                if compact { 186.0 } else { 170.0 },
            ))
            .child(rule_row_w(
                "Диск /",
                disk_pct,
                &format!(
                    "{} свободно",
                    root_mount
                        .map(|m| format_bytes(m.avail))
                        .unwrap_or_else(|| "—".into())
                ),
                p.text,
                p,
                if compact { 56.0 } else { 96.0 },
                if compact { 186.0 } else { 170.0 },
            ))
            .child(rule_row_w(
                "Сеть",
                net_frac,
                &format!("↓ {} · ↑ {}", format_rate(rx_now), format_rate(tx_now)),
                p.text,
                p,
                if compact { 56.0 } else { 96.0 },
                if compact { 186.0 } else { 170.0 },
            ))
            .child(rule_row_w(
                "Swap",
                swap_pct,
                &format!(
                    "{} / {}",
                    format_bytes(snap.mem.swap_used),
                    format_bytes(snap.mem.swap_total)
                ),
                p.text,
                p,
                if compact { 56.0 } else { 96.0 },
                if compact { 186.0 } else { 170.0 },
            )),
    );
    let facts = [
        ("Имя хоста", host.clone()),
        ("Аптайм", format_uptime(snap.uptime_s)),
        (
            "Ядра",
            join_dot(&[
                plural(snap.cpu.cores_pct.len(), "поток", "потока", "потоков"),
                format!("{} МГц", snap.cpu.freq_mhz),
            ]),
        ),
        (
            "Сокеты TCP",
            format!(
                "{} занято · {} установлено",
                snap.sockets.tcp_inuse, snap.sockets.tcp_estab
            ),
        ),
    ];
    // On narrow windows lay the facts out as a balanced 2×2 grid instead of leaving one
    // orphan item on a second line.
    if narrow {
        let mut grid = col().w_full().gap(10.0).py(6.0);
        for pair in facts.chunks(2) {
            let mut line = row().w_full().items_start().gap(20.0);
            for (label, value) in pair {
                line = line.child(fact(label, value, p).grow(1.0).min_w(0.0));
            }
            grid = grid.child(line);
        }
        left = left.child(grid);
    } else {
        let mut line = row().w_full().items_start().gap(20.0).py(6.0);
        for (label, value) in &facts {
            line = line.child(fact(label, value, p));
        }
        left = left.child(line);
    }

    // Right column: alerts and journal in standard panels
    let mut side = if compact {
        col().w_full().min_w(0.0).gap(14.0)
    } else {
        col().w(360.0).min_w(0.0).gap(14.0)
    };
    let mut alerts_panel = panel(p).w_full().gap(8.0).padding(16.0);
    alerts_panel = alerts_panel.child(h2("Требует внимания", p));
    if !s.alerts_loaded {
        alerts_panel = alerts_panel.child(muted("Проверяем предупреждения…", p).wrap().py(6.0));
    } else if s.alerts.is_empty() {
        alerts_panel = alerts_panel.child(
            muted("Всё в порядке, активных предупреждений нет.", p)
                .wrap()
                .py(6.0),
        );
    } else {
        for a in &s.alerts {
            let color = if a.severity == "critical" {
                p.danger
            } else {
                p.warn
            };
            alerts_panel = alerts_panel.child(
                row()
                    .w_full()
                    .items_start()
                    .gap(12.0)
                    .py(4.0)
                    .child(el().w(2.0).h(64.0).fill(color))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(4.0)
                            .child(
                                text(a.title.clone())
                                    .font(theme::font(14.0, 550.0))
                                    .color(p.text),
                            )
                            .child(
                                text(a.message.clone())
                                    .font(theme::font(12.5, 400.0))
                                    .color(p.muted)
                                    .wrap(),
                            )
                            .child(
                                row().items_center().child(
                                    button_small_with_icon(
                                        "Открыть монитор",
                                        NavIcon::ArrowRight,
                                        p,
                                        BtnKind::Secondary,
                                    )
                                    .on_press(
                                        |s: &mut AppState| {
                                            s.open_screen(Screen::Monitor);
                                        },
                                    ),
                                ),
                            ),
                    ),
            );
        }
    }
    side = side.child(alerts_panel);

    let mut journal_panel = panel(p).w_full().gap(6.0).padding(16.0);
    journal_panel = journal_panel.child(h2("Журнал", p));
    if !s.audit_loaded {
        journal_panel = journal_panel.child(muted("Загружаем журнал…", p).py(6.0));
    } else if s.audit.is_empty() {
        journal_panel = journal_panel.child(muted("Событий пока нет.", p).py(6.0));
    }
    for ev in s.audit.iter().take(5) {
        let method = ev.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let ts = ev.get("ts_ms").and_then(|v| v.as_i64()).unwrap_or(0);
        journal_panel = journal_panel.child(
            row()
                .w_full()
                .justify_between()
                .items_center()
                .gap(10.0)
                .py(7.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                .child(
                    text(ui::audit_title(method))
                        .font(theme::font(12.5, 400.0))
                        .color(p.text)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate(),
                )
                .child(
                    text(format_datetime_ms(ts))
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted),
                ),
        );
    }
    journal_panel = journal_panel.child(
        row().pt(2.0).child(
            button_small_with_icon("Открыть журнал", NavIcon::ArrowRight, p, BtnKind::Secondary)
                .on_press(|s: &mut AppState, _tx: &mut rune::Tx| {
                    s.open_screen(Screen::Security);
                    s.scroll_to = Some("audit-log".into());
                }),
        ),
    );
    side = side.child(journal_panel);

    let body = if compact {
        col()
            .w_full()
            .items_start()
            .gap(16.0)
            .py(14.0)
            .child(left)
            .child(side)
    } else {
        row()
            .w_full()
            .items_start()
            .gap(24.0)
            .py(18.0)
            .child(left)
            .child(side)
    };
    let content = col().w_full().gap(0.0).child(header).child(body);

    col()
        .w_full()
        .h_full()
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}

fn fact(label: &str, value: &str, p: &Palette) -> El {
    col().gap(3.0).min_w(0.0).child(small(label, p)).child(
        text(value.to_string())
            .font(theme::mono(12.0, 400.0))
            .color(p.text)
            .wrap(),
    )
}
