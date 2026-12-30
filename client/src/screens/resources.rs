//! Resources screen: one summary with system load, top CPU and top memory processes.

use rune::{Cx, El, ScrollSpec, col, el, row, text};
use trihelm_protocol::ProcessInfo;

use crate::app::AppState;
use crate::net::NetCmd;
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, area_chart, button_small, button_small_with_icon, format_bytes,
    format_uptime, h1, h2, join_dot, muted, panel, plural, rule_row, small,
};

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let mut content = col().w_full().gap(0.0);
    content = content.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(12.0)
            .child(h1("Ресурсы", p))
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .on_press(|s: &mut AppState| {
                        s.send(NetCmd::ResourcesRefresh);
                    }),
            ),
    );
    let Some(r) = &s.resources else {
        let msg = match (&s.resources_error, s.resources_loaded) {
            (Some(err), _) => format!("Не удалось загрузить сводку: {err}"),
            (None, true) => "Сводка недоступна. Нажмите «Обновить».".to_string(),
            (None, false) => "Загружаем сводку…".to_string(),
        };
        let mut body = content.child(muted(msg, p).wrap().py(12.0));
        if s.resources_error.is_some() {
            body = body.child(button_small("Повторить", p, BtnKind::Secondary).on_press(
                |s: &mut AppState| {
                    s.send(NetCmd::ResourcesRefresh);
                },
            ));
        }
        return col()
            .w_full()
            .h_full()
            .px(pad_x)
            .py(pad_y)
            .scroll(ScrollSpec::default())
            .child(body);
    };
    let snap = &r.snapshot;
    let cpu_vals: Vec<f32> = s
        .history
        .iter()
        .rev()
        .take(120)
        .rev()
        .map(|x| x.cpu.total_pct)
        .collect();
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
    let temp = snap
        .cpu
        .temp_c
        .or(snap.temps.package_c)
        .map(|t| format!("{t:.0} °C"));
    let load = format!(
        "{:.1} / {:.1} / {:.1}",
        snap.cpu.load[0], snap.cpu.load[1], snap.cpu.load[2]
    )
    .replace('.', ",");

    let mut left = if compact {
        panel(p).w_full().min_w(0.0).gap(0.0).padding(16.0)
    } else {
        panel(p).grow(1.0).min_w(0.0).gap(0.0).padding(20.0)
    };
    let cpu_col = col().gap(2.0).child(small("Процессор", p)).child(
        row()
            .items_end()
            .gap(4.0)
            .child(
                text(format!("{:.0}", snap.cpu.total_pct))
                    .font(theme::font(56.0, 300.0))
                    .color(p.text),
            )
            .child(
                text("%".to_string())
                    .font(theme::font(22.0, 300.0))
                    .color(p.muted),
            ),
    );
    let mut meta_col = col().gap(3.0);
    meta_col = if compact {
        meta_col.items_start()
    } else {
        meta_col.items_end()
    };
    let meta_col = meta_col
        .child(
            small(
                join_dot(&[format!("нагрузка {load}"), temp.unwrap_or_default()]),
                p,
            )
            .wrap(),
        )
        .child(
            small(
                join_dot(&[
                    plural(snap.cpu.cores_pct.len(), "поток", "потока", "потоков"),
                    format!("{} МГц", snap.cpu.freq_mhz),
                    format!("аптайм {}", format_uptime(snap.uptime_s)),
                ]),
                p,
            )
            .wrap(),
        );
    left = left.child(if compact {
        col().w_full().gap(8.0).child(cpu_col).child(meta_col)
    } else {
        row()
            .w_full()
            .items_end()
            .gap(12.0)
            .child(cpu_col)
            .child(el().grow(1.0))
            .child(meta_col)
    });
    left = left.child(el().w_full().h(120.0).py(10.0).child(area_chart(
        &cpu_vals,
        640.0,
        110.0,
        p.text,
        Some(100.0),
        0.05,
    )));
    left = left.child(
        col()
            .w_full()
            .child(rule_row(
                "Память",
                mem_pct,
                &format!(
                    "{} / {}",
                    format_bytes(snap.mem.used),
                    format_bytes(snap.mem.total)
                ),
                p.text,
                p,
            ))
            .child(rule_row(
                "Swap",
                if snap.mem.swap_total > 0 {
                    snap.mem.swap_used as f32 / snap.mem.swap_total as f32
                } else {
                    0.0
                },
                &format!(
                    "{} / {}",
                    format_bytes(snap.mem.swap_used),
                    format_bytes(snap.mem.swap_total)
                ),
                p.muted,
                p,
            ))
            .child(rule_row(
                "Диск /",
                disk_pct,
                &root_mount
                    .map(|m| format!("{} / {}", format_bytes(m.used), format_bytes(m.total)))
                    .unwrap_or_else(|| "—".into()),
                p.text,
                p,
            )),
    );
    left = left.child(h2("Точки монтирования", p).py(10.0));
    for m in snap.mounts.iter().filter(|m| m.fs != "overlay").take(6) {
        left = left.child(
            row()
                .w_full()
                .min_w(0.0)
                .items_center()
                .flex_wrap()
                .gap(12.0)
                .py(7.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                .child(
                    text(m.mount.clone())
                        .font(theme::mono(11.5, 400.0))
                        .color(p.text)
                        .w(120.0)
                        .truncate(),
                )
                .child(
                    text(m.fs.clone())
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted)
                        .w(74.0)
                        .truncate(),
                )
                .child(el().grow(1.0))
                .child(
                    text(format!(
                        "{:.0}% · {} свободно",
                        m.used_pct,
                        format_bytes(m.avail)
                    ))
                    .font(theme::mono(11.5, 400.0))
                    .color(p.muted),
                ),
        );
    }

    let right = if compact {
        col().w_full().min_w(0.0).gap(16.0)
    } else {
        col().w(316.0).min_w(0.0).gap(16.0)
    }
    .child(
        panel(p)
            .w_full()
            .gap(8.0)
            .padding(16.0)
            .child(h2("Топ по CPU", p))
            .child(proc_list(&r.top_cpu, p, true)),
    )
    .child(
        panel(p)
            .w_full()
            .gap(8.0)
            .padding(16.0)
            .child(h2("Топ по памяти", p))
            .child(proc_list(&r.top_mem, p, false)),
    );

    let body = if compact {
        col()
            .w_full()
            .items_start()
            .gap(16.0)
            .py(14.0)
            .child(left)
            .child(right)
    } else {
        row()
            .w_full()
            .items_start()
            .gap(16.0)
            .py(16.0)
            .child(left)
            .child(right)
    };
    content = content.child(body);
    col()
        .w_full()
        .h_full()
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}

fn proc_list(procs: &[ProcessInfo], p: &Palette, by_cpu: bool) -> El {
    let mut list = col().w_full().gap(0.0);
    if procs.is_empty() {
        list = list.child(muted("Нет данных.", p).py(8.0));
    }
    // Keep both top-5 summaries visible without one pushing the other below the fold.
    for pr in procs.iter().take(5) {
        list = list.child(
            row()
                .w_full()
                .items_center()
                .gap(10.0)
                .py(7.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text(pr.name.clone())
                                .font(theme::font(12.5, 500.0))
                                .color(p.text),
                        )
                        .child(small(format!("PID {}", pr.pid), p)),
                )
                .child(
                    text(if by_cpu {
                        format!("{:.1}%", pr.cpu_pct).replace('.', ",")
                    } else {
                        format_bytes(pr.rss_bytes)
                    })
                    .font(theme::mono(11.5, 400.0))
                    .color(p.text),
                ),
        );
    }
    list
}
