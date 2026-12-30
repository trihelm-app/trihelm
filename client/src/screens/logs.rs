//! Journald log browser: global journalctl query with scope, unit, priority, since and grep.

use rune::{Cx, El, ScrollSpec, col, el, row, text};

use crate::app::AppState;
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, button_small, button_small_with_icon, h1, h2, input, muted, panel, segment,
    segmented, small,
};

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let mut content = col().w_full().min_w(0.0).gap(14.0);

    content = content.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(12.0)
            .child(h1("Журнал", p))
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("journal-refresh")
                    .on_press(|s: &mut AppState| {
                        if !s.journal_loading {
                            s.request_journal();
                        }
                    }),
            ),
    );

    let mut filters = panel(p).w_full().min_w(0.0).gap(10.0).padding(18.0);
    filters = filters.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(10.0)
            .child(h2("Журнал systemd", p))
            .child(el().grow(1.0))
            .child(
                segmented(p)
                    .self_start()
                    .child(
                        segment("journal-scope", "Системный", s.journal_scope == "system", p)
                            .key("journal-scope-system")
                            .on_press(|s: &mut AppState| s.set_journal_scope("system")),
                    )
                    .child(
                        segment(
                            "journal-scope",
                            "Пользователь",
                            s.journal_scope == "user",
                            p,
                        )
                        .key("journal-scope-user")
                        .on_press(|s: &mut AppState| s.set_journal_scope("user")),
                    ),
            ),
    );
    let filter_fields: [(&str, &str, &str); 4] = [
        (
            "since",
            "С какого момента",
            "1 hour ago, today, 2026-12-20 10:00",
        ),
        ("priority", "Приоритет", "err, warning, info…"),
        ("unit", "Служба", "nginx.service"),
        ("grep", "Поиск по тексту", "error, timeout…"),
    ];
    let mut grid = col().w_full().gap(8.0);
    for chunk in filter_fields.chunks(if compact { 1 } else { 2 }) {
        let mut r = row().w_full().items_start().flex_wrap().gap(12.0);
        for (key, label, placeholder) in chunk {
            let field =
                match *key {
                    "since" => input(&s.journal_since, p, true)
                        .on_edit(|s: &mut AppState| &mut s.journal_since),
                    "priority" => input(&s.journal_priority, p, true)
                        .on_edit(|s: &mut AppState| &mut s.journal_priority),
                    "unit" => input(&s.journal_unit, p, true)
                        .on_edit(|s: &mut AppState| &mut s.journal_unit),
                    _ => input(&s.journal_grep, p, false)
                        .on_edit(|s: &mut AppState| &mut s.journal_grep),
                }
                .key(format!("journal-{key}"))
                .label(*label)
                .placeholder(*placeholder, p.muted)
                .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| s.request_journal());
            let mut cell = col().gap(4.0).min_w(0.0);
            cell = if compact {
                cell.w_full()
            } else {
                cell.grow(1.0)
            };
            cell = cell.child(small(*label, p)).child(field);
            r = r.child(cell);
        }
        grid = grid.child(r);
    }
    filters = filters.child(grid).child(
        row().w_full().items_center().justify_end().gap(10.0).child(
            button_small(
                if s.journal_loading {
                    "Загрузка…"
                } else {
                    "Показать"
                },
                p,
                BtnKind::Primary,
            )
            .key("journal-run")
            .on_press(|s: &mut AppState| {
                if !s.journal_loading {
                    s.request_journal();
                }
            }),
        ),
    );
    content = content.child(filters);

    let mut logs_panel = panel(p).w_full().min_w(0.0).gap(8.0).padding(18.0);
    logs_panel = logs_panel.child(
        row()
            .w_full()
            .items_center()
            .gap(10.0)
            .child(h2("Записи", p))
            .child(el().grow(1.0))
            .child(small(
                format!("последние {} строк · journalctl", s.journal_lines),
                p,
            )),
    );
    if s.journal_loading {
        logs_panel = logs_panel.child(muted("Загружаем журнал…", p));
    } else if let Some(err) = &s.journal_error {
        logs_panel = logs_panel.child(
            text(format!("Журнал недоступен: {err}"))
                .font(theme::font(12.5, 400.0))
                .color(p.danger)
                .wrap(),
        );
    } else if let Some(logs) = &s.journal_logs {
        if logs.trim().is_empty() {
            logs_panel = logs_panel.child(muted("Записей по фильтру нет.", p));
        } else {
            logs_panel = logs_panel.child(
                text(logs.clone())
                    .font(theme::mono(11.0, 400.0))
                    .color(p.text)
                    .wrap_anywhere(),
            );
        }
    } else {
        logs_panel = logs_panel.child(muted("Нажмите «Показать», чтобы загрузить журнал.", p));
    }
    content = content.child(logs_panel);

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}
