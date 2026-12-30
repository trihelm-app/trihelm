//! OS package updates: read-only upgradable list and step-up apt-get upgrade.

use rune::{Cx, El, ScrollSpec, col, el, row, text};

use crate::app::AppState;
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, button_small, button_small_with_icon, h1, h2, muted, panel, small,
};

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let mut content = col().w_full().min_w(0.0).gap(14.0);

    let available_count = s
        .packages
        .as_ref()
        .filter(|list| list.available)
        .map(|list| list.packages.len())
        .unwrap_or(0);
    let mut head = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(12.0)
        .child(h1("Пакеты", p))
        .child(el().grow(1.0));
    if s.packages_loaded && s.packages_error.is_none() {
        head = head.child(small(
            if available_count == 0 {
                "обновлений нет".to_string()
            } else {
                format!("доступно обновлений: {available_count}")
            },
            p,
        ));
    }
    head = head.child(
        button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
            .key("packages-refresh")
            .on_press(|s: &mut AppState| {
                if !s.packages_loading {
                    s.request_packages();
                }
            }),
    );
    content = content.child(head);

    let mut list_panel = panel(p).w_full().min_w(0.0).gap(10.0).padding(18.0);
    list_panel = list_panel
        .child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(10.0)
                .child(h2("Обновления пакетов", p))
                .child(el().grow(1.0))
                .child(
                    button_small(
                        if s.packages_busy {
                            "Обновление…"
                        } else if s.packages_loading {
                            "Загрузка…"
                        } else {
                            "Обновить пакеты"
                        },
                        p,
                        if available_count > 0 && !s.packages_busy {
                            BtnKind::DangerOutline
                        } else {
                            BtnKind::Secondary
                        },
                    )
                    .key("packages-upgrade")
                    .on_press(|s: &mut AppState| {
                        let has = s
                            .packages
                            .as_ref()
                            .is_some_and(|list| list.available && !list.packages.is_empty());
                        if has
                            && !s.packages_busy
                            && s.confirm.is_none()
                            && s.step_up.is_none()
                        {
                            s.confirm_packages_upgrade();
                        }
                    }),
                ),
        )
        .child(
            muted(
                "Список читается через `apt list --upgradable` без root-прав. Обновление выполняет `trihelm-helper` (apt-get upgrade, фиксированные аргументы) только после подтверждения TOTP.",
                p,
            )
            .wrap(),
        );

    if s.packages_loading {
        list_panel = list_panel.child(muted("Загружаем список обновлений…", p));
    } else if let Some(err) = &s.packages_error {
        list_panel =
            list_panel.child(muted(format!("Не удалось получить список пакетов: {err}"), p).wrap());
    } else if let Some(list) = &s.packages {
        if !list.available {
            list_panel = list_panel.child(
                muted(
                    format!(
                        "Менеджер пакетов недоступен: {}",
                        list.error.as_deref().unwrap_or("неизвестная ошибка")
                    ),
                    p,
                )
                .wrap(),
            );
        } else if list.packages.is_empty() {
            list_panel = list_panel.child(muted("Все пакеты обновлены.", p));
        } else {
            for pkg in &list.packages {
                let mut versions = format!("{} → {}", pkg.name, pkg.new_version);
                if let Some(old) = &pkg.old_version {
                    versions = format!("{}  {} → {}", pkg.name, old, pkg.new_version);
                }
                list_panel = list_panel.child(
                    row()
                        .w_full()
                        .items_center()
                        .gap(10.0)
                        .py(5.0)
                        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                        .child(
                            text(versions)
                                .font(theme::mono(11.5, 400.0))
                                .color(p.text)
                                .wrap_anywhere()
                                .grow(1.0),
                        ),
                );
            }
        }
    } else {
        list_panel = list_panel.child(muted("Нажмите «Обновить», чтобы проверить обновления.", p));
    }
    content = content.child(list_panel);

    if let Some(out) = &s.packages_output {
        let mut out_panel = panel(p).w_full().min_w(0.0).gap(8.0).padding(18.0);
        out_panel = out_panel.child(h2("Результат обновления", p)).child(
            text(out.message.clone())
                .font(theme::font(12.5, 500.0))
                .color(if out.ok { p.ok } else { p.danger })
                .wrap(),
        );
        if !out.output.trim().is_empty() {
            out_panel = out_panel.child(
                text(out.output.clone())
                    .font(theme::mono(11.0, 400.0))
                    .color(p.text)
                    .wrap_anywhere(),
            );
        }
        content = content.child(out_panel);
    }

    let _ = compact;
    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}
