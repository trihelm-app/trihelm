//! Root view: sidebar shell, top bar, command palette, toast line and modal overlays.

use rune::{Color, Cx, El, Key, KeyEvent, ScrollSpec, Transition, Tx, col, el, row, text};

use crate::app::{
    AppState, ConfirmDialog, FilesTab, NAV_GROUPS, Screen, StepUpDialog, Toast, screen_title,
    shortcut_for,
};
use crate::motion;
use crate::net::{NetCmd, PendingAction, ToastKind};
use crate::screens;
use crate::theme::{self, Palette};
use crate::ui::{
    self, BtnKind, NavIcon, button, card, glyph, input, muted, nav_icon_for, sidebar_item,
};

/// Browser viewports below this width use the compact shell with an off-canvas drawer.
pub const COMPACT_SHELL_MAX_WIDTH: f32 = 760.0;

pub fn is_compact_shell_width(width: f32) -> bool {
    width < COMPACT_SHELL_MAX_WIDTH
}

/// Current viewport is using the compact web shell.
pub fn is_compact(cx: &Cx<AppState>) -> bool {
    is_compact_shell_width(cx.window_size().0)
}

/// Standard screen padding: 28/24 on desktop, 14/12 in the compact shell.
pub fn screen_pad(cx: &Cx<AppState>) -> (f32, f32) {
    if is_compact(cx) {
        (14.0, 12.0)
    } else {
        (28.0, 24.0)
    }
}

pub fn view(s: &AppState, cx: &mut Cx<AppState>) -> El {
    let system_dark = cx.system_dark();
    let p = s.palette(system_dark);
    let mut root = col()
        .w_full()
        .h_full()
        .fill(p.frame)
        .hover_motion_within(motion::HOVER_IN, motion::HOVER_OUT);
    let compact = is_compact_shell_width(cx.window_size().0);
    if s.user.is_some() {
        let page = col()
            .key(format!("screen-{:?}", s.screen))
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .transition(motion::page())
            .transition_motion(motion::PAGE_IN, motion::PAGE_OUT)
            .transition_opacity_motion(motion::PAGE_IN, motion::PAGE_OUT)
            .child(screens::current(s, cx, &p));
        let mut page_col = col().w_full().grow(1.0).min_h(0.0);
        if let Some(name) = s.active_node_name() {
            let pad = if compact { 6.0 } else { 10.0 };
            page_col = page_col.child(
                row().w_full().px(pad).pt(pad).child(
                    row()
                        .key("active-node-banner")
                        .w_full()
                        .items_center()
                        .flex_wrap()
                        .gap(10.0)
                        .px(14.0)
                        .py(10.0)
                        .fill(p.surface)
                        .border(1.0, p.border)
                        .radius(14.0)
                        .continuous_corners()
                        .child(glyph(NavIcon::Servers, p.text, 16.0))
                        .child(
                            text(format!("Управление сервером: {name} через хаб"))
                                .font(theme::font(12.5, 500.0))
                                .color(p.text),
                        )
                        .child(el().grow(1.0))
                        .child(
                            ui::button_small("Вернуться на локальный", &p, BtnKind::Secondary)
                                .on_press(|s: &mut AppState| s.switch_active_node(None)),
                        ),
                ),
            );
        }
        page_col = page_col.child(page);
        let screen = crate::seamless::surface(
            col().w_full().h_full().min_h(0.0),
            crate::seamless::SeamlessSpec::shell(),
            p.bg,
            p.border,
            1.0,
        )
        .child(page_col);
        if compact {
            root = root.child(
                col()
                    .key("mobile-shell")
                    .w_full()
                    .h_full()
                    .min_h(0.0)
                    .fill(p.frame)
                    .child(mobile_topbar(s, &p))
                    .child(
                        col()
                            .w_full()
                            .grow(1.0)
                            .min_h(0.0)
                            .px(6.0)
                            .pb(6.0)
                            .fill(p.frame)
                            .child(screen),
                    ),
            );
            if s.mobile_nav_open {
                root = root.child(mobile_nav_overlay(s, &p));
            }
        } else {
            let shell = row()
                .w_full()
                .h_full()
                .grow(1.0)
                .min_h(0.0)
                .fill(p.frame)
                .child(sidebar(s, &p))
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .h_full()
                        .min_h(0.0)
                        .px(10.0)
                        .py(10.0)
                        .fill(p.frame)
                        .child(screen),
                );
            root = root.child(shell);
        }
    } else {
        root = root.child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .child(screens::onboarding::view(s, cx, &p)),
        );
    }
    // Screen-owned modal dialogs mount at the root so their scrim covers the whole shell
    // (sidebar and frame included) and the card centers in the window, not inside a pane.
    if s.user.is_some()
        && s.screen == Screen::Files
        && s.files_tab == FilesTab::Files
        && s.files_op_kind.is_some()
    {
        root = root.child(screens::files::op_dialog_overlay(s, &p));
    }
    if s.user.is_some()
        && s.screen == Screen::Files
        && s.files_tab == FilesTab::Files
        && s.fs_upload_open
    {
        root = root.child(screens::files::upload_dialog_overlay(s, &p));
    }
    if s.user.is_some() && s.screen == Screen::Terminal && s.term_profile_form_open {
        root = root.child(screens::terminal::profiles_overlay(s, &p));
    }
    if s.user.is_some() && s.palette_open && s.confirm.is_none() && s.step_up.is_none() {
        root = root.child(screens::palette::view(s, cx, &p));
    }
    if let Some(d) = &s.confirm {
        root = root.child(confirm_overlay(d, &p));
    }
    if let Some(d) = &s.step_up {
        root = root.child(stepup_overlay(s, d, &p));
    }
    if let Some(t) = &s.toast {
        // Out-of-flow overlay so notifications never shift the screen layout.
        root = root.child(toast_overlay(t, &p));
    }
    root
}

fn toast_overlay(t: &Toast, p: &Palette) -> El {
    let fg = match t.kind {
        ToastKind::Success => p.ok,
        ToastKind::Error => p.danger,
        ToastKind::Info => p.accent,
    };
    row()
        .key("toast")
        .pin(None, None, Some(24.0), Some(22.0))
        .w(440.0)
        .items_center()
        .gap(10.0)
        .px(14.0)
        .py(11.0)
        .fill(p.surface)
        .border(1.0, fg.alpha(0.40))
        .radius(14.0)
        .continuous_corners()
        .transition(motion::toast())
        .transition_motion(motion::TOAST_IN, motion::TOAST_OUT)
        .transition_opacity_motion(motion::TOAST_IN, motion::TOAST_OUT)
        .child(
            text(t.text.clone())
                .font(theme::font(12.5, 500.0))
                .color(fg)
                .wrap()
                .grow(1.0),
        )
        .child(
            ui::icon_button(NavIcon::Close, "Закрыть уведомление", p, BtnKind::Ghost)
                .key("toast-close")
                .on_press(|s: &mut AppState| {
                    s.toast = None;
                }),
        )
}

/// Shared base for sidebar utility rows (commands, update, theme, logout, collapse).
fn sidebar_row_base(p: &Palette) -> El {
    row()
        .w_full()
        .h(34.0)
        .items_center()
        .gap(10.0)
        .px(11.0)
        .radius(10.0)
        .continuous_corners()
        .hover(p.sidebar_hover)
        .press_scale(0.985)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("button")
        .focus_ring(2.0, 1.0, p.sidebar_active_bg)
        .child_exit(Transition::none())
}

fn sidebar(s: &AppState, p: &Palette) -> El {
    sidebar_with(s, p, s.sidebar_collapsed, false)
}

fn sidebar_with(s: &AppState, p: &Palette, collapsed: bool, drawer: bool) -> El {
    let _ = drawer;
    let host = s
        .snapshot
        .as_ref()
        .map(|x| x.hostname.clone())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "server".into());
    let target_w = if collapsed { 56.0 } else { 208.0 };
    let mut bar = col()
        .key(if drawer { "sidebar-drawer" } else { "sidebar" })
        .role("navigation")
        .label("Разделы панели")
        .h_full()
        .min_h(0.0)
        .clip_x()
        .fill(p.sidebar);
    bar = if drawer {
        bar.w(target_w)
            .border_sides([0.0, 1.0, 0.0, 0.0], p.sidebar_border)
    } else {
        bar.animated_width(target_w, motion::SIDEBAR)
            .border_sides([0.0, 1.0, 0.0, 0.0], p.sidebar_border)
    };

    let mut brand = row()
        .key("sidebar-brand")
        .w_full()
        .h(52.0)
        .items_center()
        .gap(10.0)
        .px(22.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.sidebar_border)
        .child_exit(Transition::none())
        .child(
            el().key("sidebar-mark")
                .size(12.0, 12.0)
                .radius(3.0)
                .fill(p.sidebar_active_bg),
        );
    if !collapsed {
        brand = brand.child(
            col()
                .key("sidebar-brand-text")
                .gap(0.0)
                .min_w(0.0)
                .grow(1.0)
                .child(
                    text("Trihelm".to_string())
                        .font(theme::font(16.5, 650.0))
                        .color(p.sidebar_fg)
                        .transition(motion::label())
                        .transition_motion(motion::label_in(), motion::LABEL_OUT)
                        .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
                )
                .child(
                    text(host)
                        .font(theme::font(11.0, 450.0))
                        .color(p.sidebar_muted)
                        .truncate()
                        .transition(motion::label())
                        .transition_motion(motion::label_in(), motion::LABEL_OUT)
                        .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
                ),
        );
    }
    bar = bar.child(brand);

    let mut nav = col()
        .key("sidebar-nav")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(1.0)
        .px(8.0)
        .py(8.0)
        .scroll(ScrollSpec::default());

    let mut palette_row = sidebar_row_base(p)
        .key("sidebar-palette")
        .fill(p.sidebar_hover)
        .hover(p.sidebar_active_bg.alpha(0.12))
        .label("Команды: палитра команд, Ctrl+K")
        .on_press(|s: &mut AppState| {
            if s.user.is_some() && s.confirm.is_none() && s.step_up.is_none() {
                s.toggle_palette();
            }
        });
    palette_row = palette_row
        .child(glyph(NavIcon::Command, p.sidebar_muted, 18.0).key("sidebar-palette-icon"));
    if !collapsed {
        palette_row = palette_row.child(
            text("Команды".to_string())
                .font(theme::font(12.5, 500.0))
                .color(p.sidebar_fg)
                .grow(1.0)
                .truncate()
                .transition(motion::label())
                .transition_motion(motion::label_in(), motion::LABEL_OUT)
                .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
        );
        palette_row = palette_row.child(
            text("Ctrl+K".to_string())
                .font(theme::mono(10.5, 500.0))
                .color(p.sidebar_muted)
                .transition(motion::label())
                .transition_motion(motion::label_in(), motion::LABEL_OUT)
                .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
        );
    }
    nav = nav.child(palette_row);
    nav = nav.child(el().h(2.0));

    for (group, screens) in NAV_GROUPS {
        let screens: Vec<Screen> = screens
            .iter()
            .copied()
            .filter(|screen| s.screen_available(*screen))
            .collect();
        if screens.is_empty() {
            continue;
        }
        // Keep group headers the same height in both states so icons keep their vertical
        // anchors while the rail glides; the hairline replaces the label in the collapsed rail.
        if !group.is_empty() {
            let mut header = row()
                .key(format!("sidebar-group-{group}"))
                .w_full()
                .h(22.0)
                .items_center()
                .gap(8.0)
                .px(11.0)
                .child_exit(Transition::none());
            if collapsed {
                header = header.px(12.0).child(
                    el().w_full()
                        .h(1.0)
                        .fill(p.sidebar_border)
                        .transition(Transition::opacity())
                        .transition_motion(motion::label_in(), motion::LABEL_OUT)
                        .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
                );
            } else {
                header = header.child(
                    text((*group).to_string())
                        .font(theme::font(11.0, 500.0))
                        .color(p.sidebar_muted)
                        .transition(motion::label())
                        .transition_motion(motion::label_in(), motion::LABEL_OUT)
                        .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
                );
            }
            nav = nav.child(header);
        }
        for &screen in &screens {
            let count = match screen {
                Screen::Terminal if !s.term_sessions.is_empty() => {
                    Some((s.term_sessions.len(), p.sidebar_muted))
                }
                Screen::Security if !s.alerts.is_empty() => {
                    Some((s.alerts.len(), p.sidebar_danger))
                }
                _ => None,
            };
            let item = sidebar_item(
                nav_icon_for(screen),
                screen_title(screen),
                shortcut_for(screen),
                count,
                s.screen == screen,
                collapsed,
                p,
            )
            .key(format!("nav-{screen:?}"))
            .on_press(move |s: &mut AppState| s.open_screen(screen));
            nav = nav.child(item);
        }
    }
    bar = bar.child(nav);

    // Sidebar footer: live connection, global actions and settings live next to navigation
    // so screens stay focused on their own task instead of repeating shell controls.
    let mut foot = col()
        .key("sidebar-foot")
        .w_full()
        .px(8.0)
        .py(6.0)
        .gap(1.0)
        .border_sides([1.0, 0.0, 0.0, 0.0], p.sidebar_border);
    foot = foot.child(crate::connection::sidebar_health(s, p, collapsed));
    foot = foot.child(
        row()
            .w_full()
            .py(2.0)
            .px(3.0)
            .child(el().w_full().h(1.0).fill(p.sidebar_border)),
    );

    if let Some((version, _)) = &s.update_ready {
        let title = format!("Обновление {version}");
        let mut upd = sidebar_row_base(p)
            .key("sidebar-update")
            .label(format!("Доступно обновление {version}, открыть настройки"))
            .on_press(|s: &mut AppState| s.open_screen(Screen::Settings));
        upd = upd.child(glyph(NavIcon::Download, p.sidebar_fg, 18.0).key("sidebar-update-icon"));
        if !collapsed {
            upd = upd.child(
                text(title)
                    .font(theme::font(12.5, 500.0))
                    .color(p.sidebar_fg)
                    .grow(1.0)
                    .truncate()
                    .transition(motion::label())
                    .transition_motion(motion::label_in(), motion::LABEL_OUT)
                    .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
            );
        }
        foot = foot.child(upd);
    }

    let mode = s.theme_mode.label();
    let mut theme_row = sidebar_row_base(p)
        .key("theme-cycle")
        .label(format!("Тема: {mode}, переключить"))
        .on_press(|s: &mut AppState| s.cycle_theme());
    theme_row = theme_row.child(glyph(NavIcon::Theme, p.sidebar_muted, 18.0).key("theme-icon"));
    if !collapsed {
        theme_row = theme_row.child(
            text("Тема".to_string())
                .font(theme::font(13.0, 450.0))
                .color(p.sidebar_fg)
                .grow(1.0)
                .truncate()
                .transition(motion::label())
                .transition_motion(motion::label_in(), motion::LABEL_OUT)
                .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
        );
        theme_row = theme_row.child(
            text(mode.to_string())
                .font(theme::font(11.0, 450.0))
                .color(p.sidebar_muted)
                .transition(motion::label())
                .transition_motion(motion::label_in(), motion::LABEL_OUT)
                .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
        );
    }
    foot = foot.child(theme_row);

    let settings_item = sidebar_item(
        NavIcon::Settings,
        "Настройки",
        shortcut_for(Screen::Settings),
        None,
        s.screen == Screen::Settings,
        collapsed,
        p,
    )
    .key("nav-Settings")
    .on_press(|s: &mut AppState| s.open_screen(Screen::Settings));
    foot = foot.child(settings_item);

    let username = s
        .user
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_default();
    let logout_label = if username.is_empty() {
        "Выйти из панели".to_string()
    } else {
        format!("Выйти из панели ({username})")
    };
    let mut logout_row = sidebar_row_base(p)
        .key("logout")
        .label(logout_label)
        .on_press(|s: &mut AppState| {
            s.confirm = Some(ConfirmDialog {
                title: "Выйти из панели?".into(),
                message: "Устройство будет отозвано, сессии терминала закроются. Для входа снова понадобятся пароль и TOTP.".into(),
                confirm_label: "Выйти".into(),
                action: PendingAction::Logout,
                danger: true,
            });
        });
    logout_row = logout_row.child(glyph(NavIcon::Power, p.sidebar_muted, 18.0).key("logout-icon"));
    if !collapsed {
        logout_row = logout_row.child(
            text("Выйти".to_string())
                .font(theme::font(13.0, 450.0))
                .color(p.sidebar_fg)
                .grow(1.0)
                .truncate()
                .transition(motion::label())
                .transition_motion(motion::label_in(), motion::LABEL_OUT)
                .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
        );
        if !username.is_empty() {
            logout_row = logout_row.child(
                text(username)
                    .font(theme::mono(11.0, 400.0))
                    .color(p.sidebar_muted)
                    .truncate()
                    .transition(motion::label())
                    .transition_motion(motion::label_in(), motion::LABEL_OUT)
                    .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
            );
        }
    }
    foot = foot.child(logout_row);

    let (toggle_label, toggle_text, toggle_icon) = if drawer {
        ("Закрыть меню", "Закрыть", NavIcon::Close)
    } else if collapsed {
        ("Развернуть навигацию", "Развернуть", NavIcon::ChevronLeft)
    } else {
        ("Свернуть навигацию", "Свернуть", NavIcon::ChevronLeft)
    };
    let mut toggle = sidebar_row_base(p)
        .key("sidebar-toggle")
        .label(toggle_label)
        .on_press(move |s: &mut AppState| {
            if drawer {
                s.mobile_nav_open = false;
            } else {
                s.toggle_sidebar();
            }
        });
    toggle = toggle.child(
        glyph(toggle_icon, p.sidebar_muted, 18.0)
            .key("sidebar-toggle-icon")
            .rotate(if !drawer && collapsed {
                std::f32::consts::PI
            } else {
                0.0
            })
            .rotate_motion(motion::UI),
    );
    if !collapsed {
        toggle = toggle.child(
            text(toggle_text.to_string())
                .font(theme::font(12.5, 450.0))
                .color(p.sidebar_muted)
                .grow(1.0)
                .truncate()
                .transition(motion::label())
                .transition_motion(motion::label_in(), motion::LABEL_OUT)
                .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
        );
    }
    foot = foot.child(toggle);
    bar.child(foot)
}

fn mobile_topbar(s: &AppState, p: &Palette) -> El {
    let host = s
        .snapshot
        .as_ref()
        .map(|x| x.hostname.clone())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "server".into());
    row()
        .key("mobile-topbar")
        .w_full()
        .h(52.0)
        .items_center()
        .gap(10.0)
        .px(10.0)
        .fill(p.sidebar)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.sidebar_border)
        .child(
            el().key("mobile-menu")
                .size(36.0, 36.0)
                .center()
                .radius(10.0)
                .hover(p.sidebar_hover)
                .press_scale(0.97)
                .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
                .focusable(true)
                .role("button")
                .label("Открыть навигацию")
                .focus_ring(2.0, -1.0, p.sidebar_active_bg)
                .child(glyph(NavIcon::Menu, p.sidebar_fg, 20.0))
                .on_press(|s: &mut AppState| {
                    s.mobile_nav_open = true;
                }),
        )
        .child(
            row()
                .items_center()
                .gap(9.0)
                .grow(1.0)
                .min_w(0.0)
                .child(el().size(11.0, 11.0).radius(3.0).fill(p.sidebar_active_bg))
                .child(
                    col()
                        .gap(0.0)
                        .min_w(0.0)
                        .grow(1.0)
                        .child(
                            text("Trihelm".to_string())
                                .font(theme::font(15.5, 650.0))
                                .color(p.sidebar_fg),
                        )
                        .child(
                            text(host)
                                .font(theme::font(10.5, 450.0))
                                .color(p.sidebar_muted)
                                .truncate(),
                        ),
                ),
        )
        .child(
            el().key("mobile-palette")
                .size(36.0, 36.0)
                .center()
                .radius(10.0)
                .hover(p.sidebar_hover)
                .press_scale(0.97)
                .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
                .focusable(true)
                .role("button")
                .label("Открыть палитру команд")
                .focus_ring(2.0, -1.0, p.sidebar_active_bg)
                .child(glyph(NavIcon::Search, p.sidebar_fg, 19.0))
                .on_press(|s: &mut AppState| {
                    if s.user.is_some() && s.confirm.is_none() && s.step_up.is_none() {
                        s.open_palette();
                    }
                }),
        )
}

fn mobile_nav_overlay(s: &AppState, p: &Palette) -> El {
    col()
        .key("mobile-nav-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .items_start()
        .role("dialog")
        .label("Навигация")
        .modal(true, |s: &mut AppState| s.mobile_nav_open = false)
        .child(
            el().key("mobile-nav-scrim")
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .fill(p.overlay)
                .on_press(|s: &mut AppState| s.mobile_nav_open = false),
        )
        .child(sidebar_with(s, p, false, true))
}

fn confirm_overlay(d: &ConfirmDialog, p: &Palette) -> El {
    let action = d.action.clone();
    let danger = d.danger;
    el().key("confirm-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .center()
        .px(16.0)
        .transition(motion::overlay_root())
        .role("dialog")
        .label(d.title.clone())
        .modal(true, |s: &mut AppState| {
            s.confirm = None;
        })
        .preserve_focus_on_press(true)
        .on_key_preview(confirm_key)
        .child(
            el().absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .fill(p.overlay)
                .transition(Transition::opacity())
                .transition_opacity_motion(motion::SCRIM_IN, motion::SCRIM_OUT),
        )
        .child(
            card(p)
                .w_full()
                .max_w(480.0)
                .gap(14.0)
                .padding(22.0)
                .transition(motion::dialog())
                .transition_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
                .transition_opacity_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
                .role("dialog")
                .label(d.title.clone())
                .child(
                    text(d.title.clone())
                        .font(theme::font(16.0, 500.0))
                        .color(p.text)
                        .wrap(),
                )
                .child(muted(d.message.clone(), p).wrap())
                .child({
                    let mut cancel = button("Отмена", p, BtnKind::Secondary)
                        .key("confirm-cancel")
                        .press_on_return()
                        .on_press(|s: &mut AppState| {
                            s.confirm = None;
                        });
                    // Destructive confirmations default to the safe action; Enter never
                    // triggers a delete/signal/logout without an explicit Tab or click.
                    if danger {
                        cancel = cancel.autofocus();
                    }
                    let mut ok = button(
                        &d.confirm_label,
                        p,
                        if danger {
                            BtnKind::Danger
                        } else {
                            BtnKind::Primary
                        },
                    )
                    .key("confirm-ok")
                    .press_on_return()
                    .on_press(move |s: &mut AppState| {
                        s.confirm = None;
                        accept_confirm(s, action.clone());
                    });
                    if !danger {
                        ok = ok.autofocus().default_button();
                    }
                    row()
                        .w_full()
                        .justify_end()
                        .gap(8.0)
                        .py(6.0)
                        .child(cancel)
                        .child(ok)
                }),
        )
}

fn confirm_key(s: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if matches!(ev.key, Key::Escape) {
        if s.palette_open {
            s.close_palette();
        } else {
            s.confirm = None;
        }
        tx.blur();
        true
    } else {
        false
    }
}

fn accept_confirm(s: &mut AppState, action: PendingAction) {
    match action {
        PendingAction::Signal {
            pid,
            start_time,
            signal,
        } => {
            s.send(NetCmd::Signal {
                pid,
                start_time,
                signal,
            });
        }
        PendingAction::PairStart => s.send(NetCmd::PairStart),
        PendingAction::RegenerateRecovery => {
            s.send(NetCmd::RegenerateRecovery);
        }
        PendingAction::Logout => s.send(NetCmd::Logout),
        PendingAction::RevokeDevice { id, .. } => {
            s.send(NetCmd::RevokeDevice { id });
        }
        PendingAction::TerminalKill { session_id } => {
            s.send(NetCmd::TerminalKill { session_id });
        }
        PendingAction::TerminalProfileDelete { id, .. } => {
            crate::app::delete_term_profile(s, id);
        }
        PendingAction::FsDelete {
            path,
            refresh_path,
            hidden,
            ..
        } => {
            s.fs_busy = true;
            s.send(NetCmd::FsDelete {
                path,
                refresh_path,
                hidden,
            });
        }
        PendingAction::FsMkdir { path, name } => {
            s.fs_busy = true;
            s.send(NetCmd::FsMkdir { path, name });
        }
        PendingAction::FsRename { path, new_name } => {
            s.fs_busy = true;
            s.send(NetCmd::FsRename { path, new_name });
        }
        PendingAction::FsMove {
            paths,
            dest_dir,
            on_conflict,
        } => {
            s.fs_busy = true;
            s.send(NetCmd::FsMove {
                paths,
                dest_dir,
                on_conflict,
            });
        }
        PendingAction::FsCopy {
            paths,
            dest_dir,
            on_conflict,
        } => {
            s.fs_busy = true;
            s.send(NetCmd::FsCopy {
                paths,
                dest_dir,
                on_conflict,
            });
        }
        PendingAction::FsUpload {
            local_path,
            remote_path,
            overwrite,
        } => {
            s.fs_transfer_busy = true;
            s.send(NetCmd::FsUpload {
                local_path,
                remote_path,
                overwrite,
            });
        }
        PendingAction::TokenCreate { request } => {
            s.token_busy = true;
            s.token_form_error = None;
            s.send(NetCmd::TokenCreate { request });
        }
        PendingAction::TunnelEnable => {
            s.tunnel_busy = true;
            s.tunnel_error = None;
            s.send(NetCmd::TunnelEnable);
        }
        PendingAction::TunnelDisable => {
            s.tunnel_busy = true;
            s.tunnel_error = None;
            s.send(NetCmd::TunnelDisable);
        }
        PendingAction::HostUserCreate { request } => {
            s.host_users_busy = true;
            s.host_users_form_error = None;
            s.send(NetCmd::HostUserCreate { request });
        }
        PendingAction::HostUserUpdate { request } => {
            s.host_users_busy = true;
            s.host_users_form_error = None;
            s.send(NetCmd::HostUserUpdate { request });
        }
        PendingAction::HostUserDelete { request } => {
            s.host_users_busy = true;
            s.host_users_form_error = None;
            s.send(NetCmd::HostUserDelete { request });
        }
        PendingAction::HostGroupCreate { name } => {
            s.host_users_busy = true;
            s.host_users_form_error = None;
            s.send(NetCmd::HostGroupCreate { name });
        }
        PendingAction::HostGroupDelete { name } => {
            s.host_users_busy = true;
            s.host_users_form_error = None;
            s.send(NetCmd::HostGroupDelete { name });
        }
        PendingAction::BackupCreate => {
            s.backups_busy = true;
            s.backup_notice = None;
            s.send(NetCmd::BackupCreate);
        }
        PendingAction::BackupRestore { id } => {
            s.backups_busy = true;
            s.backup_notice = None;
            s.send(NetCmd::BackupRestore { id });
        }
        PendingAction::ServerProfileDelete { id, .. } => {
            s.delete_server_profile(&id);
        }
        PendingAction::PolicyDelete { id, .. } => {
            s.delete_policy(&id);
        }
        PendingAction::PolicyRemediate { id } => {
            s.policies_remediating = true;
            s.policy_notice = None;
            s.send(NetCmd::PolicyRemediate { id });
        }
        PendingAction::PluginCall {
            plugin,
            method,
            params,
        } => {
            s.plugin_busy = true;
            s.plugin_call_error = None;
            s.plugin_result = None;
            s.send(NetCmd::PluginCall {
                plugin,
                method,
                params,
            });
        }
        PendingAction::ProxyEnable => {
            s.proxy_busy = true;
            s.proxy_notice = None;
            s.send(NetCmd::ProxyEnable);
        }
        PendingAction::ProxyDisable => {
            s.proxy_busy = true;
            s.proxy_notice = None;
            s.send(NetCmd::ProxyDisable);
        }
        PendingAction::ProxyRouteSet {
            domain,
            upstream,
            tls_mode,
        } => {
            s.proxy_busy = true;
            s.proxy_notice = None;
            s.send(NetCmd::ProxyRouteSet {
                domain,
                upstream,
                tls_mode,
            });
        }
        PendingAction::ProxyRouteDelete { domain } => {
            s.proxy_busy = true;
            s.proxy_notice = None;
            s.send(NetCmd::ProxyRouteDelete { domain });
        }
        PendingAction::ProxyIssue { domain } => {
            s.proxy_busy = true;
            s.proxy_notice = None;
            s.send(NetCmd::ProxyIssue { domain });
        }
        PendingAction::StorageRaidCreate {
            name,
            level,
            devices,
        } => {
            s.storage_busy = true;
            s.storage_notice = None;
            s.send(NetCmd::StorageRaidCreate {
                name,
                level,
                devices,
            });
        }
        PendingAction::StorageRaidStop { name } => {
            s.storage_busy = true;
            s.storage_notice = None;
            s.send(NetCmd::StorageRaidStop { name });
        }
        PendingAction::StorageLuksFormat { device, passphrase } => {
            s.storage_busy = true;
            s.storage_notice = None;
            s.send(NetCmd::StorageLuksFormat { device, passphrase });
        }
        PendingAction::StorageLuksOpen {
            device,
            mapper,
            passphrase,
        } => {
            s.storage_busy = true;
            s.storage_notice = None;
            s.send(NetCmd::StorageLuksOpen {
                device,
                mapper,
                passphrase,
            });
        }
        PendingAction::StorageLuksClose { mapper } => {
            s.storage_busy = true;
            s.storage_notice = None;
            s.send(NetCmd::StorageLuksClose { mapper });
        }
        PendingAction::TrashRestore { id, .. } => {
            s.fs_busy = true;
            s.send(NetCmd::TrashRestore { id });
        }
        PendingAction::TrashDelete { id, name } => {
            s.fs_busy = true;
            s.send(NetCmd::TrashDelete { id, name });
        }
        PendingAction::TrashEmpty => {
            s.fs_busy = true;
            s.send(NetCmd::TrashEmpty);
        }
        PendingAction::DockerAction { id, action, .. } => {
            s.send(NetCmd::DockerAction { id, action });
        }
        PendingAction::ServiceAction {
            name,
            scope,
            action,
        } => {
            s.service_busy = true;
            s.send(NetCmd::ServiceAction {
                name,
                scope,
                action,
            });
        }
        PendingAction::ComposeAction { project, action } => {
            s.docker_compose_busy = true;
            s.docker_compose_output = None;
            s.send(NetCmd::ComposeAction { project, action });
        }
        PendingAction::FirewallApply { rules } => {
            s.fw_busy = true;
            s.fw_form_error = None;
            s.send(NetCmd::FirewallApply { rules });
        }
        PendingAction::FirewallConfirm { tx_id } => {
            s.fw_busy = true;
            s.fw_form_error = None;
            s.send(NetCmd::FirewallConfirm { tx_id });
        }
        PendingAction::ApplyUpdate { path, .. } => {
            s.update_applying = true;
            s.update_status = Some("Запуск обновления…".into());
            s.send(NetCmd::ApplyUpdate { path });
        }
        PendingAction::ApplyReleaseUpdate { client, server } => {
            s.update_applying = true;
            s.update_status = Some(if server.is_some() {
                "Запуск обновления сервера…".into()
            } else {
                "Запуск обновления…".into()
            });
            s.send(NetCmd::ApplyReleaseUpdate { client, server });
        }
        PendingAction::FleetJoinToken => {
            s.fleet_join_busy = true;
            s.send(NetCmd::FleetJoinTokenCreate);
        }
        PendingAction::UserRoleUpdate { id, role } => {
            s.send(NetCmd::UserRoleSet { id, role });
        }
        PendingAction::UserDelete { id, .. } => {
            s.send(NetCmd::UserDelete { id });
        }
        PendingAction::StackDeploy { request } => {
            s.docker_compose_busy = true;
            s.docker_compose_output = None;
            s.send(NetCmd::StackDeploy { request });
        }
        PendingAction::PackagesUpgrade => {
            s.packages_busy = true;
            s.packages_output = None;
            s.send(NetCmd::PackagesUpgrade);
        }
    }
}

fn stepup_overlay(s: &AppState, d: &StepUpDialog, p: &Palette) -> El {
    let action = d.action.clone();
    let action_enter = action.clone();
    let recovery = s.step_up_recovery;
    let mut panel = card(p)
        .w_full()
        .max_w(480.0)
        .gap(12.0)
        .padding(22.0)
        .role("dialog")
        .label("Подтверждение личности")
        .child(
            text("Подтверждение личности".to_string())
                .font(theme::font(16.0, 500.0))
                .color(p.text),
        )
        .child(muted(d.message.clone(), p).wrap())
        .child(
            row()
                .w_full()
                .items_center()
                .child(
                    text(
                        if recovery {
                            "Резервный код"
                        } else {
                            "Код из приложения"
                        }
                        .to_string(),
                    )
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted),
                )
                .child(el().grow(1.0))
                .child(
                    ui::button_small(
                        if recovery {
                            "Использовать TOTP"
                        } else {
                            "Использовать резервный код"
                        },
                        p,
                        BtnKind::Secondary,
                    )
                    .label(if recovery {
                        "Использовать код TOTP"
                    } else {
                        "Использовать резервный код"
                    })
                    .disabled(s.step_up_busy)
                    .on_press(|s: &mut AppState| {
                        if s.step_up_busy {
                            return;
                        }
                        s.step_up_recovery = !s.step_up_recovery;
                        s.step_up_code = rune::TextEdit::new("");
                        s.step_up_error = None;
                    }),
                ),
        )
        .child(
            input(&s.step_up_code, p, true)
                .key("stepup-code")
                .label("Код подтверждения")
                .autofocus()
                .placeholder(
                    if recovery {
                        "XXXX-XXXX-XXXX-XXXX"
                    } else {
                        "000000"
                    },
                    p.muted,
                )
                .on_edit(|s: &mut AppState| &mut s.step_up_code)
                .on_submit(move |s: &mut AppState, _tx: &mut rune::Tx| {
                    submit_step_up(s, action_enter.clone());
                }),
        );
    if s.step_up_busy {
        panel = panel.child(
            row().items_center().gap(8.0).child(
                text("Проверка кода…".to_string())
                    .font(theme::font(12.5, 400.0))
                    .color(p.muted),
            ),
        );
    }
    if let Some(err) = &s.step_up_error {
        panel = panel.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .child(el().w(2.0).h(30.0).fill(p.danger))
                .child(
                    text(err.clone())
                        .font(theme::font(12.5, 400.0))
                        .color(p.danger)
                        .wrap()
                        .grow(1.0),
                ),
        );
    }
    panel = panel.child(
        row()
            .w_full()
            .justify_end()
            .gap(8.0)
            .py(6.0)
            .child(
                button("Отмена", p, BtnKind::Secondary)
                    .key("stepup-cancel")
                    .press_on_return()
                    .disabled(s.step_up_busy)
                    .on_press(|s: &mut AppState| {
                        if s.step_up_busy {
                            return;
                        }
                        s.cancel_step_up();
                    }),
            )
            .child(
                button(
                    if s.step_up_busy {
                        "Проверка…"
                    } else {
                        "Подтвердить"
                    },
                    p,
                    BtnKind::Primary,
                )
                .key("stepup-ok")
                .press_on_return()
                .default_button()
                .on_press(move |s: &mut AppState| submit_step_up(s, action.clone())),
            ),
    );
    let panel = panel
        .transition(motion::dialog())
        .transition_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
        .transition_opacity_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT);
    el().key("stepup-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .center()
        .transition(motion::overlay_root())
        .role("dialog")
        .label("Подтверждение личности")
        .modal(true, |s: &mut AppState| {
            if !s.step_up_busy {
                s.cancel_step_up();
            }
        })
        .preserve_focus_on_press(true)
        .on_key_preview(stepup_key)
        .child(
            el().absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .fill(p.overlay)
                .transition(Transition::opacity())
                .transition_opacity_motion(motion::SCRIM_IN, motion::SCRIM_OUT),
        )
        .child(panel)
}

fn stepup_key(s: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if matches!(ev.key, Key::Escape) {
        if s.palette_open {
            s.close_palette();
        } else if s.confirm.is_some() {
            s.confirm = None;
        } else if !s.step_up_busy {
            s.cancel_step_up();
        }
        tx.blur();
        true
    } else {
        false
    }
}

fn submit_step_up(s: &mut AppState, action: PendingAction) {
    if s.step_up_busy {
        return;
    }
    let code = s.step_up_code.text.trim().to_string();
    if code.is_empty() {
        s.step_up_error = Some(if s.step_up_recovery {
            "Введите резервный код".into()
        } else {
            "Введите код из приложения".into()
        });
        return;
    }
    s.step_up_error = None;
    s.step_up_busy = true;
    match &action {
        PendingAction::ServiceAction { .. } => s.service_busy = true,
        PendingAction::FsDelete { .. }
        | PendingAction::FsMkdir { .. }
        | PendingAction::FsRename { .. }
        | PendingAction::FsMove { .. }
        | PendingAction::FsCopy { .. }
        | PendingAction::TrashRestore { .. }
        | PendingAction::TrashDelete { .. }
        | PendingAction::TrashEmpty => s.fs_busy = true,
        PendingAction::ApplyReleaseUpdate { .. } => s.update_applying = true,
        _ => {}
    }
    s.send(NetCmd::StepUpAnd {
        action,
        code,
        method: if s.step_up_recovery {
            trihelm_protocol::MfaMethod::Recovery
        } else {
            trihelm_protocol::MfaMethod::Totp
        },
    });
}

/// Expose a tiny helper for tests.
#[allow(dead_code)]
pub fn status_color(ok: bool, p: &Palette) -> Color {
    if ok { p.ok } else { p.danger }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{scene_confirm, scene_stepup};
    use crate::net::NetEvent;
    use rune::{Key, KeyEvent, Mods, Runtime};

    #[test]
    fn confirming_release_update_does_not_exit_before_apply_event() {
        let mut s = AppState::new();
        accept_confirm(
            &mut s,
            PendingAction::ApplyReleaseUpdate {
                client: Some(("0.1.2".into(), "/tmp/update.bin".into())),
                server: Some("0.1.2".into()),
            },
        );
        assert!(s.update_applying);
        assert!(!s.update_apply);
        s.apply_event(NetEvent::UpdateApplying);
        assert!(s.update_apply);
    }

    fn click(rt: &mut Runtime<AppState>, key: &str) {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("missing {key}"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
    }

    fn press(rt: &mut Runtime<AppState>, key: Key) {
        rt.key(KeyEvent {
            key,
            mods: Mods::default(),
        });
        rt.frame(0.0);
    }

    fn rect_of(rt: &Runtime<AppState>, key: &str) -> [f32; 4] {
        rt.elements()
            .into_iter()
            .find(|e| e.key.as_deref() == Some(key))
            .unwrap_or_else(|| panic!("missing element {key:?}"))
            .rect
    }

    #[test]
    fn confirm_modal_blocks_background_and_destructive_enter_cancels() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        scene_confirm(&mut s);
        s.cmd_tx = Some(tx.clone());
        let mut rt = Runtime::new(s, view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.state.confirm.is_some());

        // Background navigation cannot be clicked through the modal scrim.
        click(&mut rt, "nav-Overview");
        assert_eq!(rt.state.screen, Screen::Monitor);
        assert!(rt.state.confirm.is_some());

        // Destructive confirmations focus Cancel: Enter must not send the signal.
        press(&mut rt, Key::Enter);
        assert!(rt.state.confirm.is_none());
        assert!(rx.try_recv().is_err());

        // Explicit confirmation still performs the action.
        scene_confirm(&mut rt.state);
        rt.state.cmd_tx = Some(tx);
        rt.invalidate();
        rt.frame(0.0);
        click(&mut rt, "confirm-ok");
        assert!(rt.state.confirm.is_none());
        match rx.try_recv().unwrap() {
            NetCmd::Signal { pid, signal, .. } => {
                assert_eq!(pid, 2481);
                assert_eq!(signal, "SIGTERM");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn stepup_modal_focuses_code_input_and_blocks_background() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        scene_stepup(&mut s);
        s.step_up_code = rune::TextEdit::new("");
        s.cmd_tx = Some(tx);
        let mut rt = Runtime::new(s, view, (1280.0, 800.0), rune::Env::new(true, 1.6));
        rt.frame(0.0);

        click(&mut rt, "nav-Overview");
        assert_eq!(rt.state.screen, Screen::Monitor);
        assert!(rt.state.step_up.is_some());

        rt.key(KeyEvent {
            key: Key::Text("123456".into()),
            mods: Mods::default(),
        });
        rt.frame(0.0);
        assert_eq!(rt.state.step_up_code.text, "123456");
        press(&mut rt, Key::Enter);
        assert!(rt.state.step_up_busy);
        match rx.try_recv().unwrap() {
            NetCmd::StepUpAnd {
                action,
                code,
                method,
            } => {
                assert_eq!(code, "123456");
                assert_eq!(method, trihelm_protocol::MfaMethod::Totp);
                assert!(matches!(action, PendingAction::Signal { .. }));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Escape is ignored while the code is being checked, then cancels.
        press(&mut rt, Key::Escape);
        assert!(rt.state.step_up.is_some());
        rt.state.step_up_busy = false;
        rt.invalidate();
        rt.frame(0.0);
        press(&mut rt, Key::Escape);
        assert!(rt.state.step_up.is_none());
    }

    #[test]
    fn sidebar_collapse_glides_width_and_snaps_under_reduced_motion() {
        let mut s = AppState::new();
        crate::app::scene_overview(&mut s);
        s.config_dir =
            std::env::temp_dir().join(format!("panel-motion-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&s.config_dir);
        let mut rt = Runtime::new(s, view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.set_system_reduced_motion(false);
        rt.frame(0.0);
        let expanded = rect_of(&rt, "sidebar")[2];
        assert!((expanded - 208.0).abs() < 0.5, "expanded rail: {expanded}");

        click(&mut rt, "sidebar-toggle");
        assert!(rt.state.sidebar_collapsed);
        assert!(rt.frame(0.06), "width should be mid-flight after click");
        let mid = rect_of(&rt, "sidebar")[2];
        assert!(mid > 57.0 && mid < 207.0, "mid-flight rail width: {mid}");
        for _ in 0..90 {
            rt.frame(1.0 / 60.0);
        }
        let collapsed = rect_of(&rt, "sidebar")[2];
        assert!(
            (collapsed - 56.0).abs() < 0.5,
            "collapsed rail: {collapsed}"
        );

        click(&mut rt, "sidebar-toggle");
        assert!(!rt.state.sidebar_collapsed);
        for _ in 0..90 {
            rt.frame(1.0 / 60.0);
        }
        let reopened = rect_of(&rt, "sidebar")[2];
        assert!((reopened - 208.0).abs() < 0.5, "reopened rail: {reopened}");

        rt.set_system_reduced_motion(true);
        click(&mut rt, "sidebar-toggle");
        assert!(rt.state.sidebar_collapsed);
        rt.frame(0.0);
        let reduced = rect_of(&rt, "sidebar")[2];
        assert!(
            (reduced - 56.0).abs() < 0.5,
            "reduced motion snaps rail without travel: {reduced}"
        );
        let _ = std::fs::remove_dir_all(&rt.state.config_dir);
    }

    #[test]
    fn modal_escape_order_is_palette_confirm_stepup() {
        let mut s = AppState::new();
        scene_confirm(&mut s);
        s.step_up = Some(StepUpDialog {
            action: PendingAction::PairStart,
            message: "m".into(),
        });
        let mut rt = Runtime::new(s, view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        press(&mut rt, Key::Escape);
        assert!(rt.state.confirm.is_none());
        assert!(rt.state.step_up.is_some());
        press(&mut rt, Key::Escape);
        assert!(rt.state.step_up.is_none());
    }

    #[test]
    fn compact_shell_uses_drawer_and_renders_all_screens() {
        let mut s = AppState::new();
        crate::app::scene_overview(&mut s);
        s.config_dir =
            std::env::temp_dir().join(format!("trihelm-compact-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&s.config_dir);
        let mut rt = Runtime::new(s, view, (390.0, 844.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("mobile-shell").is_some(), "compact shell mounted");
        assert!(rt.find("mobile-topbar").is_some());
        assert!(rt.find("sidebar").is_none(), "desktop sidebar hidden");
        assert!(rt.find("mobile-menu").is_some());

        click(&mut rt, "mobile-menu");
        assert!(rt.state.mobile_nav_open);
        assert!(rt.find("mobile-nav-overlay").is_some());
        assert!(rt.find("sidebar-drawer").is_some());

        click(&mut rt, "nav-Settings");
        assert_eq!(rt.state.screen, Screen::Settings);
        assert!(
            !rt.state.mobile_nav_open,
            "selecting a screen closes drawer"
        );
        assert!(rt.find("mobile-nav-overlay").is_none());

        // Escape also closes an open drawer.
        click(&mut rt, "mobile-menu");
        assert!(rt.state.mobile_nav_open);
        press(&mut rt, Key::Escape);
        assert!(!rt.state.mobile_nav_open);

        // Every screen and the palette render in the compact width without panicking.
        for screen in [
            Screen::Overview,
            Screen::Monitor,
            Screen::Terminal,
            Screen::Security,
            Screen::Docker,
            Screen::Network,
            Screen::Files,
            Screen::Services,
            Screen::Policies,
            Screen::Resources,
            Screen::Settings,
        ] {
            rt.state.open_screen(screen);
            rt.invalidate();
            rt.frame(0.0);
            assert!(rt.find("mobile-shell").is_some(), "{screen:?} keeps shell");
        }
        rt.state.open_palette();
        rt.invalidate();
        rt.frame(0.0);
        assert!(rt.find("palette-panel").is_some());
        let _ = std::fs::remove_dir_all(&rt.state.config_dir);
    }

    #[test]
    fn accessibility_audit_is_clean_on_all_scenes_and_widths() {
        use crate::app::*;
        type SceneInit = fn(&mut AppState);
        let scenes: Vec<(&str, SceneInit)> = vec![
            ("onboarding", scene_onboarding),
            ("login", scene_login),
            ("overview", scene_overview),
            ("monitor", scene_monitor),
            ("terminal", scene_terminal),
            ("terminal-profiles", scene_terminal_profiles),
            ("terminal-tty", scene_terminal_tty),
            ("security", scene_security),
            ("settings", scene_settings),
            ("docker", scene_docker),
            ("network", scene_network),
            ("network-interfaces", scene_network_interfaces),
            ("network-ports", scene_network_ports),
            ("network-firewall", scene_network_firewall),
            ("files", scene_files),
            ("files-disks", scene_files_disks),
            ("files-trash", scene_files_trash),
            ("files-search", scene_files_search),
            ("services", scene_services),
            ("resources", scene_resources),
            ("confirm", scene_confirm),
            ("stepup", scene_stepup),
            ("palette", scene_palette),
            ("collapsed", scene_collapsed),
        ];
        let mut failures = Vec::new();
        for (name, init) in scenes {
            for size in [(1280.0, 800.0), (390.0, 844.0)] {
                let mut s = AppState::new();
                init(&mut s);
                let mut rt = Runtime::new(s, view, size, rune::Env::new(true, 1.0));
                rt.frame(0.0);
                // The sidebar paints light text on a dark rail; the contrast audit does not
                // resolve the rail fill behind its scroll viewport, so those two keys are
                // checked directly by `theme::tests::signal_palette_keeps_text_contrast_readable`.
                let opts = rune::A11yAuditOptions::new()
                    .with_contrast(true)
                    .allow_key("sidebar-label")
                    .allow_key("sidebar-count");
                for issue in rt.a11y_audit_with(&opts) {
                    failures.push(format!(
                        "{name}@{}: {:?} role={} key={:?} {}",
                        size.0, issue.rule, issue.role, issue.key, issue.detail
                    ));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "a11y audit found {} issues:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}
