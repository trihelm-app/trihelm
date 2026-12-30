//! Terminal screen: dark console with highlighted shell output, raw TTY capture and SSH profiles.

use rune::{
    Color, Cx, El, Key, KeyEvent, Mods, ScrollSpec, Span, TextEdit, Transition, Tx, col, el, row,
    text,
};

use crate::app::{
    AppState, ConfirmDialog, close_term_profile_add, close_term_profiles, connect_term_profile,
    open_term_profile_add, open_term_profiles, open_term_session, refresh_term_profiles,
    submit_term_profile, terminal_connect, toggle_term_tty,
};
use crate::motion;
use crate::net::{NetCmd, PendingAction, ToastKind};
use crate::termtext::{Tone, highlight_terminal};
use crate::theme::{self, Palette};
use crate::ui::{
    self, BtnKind, NavIcon, button_small_with_icon, glyph, h1, h2, icon_button, input, muted,
    panel, small, switch,
};

/// Cell geometry of the console pane: 12.5 px JetBrains Mono plus `px(22)`/`py(18)` padding.
const CELL_W: f32 = 7.5;
const CELL_H: f32 = 18.0;
const PANE_PAD_X: f32 = 44.0;
const PANE_PAD_Y: f32 = 36.0;

/// Convert the laid-out console card size to PTY columns/rows, clamped to sane terminal limits.
pub fn pty_size_for_rect(width: f32, height: f32) -> (u16, u16) {
    let cols = ((width - PANE_PAD_X).max(CELL_W) / CELL_W).floor();
    let rows = ((height - PANE_PAD_Y).max(CELL_H) / CELL_H).floor();
    let cols = cols.clamp(20.0, 500.0) as u16;
    let rows = rows.clamp(4.0, 250.0) as u16;
    (cols, rows)
}

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let mut root = col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .px(pad_x)
        .py(pad_y)
        .gap(0.0);

    // Header: title, session tabs, connection state.
    let mut header = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(10.0)
        .child(h1("Терминал", p));
    if s.term_sessions.is_empty() {
        header = header.child(small("нет активных сессий", p));
    } else {
        for sess in &s.term_sessions {
            let active = s.term_active.as_deref() == Some(sess.id.as_str());
            let sid_click = sess.id.clone();
            let short = sess.id.chars().take(8).collect::<String>();
            let label = if sess.title.trim().is_empty() {
                format!("bash · {short}")
            } else {
                sess.title.clone()
            };
            let mut tab_el = row()
                .h(32.0)
                .items_center()
                .gap(6.0)
                .pl(10.0)
                .pr(4.0)
                .fill(if active {
                    p.surface_alt
                } else {
                    Color::TRANSPARENT
                })
                .border(1.0, if active { p.border } else { Color::TRANSPARENT })
                .radius(9.0)
                .continuous_corners()
                .hover(if active {
                    p.surface_alt
                } else {
                    p.surface_alt.alpha(0.6)
                })
                .focusable(true)
                .role("button")
                .label(format!("Переключить вкладку терминала {label}"))
                .focus_ring(1.5, 1.5, p.accent)
                .on_press(move |s: &mut AppState| {
                    if s.term_active.as_deref() != Some(sid_click.as_str()) {
                        terminal_connect(s, sid_click.clone());
                    }
                })
                .child(
                    text(label)
                        .font(theme::mono(11.5, if active { 600.0 } else { 450.0 }))
                        .color(if active { p.text } else { p.muted }),
                );
            let sid2 = sess.id.clone();
            tab_el = tab_el.child(
                el().size(24.0, 24.0)
                    .center()
                    .radius(6.0)
                    .hover(p.border)
                    .focusable(true)
                    .role("button")
                    .label("Закрыть сессию терминала")
                    .focus_ring(1.5, 1.5, p.accent)
                    .child(glyph(NavIcon::Close, p.muted, 12.0))
                    .key(format!("tab-close-{}", sess.id))
                    .on_press(move |s: &mut AppState| {
                        s.confirm = Some(ConfirmDialog {
                            title: "Закрыть сессию терминала?".into(),
                            message: "Процессы в этой вкладке будут завершены.".into(),
                            confirm_label: "Закрыть".into(),
                            action: PendingAction::TerminalKill {
                                session_id: sid2.clone(),
                            },
                            danger: true,
                        });
                    }),
            );
            header = header.child(tab_el.key(format!("tab-{}", sess.id)));
        }
    }
    header = header.child(
        button_small_with_icon("Новая вкладка", NavIcon::Plus, p, BtnKind::Secondary)
            .key("term-new")
            .label("Новая вкладка терминала")
            .on_press(|s: &mut AppState| open_term_session(s, None)),
    );
    header = header.child(el().grow(1.0));
    let status_color = if s.term_connected || s.term_exit.is_some() {
        p.muted
    } else {
        p.warn
    };
    header = header.child(
        text(s.term_status.clone())
            .font(theme::font(12.0, 500.0))
            .color(status_color),
    );
    if let Some(sess) = s
        .term_sessions
        .iter()
        .find(|x| s.term_active.as_deref() == Some(x.id.as_str()))
    {
        header = header.child(
            text(format!("{}×{}", sess.cols, sess.rows))
                .font(theme::mono(11.0, 450.0))
                .color(p.muted),
        );
    }
    root = root.child(header).child(el().h(12.0));

    // Console controls: raw TTY capture + compact hint + SSH profiles manager.
    let mut toolbar = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(10.0)
        .pb(10.0)
        .child(tty_toggle(s.term_tty_mode, p));
    toolbar = toolbar.child(el().grow(1.0));
    if s.term_secure {
        toolbar = toolbar.child(small("Скрытый ввод включён", p));
    }
    toolbar = toolbar.child(
        button_small_with_icon("Профили SSH", NavIcon::Key, p, BtnKind::Secondary)
            .key("term-profiles")
            .label("Профили SSH")
            .on_press(|s: &mut AppState| open_term_profiles(s)),
    );
    root = root.child(toolbar);

    // Output pane
    let mut out_card = col()
        .key("term-card")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(p.terminal_bg)
        .border(1.0, p.border_strong)
        .radius(18.0)
        .continuous_corners();
    if s.term_active.is_some() && s.term_connected {
        out_card = out_card.on_layout(|s: &mut AppState, rect: [f32; 4]| {
            if rect[2] <= 0.0 || rect[3] <= 0.0 {
                return;
            }
            let (cols, rows) = pty_size_for_rect(rect[2], rect[3]);
            s.resize_terminal(cols, rows);
        });
    }
    if s.term_tty_mode && s.term_active.is_some() {
        // Focus ring follows the rounded console card instead of drawing a square inside it.
        out_card = out_card.focus_within_ring(2.0, -2.0, p.accent);
    }
    if s.term_active.is_none() {
        let mut empty = col()
            .w_full()
            .h_full()
            .center()
            .gap(12.0)
            .padding(28.0)
            .child(
                text("Консоль сервера".to_string())
                    .font(theme::font(20.0, 600.0))
                    .color(p.text),
            )
            .child(
                muted(
                    "Откройте вкладку, чтобы получить полноценный shell администратора с sudo и systemctl --user.",
                    p,
                )
                .wrap(),
            )
            .child(
                button_small_with_icon("Открыть консоль", NavIcon::Play, p, BtnKind::Primary)
                    .key("term-open")
                    .on_press(|s: &mut AppState| open_term_session(s, None)),
            );
        if !s.term_sessions.is_empty() {
            let first = s.term_sessions[0].id.clone();
            empty = empty.child(
                button_small_with_icon(
                    "Подключиться к существующей сессии",
                    NavIcon::ArrowRight,
                    p,
                    BtnKind::Secondary,
                )
                .on_press(move |s: &mut AppState| {
                    terminal_connect(s, first.clone());
                }),
            );
        }
        out_card = out_card.child(empty);
    } else {
        let text_body = if s.term_text.is_empty() {
            if s.term_connected {
                "Вывод пуст.".to_string()
            } else {
                "Подключение к сессии…".to_string()
            }
        } else {
            s.term_text.clone()
        };
        let has_output = !s.term_text.is_empty();
        let color = if has_output { p.terminal_fg } else { p.muted };
        let mut output = text(text_body)
            .font(theme::mono(12.5, 400.0))
            .color(color)
            .wrap();
        if has_output {
            output = output.spans(output_spans(&s.term_text, p));
        }
        let mut pane = col()
            .key("term-console")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec::stick_bottom())
            .px(22.0)
            .py(18.0)
            .on_key(console_key)
            .child(output);
        if s.term_tty_mode {
            pane = pane
                .focusable(true)
                .role("group")
                .label("Консоль терминала, TTY-режим. Ctrl+Shift+Tab возвращает к строке ввода")
                .focus_ring(0.0, 0.0, Color::TRANSPARENT)
                .autofocus();
        }
        out_card = out_card.child(pane);
        if let Some(code) = s.term_exit {
            out_card = out_card.child(ui::row_divider(p)).child(
                row().w_full().px(22.0).py(8.0).child(small(
                    format!(
                        "Процесс завершён с кодом {code}. Вкладка остаётся открытой для просмотра вывода."
                    ),
                    p,
                )),
            );
        }
    }
    root = root.child(out_card);

    // Input line: prompt, field, action buttons. TTY mode captures keys in the console instead.
    if s.term_tty_mode {
        root = root.child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(10.0)
                .py(12.0)
                .child(
                    text("Ввод в консоль".to_string())
                        .font(theme::font(12.0, 600.0))
                        .color(p.text),
                )
                .child(
                    small(
                        "Клавиши уходят напрямую в PTY. Ctrl+Shift+Tab возвращает строку ввода.",
                        p,
                    )
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    button_small_with_icon(
                        "Выйти из TTY",
                        NavIcon::Terminal,
                        p,
                        BtnKind::Secondary,
                    )
                    .key("term-tty-exit")
                    .on_press(|s: &mut AppState| toggle_term_tty(s)),
                )
                .key("term-tty-footer")
                .transition(motion::soft_swap())
                .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
                .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT),
        );
    } else {
        let mut input_row = row().w_full().items_center().flex_wrap().gap(8.0).py(12.0);
        let mut field = rune::text_input(&s.term_input, theme::mono(12.5, 400.0))
            .single_line()
            .key("term-input")
            .label("Команда терминала")
            .grow(1.0)
            .min_w(if compact { 140.0 } else { 0.0 })
            .h(36.0)
            .px(12.0)
            .py(6.0)
            .fill(p.surface)
            .border(
                1.0,
                if s.term_secure {
                    p.warn
                } else {
                    p.border_strong
                },
            )
            .radius(10.0)
            .continuous_corners()
            .placeholder(
                if s.term_secure {
                    "Пароль (ввод скрыт)"
                } else {
                    "Команда"
                },
                p.muted,
            )
            .color(p.text)
            .focus_ring(2.0, 1.0, p.accent)
            .on_edit(|s: &mut AppState| &mut s.term_input)
            .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| submit_line(s));
        if s.term_secure {
            field = field.secure();
        }
        input_row = input_row
            .child(
                text(prompt(s))
                    .font(theme::mono(12.0, 600.0))
                    .color(if s.term_secure { p.warn } else { p.terminal_fg })
                    .truncate(),
            )
            .child(field)
            .child(
                button_small_with_icon("Отправить", NavIcon::Play, p, BtnKind::Primary)
                    .key("term-send")
                    .on_press(|s: &mut AppState| submit_line(s)),
            )
            .child(
                button_small_with_icon("Ctrl+C", NavIcon::Stop, p, BtnKind::Secondary)
                    .key("term-ctrl-c")
                    .on_press(|s: &mut AppState| {
                        if s.term_active.is_some() && s.term_connected {
                            s.send(NetCmd::TerminalInput(vec![3]));
                        }
                    }),
            )
            .child(
                button_small_with_icon("Очистить", NavIcon::Trash, p, BtnKind::Secondary)
                    .key("term-clear")
                    .on_press(|s: &mut AppState| {
                        s.term_raw.clear();
                        s.term_text.clear();
                    }),
            )
            .child(
                button_small_with_icon(
                    if s.term_secure {
                        "Обычный ввод"
                    } else {
                        "Скрытый ввод"
                    },
                    NavIcon::Security,
                    p,
                    BtnKind::Secondary,
                )
                .key("term-secure-toggle")
                .on_press(|s: &mut AppState| {
                    s.term_secure = !s.term_secure;
                    // Never reveal or leak a partially typed secret when switching modes.
                    s.term_input = TextEdit::new("");
                }),
            );
        input_row = input_row
            .key("term-input-row")
            .transition(motion::soft_swap())
            .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
            .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT);
        root = root.child(input_row);
    }

    root
}

/// Map syntax-highlight tones to palette colors for the dark terminal surface.
fn output_spans(text: &str, p: &Palette) -> Vec<Span> {
    highlight_terminal(text)
        .into_iter()
        .map(|(start, end, tone)| {
            let span = Span::new(start, end);
            match tone {
                Tone::Prompt => span.color(p.terminal_fg.alpha(0.65)).weight(500.0),
                Tone::Command => span.color(p.terminal_fg).weight(700.0),
                Tone::Flag => span.color(p.terminal_fg.alpha(0.65)),
                Tone::Path => span.color(p.terminal_fg),
                Tone::StringLit => span.color(p.warn),
                Tone::Number => span.color(p.terminal_fg.alpha(0.8)),
                Tone::Key => span.color(p.terminal_fg.alpha(0.55)),
                Tone::Success => span.color(p.ok),
                Tone::Error => span.color(p.danger),
                Tone::Warn => span.color(p.warn),
                Tone::Dim => span.color(p.terminal_fg.alpha(0.55)),
            }
        })
        .collect()
}

/// On/off switch for raw interactive TTY capture. State is spelled out in text.
fn tty_toggle(on: bool, p: &Palette) -> El {
    row()
        .key("term-tty-toggle")
        .h(30.0)
        .items_center()
        .gap(9.0)
        .px(10.0)
        .fill(if on { p.surface_alt } else { p.surface })
        .border(1.0, if on { p.border_strong } else { p.border })
        .radius(10.0)
        .continuous_corners()
        .hover(p.surface_alt)
        .press_scale(0.98)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("button")
        .label(if on {
            "TTY-режим: включён"
        } else {
            "TTY-режим: выключен"
        })
        .focus_ring(2.0, 2.0, p.accent)
        .on_press(|s: &mut AppState| toggle_term_tty(s))
        .child(glyph(
            NavIcon::Terminal,
            if on { p.text } else { p.muted },
            15.0,
        ))
        .child(
            text("TTY-режим".to_string())
                .font(theme::font(12.0, 550.0))
                .color(p.text),
        )
        .child(switch(on, p))
}

fn profiles_key(s: &mut AppState, ev: &KeyEvent, _tx: &mut Tx) -> bool {
    if matches!(ev.key, Key::Escape) {
        if s.term_profile_add_open {
            close_term_profile_add(s);
        } else {
            close_term_profiles(s);
        }
        return true;
    }
    false
}

fn field(label: &str, control: El, p: &Palette) -> El {
    col()
        .gap(5.0)
        .child(
            text(label.to_string())
                .font(theme::font(11.5, 450.0))
                .color(p.muted),
        )
        .child(control)
}

pub fn profiles_overlay(s: &AppState, p: &Palette) -> El {
    let mut panel = panel(p)
        .key("term-profiles-panel")
        .w_full()
        .max_w(580.0)
        .padding(0.0)
        .gap(0.0);

    let title = if s.term_profile_add_open {
        "Новый профиль SSH"
    } else {
        "Профили SSH"
    };
    let header = row()
        .w_full()
        .items_center()
        .gap(10.0)
        .px(22.0)
        .py(14.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(h2(title, p))
        .child(el().grow(1.0))
        .child(
            icon_button(NavIcon::Close, "Закрыть профили SSH", p, BtnKind::Ghost)
                .key("term-profiles-close")
                .on_press(|s: &mut AppState| close_term_profiles(s)),
        );
    panel = panel.child(header);

    let body = if s.term_profile_add_open {
        profile_add_form(s, p)
    } else {
        profile_list(s, p)
    };
    panel = panel.child(body);

    let panel = panel
        .transition(motion::dialog())
        .transition_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
        .transition_opacity_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT);
    el().key("term-profiles-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .center()
        .transition(motion::overlay_root())
        .role("dialog")
        .label("Профили SSH")
        .modal(true, |s: &mut AppState| {
            if s.term_profile_add_open {
                close_term_profile_add(s);
            } else {
                close_term_profiles(s);
            }
        })
        .on_key_preview(profiles_key)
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

fn profile_list(s: &AppState, p: &Palette) -> El {
    let mut body = col().w_full().gap(10.0).px(22.0).py(16.0);

    if let Some(err) = &s.term_profiles_error {
        body = body.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .child(el().w(2.0).h(30.0).fill(p.danger))
                .child(
                    text(format!("Не удалось загрузить профили: {err}"))
                        .font(theme::font(12.5, 450.0))
                        .color(p.danger)
                        .wrap()
                        .grow(1.0),
                )
                .child(
                    button_small_with_icon("Повторить", NavIcon::Refresh, p, BtnKind::Secondary)
                        .key("term-profiles-retry")
                        .on_press(|s: &mut AppState| refresh_term_profiles(s)),
                ),
        );
    }
    if !s.term_profiles_loaded && s.term_profiles_error.is_none() {
        body = body.child(muted("Загрузка профилей…", p).py(10.0));
    } else if s.term_profiles.is_empty() && s.term_profiles_error.is_none() {
        body = body.child(
            col()
                .w_full()
                .items_center()
                .gap(8.0)
                .py(20.0)
                .child(
                    text("Профилей пока нет".to_string())
                        .font(theme::font(14.0, 600.0))
                        .color(p.text),
                )
                .child(
                    muted(
                        "Добавьте первое подключение: имя, хост и пользователь. Пароль вводится в терминале.",
                        p,
                    )
                    .wrap(),
                ),
        );
    } else if !s.term_profiles.is_empty() {
        let mut list = col()
            .key("term-profiles-list")
            .w_full()
            .gap(0.0)
            .max_h(236.0)
            .scroll(ScrollSpec::default());
        for prof in &s.term_profiles {
            let connect_id = prof.id.clone();
            let delete_id = prof.id.clone();
            let delete_name = prof.name.clone();
            let meta = format!("{}@{}:{}", prof.user, prof.host, prof.port);
            let key_line = match &prof.key_path {
                Some(path) => format!("Ключ: {path}"),
                None => "Вход по паролю в терминале".to_string(),
            };
            let entry = row()
                .w_full()
                .items_center()
                .gap(10.0)
                .py(10.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                .child(
                    col()
                        .gap(2.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .child(
                            text(prof.name.clone())
                                .font(theme::font(13.5, 600.0))
                                .color(p.text)
                                .truncate(),
                        )
                        .child(
                            text(meta)
                                .font(theme::mono(11.5, 400.0))
                                .color(p.muted)
                                .truncate(),
                        )
                        .child(small(key_line, p).truncate()),
                )
                .child(
                    button_small_with_icon("Подключиться", NavIcon::Play, p, BtnKind::Secondary)
                        .key(format!("term-profile-connect-{}", prof.id))
                        .label(format!("Подключиться к профилю {}", prof.name))
                        .on_press(move |s: &mut AppState| {
                            connect_term_profile(s, connect_id.clone())
                        }),
                )
                .child(
                    button_small_with_icon("Удалить", NavIcon::Trash, p, BtnKind::DangerOutline)
                        .key(format!("term-profile-delete-{}", prof.id))
                        .label(format!("Удалить профиль {}", prof.name))
                        .disabled(s.term_profile_busy)
                        .on_press(move |s: &mut AppState| {
                            s.confirm = Some(ConfirmDialog {
                                title: format!("Удалить профиль «{delete_name}»?"),
                                message: "Сохранённое подключение исчезнет из списка. Активные терминальные сессии останутся открытыми.".into(),
                                confirm_label: "Удалить".into(),
                                action: PendingAction::TerminalProfileDelete {
                                    id: delete_id.clone(),
                                    name: delete_name.clone(),
                                },
                                danger: true,
                            });
                        }),
                );
            list = list.child(entry.key(format!("term-profile-{}", prof.id)));
        }
        body = body.child(list);
    }

    body.child(
        row()
            .w_full()
            .items_center()
            .gap(10.0)
            .pt(4.0)
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Добавить профиль", NavIcon::Plus, p, BtnKind::Primary)
                    .key("term-profile-add")
                    .on_press(|s: &mut AppState| open_term_profile_add(s)),
            ),
    )
}

fn profile_add_form(s: &AppState, p: &Palette) -> El {
    let mut body = col().w_full().gap(10.0).px(22.0).py(16.0);
    body = body.child(
        row()
            .w_full()
            .items_center()
            .gap(8.0)
            .child(
                button_small_with_icon("К списку", NavIcon::ChevronLeft, p, BtnKind::Secondary)
                    .key("term-profile-back")
                    .disabled(s.term_profile_busy)
                    .on_press(|s: &mut AppState| close_term_profile_add(s)),
            )
            .child(el().grow(1.0))
            .child(small("Пароль или ключевая фраза вводятся в терминале", p)),
    );
    let name_input = input(&s.term_new_name, p, false)
        .key("term-profile-name")
        .label("Имя профиля")
        .placeholder("Домашний сервер", p.muted)
        .on_edit(|s: &mut AppState| &mut s.term_new_name)
        .on_submit(|s: &mut AppState, _tx: &mut Tx| submit_term_profile(s));
    let host_input = input(&s.term_new_host, p, true)
        .key("term-profile-host")
        .label("Хост")
        .placeholder("server или 192.0.2.10", p.muted)
        .on_edit(|s: &mut AppState| &mut s.term_new_host)
        .on_submit(|s: &mut AppState, _tx: &mut Tx| submit_term_profile(s));
    let port_input = input(&s.term_new_port, p, true)
        .key("term-profile-port")
        .label("Порт")
        .placeholder("22", p.muted)
        .on_edit(|s: &mut AppState| &mut s.term_new_port)
        .on_submit(|s: &mut AppState, _tx: &mut Tx| submit_term_profile(s));
    let user_input = input(&s.term_new_user, p, false)
        .key("term-profile-user")
        .label("Пользователь")
        .placeholder("admin", p.muted)
        .on_edit(|s: &mut AppState| &mut s.term_new_user)
        .on_submit(|s: &mut AppState, _tx: &mut Tx| submit_term_profile(s));
    let key_input = input(&s.term_new_key, p, true)
        .key("term-profile-key")
        .label("Ключ (необязательно)")
        .placeholder("/home/admin/.ssh/id_ed25519", p.muted)
        .on_edit(|s: &mut AppState| &mut s.term_new_key)
        .on_submit(|s: &mut AppState, _tx: &mut Tx| submit_term_profile(s));

    body = body
        .child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .child(field("Имя", name_input, p).w(190.0))
                .child(field("Хост", host_input, p).grow(1.0).min_w(0.0))
                .child(field("Порт", port_input, p).w(84.0)),
        )
        .child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .child(field("Пользователь", user_input, p).w(190.0))
                .child(
                    field("Ключ (необязательно)", key_input, p)
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );

    if let Some(err) = &s.term_profile_form_error {
        body = body.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .padding(10.0)
                .radius(10.0)
                .fill(p.danger.alpha(0.12))
                .child(el().w(3.0).h(24.0).radius(2.0).fill(p.danger))
                .child(
                    text(err.clone())
                        .font(theme::font(12.5, 450.0))
                        .color(p.danger)
                        .wrap()
                        .grow(1.0),
                ),
        );
    }

    let submit_label = if s.term_profile_busy {
        "Сохранение…"
    } else {
        "Сохранить профиль"
    };
    body.child(
        row()
            .w_full()
            .items_center()
            .gap(10.0)
            .pt(4.0)
            .child(el().grow(1.0))
            .child(
                button_small_with_icon(submit_label, NavIcon::Check, p, BtnKind::Primary)
                    .key("term-profile-save")
                    .disabled(s.term_profile_busy)
                    .on_press(|s: &mut AppState| submit_term_profile(s)),
            ),
    )
}

/// Focused console key handler for TTY mode: send raw PTY bytes instead of editing a line.
fn console_key(s: &mut AppState, ev: &KeyEvent, _tx: &mut Tx) -> bool {
    if !s.term_tty_mode {
        return false;
    }
    // Documented way out of key capture without a mouse.
    if matches!(ev.key, Key::Tab) && ev.mods.shift && (ev.mods.ctrl || ev.mods.cmd) && !ev.mods.alt
    {
        toggle_term_tty(s);
        return true;
    }
    if !s.term_connected || s.term_active.is_none() {
        return false;
    }
    let Some(bytes) = key_to_bytes(ev) else {
        return false;
    };
    s.send(NetCmd::TerminalInput(bytes));
    if matches!(ev.key, Key::Enter) && s.term_secure {
        // One secret per prompt; the next prompt re-enables secure input.
        s.term_secure = false;
    }
    true
}

/// Translate a Rune key event into raw PTY bytes. `None` means the app keeps the key.
pub fn key_to_bytes(ev: &KeyEvent) -> Option<Vec<u8>> {
    let ctrl = ev.mods.ctrl || ev.mods.cmd;
    match &ev.key {
        Key::Text(raw) => {
            if raw.is_empty() {
                return None;
            }
            if raw == " " && ctrl && !ev.mods.alt {
                return Some(vec![0]);
            }
            if ev.mods.alt && !ev.mods.ctrl {
                // AltGr reports ctrl+alt and must keep its composed character as text.
                let mut out = vec![0x1b];
                out.extend_from_slice(raw.as_bytes());
                return Some(out);
            }
            Some(raw.as_bytes().to_vec())
        }
        Key::Enter => Some(vec![b'\r']),
        Key::Backspace => {
            let mut out = Vec::with_capacity(2);
            if ev.mods.alt {
                out.push(0x1b);
            }
            out.push(if ev.mods.ctrl { 0x08 } else { 0x7f });
            Some(out)
        }
        Key::Tab => {
            if ev.mods.shift {
                Some(b"\x1b[Z".to_vec())
            } else {
                Some(vec![b'\t'])
            }
        }
        Key::Escape => Some(vec![0x1b]),
        Key::Insert => Some(csi_tilde(2, &ev.mods)),
        Key::Delete => Some(csi_tilde(3, &ev.mods)),
        Key::PageUp => Some(csi_tilde(5, &ev.mods)),
        Key::PageDown => Some(csi_tilde(6, &ev.mods)),
        Key::Up => Some(csi_final('A', &ev.mods)),
        Key::Down => Some(csi_final('B', &ev.mods)),
        Key::Right => Some(csi_final('C', &ev.mods)),
        Key::Left => Some(csi_final('D', &ev.mods)),
        Key::Home => Some(csi_final('H', &ev.mods)),
        Key::End => Some(csi_final('F', &ev.mods)),
        Key::Function(n) => function_key_bytes(*n, &ev.mods),
        Key::Command(c) => command_key_bytes(*c, &ev.mods),
        _ => None,
    }
}

fn mod_code(mods: &Mods) -> Option<u8> {
    let bits = u8::from(mods.shift) + 2 * u8::from(mods.alt) + 4 * u8::from(mods.ctrl);
    (bits != 0).then_some(bits + 1)
}

fn csi_final(final_byte: char, mods: &Mods) -> Vec<u8> {
    match mod_code(mods) {
        Some(m) => format!("\x1b[1;{m}{final_byte}").into_bytes(),
        None => format!("\x1b[{final_byte}").into_bytes(),
    }
}

fn csi_tilde(num: u8, mods: &Mods) -> Vec<u8> {
    match mod_code(mods) {
        Some(m) => format!("\x1b[{num};{m}~").into_bytes(),
        None => format!("\x1b[{num}~").into_bytes(),
    }
}

fn command_key_bytes(c: char, mods: &Mods) -> Option<Vec<u8>> {
    if !mods.ctrl {
        // Plain Cmd shortcuts on macOS stay with the app.
        return None;
    }
    let low = c.to_ascii_lowercase();
    let byte = match low {
        'a'..='z' => (low as u8) - b'a' + 1,
        '@' | ' ' => 0x00,
        '[' => 0x1b,
        '\\' => 0x1c,
        ']' => 0x1d,
        '^' => 0x1e,
        '_' => 0x1f,
        '?' => 0x7f,
        _ => return None,
    };
    let mut out = Vec::with_capacity(2);
    if mods.alt {
        out.push(0x1b);
    }
    out.push(byte);
    Some(out)
}

fn function_key_bytes(n: u8, mods: &Mods) -> Option<Vec<u8>> {
    let m = mod_code(mods);
    match n {
        1..=4 => {
            let ch = (b'P' + (n - 1)) as char;
            Some(match m {
                Some(m) => format!("\x1b[1;{m}{ch}").into_bytes(),
                None => format!("\x1bO{ch}").into_bytes(),
            })
        }
        5..=12 => {
            let code = match n {
                5 => 15,
                6 => 17,
                7 => 18,
                8 => 19,
                9 => 20,
                10 => 21,
                11 => 23,
                12 => 24,
                _ => return None,
            };
            Some(match m {
                Some(m) => format!("\x1b[{code};{m}~").into_bytes(),
                None => format!("\x1b[{code}~").into_bytes(),
            })
        }
        _ => None,
    }
}

fn prompt(s: &AppState) -> String {
    let user = s
        .user
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_else(|| "admin".into());
    let host = s
        .snapshot
        .as_ref()
        .map(|x| x.hostname.clone())
        .filter(|h| !h.is_empty())
        .or_else(|| {
            s.info
                .as_ref()
                .map(|i| i.name.clone())
                .filter(|h| !h.is_empty())
        })
        .unwrap_or_else(|| "server".into());
    let cwd = s
        .term_active
        .as_ref()
        .and_then(|id| s.term_sessions.iter().find(|x| &x.id == id))
        .map(|x| x.cwd.clone())
        .unwrap_or_else(|| "/home/admin".into());
    let cwd_display = if cwd == format!("/home/{user}") {
        "~".to_string()
    } else {
        cwd
    };
    format!("{user}@{host}:{cwd_display}$")
}

fn submit_line(s: &mut AppState) {
    if s.term_active.is_none() {
        s.toast(ToastKind::Info, "Сначала откройте вкладку терминала");
        return;
    }
    if !s.term_connected {
        s.toast(
            ToastKind::Info,
            "Терминал не подключён, команда не отправлена",
        );
        return;
    }
    let line = s.term_input.text.clone();
    let mut data = line.into_bytes();
    data.push(b'\n');
    s.send(NetCmd::TerminalInput(data));
    s.term_input = TextEdit::new("");
    if s.term_secure {
        // One secret per prompt; return to normal input after sending it.
        s.term_secure = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(key: Key, mods: Mods) -> KeyEvent {
        KeyEvent { key, mods }
    }

    fn plain(key: Key) -> KeyEvent {
        ev(key, Mods::default())
    }

    fn with_ctrl(key: Key, mods: Mods) -> KeyEvent {
        ev(
            key,
            Mods {
                ctrl: true,
                cmd: true,
                ..mods
            },
        )
    }

    #[test]
    fn key_to_bytes_maps_text_and_editing_keys() {
        assert_eq!(
            key_to_bytes(&plain(Key::Text("ls -la".into()))),
            Some(b"ls -la".to_vec())
        );
        assert_eq!(key_to_bytes(&plain(Key::Enter)), Some(vec![b'\r']));
        assert_eq!(key_to_bytes(&plain(Key::Backspace)), Some(vec![0x7f]));
        assert_eq!(key_to_bytes(&plain(Key::Tab)), Some(vec![b'\t']));
        assert_eq!(
            key_to_bytes(&ev(
                Key::Tab,
                Mods {
                    shift: true,
                    ..Mods::default()
                }
            )),
            Some(b"\x1b[Z".to_vec())
        );
        assert_eq!(key_to_bytes(&plain(Key::Escape)), Some(vec![0x1b]));
        assert_eq!(
            key_to_bytes(&with_ctrl(Key::Backspace, Mods::default())),
            Some(vec![0x08])
        );
        assert_eq!(key_to_bytes(&plain(Key::Text(String::new()))), None);
    }

    #[test]
    fn key_to_bytes_maps_navigation_and_function_keys() {
        assert_eq!(key_to_bytes(&plain(Key::Up)), Some(b"\x1b[A".to_vec()));
        assert_eq!(key_to_bytes(&plain(Key::Down)), Some(b"\x1b[B".to_vec()));
        assert_eq!(key_to_bytes(&plain(Key::Right)), Some(b"\x1b[C".to_vec()));
        assert_eq!(key_to_bytes(&plain(Key::Left)), Some(b"\x1b[D".to_vec()));
        assert_eq!(key_to_bytes(&plain(Key::Home)), Some(b"\x1b[H".to_vec()));
        assert_eq!(key_to_bytes(&plain(Key::End)), Some(b"\x1b[F".to_vec()));
        assert_eq!(key_to_bytes(&plain(Key::PageUp)), Some(b"\x1b[5~".to_vec()));
        assert_eq!(
            key_to_bytes(&plain(Key::PageDown)),
            Some(b"\x1b[6~".to_vec())
        );
        assert_eq!(key_to_bytes(&plain(Key::Insert)), Some(b"\x1b[2~".to_vec()));
        assert_eq!(key_to_bytes(&plain(Key::Delete)), Some(b"\x1b[3~".to_vec()));
        assert_eq!(
            key_to_bytes(&plain(Key::Function(1))),
            Some(b"\x1bOP".to_vec())
        );
        assert_eq!(
            key_to_bytes(&plain(Key::Function(4))),
            Some(b"\x1bOS".to_vec())
        );
        assert_eq!(
            key_to_bytes(&plain(Key::Function(5))),
            Some(b"\x1b[15~".to_vec())
        );
        assert_eq!(
            key_to_bytes(&plain(Key::Function(12))),
            Some(b"\x1b[24~".to_vec())
        );
        assert_eq!(key_to_bytes(&plain(Key::Function(13))), None);
        // Modified arrows use xterm's `1;<mod>` form (5 = ctrl).
        assert_eq!(
            key_to_bytes(&with_ctrl(Key::Left, Mods::default())),
            Some(b"\x1b[1;5D".to_vec())
        );
        assert_eq!(
            key_to_bytes(&with_ctrl(Key::PageUp, Mods::default())),
            Some(b"\x1b[5;5~".to_vec())
        );
    }

    #[test]
    fn key_to_bytes_maps_ctrl_letters_and_alt_prefixes() {
        assert_eq!(
            key_to_bytes(&with_ctrl(Key::Command('c'), Mods::default())),
            Some(vec![3])
        );
        assert_eq!(
            key_to_bytes(&with_ctrl(Key::Command('d'), Mods::default())),
            Some(vec![4])
        );
        assert_eq!(
            key_to_bytes(&with_ctrl(Key::Command('z'), Mods::default())),
            Some(vec![26])
        );
        assert_eq!(
            key_to_bytes(&with_ctrl(Key::Command('['), Mods::default())),
            Some(vec![0x1b])
        );
        // Ctrl+Space arrives as Text with the primary modifier held.
        assert_eq!(
            key_to_bytes(&with_ctrl(Key::Text(" ".into()), Mods::default())),
            Some(vec![0])
        );
        // Alt+letter and Alt+Backspace prefix ESC; AltGr text keeps its character.
        assert_eq!(
            key_to_bytes(&ev(
                Key::Text("b".into()),
                Mods {
                    alt: true,
                    ..Mods::default()
                }
            )),
            Some(b"\x1bb".to_vec())
        );
        assert_eq!(
            key_to_bytes(&ev(
                Key::Text("@".into()),
                Mods {
                    ctrl: true,
                    alt: true,
                    ..Mods::default()
                }
            )),
            Some(b"@".to_vec())
        );
        assert_eq!(
            key_to_bytes(&ev(
                Key::Backspace,
                Mods {
                    alt: true,
                    ..Mods::default()
                }
            )),
            Some(vec![0x1b, 0x7f])
        );
        // Plain Cmd shortcuts (macOS copy) and unhandled keys stay with the app.
        assert_eq!(
            key_to_bytes(&ev(
                Key::Command('c'),
                Mods {
                    cmd: true,
                    ..Mods::default()
                }
            )),
            None
        );
        assert_eq!(key_to_bytes(&plain(Key::ContextMenu)), None);
    }

    #[test]
    fn console_key_only_captures_when_tty_connected() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.term_active = Some("s1".into());
        s.term_connected = true;
        let mut txu = Tx::default();

        assert!(!console_key(
            &mut s,
            &plain(Key::Text("a".into())),
            &mut txu
        ));
        assert!(rx.try_recv().is_err());

        s.term_tty_mode = true;
        assert!(console_key(
            &mut s,
            &plain(Key::Text("ls".into())),
            &mut txu
        ));
        match rx.try_recv().unwrap() {
            NetCmd::TerminalInput(bytes) => assert_eq!(bytes, b"ls"),
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(console_key(
            &mut s,
            &with_ctrl(Key::Command('c'), Mods::default()),
            &mut txu
        ));
        match rx.try_recv().unwrap() {
            NetCmd::TerminalInput(bytes) => assert_eq!(bytes, vec![3]),
            other => panic!("unexpected command: {other:?}"),
        }

        s.term_secure = true;
        assert!(console_key(&mut s, &plain(Key::Enter), &mut txu));
        assert!(!s.term_secure);
        match rx.try_recv().unwrap() {
            NetCmd::TerminalInput(bytes) => assert_eq!(bytes, vec![b'\r']),
            other => panic!("unexpected command: {other:?}"),
        }

        s.term_connected = false;
        assert!(!console_key(
            &mut s,
            &plain(Key::Text("x".into())),
            &mut txu
        ));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn ctrl_shift_tab_leaves_tty_capture_without_sending_bytes() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.term_active = Some("s1".into());
        s.term_connected = true;
        s.term_tty_mode = true;
        let mut txu = Tx::default();
        let leave = ev(
            Key::Tab,
            Mods {
                shift: true,
                ctrl: true,
                cmd: true,
                ..Mods::default()
            },
        );
        assert!(console_key(&mut s, &leave, &mut txu));
        assert!(!s.term_tty_mode);
        assert!(s.term_focus_pending);
        assert!(rx.try_recv().is_err());
    }
}

#[cfg(test)]
mod pty_size_tests {
    use super::*;

    #[test]
    fn pty_size_maps_console_card_to_cells() {
        // 1000×600 card: (1000-44)/7.5 = 127 cols, (600-36)/18 = 31 rows.
        assert_eq!(pty_size_for_rect(1000.0, 600.0), (127, 31));
        // Narrow mobile card clamps to the minimum grid instead of collapsing to 0.
        assert_eq!(pty_size_for_rect(120.0, 80.0), (20, 4));
        // Huge windows are capped.
        assert_eq!(pty_size_for_rect(10_000.0, 10_000.0), (500, 250));
    }
}
