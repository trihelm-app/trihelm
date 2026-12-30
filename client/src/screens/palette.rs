//! Command palette overlay: filter over screens and actions, arrows/Enter/Esc, mouse click.

use rune::{Cx, El, Key, KeyEvent, ScrollSpec, Transition, Tx, col, el, row, text};

use crate::app::AppState;
use crate::motion;
use crate::theme::{self, Palette};
use crate::ui::{self, small};

pub fn view(s: &AppState, _cx: &mut Cx<AppState>, p: &Palette) -> El {
    let commands = s.visible_commands();
    let selected = if commands.is_empty() {
        None
    } else {
        Some(s.palette_index.min(commands.len() - 1))
    };

    let input = rune::text_input(&s.palette_query, theme::font(14.0, 400.0))
        .single_line()
        .key("palette-input")
        .label("Поиск команды")
        .autofocus()
        .grow(1.0)
        .min_w(0.0)
        .h(40.0)
        .px(0.0)
        .py(8.0)
        .fill(rune::Color::TRANSPARENT)
        .border(0.0, rune::Color::TRANSPARENT)
        .color(p.text)
        .placeholder("Поиск команды или раздела", p.muted)
        .on_edit(|s: &mut AppState| {
            if s.palette_index != 0 {
                s.palette_index = 0;
            }
            &mut s.palette_query
        });
    let search_row = row()
        .w_full()
        .h(48.0)
        .items_center()
        .gap(10.0)
        .px(16.0)
        .child(ui::glyph(ui::NavIcon::Search, p.muted, 17.0))
        .child(input)
        .child(
            text("Esc".to_string())
                .font(theme::mono(10.5, 500.0))
                .color(p.muted)
                .fill(p.surface_alt)
                .border(1.0, p.border)
                .radius(6.0)
                .px(6.0)
                .py(2.0),
        );

    let mut list = col()
        .key("palette-list")
        .role("listbox")
        .label("Команды")
        .w_full()
        .gap(0.0)
        .py(4.0)
        .max_h(520.0)
        .scroll(ScrollSpec::default());
    if commands.is_empty() {
        list = list.child(
            col()
                .w_full()
                .gap(4.0)
                .px(14.0)
                .py(14.0)
                .child(
                    text("Ничего не найдено".to_string())
                        .font(theme::font(13.0, 400.0))
                        .color(p.text),
                )
                .child(small(
                    "Измените запрос или закройте палитру клавишей Esc",
                    p,
                )),
        );
    } else {
        for (idx, cmd) in commands.iter().enumerate() {
            let action = cmd.action.clone();
            list = list.child(
                ui::palette_row(cmd, selected == Some(idx), p)
                    .key(format!("palette-cmd-{idx}"))
                    .on_press(move |s: &mut AppState| s.run_command(action.clone())),
            );
        }
    }

    let footer = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(10.0)
        .px(16.0)
        .py(9.0)
        .child(small("↑↓ выбрать · Enter выполнить", p))
        .child(el().grow(1.0))
        .child(small("поиск по разделам и действиям", p).wrap());

    let panel = ui::panel(p)
        .key("palette-panel")
        .w_full()
        .max_w(600.0)
        .gap(0.0)
        .padding(0.0)
        .transition(motion::anchored_panel())
        .transition_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
        .transition_opacity_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
        .child(search_row)
        .child(el().w_full().h(1.0).fill(p.border))
        .child(list)
        .child(el().w_full().h(1.0).fill(p.border))
        .child(footer);

    col()
        .key("palette-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .items_center()
        .px(12.0)
        .pt(84.0)
        .transition(motion::overlay_root())
        .role("dialog")
        .label("Палитра команд")
        .modal(true, |s: &mut AppState| s.close_palette())
        .on_key_preview(palette_key)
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

fn palette_key(s: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if (ev.mods.cmd || ev.mods.ctrl)
        && let Key::Command(c) = ev.key
        && (c == 'k' || c == 'K')
    {
        s.close_palette();
        tx.blur();
        return true;
    }
    match ev.key {
        Key::Escape => {
            s.close_palette();
            tx.blur();
            true
        }
        Key::Up => {
            s.palette_move(-1);
            true
        }
        Key::Down => {
            s.palette_move(1);
            true
        }
        Key::Enter => {
            if s.palette_execute() {
                tx.blur();
            }
            true
        }
        _ => false,
    }
}
