//! Reusable UI building blocks: neutral surfaces, clear buttons, line icons, mono numbers.

use rune::{Color, El, GridTrack, LineCap, Shape, Transition, canvas, col, el, row, text};

use crate::app::PaletteCommand;
pub use crate::icons::{NavIcon, action_icon, glyph, nav_icon_for};
use crate::motion;
use crate::theme::{self, Palette};

/// One sidebar navigation row: rounded active pill with neutral ink signal, icon, optional count.
/// Keyboard shortcuts remain available and are kept in the accessibility label, not as visual noise.
#[allow(clippy::too_many_arguments)]
pub fn sidebar_item(
    icon: NavIcon,
    label: &str,
    shortcut: &str,
    count: Option<(usize, Color)>,
    active: bool,
    collapsed: bool,
    p: &Palette,
) -> El {
    let fg = if active {
        p.sidebar_active_fg
    } else {
        p.sidebar_fg
    };
    let mut a11y = format!("{label}, Ctrl+{shortcut}");
    if let Some((n, _)) = count {
        a11y.push_str(&format!(", {n}"));
    }
    let mut item = row()
        .w_full()
        .h(34.0)
        .items_center()
        .gap(10.0)
        .px(11.0)
        .radius(10.0)
        .continuous_corners()
        .hover(if active {
            Color::TRANSPARENT
        } else {
            p.sidebar_hover
        })
        .press_scale(0.985)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("button")
        .label(a11y)
        .focus_ring(2.0, 1.0, p.sidebar_active_bg)
        // Removed children (labels/counts while collapsing) disappear in the same frame, so
        // the moving rail never shows clipped letter halves. Insertions still fade on
        // label_in once the rail has opened enough to fit them.
        .child_exit(Transition::none());
    if active {
        item = item.child(
            el().key("sidebar-active-pill")
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .radius(10.0)
                .continuous_corners()
                .fill(p.sidebar_active_bg)
                .transition(motion::selection_pill())
                .transition_motion(motion::PILL_IN, motion::PILL_OUT),
        );
    }
    item = item.child(
        glyph(
            icon,
            if active {
                p.sidebar_active_fg
            } else {
                p.sidebar_muted
            },
            18.0,
        )
        .key("sidebar-icon"),
    );
    if !collapsed {
        item = item.child(
            text(label.to_string())
                .key("sidebar-label")
                .font(theme::font(13.0, if active { 600.0 } else { 450.0 }))
                .color(fg)
                .grow(1.0)
                .truncate()
                .transition(motion::label())
                .transition_motion(motion::label_in(), motion::LABEL_OUT)
                .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
        );
        if let Some((n, color)) = count {
            item = item.child(
                text(format!("{n}"))
                    .key("sidebar-count")
                    .font(theme::mono(11.0, 500.0))
                    .color(if active { p.sidebar_active_fg } else { color })
                    .transition(motion::label())
                    .transition_motion(motion::label_in(), motion::LABEL_OUT)
                    .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
            );
        }
    }
    item
}

/// One palette result row: icon, title, right-aligned hint, accent bar when selected.
pub fn palette_row(cmd: &PaletteCommand, selected: bool, p: &Palette) -> El {
    row()
        .h(40.0)
        .w_full()
        .items_center()
        .gap(10.0)
        .px(14.0)
        .fill(if selected {
            p.surface_alt
        } else {
            Color::TRANSPARENT
        })
        .hover(p.surface_alt)
        .press_scale(0.995)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("option")
        .label(format!("{}: {} — {}", cmd.category, cmd.title, cmd.hint))
        .tab_index(-1)
        .focus_ring(1.5, -1.5, p.accent)
        .child(glyph(
            action_icon(&cmd.action),
            if selected { p.accent } else { p.muted },
            18.0,
        ))
        .child(
            text(cmd.title.clone())
                .font(theme::font(13.5, if selected { 600.0 } else { 450.0 }))
                .color(p.text)
                .grow(1.0)
                .truncate(),
        )
        .child(
            text(cmd.category.to_string())
                .font(theme::font(10.5, 500.0))
                .color(p.muted),
        )
        .child(
            text(cmd.hint.clone())
                .font(theme::mono(10.5, 400.0))
                .color(p.muted)
                .max_w(180.0)
                .truncate(),
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
    DangerOutline,
}

fn btn_colors(kind: BtnKind, p: &Palette) -> (Color, Color, Color, Color, f32) {
    match kind {
        BtnKind::Primary => (p.on_primary, p.primary, p.primary, p.primary_hover, 10.0),
        BtnKind::Secondary => (p.text, p.surface_alt, p.border_strong, p.border, 10.0),
        BtnKind::Ghost => (
            p.muted,
            Color::TRANSPARENT,
            Color::TRANSPARENT,
            p.surface_alt,
            10.0,
        ),
        BtnKind::Danger => (p.on_danger, p.danger, p.danger, p.danger, 10.0),
        BtnKind::DangerOutline => (
            p.danger,
            p.surface,
            p.danger.alpha(0.68),
            p.danger.alpha(0.12),
            10.0,
        ),
    }
}

/// Rounded elevated surface. Used for modals.
pub fn card(p: &Palette) -> El {
    col()
        .gap(12.0)
        .padding(20.0)
        .fill(p.surface)
        .radius(20.0)
        .continuous_corners()
        .border(1.0, p.border)
}

/// Standard white content panel. Every screen groups its primary blocks in these.
pub fn panel(p: &Palette) -> El {
    col()
        .gap(12.0)
        .padding(18.0)
        .fill(p.surface)
        .radius(18.0)
        .continuous_corners()
        .border(1.0, p.border)
}

pub fn h1(txt: &str, p: &Palette) -> El {
    text(txt.to_string())
        .font(theme::font(28.0, 600.0))
        .color(p.text)
}

pub fn h2(txt: &str, p: &Palette) -> El {
    text(txt.to_string())
        .font(theme::font(15.0, 600.0))
        .color(p.text)
}

pub fn muted(txt: impl Into<String>, p: &Palette) -> El {
    text(txt.into())
        .font(theme::font(13.0, 400.0))
        .color(p.muted)
}

pub fn small(txt: impl Into<String>, p: &Palette) -> El {
    text(txt.into())
        .font(theme::font(11.5, 400.0))
        .color(p.muted)
}

pub fn mono(txt: impl Into<String>, size: f32, color: Color) -> El {
    text(txt.into()).font(theme::mono(size, 500.0)).color(color)
}

pub fn button(label: &str, p: &Palette, kind: BtnKind) -> El {
    let (fg, bg, border, hover, radius) = btn_colors(kind, p);
    text(label.to_string())
        .font(theme::font(12.5, 550.0))
        .color(fg)
        .fill(bg)
        .border(1.0, border)
        .radius(radius)
        .continuous_corners()
        .px(14.0)
        .py(8.0)
        .hover(hover)
        .press_scale(0.97)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("button")
        .label(label.to_string())
        .focus_ring(2.0, 2.0, p.accent)
}

/// Regular button with a line icon before the label.
pub fn button_with_icon(label: &str, icon: NavIcon, p: &Palette, kind: BtnKind) -> El {
    let (fg, bg, border, hover, radius) = btn_colors(kind, p);
    row()
        .h(36.0)
        .items_center()
        .gap(8.0)
        .px(14.0)
        .fill(bg)
        .border(1.0, border)
        .radius(radius)
        .continuous_corners()
        .hover(hover)
        .press_scale(0.97)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("button")
        .label(label.to_string())
        .focus_ring(2.0, 2.0, p.accent)
        .child(glyph(icon, fg, 16.0))
        .child(
            text(label.to_string())
                .font(theme::font(12.5, 550.0))
                .color(fg),
        )
}

/// Compact button for dense rows and action strips.
pub fn button_small(label: &str, p: &Palette, kind: BtnKind) -> El {
    let (fg, bg, border, hover, radius) = btn_colors(kind, p);
    row()
        .h(30.0)
        .items_center()
        .px(11.0)
        .fill(bg)
        .border(1.0, border)
        .radius(radius)
        .continuous_corners()
        .hover(hover)
        .press_scale(0.97)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("button")
        .label(label.to_string())
        .focus_ring(2.0, 2.0, p.accent)
        .child(
            text(label.to_string())
                .font(theme::font(12.0, 550.0))
                .color(fg),
        )
}

/// Compact icon + label button for dense rows.
pub fn button_small_with_icon(label: &str, icon: NavIcon, p: &Palette, kind: BtnKind) -> El {
    let (fg, bg, border, hover, radius) = btn_colors(kind, p);
    row()
        .h(30.0)
        .items_center()
        .gap(6.0)
        .px(10.0)
        .fill(bg)
        .border(1.0, border)
        .radius(radius)
        .continuous_corners()
        .hover(hover)
        .press_scale(0.97)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("button")
        .label(label.to_string())
        .focus_ring(2.0, 2.0, p.accent)
        .child(glyph(icon, fg, 15.0))
        .child(
            text(label.to_string())
                .font(theme::font(12.0, 550.0))
                .color(fg),
        )
}

/// Compact icon-only button (close, toolbar glyphs). Always carries an accessible label.
pub fn icon_button(icon: NavIcon, label: &str, p: &Palette, kind: BtnKind) -> El {
    let (fg, bg, border, hover, radius) = btn_colors(kind, p);
    el().size(32.0, 32.0)
        .center()
        .fill(bg)
        .border(1.0, border)
        .radius(radius)
        .continuous_corners()
        .hover(hover)
        .press_scale(0.97)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("button")
        .label(label.to_string())
        .focus_ring(2.0, 2.0, p.accent)
        .child(glyph(icon, fg, 17.0))
}

/// Text-only action or inline link. Use sparingly; primary actions should use [`button`].
pub fn text_button(label: &str, color: Color) -> El {
    text(label.to_string())
        .font(theme::font(12.5, 500.0))
        .color(color)
        .radius(6.0)
        .continuous_corners()
        .px(4.0)
        .py(6.0)
        .hover(color.alpha(0.10))
        .focusable(true)
        .role("button")
        .label(label.to_string())
        .focus_ring(2.0, 2.0, color)
}

/// Wrapper for a compact segmented control (3–5 mutually exclusive options).
pub fn segmented(p: &Palette) -> El {
    row()
        .items_center()
        .flex_wrap()
        .min_w(0.0)
        .gap(2.0)
        .padding(3.0)
        .fill(p.surface_alt)
        .border(1.0, p.border)
        .radius(11.0)
        .continuous_corners()
}

/// One option inside [`segmented`]. The active thumb is a matched element, so switching
/// options slides one white surface between segment slots instead of crossfading two fills.
pub fn segment(_group: &str, label: &str, active: bool, p: &Palette) -> El {
    // Per-slot fill crossfade on the shared PILL spring. A matched thumb hovered over
    // neighbouring labels while it travelled; animating the slot surface itself keeps
    // every label readable on every frame.
    let mut cell = row()
        .items_center()
        .px(11.0)
        .py(5.0)
        .radius(8.0)
        .continuous_corners()
        .fill(if active {
            p.surface
        } else {
            Color::TRANSPARENT
        })
        .border(1.0, if active { p.border } else { Color::TRANSPARENT })
        .motion(motion::PILL)
        .hover(if active {
            Color::TRANSPARENT
        } else {
            p.border.alpha(0.6)
        })
        .press_scale(0.98)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .role("button")
        .label(label.to_string())
        .focus_ring(1.5, 1.5, p.accent);
    cell = cell.child(
        text(label.to_string())
            .font(theme::font(12.0, 500.0))
            .color(if active { p.text } else { p.muted }),
    );
    cell
}

/// Wrap a wide table in a horizontal viewport on compact screens instead of clipping columns.
pub fn responsive_table(inner: El, compact: bool, min_width: f32) -> El {
    if compact {
        row()
            .w_full()
            .scroll_x()
            .child(col().w(min_width).min_w(min_width).child(inner))
    } else {
        inner
    }
}

/// Visual switch track (clickable wrapper handles state and accessibility).
/// The knob travels on a short spring; the track colour settles with the inherited UI spring.
pub fn switch(on: bool, p: &Palette) -> El {
    let travel = if on { 16.0 } else { 0.0 };
    row()
        .w(36.0)
        .h(20.0)
        .items_center()
        .padding(3.0)
        .radius(999.0)
        .fill(if on { p.primary } else { p.muted })
        .child(
            el().size(14.0, 14.0)
                .radius(7.0)
                .fill(if on { p.on_primary } else { p.surface })
                .offset(travel, 0.0)
                .offset_motion(motion::SWITCH),
        )
}

/// Thin 2 px progress line with fractional fill built from CSS grid tracks.
pub fn progress(p: &Palette, frac: f32, color: Color, h: f32) -> El {
    let f = frac.clamp(0.0, 1.0);
    let lead = (f * 2.0).max(0.001);
    let trail = ((1.0 - f) * 2.0).max(0.001);
    el().w_full()
        .h(h)
        .fill(p.border)
        .grid_columns(&[GridTrack::new(0.0, lead), GridTrack::new(0.0, trail)])
        .child(el().grid_place(0, 1, 0, 1).h(h).fill(color))
        .child(el().grid_place(1, 1, 0, 1).h(h))
}

/// A ruled telemetry row: label, thin bar, right-aligned mono value.
pub fn rule_row(label: &str, frac: f32, value: &str, color: Color, p: &Palette) -> El {
    rule_row_w(label, frac, value, color, p, 96.0, 170.0)
}

/// Compact ruled row for narrow columns.
pub fn rule_row_w(
    label: &str,
    frac: f32,
    value: &str,
    color: Color,
    p: &Palette,
    label_w: f32,
    value_w: f32,
) -> El {
    row()
        .w_full()
        .items_center()
        .gap(12.0)
        .py(10.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(label.to_string())
                .font(theme::font(12.5, 400.0))
                .color(p.muted)
                .w(label_w),
        )
        .child(el().grow(1.0).child(progress(p, frac, color, 2.0)))
        .child(
            text(value.to_string())
                .font(theme::mono(11.5, 400.0))
                .color(p.text)
                .w(value_w),
        )
}

/// Line chart with a very light area fill.
pub fn area_chart(
    values: &[f32],
    w: f32,
    h: f32,
    color: Color,
    max: Option<f32>,
    fill_alpha: f32,
) -> El {
    let max = max.unwrap_or_else(|| values.iter().cloned().fold(0.0f32, f32::max).max(1.0));
    if values.len() >= 2 {
        let n = values.len();
        let line: Vec<[f32; 2]> = values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                [
                    i as f32 * w / (n - 1) as f32,
                    h - (v / max).clamp(0.0, 1.0) * (h - 4.0) - 2.0,
                ]
            })
            .collect();
        let mut poly = line.clone();
        poly.push([w, h]);
        poly.push([0.0, h]);
        // Keep the fill and stroke on separate layers so the fill fades in alongside the
        // stroke draw instead of showing the complete area silhouette before the line arrives.
        let fill = Shape::new().fill(poly, color.alpha(fill_alpha));
        let stroke = Shape::new().stroke(line, 1.4, color);
        col()
            .w_full()
            .h(h)
            .child(
                canvas(fill.view_box(w, h))
                    .absolute(0.0, 0.0)
                    .w_full()
                    .h(h)
                    .a11y_hidden()
                    .transition(Transition::opacity())
                    .transition_opacity_motion(motion::CHART_IN, motion::CHART_OUT),
            )
            .child(
                canvas(stroke.view_box(w, h))
                    .absolute(0.0, 0.0)
                    .w_full()
                    .h(h)
                    .a11y_hidden()
                    .transition(motion::chart())
                    .transition_motion(motion::CHART_IN, motion::CHART_OUT),
            )
    } else {
        let shape = Shape::new().line(
            [0.0, h - 1.0],
            [w, h - 1.0],
            1.0,
            LineCap::Round,
            color.alpha(0.4),
        );
        col().w_full().h(h).child(
            canvas(shape.view_box(w, h))
                .a11y_hidden()
                .w_full()
                .h(h)
                .transition(motion::chart())
                .transition_motion(motion::CHART_IN, motion::CHART_OUT),
        )
    }
}

/// Monospace input for long hex fingerprints; smaller type so all 64 chars fit in the field.
pub fn pin_input(edit: &rune::TextEdit, p: &Palette) -> El {
    rune::text_input(edit, theme::mono(10.5, 400.0))
        .single_line()
        .w_full()
        .h(36.0)
        .px(11.0)
        .py(6.0)
        .fill(p.surface)
        .border(1.0, p.border_strong)
        .radius(10.0)
        .continuous_corners()
        .color(p.text)
        .focus_ring(2.0, -2.0, p.accent)
}

/// Join metadata fragments with a middle dot, dropping empty fragments and bare placeholders.
pub fn join_dot(parts: &[String]) -> String {
    parts
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "—")
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Styled single-line input field. The caller attaches `.on_edit(...)`/`.on_submit(...)`.
pub fn input(edit: &rune::TextEdit, p: &Palette, mono_font: bool) -> El {
    let style = if mono_font {
        theme::mono(13.0, 400.0)
    } else {
        theme::font(13.0, 400.0)
    };
    rune::text_input(edit, style)
        .single_line()
        .w_full()
        .h(36.0)
        .px(11.0)
        .py(6.0)
        .fill(p.surface)
        .border(1.0, p.border_strong)
        .radius(10.0)
        .continuous_corners()
        .color(p.text)
        .focus_ring(2.0, -2.0, p.accent)
}

pub fn format_bytes(v: u64) -> String {
    const KIB: f64 = 1024.0;
    let x = v as f64;
    if x >= KIB * KIB * KIB * KIB {
        format!("{:.2} ТиБ", x / (KIB * KIB * KIB * KIB)).replace('.', ",")
    } else if x >= KIB * KIB * KIB {
        format!("{:.1} ГиБ", x / (KIB * KIB * KIB)).replace('.', ",")
    } else if x >= KIB * KIB {
        format!("{:.0} МиБ", x / (KIB * KIB))
    } else if x >= KIB {
        format!("{:.1} КиБ", x / KIB).replace('.', ",")
    } else {
        format!("{v} Б")
    }
}

pub fn format_rate(v: u64) -> String {
    let x = v as f64;
    if x >= 1_000_000.0 {
        format!("{:.1} МБ/с", x / 1_000_000.0).replace('.', ",")
    } else if x >= 1_000.0 {
        format!("{:.0} КБ/с", x / 1_000.0)
    } else {
        format!("{v} Б/с")
    }
}

pub fn format_uptime(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d} д {h} ч {m} мин")
    } else if h > 0 {
        format!("{h} ч {m} мин")
    } else {
        format!("{m} мин")
    }
}

/// Date and time in server time (UTC+3) for events that may be from another day.
pub fn format_datetime_ms(ts_ms: i64) -> String {
    let total_s = (ts_ms / 1000).max(0) as u64 + 3 * 3600;
    let days = (total_s / 86400) as i64;
    let h = (total_s % 86400) / 3600;
    let m = (total_s % 3600) / 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if mo <= 2 { 1 } else { 0 };
    format!("{d:02}.{mo:02}.{year:04} {h:02}:{m:02}")
}

/// Russian plural form: plural(3, "поток", "потока", "потоков") -> "3 потока".
pub fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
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

/// Capitalize the first character of a server/network message for UI display.
pub fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
    }
}

/// Human-readable audit method names.
pub fn audit_title(method: &str) -> String {
    match method {
        "auth.password.verify" => "Проверка пароля".to_string(),
        "auth.mfa.verify" => "Вход с двухфакторной аутентификацией".to_string(),
        "auth.refresh" => "Обновление сессии".to_string(),
        "auth.step_up" => "Повторное подтверждение TOTP".to_string(),
        "auth.logout" => "Выход из панели".to_string(),
        "auth.devices.revoke" => "Отзыв устройства".to_string(),
        "auth.password.change" => "Смена пароля".to_string(),
        "auth.pair.start" => "Создание кода сопряжения".to_string(),
        "auth.pair.complete" => "Сопряжение устройства".to_string(),
        "auth.recovery.regenerate" => "Перегенерация резервных кодов".to_string(),
        "auth.totp.reenroll" => "Перепривязка TOTP".to_string(),
        "monitor.process.signal" => "Сигнал процессу".to_string(),
        "terminal.sessions.create" => "Открытие терминала".to_string(),
        "terminal.sessions.close" => "Закрытие терминала".to_string(),
        "docker.container.action" => "Действие с контейнером".to_string(),
        "docker.container.logs" => "Логи контейнера".to_string(),
        "services.action" => "Действие со службой".to_string(),
        "services.logs" => "Журнал службы".to_string(),
        "fs.delete" => "Удаление файла в корзину".to_string(),
        "fs.read" => "Просмотр файла".to_string(),
        "net.ports.list" => "Просмотр портов".to_string(),
        "resources.summary.get" => "Сводка ресурсов".to_string(),
        other => other.to_string(),
    }
}

pub fn row_divider(p: &Palette) -> El {
    el().w_full().h(1.0).fill(p.border)
}

/// Two-column definition row.
pub fn kv(label: &str, value: &str, p: &Palette) -> El {
    row()
        .w_full()
        .min_w(0.0)
        .justify_between()
        .gap(12.0)
        .items_center()
        .py(7.0)
        .child(muted(label, p))
        .child(
            row().grow(1.0).min_w(0.0).justify_end().child(
                text(value.to_string())
                    .font(theme::mono(12.0, 400.0))
                    .color(p.text)
                    .truncate(),
            ),
        )
}
