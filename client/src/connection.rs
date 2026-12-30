//! Dedicated connection health: one quiet block in the sidebar footer with live latency and an
//! EKG trace. Healthy states are neutral; only warnings/errors use color. Clicking re-checks.

use rune::{Color, El, Shape, Transition, canvas, col, row, text};

use crate::app::AppState;
use crate::motion;
use crate::net::NetCmd;
use crate::theme::{self, Palette};
use crate::ui::{self, NavIcon};

fn status(s: &AppState, p: &Palette) -> (&'static str, Color, bool) {
    use crate::net::ConnectionState as C;

    match &s.conn {
        C::Connected => match s.ping_ms {
            Some(ms) if ms > 150.0 => ("Высокая задержка", p.sidebar_warn, true),
            Some(_) => ("Стабильно", p.sidebar_fg, true),
            None => ("Подключено", p.sidebar_fg, true),
        },
        C::Reconnecting { .. } => ("Переподключение…", p.sidebar_warn, false),
        C::Connecting => ("Подключение…", p.sidebar_muted, false),
        C::Closed => ("Нет связи", p.sidebar_danger, false),
    }
}

fn delay_label(s: &AppState) -> String {
    match &s.conn {
        crate::net::ConnectionState::Connected => match s.ping_ms {
            Some(ms) => format!("{ms:.0} мс"),
            None => "проверка…".into(),
        },
        crate::net::ConnectionState::Reconnecting { .. } => "…".into(),
        crate::net::ConnectionState::Connecting => "…".into(),
        crate::net::ConnectionState::Closed => "офлайн".into(),
    }
}

/// EKG-style pulse trace: one beat per recent sample, flat when the link is down.
pub fn ekg_line(samples: &[f32], ok: bool, color: Color, w: f32, h: f32) -> El {
    let mut pts: Vec<[f32; 2]> = Vec::new();
    let baseline = h * 0.62;
    if ok && !samples.is_empty() {
        let beats = ((w / 64.0).round() as usize).clamp(2, 9);
        let seg = w / beats as f32;
        let amp = h * 0.44;
        let pattern = [
            (0.00, 0.0),
            (0.20, 0.0),
            (0.28, -0.16),
            (0.34, 0.0),
            (0.42, 0.0),
            (0.46, 0.10),
            (0.50, -1.0),
            (0.55, 0.28),
            (0.60, 0.0),
            (0.70, -0.20),
            (0.78, 0.0),
            (1.00, 0.0),
        ];
        for b in 0..beats {
            let x0 = b as f32 * seg;
            for &(fx, fy) in &pattern {
                pts.push([x0 + fx * seg, baseline + fy * amp]);
            }
        }
    } else {
        pts = vec![[0.0, baseline], [w, baseline]];
    }
    let shape = Shape::new().stroke(pts, 1.5, color);
    canvas(shape.view_box(w, h)).w_full().h(h).a11y_hidden()
}

fn recent_values(s: &AppState) -> Vec<f32> {
    if !s.ping_history.is_empty() {
        s.ping_history
            .iter()
            .rev()
            .take(18)
            .cloned()
            .rev()
            .collect()
    } else if let Some(ms) = s.ping_ms {
        vec![ms]
    } else {
        Vec::new()
    }
}

/// Sidebar footer health block. Clicking re-checks the connection immediately.
/// Keeps the same 46 px height in both expanded and collapsed rails so the footer never jumps.
pub fn sidebar_health(s: &AppState, p: &Palette, collapsed: bool) -> El {
    let (label, color, ok) = status(s, p);
    let samples = recent_values(s);
    let delay = delay_label(s);
    let closed = matches!(s.conn, crate::net::ConnectionState::Closed);
    let degraded = !ok || color != p.sidebar_fg;
    let delay_color = if degraded { color } else { p.sidebar_fg };
    let label_color = if degraded { color } else { p.sidebar_muted };
    // Stable vertical layout in both states: the trace and latency never swap containers
    // mid-collapse, so there is no double-drawn text or ghosting while the rail moves.
    let mut block = col()
        .key("sidebar-connection")
        .role("button")
        .w_full()
        .h(42.0)
        .items_center()
        .justify_center()
        .px(3.0)
        .gap(1.0)
        .radius(10.0)
        .continuous_corners()
        .hover(p.sidebar_hover)
        .press_scale(0.985)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .focusable(true)
        .label(format!("Проверить соединение: {label}, {delay}"))
        .focus_ring(2.0, 1.0, p.sidebar_active_bg)
        .child_exit(Transition::none())
        .on_press(|s: &mut AppState| {
            s.send(NetCmd::CheckConnection);
        });
    if closed {
        block = block.child(row().h(14.0).items_center().child(ui::glyph(
            NavIcon::Warning,
            color,
            15.0,
        )));
    } else {
        block = block.child(ekg_line(&samples, ok, color, 34.0, 14.0).w(34.0).h(14.0));
    }
    block = block.child(
        text(delay)
            .font(theme::mono(if collapsed { 9.5 } else { 11.0 }, 500.0))
            .color(delay_color),
    );
    if !collapsed {
        block = block.child(
            text(label.to_string())
                .font(theme::font(10.5, 450.0))
                .color(label_color)
                .transition(motion::label())
                .transition_motion(motion::label_in(), motion::LABEL_OUT)
                .transition_opacity_motion(motion::label_in(), motion::LABEL_OUT),
        );
    }
    block
}
