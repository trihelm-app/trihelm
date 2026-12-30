//! Motion language for Trihelm: engineered calm, no decorative loops.
//!
//! The authored focal moment is the sidebar rail collapse: width glides on a critically damped
//! spring while labels unfold/settle from the icon column and the chevron turns in place.
//! Everything else is short, purposeful feedback: hover/colour settles, press compression,
//! screen crossfade, overlay depth and switch travel. Rune reduces spatial motion and fades
//! automatically under the system Reduce Motion preference.

use rune::{Anim, Curve, Easing, Effect, Spring, SpringPair, Transition, Vec2};

/// Inherited spring for layout and colour changes (active pills, borders, fills).
pub const UI: Spring = Spring::new(0.26, 0.0);

/// Sidebar width glide. Critically damped; longer because the rail changes the whole canvas.
pub const SIDEBAR: Spring = Spring::new(0.24, 0.0);

/// Fast settle for short state swaps (switch knob, chevron, small selections).
pub const SWITCH: Spring = Spring::new(0.24, 0.0);

/// Selection pills (sidebar active row, segmented control thumb).
pub const PILL: Spring = Spring::new(0.28, 0.0);

/// Hover feedback: arrive promptly, leave a touch faster.
pub const HOVER_IN: Curve = Curve::tween(0.14, Easing::ENTER);
pub const HOVER_OUT: Curve = Curve::tween(0.11, Easing::EXIT);

/// Press feedback: compress immediately, release without bounce.
pub const PRESS_DOWN: Curve = Curve::tween(0.08, Easing::EASE_OUT);
pub const PRESS_UP: Spring = Spring::new(0.22, 0.0);

/// Sidebar labels: vanish quickly while collapsing; wait for the rail to open before entering.
pub const LABEL_IN: Curve = Curve::tween(0.16, Easing::cubic(0.16, 1.0, 0.3, 1.0));
pub const LABEL_OUT: Curve = Curve::tween(0.08, Easing::EASE_OUT);

pub fn label_in() -> Anim {
    Anim {
        // Let the rail travel most of the way before labels fade in so no word is ever
        // half-clipped by the opening edge.
        delay: 0.18,
        ..Anim::new(LABEL_IN)
    }
}

/// Active-row pill: solid on arrival (no contrast dip), tiny scale settle; old one clears at once.
pub const PILL_IN: Curve = Curve::tween(0.18, Easing::cubic(0.16, 1.0, 0.3, 1.0));
pub const PILL_OUT: Curve = Curve::tween(0.001, Easing::LINEAR);

pub fn selection_pill() -> Transition {
    Transition {
        insertion: Effect {
            opacity: 1.0,
            scale: 0.985,
            ..Effect::IDENTITY
        },
        removal: Effect::IDENTITY,
        pop_layout: true,
        springs: SpringPair::NONE,
    }
}

/// Screen content settles in with a short fade and 5 px rise; the outgoing screen clears at
/// once so two different layouts never ghost through each other.
pub const PAGE_IN: Curve = Curve::tween(0.18, Easing::cubic(0.16, 1.0, 0.3, 1.0));
pub const PAGE_OUT: Curve = Curve::tween(0.001, Easing::LINEAR);

/// Chart stroke traces on during a screen entrance; data updates keep the drawn chart.
pub const CHART_IN: Curve = Curve::tween(0.65, Easing::DRAW_ON);
pub const CHART_OUT: Curve = Curve::tween(0.001, Easing::LINEAR);

/// Dialog and palette depth.
pub const OVERLAY_IN: Curve = Curve::tween(0.22, Easing::cubic(0.16, 1.0, 0.3, 1.0));
pub const OVERLAY_OUT: Curve = Curve::tween(0.14, Easing::cubic(0.4, 0.0, 1.0, 1.0));
pub const SCRIM_IN: Curve = Curve::tween(0.16, Easing::EASE_OUT);
pub const SCRIM_OUT: Curve = Curve::tween(0.12, Easing::EASE_OUT);

/// Overlay wrapper: mounts whole so the scrim and card play their own entrance; on close the
/// layered overlay unmounts in one piece. Fading root + scrim + card independently made the
/// page ghost through the card; a clean cut avoids every translucent double-text frame.
pub fn overlay_root() -> Transition {
    Transition::none()
}

/// Toast and inline swap.
pub const TOAST_IN: Curve = Curve::tween(0.20, Easing::cubic(0.16, 1.0, 0.3, 1.0));
pub const TOAST_OUT: Curve = Curve::tween(0.13, Easing::EASE_IN);
pub const SWAP_IN: Curve = Curve::tween(0.16, Easing::EASE_OUT);
pub const SWAP_OUT: Curve = Curve::tween(0.001, Easing::LINEAR);

/// Sidebar labels fade as the moving rail edge wipes over them.
pub fn label() -> Transition {
    Transition::opacity()
}

/// Modal cards arrive solid and settle from 0.965 scale; the scrim carries the fade.
/// Exits shrink slightly and fade fast so the page beneath never ghosts through the card.
pub fn dialog() -> Transition {
    Transition {
        insertion: Effect {
            opacity: 1.0,
            scale: 0.965,
            ..Effect::IDENTITY
        },
        removal: Effect {
            opacity: 0.0,
            scale: 0.985,
            ..Effect::IDENTITY
        },
        pop_layout: true,
        springs: SpringPair::new(Spring::new(0.22, 0.0), Spring::new(0.12, 0.0)),
    }
}

/// Palette arrives solid from its top edge.
pub fn anchored_panel() -> Transition {
    let anchor = Vec2::new(0.5, 0.0);
    Transition {
        insertion: Effect {
            opacity: 1.0,
            scale: 0.97,
            anchor,
            ..Effect::IDENTITY
        },
        removal: Effect {
            opacity: 0.0,
            scale: 0.985,
            anchor,
            ..Effect::IDENTITY
        },
        pop_layout: true,
        springs: SpringPair::new(Spring::new(0.22, 0.0), Spring::new(0.12, 0.0)),
    }
}

/// Inline panel swap (TTY footer, onboarding step body, inspector tabs).
pub fn swap() -> Transition {
    Transition::offset(0.0, 4.0).combined(Transition::opacity())
}

/// Gentle inline swap for filled primary controls (login step, TTY footer): starts nearly opaque
/// so buttons and headings never dip into a disabled-looking grey wash mid-transition.
pub fn soft_swap() -> Transition {
    Transition {
        insertion: Effect {
            opacity: 0.88,
            offset: Vec2::new(0.0, 4.0),
            ..Effect::IDENTITY
        },
        removal: Effect::IDENTITY,
        pop_layout: true,
        springs: SpringPair::new(Spring::new(0.16, 0.0), Spring::new(0.12, 0.0)),
    }
}

/// Screen entrance: short fade with a 5 px settle; outgoing screen clears immediately.
pub fn page() -> Transition {
    Transition::offset(0.0, 5.0).combined(Transition::opacity())
}

/// Chart traces in on mount.
pub fn chart() -> Transition {
    Transition::draw()
}

/// Toast slides up a few points while fading.
pub fn toast() -> Transition {
    Transition::offset(0.0, 10.0).combined(Transition::opacity())
}

/// Standard pair for transitions that use spatial lanes with explicit curves.
#[allow(dead_code)]
pub const OVERLAY_SPRINGS: SpringPair =
    SpringPair::new(Spring::new(0.22, 0.0), Spring::new(0.14, 0.0));
