//! Trihelm design tokens: monochrome deck — graphite frame, neutral surfaces,
//! ink-black primary controls and semantic status colors only for warnings/errors.

use rune::{Color, TextStyle};

#[derive(Clone, Copy)]
pub struct Palette {
    #[allow(dead_code)]
    pub dark: bool,
    #[allow(dead_code)]
    pub monitor: bool,
    pub frame: Color,
    pub bg: Color,
    pub surface: Color,
    pub surface_alt: Color,
    pub sidebar: Color,
    pub sidebar_fg: Color,
    pub sidebar_muted: Color,
    pub sidebar_hover: Color,
    pub sidebar_active_bg: Color,
    pub sidebar_active_fg: Color,
    pub sidebar_border: Color,
    pub sidebar_warn: Color,
    pub sidebar_danger: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text: Color,
    pub muted: Color,
    pub accent: Color,
    pub accent_alt: Color,
    pub primary: Color,
    pub primary_hover: Color,
    pub on_primary: Color,
    pub ok: Color,
    pub warn: Color,
    pub danger: Color,
    pub on_danger: Color,
    pub overlay: Color,
    pub terminal_bg: Color,
    pub terminal_fg: Color,
    pub hero_from: Color,
    pub hero_ink: Color,
}

fn c(hex: u32) -> Color {
    Color::srgb(hex)
}

fn ca(hex: u32, a: u8) -> Color {
    Color::srgba((hex << 8) | a as u32)
}

/// Light: neutral monochrome frame, cool white canvas, graphite rail and black capsule actions.
pub fn base_light() -> Palette {
    Palette {
        dark: false,
        monitor: false,
        frame: c(0xD6D6DB),
        bg: c(0xF3F3F5),
        surface: c(0xFFFFFF),
        surface_alt: c(0xECECEF),
        sidebar: c(0x111113),
        sidebar_fg: c(0xF4F4F5),
        sidebar_muted: c(0x93939C),
        sidebar_hover: c(0x1E1E22),
        sidebar_active_bg: c(0xF4F4F5),
        sidebar_active_fg: c(0x111113),
        sidebar_border: c(0x1E1E22),
        sidebar_warn: c(0xFBBF24),
        sidebar_danger: c(0xF87171),
        border: c(0xE1E1E6),
        border_strong: c(0x8A8A94),
        text: c(0x111113),
        muted: c(0x62626B),
        accent: c(0x111113),
        accent_alt: c(0x52525B),
        primary: c(0x111113),
        primary_hover: c(0x27272A),
        on_primary: c(0xFAFAFA),
        ok: c(0x15803D),
        warn: c(0xB45309),
        danger: c(0xB91C1C),
        on_danger: c(0xFFFFFF),
        overlay: ca(0x050507, 0xB8),
        terminal_bg: c(0x09090B),
        terminal_fg: c(0xE4E4E7),
        hero_from: c(0x18181B),
        hero_ink: c(0xFAFAFA),
    }
}

/// Dark: graphite-black canvas with light neutral surfaces and white primary actions.
pub fn base_dark() -> Palette {
    Palette {
        dark: true,
        monitor: false,
        frame: c(0x030304),
        bg: c(0x0B0B0D),
        surface: c(0x141417),
        surface_alt: c(0x1D1D21),
        sidebar: c(0x08080A),
        sidebar_fg: c(0xF4F4F5),
        sidebar_muted: c(0x8B8B92),
        sidebar_hover: c(0x1A1A1E),
        sidebar_active_bg: c(0xF4F4F5),
        sidebar_active_fg: c(0x111113),
        sidebar_border: c(0x202024),
        sidebar_warn: c(0xFBBF24),
        sidebar_danger: c(0xF87171),
        border: c(0x252529),
        border_strong: c(0x6E6E78),
        text: c(0xF4F4F5),
        muted: c(0xA1A1AA),
        accent: c(0xF4F4F5),
        accent_alt: c(0xD4D4D8),
        primary: c(0xF4F4F5),
        primary_hover: c(0xFFFFFF),
        on_primary: c(0x111113),
        ok: c(0x4ADE80),
        warn: c(0xFBBF24),
        danger: c(0xF87171),
        on_danger: c(0x1A0606),
        overlay: ca(0x000000, 0xC4),
        terminal_bg: c(0x050507),
        terminal_fg: c(0xD4D4D8),
        hero_from: c(0xFAFAFA),
        hero_ink: c(0x111113),
    }
}

/// Monitor and terminal use the dark monochrome palette.
pub fn monitor() -> Palette {
    let mut p = base_dark();
    p.monitor = true;
    p
}

impl Palette {
    pub fn for_mode(dark: bool, monitor_mode: bool) -> Palette {
        if monitor_mode {
            monitor()
        } else if dark {
            base_dark()
        } else {
            base_light()
        }
    }
}

pub fn font(size: f32, weight: f32) -> TextStyle {
    TextStyle::new(size, weight)
}

pub fn mono(size: f32, weight: f32) -> TextStyle {
    TextStyle::new(size, weight).mono()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contrast(a: Color, b: Color) -> f32 {
        // `Color::srgb` already decodes channels to linear sRGB.
        let l = |c: Color| 0.2126 * c.r + 0.7152 * c.g + 0.0722 * c.b;
        let (x, y) = {
            let (x, y) = (l(a), l(b));
            if x > y { (x, y) } else { (y, x) }
        };
        (x + 0.05) / (y + 0.05)
    }

    #[test]
    fn palettes_have_expected_luminance_order() {
        let l = base_light();
        assert!(l.bg.r < l.surface.r || (l.bg.r - l.surface.r).abs() < 0.01);
        assert!(!l.dark && !l.monitor);
        let d = base_dark();
        assert!(d.dark && !d.monitor);
        let m = monitor();
        assert!(m.dark && m.monitor);
        for p in [l, d, m] {
            if p.dark {
                assert!(p.bg.r < p.text.r);
            } else {
                assert!(p.bg.r > p.text.r);
            }
        }
    }

    #[test]
    fn signal_palette_keeps_text_contrast_readable() {
        for p in [base_light(), base_dark(), monitor()] {
            assert!(contrast(p.text, p.surface) >= 7.0);
            assert!(contrast(p.muted, p.surface) >= 4.5);
            assert!(contrast(p.on_primary, p.primary) >= 7.0);
            assert!(contrast(p.on_danger, p.danger) >= 4.5);
            assert!(contrast(p.sidebar_fg, p.sidebar) >= 7.0);
            assert!(contrast(p.sidebar_active_fg, p.sidebar_active_bg) >= 7.0);
            assert!(contrast(p.hero_ink, p.hero_from) >= 7.0);
        }
        assert!(contrast(base_light().accent, base_light().surface) >= 4.5);
    }
}
