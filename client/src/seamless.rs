//! Sculpted surfaces with continuous corners and seamless S-curve cutouts.
//! Points are generated in the element's own laid-out size by `El::shape_with`.

use rune::{Color, El, LineCap, Shape};

#[derive(Clone, Copy, Debug)]
pub struct SeamlessSpec {
    /// Fraction of width where the raised top tab starts its S-curve.
    pub top_tab_frac: f32,
    pub top_curve: f32,
    pub top_drop: f32,
    /// Width fraction of the lowered/raised bottom step measured from the right edge.
    pub bottom_tab_frac: f32,
    pub bottom_curve: f32,
    pub bottom_drop: f32,
    pub radius: f32,
}

impl SeamlessSpec {
    pub fn shell() -> Self {
        Self {
            top_tab_frac: 0.36,
            top_curve: 84.0,
            top_drop: 12.0,
            bottom_tab_frac: 0.25,
            bottom_curve: 88.0,
            bottom_drop: 12.0,
            radius: 24.0,
        }
    }

    pub fn hero() -> Self {
        Self {
            top_tab_frac: 0.44,
            top_curve: 88.0,
            top_drop: 20.0,
            bottom_tab_frac: 0.24,
            bottom_curve: 90.0,
            bottom_drop: 20.0,
            radius: 32.0,
        }
    }

    pub fn card() -> Self {
        Self {
            top_tab_frac: 0.44,
            top_curve: 74.0,
            top_drop: 18.0,
            bottom_tab_frac: 0.30,
            bottom_curve: 74.0,
            bottom_drop: 16.0,
            radius: 28.0,
        }
    }
}

fn cubic(
    a: [f32; 2],
    b: [f32; 2],
    c: [f32; 2],
    d: [f32; 2],
    steps: usize,
    out: &mut Vec<[f32; 2]>,
) {
    for i in 1..=steps {
        let t = i as f32 / steps as f32;
        let mt = 1.0 - t;
        let x = mt * mt * mt * a[0]
            + 3.0 * mt * mt * t * b[0]
            + 3.0 * mt * t * t * c[0]
            + t * t * t * d[0];
        let y = mt * mt * mt * a[1]
            + 3.0 * mt * mt * t * b[1]
            + 3.0 * mt * t * t * c[1]
            + t * t * t * d[1];
        out.push([x, y]);
    }
}

/// Sample the seamless silhouette clockwise.
pub fn points(w: f32, h: f32, s: &SeamlessSpec) -> Vec<[f32; 2]> {
    let w = w.max(120.0);
    let h = h.max(120.0);
    let r = s.radius.min(w * 0.22).min(h * 0.22);
    let top_drop = if s.top_drop > 0.0 { s.top_drop } else { 0.0 };
    let bottom_drop = if s.bottom_drop > 0.0 {
        s.bottom_drop
    } else {
        0.0
    };
    let top_curve = if top_drop > 0.0 {
        s.top_curve.min(w * 0.24)
    } else {
        0.0
    };
    let bottom_curve = if bottom_drop > 0.0 {
        s.bottom_curve.min(w * 0.24)
    } else {
        0.0
    };
    let top_start = if top_drop > 0.0 {
        (w * s.top_tab_frac).clamp(r + 2.0, (w - r - top_curve - 2.0).max(r + 2.0))
    } else {
        w - r
    };
    let bottom_tab = if bottom_drop > 0.0 {
        (w * s.bottom_tab_frac).clamp(r + 2.0, (w - r - bottom_curve - 2.0).max(r + 2.0))
    } else {
        0.0
    };
    let y_top_left = 0.0;
    let y_top_right = top_drop;
    let y_bottom_left = h - bottom_drop;
    let y_bottom_right = h;
    let mut pts: Vec<[f32; 2]> = Vec::new();
    let corner = 0.45;

    // Start on the raised top edge just after the top-left continuous corner.
    pts.push([r, y_top_left]);
    if top_drop > 0.0 {
        pts.push([top_start, y_top_left]);
        cubic(
            [top_start, y_top_left],
            [top_start + top_curve * 0.55, y_top_left],
            [top_start + top_curve * 0.45, y_top_right],
            [top_start + top_curve, y_top_right],
            14,
            &mut pts,
        );
    }
    pts.push([w - r, y_top_right]);
    // top-right continuous corner
    cubic(
        [w - r, y_top_right],
        [w - r + r * corner, y_top_right],
        [w, y_top_right + r * corner],
        [w, y_top_right + r],
        12,
        &mut pts,
    );
    // right edge
    pts.push([w, y_bottom_right - r]);
    // bottom-right continuous corner
    cubic(
        [w, y_bottom_right - r],
        [w, y_bottom_right - r + r * corner],
        [w - r + r * corner, y_bottom_right],
        [w - r, y_bottom_right],
        12,
        &mut pts,
    );
    if bottom_drop > 0.0 {
        pts.push([w - bottom_tab, y_bottom_right]);
        cubic(
            [w - bottom_tab, y_bottom_right],
            [w - bottom_tab - bottom_curve * 0.55, y_bottom_right],
            [w - bottom_tab - bottom_curve * 0.45, y_bottom_left],
            [w - bottom_tab - bottom_curve, y_bottom_left],
            14,
            &mut pts,
        );
    }
    pts.push([r, y_bottom_left]);
    // bottom-left continuous corner
    cubic(
        [r, y_bottom_left],
        [r - r * corner, y_bottom_left],
        [0.0, y_bottom_left - r * corner],
        [0.0, y_bottom_left - r],
        12,
        &mut pts,
    );
    // left edge
    pts.push([0.0, y_top_left + r]);
    // top-left continuous corner
    cubic(
        [0.0, y_top_left + r],
        [0.0, y_top_left + r - r * corner],
        [r - r * corner, y_top_left],
        [r, y_top_left],
        12,
        &mut pts,
    );
    pts
}

/// Attach a filled, hairline-stroked seamless silhouette behind `el`'s children.
pub fn surface(el: El, spec: SeamlessSpec, fill: Color, stroke: Color, stroke_w: f32) -> El {
    el.shape_with(move |[w, h], _scale| {
        let pts = points(w, h, &spec);
        let shape = Shape::new().fill(pts.clone(), fill);
        if stroke_w > 0.0 {
            shape.stroke_with(pts, true, stroke_w, LineCap::Round, stroke)
        } else {
            shape
        }
    })
}
