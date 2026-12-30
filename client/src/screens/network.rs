//! Network screen: layered topology, interfaces with routes/DNS, port inventory and connections.

use std::collections::HashMap;

use rune::{
    Color, Cx, El, GridTrack, LineCap, ScrollSpec, Shape, TextEdit, canvas, canvas_with, col, el,
    row, text,
};
use trihelm_protocol::{FirewallAction, FirewallRule, NetInterface, TopologyEdge, TopologyNode};

use crate::app::{AppState, ConfirmDialog, NetworkTab};
use crate::motion;
use crate::net::{NetCmd, PendingAction};
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, button_small, button_small_with_icon, format_bytes, format_datetime_ms,
    glyph, h1, h2, icon_button, input, join_dot, muted, panel, plural, responsive_table, segment,
    segmented, small,
};

const MAX_COL_NODES: usize = 8;
const MAX_PUBLISH_DRAWN: usize = 8;
const MAX_PUBLISH_LIST: usize = 10;

const TOPO_COL_GAP: f32 = 12.0;
const TOPO_ROW_GAP: f32 = 10.0;
const TOPO_HEADER_H: f32 = 22.0;
const TOPO_LANE_H: f32 = 16.0;
const TOPO_NODE_H: f32 = 56.0;
const TOPO_CARD_INSET: f32 = 8.0;

const PORT_COLS: [(&str, f32); 9] = [
    ("Протокол", 68.0),
    ("Привязка", 140.0),
    ("Область", 76.0),
    ("Владелец", 66.0),
    ("Имя", 90.0),
    ("Контейнер", 96.0),
    ("Проект", 60.0),
    ("Порт конт.", 64.0),
    ("Firewall", 80.0),
];

const IFACE_COLS: [(&str, f32); 6] = [
    ("Интерфейс", 64.0),
    ("Адреса", 200.0),
    ("Состояние", 76.0),
    ("MAC", 128.0),
    ("MTU", 46.0),
    ("Скорость", 90.0),
];

const CONN_COLS: [(&str, f32); 5] = [
    ("Протокол", 56.0),
    ("Локальный", 210.0),
    ("Удалённый", 210.0),
    ("Состояние", 126.0),
    ("Процесс", 160.0),
];

const ROUTE_COLS: [(&str, f32); 4] = [
    ("Назначение", 220.0),
    ("Шлюз", 190.0),
    ("Интерфейс", 140.0),
    ("Метрика", 70.0),
];

const EDGE_LEGEND: [(&str, &str); 5] = [
    ("has_interface", "интерфейс"),
    ("bridge", "мост"),
    ("attached", "подключение"),
    ("host", "host-сеть"),
    ("publish", "публикация"),
];

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let show_firewall = s.firewall_available();
    let tab = if s.net_tab == NetworkTab::Firewall && !show_firewall {
        NetworkTab::Topology
    } else {
        s.net_tab
    };
    let mut tabs = segmented(p);
    let kinds = if show_firewall {
        vec![
            NetworkTab::Topology,
            NetworkTab::Interfaces,
            NetworkTab::Ports,
            NetworkTab::Connections,
            NetworkTab::Firewall,
        ]
    } else {
        vec![
            NetworkTab::Topology,
            NetworkTab::Interfaces,
            NetworkTab::Ports,
            NetworkTab::Connections,
        ]
    };
    for kind in kinds {
        tabs = tabs.child(
            segment("network-tab", kind.label(), tab == kind, p)
                .key(format!("net-tab-{}", tab_key(kind)))
                .on_press(move |s: &mut AppState| {
                    s.net_tab = kind;
                }),
        );
    }
    let tabs = if compact {
        row().w_full().scroll_x().child(tabs)
    } else {
        tabs
    };
    let header = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(14.0)
        .child(h1("Сеть", p))
        .child(tabs)
        .child(el().grow(1.0))
        .child(
            button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                .key("net-refresh")
                .on_press(|s: &mut AppState| {
                    s.refresh_current();
                }),
        );
    let tab_body = col()
        .key(format!("net-tab-body-{}", tab_key(tab)))
        .w_full()
        .gap(0.0)
        .transition(motion::swap())
        .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .child(match tab {
            NetworkTab::Topology => topology_tab(s, p, compact),
            NetworkTab::Interfaces => interfaces_tab(s, p, compact),
            NetworkTab::Ports => ports_tab(s, p, compact),
            NetworkTab::Connections => connections_tab(s, p, compact),
            NetworkTab::Firewall => firewall_tab(s, p, compact),
        });
    let content = col()
        .w_full()
        .gap(0.0)
        .child(header)
        .child(el().h(14.0))
        .child(tab_body);

    col()
        .w_full()
        .h_full()
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}

fn tab_key(kind: NetworkTab) -> &'static str {
    match kind {
        NetworkTab::Topology => "topology",
        NetworkTab::Interfaces => "interfaces",
        NetworkTab::Ports => "ports",
        NetworkTab::Connections => "connections",
        NetworkTab::Firewall => "firewall",
    }
}

fn retry_net(s: &mut AppState) {
    s.net_error = None;
    s.send(NetCmd::NetRefresh);
}

fn retry_topology(s: &mut AppState) {
    s.net_topology_error = None;
    s.send(NetCmd::NetTopology);
}

fn retry_routes(s: &mut AppState) {
    s.net_routes_error = None;
    s.send(NetCmd::NetRoutes);
}

fn retry_ports(s: &mut AppState) {
    s.net_ports_error = None;
    s.send(NetCmd::NetPortsInventory);
}

fn loading_line(msg: &str, p: &Palette) -> El {
    muted(msg, p).py(12.0)
}

fn error_banner(msg: String, key: &'static str, p: &Palette, retry: fn(&mut AppState)) -> El {
    row()
        .w_full()
        .items_start()
        .gap(12.0)
        .py(12.0)
        .child(el().w(2.0).h(40.0).fill(p.danger))
        .child(
            col()
                .grow(1.0)
                .gap(6.0)
                .child(
                    text(msg)
                        .font(theme::font(12.5, 400.0))
                        .color(p.danger)
                        .wrap(),
                )
                .child(
                    button_small("Повторить", p, BtnKind::Secondary)
                        .key(key)
                        .on_press(move |s: &mut AppState| retry(s)),
                ),
        )
}

fn warnings_block(warnings: &[String], p: &Palette) -> El {
    let mut block = col().w_full().gap(4.0);
    for warning in warnings {
        block = block.child(
            row()
                .w_full()
                .items_start()
                .gap(8.0)
                .py(3.0)
                .child(el().w(6.0).h(6.0).radius(3.0).fill(p.warn))
                .child(
                    text(warning.clone())
                        .font(theme::font(11.5, 400.0))
                        .color(p.warn)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }
    block
}

// ---------------------------------------------------------------------------
// Topology
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum EdgeKind {
    HasInterface,
    Bridge,
    Attached,
    Host,
    Publish,
    Other,
}

impl EdgeKind {
    fn from_wire(kind: &str) -> Self {
        match kind {
            "has_interface" => Self::HasInterface,
            "bridge" => Self::Bridge,
            "attached" => Self::Attached,
            "host" => Self::Host,
            "publish" => Self::Publish,
            _ => Self::Other,
        }
    }

    fn color(self, p: &Palette) -> Color {
        match self {
            Self::Publish => p.accent,
            Self::Bridge => p.text,
            Self::Attached => p.muted,
            Self::Host => p.accent_alt,
            Self::HasInterface => p.border_strong,
            Self::Other => p.border,
        }
    }

    fn width(self) -> f32 {
        match self {
            Self::Publish => 1.4,
            Self::Bridge => 1.9,
            Self::Attached => 1.5,
            Self::Host => 1.1,
            _ => 1.0,
        }
    }
}

#[derive(Clone, Copy)]
struct EdgeLine {
    from_col: usize,
    from_row: usize,
    to_col: usize,
    to_row: usize,
    kind: EdgeKind,
    publish_idx: usize,
    publish_count: usize,
}

struct TopoColumn<'a> {
    title: &'static str,
    total: usize,
    nodes: Vec<&'a TopologyNode>,
}

fn topology_tab(s: &AppState, p: &Palette, compact: bool) -> El {
    let mut content = col().w_full().gap(0.0);
    if let Some(err) = &s.net_topology_error {
        content = content.child(error_banner(
            format!("Не удалось загрузить топологию: {err}"),
            "topology-retry",
            p,
            retry_topology,
        ));
    }
    let Some(resp) = &s.net_topology else {
        if s.net_topology_error.is_none() {
            content = content.child(loading_line("Загружаем топологию…", p));
        }
        return content;
    };
    if resp.nodes.is_empty() {
        content = content.child(
            muted(
                "Топология пуста. Проверьте, что агент видит сетевые интерфейсы.",
                p,
            )
            .wrap()
            .py(12.0),
        );
        return content;
    }

    let mut hosts: Vec<&TopologyNode> = Vec::new();
    let mut interfaces: Vec<&TopologyNode> = Vec::new();
    let mut networks: Vec<&TopologyNode> = Vec::new();
    let mut containers: Vec<&TopologyNode> = Vec::new();
    let mut other: Vec<&TopologyNode> = Vec::new();
    for node in &resp.nodes {
        match node.kind.as_str() {
            "host" => hosts.push(node),
            "interface" => interfaces.push(node),
            "docker_network" => networks.push(node),
            "container" => containers.push(node),
            _ => other.push(node),
        }
    }
    let mut columns = vec![
        TopoColumn {
            title: "Хост",
            total: hosts.len(),
            nodes: hosts,
        },
        TopoColumn {
            title: "Интерфейсы",
            total: interfaces.len(),
            nodes: interfaces,
        },
        TopoColumn {
            title: "Сети Docker",
            total: networks.len(),
            nodes: networks,
        },
        TopoColumn {
            title: "Контейнеры",
            total: containers.len(),
            nodes: containers,
        },
    ];
    if !other.is_empty() {
        columns.push(TopoColumn {
            title: "Прочее",
            total: other.len(),
            nodes: other,
        });
    }
    for column in &mut columns {
        column.nodes.sort_by(|a, b| {
            a.label
                .to_lowercase()
                .cmp(&b.label.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        column.total = column.nodes.len();
        column.nodes.truncate(MAX_COL_NODES);
    }
    let hidden_nodes: usize = columns
        .iter()
        .map(|column| column.total.saturating_sub(column.nodes.len()))
        .sum();

    let mut positions: HashMap<&str, (usize, usize)> = HashMap::new();
    let mut labels: HashMap<&str, &str> = HashMap::new();
    for (ci, column) in columns.iter().enumerate() {
        for (ri, node) in column.nodes.iter().enumerate() {
            positions.insert(node.id.as_str(), (ci, ri));
            labels.insert(node.id.as_str(), node.label.as_str());
        }
    }

    let publish_all: Vec<&TopologyEdge> = resp
        .edges
        .iter()
        .filter(|edge| edge.kind == "publish")
        .collect();
    let mut publish_drawn: Vec<(&TopologyEdge, usize, usize, usize, usize)> = Vec::new();
    for edge in &publish_all {
        if publish_drawn.len() >= MAX_PUBLISH_DRAWN {
            break;
        }
        if let (Some(&(fc, fr)), Some(&(tc, tr))) = (
            positions.get(edge.from.as_str()),
            positions.get(edge.to.as_str()),
        ) {
            publish_drawn.push((*edge, fc, fr, tc, tr));
        }
    }
    let has_lane = !publish_drawn.is_empty();
    let publish_count = publish_drawn.len();

    let mut lines: Vec<EdgeLine> = Vec::new();
    for edge in &resp.edges {
        if edge.kind == "publish" {
            continue;
        }
        let (Some(&(fc, fr)), Some(&(tc, tr))) = (
            positions.get(edge.from.as_str()),
            positions.get(edge.to.as_str()),
        ) else {
            continue;
        };
        lines.push(EdgeLine {
            from_col: fc,
            from_row: fr,
            to_col: tc,
            to_row: tr,
            kind: EdgeKind::from_wire(&edge.kind),
            publish_idx: 0,
            publish_count: 0,
        });
    }
    for (idx, (_, fc, fr, tc, tr)) in publish_drawn.iter().enumerate() {
        lines.push(EdgeLine {
            from_col: *fc,
            from_row: *fr,
            to_col: *tc,
            to_row: *tr,
            kind: EdgeKind::Publish,
            publish_idx: idx,
            publish_count,
        });
    }

    let col_count = columns.len();
    let rows = columns
        .iter()
        .map(|column| column.nodes.len())
        .max()
        .unwrap_or(0)
        .max(1);
    let mut row_tracks = vec![GridTrack::fixed(TOPO_HEADER_H)];
    if has_lane {
        row_tracks.push(GridTrack::fixed(TOPO_LANE_H));
    }
    for _ in 0..rows {
        row_tracks.push(GridTrack::fixed(TOPO_NODE_H));
    }
    let track_height =
        TOPO_HEADER_H + if has_lane { TOPO_LANE_H } else { 0.0 } + rows as f32 * TOPO_NODE_H;
    let stage_h = track_height + TOPO_ROW_GAP * (row_tracks.len() as f32 - 1.0);
    let first_node_row = if has_lane { 2 } else { 1 };
    let col_tracks: Vec<GridTrack> = (0..col_count).map(|_| GridTrack::new(0.0, 1.0)).collect();

    let mut grid = col()
        .w_full()
        .grid_columns(&col_tracks)
        .grid_rows(&row_tracks)
        .gaps(TOPO_ROW_GAP, TOPO_COL_GAP);
    for (ci, column) in columns.iter().enumerate() {
        grid = grid.child(
            row()
                .grid_place(ci, 1, 0, 1)
                .mx(TOPO_CARD_INSET)
                .h(TOPO_HEADER_H)
                .items_center()
                .gap(8.0)
                .child(
                    text(column.title.to_string())
                        .font(theme::font(11.5, 500.0))
                        .color(p.muted)
                        .truncate(),
                )
                .child(
                    text(column.total.to_string())
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted),
                ),
        );
        for (ri, node) in column.nodes.iter().enumerate() {
            let selected = s.net_topo_selected.as_deref() == Some(node.id.as_str());
            let node_id = node.id.clone();
            let label = format!("Узел {}: {}", node.label, node_subtitle(node));
            grid = grid.child(
                node_card(node, p, selected)
                    .key(format!("topo-node-{}", node.id))
                    .role("button")
                    .label(label)
                    .focusable(true)
                    .focus_ring(1.5, 1.0, p.accent)
                    .on_press(move |s: &mut AppState| {
                        if s.net_topo_selected.as_deref() == Some(node_id.as_str()) {
                            s.net_topo_selected = None;
                        } else {
                            s.net_topo_selected = Some(node_id.clone());
                        }
                    })
                    .grid_place(ci, 1, first_node_row + ri, 1)
                    .mx(TOPO_CARD_INSET),
            );
        }
    }

    let palette = *p;
    let canvas_lines = lines;
    let lane = has_lane;
    let edge_canvas = canvas_with(move |size, _scale| {
        let width = size[0];
        let col_w = ((width - TOPO_COL_GAP * (col_count as f32 - 1.0)) / col_count as f32).max(1.0);
        let card_left = |c: usize| c as f32 * (col_w + TOPO_COL_GAP) + TOPO_CARD_INSET;
        let card_right = |c: usize| c as f32 * (col_w + TOPO_COL_GAP) + col_w - TOPO_CARD_INSET;
        let first_y = TOPO_HEADER_H
            + TOPO_ROW_GAP
            + if lane {
                TOPO_LANE_H + TOPO_ROW_GAP
            } else {
                0.0
            };
        let node_top = |r: usize| first_y + r as f32 * (TOPO_NODE_H + TOPO_ROW_GAP);
        let node_cy = |r: usize| node_top(r) + TOPO_NODE_H / 2.0;
        let mut shape = Shape::new();
        for line in &canvas_lines {
            let color = line.kind.color(&palette);
            if line.kind == EdgeKind::Publish && line.from_col != line.to_col {
                let card_w = col_w - 2.0 * TOPO_CARD_INSET;
                let count = line.publish_count.max(1) as f32;
                let spacing = if count > 1.0 {
                    ((card_w - 40.0) / (count - 1.0)).clamp(8.0, 16.0)
                } else {
                    0.0
                };
                let x_start = (card_left(line.from_col) + 20.0 + line.publish_idx as f32 * spacing)
                    .min(card_right(line.from_col) - 8.0);
                let lane_top = TOPO_HEADER_H + TOPO_ROW_GAP;
                let lane_center = lane_top + TOPO_LANE_H / 2.0;
                let step = if count > 1.0 {
                    ((TOPO_LANE_H - 4.0) / (count - 1.0)).min(3.0)
                } else {
                    0.0
                };
                let lane_y = lane_center + (line.publish_idx as f32 - (count - 1.0) / 2.0) * step;
                let lane_offset = 6.0 + line.publish_idx as f32 * 7.0;
                let (x_drop, dst_x) = if line.to_col > line.from_col {
                    (card_left(line.to_col) - lane_offset, card_left(line.to_col))
                } else {
                    (
                        card_right(line.to_col) + lane_offset,
                        card_right(line.to_col),
                    )
                };
                let pts = vec![
                    [x_start, node_top(line.from_row)],
                    [x_start, lane_y],
                    [x_drop, lane_y],
                    [x_drop, node_cy(line.to_row)],
                    [dst_x, node_cy(line.to_row)],
                ];
                shape = shape.stroke(pts, line.kind.width(), color);
            } else if line.from_col == line.to_col {
                let x = card_right(line.from_col);
                let bulge = x + 14.0;
                let pts = vec![
                    [x, node_cy(line.from_row)],
                    [bulge, node_cy(line.from_row)],
                    [bulge, node_cy(line.to_row)],
                    [x, node_cy(line.to_row)],
                ];
                shape = shape.stroke(pts, line.kind.width(), color);
            } else {
                let (sx, sy, ex, ey) = if line.from_col < line.to_col {
                    (
                        card_right(line.from_col),
                        node_cy(line.from_row),
                        card_left(line.to_col),
                        node_cy(line.to_row),
                    )
                } else {
                    (
                        card_left(line.from_col),
                        node_cy(line.from_row),
                        card_right(line.to_col),
                        node_cy(line.to_row),
                    )
                };
                let dx = ex - sx;
                let c1 = [sx + dx * 0.45, sy];
                let c2 = [ex - dx * 0.45, ey];
                let mut pts = Vec::with_capacity(21);
                for step in 0..=20 {
                    let t = step as f32 / 20.0;
                    let u = 1.0 - t;
                    let x = u * u * u * sx
                        + 3.0 * u * u * t * c1[0]
                        + 3.0 * u * t * t * c2[0]
                        + t * t * t * ex;
                    let y = u * u * u * sy
                        + 3.0 * u * u * t * c1[1]
                        + 3.0 * u * t * t * c2[1]
                        + t * t * t * ey;
                    pts.push([x, y]);
                }
                shape = shape.stroke(pts, line.kind.width(), color);
            }
        }
        shape
    })
    .absolute(0.0, 0.0)
    .w_full()
    .h(stage_h)
    .a11y_hidden();
    let stage = col().w_full().h(stage_h).child(edge_canvas).child(grid);
    let stage = responsive_table(stage, compact, 760.0);

    let node_count = resp.nodes.len();
    let edge_count = resp.edges.len();
    let mut meta = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(12.0)
        .pb(8.0)
        .child(
            text(join_dot(&[
                plural(node_count, "узел", "узла", "узлов"),
                plural(edge_count, "связь", "связи", "связей"),
            ]))
            .font(theme::mono(11.5, 400.0))
            .color(p.muted),
        )
        .child(el().grow(1.0));
    let mut legend = row().items_center().flex_wrap().gap(14.0);
    for (kind, label) in EDGE_LEGEND {
        if resp.edges.iter().any(|edge| edge.kind == kind) {
            legend = legend.child(legend_item(label, EdgeKind::from_wire(kind).color(p), p));
        }
    }
    if resp.edges.iter().any(|edge| {
        !matches!(
            edge.kind.as_str(),
            "has_interface" | "bridge" | "attached" | "host" | "publish"
        )
    }) {
        legend = legend.child(legend_item("прочее", EdgeKind::Other.color(p), p));
    }
    meta = meta.child(legend);
    let mut board = col().w_full().gap(0.0).child(meta).child(stage);
    if let Some(node) = s
        .net_topo_selected
        .as_deref()
        .and_then(|id| resp.nodes.iter().find(|node| node.id == id))
    {
        board = board.child(topo_selected_details(node, p, compact));
    }

    if hidden_nodes > 0 {
        board = board.child(
            small(
                format!(
                    "Показаны первые {MAX_COL_NODES} узлов в столбце, ещё {hidden_nodes} скрыто."
                ),
                p,
            )
            .py(4.0),
        );
    }

    let docker_present = resp
        .nodes
        .iter()
        .any(|node| node.kind == "docker_network" || node.kind == "container");
    let docker_warned = resp
        .warnings
        .iter()
        .any(|warning| warning.to_lowercase().contains("docker"));
    let show_no_docker = !docker_present && !docker_warned;
    let show_bottom = !publish_all.is_empty() || !resp.warnings.is_empty() || show_no_docker;
    if show_bottom {
        let mut bottom = if compact {
            col().w_full().items_start().gap(14.0).pt(14.0)
        } else {
            row()
                .w_full()
                .items_start()
                .gap(28.0)
                .pt(14.0)
                .border_sides([1.0, 0.0, 0.0, 0.0], p.border)
        };
        let mut ports_col = col().grow(1.2).min_w(0.0).gap(4.0);
        ports_col = ports_col.child(
            row()
                .w_full()
                .items_center()
                .gap(8.0)
                .pb(2.0)
                .child(h2("Опубликованные порты", p))
                .child(el().grow(1.0))
                .child(
                    text(publish_all.len().to_string())
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted),
                ),
        );
        if publish_all.is_empty() {
            ports_col = ports_col.child(muted("Опубликованных портов нет.", p));
        } else {
            for edge in publish_all.iter().take(MAX_PUBLISH_LIST) {
                let label = edge
                    .label
                    .clone()
                    .filter(|label| !label.is_empty())
                    .unwrap_or_else(|| "публикация".into());
                let target = labels
                    .get(edge.to.as_str())
                    .copied()
                    .unwrap_or(edge.to.as_str())
                    .to_string();
                let target_id = edge.to.clone();
                let row_label = format!("Публикация {label}: {target}");
                let selected = s.net_topo_selected.as_deref() == Some(target_id.as_str());
                ports_col = ports_col.child(
                    row()
                        .key(format!("topo-publish-{}", edge.id))
                        .role("button")
                        .label(row_label)
                        .focusable(true)
                        .focus_ring(1.5, 1.0, p.accent)
                        .w_full()
                        .items_center()
                        .gap(8.0)
                        .px(6.0)
                        .py(5.0)
                        .radius(8.0)
                        .hover(p.surface_alt)
                        .fill(if selected {
                            p.surface_alt
                        } else {
                            Color::TRANSPARENT
                        })
                        .on_press(move |s: &mut AppState| {
                            s.net_topo_selected = Some(target_id.clone());
                        })
                        .child(
                            text(label)
                                .font(theme::mono(11.0, 400.0))
                                .color(p.text)
                                .grow(1.0)
                                .min_w(0.0)
                                .truncate(),
                        )
                        .child(
                            text(target)
                                .font(theme::font(11.5, 400.0))
                                .color(p.muted)
                                .max_w(140.0)
                                .truncate(),
                        ),
                );
            }
            if publish_all.len() > MAX_PUBLISH_LIST {
                ports_col = ports_col.child(small(
                    format!(
                        "Ещё {} привязок не показано.",
                        publish_all.len() - MAX_PUBLISH_LIST
                    ),
                    p,
                ));
            }
        }
        bottom = bottom.child(ports_col);

        if !resp.warnings.is_empty() || show_no_docker {
            let mut side = col().grow(0.9).min_w(0.0).gap(4.0);
            if !resp.warnings.is_empty() {
                side = side.child(
                    row()
                        .w_full()
                        .items_center()
                        .gap(8.0)
                        .pb(2.0)
                        .child(h2("Предупреждения", p))
                        .child(el().grow(1.0))
                        .child(
                            text(resp.warnings.len().to_string())
                                .font(theme::mono(11.0, 400.0))
                                .color(p.muted),
                        ),
                );
                side = side.child(warnings_block(&resp.warnings, p));
            }
            if show_no_docker {
                side = side.child(
                    muted(
                        "Docker не обнаружен или контейнеров нет. Показаны только хост и интерфейсы.",
                        p,
                    )
                    .wrap(),
                );
            }
            bottom = bottom.child(side);
        }
        board = board.child(bottom);
    }
    content.child(
        panel(p)
            .w_full()
            .padding(if compact { 10.0 } else { 16.0 })
            .child(board),
    )
}

fn node_card(node: &TopologyNode, p: &Palette, selected: bool) -> El {
    let subtitle = node_subtitle(node);
    row()
        .w_full()
        .h(TOPO_NODE_H)
        .items_center()
        .gap(8.0)
        .px(10.0)
        .fill(if selected { p.surface_alt } else { p.surface })
        .border(
            if selected { 1.5 } else { 1.0 },
            if selected { p.accent } else { p.border },
        )
        .hover(p.surface_alt)
        .press_scale(0.99)
        .press_motion(motion::PRESS_DOWN, motion::PRESS_UP)
        .radius(14.0)
        .continuous_corners()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(1.0)
                .child(
                    row()
                        .items_center()
                        .gap(5.0)
                        .child(
                            text(node.label.clone())
                                .font(theme::mono(11.5, 500.0))
                                .color(p.text)
                                .grow(1.0)
                                .min_w(0.0)
                                .truncate(),
                        )
                        .child({
                            let c = status_color(&node.status, p);
                            if c == p.danger || c == p.warn {
                                glyph(NavIcon::Warning, c, 13.0)
                            } else {
                                el()
                            }
                        }),
                )
                .child(
                    text(subtitle)
                        .font(theme::font(11.0, 400.0))
                        .color(p.muted)
                        .truncate(),
                ),
        )
}

fn topo_selected_details(node: &TopologyNode, p: &Palette, compact: bool) -> El {
    let status = node_status_label(&node.kind, &node.status);
    let mut body = col().w_full().min_w(0.0).gap(2.0).child(
        text(node.label.clone())
            .font(theme::font(13.5, 600.0))
            .color(p.text)
            .wrap(),
    );
    body = body.child(
        text(format!("{} · {status}", topo_kind_label(&node.kind),))
            .font(theme::font(11.5, 400.0))
            .color(status_color(&node.status, p))
            .wrap(),
    );
    if let Some(subtitle) = node
        .subtitle
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        body = body.child(
            text(subtitle.to_string())
                .font(theme::font(11.5, 400.0))
                .color(p.muted)
                .wrap(),
        );
    }
    if !node.meta.is_empty() {
        let mut meta_row = row().w_full().items_start().gap(16.0).flex_wrap().pt(4.0);
        for (key, value) in &node.meta {
            if value.trim().is_empty() {
                continue;
            }
            meta_row = meta_row.child(
                col()
                    .min_w(0.0)
                    .gap(0.0)
                    .child(
                        text(topo_meta_label(key).to_string())
                            .font(theme::font(10.5, 400.0))
                            .color(p.muted),
                    )
                    .child(
                        text(value.clone())
                            .font(theme::mono(11.0, 400.0))
                            .color(p.text)
                            .max_w(if compact { 280.0 } else { 360.0 })
                            .truncate(),
                    ),
            );
        }
        body = body.child(meta_row);
    }
    row()
        .key("topology-selected")
        .w_full()
        .items_start()
        .gap(10.0)
        .mt(10.0)
        .padding(12.0)
        .fill(p.surface_alt)
        .border(1.0, p.border)
        .radius(14.0)
        .continuous_corners()
        .child(
            el().w(3.0)
                .h(26.0)
                .radius(2.0)
                .fill(status_color(&node.status, p)),
        )
        .child(body.grow(1.0))
        .child(
            icon_button(NavIcon::Close, "Снять выбор узла", p, BtnKind::Ghost)
                .key("topology-clear-selection")
                .on_press(|s: &mut AppState| s.net_topo_selected = None),
        )
}

fn topo_kind_label(kind: &str) -> &'static str {
    match kind {
        "host" => "хост",
        "interface" => "интерфейс",
        "docker_network" => "сеть Docker",
        "container" => "контейнер",
        _ => "узел",
    }
}

fn topo_meta_label(key: &str) -> &str {
    match key {
        "project" => "Проект",
        "image" => "Образ",
        "addresses" => "Адреса",
        "mac" => "MAC",
        "mtu" => "MTU",
        "speed_mbps" => "Скорость, Мбит/с",
        "driver" => "Драйвер",
        "subnet" => "Подсеть",
        _ => key,
    }
}

fn node_subtitle(node: &TopologyNode) -> String {
    let given = node
        .subtitle
        .clone()
        .filter(|value| !value.trim().is_empty());
    match node.kind.as_str() {
        "container" => {
            let status = node_status_label("container", &node.status);
            match node.meta.get("project").filter(|value| !value.is_empty()) {
                Some(project) => format!("{project} · {status}"),
                None => given.unwrap_or(status),
            }
        }
        "host" => given.unwrap_or_else(|| "хост".into()),
        "docker_network" => given.unwrap_or_else(|| "сеть Docker".into()),
        "interface" => given.unwrap_or_else(|| "без адреса".into()),
        _ => given.unwrap_or_else(|| node_status_label(&node.kind, &node.status)),
    }
}

fn node_status_label(kind: &str, status: &str) -> String {
    match (kind, status) {
        ("container", "running") => "работает".into(),
        ("container", "exited") => "остановлен".into(),
        ("container", "paused") => "пауза".into(),
        ("container", "restarting") => "перезапуск".into(),
        ("container", "created") => "создан".into(),
        ("container", "dead") => "ошибка".into(),
        ("docker_network", "active") => "активна".into(),
        (_, "up") => "активен".into(),
        (_, "down") => "выключен".into(),
        (_, "online") => "в сети".into(),
        (_, "active") => "активен".into(),
        (_, "dormant") => "ожидание".into(),
        (_, "lowerlayerdown") => "ниже уровня".into(),
        (_, "notpresent") => "нет".into(),
        (_, "restarting") => "перезапуск".into(),
        (_, "dead") | (_, "failed") | (_, "error") => "ошибка".into(),
        (_, "unknown") | (_, "") => "неизвестно".into(),
        _ => status.to_string(),
    }
}

fn status_color(status: &str, p: &Palette) -> Color {
    match status {
        "dead" | "failed" | "error" => p.danger,
        "down" | "exited" | "stopped" | "inactive" | "notpresent" | "unknown" | "" | "up"
        | "running" | "online" | "active" => p.muted,
        _ => p.warn,
    }
}

fn legend_item(label: &str, color: Color, p: &Palette) -> El {
    let line = Shape::new().line([0.0, 3.0], [18.0, 3.0], 1.5, LineCap::Round, color);
    row()
        .items_center()
        .gap(5.0)
        .child(canvas(line).size(18.0, 6.0).a11y_hidden())
        .child(
            text(label.to_string())
                .font(theme::font(11.0, 400.0))
                .color(p.muted),
        )
}

// ---------------------------------------------------------------------------
// Interfaces, routes and DNS
// ---------------------------------------------------------------------------

fn interfaces_tab(s: &AppState, p: &Palette, compact: bool) -> El {
    let mut content = col().w_full().gap(14.0);
    if let Some(err) = &s.net_error {
        content = content.child(error_banner(
            format!("Не удалось загрузить сеть: {err}"),
            "net-retry",
            p,
            retry_net,
        ));
    }
    let mut ifaces_panel = panel(p).w_full().gap(0.0).padding(16.0);
    if !s.net_loaded && s.net_error.is_none() {
        ifaces_panel = ifaces_panel.child(muted("Загружаем интерфейсы…", p).py(8.0));
    } else if s.net_interfaces.is_empty() && s.net_error.is_none() {
        ifaces_panel = ifaces_panel.child(muted("Интерфейсов нет.", p).wrap().py(8.0));
    } else if !s.net_interfaces.is_empty() {
        let up_count = s
            .net_interfaces
            .iter()
            .filter(|iface| iface.state == "up")
            .count();
        ifaces_panel = ifaces_panel.child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(10.0)
                .pb(10.0)
                .child(h2("Интерфейсы", p))
                .child(
                    text(plural(
                        s.net_interfaces.len(),
                        "интерфейс",
                        "интерфейса",
                        "интерфейсов",
                    ))
                    .font(theme::mono(11.0, 400.0))
                    .color(p.muted),
                )
                .child(el().grow(1.0))
                .child(
                    text(format!("активных: {up_count}"))
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted),
                ),
        );
        let mut table = col().w_full().min_w(680.0);
        table = table.child(iface_header(p));
        for iface in &s.net_interfaces {
            table = table.child(iface_row(iface, p));
        }
        ifaces_panel = ifaces_panel.child(responsive_table(table, compact, 680.0));
    }
    content = content.child(ifaces_panel);

    let mut routes_panel = panel(p).w_full().gap(0.0).padding(16.0);
    routes_panel = routes_panel.child(h2("Маршруты и DNS", p));
    if let Some(err) = &s.net_routes_error {
        routes_panel = routes_panel.child(error_banner(
            format!("Не удалось загрузить маршруты: {err}"),
            "routes-retry",
            p,
            retry_routes,
        ));
    }
    let Some(routes) = &s.net_routes else {
        if s.net_routes_error.is_none() {
            routes_panel = routes_panel.child(muted("Загружаем маршруты…", p).py(12.0));
        }
        return content.child(routes_panel);
    };

    let gateway = routes
        .default_gateway
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "не задан".into());
    let dns_servers = if routes.dns.servers.is_empty() {
        "не заданы".into()
    } else {
        routes.dns.servers.join(", ")
    };
    routes_panel = routes_panel
        .child(el().h(6.0))
        .child(fact_row("Шлюз по умолчанию", &gateway, p))
        .child(fact_row("DNS", &dns_servers, p));
    if !routes.dns.search.is_empty() {
        routes_panel =
            routes_panel.child(fact_row("Домены поиска", &routes.dns.search.join(", "), p));
    }
    let mut routes_table = col().w_full().min_w(560.0);
    routes_table = routes_table
        .child(el().h(10.0))
        .child(table_header(&ROUTE_COLS, 12.0, p));
    if routes.routes.is_empty() {
        routes_table = routes_table.child(muted("Маршрутов нет.", p).py(8.0));
    }
    for route in &routes.routes {
        let gateway = route
            .gateway
            .clone()
            .filter(|value| !value.trim().is_empty());
        let direct = gateway.is_none();
        let gateway_label = gateway.unwrap_or_else(|| "напрямую".into());
        let metric = route
            .metric
            .map(|value| value.to_string())
            .unwrap_or_else(|| "нет".into());
        routes_table = routes_table.child(
            row()
                .w_full()
                .items_center()
                .gap(12.0)
                .py(8.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                .child(table_cell(
                    route.destination.clone(),
                    ROUTE_COLS[0].1,
                    p,
                    true,
                    false,
                ))
                .child(table_cell(gateway_label, ROUTE_COLS[1].1, p, true, direct))
                .child(table_cell(
                    route.interface.clone(),
                    ROUTE_COLS[2].1,
                    p,
                    true,
                    false,
                ))
                .child(table_cell(metric, ROUTE_COLS[3].1, p, true, true)),
        );
    }
    routes_panel = routes_panel.child(responsive_table(routes_table, compact, 560.0));
    content.child(routes_panel)
}

fn iface_header(p: &Palette) -> El {
    let mut row_el = row().w_full().items_center().gap(10.0).py(6.0);
    for (title, width) in IFACE_COLS {
        row_el = row_el.child(
            text(title.to_string())
                .font(theme::font(11.0, 400.0))
                .color(p.muted)
                .w(width)
                .truncate(),
        );
    }
    row_el.child(el().grow(1.0)).child(
        row().w(96.0).justify_end().child(
            text("Трафик".to_string())
                .font(theme::font(11.0, 400.0))
                .color(p.muted),
        ),
    )
}

fn iface_row(iface: &NetInterface, p: &Palette) -> El {
    let up = iface.state == "up";
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .py(9.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(iface.name.clone())
                .font(theme::mono(12.0, 500.0))
                .color(p.text)
                .w(IFACE_COLS[0].1)
                .truncate(),
        )
        .child(
            text(if iface.addrs.is_empty() {
                "нет".to_string()
            } else {
                iface.addrs.join(", ")
            })
            .font(theme::mono(11.0, 400.0))
            .color(p.text)
            .w(IFACE_COLS[1].1)
            .wrap_anywhere(),
        )
        .child(
            text(iface_state(&iface.state))
                .font(theme::font(11.5, 450.0))
                .color(if up { p.text } else { p.muted })
                .w(IFACE_COLS[2].1)
                .truncate(),
        )
        .child(
            text(iface.mac.clone())
                .font(theme::mono(11.0, 400.0))
                .color(p.muted)
                .w(IFACE_COLS[3].1)
                .truncate(),
        )
        .child(
            text(iface.mtu.to_string())
                .font(theme::mono(11.0, 400.0))
                .color(p.muted)
                .w(IFACE_COLS[4].1),
        )
        .child(
            text(match iface.speed_mbps {
                Some(value) => format!("{value} Мбит/с"),
                None => "нет".into(),
            })
            .font(theme::mono(11.0, 400.0))
            .color(p.muted)
            .w(IFACE_COLS[5].1)
            .truncate(),
        )
        .child(el().grow(1.0))
        .child(
            col()
                .w(96.0)
                .items_end()
                .gap(1.0)
                .child(
                    text(format!("↓ {}", format_bytes(iface.rx_bytes)))
                        .font(theme::mono(11.0, 400.0))
                        .color(p.text),
                )
                .child(
                    text(format!("↑ {}", format_bytes(iface.tx_bytes)))
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted),
                ),
        )
}

fn fact_row(label: &str, value: &str, p: &Palette) -> El {
    row()
        .w_full()
        .items_start()
        .gap(12.0)
        .py(7.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(label.to_string())
                .font(theme::font(12.0, 400.0))
                .color(p.muted)
                .w(170.0),
        )
        .child(
            text(value.to_string())
                .font(theme::mono(11.5, 400.0))
                .color(p.text)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        )
}

// ---------------------------------------------------------------------------
// Unified port inventory
// ---------------------------------------------------------------------------

fn ports_tab(s: &AppState, p: &Palette, compact: bool) -> El {
    let mut content = col().w_full().gap(0.0);
    if let Some(err) = &s.net_ports_error {
        content = content.child(error_banner(
            format!("Не удалось загрузить инвентарь портов: {err}"),
            "ports-retry",
            p,
            retry_ports,
        ));
    }
    let Some(inventory) = &s.net_ports_inventory else {
        if s.net_ports_error.is_none() {
            content = content.child(loading_line("Загружаем инвентарь портов…", p));
        }
        return content;
    };
    let mut panel_el = panel(p).w_full().gap(0.0).padding(16.0);
    if inventory.ports.is_empty() {
        panel_el = panel_el.child(muted("Прослушиваемых портов нет.", p).wrap().py(8.0));
    } else {
        let total = inventory.ports.len();
        let host_count = inventory
            .ports
            .iter()
            .filter(|port| port.owner_kind == "host")
            .count();
        let docker_count = inventory
            .ports
            .iter()
            .filter(|port| port.owner_kind == "docker")
            .count();
        let other_count = total.saturating_sub(host_count + docker_count);
        let count_scope = |scope: &str| {
            inventory
                .ports
                .iter()
                .filter(|port| port.scope == scope)
                .count()
        };
        let mut parts = vec![plural(total, "порт", "порта", "портов")];
        if host_count > 0 {
            parts.push(plural(host_count, "процесс", "процесса", "процессов"));
        }
        if docker_count > 0 {
            parts.push(format!("Docker: {docker_count}"));
        }
        if other_count > 0 {
            parts.push(format!("другое: {other_count}"));
        }
        for (scope, label) in [
            ("any", "все интерфейсы"),
            ("loopback", "loopback"),
            ("lan", "LAN"),
            ("unknown", "неизвестно"),
        ] {
            let count = count_scope(scope);
            if count > 0 {
                parts.push(format!("{label}: {count}"));
            }
        }
        panel_el = panel_el.child(
            text(join_dot(&parts))
                .font(theme::mono(11.5, 400.0))
                .color(p.muted)
                .wrap()
                .pb(10.0),
        );
        let mut table = col().w_full().min_w(760.0);
        table = table.child(table_header(&PORT_COLS, 8.0, p));
        for port in &inventory.ports {
            let name = port
                .owner_name
                .clone()
                .or_else(|| port.process.clone())
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| "нет".into());
            let name_missing = name == "нет";
            let container = port
                .container_name
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| "нет".into());
            let container_missing = container == "нет";
            let project = port
                .project
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| "нет".into());
            let project_missing = project == "нет";
            let container_port = port
                .container_port
                .map(|value| value.to_string())
                .unwrap_or_else(|| "нет".into());
            let container_port_missing = port.container_port.is_none();
            table = table.child(
                row()
                    .w_full()
                    .items_center()
                    .gap(8.0)
                    .py(8.0)
                    .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                    .child(table_cell(
                        port.proto.to_lowercase(),
                        PORT_COLS[0].1,
                        p,
                        true,
                        false,
                    ))
                    .child(table_cell(
                        bind_label(&port.bind_addr, port.port),
                        PORT_COLS[1].1,
                        p,
                        true,
                        false,
                    ))
                    .child(table_cell(
                        scope_label(&port.scope),
                        PORT_COLS[2].1,
                        p,
                        false,
                        false,
                    ))
                    .child(table_cell(
                        owner_kind_label(&port.owner_kind),
                        PORT_COLS[3].1,
                        p,
                        false,
                        false,
                    ))
                    .child(table_cell(name, PORT_COLS[4].1, p, false, name_missing))
                    .child(table_cell(
                        container,
                        PORT_COLS[5].1,
                        p,
                        false,
                        container_missing,
                    ))
                    .child(table_cell(
                        project,
                        PORT_COLS[6].1,
                        p,
                        false,
                        project_missing,
                    ))
                    .child(table_cell(
                        container_port,
                        PORT_COLS[7].1,
                        p,
                        true,
                        container_port_missing,
                    ))
                    .child(firewall_port_cell(s, &port.proto, port.port, p)),
            );
        }
        panel_el = panel_el.child(responsive_table(table, compact, 760.0));
    }
    content = content.child(panel_el);
    if !inventory.warnings.is_empty() {
        content = content.child(
            panel(p)
                .w_full()
                .gap(6.0)
                .padding(16.0)
                .mt(4.0)
                .child(h2("Предупреждения", p))
                .child(warnings_block(&inventory.warnings, p)),
        );
    }
    content
}

fn bind_label(addr: &str, port: u16) -> String {
    if addr.contains(':') && !addr.starts_with('[') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

fn addr_port_label(addr: &str, port: u16) -> String {
    bind_label(addr, port)
}

fn scope_label(scope: &str) -> String {
    match scope {
        "any" => "все",
        "loopback" => "loopback",
        "lan" => "LAN",
        "unknown" => "неизвестно",
        other => other,
    }
    .to_string()
}

fn owner_kind_label(kind: &str) -> String {
    match kind {
        "host" => "процесс",
        "docker" => "Docker",
        other => other,
    }
    .to_string()
}

// ---------------------------------------------------------------------------
// Firewall port protection
// ---------------------------------------------------------------------------

/// Default protected ports mirrored from the server renderer (Trihelm access + SSH + OpenTunnel).
const FIREWALL_PROTECTED_PORTS: [u16; 4] = [22, 9443, 8787, 8788];

fn firewall_action_label(action: FirewallAction) -> &'static str {
    match action {
        FirewallAction::Block => "блокировка",
        FirewallAction::Restrict => "ограничение",
    }
}

fn firewall_port_match(rules: &[FirewallRule], proto: &str, port: u16) -> Option<FirewallAction> {
    let proto = proto.to_lowercase();
    rules
        .iter()
        .find(|rule| rule.port == port && rule.proto.eq_ignore_ascii_case(&proto))
        .map(|rule| rule.action)
}

fn firewall_port_label(action: Option<FirewallAction>, loaded: bool) -> &'static str {
    match (loaded, action) {
        (false, _) => "нет данных",
        (true, Some(action)) => firewall_action_label(action),
        (true, None) => "нет правил",
    }
}

fn firewall_port_cell(s: &AppState, proto: &str, port: u16, p: &Palette) -> El {
    let loaded = s.fw_status_loaded && s.fw_status.is_some();
    let action = if loaded {
        s.fw_status
            .as_ref()
            .and_then(|status| firewall_port_match(&status.rules, proto, port))
    } else {
        None
    };
    let color = match action {
        Some(FirewallAction::Block) => p.danger,
        Some(FirewallAction::Restrict) => p.warn,
        None => p.muted,
    };
    text(firewall_port_label(action, loaded).to_string())
        .font(theme::font(11.5, 400.0))
        .color(color)
        .w(PORT_COLS[8].1)
        .truncate()
}

fn parse_firewall_port(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Укажите порт от 1 до 65535".into());
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Порт должен быть числом от 1 до 65535".into());
    }
    let port: u16 = trimmed
        .parse()
        .map_err(|_| "Порт должен быть числом от 1 до 65535".to_string())?;
    if port == 0 {
        return Err("Порт должен быть числом от 1 до 65535".into());
    }
    if FIREWALL_PROTECTED_PORTS.contains(&port) {
        return Err(format!(
            "Порт {port} защищён Trihelm и не может быть закрыт или ограничен"
        ));
    }
    Ok(port)
}

fn validate_firewall_source(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err("адрес должен быть непустой строкой до 64 символов".into());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("адрес содержит пробелы или управляющие символы".into());
    }
    let (ip_part, prefix_part) = match raw.split_once('/') {
        Some((ip, prefix)) => {
            if prefix.contains('/') {
                return Err("некорректный CIDR".into());
            }
            (ip, Some(prefix))
        }
        None => (raw, None),
    };
    let ip = ip_part
        .parse::<std::net::IpAddr>()
        .map_err(|_| "некорректный IP-адрес".to_string())?;
    let max_prefix = if ip.is_ipv4() { 32u16 } else { 128u16 };
    if let Some(prefix) = prefix_part {
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err("некорректная длина префикса".into());
        }
        let parsed = prefix
            .parse::<u16>()
            .map_err(|_| "некорректная длина префикса".to_string())?;
        if parsed > max_prefix {
            return Err(format!("префикс /{parsed} вне диапазона для этого адреса"));
        }
    }
    Ok(())
}

fn parse_firewall_sources(raw: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(',') {
        let source = part.trim();
        if source.is_empty() {
            continue;
        }
        validate_firewall_source(source).map_err(|e| format!("Источник «{source}»: {e}"))?;
        if !out.iter().any(|existing| existing == source) {
            out.push(source.to_string());
        }
    }
    if out.is_empty() {
        return Err("Укажите источники через запятую, например 192.0.2.0/24".into());
    }
    Ok(out)
}

fn next_firewall_rule_id(draft: &[FirewallRule], proto: &str, port: u16) -> String {
    let base = format!("{proto}-{port}");
    if !draft.iter().any(|rule| rule.id == base) {
        return base;
    }
    let mut n = 2u32;
    loop {
        let candidate = format!("{base}-{n}");
        if !draft.iter().any(|rule| rule.id == candidate) {
            return candidate;
        }
        n += 1;
    }
}

fn build_firewall_rule(
    draft: &[FirewallRule],
    action: FirewallAction,
    proto: &str,
    port_raw: &str,
    sources_raw: &str,
) -> Result<FirewallRule, String> {
    let proto = proto.trim().to_lowercase();
    if proto != "tcp" && proto != "udp" {
        return Err("Протокол должен быть tcp или udp".into());
    }
    let port = parse_firewall_port(port_raw)?;
    let sources = match action {
        FirewallAction::Block => Vec::new(),
        FirewallAction::Restrict => parse_firewall_sources(sources_raw)?,
    };
    if draft
        .iter()
        .any(|rule| rule.proto == proto && rule.port == port)
    {
        return Err(format!("Правило для {proto} порта {port} уже есть"));
    }
    Ok(FirewallRule {
        id: next_firewall_rule_id(draft, &proto, port),
        action,
        proto,
        port,
        sources,
    })
}

fn set_fw_action(s: &mut AppState, action: FirewallAction) {
    if s.fw_busy || s.fw_action == action {
        return;
    }
    s.fw_action = action;
    s.fw_form_error = None;
}

fn set_fw_proto(s: &mut AppState, proto: &str) {
    if s.fw_busy || s.fw_proto == proto {
        return;
    }
    s.fw_proto = proto.to_string();
    s.fw_form_error = None;
}

fn add_fw_rule(s: &mut AppState) {
    if s.fw_busy {
        return;
    }
    let rule = match build_firewall_rule(
        &s.fw_draft,
        s.fw_action,
        &s.fw_proto,
        &s.fw_port.text,
        &s.fw_sources.text,
    ) {
        Ok(rule) => rule,
        Err(message) => {
            s.fw_form_error = Some(message);
            return;
        }
    };
    s.fw_draft.push(rule);
    s.fw_port = TextEdit::new("");
    s.fw_sources = TextEdit::new("");
    s.fw_preview = None;
    s.fw_form_error = None;
}

fn remove_fw_rule(s: &mut AppState, index: usize) {
    if s.fw_busy || index >= s.fw_draft.len() {
        return;
    }
    s.fw_draft.remove(index);
    s.fw_preview = None;
    s.fw_form_error = None;
}

fn request_fw_preview(s: &mut AppState) {
    if s.fw_busy {
        return;
    }
    s.fw_busy = true;
    s.fw_form_error = None;
    s.fw_preview = None;
    s.send(NetCmd::FirewallPreview {
        rules: s.fw_draft.clone(),
    });
}

fn open_fw_apply_confirm(s: &mut AppState) {
    if s.fw_busy || s.confirm.is_some() || s.step_up.is_some() || pending_fw_tx(s).is_some() {
        return;
    }
    let rules = s.fw_draft.clone();
    let message = if rules.is_empty() {
        "Правил нет: Trihelm перестанет фильтровать порты своей таблицей. Изменения вступят в силу сразу, затем их нужно подтвердить в течение минуты, иначе Trihelm откатит правила. Потребуется код TOTP.".to_string()
    } else {
        format!(
            "Будут применены правила защиты портов ({}). Изменения вступят в силу сразу, затем их нужно подтвердить в течение минуты, иначе Trihelm откатит правила. Потребуется код TOTP.",
            plural(rules.len(), "правило", "правила", "правил")
        )
    };
    s.confirm = Some(ConfirmDialog {
        title: "Применить правила защиты портов?".into(),
        message,
        confirm_label: "Применить".into(),
        action: PendingAction::FirewallApply { rules },
        danger: true,
    });
}

fn pending_fw_tx(s: &AppState) -> Option<String> {
    s.fw_status
        .as_ref()?
        .pending
        .as_ref()
        .map(|pending| pending.tx_id.clone())
}

fn confirm_pending_fw(s: &mut AppState) {
    if s.fw_busy || s.confirm.is_some() || s.step_up.is_some() {
        return;
    }
    let Some(tx_id) = pending_fw_tx(s) else {
        return;
    };
    s.fw_busy = true;
    s.fw_form_error = None;
    s.send(NetCmd::FirewallConfirm { tx_id });
}

fn cancel_pending_fw(s: &mut AppState) {
    if s.fw_busy || s.confirm.is_some() || s.step_up.is_some() {
        return;
    }
    let Some(tx_id) = pending_fw_tx(s) else {
        return;
    };
    s.fw_busy = true;
    s.fw_form_error = None;
    s.send(NetCmd::FirewallCancel { tx_id });
}

fn refresh_fw(s: &mut AppState) {
    if s.fw_busy {
        return;
    }
    s.fw_status_error = None;
    s.send(NetCmd::FirewallStatus);
}

fn retry_firewall(s: &mut AppState) {
    s.fw_status_error = None;
    s.send(NetCmd::FirewallStatus);
}

fn firewall_control_label(label: &str, p: &Palette) -> El {
    text(label.to_string())
        .font(theme::font(11.5, 400.0))
        .color(p.muted)
}

fn firewall_tab(s: &AppState, p: &Palette, compact: bool) -> El {
    let mut content = col().w_full().gap(14.0);
    if let Some(err) = &s.fw_status_error {
        content = content.child(error_banner(
            format!("Не удалось загрузить защиту портов: {err}"),
            "firewall-retry",
            p,
            retry_firewall,
        ));
    }
    let Some(status) = &s.fw_status else {
        if s.fw_status_error.is_none() {
            content = content.child(loading_line("Загружаем правила защиты портов…", p));
        }
        return content;
    };

    let enabled_label = if status.enabled {
        "Защита портов включена"
    } else {
        "Защита портов не применялась"
    };
    let mut summary_panel = panel(p).w_full().gap(10.0).padding(16.0);
    summary_panel = summary_panel.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(12.0)
            .child(
                text(enabled_label.to_string())
                    .font(theme::font(13.0, 550.0))
                    .color(p.text),
            )
            .child(
                text(plural(status.rules.len(), "правило", "правила", "правил"))
                    .font(theme::mono(11.5, 400.0))
                    .color(p.muted),
            )
            .child(
                text(format!("ревизия {}", status.revision))
                    .font(theme::mono(11.5, 400.0))
                    .color(p.muted),
            )
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Обновить статус", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("fw-refresh")
                    .label("Обновить статус защиты портов")
                    .disabled(s.fw_busy)
                    .on_press(|s: &mut AppState| refresh_fw(s)),
            ),
    );
    if let Some(pending) = &status.pending {
        summary_panel = summary_panel.child(
            row()
                .w_full()
                .items_start()
                .flex_wrap()
                .gap(12.0)
                .px(12.0)
                .py(10.0)
                .fill(p.surface_alt)
                .border(1.0, p.border)
                .radius(12.0)
                .continuous_corners()
                .child(el().w(2.0).h(38.0).fill(p.warn))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(if compact { 200.0 } else { 0.0 })
                        .gap(3.0)
                        .child(
                            text("Ожидает подтверждения".to_string())
                                .font(theme::font(12.5, 550.0))
                                .color(p.text),
                        )
                        .child(
                            text(format!(
                                "Транзакция {} · до {}",
                                pending.tx_id,
                                format_datetime_ms(
                                    pending.expires_at_ms.min(i64::MAX as u64) as i64
                                )
                            ))
                            .font(theme::mono(11.0, 400.0))
                            .color(p.muted)
                            .wrap_anywhere(),
                        ),
                )
                .child(
                    row()
                        .items_center()
                        .flex_wrap()
                        .gap(6.0)
                        .child(
                            button_small_with_icon(
                                "Подтвердить",
                                NavIcon::Check,
                                p,
                                BtnKind::Primary,
                            )
                            .key("fw-confirm")
                            .label("Подтвердить изменения защиты портов")
                            .disabled(s.fw_busy)
                            .on_press(|s: &mut AppState| confirm_pending_fw(s)),
                        )
                        .child(
                            button_small_with_icon(
                                "Отменить",
                                NavIcon::Close,
                                p,
                                BtnKind::DangerOutline,
                            )
                            .key("fw-cancel")
                            .label("Отменить изменения защиты портов")
                            .disabled(s.fw_busy)
                            .on_press(|s: &mut AppState| cancel_pending_fw(s)),
                        ),
                ),
        );
    }
    if let Some(err) = &status.last_error {
        summary_panel = summary_panel.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .child(el().w(2.0).h(24.0).fill(p.danger))
                .child(
                    text(format!("Последняя ошибка защиты портов: {err}"))
                        .font(theme::font(12.0, 400.0))
                        .color(p.danger)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }
    let apply_blocked = s.fw_busy || status.pending.is_some();
    summary_panel = summary_panel.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(10.0)
            .pt(2.0)
            .child(
                button_small_with_icon("Предпросмотр", NavIcon::Search, p, BtnKind::Secondary)
                    .key("fw-preview")
                    .label("Показать предпросмотр правил")
                    .disabled(s.fw_busy)
                    .on_press(|s: &mut AppState| request_fw_preview(s)),
            )
            .child(
                button_small_with_icon(
                    "Применить",
                    NavIcon::Play,
                    p,
                    if apply_blocked {
                        BtnKind::Secondary
                    } else {
                        BtnKind::Primary
                    },
                )
                .key("fw-apply")
                .label("Применить правила защиты портов")
                .disabled(apply_blocked)
                .on_press(|s: &mut AppState| open_fw_apply_confirm(s)),
            ),
    );
    content = content.child(summary_panel);

    // Draft rules
    let mut rules_panel = panel(p).w_full().gap(0.0).padding(16.0);
    rules_panel = rules_panel.child(h2("Правила", p));
    if s.fw_draft.is_empty() {
        rules_panel = rules_panel.child(
            muted(
                "Правил нет. Открытые порты сейчас не фильтруются Trihelm.",
                p,
            )
            .wrap()
            .py(8.0),
        );
    } else {
        let mut table = col().w_full().min_w(560.0);
        table = table.child(el().h(8.0)).child(firewall_rules_header(p));
        for (index, rule) in s.fw_draft.iter().enumerate() {
            table = table.child(firewall_rule_row(s, index, rule, p));
        }
        rules_panel = rules_panel.child(responsive_table(table, compact, 560.0));
    }
    content = content.child(rules_panel);

    // Add-rule form
    let mut form_panel = panel(p).w_full().gap(10.0).padding(16.0);
    form_panel = form_panel
        .child(h2("Новое правило", p))
        .child(firewall_form(s, p));
    if let Some(err) = &s.fw_form_error {
        form_panel = form_panel.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .child(el().w(2.0).h(24.0).fill(p.danger))
                .child(
                    text(err.clone())
                        .font(theme::font(12.0, 400.0))
                        .color(p.danger)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }
    content = content.child(form_panel);
    if let Some(preview) = &s.fw_preview {
        content = content.child(firewall_preview_block(preview, p));
    }
    content
}

fn firewall_rules_header(p: &Palette) -> El {
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .py(6.0)
        .child(
            text("Протокол".to_string())
                .font(theme::font(11.0, 400.0))
                .color(p.muted)
                .w(58.0),
        )
        .child(
            text("Порт".to_string())
                .font(theme::font(11.0, 400.0))
                .color(p.muted)
                .w(58.0),
        )
        .child(
            text("Действие".to_string())
                .font(theme::font(11.0, 400.0))
                .color(p.muted)
                .w(116.0),
        )
        .child(
            text("Источники".to_string())
                .font(theme::font(11.0, 400.0))
                .color(p.muted)
                .grow(1.0),
        )
        .child(el().w(90.0))
}

fn firewall_rule_row(s: &AppState, index: usize, rule: &FirewallRule, p: &Palette) -> El {
    let sources = match rule.action {
        FirewallAction::Block => "все адреса".to_string(),
        FirewallAction::Restrict => {
            if rule.sources.is_empty() {
                "источники не заданы".into()
            } else {
                rule.sources.join(", ")
            }
        }
    };
    let sources_muted = rule.action == FirewallAction::Block || rule.sources.is_empty();
    let action_color = match rule.action {
        FirewallAction::Block => p.danger,
        FirewallAction::Restrict => p.warn,
    };
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .py(8.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(rule.proto.to_uppercase())
                .font(theme::mono(11.0, 400.0))
                .color(p.text)
                .w(58.0),
        )
        .child(
            text(rule.port.to_string())
                .font(theme::mono(11.0, 400.0))
                .color(p.text)
                .w(58.0),
        )
        .child(
            text(firewall_action_label(rule.action).to_string())
                .font(theme::font(11.5, 400.0))
                .color(action_color)
                .w(116.0)
                .truncate(),
        )
        .child(
            text(sources)
                .font(theme::mono(11.0, 400.0))
                .color(if sources_muted { p.muted } else { p.text })
                .grow(1.0)
                .min_w(0.0)
                .wrap_anywhere(),
        )
        .child(
            row().w(90.0).justify_end().child(
                button_small_with_icon("Убрать", NavIcon::Trash, p, BtnKind::DangerOutline)
                    .key(format!("fw-remove-{index}"))
                    .label(format!("Убрать правило {} порта {}", rule.proto, rule.port))
                    .disabled(s.fw_busy)
                    .on_press(move |s: &mut AppState| remove_fw_rule(s, index)),
            ),
        )
}

fn firewall_form(s: &AppState, p: &Palette) -> El {
    let mut form = col()
        .w_full()
        .gap(10.0)
        .px(14.0)
        .py(12.0)
        .fill(p.surface_alt)
        .border(1.0, p.border)
        .radius(12.0)
        .continuous_corners();
    let controls = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(18.0)
        .child(
            row()
                .items_center()
                .gap(8.0)
                .child(firewall_control_label("Действие", p))
                .child(
                    segmented(p)
                        .child(
                            segment("fw-action", "Блок", s.fw_action == FirewallAction::Block, p)
                                .key("fw-action-block")
                                .on_press(|s: &mut AppState| {
                                    set_fw_action(s, FirewallAction::Block)
                                }),
                        )
                        .child(
                            segment(
                                "fw-action",
                                "Ограничить",
                                s.fw_action == FirewallAction::Restrict,
                                p,
                            )
                            .key("fw-action-restrict")
                            .on_press(|s: &mut AppState| {
                                set_fw_action(s, FirewallAction::Restrict)
                            }),
                        ),
                ),
        )
        .child(
            row()
                .items_center()
                .gap(8.0)
                .child(firewall_control_label("Протокол", p))
                .child(
                    segmented(p)
                        .child(
                            segment("fw-proto", "TCP", s.fw_proto == "tcp", p)
                                .key("fw-proto-tcp")
                                .on_press(|s: &mut AppState| set_fw_proto(s, "tcp")),
                        )
                        .child(
                            segment("fw-proto", "UDP", s.fw_proto == "udp", p)
                                .key("fw-proto-udp")
                                .on_press(|s: &mut AppState| set_fw_proto(s, "udp")),
                        ),
                ),
        )
        .child(
            row()
                .items_center()
                .gap(8.0)
                .child(firewall_control_label("Порт", p))
                .child(
                    input(&s.fw_port, p, true)
                        .key("fw-port")
                        .label("Порт")
                        .w(120.0)
                        .placeholder("1..65535", p.muted)
                        .on_edit(|s: &mut AppState| &mut s.fw_port)
                        .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                            s.fw_form_error = None;
                        })
                        .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| add_fw_rule(s)),
                ),
        );

    form = form.child(controls);
    if s.fw_action == FirewallAction::Restrict {
        form = form.child(
            row()
                .key("fw-sources-row")
                .w_full()
                .items_center()
                .gap(10.0)
                .transition(motion::swap())
                .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
                .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT)
                .child(firewall_control_label("Источники через запятую", p))
                .child(
                    input(&s.fw_sources, p, true)
                        .key("fw-sources")
                        .label("Источники через запятую")
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .placeholder("192.0.2.0/24, 10.0.0.5", p.muted)
                        .on_edit(|s: &mut AppState| &mut s.fw_sources)
                        .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                            s.fw_form_error = None;
                        })
                        .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| add_fw_rule(s)),
                ),
        );
    }
    let hint = match s.fw_action {
        FirewallAction::Block => "Блокировка отбрасывает весь трафик на выбранный порт.",
        FirewallAction::Restrict => {
            "Ограничение пропускает трафик только с перечисленных IP-адресов или подсетей."
        }
    };
    form = form.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(12.0)
            .child(
                text(hint.to_string())
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted)
                    .wrap()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                button_small_with_icon("Добавить правило", NavIcon::Plus, p, BtnKind::Secondary)
                    .key("fw-add")
                    .label("Добавить правило в черновик")
                    .disabled(s.fw_busy)
                    .on_press(|s: &mut AppState| add_fw_rule(s)),
            ),
    );
    form
}

fn firewall_preview_block(preview: &trihelm_protocol::FirewallPreviewResponse, p: &Palette) -> El {
    let mut block = panel(p)
        .key("fw-preview-panel")
        .w_full()
        .gap(8.0)
        .padding(16.0)
        .transition(motion::swap())
        .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(10.0)
                .child(h2("Правила nftables", p))
                .child(el().grow(1.0))
                .child({
                    if preview.protected_ok {
                        el()
                    } else {
                        glyph(NavIcon::Warning, p.danger, 14.0)
                    }
                })
                .child(
                    text(if preview.protected_ok {
                        "Защищённые потоки не затронуты"
                    } else {
                        "Защищённые потоки затронуты"
                    })
                    .font(theme::font(11.5, 500.0))
                    .color(if preview.protected_ok {
                        p.muted
                    } else {
                        p.danger
                    }),
                ),
        );
    if !preview.warnings.is_empty() {
        block = block.child(warnings_block(&preview.warnings, p));
    }
    block.child(
        col()
            .key("fw-ruleset-preview")
            .w_full()
            .h(220.0)
            .scroll(ScrollSpec::default())
            .fill(p.surface_alt)
            .border(1.0, p.border)
            .radius(12.0)
            .continuous_corners()
            .px(14.0)
            .py(10.0)
            .child(
                text(preview.ruleset.clone())
                    .font(theme::mono(11.0, 400.0))
                    .color(p.text)
                    .wrap(),
            ),
    )
}

// ---------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------

fn connections_tab(s: &AppState, p: &Palette, compact: bool) -> El {
    let mut content = col().w_full().gap(0.0);
    if let Some(err) = &s.net_error {
        content = content.child(error_banner(
            format!("Не удалось загрузить сеть: {err}"),
            "connections-retry",
            p,
            retry_net,
        ));
    }
    if !s.net_loaded && s.net_error.is_none() {
        content = content.child(loading_line("Загружаем соединения…", p));
        return content;
    }
    let mut panel_el = panel(p).w_full().gap(0.0).padding(16.0);
    if s.net_connections.is_empty() {
        if s.net_error.is_none() {
            panel_el = panel_el.child(muted("Активных соединений нет.", p).wrap().py(8.0));
        }
        return content.child(panel_el);
    }
    panel_el = panel_el.child(
        text(plural(
            s.net_connections.len(),
            "соединение",
            "соединения",
            "соединений",
        ))
        .font(theme::mono(11.5, 400.0))
        .color(p.muted)
        .pb(8.0),
    );
    let mut table = col().w_full().min_w(700.0);
    table = table.child(table_header(&CONN_COLS, 8.0, p));
    for conn in &s.net_connections {
        let process = match (&conn.process, conn.pid) {
            (Some(name), Some(pid)) => format!("{name} · {pid}"),
            (Some(name), None) => name.clone(),
            _ => "нет".into(),
        };
        let process_missing = process == "нет";
        table = table.child(
            row()
                .w_full()
                .items_center()
                .gap(8.0)
                .py(8.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                .child(table_cell(
                    conn.proto.to_lowercase(),
                    CONN_COLS[0].1,
                    p,
                    true,
                    false,
                ))
                .child(table_cell(
                    addr_port_label(&conn.local_addr, conn.local_port),
                    CONN_COLS[1].1,
                    p,
                    true,
                    false,
                ))
                .child(table_cell(
                    addr_port_label(&conn.remote_addr, conn.remote_port),
                    CONN_COLS[2].1,
                    p,
                    true,
                    false,
                ))
                .child(table_cell(
                    conn_state(&conn.state),
                    CONN_COLS[3].1,
                    p,
                    false,
                    false,
                ))
                .child(table_cell(
                    process,
                    CONN_COLS[4].1,
                    p,
                    false,
                    process_missing,
                )),
        );
    }
    panel_el = panel_el.child(responsive_table(table, compact, 700.0));
    content.child(panel_el)
}

// ---------------------------------------------------------------------------
// Shared table helpers and labels
// ---------------------------------------------------------------------------

fn table_header(cols: &[(&str, f32)], gap: f32, p: &Palette) -> El {
    let mut row_el = row().w_full().items_center().gap(gap).py(6.0);
    for (title, width) in cols {
        row_el = row_el.child(
            text((*title).to_string())
                .font(theme::font(11.0, 400.0))
                .color(p.muted)
                .w(*width)
                .truncate(),
        );
    }
    row_el
}

fn table_cell(value: String, width: f32, p: &Palette, mono_font: bool, dim: bool) -> El {
    let style = if mono_font {
        theme::mono(11.0, 400.0)
    } else {
        theme::font(11.5, 400.0)
    };
    text(value)
        .font(style)
        .color(if dim { p.muted } else { p.text })
        .w(width)
        .truncate()
}

fn iface_state(state: &str) -> String {
    match state {
        "up" => "активен",
        "down" => "выключен",
        "unknown" => "неизвестно",
        "dormant" => "ожидание",
        "lowerlayerdown" => "ниже уровня",
        "notpresent" => "нет",
        other => other,
    }
    .to_string()
}

fn conn_state(state: &str) -> String {
    match state {
        "ESTABLISHED" => "активно",
        "TIME_WAIT" => "закрывается",
        "CLOSE_WAIT" => "закрывается",
        "SYN_SENT" => "подключение",
        "SYN_RECV" => "подключение",
        "FIN_WAIT1" | "FIN_WAIT2" | "LAST_ACK" | "CLOSING" => "завершается",
        "CLOSE" => "закрыто",
        "UNKNOWN" => "неизвестно",
        other => other,
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock;
    use crate::net::NetEvent;
    use trihelm_protocol::FirewallPreviewResponse;

    fn base_state() -> AppState {
        let mut s = AppState::new();
        s.screen = crate::app::Screen::Network;
        s.net_tab = NetworkTab::Firewall;
        let status = mock::demo_firewall_status();
        s.fw_draft = status.rules.clone();
        s.fw_status = Some(status);
        s.fw_status_loaded = true;
        s
    }

    fn app_view(s: &AppState, cx: &mut Cx<AppState>) -> El {
        view(s, cx, &theme::base_light())
    }

    fn click(rt: &mut rune::Runtime<AppState>, key: &str) {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("missing {key}"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
    }

    fn drain(rx: &mut tokio::sync::mpsc::UnboundedReceiver<NetCmd>) -> Vec<NetCmd> {
        let mut out = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            out.push(cmd);
        }
        out
    }

    #[test]
    fn port_validation_matches_server_rules() {
        assert_eq!(parse_firewall_port(" 8080 "), Ok(8080));
        assert_eq!(parse_firewall_port("1"), Ok(1));
        assert_eq!(parse_firewall_port("65535"), Ok(65535));
        assert!(
            parse_firewall_port("")
                .unwrap_err()
                .contains("Укажите порт")
        );
        assert!(
            parse_firewall_port("abc")
                .unwrap_err()
                .contains("числом от 1 до 65535")
        );
        assert!(parse_firewall_port("0").is_err());
        assert!(parse_firewall_port("65536").is_err());
        for port in ["22", "9443", "8787", "8788"] {
            let err = parse_firewall_port(port).unwrap_err();
            assert!(err.contains("защищён Trihelm"), "{err}");
        }
    }

    #[test]
    fn source_validation_accepts_cidrs_and_ipv6() {
        assert_eq!(
            parse_firewall_sources(" 192.0.2.0/24, 10.0.0.5 , 192.0.2.0/24 ").unwrap(),
            vec!["192.0.2.0/24".to_string(), "10.0.0.5".to_string()]
        );
        assert_eq!(
            parse_firewall_sources("2001:db8::/32").unwrap(),
            vec!["2001:db8::/32".to_string()]
        );
        assert!(
            parse_firewall_sources("")
                .unwrap_err()
                .contains("через запятую")
        );
        assert!(
            parse_firewall_sources("10.0.0.0/33")
                .unwrap_err()
                .contains("вне диапазона")
        );
        assert!(
            parse_firewall_sources("10.0.0.999")
                .unwrap_err()
                .contains("IP")
        );
        assert!(
            parse_firewall_sources("2001:db8::/129")
                .unwrap_err()
                .contains("вне диапазона")
        );
        assert!(parse_firewall_sources("10.0.0.0/").is_err());
        assert!(parse_firewall_sources("10.0.0.0/8/8").is_err());
    }

    #[test]
    fn build_rule_handles_block_restrict_duplicates_and_ids() {
        let draft = vec![FirewallRule {
            id: "tcp-8080".into(),
            action: FirewallAction::Block,
            proto: "tcp".into(),
            port: 8080,
            sources: Vec::new(),
        }];
        let err = build_firewall_rule(&draft, FirewallAction::Block, "tcp", "8080", "10.0.0.1")
            .unwrap_err();
        assert!(err.contains("уже есть"));

        let block = build_firewall_rule(
            &draft,
            FirewallAction::Block,
            "tcp",
            "9090",
            "10.0.0.1, 10.0.0.2",
        )
        .unwrap();
        assert_eq!(block.id, "tcp-9090");
        assert!(block.sources.is_empty());

        let err =
            build_firewall_rule(&draft, FirewallAction::Restrict, "udp", "5353", "  ").unwrap_err();
        assert!(err.contains("через запятую"));

        let restrict = build_firewall_rule(
            &draft,
            FirewallAction::Restrict,
            "udp",
            "5353",
            "192.0.2.0/24",
        )
        .unwrap();
        assert_eq!(restrict.id, "udp-5353");
        assert_eq!(restrict.sources, vec!["192.0.2.0/24".to_string()]);

        // An existing rule id with a different port forces a suffix instead of a duplicate id.
        let colliding = vec![FirewallRule {
            id: "tcp-9090".into(),
            action: FirewallAction::Block,
            proto: "udp".into(),
            port: 1,
            sources: Vec::new(),
        }];
        assert_eq!(next_firewall_rule_id(&colliding, "tcp", 9090), "tcp-9090-2");
    }

    #[test]
    fn draft_form_adds_removes_and_validates_locally() {
        let mut s = base_state();
        s.fw_preview = Some(mock::demo_firewall_preview());
        s.fw_port = TextEdit::new("99999");
        add_fw_rule(&mut s);
        assert!(s.fw_form_error.as_deref().unwrap().contains("65535"));
        assert_eq!(s.fw_draft.len(), 3);

        s.fw_action = FirewallAction::Block;
        s.fw_proto = "tcp".into();
        s.fw_port = TextEdit::new("8081");
        s.fw_sources = TextEdit::new("ignored");
        add_fw_rule(&mut s);
        assert!(s.fw_form_error.is_none());
        assert_eq!(s.fw_draft.len(), 4);
        assert_eq!(s.fw_draft[3].id, "tcp-8081");
        assert_eq!(s.fw_draft[3].port, 8081);
        assert!(s.fw_draft[3].sources.is_empty());
        assert!(s.fw_port.text.is_empty());
        assert!(s.fw_sources.text.is_empty());
        assert!(s.fw_preview.is_none());

        set_fw_action(&mut s, FirewallAction::Restrict);
        set_fw_proto(&mut s, "udp");
        s.fw_port = TextEdit::new("5353");
        s.fw_sources = TextEdit::new("192.0.2.0/24, 10.0.0.5");
        add_fw_rule(&mut s);
        assert_eq!(s.fw_draft.len(), 5);
        let added = s.fw_draft.last().unwrap();
        assert_eq!(added.action, FirewallAction::Restrict);
        assert_eq!(added.proto, "udp");
        assert_eq!(
            added.sources,
            vec!["192.0.2.0/24".to_string(), "10.0.0.5".to_string()]
        );

        remove_fw_rule(&mut s, 0);
        assert_eq!(s.fw_draft.len(), 4);
        assert!(s.fw_draft.iter().all(|rule| rule.id != "block-telnet"));

        s.fw_busy = true;
        s.fw_port = TextEdit::new("9000");
        add_fw_rule(&mut s);
        remove_fw_rule(&mut s, 0);
        assert_eq!(s.fw_draft.len(), 4);
        assert_eq!(s.fw_port.text, "9000");
        set_fw_action(&mut s, FirewallAction::Block);
        assert_eq!(s.fw_action, FirewallAction::Restrict);
    }

    #[test]
    fn preview_apply_confirm_and_cancel_commands_and_guards() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = base_state();
        s.cmd_tx = Some(tx);
        s.fw_form_error = Some("old".into());

        request_fw_preview(&mut s);
        assert!(s.fw_busy);
        assert!(s.fw_form_error.is_none());
        assert!(s.fw_preview.is_none());
        match drain(&mut rx).as_slice() {
            [NetCmd::FirewallPreview { rules }] => assert_eq!(rules, &s.fw_draft),
            other => panic!("unexpected commands: {other:?}"),
        }
        request_fw_preview(&mut s);
        assert!(drain(&mut rx).is_empty());

        s.fw_busy = false;
        open_fw_apply_confirm(&mut s);
        let confirm = s.confirm.as_ref().expect("confirm dialog");
        assert_eq!(confirm.confirm_label, "Применить");
        assert!(confirm.danger);
        assert!(confirm.message.contains("минуты"));
        assert!(matches!(
            &confirm.action,
            PendingAction::FirewallApply { rules } if rules == &s.fw_draft
        ));
        assert!(!s.fw_busy);
        s.confirm = None;

        // Pending transaction blocks a second apply confirmation.
        s.fw_status.as_mut().unwrap().pending = Some(mock::demo_firewall_pending());
        open_fw_apply_confirm(&mut s);
        assert!(s.confirm.is_none());

        confirm_pending_fw(&mut s);
        assert!(s.fw_busy);
        match drain(&mut rx).as_slice() {
            [NetCmd::FirewallConfirm { tx_id }] => {
                assert_eq!(tx_id, "7c41a9e2-3b64-4d0a-9f18-2c6e5a1b8d03")
            }
            other => panic!("unexpected commands: {other:?}"),
        }
        s.fw_busy = false;

        cancel_pending_fw(&mut s);
        assert!(s.fw_busy);
        match drain(&mut rx).as_slice() {
            [NetCmd::FirewallCancel { tx_id }] => {
                assert_eq!(tx_id, "7c41a9e2-3b64-4d0a-9f18-2c6e5a1b8d03")
            }
            other => panic!("unexpected commands: {other:?}"),
        }
        s.fw_busy = true;
        confirm_pending_fw(&mut s);
        cancel_pending_fw(&mut s);
        refresh_fw(&mut s);
        assert!(drain(&mut rx).is_empty());

        s.fw_busy = false;
        s.fw_status_error = Some("old".into());
        refresh_fw(&mut s);
        assert!(s.fw_status_error.is_none());
        assert!(matches!(drain(&mut rx)[0], NetCmd::FirewallStatus));
    }

    #[test]
    fn ports_firewall_match_and_labels() {
        let rules = mock::demo_firewall_status().rules;
        assert_eq!(
            firewall_port_match(&rules, "tcp", 4096),
            Some(FirewallAction::Restrict)
        );
        assert_eq!(
            firewall_port_match(&rules, "TCP", 23),
            Some(FirewallAction::Block)
        );
        assert_eq!(firewall_port_match(&rules, "udp", 23), None);
        assert_eq!(firewall_port_match(&rules, "tcp", 22), None);
        assert_eq!(
            firewall_port_label(Some(FirewallAction::Block), true),
            "блокировка"
        );
        assert_eq!(
            firewall_port_label(Some(FirewallAction::Restrict), true),
            "ограничение"
        );
        assert_eq!(firewall_port_label(None, true), "нет правил");
        assert_eq!(firewall_port_label(None, false), "нет данных");
    }

    #[test]
    fn firewall_tab_is_hidden_when_capability_is_disabled() {
        let mut s = AppState::new();
        crate::app::scene_network(&mut s);
        s.info.as_mut().unwrap().capabilities.firewall = false;
        s.net_tab = NetworkTab::Firewall;
        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("net-tab-firewall").is_none());
        // Falls back to the first available tab instead of rendering an error panel.
        assert!(rt.find("net-tab-topology").is_some());
        assert!(rt.find("network-topology-error").is_none());
    }

    #[test]
    fn network_tab_switches_to_firewall_and_renders_sections() {
        let mut s = AppState::new();
        crate::app::scene_network(&mut s);
        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        click(&mut rt, "net-tab-firewall");
        assert_eq!(rt.state.net_tab, NetworkTab::Firewall);
        assert_eq!(NetworkTab::Firewall.label(), "Защита");
        assert!(rt.find("fw-port").is_some());
        assert!(rt.find("fw-add").is_some());
        assert!(rt.find("fw-preview").is_some());
        assert!(rt.find("fw-apply").is_some());
        // Block hides the sources field; restrict shows it.
        assert!(rt.find("fw-sources").is_none());
        click(&mut rt, "fw-action-restrict");
        rt.frame(0.0);
        assert_eq!(rt.state.fw_action, FirewallAction::Restrict);
        assert!(rt.find("fw-sources").is_some());
        click(&mut rt, "fw-proto-udp");
        rt.frame(0.0);
        assert_eq!(rt.state.fw_proto, "udp");
        click(&mut rt, "net-tab-ports");
        assert_eq!(rt.state.net_tab, NetworkTab::Ports);
    }

    #[test]
    fn firewall_scene_renders_pending_preview_and_adds_rule() {
        let mut s = AppState::new();
        crate::app::scene_network_firewall(&mut s);
        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        for key in [
            "fw-refresh",
            "fw-confirm",
            "fw-cancel",
            "fw-remove-0",
            "fw-port",
            "fw-sources",
            "fw-add",
            "fw-preview",
            "fw-apply",
            "fw-ruleset-preview",
        ] {
            assert!(rt.find(key).is_some(), "missing {key}");
        }
        // Apply stays disabled while a transaction is pending.
        assert!(rt.find("fw-ruleset-preview").is_some());
        assert_eq!(rt.state.fw_draft.len(), 3);
        click(&mut rt, "fw-add");
        rt.frame(0.0);
        assert_eq!(rt.state.fw_draft.len(), 4);
        assert_eq!(rt.state.fw_draft[3].port, 5432);
        assert_eq!(
            rt.state.fw_draft[3].sources,
            vec!["192.0.2.0/24".to_string()]
        );
        assert!(rt.state.fw_port.text.is_empty());
    }

    #[test]
    fn firewall_workflow_dispatches_apply_confirm_and_step_up_replay() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        crate::app::scene_network_firewall(&mut s);
        // Clear pending so apply is allowed, keep preview/rules.
        if let Some(status) = &mut s.fw_status {
            status.pending = None;
        }
        s.cmd_tx = Some(tx);
        let expected_rules = s.fw_draft.clone();
        open_fw_apply_confirm(&mut s);
        let dialog_action = s.confirm.as_ref().unwrap().action.clone();
        assert!(matches!(
            &dialog_action,
            PendingAction::FirewallApply { rules } if rules == &expected_rules
        ));
        let mut rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        click(&mut rt, "confirm-ok");
        assert!(rt.state.confirm.is_none());
        assert!(rt.state.fw_busy);
        match drain(&mut rx).as_slice() {
            [NetCmd::FirewallApply { rules }] => assert_eq!(rules, &expected_rules),
            other => panic!("unexpected commands: {other:?}"),
        }

        // Server answers 1003: the worker raises StepUpRequired, then replays via StepUpAnd.
        rt.state
            .apply_event(NetEvent::StepUpRequired(PendingAction::FirewallApply {
                rules: expected_rules.clone(),
            }));
        rt.invalidate();
        rt.frame(0.0);
        let dialog = rt.state.step_up.as_ref().expect("step-up dialog");
        assert!(dialog.message.contains("защиты портов"));
        rt.state.step_up_code = TextEdit::new("123456");
        click(&mut rt, "stepup-ok");
        match drain(&mut rx).as_slice() {
            [
                NetCmd::StepUpAnd {
                    action,
                    code,
                    method,
                },
            ] => {
                assert_eq!(code, "123456");
                assert_eq!(method, &trihelm_protocol::MfaMethod::Totp);
                match action {
                    PendingAction::FirewallApply { rules } => assert_eq!(rules, &expected_rules),
                    other => panic!("unexpected replay action: {other:?}"),
                }
            }
            other => panic!("unexpected commands: {other:?}"),
        }

        // Replay success closes the flow and refreshes via events.
        rt.state.apply_event(NetEvent::StepUpSucceeded);
        rt.state.apply_event(NetEvent::FirewallApplied {
            tx_id: "tx-1".into(),
            expires_at_ms: 1_800_000_060_000,
        });
        assert!(!rt.state.fw_busy);
        assert!(rt.state.fw_preview.is_none());
        assert_eq!(
            rt.state.toast.as_ref().unwrap().kind,
            crate::net::ToastKind::Success
        );
    }

    #[test]
    fn firewall_pending_confirm_uses_step_up_and_cancel_releases_busy() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        crate::app::scene_network_firewall(&mut s);
        s.cmd_tx = Some(tx);
        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        click(&mut rt, "fw-confirm");
        assert!(rt.state.fw_busy);
        match drain(&mut rx).as_slice() {
            [NetCmd::FirewallConfirm { tx_id }] => {
                assert_eq!(tx_id, "7c41a9e2-3b64-4d0a-9f18-2c6e5a1b8d03")
            }
            other => panic!("unexpected commands: {other:?}"),
        }
        rt.state
            .apply_event(NetEvent::StepUpRequired(PendingAction::FirewallConfirm {
                tx_id: "7c41a9e2-3b64-4d0a-9f18-2c6e5a1b8d03".into(),
            }));
        rt.invalidate();
        rt.frame(0.0);
        assert!(rt.state.step_up.is_some());
        rt.state.cancel_step_up();
        assert!(rt.state.step_up.is_none());
        assert!(!rt.state.fw_busy);
    }

    #[test]
    fn firewall_events_and_preview_block_update_state() {
        let mut s = base_state();
        s.fw_busy = true;
        s.fw_form_error = Some("old".into());
        let preview = FirewallPreviewResponse {
            ruleset: "table inet trihelm {}".into(),
            warnings: vec!["порт 23 привилегированный".into()],
            protected_ok: false,
        };
        s.apply_event(NetEvent::FirewallPreview(preview.clone()));
        assert!(!s.fw_busy);
        assert!(s.fw_form_error.is_none());
        assert_eq!(s.fw_preview, Some(preview.clone()));

        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("fw-ruleset-preview").is_some());
        assert!(rt.find("fw-preview").is_some());
    }
}
