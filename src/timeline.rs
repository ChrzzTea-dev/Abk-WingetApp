//! Versionsverlauf als Branch-Grafik (master / hotfix).

use eframe::egui::{self, Color32};

use crate::history::HistoryEntry;

// ---------------------------------------------------------------------------
// Versionsverlauf als Branch-Grafik (wie bei Git-Flow)
// ---------------------------------------------------------------------------
//
// Alles wird aus der Versionsliste (CHANGELOG.md + GitHub-Releases) abgeleitet: Versionen mit Patch-Stelle 0
// (0.5.0, 0.6.0 ...) sind Releases auf der "master"-Linie. Versionen mit
// Patch-Stelle > 0 (0.5.1 ... 0.5.4) zweigen als "hotfix" von ihrem Release
// ab. Neue Einträge erscheinen automatisch in der Grafik.

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum TlLane {
    Master,
    Hotfix,
}

pub(crate) struct TlNode {
    /// Index in der Versionsliste (0 = neueste Version).
    pub(crate) idx: usize,
    pub(crate) x: f32,
    pub(crate) lane: TlLane,
    /// Beim ersten Hotfix einer Gruppe: x-Position des Master-Releases,
    /// von dem abgezweigt wird.
    pub(crate) branch_from_x: Option<f32>,
}

/// "0.5.3" -> (0, 5, 3)
pub(crate) fn parse_semver(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split('.').map(|p| p.trim().parse::<u32>().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

/// Berechnet die x-Positionen aller Knoten (älteste Version links) und die
/// benötigte Gesamtbreite.
pub(crate) fn timeline_layout(history: &[HistoryEntry]) -> (Vec<TlNode>, f32) {
    const START_X: f32 = 130.0; // Platz für die Linien-Beschriftung links
    const STEP: f32 = 110.0; // Abstand zwischen Master-Releases
    const HOTFIX_OFFSET: f32 = 72.0; // erster Hotfix rechts neben seinem Release
    const HOTFIX_STEP: f32 = 84.0;

    let mut nodes = Vec::new();
    let mut cursor = START_X;
    // (major, minor, x, Anzahl bisheriger Hotfixes)
    let mut base: Option<(u32, u32, f32, usize)> = None;

    for idx in (0..history.len()).rev() {
        let version = parse_semver(&history[idx].version);
        let hotfix_base = match (version, base) {
            (Some((maj, min, patch)), Some((bmaj, bmin, bx, count))) if patch > 0 && maj == bmaj && min == bmin => {
                Some((bx, count))
            }
            _ => None,
        };
        match hotfix_base {
            Some((bx, count)) => {
                let x = bx + HOTFIX_OFFSET + count as f32 * HOTFIX_STEP;
                nodes.push(TlNode {
                    idx,
                    x,
                    lane: TlLane::Hotfix,
                    branch_from_x: (count == 0).then_some(bx),
                });
                if let Some(b) = base.as_mut() {
                    b.3 += 1;
                }
                // Der nächste Master-Release darf nicht unter den Hotfixes liegen.
                cursor = cursor.max(x + 70.0);
            }
            None => {
                nodes.push(TlNode {
                    idx,
                    x: cursor,
                    lane: TlLane::Master,
                    branch_from_x: None,
                });
                if let Some((maj, min, _)) = version {
                    base = Some((maj, min, cursor, 0));
                }
                cursor += STEP;
            }
        }
    }
    (nodes, cursor + 30.0)
}

/// Zeichnet die Grafik und liefert den Index der angeklickten Version.
pub(crate) fn draw_version_graph(
    ui: &mut egui::Ui,
    history: &[HistoryEntry],
    selected: usize,
    accent: Color32,
) -> Option<usize> {
    const HEIGHT: f32 = 250.0;
    const HOTFIX_Y: f32 = 84.0;
    const MASTER_Y: f32 = 196.0;
    const NODE_R: f32 = 12.0;

    let purple = Color32::from_rgb(160, 120, 235);
    let orange = Color32::from_rgb(255, 112, 82);
    let edge = if ui.visuals().dark_mode {
        Color32::from_rgb(222, 224, 230)
    } else {
        Color32::from_rgb(58, 58, 58)
    };
    let line = egui::Stroke::new(3.0_f32, edge);

    let (nodes, content_w) = timeline_layout(history);
    let width = content_w.max(ui.available_width());
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, HEIGHT), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let pos = |x: f32, y: f32| egui::pos2(rect.min.x + x, rect.min.y + y);
    let lane_y = |lane: TlLane| if lane == TlLane::Master { MASTER_Y } else { HOTFIX_Y };
    let lane_color = |lane: TlLane| if lane == TlLane::Master { purple } else { orange };

    // --- Linien: Master durchgehend, Hotfix-Bahn gepunktet ---
    painter.line_segment([pos(96.0, MASTER_Y), pos(width - 10.0, MASTER_Y)], line);
    let mut dot_x = 100.0;
    while dot_x < width - 10.0 {
        painter.circle_filled(pos(dot_x, HOTFIX_Y), 1.6, Color32::GRAY);
        dot_x += 9.0;
    }

    // --- Hotfix-Äste: Kurve vom Release nach oben, dann gerade durch die Hotfixes ---
    let mut prev_hotfix: Option<egui::Pos2> = None;
    for node in nodes.iter().filter(|n| n.lane == TlLane::Hotfix) {
        let to = pos(node.x, HOTFIX_Y);
        match (node.branch_from_x, prev_hotfix) {
            (Some(bx), _) => {
                let from = pos(bx, MASTER_Y);
                let d = (to.x - from.x) * 0.55;
                let (c1, c2) = (egui::pos2(from.x + d, from.y), egui::pos2(to.x - d, to.y));
                let points: Vec<egui::Pos2> = (0..=28)
                    .map(|i| {
                        let t = i as f32 / 28.0;
                        let u = 1.0 - t;
                        egui::pos2(
                            u * u * u * from.x + 3.0 * u * u * t * c1.x + 3.0 * u * t * t * c2.x + t * t * t * to.x,
                            u * u * u * from.y + 3.0 * u * u * t * c1.y + 3.0 * u * t * t * c2.y + t * t * t * to.y,
                        )
                    })
                    .collect();
                painter.add(egui::Shape::line(points, line));
            }
            (None, Some(prev)) => {
                painter.line_segment([prev, to], line);
            }
            _ => {}
        }
        prev_hotfix = Some(to);
    }

    // --- Lane-Beschriftung links ---
    for (lane, text) in [(TlLane::Hotfix, "hotfix"), (TlLane::Master, "master")] {
        let center = pos(52.0, lane_y(lane));
        let r = egui::Rect::from_center_size(center, egui::vec2(88.0, 30.0));
        painter.rect_filled(r.expand(2.5), 5.0, edge);
        painter.rect_filled(r, 4.0, lane_color(lane));
        painter.text(
            center,
            egui::Align2::CENTER_CENTER,
            text,
            egui::FontId::proportional(15.0),
            Color32::BLACK,
        );
    }

    // --- Knoten, Versions-Schilder und Pfeile ---
    let mut clicked = None;
    for node in &nodes {
        let entry = &history[node.idx];
        let y = lane_y(node.lane);
        let color = lane_color(node.lane);
        let center = pos(node.x, y);
        let is_selected = node.idx == selected;

        let hit = ui.interact(
            egui::Rect::from_center_size(egui::pos2(center.x, center.y - 26.0), egui::vec2(72.0, 80.0)),
            ui.id().with(("timeline_node", node.idx)),
            egui::Sense::click(),
        );
        let hovered = hit.hovered();
        if hit.clicked() {
            clicked = Some(node.idx);
        }
        hit.on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(format!("{}  ·  {}", entry.version, entry.date));

        // Schild über dem Knoten
        let tag_w = 16.0 + entry.version.chars().count() as f32 * 8.0;
        let tag_center = egui::pos2(center.x, center.y - 50.0);
        let tag = egui::Rect::from_center_size(tag_center, egui::vec2(tag_w, 24.0));
        let border = if is_selected { accent } else { edge };
        painter.rect_filled(tag.expand(if is_selected { 3.5 } else { 2.5 }), 5.0, border);
        painter.rect_filled(tag, 4.0, color);
        painter.text(
            tag_center,
            egui::Align2::CENTER_CENTER,
            &entry.version,
            egui::FontId::proportional(14.0),
            Color32::BLACK,
        );

        // Pfeil vom Schild zum Knoten
        let top = egui::pos2(center.x, tag.max.y + 6.0);
        let tip = egui::pos2(center.x, center.y - NODE_R - 5.0);
        let arrow = egui::Stroke::new(2.5_f32, edge);
        painter.line_segment([top, tip], arrow);
        painter.line_segment([tip, egui::pos2(tip.x - 6.0, tip.y - 6.0)], arrow);
        painter.line_segment([tip, egui::pos2(tip.x + 6.0, tip.y - 6.0)], arrow);

        // Knoten
        if is_selected {
            painter.circle_stroke(center, NODE_R + 6.0, egui::Stroke::new(3.0_f32, accent));
        }
        let r = if hovered { NODE_R + 2.0 } else { NODE_R };
        painter.circle(center, r, color, egui::Stroke::new(3.0_f32, edge));
    }
    clicked
}
