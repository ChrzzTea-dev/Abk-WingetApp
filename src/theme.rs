//! Erscheinungsbild der App: Farbpalette (hell/dunkel), Farbverlauf im
//! Hintergrund, "Glas"-Karten, Schrift und egui-Style.
//!
//! Alle Farben der Oberfläche kommen aus der `Palette`. Die UI-Dateien
//! benutzen nie feste Farben, sondern immer `p.card`, `p.text_muted` usw. -
//! so sehen helles und dunkles Design automatisch stimmig aus.

use eframe::egui::{self, Color32, FontFamily, FontId, Rounding, Stroke};

/// Standard-Akzentfarbe (Aqua, "Frutiger Aero"). Lässt sich in den Einstellungen ändern.
pub(crate) const DEFAULT_ACCENT: Color32 = Color32::from_rgb(0, 160, 200);

// Alte Farbkonstanten - bleiben erhalten, weil andere Module (z. B.
// remote_ui.rs) sie über `crate::GREEN` usw. benutzen können.
#[allow(dead_code)]
pub(crate) const TERM_BG: Color32 = Color32::from_rgb(24, 26, 31);
#[allow(dead_code)]
pub(crate) const AMBER: Color32 = Color32::from_rgb(220, 150, 30);
#[allow(dead_code)]
pub(crate) const GREEN: Color32 = Color32::from_rgb(46, 160, 90);
#[allow(dead_code)]
pub(crate) const RED: Color32 = Color32::from_rgb(205, 65, 65);

/// Rundung von Karten (große Flächen) und von Bedienelementen.
pub(crate) const CARD_ROUNDING: f32 = 18.0;
pub(crate) const WIDGET_ROUNDING: f32 = 10.0;

/// Name der halbfetten Schriftfamilie (Überschriften, Zahlen, Buttons).
const SEMIBOLD: &str = "semibold";

/// RGBA ohne Vormultiplikation (lesbarer als `from_rgba_unmultiplied`).
const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Color32 {
    // Vormultiplizieren wie egui intern (Näherung, reicht für feste Werte).
    Color32::from_rgba_premultiplied(
        ((r as u16 * a as u16) / 255) as u8,
        ((g as u16 * a as u16) / 255) as u8,
        ((b as u16 * a as u16) / 255) as u8,
        a,
    )
}

/// Hintergrund der App.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Background {
    /// Ruhiger, fester Farbverlauf ohne Muster und ohne Bewegung (Standard).
    Clean,
    /// "Frutiger Aero": Himmel und Wasser mit Lichtnetz, optional bewegt.
    Aero,
}

#[derive(Clone, Copy)]
pub(crate) struct Palette {
    pub(crate) dark: bool,
    /// Zeit in Sekunden für das bewegte Wasser (0 = stehendes Bild).
    pub(crate) time: f32,
    /// Welcher Hintergrund gezeichnet wird.
    pub(crate) background: Background,
    /// Farbverlauf des Fensterhintergrunds (oben links, oben rechts,
    /// unten links, unten rechts).
    pub(crate) gradient: [Color32; 4],
    /// Seitenleiste: Glas über dem Verlauf.
    pub(crate) sidebar: Color32,
    /// Karten: halbtransparentes Glas.
    pub(crate) card: Color32,
    /// Heller Rand der Glas-Karten.
    pub(crate) card_stroke: Color32,
    /// Flächen innerhalb von Karten (Eingabefelder, Nebenbuttons, Kacheln).
    pub(crate) raised: Color32,
    /// Dezente Linien (Tabellen-Trenner).
    pub(crate) border: Color32,
    pub(crate) text: Color32,
    pub(crate) text_muted: Color32,
    pub(crate) text_faint: Color32,
    pub(crate) accent: Color32,
    /// Zweite Farbe für Schnellaktionen (Blau neben dem lila Akzent).
    pub(crate) accent2: Color32,
    /// Textfarbe auf Akzent-Flächen (weiß oder dunkel, je nach Helligkeit).
    pub(crate) on_accent: Color32,
    pub(crate) success: Color32,
    pub(crate) warning: Color32,
    pub(crate) danger: Color32,
    /// Hintergrund der Aktivitätskonsole - immer dunkel.
    pub(crate) terminal: Color32,
}

impl Palette {
    pub(crate) fn new(dark: bool, accent: Color32) -> Self {
        let on_accent = if luminance(accent) > 0.6 {
            Color32::from_rgb(24, 24, 36)
        } else {
            Color32::WHITE
        };
        if dark {
            Self {
                dark,
                time: 0.0,
                background: Background::Clean,
                gradient: [
                    Color32::from_rgb(6, 26, 56),
                    Color32::from_rgb(12, 40, 78),
                    Color32::from_rgb(0, 58, 80),
                    Color32::from_rgb(2, 46, 70),
                ],
                sidebar: rgba(255, 255, 255, 8),
                card: rgba(255, 255, 255, 7),
                card_stroke: rgba(255, 255, 255, 52),
                raised: rgba(255, 255, 255, 18),
                border: rgba(255, 255, 255, 22),
                text: Color32::from_rgb(232, 250, 255),
                text_muted: Color32::from_rgb(160, 205, 220),
                text_faint: Color32::from_rgb(108, 156, 176),
                accent,
                accent2: Color32::from_rgb(150, 220, 40),
                on_accent,
                success: Color32::from_rgb(64, 214, 136),
                warning: Color32::from_rgb(245, 190, 70),
                danger: Color32::from_rgb(248, 118, 118),
                terminal: Color32::from_rgb(2, 20, 32),
            }
        } else {
            Self {
                dark,
                time: 0.0,
                background: Background::Clean,
                gradient: [
                    Color32::from_rgb(110, 190, 255),
                    Color32::from_rgb(150, 212, 255),
                    Color32::from_rgb(20, 190, 220),
                    Color32::from_rgb(40, 205, 215),
                ],
                sidebar: rgba(255, 255, 255, 45),
                card: rgba(255, 255, 255, 28),
                card_stroke: rgba(255, 255, 255, 235),
                raised: rgba(255, 255, 255, 95),
                border: rgba(0, 80, 120, 40),
                text: Color32::from_rgb(6, 38, 60),
                text_muted: Color32::from_rgb(34, 80, 104),
                text_faint: Color32::from_rgb(80, 124, 146),
                accent,
                accent2: Color32::from_rgb(110, 190, 10),
                on_accent,
                success: Color32::from_rgb(22, 163, 74),
                warning: Color32::from_rgb(202, 138, 4),
                danger: Color32::from_rgb(220, 50, 70),
                terminal: Color32::from_rgb(4, 44, 64),
            }
        }
    }

    /// Palette für den gewählten Hintergrund. Beim ruhigen Standard-Hintergrund
    /// sind die Kacheln deutlich deckender, damit sie sich abheben.
    pub(crate) fn with_background(mut self, background: Background) -> Self {
        self.background = background;
        if background == Background::Clean {
            if self.dark {
                self.sidebar = rgba(255, 255, 255, 8);
                self.card = rgba(255, 255, 255, 12);
                self.card_stroke = rgba(255, 255, 255, 26);
                self.raised = rgba(255, 255, 255, 16);
                self.border = rgba(255, 255, 255, 18);
            } else {
                self.sidebar = rgba(255, 255, 255, 150);
                self.card = rgba(255, 255, 255, 200);
                self.card_stroke = rgba(0, 70, 110, 26);
                self.raised = rgba(236, 243, 248, 230);
                self.border = rgba(0, 70, 110, 24);
            }
        }
        self
    }

    /// Farbe als zarte, durchscheinende Fläche (Pillen, Schnellaktionen,
    /// aktive Navigation).
    pub(crate) fn tint(&self, color: Color32) -> Color32 {
        with_alpha(color, if self.dark { 60 } else { 42 })
    }

    /// Wie `tint`, nur kräftiger (Hover).
    pub(crate) fn tint_strong(&self, color: Color32) -> Color32 {
        with_alpha(color, if self.dark { 95 } else { 72 })
    }
}

/// Gleiche Farbe mit anderer Deckkraft.
pub(crate) fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    let [r, g, b, _] = color.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, alpha)
}

/// Relative Helligkeit 0..1 (für die Textfarbe auf Akzent-Flächen).
fn luminance(c: Color32) -> f32 {
    (0.2126 * c.r() as f32 + 0.7152 * c.g() as f32 + 0.0722 * c.b() as f32) / 255.0
}

/// Mischt zwei Farben (inkl. Deckkraft): `t = 0` -> `a`, `t = 1` -> `b`.
pub(crate) fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let a = a.to_srgba_unmultiplied();
    let b = b.to_srgba_unmultiplied();
    let l = |i: usize| (a[i] as f32 + (b[i] as f32 - a[i] as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(l(0), l(1), l(2), l(3))
}

/// Halbfette Schrift in der gewünschten Größe.
pub(crate) fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD.into()))
}

/// Farbe des Fensterhintergrunds an einer Bildschirmposition.
///
/// Stil "Frutiger Aero": oben Himmel mit Sonne, unten türkises Wasser mit
/// Lichtnetz (Kaustik) wie am Boden eines Pools. Alles ist berechnet - deshalb
/// können die Glas-Kacheln zeigen, was "hinter" ihnen liegt, inklusive
/// Lichtbrechung am Rand, ohne echte Shader.
pub(crate) fn bg_color_at(p: &Palette, screen: egui::Rect, pos: egui::Pos2) -> [f32; 3] {
    let x = ((pos.x - screen.left()) / screen.width().max(1.0)).clamp(-0.5, 1.5);
    let y = ((pos.y - screen.top()) / screen.height().max(1.0)).clamp(-0.5, 1.5);
    if p.background == Background::Clean {
        return clean_color_at(p.dark, x, y, screen);
    }
    let t = p.time;
    let rgb = |c: Color32| [c.r() as f32, c.g() as f32, c.b() as f32];
    let lerp3 = |a: [f32; 3], b: [f32; 3], k: f32| {
        let k = k.clamp(0.0, 1.0);
        [
            a[0] + (b[0] - a[0]) * k,
            a[1] + (b[1] - a[1]) * k,
            a[2] + (b[2] - a[2]) * k,
        ]
    };
    let smooth = |e0: f32, e1: f32, v: f32| {
        let k = ((v - e0) / (e1 - e0)).clamp(0.0, 1.0);
        k * k * (3.0 - 2.0 * k)
    };
    let (xc, yc) = (x.clamp(0.0, 1.0), y.clamp(0.0, 1.0));
    let [tl, tr, bl, br] = p.gradient;

    // Himmel (oben) und Wasser (unten), weicher Übergang am "Horizont".
    let sky = lerp3(rgb(tl), rgb(tr), xc);
    let water = lerp3(rgb(bl), rgb(br), xc);
    let horizon = 0.30 + 0.03 * (x * 3.0 + 0.5).sin();
    let w = smooth(horizon - 0.06, horizon + 0.10, y);
    let mut c = lerp3(sky, water, w);
    // Wasser wird nach unten tiefer/kräftiger.
    let deep = if p.dark { [0.0, 30.0, 50.0] } else { [0.0, 150.0, 200.0] };
    c = lerp3(c, deep, w * smooth(0.4, 1.3, yc) * 0.6);

    let aspect = screen.width() / screen.height().max(1.0);
    let mut glow = |cx: f32, cy: f32, r: f32, color: [f32; 3], alpha: f32| {
        let d = (((x - cx) * aspect).powi(2) + (y - cy).powi(2)).sqrt() / r;
        if d < 1.0 {
            c = lerp3(c, color, alpha * (1.0 - d).powf(1.5));
        }
    };
    if p.dark {
        // Nacht: Mondlicht oben rechts, Poolbeleuchtung unten.
        glow(0.86, 0.06, 0.35, [150.0, 200.0, 255.0], 0.30);
        glow(0.45, 1.05, 0.70, [0.0, 170.0, 200.0], 0.45);
    } else {
        // Sonne oben links, heller Dunst über dem Wasser.
        glow(0.06, 0.02, 0.60, [255.0, 252.0, 235.0], 0.85);
        glow(0.70, horizon, 0.55, [235.0, 250.0, 255.0], 0.35);
    }

    // Weiche Wolken im Himmel (nur hell).
    if !p.dark {
        let cloud = |cx: f32, cy: f32, rx: f32, ry: f32| {
            let d = ((x - cx) / rx).powi(2) + ((y - cy) / ry).powi(2);
            (1.0 - d).max(0.0).powf(1.4)
        };
        let k = cloud(0.42, 0.10, 0.16, 0.06)
            .max(cloud(0.52, 0.08, 0.12, 0.07))
            .max(cloud(0.80, 0.18, 0.18, 0.05))
            .max(cloud(0.90, 0.14, 0.09, 0.06));
        c = lerp3(c, [255.0, 255.0, 255.0], k * 0.75 * (1.0 - w));
    }

    // Kaustik: helles Lichtnetz im Wasser, nach unten größer (Perspektive).
    if w > 0.01 {
        let depth = 0.6 + yc * 0.9;
        let u = x * aspect * 7.0 / depth;
        let v = y * 9.0 / depth;
        let n = (u + 1.6 * (v * 0.9 + t * 0.6).sin()).sin()
            + (v * 1.3 + 1.4 * (u * 0.8 - t * 0.5).sin()).sin()
            + ((u + v) * 0.7 + t * 0.4).sin();
        let line = (1.0 - (n.abs() * 1.25).min(1.0)).powf(2.6);
        let (light, strength) = if p.dark {
            ([90.0, 230.0, 255.0], 0.55)
        } else {
            ([255.0, 255.0, 255.0], 0.62)
        };
        c = lerp3(c, light, line * strength * w);
    }
    c
}

/// Ruhiger Standard-Hintergrund: sanfter Verlauf mit einem kaum sichtbaren
/// Lichtschein oben rechts - ohne Muster, ohne Bewegung.
fn clean_color_at(dark: bool, x: f32, y: f32, screen: egui::Rect) -> [f32; 3] {
    let (xc, yc) = (x.clamp(0.0, 1.0), y.clamp(0.0, 1.0));
    let (tl, tr, bl, br, glow) = if dark {
        (
            [16.0, 24.0, 36.0],
            [16.0, 30.0, 46.0],
            [12.0, 20.0, 31.0],
            [11.0, 27.0, 40.0],
            [0.0, 120.0, 160.0],
        )
    } else {
        (
            [246.0, 249.0, 252.0],
            [235.0, 244.0, 251.0],
            [238.0, 243.0, 248.0],
            [228.0, 239.0, 247.0],
            [200.0, 235.0, 250.0],
        )
    };
    let mut c = [0.0f32; 3];
    for i in 0..3 {
        let top = tl[i] + (tr[i] - tl[i]) * xc;
        let bottom = bl[i] + (br[i] - bl[i]) * xc;
        c[i] = top + (bottom - top) * yc;
    }
    let aspect = screen.width() / screen.height().max(1.0);
    let d = (((x - 0.9) * aspect).powi(2) + (y + 0.05).powi(2)).sqrt() / 0.9;
    if d < 1.0 {
        let k = (if dark { 0.18 } else { 0.35 }) * (1.0 - d).powf(1.8);
        for i in 0..3 {
            c[i] += (glow[i] - c[i]) * k;
        }
    }
    c
}

fn to_color(c: [f32; 3]) -> Color32 {
    Color32::from_rgb(
        c[0].clamp(0.0, 255.0) as u8,
        c[1].clamp(0.0, 255.0) as u8,
        c[2].clamp(0.0, 255.0) as u8,
    )
}

/// Malt den Hintergrund (Himmel, Wasser mit Lichtnetz) hinter das
/// ganze Fenster - als feines Gitter mit Farbe je Gitterpunkt.
pub(crate) fn paint_background(ctx: &egui::Context, p: &Palette) {
    let screen = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::background());
    // Der ruhige Hintergrund braucht kein feines Gitter.
    let cell = if p.background == Background::Clean { 32.0 } else { 8.0 };
    let nx = ((screen.width() / cell) as usize).clamp(20, 240);
    let ny = ((screen.height() / cell) as usize).clamp(12, 160);
    let mut mesh = egui::Mesh::default();
    for j in 0..=ny {
        for i in 0..=nx {
            let pos = egui::pos2(
                screen.left() + screen.width() * i as f32 / nx as f32,
                screen.top() + screen.height() * j as f32 / ny as f32,
            );
            mesh.colored_vertex(pos, to_color(bg_color_at(p, screen, pos)));
        }
    }
    add_grid_triangles(&mut mesh, nx + 1, ny + 1);
    painter.add(egui::Shape::mesh(mesh));
}

fn add_grid_triangles(mesh: &mut egui::Mesh, cols: usize, rows: usize) {
    for j in 0..rows - 1 {
        for i in 0..cols - 1 {
            let a = (j * cols + i) as u32;
            let b = a + 1;
            let c = a + cols as u32;
            let d = c + 1;
            mesh.add_triangle(a, b, c);
            mesh.add_triangle(b, d, c);
        }
    }
}

/// Gitterpositionen entlang einer Kante: am Rand sehr dicht (dort passiert
/// die Lichtbrechung), in der Mitte grober.
fn glass_axis(from: f32, to: f32) -> Vec<f32> {
    let len = to - from;
    let mut v = Vec::new();
    for o in [0.0, 1.0, 2.5, 4.5, 7.0, 10.0, 14.0, 19.0, 25.0, 32.0] {
        if o < len / 2.0 {
            v.push(from + o);
            v.push(to - o);
        }
    }
    let steps = (len / 34.0).ceil().max(1.0) as usize;
    for k in 0..=steps {
        v.push(from + len * k as f32 / steps as f32);
    }
    v.sort_by(|a, b| a.total_cmp(b));
    v.dedup_by(|a, b| (*a - *b).abs() < 0.5);
    v
}

/// "Liquid Glass"-Fläche: zeigt den Hintergrund hinter `rect`, in der Mitte
/// leicht vergrößert und am Rand stark gebrochen (wie eine Glaslinse), dazu
/// eine hauchdünne Milchglas-Tönung. Die Ecken folgen der Rundung.
pub(crate) fn glass_shape(p: &Palette, screen: egui::Rect, rect: egui::Rect, rounding: f32) -> egui::Shape {
    let r = rounding.min(rect.width() / 2.0).min(rect.height() / 2.0);
    let xs = glass_axis(rect.left(), rect.right());
    let ys = glass_axis(rect.top(), rect.bottom());
    let center = rect.center();
    let band = 30.0_f32.min(rect.width() / 3.0).min(rect.height() / 3.0);
    let frost = match (p.background, p.dark) {
        (Background::Clean, false) => 0.80,
        (Background::Clean, true) => 0.04,
        (Background::Aero, false) => 0.10,
        (Background::Aero, true) => 0.06,
    };

    let mut mesh = egui::Mesh::default();
    for &y in &ys {
        for &x in &xs {
            // Punkt auf die abgerundeten Ecken ziehen.
            let mut q = egui::pos2(x, y);
            let cx = q.x.clamp(rect.left() + r, rect.right() - r);
            let cy = q.y.clamp(rect.top() + r, rect.bottom() - r);
            let corner = egui::pos2(cx, cy);
            let d = (q - corner).length();
            if d > r && d > 0.0 {
                q = corner + (q - corner) * (r / d);
            }

            // Abstand zum Rand und Richtung nach außen.
            let dl = q.x - rect.left();
            let dr = rect.right() - q.x;
            let dt = q.y - rect.top();
            let db = rect.bottom() - q.y;
            let dist = dl.min(dr).min(dt).min(db);
            let outward = (q - corner).normalized();
            let outward = if (q - corner).length() > 0.5 {
                outward
            } else if dist == dl {
                egui::vec2(-1.0, 0.0)
            } else if dist == dr {
                egui::vec2(1.0, 0.0)
            } else if dist == dt {
                egui::vec2(0.0, -1.0)
            } else {
                egui::vec2(0.0, 1.0)
            };

            // Linse: Mitte leicht vergrößert, Rand holt Bild von weiter außen.
            let t = (1.0 - dist / band).clamp(0.0, 1.0).powi(2);
            let sample = center + (q - center) * 0.9 + outward * t * 70.0;
            let mut c = bg_color_at(p, screen, sample);
            // Milchglas-Tönung, am Rand etwas heller (Lichtkante im Glas).
            let tint = frost + t * if p.dark { 0.10 } else { 0.22 };
            for ch in &mut c {
                *ch += (255.0 - *ch) * tint;
            }
            mesh.colored_vertex(q, to_color(c));
        }
    }
    add_grid_triangles(&mut mesh, xs.len(), ys.len());
    egui::Shape::mesh(mesh)
}

/// Lichtkanten des Glases: feiner heller Rand, kräftigere Spiegelung oben
/// und ein leichter Lichtsaum unten (wie bei einer Glasblase).
pub(crate) fn glass_rim(p: &Palette, rect: egui::Rect, rounding: f32) -> Vec<egui::Shape> {
    let r = rounding.min(rect.width() / 2.0).min(rect.height() / 2.0);
    let rect = rect.shrink(0.5);
    let (rim, top, bottom) = if p.dark { (60, 140, 50) } else { (170, 245, 150) };
    vec![
        egui::Shape::rect_stroke(
            rect,
            r,
            Stroke::new(
                1.0_f32,
                if p.background == Background::Clean && !p.dark {
                    p.card_stroke
                } else {
                    with_alpha(Color32::WHITE, rim)
                },
            ),
        ),
        egui::Shape::line_segment(
            [
                egui::pos2(rect.left() + r, rect.top() + 1.0),
                egui::pos2(rect.right() - r, rect.top() + 1.0),
            ],
            Stroke::new(1.5_f32, with_alpha(Color32::WHITE, top)),
        ),
        egui::Shape::line_segment(
            [
                egui::pos2(rect.left() + r * 1.5, rect.bottom() - 1.5),
                egui::pos2(rect.right() - r * 1.5, rect.bottom() - 1.5),
            ],
            Stroke::new(1.0_f32, with_alpha(Color32::WHITE, bottom)),
        ),
    ]
}

/// Glanz oben auf einer Glas-Karte: weißer Verlauf von oben (kräftig) nach
/// unten (durchsichtig), passend zu den abgerundeten Ecken. Als Mesh mit
/// Farbverlauf je Zeile gebaut, damit der Übergang weich bleibt.
pub(crate) fn sheen_shape(p: &Palette, rect: egui::Rect, rounding: f32) -> egui::Shape {
    let rect = rect.shrink(1.0);
    let r = rounding.min(rect.height() / 2.0).min(rect.width() / 2.0);
    let height = rect.height() * 0.62;
    let top_alpha = if p.dark { 22.0 } else { 70.0 };
    let rows = 28;
    let mut mesh = egui::Mesh::default();
    for i in 0..=rows {
        let t = i as f32 / rows as f32;
        let y = rect.top() + t * height;
        // Einrückung durch die runde Ecke oben.
        let dy = y - rect.top();
        let inset = if dy < r {
            r - (r * r - (r - dy) * (r - dy)).max(0.0).sqrt()
        } else {
            0.0
        };
        let alpha = (top_alpha * (1.0 - t).powf(1.6)) as u8;
        // Vormultipliziert im Gamma-Raum, sonst wirkt der Verlauf wie eine
        // harte Kante statt weich auszulaufen.
        let color = Color32::from_rgba_premultiplied(alpha, alpha, alpha, alpha);
        mesh.colored_vertex(egui::pos2(rect.left() + inset, y), color);
        mesh.colored_vertex(egui::pos2(rect.right() - inset, y), color);
        if i > 0 {
            let k = (i * 2) as u32;
            mesh.add_triangle(k - 2, k - 1, k);
            mesh.add_triangle(k - 1, k + 1, k);
        }
    }
    egui::Shape::mesh(mesh)
}

/// Lädt die Schrift "Inter" (SIL Open Font License, siehe assets/fonts/OFL.txt).
/// Die egui-Standardschriften bleiben als Rückfall erhalten - so werden
/// Sonderzeichen wie ✔ ✖ ⚠ in der Konsole weiterhin dargestellt.
pub(crate) fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "inter".into(),
        egui::FontData::from_static(include_bytes!("../assets/fonts/Inter-Regular.ttf")),
    );
    fonts.font_data.insert(
        "inter-semibold".into(),
        egui::FontData::from_static(include_bytes!("../assets/fonts/Inter-SemiBold.ttf")),
    );

    let fallbacks = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "inter".into());

    let mut semibold_family = vec!["inter-semibold".to_string(), "inter".to_string()];
    semibold_family.extend(fallbacks);
    fonts
        .families
        .insert(FontFamily::Name(SEMIBOLD.into()), semibold_family);

    ctx.set_fonts(fonts);
}

/// Farbe einer Zeile in der Aktivitätskonsole anhand ihres Anfangs.
pub(crate) fn terminal_line_color(line: &str) -> Color32 {
    let t = line.trim_start();
    if t.starts_with('$') {
        Color32::from_rgb(160, 168, 255)
    } else if t.starts_with('✔')
        || t.starts_with('🔓')
        || (t.starts_with("━━ Fertig") && !t.contains("Nicht"))
        || (t.starts_with("━━ Done") && !t.contains("Not updated"))
    {
        Color32::from_rgb(110, 220, 150)
    } else if t.starts_with('✖') {
        Color32::from_rgb(250, 120, 120)
    } else if t.starts_with('⚠') || t.starts_with('🔒') || t.starts_with("━━") || t.starts_with('↳') {
        Color32::from_rgb(245, 195, 95)
    } else {
        Color32::from_rgb(220, 222, 240)
    }
}

/// Setzt den egui-Style passend zur Palette und Schriftgröße.
pub(crate) fn apply_style(ctx: &egui::Context, p: &Palette, font_size: f32) {
    let mut visuals = if p.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    let rounding = Rounding::same(WIDGET_ROUNDING);
    // Dialoge und Menüs brauchen eine deckende Fläche (kein Glas darunter).
    let solid = if p.dark {
        Color32::from_rgb(34, 34, 70)
    } else {
        Color32::from_rgb(250, 249, 255)
    };
    visuals.window_rounding = Rounding::same(CARD_ROUNDING);
    visuals.menu_rounding = Rounding::same(12.0);
    visuals.window_fill = solid;
    visuals.window_stroke = Stroke::new(1.0_f32, p.card_stroke);
    visuals.window_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 10.0),
        blur: 30.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if p.dark { 110 } else { 40 }),
    };
    visuals.popup_shadow = visuals.window_shadow;
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.extreme_bg_color = p.raised; // Eingabefelder
    visuals.faint_bg_color = with_alpha(p.accent, if p.dark { 14 } else { 10 }); // gestreifte Tabellen
    visuals.code_bg_color = p.raised;
    visuals.hyperlink_color = if p.dark {
        mix(p.accent, Color32::WHITE, 0.45)
    } else {
        p.accent
    };
    visuals.selection.bg_fill = with_alpha(p.accent, 110);
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    visuals.warn_fg_color = p.warning;
    visuals.error_fg_color = p.danger;

    let w = &mut visuals.widgets;
    for state in [
        &mut w.noninteractive,
        &mut w.inactive,
        &mut w.hovered,
        &mut w.active,
        &mut w.open,
    ] {
        state.rounding = rounding;
        state.expansion = 0.0;
    }
    w.noninteractive.bg_fill = solid;
    w.noninteractive.weak_bg_fill = solid;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);

    w.inactive.bg_fill = p.raised;
    w.inactive.weak_bg_fill = p.raised;
    // Sichtbarer, zarter Rand (Eingabefelder, Kästchen) - auch auf hellem Glas.
    w.inactive.bg_stroke = Stroke::new(
        1.0_f32,
        if p.dark {
            p.card_stroke
        } else {
            with_alpha(p.accent, 90)
        },
    );
    w.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);

    let hover = p.tint(p.accent);
    w.hovered.bg_fill = hover;
    w.hovered.weak_bg_fill = hover;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, with_alpha(p.accent, 140));
    w.hovered.fg_stroke = Stroke::new(1.5_f32, p.text);

    let active = p.tint_strong(p.accent);
    w.active.bg_fill = active;
    w.active.weak_bg_fill = active;
    w.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    w.active.fg_stroke = Stroke::new(1.5_f32, p.text);

    w.open.bg_fill = p.raised;
    w.open.weak_bg_fill = p.raised;
    w.open.bg_stroke = Stroke::new(1.0_f32, p.border);
    w.open.fg_stroke = Stroke::new(1.0_f32, p.text);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;

    let fs = font_size;
    let prop = |size: f32| FontId::new(size, FontFamily::Proportional);
    style.text_styles.insert(egui::TextStyle::Body, prop(fs));
    style.text_styles.insert(egui::TextStyle::Button, prop(fs));
    style.text_styles.insert(egui::TextStyle::Heading, semibold(fs + 7.0));
    style.text_styles.insert(egui::TextStyle::Small, prop(fs - 2.5));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, FontId::new(fs - 2.0, FontFamily::Monospace));

    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.interact_size.y = 30.0;
    style.spacing.window_margin = egui::Margin::same(22.0);
    style.spacing.menu_margin = egui::Margin::same(8.0);
    style.spacing.scroll = egui::style::ScrollStyle::thin();
    ctx.set_style(style);
}
