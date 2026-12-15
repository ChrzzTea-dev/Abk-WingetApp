//! Wiederverwendbare Bausteine der Oberfläche: Karten, Buttons, Navigation,
//! Pillen, Tabellenköpfe. Alles bezieht seine Farben aus der `Palette`.

use eframe::egui::{self, Color32, Response, RichText, Sense, Stroke, Ui};

use crate::parse::{toggle_all, UpgradeItem};
use crate::theme::{mix, semibold, with_alpha, Palette, CARD_ROUNDING};

/// Glas-Rahmen: halbtransparente Fläche, heller Rand, weicher Schatten.
pub(crate) fn glass(p: &Palette) -> egui::Frame {
    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.card_stroke))
        .rounding(CARD_ROUNDING)
        .shadow(egui::epaint::Shadow {
            offset: egui::vec2(0.0, 10.0),
            blur: 32.0,
            spread: 0.0,
            color: if p.dark {
                Color32::from_black_alpha(70)
            } else {
                Color32::from_rgba_unmultiplied(40, 30, 120, 34)
            },
        })
}

/// Zeigt Inhalt in einem Glas-Rahmen mit Glanz oben (wie "Liquid Glass").
/// Der Glanz liegt über der Glasfläche, aber unter dem Inhalt.
pub(crate) fn glass_show<R>(ui: &mut Ui, p: &Palette, margin: f32, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    // Rahmen nur für Abstand und Schatten - die Glasfläche malen wir selbst.
    let mut prepared = glass(p)
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .inner_margin(egui::Margin::same(margin))
        .begin(ui);
    let slot = prepared.content_ui.painter().add(egui::Shape::Noop);
    let inner = add_contents(&mut prepared.content_ui);
    let response = prepared.end(ui);
    let rect = response.rect;
    let screen = ui.ctx().screen_rect();
    let mut shapes = vec![
        crate::theme::glass_shape(p, screen, rect, CARD_ROUNDING),
        crate::theme::sheen_shape(p, rect, CARD_ROUNDING),
    ];
    shapes.extend(crate::theme::glass_rim(p, rect, CARD_ROUNDING));
    ui.painter().set(slot, egui::Shape::Vec(shapes));
    inner
}

/// Abgerundete Glas-Karte (volle verfügbare Breite).
pub(crate) fn card<R>(ui: &mut Ui, p: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    glass_show(ui, p, 22.0, |ui| {
        ui.set_min_width(ui.available_width());
        add_contents(ui)
    })
}

/// Karte in einer anderen Füllfarbe (Hinweise, Warnungen).
pub(crate) fn tinted_card<R>(ui: &mut Ui, fill: Color32, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::none()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, with_alpha(fill, 200)))
        .rounding(CARD_ROUNDING)
        .inner_margin(egui::Margin::same(22.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Fläche innerhalb einer Karte (z. B. Code-Anzeige, Live-Ausgabe).
pub(crate) fn inset<R>(ui: &mut Ui, p: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::none()
        .fill(p.raised)
        .stroke(Stroke::new(1.0_f32, p.card_stroke))
        .rounding(12.0)
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Überschrift einer Karte.
pub(crate) fn card_title(ui: &mut Ui, p: &Palette, text: &str) {
    ui.label(RichText::new(text).font(semibold(20.0)).color(p.text));
}

/// Gedämpfter Beschreibungstext.
pub(crate) fn muted(ui: &mut Ui, p: &Palette, text: impl Into<String>) -> Response {
    ui.label(RichText::new(text.into()).color(p.text_muted))
}

/// Kleiner, blasser Text (Tabellenköpfe, Fußnoten).
pub(crate) fn faint(ui: &mut Ui, p: &Palette, text: impl Into<String>) -> Response {
    ui.label(RichText::new(text.into()).small().color(p.text_faint))
}

/// Kopfzeile einer Tabelle (Grid).
pub(crate) fn table_header(ui: &mut Ui, p: &Palette, text: &str) {
    ui.label(RichText::new(text).small().color(p.text_faint));
}

/// Hauptaktion: gefüllt in der Akzentfarbe.
pub(crate) fn primary_button(p: &Palette, text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).font(semibold(16.5)).color(p.on_accent))
        .fill(p.accent)
        .stroke(Stroke::NONE)
        .rounding(10.0)
        .min_size(egui::vec2(0.0, 38.0))
}

/// Nebenaktion: ruhige Fläche.
pub(crate) fn secondary_button(p: &Palette, text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).color(p.text))
        .fill(p.raised)
        .stroke(Stroke::new(1.0_f32, p.card_stroke))
        .rounding(10.0)
        .min_size(egui::vec2(0.0, 38.0))
}

/// Große Schnellaktion: zart eingefärbte Fläche, Text in der Farbe.
pub(crate) fn quick_action(ui: &mut Ui, p: &Palette, text: &str, color: Color32, width: f32) -> Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 56.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let fill = if response.is_pointer_button_down_on() {
            with_alpha(color, if p.dark { 120 } else { 95 })
        } else if response.hovered() {
            p.tint_strong(color)
        } else {
            p.tint(color)
        };
        ui.painter().rect(
            rect,
            14.0,
            fill,
            Stroke::new(1.0_f32, with_alpha(color, if p.dark { 90 } else { 60 })),
        );
        // Glanz oben wie bei glänzendem Plastik (Frutiger Aero): weicher
        // Verlauf von oben nach unten.
        ui.painter().add(crate::theme::sheen_shape(p, rect, 14.0));
        let text_color = if p.dark {
            Color32::WHITE
        } else {
            mix(color, Color32::BLACK, 0.5)
        };
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            text,
            semibold(17.0),
            text_color,
        );
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Gefährliche Aktion (Deinstallieren): rote Schrift auf ruhiger Fläche.
pub(crate) fn danger_button(p: &Palette, text: impl Into<String>) -> egui::Button<'static> {
    // Dunkel: Rot auf Rot wäre kaum lesbar, deshalb weiße Schrift auf kräftigem Rot.
    let (text_color, fill) = if p.dark {
        (Color32::WHITE, Color32::from_rgb(176, 42, 55))
    } else {
        (p.danger, p.tint(p.danger))
    };
    egui::Button::new(RichText::new(text.into()).color(text_color))
        .fill(fill)
        .stroke(Stroke::NONE)
        .rounding(8.0)
}

/// Kleiner Text-Button ohne Fläche (z. B. "Alle anzeigen").
pub(crate) fn link_button(ui: &mut Ui, p: &Palette, text: &str) -> Response {
    ui.add(egui::Button::new(RichText::new(text).color(link_color(p))).frame(false))
        .on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Linkfarbe: Akzent, im dunklen Design etwas heller (besser lesbar).
pub(crate) fn link_color(p: &Palette) -> Color32 {
    if p.dark {
        mix(p.accent, Color32::WHITE, 0.45)
    } else {
        p.accent
    }
}

/// Eintrag der linken Navigation. Der aktive Eintrag bekommt eine Fläche,
/// `badge` zeigt rechts eine kleine Zahl (z. B. Anzahl der Updates).
pub(crate) fn nav_item(ui: &mut Ui, p: &Palette, label: &str, selected: bool, badge: Option<usize>) -> Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 48.0), Sense::click());
    let enabled = ui.is_enabled();

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        if selected {
            painter.rect_filled(rect, 12.0, p.tint(p.accent));
            // Schmale Akzentmarke links am aktiven Eintrag.
            let mark = egui::Rect::from_min_size(
                egui::pos2(rect.min.x + 6.0, rect.center().y - 9.0),
                egui::vec2(3.0, 18.0),
            );
            painter.rect_filled(mark, 2.0, p.accent);
        } else if response.hovered() && enabled {
            painter.rect_filled(rect, 12.0, with_alpha(p.accent, if p.dark { 28 } else { 18 }));
        }

        let color = if !enabled {
            p.text_faint
        } else if selected {
            if p.dark {
                mix(p.accent, Color32::WHITE, 0.6)
            } else {
                mix(p.accent, Color32::BLACK, 0.2)
            }
        } else {
            p.text
        };
        let font = if selected {
            semibold(17.0)
        } else {
            egui::FontId::proportional(17.0)
        };
        painter.text(
            egui::pos2(rect.min.x + 20.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            font,
            color,
        );

        if let Some(count) = badge.filter(|c| *c > 0) {
            let text = if count > 99 {
                "99+".to_string()
            } else {
                count.to_string()
            };
            let galley = painter.layout_no_wrap(text, semibold(12.0), p.on_accent);
            let size = egui::vec2((galley.size().x + 12.0).max(24.0), 24.0);
            let badge_rect =
                egui::Rect::from_center_size(egui::pos2(rect.max.x - 14.0 - size.x / 2.0, rect.center().y), size);
            painter.rect_filled(badge_rect, 12.0, p.accent);
            painter.galley(badge_rect.center() - galley.size() / 2.0, galley, p.on_accent);
        }
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// Umschalter mit mehreren Optionen nebeneinander (z. B. Hell | Dunkel).
/// Liefert `true`, wenn sich die Auswahl geändert hat.
pub(crate) fn segmented<T: PartialEq + Copy>(ui: &mut Ui, p: &Palette, value: &mut T, options: &[(T, &str)]) -> bool {
    let mut changed = false;
    egui::Frame::none()
        .fill(p.raised)
        .stroke(Stroke::new(1.0_f32, p.card_stroke))
        .rounding(12.0)
        .inner_margin(egui::Margin::same(4.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (option, label) in options {
                    let selected = *value == *option;
                    let text = if selected {
                        RichText::new(*label).font(semibold(16.0)).color(p.text)
                    } else {
                        RichText::new(*label).color(p.text_muted)
                    };
                    let button = egui::Button::new(text)
                        .fill(if selected {
                            if p.dark {
                                with_alpha(Color32::WHITE, 40)
                            } else {
                                Color32::WHITE
                            }
                        } else {
                            Color32::TRANSPARENT
                        })
                        .stroke(Stroke::NONE)
                        .rounding(8.0)
                        .min_size(egui::vec2(0.0, 30.0));
                    if ui.add(button).clicked() && !selected {
                        *value = *option;
                        changed = true;
                    }
                }
            });
        });
    changed
}

/// Schlichter An/Aus-Schalter (statt Häkchen) für Einstellungen.
pub(crate) fn toggle(ui: &mut Ui, p: &Palette, on: &mut bool) -> Response {
    let size = egui::vec2(40.0, 22.0);
    let (rect, mut response) = ui.allocate_exact_size(size, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_responsive(response.id, *on);
        let off_color = if p.dark {
            with_alpha(Color32::WHITE, 40)
        } else {
            Color32::from_rgb(200, 204, 224)
        };
        let track = mix(off_color, p.accent, t);
        let track = if ui.is_enabled() {
            track
        } else {
            track.gamma_multiply(0.5)
        };
        ui.painter().rect_filled(rect, rect.height() / 2.0, track);
        let x = egui::lerp((rect.left() + 11.0)..=(rect.right() - 11.0), t);
        ui.painter()
            .circle_filled(egui::pos2(x, rect.center().y), 8.0, Color32::WHITE);
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Zeile "Beschriftung ......... Schalter" für Einstellungen.
pub(crate) fn toggle_row(ui: &mut Ui, p: &Palette, label: &str, hint: &str, on: &mut bool) -> Response {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(label).color(p.text));
            if !hint.is_empty() {
                faint(ui, p, hint);
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| toggle(ui, p, on))
            .inner
    })
    .inner
}

/// Kleine farbige Pille (Status, Hinweise).
pub(crate) fn pill(ui: &mut Ui, color: Color32, text: impl Into<String>) -> Response {
    egui::Frame::none()
        .fill(with_alpha(color, if ui.visuals().dark_mode { 50 } else { 36 }))
        .rounding(12.0)
        .inner_margin(egui::Margin::symmetric(10.0, 3.0))
        .show(ui, |ui| {
            let dark = ui.visuals().dark_mode;
            // Im dunklen Design hellere Schrift, sonst kaum lesbar.
            let text_color = if dark { mix(color, Color32::WHITE, 0.55) } else { color };
            ui.label(RichText::new(text.into()).color(text_color).small().strong());
        })
        .response
}

/// Frühere Statusleisten-Pille - bleibt als Name erhalten (falls andere
/// Module sie benutzen), sieht aber jetzt aus wie `pill`.
#[allow(dead_code)]
pub(crate) fn status_pill(ui: &mut Ui, color: Color32, text: impl Into<String>) -> Response {
    pill(ui, color, text)
}

/// Kleiner runder Punkt (Status).
pub(crate) fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

/// Einzeiliges Eingabefeld mit Platzhalter. Liefert `true`, wenn Enter
/// gedrückt wurde.
pub(crate) fn text_field(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> bool {
    let response = ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(width)
            .margin(egui::Margin::symmetric(12.0, 9.0)),
    );
    response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

/// Leerer Zustand einer Liste: kurze Überschrift und Erklärung, zentriert.
pub(crate) fn empty_state(ui: &mut Ui, p: &Palette, title: &str, text: &str) {
    ui.add_space(18.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(title).font(semibold(18.0)).color(p.text));
        ui.add_space(2.0);
        ui.label(RichText::new(text).color(p.text_muted));
    });
    ui.add_space(18.0);
}

/// Ladeanzeige: Spinner mit Text.
pub(crate) fn loading(ui: &mut Ui, p: &Palette, text: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(RichText::new(text).color(p.text_muted));
    });
}

/// Zwei Spalten nebeneinander mit festem Verhältnis (`ratio` = Anteil links).
/// `column` wird zweimal aufgerufen: mit 0 für links, mit 1 für rechts.
/// (Eine einzige Closure, damit beide Spalten `&mut self` benutzen dürfen.)
pub(crate) fn split(ui: &mut Ui, ratio: f32, gap: f32, mut column: impl FnMut(&mut Ui, usize)) {
    let total = ui.available_width();
    let left_w = ((total - gap) * ratio).floor();
    let right_w = total - gap - left_w;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (index, width) in [(0usize, left_w), (1usize, right_w)] {
            ui.allocate_ui_with_layout(egui::vec2(width, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(width);
                column(ui, index);
            });
        }
    });
}

/// Kästchen über einer Update-Liste: Ein Klick hakt alle an, ein weiterer
/// Klick hakt alle wieder ab. Ist nur ein Teil angehakt, zeigt es einen Strich;
/// ein Klick hakt dann alle an.
pub(crate) fn select_all_checkbox(ui: &mut Ui, items: &mut [UpgradeItem]) -> Response {
    let selected = items.iter().filter(|i| i.selected).count();
    let all = !items.is_empty() && selected == items.len();
    let mut checked = all;
    let response = ui
        .add(egui::Checkbox::new(&mut checked, "").indeterminate(selected > 0 && !all))
        .on_hover_text(if all {
            "Alle abwählen / deselect all"
        } else {
            "Alle auswählen / select all"
        });
    if response.changed() {
        toggle_all(items);
    }
    response
}

/// Favoriten-Stern zum Anklicken (gemalt, damit keine Icon-Schrift nötig ist).
pub(crate) fn star(ui: &mut Ui, p: &Palette, on: bool) -> Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let c = rect.center();
        let point = |i: usize| {
            let r = if i % 2 == 0 { 9.5 } else { 4.2 };
            let a = i as f32 * std::f32::consts::PI / 5.0 - std::f32::consts::FRAC_PI_2;
            c + egui::vec2(a.cos(), a.sin()) * r
        };
        let points: Vec<egui::Pos2> = (0..10).map(point).collect();
        let color = if on || response.hovered() { p.warning } else { p.text_faint };
        if on {
            // Ein Stern ist nicht konvex: als Dreiecke um die Mitte füllen.
            let mut mesh = egui::Mesh::default();
            mesh.colored_vertex(c, color);
            for pt in &points {
                mesh.colored_vertex(*pt, color);
            }
            for i in 0..10 {
                mesh.add_triangle(0, 1 + i, 1 + (i + 1) % 10);
            }
            ui.painter().add(egui::Shape::mesh(mesh));
        }
        ui.painter()
            .add(egui::Shape::closed_line(points, Stroke::new(1.4_f32, color)));
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
