//! Aktivitätskonsole (früher "Terminal"): zeigt alles, was winget ausgibt,
//! mit Uhrzeit. Liegt unten unter den Seiten, lässt sich in der Höhe ziehen
//! und auf eine schmale Leiste einklappen.

use eframe::egui::{self, Color32, RichText, Stroke};

use crate::app::WingetApp;
use crate::theme::{semibold, terminal_line_color, with_alpha, Palette, CARD_ROUNDING};

const CONSOLE_TEXT: Color32 = Color32::from_rgb(226, 228, 245);
const CONSOLE_MUTED: Color32 = Color32::from_rgb(150, 154, 190);

impl WingetApp {
    pub(super) fn console_panel(&mut self, ctx: &egui::Context, p: &Palette) {
        let mut ask_clear = false;
        let mut toggle = false;
        let live = self.busy.is_active();

        let panel = egui::TopBottomPanel::bottom("console")
            .show_separator_line(false)
            .frame(
                egui::Frame::none()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(egui::Margin {
                        left: 30.0,
                        right: 30.0,
                        top: 6.0,
                        bottom: 20.0,
                    }),
            );
        let panel = if self.console_open {
            panel.resizable(true).default_height(180.0).height_range(130.0..=560.0)
        } else {
            panel.resizable(false)
        };

        panel.show(ctx, |ui| {
            egui::Frame::none()
                .fill(p.terminal)
                .stroke(Stroke::new(
                    1.0_f32,
                    with_alpha(Color32::WHITE, if p.dark { 26 } else { 60 }),
                ))
                .rounding(CARD_ROUNDING)
                .shadow(egui::epaint::Shadow {
                    offset: egui::vec2(0.0, 8.0),
                    blur: 26.0,
                    spread: 0.0,
                    color: Color32::from_black_alpha(if p.dark { 60 } else { 40 }),
                })
                .inner_margin(egui::Margin {
                    left: 20.0,
                    right: 16.0,
                    top: 12.0,
                    bottom: 12.0,
                })
                .show(ui, |ui| {
                    if self.console_open {
                        ui.set_min_size(ui.available_size());
                    } else {
                        ui.set_min_width(ui.available_width());
                    }

                    // Kopfzeile: Titel links, Live-Status und Aktionen rechts.
                    let header = ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(self.t("Aktivitätskonsole", "Activity console"))
                                .font(semibold(15.0))
                                .color(CONSOLE_TEXT),
                        );
                        if !self.console_open {
                            if let Some(last) = self.terminal_lines.last() {
                                ui.add_space(8.0);
                                // Rechts Platz für Status und "Ausklappen" lassen.
                                let width = (ui.available_width() - 220.0).max(0.0);
                                ui.scope(|ui| {
                                    ui.set_max_width(width);
                                    ui.add(
                                        egui::Label::new(RichText::new(&last.text).monospace().color(CONSOLE_MUTED))
                                            .truncate(),
                                    );
                                });
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let label = if self.console_open {
                                self.t("Einklappen", "Collapse")
                            } else {
                                self.t("Ausklappen", "Expand")
                            };
                            if ui
                                .add(egui::Button::new(RichText::new(label).small().color(CONSOLE_MUTED)).frame(false))
                                .clicked()
                            {
                                toggle = true;
                            }
                            if self.console_open {
                                let can_clear = !self.busy.is_active();
                                if ui
                                    .add_enabled(
                                        can_clear,
                                        egui::Button::new(
                                            RichText::new(self.t("Leeren", "Clear")).small().color(CONSOLE_MUTED),
                                        )
                                        .frame(false),
                                    )
                                    .clicked()
                                {
                                    ask_clear = true;
                                }
                            }
                            ui.add_space(6.0);
                            let (text, color) = if live {
                                ("Live", Color32::from_rgb(74, 222, 128))
                            } else {
                                (self.t("Bereit", "Ready"), CONSOLE_MUTED)
                            };
                            ui.label(RichText::new(text).color(CONSOLE_TEXT));
                            let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                            ui.painter().circle_filled(rect.center(), 4.5, color);
                        });
                    });
                    // Ein Klick auf die eingeklappte Leiste klappt sie auf.
                    if !self.console_open
                        && ui
                            .interact(
                                header.response.rect,
                                ui.id().with("console_header"),
                                egui::Sense::click(),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                    {
                        toggle = true;
                    }

                    if !self.console_open {
                        return;
                    }
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical()
                        .id_source("console_scroll")
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            for line in self.terminal_lines.iter() {
                                if line.text.trim().is_empty() {
                                    ui.add_space(4.0);
                                    continue;
                                }
                                ui.horizontal_top(|ui| {
                                    ui.spacing_mut().item_spacing.x = 14.0;
                                    ui.label(
                                        RichText::new(format!("[{}]", line.time))
                                            .monospace()
                                            .color(CONSOLE_MUTED),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&line.text)
                                                .monospace()
                                                .color(terminal_line_color(&line.text)),
                                        )
                                        .wrap(),
                                    );
                                });
                            }
                        });
                });
        });

        if ask_clear {
            self.show_confirm_clear = true;
        }
        if toggle {
            self.console_open = !self.console_open;
        }
    }

    /// Kleine Rückfrage, bevor die Konsole geleert wird.
    pub(super) fn confirm_clear_dialog(&mut self, ctx: &egui::Context, p: &Palette) {
        let mut open = true;
        let mut confirmed = false;
        let mut cancelled = false;

        egui::Window::new(self.t("Konsole leeren?", "Clear console?"))
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .show(ctx, |ui| {
                ui.set_width(360.0);
                ui.label(
                    RichText::new(self.t("Konsole leeren?", "Clear console?"))
                        .font(semibold(18.0))
                        .color(p.text),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(self.t(
                        "Der gesamte bisherige Text in der Aktivitätskonsole wird gelöscht.",
                        "All text in the activity console will be deleted.",
                    ))
                    .color(p.text_muted),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(super::widgets::primary_button(p, self.t("Leeren", "Clear")))
                        .clicked()
                    {
                        confirmed = true;
                    }
                    if ui
                        .add(super::widgets::secondary_button(p, self.t("Abbrechen", "Cancel")))
                        .clicked()
                    {
                        cancelled = true;
                    }
                });
            });

        if confirmed {
            self.terminal_lines.clear();
            self.note("Konsole geleert.", "Console cleared.");
            self.show_confirm_clear = false;
        } else if cancelled || !open {
            self.show_confirm_clear = false;
        }
    }
}
