//! Verlauf: alle Versionen der App als Branch-Grafik mit Änderungen.

use eframe::egui::{self, RichText};

use crate::app::WingetApp;
use crate::theme::{semibold, Palette};
use crate::timeline::draw_version_graph;
use crate::ui::widgets::*;

impl WingetApp {
    pub(crate) fn page_history(&mut self, ui: &mut egui::Ui, p: &Palette) {
        if self.history.is_empty() {
            card(ui, p, |ui| {
                empty_state(
                    ui,
                    p,
                    self.t("Kein Verlauf", "No history"),
                    self.t(
                        "Es ist noch kein Versionsverlauf hinterlegt.",
                        "No version history available yet.",
                    ),
                );
            });
            return;
        }

        // Ohne Auswahl ist die neueste Version (Index 0) markiert.
        let selected = self
            .selected_timeline_index
            .filter(|i| *i < self.history.len())
            .unwrap_or(0);
        let mut clicked: Option<usize> = None;

        card(ui, p, |ui| {
            muted(
                ui,
                p,
                self.t(
                    "Klicke auf eine Version, um zu sehen, was sich geändert hat.",
                    "Click a version to see what changed.",
                ),
            );
            ui.add_space(6.0);
            egui::ScrollArea::horizontal()
                .id_source("timeline_graph")
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    clicked = draw_version_graph(ui, &self.history, selected, self.accent_color);
                });
        });

        ui.add_space(16.0);

        let entry = &self.history[clicked.unwrap_or(selected)];
        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Version {}", entry.version))
                        .font(semibold(20.0))
                        .color(p.text),
                );
                ui.label(RichText::new(&entry.date).color(p.text_faint));
                if entry.online_only {
                    pill(
                        ui,
                        p.success,
                        self.t(
                            "Neu auf GitHub - noch nicht installiert",
                            "New on GitHub - not installed yet",
                        ),
                    );
                    if !entry.download_url.is_empty() {
                        ui.hyperlink_to(self.t("Herunterladen", "Download"), &entry.download_url);
                    }
                }
            });
            ui.add_space(8.0);
            let english = self.language == crate::i18n::Language::En;
            for change in entry.changes_in(english) {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("•").color(p.accent));
                    ui.label(RichText::new(change).color(p.text));
                });
            }
        });

        if let Some(idx) = clicked {
            self.selected_timeline_index = Some(idx);
        }
    }
}
